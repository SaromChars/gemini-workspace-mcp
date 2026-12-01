"""Trusted local administration. These commands are never exposed as MCP tools."""
import argparse
import asyncio
import json
import sqlite3
import sys

from .capabilities import redact
from .policy import Fault
from .store import Store


class PrivateParser(argparse.ArgumentParser):
    def _print_message(self, message, file=None):
        super()._print_message(redact(message), file)


def parser():
    cli = PrivateParser(description='Task-scoped local MCP with stdio and resident Unix transports')
    cli.add_argument('--state-dir', required=True, help='absolute dedicated owner-only control directory')
    sub = cli.add_subparsers(dest='command', required=True)
    for name in ('register', 'grant'):
        register = sub.add_parser(name, help='trusted host: immutable task registration')
        register.add_argument('--task-id', required=True)
        register.add_argument('--root', action='append', required=True, metavar='NAME=ABSOLUTE_PATH')
        register.add_argument('--mode', required=True, choices=('read_only', 'read_write'))
        register.add_argument('--expires-at', required=True, help='ISO 8601 with timezone; grant limit 24h')
        register.add_argument('--origin-host', required=True)
        register.add_argument('--origin-id', required=True, help='exact originating conversation/agent identifier')
        if name == 'grant':
            register.add_argument('--capability-file', required=True, help='new file in an existing private 0700 host directory')
    serve = sub.add_parser('serve', help='stable stdio by default; --task-id uses legacy single-task mode')
    serve.add_argument('--task-id')
    host = sub.add_parser('serve-host', help='trusted host control MCP; never configure this entry in Gemini')
    host.add_argument('--policy', required=True, help='absolute owner-only immutable installation policy')
    for name in ('revoke', 'events', 'wait', 'ack'):
        command = sub.add_parser(name)
        command.add_argument('--task-id', required=True)
        if name in ('events', 'wait'):
            command.add_argument('--after', type=int, default=0)
        if name == 'events':
            command.add_argument('--limit', type=int, default=50)
        if name == 'wait':
            command.add_argument('--timeout-seconds', type=float, default=30)
        if name == 'ack':
            command.add_argument('--cursor', type=int, required=True)
            command.add_argument('--receipt-file', required=True)
            command.add_argument('--expected-sha256', required=True)
            command.add_argument('--revoke', action='store_true')
    daemon = sub.add_parser('daemon', help='manage the owner-only resident backend')
    actions = daemon.add_subparsers(dest='daemon_action', required=True)
    actions.add_parser('run')
    actions.add_parser('status')
    launch = actions.add_parser('launchagent', help='generate a new plist; does not install launchd')
    launch.add_argument('--label', required=True)
    launch.add_argument('--python', required=True)
    launch.add_argument('--output', required=True)
    launch.add_argument('--log-dir', required=True)
    release = actions.add_parser('release-slot', help='maintenance: release a revoked/expired stuck native slot after confirming Gemini stopped')
    release.add_argument('--task-id', required=True)
    release.add_argument('--reason', required=True)
    release.add_argument('--confirm-native-stopped', action='store_true')
    refresh = actions.add_parser('refresh-attestation', help='maintenance: refresh v2 long-lived installation baseline and update policy.json')
    refresh.add_argument('--policy', required=True)
    prompt = sub.add_parser('prepare-prompt', help='write an authorized private prompt without printing its contents')
    prompt.add_argument('--capability-file', required=True)
    prompt.add_argument('--contract-file', required=True)
    prompt.add_argument('--output-file', required=True)
    return cli


def main():
    args = parser().parse_args()
    try:
        if args.command == 'daemon':
            if args.daemon_action == 'run':
                from .resident import run
                run(args.state_dir)
                return
            if args.daemon_action == 'status':
                from .resident import status
                result = asyncio.run(status(args.state_dir))
            elif args.daemon_action == 'release-slot':
                from .resident_manage import release_slot
                result = release_slot(args.state_dir, args.task_id, args.reason, args.confirm_native_stopped)
            elif args.daemon_action == 'refresh-attestation':
                from .resident_manage import refresh_attestation
                result = refresh_attestation(args.state_dir, args.policy)
            else:
                from .resident_manage import generate_launchagent
                result = generate_launchagent(args.state_dir, args.label, args.python, args.output, args.log_dir)
            print(json.dumps(redact({'ok': True, **result})))
            return
        if args.command in ('serve', 'serve-host'):
            from .resident_config import load_daemon_config
            config = load_daemon_config(args.state_dir)
            if config is not None:
                from .resident_transport import stdio_proxy
                if args.command == 'serve' and args.task_id is not None:
                    raise Fault('resident_legacy_denied', 'resident mode does not support legacy process-bound tasks')
                if args.command == 'serve-host' and args.policy != config['policy_file']:
                    raise Fault('resident_policy_mismatch', 'host policy must match the fixed resident configuration')
                asyncio.run(stdio_proxy(config['worker_socket' if args.command == 'serve' else 'host_socket']))
                return
        store = Store(args.state_dir)
        if args.command == 'serve-host':
            from .host_policy import HostPolicy
            from .native_helper import NativeHelper
            from .host_control import HostController
            from .host_server import exclusive_host, create_host_server
            with exclusive_host(store):
                policy = HostPolicy.load(args.policy, store)
                controller = HostController(store, policy, NativeHelper(policy))
                create_host_server(controller).run(transport='stdio')
            return
        if args.command == 'serve':
            if args.task_id is None:
                from .persistent import create_persistent_server
                server = create_persistent_server(store)
            else:
                from .server import create_server
                server = create_server(store, args.task_id)
            server.run(transport='stdio')
            return
        if args.command in ('register', 'grant'):
            roots = {}
            for item in args.root:
                name, sep, path = item.partition('=')
                if not sep or name in roots:
                    raise Fault('invalid_input', '--root requires unique NAME=ABSOLUTE_PATH pairs')
                roots[name] = path
            values = (args.task_id, roots, args.mode, args.expires_at, args.origin_host, args.origin_id)
            result = store.grant(*values, args.capability_file) if args.command == 'grant' else store.register(*values)
        elif args.command == 'revoke':
            result = store.revoke(args.task_id)
        elif args.command == 'events':
            result = store.events(args.task_id, args.after, args.limit)
        elif args.command == 'wait':
            result = asyncio.run(store.wait(args.task_id, args.after, args.timeout_seconds))
        elif args.command == 'ack':
            result = store.ack(args.task_id, args.cursor, args.receipt_file, args.expected_sha256, revoke=args.revoke)
        else:
            from .prompts import prepare_prompt
            result = prepare_prompt(store, args.capability_file, args.contract_file, args.output_file)
        print(json.dumps(redact({'ok': True, **result}), ensure_ascii=True))
    except (Fault, OSError, sqlite3.Error) as exc:
        code = exc.code if isinstance(exc, Fault) else 'local_error'
        message = str(exc) if isinstance(exc, Fault) else 'local operation failed; inspect paths and permissions'
        print(json.dumps(redact({'ok': False, 'error': {'code': code, 'message': message}}), ensure_ascii=True), file=sys.stderr)
        raise SystemExit(1) from exc


if __name__ == '__main__':
    main()
