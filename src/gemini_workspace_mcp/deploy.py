"""Offline host installation from the current tested portable Python environment."""
import asyncio
import hashlib
import importlib.metadata
import json
import os
import shutil
import sys
import sysconfig
import zipfile
from datetime import timedelta
from pathlib import Path, PurePosixPath

from .capabilities import reject_secret, redact
from .cli import PrivateParser
from .policy import Fault


def _package_version() -> str:
    try:
        return importlib.metadata.version('gemini-workspace-mcp')
    except importlib.metadata.PackageNotFoundError:
        return '0.8.1'


def checked_tree(source):
    source = source.resolve(strict=True)
    for path in source.rglob('*'):
        if path.is_symlink() and not path.resolve(strict=True).is_relative_to(source):
            raise Fault('external_runtime_link', 'source tree contains a symlink outside its boundary')


def unpack_wheel(wheel, destination):
    with zipfile.ZipFile(wheel) as archive:
        entries = archive.infolist()
        if sum(item.file_size for item in entries) > 16 * 1024 * 1024:
            raise Fault('invalid_wheel', 'service wheel exceeds the installation size limit')
        pkg_version = _package_version()
        allowed = ('gemini_workspace_mcp', f'gemini_workspace_mcp-{pkg_version}.dist-info')
        for item in entries:
            path = PurePosixPath(item.filename)
            mode = (item.external_attr >> 16) & 0o170000
            if path.is_absolute() or '..' in path.parts or not path.parts or path.parts[0] not in allowed or mode == 0o120000:
                raise Fault('invalid_wheel', 'wheel contains unsupported paths or links')
        if 'gemini_workspace_mcp/__main__.py' not in archive.namelist():
            raise Fault('invalid_wheel', 'wheel is not this service package')
        archive.extractall(destination)


async def verify_install(interpreter, control, log_file):
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
    parameters = StdioServerParameters(command=str(interpreter), args=[
        '-I', '-m', 'gemini_workspace_mcp', '--state-dir', str(control), 'serve'])
    with log_file.open('w', encoding='utf-8') as errors:
        async with stdio_client(parameters, errlog=errors) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=15)) as client:
                initialized = await client.initialize()
                tools = await client.list_tools()
                names = sorted(tool.name for tool in tools.tools)
                if names != sorted(['task_info', 'workspace_list', 'workspace_search', 'workspace_read',
                                    'workspace_write', 'task_stage_file', 'task_report', 'task_events', 'task_wait']):
                    raise Fault('deployment_probe_failed', 'installed runtime tool discovery is incomplete')
                return {'protocol_version': initialized.protocolVersion, 'tool_count': len(names)}


def deploy(base, wheel):
    import subprocess
    raw = Path(base)
    wheel = Path(wheel)
    reject_secret([str(raw), str(wheel)])
    if not raw.is_absolute() or not wheel.is_absolute() or raw.exists() or raw.is_symlink():
        raise Fault('invalid_destination', 'use a new absolute installation directory and an absolute service wheel')
    base = raw.parent.resolve(strict=True) / raw.name
    python_source = Path(sys.base_prefix).resolve(strict=True)
    site_source = Path(sysconfig.get_path('purelib')).resolve(strict=True)
    python_name = f'python{sys.version_info.major}.{sys.version_info.minor}'
    if (sys.prefix == sys.base_prefix or sysconfig.get_config_var('PYTHONFRAMEWORK')
            or not (python_source / 'bin' / python_name).is_file()
            or not (python_source / 'lib' / python_name / 'os.py').is_file()):
        raise Fault('unsupported_runtime', 'run deployment from the tested portable Python virtual environment')
    if importlib.metadata.version('mcp') != '1.26.0':
        raise Fault('unsupported_runtime', 'deployment requires the locked mcp 1.26.0 dependency')
    for source in (python_source, site_source):
        if base == source or base in source.parents or source in base.parents:
            raise Fault('invalid_destination', 'installation must be separate from source runtimes')
    if not wheel.is_file() or wheel.is_symlink():
        raise Fault('invalid_wheel', 'provide a regular service wheel')
    checked_tree(python_source)
    base.mkdir(mode=0o700)
    runtime = base / 'runtime'
    runtime.mkdir(mode=0o700)
    control, workspaces = base / 'control', base / 'workspaces'
    control.mkdir(mode=0o700)
    workspaces.mkdir(mode=0o700)
    try:
        shutil.copytree(python_source, runtime / 'python', symlinks=False,
                        ignore=shutil.ignore_patterns('__pycache__'))
        copied_python = runtime / 'python' / 'bin' / python_name
        environment = runtime / 'env'
        created = subprocess.run([str(copied_python), '-I', '-m', 'venv', '--without-pip', str(environment)],
                                 capture_output=True, timeout=60)
        if created.returncode:
            raise Fault('deployment_failed', 'copied interpreter could not create its virtual environment')
        site_target = environment / 'lib' / python_name / 'site-packages'
        copied = 0
        for item in site_source.iterdir():
            if item.name.startswith(('gemini_workspace_mcp', '__editable__')) or item.name.endswith('.pth') or item.name == '__pycache__':
                continue
            target = site_target / item.name
            if item.is_symlink():
                raise Fault('external_runtime_link', 'dependency source has an unsupported top-level symlink')
            if item.is_dir():
                checked_tree(item)
                shutil.copytree(item, target, symlinks=False, ignore=shutil.ignore_patterns('__pycache__'))
            else:
                shutil.copy2(item, target)
            copied += 1
        unpack_wheel(wheel, site_target)
        interpreter = environment / 'bin' / 'python'
        checked = asyncio.run(verify_install(interpreter, control, runtime / 'installation-stderr.log'))
        result = {'status': 'installed', 'base': str(base), 'runtime': str(runtime), 'control': str(control),
                  'workspaces': str(workspaces), 'version': _package_version(), 'dependency_entries_copied': copied,
                  'wheel_sha256': hashlib.sha256(wheel.read_bytes()).hexdigest(),
                  'gemini_command': [str(interpreter), '-I', '-m', 'gemini_workspace_mcp', '--state-dir', str(control), 'serve'],
                  'native_configuration_changed': False, 'grants_issued': 0, **checked}
        manifest = base / 'installation.json'
        fd = os.open(manifest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as stream:
            json.dump(result, stream, indent=2)
            stream.write('\n')
        return result
    except Exception:
        # Retain only this newly created tree for diagnosis; never remove an
        # existing installation or rewrite the caller's connected folders.
        (base / 'installation-failed.txt').write_text('Installation incomplete. No native configuration was changed.\n')
        raise


def main():
    parser = PrivateParser(description='Install a new isolated runtime offline; does not configure Gemini')
    parser.add_argument('--base', required=True)
    parser.add_argument('--wheel', required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(redact({'ok': True, **deploy(args.base, args.wheel)})))
    except Exception as exc:
        code = exc.code if isinstance(exc, Fault) else 'deployment_failed'
        message = str(exc) if isinstance(exc, Fault) else 'offline deployment failed; no native configuration was changed'
        print(json.dumps(redact({'ok': False, 'error': {'code': code, 'message': message}})), file=sys.stderr)
        raise SystemExit(1) from exc


if __name__ == '__main__':
    main()
