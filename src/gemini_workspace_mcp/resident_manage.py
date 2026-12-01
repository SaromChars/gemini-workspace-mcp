"""Offline, no-overwrite LaunchAgent generation; never invokes launchctl."""
import hashlib
import json
import os
import plistlib
import re
import stat
import time
from pathlib import Path

from .capabilities import CredentialFile, reject_secret
from .installation_identity import validate_attestation
from .installation_tool import load_installation_tool
from .policy import Fault, now, timestamp
from .resident_config import absolute_path, _open_dir, _private_dir
from .store import Store


def generate_launchagent(state_dir, label, python, output, log_dir):
    """Write a private plist and two empty private logs, rolling back own files on failure."""
    descriptors = []
    created = []
    try:
        reject_secret([str(state_dir), label, str(python), str(output), str(log_dir)])
        if not isinstance(label, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', label):
            raise Fault('invalid_launchagent', 'invalid launchagent label or paths')
        state = absolute_path(str(state_dir))
        executable = absolute_path(str(python))
        destination = absolute_path(str(output))
        logs = absolute_path(str(log_dir))
        statefd = _open_dir(state); descriptors.append(statefd); _private_dir(statefd)
        logfd = _open_dir(logs); descriptors.append(logfd); _private_dir(logfd)
        outfd = _open_dir(destination.parent); descriptors.append(outfd); _private_dir(outfd)
        # A virtualenv's python may be a symlink to its installed interpreter.
        # The target must still be a non-writable executable owned by this user or root.
        info = executable.stat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.getuid())
                or stat.S_IMODE(info.st_mode) & 0o022 or not info.st_mode & 0o111):
            raise Fault('invalid_launchagent', 'invalid launchagent label or paths')
        stdout = logs / (label + '.stdout.log')
        stderr = logs / (label + '.stderr.log')
        if destination in (stdout, stderr):
            raise Fault('invalid_launchagent', 'invalid launchagent label or paths')
        payload = plistlib.dumps({'Label': label,
            'ProgramArguments': [str(executable), '-I', '-m', 'gemini_workspace_mcp', '--state-dir', str(state), 'daemon', 'run'],
            'RunAtLoad': True, 'KeepAlive': True, 'ThrottleInterval': 5, 'Umask': 0o077,
            'StandardOutPath': str(stdout), 'StandardErrorPath': str(stderr)}, fmt=plistlib.FMT_XML, sort_keys=True)
        for parent, name, content in ((logfd, stdout.name, b''), (logfd, stderr.name, b''), (outfd, destination.name, payload)):
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
            st = os.fstat(fd)
            created.append((parent, name, (st.st_dev, st.st_ino)))
            with os.fdopen(fd, 'wb') as f:
                os.fchmod(f.fileno(), 0o600)
                f.write(content)
                f.flush()
                os.fsync(f.fileno())
            os.fsync(parent)
        created.clear()
        return {'label': label, 'plist_path': str(destination), 'stdout_path': str(stdout), 'stderr_path': str(stderr)}
    except Fault:
        raise
    except (OSError, ValueError, TypeError, UnicodeError, OverflowError):
        raise Fault('invalid_launchagent', 'launchagent generation failed; inspect private paths and permissions') from None
    finally:
        for parent, name, identity in reversed(created):
            try:
                info = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if (info.st_dev, info.st_ino) == identity:
                    os.unlink(name, dir_fd=parent)
            except OSError:
                pass
        for fd in reversed(descriptors):
            os.close(fd)


def release_slot(state_dir, task_id, reason, confirm_native_stopped):
    """Operator-confirmed maintenance release of a revoked/expired stuck native slot."""
    if confirm_native_stopped is not True:
        raise Fault('confirmation_required', 'pass --confirm-native-stopped after verifying Gemini has stopped')
    if not isinstance(task_id, str) or not task_id.strip():
        raise Fault('invalid_input', 'task_id is required')
    if not isinstance(reason, str) or not 1 <= len(reason.strip()) <= 200:
        raise Fault('invalid_input', 'reason must be 1 to 200 non-empty characters')
    clean_reason = reason.strip()
    reject_secret([task_id, clean_reason])
    store = Store(state_dir)
    with store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        job = db.execute('SELECT * FROM host_jobs WHERE task_id=?', (task_id,)).fetchone()
        if job is None:
            raise Fault('unknown_task', 'task is not registered in host_jobs')
        task = db.execute('SELECT revoked FROM tasks WHERE task_id=?', (task_id,)).fetchone()
        if task is None:
            raise Fault('unknown_task', 'task is not registered in tasks')
        slot = db.execute('SELECT task_id FROM host_slot WHERE task_id=?', (task_id,)).fetchone()
        if slot is None:
            raise Fault('slot_not_held', 'the native execution slot is not held by this task')
        if job['operation'] is not None:
            raise Fault('operation_in_progress', 'cannot release slot while an operation is active')
        revoked = bool(task['revoked'])
        expired = timestamp(json.loads(job['config'])['expires_at']) <= timestamp(now())
        if not revoked and not expired:
            raise Fault('grant_still_active', 'revoke the task or wait for expiry before releasing the slot')
        db.execute('DELETE FROM host_slot WHERE task_id=?', (task_id,))
        db.execute('UPDATE tasks SET revoked=1 WHERE task_id=?', (task_id,))
        db.execute(
            "UPDATE host_jobs SET state='cancelled', owner=NULL, operation=NULL, "
            "cancel_requested=1, cleanup_pending=0, error_code='manual_slot_released', "
            "recovery_basis='operator_confirmed_native_stopped', updated_at=? WHERE task_id=?",
            (now(), task_id),
        )
    return {
        'task_id': task_id,
        'state': 'cancelled',
        'slot_held': False,
        'revoked': True,
        'expired': expired,
        'cleanup_pending': False,
        'error_code': 'manual_slot_released',
        'recovery_basis': 'operator_confirmed_native_stopped',
        'reason': clean_reason,
    }


def _file_guard(role, path):
    p = Path(path)
    if not p.exists():
        return {'role': role, 'path': str(p), 'state': 'absent', 'sha256': None}
    digest = hashlib.sha256(p.read_bytes()).hexdigest()
    return {'role': role, 'path': str(p), 'state': 'present', 'sha256': digest}


def refresh_attestation(state_dir, policy_file):
    """Refresh a v2 long-lived installation baseline from the existing policy/attestation and current runtime."""
    state = absolute_path(str(state_dir))
    pol_path = absolute_path(str(policy_file))
    store = Store(state)
    installation = load_installation_tool(store)
    if installation is None:
        raise Fault('installation_tool_missing', 'installation-tool.json is missing')
    policy_data = json.loads(pol_path.read_text(encoding='utf-8'))
    old_att_path = policy_data.get('native_approval_attestation')
    if not old_att_path:
        raise Fault('approval_attestation_required', 'policy must already reference an observed attestation')
    old_att = json.loads(Path(old_att_path).read_text(encoding='utf-8'))
    observed_label = old_att.get('observed_label')
    app_version = old_att.get('app_version', '1.150.3.1601')
    pkg_dir = Path(__file__).resolve().parent
    guards = [_file_guard('worker_config', installation['path'])]
    for py_file in sorted(pkg_dir.glob('*.py')):
        guards.append(_file_guard('worker_module', py_file))
    for g in old_att.get('guards', []):
        if g.get('role') in ('native_registry', 'native_registry_wal', 'import_config'):
            guards.append(_file_guard(g['role'], g['path']))
    record = {
        'version': 2,
        'provenance_basis': 'randomized_installation_tool',
        'server_observed': False,
        'catalog_complete': False,
        'installation_id': installation['installation_id'],
        'canonical_tool': installation['canonical_tool'],
        'observed_label': observed_label,
        'app_pid': None,
        'app_version': app_version,
        'issued_at_unix': time.time(),
        'expires_at_unix': None,
        'guards': guards,
    }
    private_dir = Path(policy_data['private_dir'])
    new_att_path = private_dir / f"native-attestation-v2-{int(time.time())}.json"
    writer = CredentialFile(new_att_path)
    try:
        writer.write(record)
    finally:
        writer.close()
    new_sha = hashlib.sha256(new_att_path.read_bytes()).hexdigest()
    validate_attestation(str(new_att_path), new_sha, store)
    policy_data['native_approval_attestation'] = str(new_att_path)
    policy_data['native_approval_attestation_sha256'] = new_sha
    tmp_pol = pol_path.with_name(pol_path.name + '.tmp')
    pol_writer = CredentialFile(tmp_pol)
    try:
        pol_writer.write(policy_data)
    finally:
        pol_writer.close()
    os.replace(tmp_pol, pol_path)
    os.chmod(pol_path, 0o600)
    return {
        'attestation_path': str(new_att_path),
        'attestation_sha256': new_sha,
        'version': 2,
        'guard_count': len(guards),
        'canonical_tool': installation['canonical_tool'],
    }
