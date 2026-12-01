"""Load a fixed optional installation-scoped MCP write-tool identifier."""
import hashlib
import json
import os
import re
import stat

from .policy import Fault


TOOL_NAME = re.compile(r'gwmcp_([0-9a-f]{32})_write\Z')


def valid_write_tool(value):
    return isinstance(value, str) and TOOL_NAME.fullmatch(value) is not None


def load_installation_tool(store):
    """Return checked configuration and its raw digest; never generate identities."""
    def invalid():
        raise Fault('invalid_installation_tool', 'installation tool configuration is invalid or unsafe')

    def unique_pairs(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError('duplicate key')
            value[key] = item
        return value

    def invalid_constant(_):
        raise ValueError('invalid JSON constant')

    directory = None
    try:
        directory = os.open(store.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        info = os.fstat(directory)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            invalid()
        try:
            fd = os.open('installation-tool.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 4096):
                invalid()
            raw = stream.read(4097)
        if len(raw) > 4096:
            invalid()
        data = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_pairs, parse_constant=invalid_constant)
        if (not isinstance(data, dict) or set(data) != {'version', 'installation_id', 'canonical_tool'}
                or type(data['version']) is not int or data['version'] != 1
                or not isinstance(data['installation_id'], str)
                or re.fullmatch('[0-9a-f]{32}', data['installation_id']) is None
                or data['canonical_tool'] != 'gwmcp_' + data['installation_id'] + '_write'):
            invalid()
        return {'installation_id': data['installation_id'], 'canonical_tool': data['canonical_tool'],
                'sha256': hashlib.sha256(raw).hexdigest(), 'path': str(store.directory / 'installation-tool.json')}
    except (OSError, UnicodeError, ValueError, TypeError, KeyError):
        invalid()
    finally:
        if directory is not None:
            os.close(directory)
