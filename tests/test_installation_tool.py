"""Installation tool configuration and actual worker stdio behavior."""
import hashlib
import json
import os

import pytest

from gemini_workspace_mcp.installation_tool import load_installation_tool
from gemini_workspace_mcp.policy import Fault
from gemini_workspace_mcp.prompts import prepare_prompt
from .test_persistent import GrantFixture, no_secret
from .test_persistent_stdio import stable_session, checked, auth

INSTALLATION_ID = '1234567890abcdef' * 2
ALIAS = 'gwmcp_' + INSTALLATION_ID + '_write'


@pytest.fixture
def grants(tmp_path):
    return GrantFixture(tmp_path)


def install(grants, raw=None):
    path = grants.store.directory / 'installation-tool.json'
    if raw is None:
        raw = json.dumps({'version': 1, 'installation_id': INSTALLATION_ID, 'canonical_tool': ALIAS}).encode()
    path.write_bytes(raw)
    path.chmod(0o600)
    return path


def test_missing_and_valid_config_identity(grants):
    assert load_installation_tool(grants.store) is None
    path = install(grants)
    value = load_installation_tool(grants.store)
    assert value == {'installation_id': INSTALLATION_ID, 'canonical_tool': ALIAS,
                     'sha256': hashlib.sha256(path.read_bytes()).hexdigest(), 'path': str(path)}


@pytest.mark.parametrize('raw', [
    b'{}', b'null', b'[]', b'\xff', b'x' * 4097,
    b'{"version":1,"version":1,"installation_id":"1234567890abcdef1234567890abcdef","canonical_tool":"gwmcp_1234567890abcdef1234567890abcdef_write"}',
    json.dumps({'version': True, 'installation_id': INSTALLATION_ID, 'canonical_tool': ALIAS}).encode(),
    json.dumps({'version': 1, 'installation_id': INSTALLATION_ID.upper(), 'canonical_tool': ALIAS}).encode(),
    json.dumps({'version': 1, 'installation_id': INSTALLATION_ID, 'canonical_tool': 'workspace_write'}).encode(),
    json.dumps({'version': 1, 'installation_id': INSTALLATION_ID, 'canonical_tool': ALIAS, 'extra': 1}).encode(),
])
def test_invalid_config_rejected(grants, raw):
    install(grants, raw)
    with pytest.raises(Fault): load_installation_tool(grants.store)


@pytest.mark.parametrize('unsafe', ['public', 'symlink', 'hardlink', 'fifo', 'directory', 'directory_mode'])
def test_unsafe_config_rejected(grants, unsafe):
    path = grants.store.directory / 'installation-tool.json'
    if unsafe == 'directory_mode':
        install(grants)
        grants.store.directory.chmod(0o750)
    elif unsafe == 'symlink':
        target = grants.base / 'target'; target.write_text('{}'); path.symlink_to(target)
    elif unsafe == 'fifo':
        os.mkfifo(path, 0o600)
    elif unsafe == 'directory':
        path.mkdir()
    else:
        install(grants)
        if unsafe == 'public': path.chmod(0o644)
        else: os.link(path, grants.base / 'hardlink')
    try:
        with pytest.raises(Fault): load_installation_tool(grants.store)
    finally:
        grants.store.directory.chmod(0o700)


async def test_real_stdio_alias_schema_grant_and_restart(grants):
    grants.grant('grant-a')
    grants.grant('grant-b', mode='read_only')
    async with stable_session(grants) as (session, _):
        names = {t.name for t in (await session.list_tools()).tools}
        assert len(names) == 9 and ALIAS not in names
    install(grants)
    for phase in range(2):
        async with stable_session(grants) as (session, _):
            tools = {t.name: t for t in (await session.list_tools()).tools}
            assert len(tools) == 10 and ALIAS in tools
            assert tools[ALIAS].inputSchema == tools['workspace_write'].inputSchema
            assert tools[ALIAS].annotations == tools['workspace_write'].annotations
            if phase == 0:
                checked(await session.call_tool(ALIAS, {**auth(grants), 'root': 'work',
                                                        'path': 'alias-created.txt', 'content': 'created'}), grants)
                assert (grants.roots['grant-a'] / 'alias-created.txt').read_text() == 'created'
                checked(await session.call_tool(ALIAS, {'task_id': 'grant-a', 'capability': 'invalid',
                                                        'root': 'work', 'path': 'bad.txt', 'content': 'x'}), grants, error=True)
                checked(await session.call_tool(ALIAS, {**auth(grants, 'grant-b'), 'root': 'work',
                                                        'path': 'readonly.txt', 'content': 'x'}), grants, error=True)
                checked(await session.call_tool(ALIAS, {'task_id': 'grant-b', 'capability': grants.tokens['grant-a'],
                                                        'root': 'work', 'path': 'cross.txt', 'content': 'x'}), grants, error=True)
                assert not (grants.roots['grant-b'] / 'readonly.txt').exists()
                assert not (grants.roots['grant-b'] / 'cross.txt').exists()
                grants.store.revoke('grant-a')
            else:
                checked(await session.call_tool(ALIAS, {**auth(grants), 'root': 'work',
                                                        'path': 'revoked.txt', 'content': 'x'}), grants, error=True)
                assert not (grants.roots['grant-a'] / 'revoked.txt').exists()


def test_prompt_alias_and_legacy_default(grants):
    grants.grant('grant-a')
    contract = grants.private / 'contract'; contract.write_text('Use only the requested generated data.'); contract.chmod(0o600)
    for name, write_tool, expected, forbidden in [('alias-prompt', ALIAS, ALIAS, 'workspace_write('),
                                                    ('old-prompt', None, 'workspace_write', ALIAS)]:
        output = grants.private / name
        result = prepare_prompt(grants.store, grants.files['grant-a'], contract, output, write_tool=write_tool)
        payload = output.read_text()
        assert expected + '(' in payload and forbidden not in payload
        no_secret(result, grants.tokens.values())
    with pytest.raises(Fault):
        prepare_prompt(grants.store, grants.files['grant-a'], contract, grants.private / 'bad', write_tool='workspace_write')


def test_invalid_present_configuration_refuses_server_start(grants):
    from gemini_workspace_mcp.persistent import create_persistent_server
    install(grants, b'{}')
    with pytest.raises(Fault):
        create_persistent_server(grants.store)
