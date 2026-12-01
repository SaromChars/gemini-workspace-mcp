"""Offline deployment boundary checks; full copied-runtime smoke is recorded separately."""
import zipfile
from pathlib import Path

import pytest

from gemini_workspace_mcp.deploy import checked_tree, deploy, unpack_wheel
from gemini_workspace_mcp.policy import Fault


@pytest.mark.parametrize('bad_path', ['../escape.py', '/absolute.py', 'other_package/code.py',
                                      'gemini_workspace_mcp/../../escape.py'])
def test_wheel_extraction_refuses_unexpected_paths_before_writing(tmp_path, bad_path):
    wheel = tmp_path / 'bad.whl'
    with zipfile.ZipFile(wheel, 'w') as archive:
        archive.writestr('gemini_workspace_mcp/__main__.py', 'safe')
        archive.writestr(bad_path, 'unsafe')
    destination = tmp_path / 'site'
    destination.mkdir()
    with pytest.raises(Fault):
        unpack_wheel(wheel, destination)
    assert list(destination.iterdir()) == []


def test_wheel_symbolic_link_refused(tmp_path):
    wheel = tmp_path / 'link.whl'
    item = zipfile.ZipInfo('gemini_workspace_mcp/link')
    item.external_attr = (0o120777 << 16)
    with zipfile.ZipFile(wheel, 'w') as archive:
        archive.writestr('gemini_workspace_mcp/__main__.py', 'safe')
        archive.writestr(item, '/outside')
    with pytest.raises(Fault):
        unpack_wheel(wheel, tmp_path / 'site')


def test_runtime_external_links_and_existing_destination_refused(tmp_path):
    source = tmp_path / 'source'
    source.mkdir()
    (tmp_path / 'outside').write_text('outside')
    (source / 'link').symlink_to(tmp_path / 'outside')
    with pytest.raises(Fault):
        checked_tree(source)
    with pytest.raises(Fault):
        deploy(source, tmp_path / 'missing.whl')
    assert (source / 'link').is_symlink()


def test_unpack_wheel_accepts_current_package_version(tmp_path):
    from gemini_workspace_mcp.deploy import _package_version
    ver = _package_version()
    wheel = tmp_path / f'gemini_workspace_mcp-{ver}-py3-none-any.whl'
    with zipfile.ZipFile(wheel, 'w') as archive:
        archive.writestr('gemini_workspace_mcp/__main__.py', 'def main():\n    pass\n')
        archive.writestr(f'gemini_workspace_mcp-{ver}.dist-info/METADATA', f'Name: gemini-workspace-mcp\nVersion: {ver}\n')
    destination = tmp_path / 'site'
    destination.mkdir()
    unpack_wheel(wheel, destination)
    assert (destination / 'gemini_workspace_mcp' / '__main__.py').is_file()
    assert (destination / f'gemini_workspace_mcp-{ver}.dist-info' / 'METADATA').is_file()
