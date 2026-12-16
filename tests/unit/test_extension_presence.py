from pathlib import Path

import pytest

from miniguard.management.browser_extension import prepare_extension


def test_packaged_extension_is_stable_and_not_overwritten(tmp_path):
    directory = prepare_extension(tmp_path, prefer_source=False)
    assert (directory / 'manifest.json').is_file()
    assert prepare_extension(tmp_path, prefer_source=False) == directory
    (directory / 'background.js').write_text('modified', encoding='utf-8')
    with pytest.raises(ValueError):
        prepare_extension(tmp_path, prefer_source=False)
    source = Path(__file__).resolve().parents[2] / 'extensions/browser-sidebar'
    packaged = Path(__file__).resolve().parents[2] / 'src/miniguard/management/browser_sidebar'
    source_files = {path.relative_to(source) for path in source.rglob('*') if path.is_file()}
    packaged_files = {path.relative_to(packaged) for path in packaged.rglob('*') if path.is_file()}
    assert source_files == packaged_files
    assert Path('i18n.js') in source_files
    for name in source_files:
        assert (source / name).read_bytes() == (packaged / name).read_bytes()
        if name != Path('background.js'):  # Deliberately modified above.
            assert (directory / name).read_bytes() == (source / name).read_bytes()


def test_packaged_catalog_is_verified_on_reuse(tmp_path):
    directory = prepare_extension(tmp_path, prefer_source=False)
    (directory / 'i18n.js').write_text('modified', encoding='utf-8')
    with pytest.raises(ValueError, match='modified'):
        prepare_extension(tmp_path, prefer_source=False)


def test_packaged_catalog_participates_in_content_hash(tmp_path, monkeypatch):
    import miniguard.management.browser_extension as extension_module

    original = extension_module.files
    directory = prepare_extension(tmp_path, prefer_source=False)
    bundle = tmp_path / 'bundle'
    bundle.mkdir()
    packaged = original('miniguard.management').joinpath('browser_sidebar')
    for name in ('manifest.json', 'background.js', 'content.js', 'sidepanel.html', 'sidepanel.js', 'i18n.js'):
        (bundle / name).write_bytes(packaged.joinpath(name).read_bytes())
    (bundle / 'i18n.js').write_bytes((bundle / 'i18n.js').read_bytes() + b'\n// catalog revision\n')

    class Package:
        def joinpath(self, name):
            assert name == 'browser_sidebar'
            return bundle

    monkeypatch.setattr(extension_module, 'files', lambda _: Package())
    assert prepare_extension(tmp_path, prefer_source=False) != directory


def test_source_checkout_uses_project_extension(tmp_path):
    source = Path(__file__).resolve().parents[2] / 'extensions/browser-sidebar'
    assert prepare_extension(tmp_path) == source.resolve()
    assert not (tmp_path / 'extensions').exists()
