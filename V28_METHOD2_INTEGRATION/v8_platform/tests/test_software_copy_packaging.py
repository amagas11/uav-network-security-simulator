"""A portable delivery includes design docs but excludes local environments."""

from zipfile import ZipFile

from tools.package_person_a_final import ARCHIVE_ROOT, build_portable_archive


def make_bundle(tmp_path):
    bundle = tmp_path / "bundle"
    for relative in ("v8_platform/swarm_sim/__init__.py", "person_a_crypto/upstream/crypto/__init__.py"):
        path = bundle / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("", encoding="utf-8")
    return bundle


def test_copy_protection_design_uses_ascii_archive_name_without_changing_contents(tmp_path):
    bundle = make_bundle(tmp_path)
    design = bundle / "v8_platform/docs/软件防复制功能详细设计方案.md"
    design.parent.mkdir(parents=True)
    design.write_text("Software licensing simulation design", encoding="utf-8")
    archive_path = tmp_path / "portable.zip"
    build_portable_archive(bundle, archive_path)
    with ZipFile(archive_path) as archive:
        target = f"{ARCHIVE_ROOT}/v8_platform/docs/software_copy_protection_design.md"
        assert archive.read(target) == design.read_bytes()
        assert all(name.isascii() for name in archive.namelist())


def test_local_virtual_environment_never_enters_delivery_archive(tmp_path):
    bundle = make_bundle(tmp_path)
    local_file = bundle / "v8_platform/.venv/local-only.txt"
    local_file.parent.mkdir(parents=True)
    local_file.write_text("local environment data", encoding="utf-8")
    archive_path = tmp_path / "portable.zip"
    build_portable_archive(bundle, archive_path)
    with ZipFile(archive_path) as archive:
        assert not any(".venv" in name.split("/") for name in archive.namelist())
