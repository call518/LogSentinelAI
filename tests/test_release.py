"""Check that tag publication rejects incorrect or incomplete distributions."""

import importlib.util
import io
import tarfile
import zipfile
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location(
    "check_release", Path(__file__).parents[1] / "scripts" / "check_release.py"
)
assert SPEC is not None and SPEC.loader is not None
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)
PROJECT = "logsentinelai"


def write_distributions(directory: Path, version: str, name: str = PROJECT) -> None:
    metadata = f"Name: {name}\nVersion: {version}\n".encode()
    with zipfile.ZipFile(directory / "package.whl", "w") as archive:
        archive.writestr(f"{PROJECT}.dist-info/METADATA", metadata)
    with tarfile.open(directory / "package.tar.gz", "w:gz") as archive:
        member = tarfile.TarInfo(f"{PROJECT}/PKG-INFO")
        member.size = len(metadata)
        archive.addfile(member, io.BytesIO(metadata))


@pytest.mark.parametrize("tag", ["0.5.7", "v0.5.7", "0.5.7rc1", "v0.5.7a1"])
def test_matching_release(tag: str, tmp_path: Path) -> None:
    write_distributions(tmp_path, tag.removeprefix("v"))
    release.check_release(tag, tmp_path, PROJECT)


@pytest.mark.parametrize("tag", ["latest", "0.5", "0.5.7+dirty", "01.5.7", "0.5.7-rc1"])
def test_invalid_release_tag(tag: str, tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Use a tag"):
        release.check_release(tag, tmp_path, PROJECT)


@pytest.mark.parametrize("version,name", [("0.5.8", PROJECT), ("0.5.7", "other")])
def test_wrong_distribution(version: str, name: str, tmp_path: Path) -> None:
    write_distributions(tmp_path, version, name)
    with pytest.raises(ValueError, match=f"expected {PROJECT} 0.5.7"):
        release.check_release("0.5.7", tmp_path, PROJECT)


@pytest.mark.parametrize(
    ("name", "project"),
    [("LogSentinelAI", PROJECT), ("Example.Project_Name", "example-project-name")],
)
def test_name_is_compared_after_pep503_normalization(
    name: str, project: str, tmp_path: Path
) -> None:
    write_distributions(tmp_path, "0.5.7", name)
    release.check_release("0.5.7", tmp_path, project)


def test_project_name_comes_from_pyproject() -> None:
    assert release.project_name() == PROJECT


def test_sdist_version_must_also_match(tmp_path: Path) -> None:
    write_distributions(tmp_path, "0.5.8")
    with zipfile.ZipFile(tmp_path / "package.whl", "w") as archive:
        archive.writestr(
            f"{PROJECT}.dist-info/METADATA", f"Name: {PROJECT}\nVersion: 0.5.7\n"
        )
    with pytest.raises(ValueError, match="package.tar.gz"):
        release.check_release("0.5.7", tmp_path, PROJECT)


def test_incomplete_distributions(tmp_path: Path) -> None:
    write_distributions(tmp_path, "0.5.7")
    (tmp_path / "package.tar.gz").unlink()
    with pytest.raises(ValueError, match="exactly one"):
        release.check_release("0.5.7", tmp_path, PROJECT)
