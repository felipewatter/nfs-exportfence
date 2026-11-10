"""Deterministic bundle from git-tracked files; refuse symlink or unknown version."""
from __future__ import annotations
import argparse
import hashlib
from pathlib import Path
import re
import subprocess
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[1]
MAX_FILE_SIZE = 3_000_000


def build(tag: str) -> tuple[Path, str]:
    if not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        raise ValueError("tag must be vMAJOR.MINOR.PATCH")
    version = (ROOT / "src" / "exportfence" / "__init__.py").read_text()
    if f'__version__ = "{tag[1:]}"' not in version:
        raise ValueError("Git tag does not match package __version__")
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    if meta["project"]["version"] != tag[1:]:
        raise ValueError("Git tag does not match pyproject.toml version")
    files = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True).stdout
    relative = sorted(Path(x.decode("utf-8")) for x in files.split(b"\0") if x)
    if not relative: raise ValueError("repository is not staged or has no tracked files")
    output = ROOT / "dist"
    output.mkdir(exist_ok=True)
    archive = output / f"nfs-exportfence-{tag}.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for path in relative:
            full = ROOT / path
            if path.is_absolute() or ".." in path.parts or full.is_symlink() or not full.is_file():
                raise ValueError(f"unsafe tracked file: {path}")
            if full.stat().st_size > MAX_FILE_SIZE:
                raise ValueError(f"tracked file too large: {path}")
            data = full.read_bytes()
            item = zipfile.ZipInfo(f"nfs-exportfence/{path.as_posix()}", date_time=(2026, 1, 1, 0, 0, 0))
            item.compress_type = zipfile.ZIP_DEFLATED
            item.external_attr = 0o100644 << 16
            z.writestr(item, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    sha = hashlib.sha256(archive.read_bytes()).hexdigest()
    (output / "SHA256SUMS.txt").write_text(f"{sha}  {archive.name}\n", encoding="utf-8")
    return archive, sha


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("--version", default="v1.0.0")
    args = cli.parse_args()
    bundle, digest = build(args.version)
    print(f"{bundle.name} SHA256={digest}")
