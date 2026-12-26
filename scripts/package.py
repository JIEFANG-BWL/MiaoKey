"""Build a reproducible unpacked-extension archive using only Python 3.9+."""

import hashlib
import json
import re
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile, ZipInfo


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "extension"
DIST = ROOT / "dist"
REQUIRED = {
    "manifest.json", "popup.html", "popup.js", "popup.css", "background.js",
    "icons/16.png", "icons/32.png", "icons/48.png", "icons/128.png",
    "icons/brand.svg", "icons/dial.svg",
    "lib/totp.js", "lib/vault.js", "lib/qr.js", "lib/session.js", "lib/draft.js",
    "vendor/jsQR.js", "vendor/jsQR.LICENSE", "vendor/NOTICE.md",
}



def collect_files():
    names = set()
    for path in SOURCE.rglob("*"):
        name = path.relative_to(SOURCE).as_posix()
        if path.is_symlink() or path.resolve() != path:
            raise SystemExit(f"Unexpected linked path: {name}")
        if not path.is_dir():
            if not path.is_file():
                raise SystemExit(f"Unexpected file type: {name}")
            names.add(name)
    missing = REQUIRED - names
    extra = names - REQUIRED
    if missing or extra:
        raise SystemExit(f"Missing files: {sorted(missing)}\nUnexpected files: {sorted(extra)}")
    return {name: (SOURCE / name).read_bytes() for name in sorted(names)}


def build_archive(files):
    # Fixed metadata and stored entries avoid OS, timestamp and zlib differences.
    buffer = BytesIO()
    with ZipFile(buffer, "w") as archive:
        for name, data in files.items():
            entry = ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, data)
    with ZipFile(buffer) as archive:
        if archive.namelist() != list(files):
            raise SystemExit("Archive file list verification failed.")
        for name, data in files.items():
            if archive.read(name) != data:
                raise SystemExit(f"Archive content verification failed: {name}")
    return buffer.getvalue()


def main():
    files = collect_files()
    version = json.loads(files["manifest.json"]).get("version")
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]{1,5}(\.[0-9]{1,5}){0,3}", version):
        raise SystemExit("Invalid manifest version.")
    data = build_archive(files)
    DIST.mkdir(exist_ok=True)
    target = DIST / f"MiaoKey-{version}.zip"
    target.write_bytes(data)
    if target.read_bytes() != data:
        raise SystemExit("Written archive verification failed.")
    checksum = f"{hashlib.sha256(data).hexdigest()}  {target.name}"
    target.with_suffix(".zip.sha256").write_bytes((checksum + "\n").encode("ascii"))
    print(checksum)


if __name__ == "__main__":
    main()
