"""Package the minimal verifier for independent distribution by a trusted administrator."""

import argparse
import hashlib
import zipfile
from pathlib import Path


def build(target):
    source = Path(__file__).resolve().parents[1] / "xova_scan/presence"
    rows = {"__main__.py": b"from trusted.release import main\nraise SystemExit(main())\n",
            "trusted/__init__.py": b"", "trusted/release.py": (source / "release.py").read_bytes(),
            "trusted/wire.py": (source / "wire.py").read_bytes()}
    with zipfile.ZipFile(target, "x") as archive:
        for name, raw in rows.items():
            archive.writestr(zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0)), raw)
    return hashlib.sha256(target.read_bytes()).hexdigest()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    print(build(parser.parse_args().output))
