"""Fail closed on unresolved findings except one reviewed, unused Pillow operation."""

import json
import sys
from pathlib import Path


def review(report, exit_code, root):
    packages = report["dependencies"]
    if exit_code not in (0, 1) or not packages or any(p.get("skip_reason") for p in packages):
        raise SystemExit("Dependency audit incomplete")
    findings = [(p, v) for p in packages for v in p["vulns"]]
    if bool(exit_code) != bool(findings):
        raise SystemExit("Inconsistent audit result")
    blocked = False
    for package, finding in findings:
        name, version = package["name"].lower(), package["version"]
        advisory = finding["id"]
        print(name, version, advisory, "fixes", finding["fix_versions"])
        # https://github.com/advisories/GHSA-rr9w-vmjp-9cg9
        # Re-review on an available fix, new version, or use of the affected API.
        if (name == "pillow" and version == "13.0.0" and advisory == "CVE-2026-137940"
                and finding["fix_versions"] == []
                and not any(b"ImageMath" in f.read_bytes() for f in root.rglob("*.py")
                            if f.resolve() != Path(__file__).resolve())):
            print("::warning::Pillow CVE-2026-137940 remains open. No affected operation in this source tree.")
        else:
            blocked = True
    if blocked:
        raise SystemExit("Review dependency vulnerabilities")


if __name__ == "__main__":
    review(json.loads(Path(sys.argv[1]).read_bytes()), int(sys.argv[2]), Path.cwd())
