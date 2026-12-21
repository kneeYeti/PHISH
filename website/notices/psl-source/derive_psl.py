# SPDX-License-Identifier: MPL-2.0
"""Standalone source transform for the PSL portion of the distributed data."""
import json
from pathlib import Path
import sys
from zipfile import ZipFile, is_zipfile


def rules(path):
    if is_zipfile(path):
        with ZipFile(path) as archive:
            return [line[1:].decode("utf-8") for name in archive.namelist()
                    for line in archive.read(name).splitlines() if line[:1] in (b"\x00", b"\x01")]
    return [line.split("//", 1)[0].strip() for line in path.read_text(encoding="utf-8-sig").splitlines()]


def derive(path):
    groups = [set(), set(), set()]
    for rule in filter(None, rules(path)):
        group, plain = (2, rule[1:]) if rule.startswith("!") else (
            (1, rule[2:]) if rule.startswith("*.") else (0, rule))
        groups[group].add(plain.encode("idna").decode("ascii").lower())
    return [sorted(group) for group in groups]


if __name__ == "__main__":
    print(json.dumps(derive(Path(sys.argv[1])), separators=(",", ":")))
