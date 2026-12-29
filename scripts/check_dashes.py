#!/usr/bin/env python3
"""Fail if any text file in the repo contains an em dash or en dash.

Prints file:line:column for every hit. Exit code 1 if any are found.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BANNED = {"\u2014": "em dash", "\u2013": "en dash"}
SKIP_DIRS = {".git", ".venv", "node_modules", "__pycache__", ".pytest_cache"}


def find_dashes(root: Path) -> list[str]:
    hits = []
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts) or not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            for col, char in enumerate(line, start=1):
                if char in BANNED:
                    hits.append(f"{path.relative_to(root).as_posix()}:{lineno}:{col}: {BANNED[char]}")
    return hits


def main() -> int:
    hits = find_dashes(ROOT)
    for hit in hits:
        print(hit)
    if hits:
        print("Found em or en dashes. Use commas, periods, colons, or parentheses.")
        return 1
    print("Dash check passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
