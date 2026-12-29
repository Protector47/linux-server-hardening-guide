#!/usr/bin/env python3
"""Check local Markdown and HTML links and heading anchors. Does not use the network."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent
SKIP = {".git", ".venv", "__pycache__", ".pytest_cache", "node_modules"}
INLINE = re.compile(r"!?\[([^\]]*)\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
REFERENCE = re.compile(r"^\s*\[[^\]]+\]:\s*(\S+)", re.M)
HTML = re.compile(r"""<(?:img|a)\b[^>]*?\b(?:src|href)=["']([^"']+)["']""", re.I)
BT = chr(96)


def without_fences(text: str) -> str:
    lines = []
    fence = None
    for line in text.splitlines():
        stripped = line.lstrip()
        marker = next((m for m in ("~~~", BT * 3) if stripped.startswith(m)), None)
        if marker:
            if fence is None:
                fence = marker
            elif fence == marker:
                fence = None
            continue
        if fence is None:
            lines.append(line)
    return "\n".join(lines)


def anchors(text: str) -> set[str]:
    result: set[str] = set()
    counts: dict[str, int] = {}
    for line in without_fences(text).splitlines():
        match = re.match(r"^#{1,6}\s+(.+?)\s*#*\s*$", line)
        if not match:
            continue
        heading = re.sub(r"<[^>]+>", "", match.group(1)).strip().lower()
        heading = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", heading)
        slug = re.sub(r"[^\w\- ]", "", heading).replace(" ", "-")
        count = counts.get(slug, 0)
        counts[slug] = count + 1
        result.add(slug if count == 0 else f"{slug}-{count}")
    return result


def check(root: Path = ROOT) -> list[str]:
    errors = []
    resolved_root = root.resolve()
    for path in sorted(root.rglob("*.md")):
        rel = path.relative_to(root)
        if any(part in SKIP for part in rel.parts):
            continue
        text = without_fences(path.read_text(encoding="utf-8"))
        # Keep link text that contains inline code, but remove other code spans.
        links = [m.group(2) for m in INLINE.finditer(text)]
        links += REFERENCE.findall(text) + HTML.findall(text)
        for link in links:
            if re.match(r"^https?://", link):
                if not re.match(r"^https?://[^/\s]+\.[^/\s]+", link):
                    errors.append(f"{rel}: malformed URL: {link}")
                continue
            if link.startswith("mailto:"):
                continue
            if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", link):
                errors.append(f"{rel}: unsupported link: {link}")
                continue
            target, _, fragment = link.partition("#")
            target = unquote(target)
            if target.startswith("/"):
                dest = root / target.lstrip("/")
            else:
                dest = path.parent / target if target else path
            resolved = dest.resolve()
            if not resolved.is_relative_to(resolved_root):
                errors.append(f"{rel}: link leaves the repository: {link}")
                continue
            if not resolved.exists():
                errors.append(f"{rel}: missing target: {link}")
                continue
            if fragment and resolved.is_file() and resolved.suffix == ".md":
                if unquote(fragment) not in anchors(resolved.read_text(encoding="utf-8")):
                    errors.append(f"{rel}: missing anchor: {link}")
    return errors


def main() -> int:
    errors = check()
    for error in errors:
        print(error)
    if errors:
        print(f"Link check failed with {len(errors)} error(s).")
        return 1
    print("Link check passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
