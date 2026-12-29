#!/usr/bin/env python3
"""Validate the Linux server hardening control catalog."""

from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
REQUIRED = {"id", "title", "severity", "rationale", "implementation", "verify", "references"}
TOP_LEVEL = {"domain", "title", "guide", "controls"}
SEVERITIES = {"critical", "high", "medium", "low"}


class UniqueKeyLoader(yaml.SafeLoader):
    """Reject duplicate YAML keys instead of silently keeping the last value."""


def construct_mapping(loader, node, deep=False):
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise yaml.YAMLError(f"duplicate key: {key}")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, construct_mapping
)


def nonempty(value) -> bool:
    return isinstance(value, str) and bool(value.strip())


def validate(root: Path = ROOT) -> tuple[list[str], int]:
    errors: list[str] = []
    paths = sorted((root / "controls").glob("*.yaml"))
    if not paths:
        return ["no control files found in controls/"], 0

    seen: set[str] = set()
    domains: set[str] = set()
    titles: set[str] = set()
    count = 0

    for path in paths:
        name = path.relative_to(root).as_posix()
        try:
            doc = yaml.load(path.read_text(encoding="utf-8"), Loader=UniqueKeyLoader)
        except (OSError, yaml.YAMLError) as exc:
            errors.append(f"{name}: cannot load: {exc}")
            continue
        if not isinstance(doc, dict):
            errors.append(f"{name}: top level must be a mapping")
            continue
        if set(doc) != TOP_LEVEL:
            errors.append(f"{name}: expected top-level fields {sorted(TOP_LEVEL)}")

        domain = doc.get("domain")
        if not nonempty(domain):
            errors.append(f"{name}: domain must be a non-empty string")
        elif domain in domains:
            errors.append(f"{name}: duplicate domain {domain}")
        else:
            domains.add(domain)
        if not nonempty(doc.get("title")):
            errors.append(f"{name}: title must be a non-empty string")

        guide_text = ""
        guide = doc.get("guide")
        if not nonempty(guide) or not (root / guide).is_file():
            errors.append(f"{name}: guide does not exist: {guide}")
        else:
            guide_text = (root / guide).read_text(encoding="utf-8")

        controls = doc.get("controls")
        if not isinstance(controls, list) or not controls:
            errors.append(f"{name}: controls must be a non-empty list")
            continue

        covered = set(re.findall(r"\bLNX-\d{2}\b", guide_text))
        ranges = re.findall(r"\bLNX-(\d{2})\s+(?:through|to)\s+LNX-(\d{2})\b", guide_text)
        for start, end in ranges:
            covered.update(f"LNX-{n:02d}" for n in range(int(start), int(end) + 1))

        for control in controls:
            count += 1
            if not isinstance(control, dict):
                errors.append(f"{name}: control must be a mapping")
                continue
            cid = control.get("id")
            where = f"{name}: {cid}"
            expected = f"LNX-{count:02d}"
            if set(control) != REQUIRED:
                errors.append(
                    f"{where}: missing {sorted(REQUIRED - set(control))}, "
                    f"unknown {sorted(set(control) - REQUIRED)}"
                )
            if cid != expected:
                errors.append(f"{where}: expected sequential id {expected}")
            if isinstance(cid, str):
                if cid in seen:
                    errors.append(f"{where}: duplicate id")
                seen.add(cid)
                if guide_text and cid not in covered:
                    errors.append(f"{where}: not covered by {guide}")
            for field in ("title", "rationale", "implementation"):
                if not nonempty(control.get(field)):
                    errors.append(f"{where}: {field} must be a non-empty string")
            title = control.get("title")
            if isinstance(title, str):
                if title.casefold() in titles:
                    errors.append(f"{where}: duplicate title")
                titles.add(title.casefold())
            if control.get("severity") not in SEVERITIES:
                errors.append(f"{where}: invalid severity {control.get('severity')}")
            for field in ("verify", "references"):
                values = control.get(field)
                if not isinstance(values, list) or not values or not all(nonempty(v) for v in values):
                    errors.append(f"{where}: {field} must be a non-empty list of strings")
            refs = control.get("references")
            if isinstance(refs, list) and not any(
                isinstance(ref, str) and ref.startswith(("CIS ", "DISA ", "NIST ")) for ref in refs
            ):
                errors.append(f"{where}: needs a CIS, DISA, or NIST reference")

    sys.path.insert(0, str(root / "tools"))
    try:
        import lnxcheck
    finally:
        sys.path.pop(0)
    for rule, (cid, _) in lnxcheck.RULES.items():
        if cid and cid not in seen:
            errors.append(f"tools/lnxcheck.py: rule {rule} refers to unknown control {cid}")

    for path in sorted(root.rglob("*.md")):
        if any(part in {".git", ".venv"} for part in path.relative_to(root).parts):
            continue
        for cid in sorted(set(re.findall(r"\bLNX-\d{2}\b", path.read_text(encoding="utf-8")))):
            if cid not in seen:
                errors.append(f"{path.relative_to(root)}: unknown control {cid}")

    return errors, count


def main() -> int:
    errors, count = validate()
    for error in errors:
        print(error)
    if errors:
        print(f"Catalog validation failed with {len(errors)} error(s).")
        return 1
    print(f"Catalog validation passed: {count} controls.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
