# Contributing

Useful contributions include corrections for a specific distribution release, verification commands that work on a real server, and checker rules with tests.

## Controls

1. Add controls to the appropriate YAML file in `controls/`, keeping the IDs sequential across files.
2. Fill in every field: id, title, severity, rationale, implementation, verify, and references.
3. Make sure the guide named by that file covers the control. Update the README summary if counts change.
4. Use generic benchmark section names. Do not copy text from CIS Benchmarks or other restricted documents.

## Checker

Add a test and, where useful, a fixture for each new rule. The checker must remain offline and read-only and use only the Python standard library.

## Style

Write short, direct sentences for the administrator making the change. Do not use em dashes or en dashes. Use documentation addresses such as 192.0.2.0/24 and example domains. Do not commit real server configurations or credentials.

This repository does not accept attack tools or tools for scanning other hosts.

## Checks

~~~bash
python3 -m pip install -r requirements.txt
python3 scripts/validate_catalog.py
python3 scripts/check_dashes.py
python3 scripts/check_links.py
python3 -m pytest -q
~~~
