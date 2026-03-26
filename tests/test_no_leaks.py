"""Leak detection — ensure no internal infrastructure references in public package."""

import re
from pathlib import Path

BANNED_TERMS = [
    r"supabase",
    r"wanderer",
    r"pain.sensor",
    r"gtm.machine",
    r"dunnlumber",
    r"wojvoruh",
    r"192\.168",
    r"page_profiler",
    r"journey.sensor",
    r"search.breaker",
    r"correlation.engine",
    r"narrative.generator",
    r"binary.anvil",
]

BANNED_PATTERN = re.compile("|".join(BANNED_TERMS), re.IGNORECASE)


def test_no_banned_terms_in_python_files():
    """No .py file in the package should contain internal infrastructure references."""
    src_dir = Path(__file__).parent.parent / "src" / "techprint"
    violations = []

    for py_file in src_dir.rglob("*.py"):
        content = py_file.read_text()
        for i, line in enumerate(content.splitlines(), 1):
            match = BANNED_PATTERN.search(line)
            if match:
                violations.append(
                    f'{py_file.name}:{i}: "{match.group()}" in: {line.strip()[:100]}'
                )

    assert not violations, "Internal references found:\n" + "\n".join(violations)


def test_no_banned_terms_in_proprietary_json():
    """proprietary.json should not contain internal references."""
    src_dir = Path(__file__).parent.parent / "src" / "techprint"
    violations = []

    prop_file = src_dir / "fingerprints" / "proprietary.json"
    if prop_file.exists():
        content = prop_file.read_text()
        for i, line in enumerate(content.splitlines(), 1):
            match = BANNED_PATTERN.search(line)
            if match:
                violations.append(f'proprietary.json:{i}: "{match.group()}"')

    assert not violations, "Internal references found:\n" + "\n".join(violations)
