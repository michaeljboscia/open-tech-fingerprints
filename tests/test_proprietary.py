"""Tests for proprietary.json structure."""

import json
from pathlib import Path


def test_proprietary_json_loads():
    """proprietary.json should be valid JSON."""
    fp = (
        Path(__file__).parent.parent
        / "src"
        / "techprint"
        / "fingerprints"
        / "proprietary.json"
    )
    data = json.loads(fp.read_text())
    assert isinstance(data, dict)


def test_proprietary_json_has_required_sections():
    """proprietary.json should have all detection sections."""
    fp = (
        Path(__file__).parent.parent
        / "src"
        / "techprint"
        / "fingerprints"
        / "proprietary.json"
    )
    data = json.loads(fp.read_text())
    assert "version" in data
    assert "localStorage" in data
    assert "css" in data
    assert "dom" in data
    assert "serviceWorker" in data
    assert "jsGlobals" in data


def test_proprietary_json_entry_format():
    """Each entry should have 'tech' and 'categories' keys."""
    fp = (
        Path(__file__).parent.parent
        / "src"
        / "techprint"
        / "fingerprints"
        / "proprietary.json"
    )
    data = json.loads(fp.read_text())
    for section in ["localStorage", "css", "dom", "serviceWorker", "jsGlobals"]:
        for key, entry in data[section].items():
            assert "tech" in entry, f"{section}.{key} missing tech"
            assert "categories" in entry, f"{section}.{key} missing categories"
            assert isinstance(entry["categories"], list)
