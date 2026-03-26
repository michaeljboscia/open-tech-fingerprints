"""Tests for techprint CLI."""

import subprocess
import sys


def test_cli_help_exits_zero():
    """techprint --help should exit 0."""
    result = subprocess.run(
        [sys.executable, "-m", "techprint.cli", "--help"],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0
    assert "techprint" in result.stdout.lower() or "detect" in result.stdout.lower()


def test_cli_version_flag():
    """techprint --version should print version info."""
    result = subprocess.run(
        [sys.executable, "-m", "techprint.cli", "--version"],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0
    assert "0.1.0" in result.stdout


def test_cli_no_url_shows_help():
    """techprint with no args should show help and exit non-zero."""
    result = subprocess.run(
        [sys.executable, "-m", "techprint.cli"],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 1
