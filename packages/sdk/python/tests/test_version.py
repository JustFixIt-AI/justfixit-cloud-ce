"""The package version is stated in three places; they must agree."""

import re
from pathlib import Path

import justfixit
from justfixit import JustFixItClient


def _pyproject_version() -> str:
    text = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r'^version = "([^"]+)"$', text, re.MULTILINE)
    assert match, "pyproject.toml must declare a static version"
    return match.group(1)


def test_dunder_version_matches_pyproject():
    assert justfixit.__version__ == _pyproject_version()


def test_user_agent_carries_the_package_version():
    client = JustFixItClient(api_key="jfx_test_key", base_url="http://127.0.0.1:8080")
    assert client._default_headers()["User-Agent"] == f"justfixit-python/{justfixit.__version__}"
