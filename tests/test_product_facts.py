"""The product text must match the code. Later tasks add to this file."""
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
PACKAGES = ["pyproject.toml", "setup.py", "python-agent/pyproject.toml"]


def read(p):
    return (ROOT / p).read_text(encoding="utf-8")


def test_status_is_beta_everywhere():
    for p in PACKAGES:
        assert "Development Status :: 4 - Beta" in read(p), p
        assert "Production/Stable" not in read(p), p


def test_links_use_the_real_repository():
    for p in PACKAGES + ["README.md"]:
        assert "anandnomura" not in read(p), p
        assert "onrender.com" not in read(p), p


def test_sdk_guide_uses_only_real_names():
    guide = read("docs/PYTHON_SDK_GUIDE.md")
    for gone in ["governed_action", "record_prompt", "session.execute", "result.allowed"]:
        assert gone not in guide, gone


def test_changelog_names_the_current_version():
    version = re.search(r'^version\s*=\s*"([^"]+)"', read("pyproject.toml"), re.M).group(1)
    assert "## " + version in read("CHANGELOG.md")
