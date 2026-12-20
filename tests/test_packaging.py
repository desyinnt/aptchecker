import re
from pathlib import Path

import aptchecker

ROOT = Path(__file__).parents[1]


def test_version_matches_pyproject():
    pyproject = (ROOT / "pyproject.toml").read_text()
    version = re.search(r'^version = "([^"]+)"', pyproject, re.M).group(1)
    assert aptchecker.__version__ == version


def test_changelog_has_the_current_version():
    assert f"## {aptchecker.__version__}" in (ROOT / "CHANGELOG.md").read_text()
