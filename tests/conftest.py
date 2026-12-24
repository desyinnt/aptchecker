from __future__ import annotations

from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def _own_cache_folder(tmp_path_factory, monkeypatch):
    # the command line keeps static-analysis results in the user's cache folder: not from tests, please
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path_factory.mktemp("user-cache")))


@pytest.fixture
def wallet_path() -> Path:
    return FIXTURES / "Wallet.sol"


@pytest.fixture
def token_path() -> Path:
    return FIXTURES / "Token.sol"
