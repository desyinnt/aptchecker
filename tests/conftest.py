from __future__ import annotations

from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def wallet_path() -> Path:
    return FIXTURES / "Wallet.sol"


@pytest.fixture
def token_path() -> Path:
    return FIXTURES / "Token.sol"
