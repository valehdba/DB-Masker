import sys

import pytest
from support import use_memory_keyring


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv("DBMASKER_HOME", str(tmp_path / "home"))
    monkeypatch.delenv("DBMASKER_TARGETS", raising=False)
    monkeypatch.delenv("DBMASKER_PASSPHRASE", raising=False)
    use_memory_keyring()
    loaded = sys.modules.get("dbmasker.gui.services.preferences")
    if loaded is not None:
        loaded._preferences = None  # it belongs to the home of the test before
