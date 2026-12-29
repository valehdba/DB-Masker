"""Secrets in the operating system's credential store, never in plain files."""

from __future__ import annotations

import secrets

from dbmasker.errors import PolicyError

SERVICE = "DB Masker"
_UNSAFE = ("keyring.backends.fail", "keyring.backends.null", "keyrings.alt")
_checked: dict[int, bool] = {}

UNAVAILABLE = ("no secure credential store is available for the masking key. Set a passphrase "
               "(DBMASKER_PASSPHRASE, or the Passphrase field) and keep it: it is needed to resume")


def _backend():
    import keyring

    return keyring.get_keyring()


def available() -> bool:
    """A store that really keeps a value. Backends that write plain text do not count."""
    try:
        backend = _backend()
        if id(backend) not in _checked:
            name, value = f"probe-{secrets.token_hex(4)}", secrets.token_hex(8)
            usable = not type(backend).__module__.startswith(_UNSAFE)
            if usable:
                backend.set_password(SERVICE, name, value)
                usable = backend.get_password(SERVICE, name) == value
                backend.delete_password(SERVICE, name)
            _checked[id(backend)] = usable
        return _checked[id(backend)]
    except Exception:  # each platform's backend has its own errors: all mean "not usable"
        return False


def put(name: str, value: str) -> None:
    if not available():
        raise PolicyError(UNAVAILABLE)
    try:
        _backend().set_password(SERVICE, name, value)
        stored = _backend().get_password(SERVICE, name)
    except Exception as exc:
        raise PolicyError(f"the credential store refused the masking key ({type(exc).__name__})") from None
    if stored != value:
        raise PolicyError("the credential store did not return the key that was saved")


def get(name: str) -> str | None:
    try:
        return _backend().get_password(SERVICE, name)
    except Exception:
        return None


def delete(name: str) -> None:
    try:
        _backend().delete_password(SERVICE, name)
    except Exception:  # already gone, or the store is locked: nothing depends on it any more
        return


def get_or_create(name: str) -> str | None:
    if not available():
        return None
    value = get(name)
    if value is None:
        value = secrets.token_hex(32)
        put(name, value)
    return value
