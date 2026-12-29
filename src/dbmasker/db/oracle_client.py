"""Oracle Instant Client: needed for servers older than 12.1, which the built-in driver cannot reach."""

from __future__ import annotations

import os
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import oracledb

from dbmasker.errors import InputError, safe_error

ENV_VAR = "DBMASKER_ORACLE_CLIENT"
_LIBRARY = {"win32": "oci.dll", "darwin": "libclntsh.dylib"}.get(sys.platform, "libclntsh.so")
_lock = threading.Lock()

HELP = (
    "This server is older than Oracle 12.1 and needs Oracle Instant Client (64-bit, 'Basic' package):\n"
    "  Oracle 11.2: Instant Client 19\n"
    "  Oracle 9.2 or 10g: Instant Client 11.2\n"
    "Download it from oracle.com, unzip it into a folder named 'instantclient...' next to the "
    "application, or choose its folder in 'Client directory' (--oracle-client-dir), then restart."
)


def _candidates() -> list[Path]:
    found = [Path(os.environ[ENV_VAR])] if os.environ.get(ENV_VAR) else []
    base = Path(sys.executable if getattr(sys, "frozen", False) else os.getcwd()).resolve()
    base = base.parent if base.is_file() else base
    found += sorted(base.glob("instantclient*"), reverse=True)
    if os.environ.get("ORACLE_HOME"):
        home = Path(os.environ["ORACLE_HOME"])
        found += [home / "bin", home / "lib", home]
    found += [Path(p) for p in os.environ.get("PATH", "").split(os.pathsep) if p]
    return found


def find_client() -> str:
    """Folder that holds the Oracle client library, or an empty string."""
    for folder in _candidates():
        try:
            if (folder / _LIBRARY).exists():
                return str(folder)
        except OSError:
            continue
    return ""


@contextmanager
def _dll_search(lib_dir: str) -> Iterator[None]:
    """A packaged Windows executable searches its own unpack folder for DLLs, not the client's."""
    bundle = getattr(sys, "_MEIPASS", None)
    if sys.platform != "win32" or not bundle or not lib_dir:
        yield
        return
    import ctypes

    ctypes.windll.kernel32.SetDllDirectoryW(lib_dir)
    try:
        yield
    finally:
        ctypes.windll.kernel32.SetDllDirectoryW(bundle)


def enable(lib_dir: str = "") -> None:
    """Switch the driver to thick mode, once per process."""
    with _lock:
        if not oracledb.is_thin_mode():
            return
        lib_dir = lib_dir or find_client()
        try:
            if sys.platform.startswith("linux"):
                # the system loader decides on Linux: the folder has to be in LD_LIBRARY_PATH
                oracledb.init_oracle_client()
            else:
                with _dll_search(lib_dir):
                    oracledb.init_oracle_client(lib_dir=lib_dir or None)
        except oracledb.Error as exc:
            raise InputError(f"{HELP}\n\nOracle Client could not be loaded "
                             f"from '{lib_dir or 'the system path'}': {safe_error(exc)}") from exc
