# PyInstaller: DBMasker (desktop) and dbmasker-cli (console), both single-file.
# Build with:  pyinstaller packaging/dbmasker.spec
from PyInstaller.utils.hooks import collect_all

datas, binaries, hiddenimports = [], [], []
for package in ("psycopg", "psycopg_binary", "pymysql", "pymssql", "oracledb", "cryptography", "keyring"):
    d, b, h = collect_all(package)
    datas += d
    binaries += b
    hiddenimports += h
hiddenimports += ["uuid", "decimal", "getpass", "secrets", "asyncio"]

EXCLUDES = ["tkinter", "pytest", "PySide6.QtNetwork", "PySide6.QtQml", "PySide6.QtQuick"]


def build(entry, name, console, extra_excludes=()):
    analysis = Analysis(
        [entry], pathex=["../src"], binaries=binaries, datas=datas, hiddenimports=hiddenimports,
        excludes=[*EXCLUDES, *extra_excludes],
    )
    pyz = PYZ(analysis.pure)
    return EXE(
        pyz, analysis.scripts, analysis.binaries, analysis.datas, [], name=name, console=console, upx=False,
    )


gui = build("gui_entry.py", "DBMasker", console=False)
cli = build("cli_entry.py", "dbmasker-cli", console=True)
