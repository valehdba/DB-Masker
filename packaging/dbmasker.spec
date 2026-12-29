# PyInstaller: DBMasker (desktop) and dbmasker-cli (console), both single-file.
# Build with:  pyinstaller packaging/dbmasker.spec
import re
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_all

ROOT = Path(SPECPATH).parent
ABOUT = dict(re.findall(r'__(version|author)__ = "([^"]+)"', (ROOT / "src/dbmasker/__init__.py").read_text()))
VERSION, AUTHOR = ABOUT["version"], ABOUT["author"]
RESOURCES = ROOT / "src" / "dbmasker" / "gui" / "resources"
missing = [n for n in ("icons", "images/app.svg", "images/azercell-light.svg", "images/azercell-dark.svg",
                         *(f"translations/dbmasker_{x}.qm" for x in ("az", "tr", "ru")))
           if not (RESOURCES / n).exists()]
if missing:
    raise SystemExit(f"missing resources: {missing}. Run: python tools/translations.py build")

datas, binaries, hiddenimports = [(str(RESOURCES), "dbmasker/gui/resources")], [], []
for package in ("psycopg", "psycopg_binary", "pymysql", "pymssql", "oracledb", "cryptography", "keyring"):
    d, b, h = collect_all(package)
    datas += d
    binaries += b
    hiddenimports += h
hiddenimports += ["uuid", "decimal", "getpass", "secrets", "asyncio"]

EXCLUDES = ["tkinter", "pytest", "PySide6.QtNetwork", "PySide6.QtQml", "PySide6.QtQuick"]


def version_info(name, description):
    """What Windows shows under Properties, Details."""
    if sys.platform != "win32":
        return None
    from PyInstaller.utils.win32.versioninfo import (
        FixedFileInfo, StringFileInfo, StringStruct, StringTable, VarFileInfo, VarStruct, VSVersionInfo,
    )

    numbers = (*map(int, VERSION.split(".")), 0)
    texts = {"CompanyName": AUTHOR, "FileDescription": description, "FileVersion": VERSION, "InternalName": name,
             "OriginalFilename": f"{name}.exe", "ProductName": "DB Masker", "ProductVersion": VERSION, "Comments": f"Author: {AUTHOR}"}
    return VSVersionInfo(
        ffi=FixedFileInfo(filevers=numbers, prodvers=numbers, mask=0x3F, flags=0, OS=0x40004, fileType=1, subtype=0),
        kids=[StringFileInfo([StringTable("040904B0", [StringStruct(k, v) for k, v in texts.items()])]),
              VarFileInfo([VarStruct("Translation", [1033, 1200])])])


def build(entry, name, description, console, extra_excludes=()):
    analysis = Analysis(
        [entry], pathex=[str(ROOT / "src")], binaries=binaries, datas=datas, hiddenimports=hiddenimports,
        excludes=[*EXCLUDES, *extra_excludes],
    )
    if not any(module.startswith("dbmasker.engine") for module, *_ in analysis.pure):
        raise SystemExit("the application itself was not found by PyInstaller")
    pyz = PYZ(analysis.pure)
    return EXE(
        pyz, analysis.scripts, analysis.binaries, analysis.datas, [], name=name, console=console, upx=False,
        icon=str(ROOT / "packaging" / "dbmasker.ico") if sys.platform == "win32" else None,
        version=version_info(name, description),
    )


gui = build("gui_entry.py", "DBMasker", "DB Masker", console=False)
cli = build("cli_entry.py", "dbmasker-cli", "DB Masker command line", console=True)
