# Windows build

PyInstaller cannot cross-compile: `DBMasker.exe` and `dbmasker-cli.exe` have to be built on Windows. The GitHub
workflow `ci.yml` (job `windows-exe`) does it for every push to `main` and every pull request, and `release.yml`
publishes the files when a tag `v*` is pushed.

## By hand

Windows 10 or 11 (64-bit), Python 3.12, PowerShell:

```powershell
git clone https://github.com/valehdba/DB-Masker; cd DB-Masker
py -3.12 -m venv .venv; .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pytest -q tests/test_masking.py tests/test_critical.py tests/test_gui.py
pyinstaller --noconfirm packaging/dbmasker.spec
.\dist\dbmasker-cli.exe selftest                 # loads all four drivers
.\dist\DBMasker.exe --smoke-test                 # opens every page and exits
Get-FileHash dist\*.exe -Algorithm SHA256
```

The build stops when the application, the icons or a translation catalog are missing. Regenerate them with
`python tools/build_icon.py` and `python tools/translations.py build`.

## What CI checks with the finished files

Start without a console window, all drivers, refusal of an unapproved database (exit code 6), approval, scan and
strict masking on a real PostgreSQL, foreign keys, JSON and XML, and an Instant Client next to the executable.

## Not verified yet

Version 2.0.0 has not been built or started on Windows. The same spec was built on macOS (arm64): both programs
started, every page opened, and an approved table was masked and verified. Scaling at 125 to 200 %, several
monitors, the task bar icon and high contrast have to be checked by a person on Windows. The files are not signed.
