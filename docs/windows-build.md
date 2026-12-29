# Windows build

PyInstaller cannot cross-compile: `DBMasker.exe` and `dbmasker-cli.exe` have to be built on Windows. The GitHub
workflow `ci.yml` (job `windows-exe`) does it for every push to `main` and every pull request, and `release.yml`
publishes the files when a tag `v*` is pushed. A tag always gets a new build with its checks; the database
tests are repeated only when they have not passed on exactly the same files within seven days. `[skip database tests]` in the tag
message leaves them out; the run then shows a warning.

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

## Publisher name and signing

The author in the file properties is `__author__` in `src/dbmasker/__init__.py`. The publisher in the "Windows protected
your PC" and administrator prompts is something else: Windows takes it only from a code signing certificate. Without one
it says "Unknown publisher", whatever the file properties say.

| Certificate | Shown as publisher | Where |
|---|---|---|
| issued by the company's own CA (for example AD CS) | name in the certificate | PCs that trust that CA, usually all domain PCs |
| OV or EV from a public CA, in the name of the company | the verified company name | every PC; SmartScreen may still warn until the file is known |

`release.yml` signs both files when the repository secrets `SIGN_PFX_BASE64` and `SIGN_PFX_PASSWORD` exist. Public CAs
keep the key on a token or in a cloud service instead of a PFX file: sign with their tool, then recreate `SHA256SUMS.txt`.
`packaging/sign.ps1` signs by hand. Never commit the certificate.

## What CI checks with the finished files

Start without a console window, all drivers, refusal of an unapproved database (exit code 6), approval, scan and
strict masking on a real PostgreSQL, foreign keys, JSON and XML, and an Instant Client next to the executable.

## Not verified yet

CI built version 2.0.0 on `windows-latest` and passed the checks above. Scaling at 125 to 200 %, several monitors, the task
bar icon and high contrast have to be checked by a person on Windows. The files are not signed, so SmartScreen can warn.
