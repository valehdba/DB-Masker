"""Interface texts. English is the source; catalogs are Qt ``.qm`` files next to the application."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QCoreApplication, QLocale, QTranslator

FOLDER = Path(__file__).resolve().parent / "resources" / "translations"
LANGUAGES = {"en": "English", "az": "Azərbaycanca", "tr": "Türkçe", "ru": "Русский"}
_installed: list[QTranslator] = []


def tr(text: str, **values: object) -> str:
    found = QCoreApplication.translate("DBMasker", text)
    return found.format(**values) if values else found


def install(language: str) -> str:
    """Load a catalog; texts without a translation stay English. Returns the language in use."""
    app = QCoreApplication.instance()
    QLocale.setDefault(QLocale(QLocale.Language.English, QLocale.Country.UnitedStates))  # numbers as in the reports
    while _installed:
        app.removeTranslator(_installed.pop())
    if language not in LANGUAGES:
        system = QLocale.system().name()[:2]
        language = system if system in LANGUAGES else "en"
    if language != "en":
        translator = QTranslator(app)
        if translator.load(str(FOLDER / f"dbmasker_{language}.qm")):
            app.installTranslator(translator)
            _installed.append(translator)
        else:
            language = "en"
    return language
