"""Built-in and user supplied sample lists.

Built-in values are plain ASCII on purpose: they survive single-byte code pages
(for example SQL Server ``varchar``) and byte-length column limits.
"""

from __future__ import annotations

import csv
import io
from pathlib import Path

from dbmasker.appdirs import sub_dir
from dbmasker.errors import InputError

MAX_LIST_ITEMS = 1_000_000

FIRST_NAMES = """Ali Aysel Rashad Leyla Elvin Nigar Orkhan Gunel Tural Sevinj Kamran Aynur Farid Lala
Murad Narmin Ramil Konul Samir Ulviyya Emre Zeynep Mehmet Elif Burak Merve Can Selin Deniz Ece John
Mary James Linda Robert Susan Michael Karen David Nancy Daniel Laura Thomas Emma Mark Alice Paul
Julia Peter Anna Lucas Sofia Adam Clara Victor Nina""".split()

LAST_NAMES = """Mammadov Aliyev Hasanov Huseynov Guliyev Ismayilov Abbasov Karimov Rahimov Safarov
Mustafayev Jafarov Valiyev Suleymanov Orujov Yilmaz Kaya Demir Sahin Celik Yildiz Aydin Ozturk
Arslan Dogan Smith Johnson Brown Taylor Wilson Davies Evans Thomas Walker Wright Green Hall Wood
Clarke Hughes Lewis Harris Young King Scott Baker Adams Nelson Carter""".split()

CITIES = """Baku Ganja Sumgayit Mingachevir Lankaran Shaki Shirvan Nakhchivan Quba Gabala Istanbul
Ankara Izmir Bursa Antalya London Manchester Berlin Hamburg Paris Lyon Madrid Rome Vienna Prague
Warsaw Lisbon Dublin Oslo Helsinki""".split()

STREETS = [
    "Nizami Street", "Azadlig Avenue", "Rashid Behbudov Street", "Istiglaliyyat Street", "Oak Avenue",
    "Maple Road", "Station Road", "Park Lane", "River Street", "Hill Road", "Garden Street",
    "Lake View", "Cedar Court", "Ataturk Boulevard", "Cumhuriyet Street", "Mill Lane",
]

COMPANIES = [
    "Northwind Traders", "Contoso LLC", "Fabrikam Inc", "Tailspin Group", "Adventure Works",
    "Blue Yonder", "Caspian Test LLC", "Sample Holdings", "Acme Demo Co", "Litware Ltd",
]

BUILTIN = {
    "first_names": FIRST_NAMES,
    "last_names": LAST_NAMES,
    "cities": CITIES,
    "streets": STREETS,
    "companies": COMPANIES,
}


def parse_list(text: str, column: str | int | None = None) -> list[str]:
    """One value per line, or one column of a CSV. Blank lines are ignored."""
    if column is None:
        values = [line.strip() for line in text.splitlines()]
    else:
        reader = csv.reader(io.StringIO(text))
        rows = list(reader)
        if not rows:
            return []
        if isinstance(column, str):
            if column not in rows[0]:
                raise InputError(f"Column '{column}' not found in CSV header")
            index, rows = rows[0].index(column), rows[1:]
        else:
            index = column
        values = [r[index].strip() for r in rows if len(r) > index]
    return [x for x in values if x][:MAX_LIST_ITEMS]


def load_file(path: str | Path, column: str | int | None = None) -> list[str]:
    raw = Path(path).read_bytes()
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("cp1254")
    if column is None and str(path).lower().endswith(".csv"):
        column = 0
    values = parse_list(text, column)
    if not values:
        raise InputError(f"No values found in {path}")
    return values


def user_list_names() -> list[str]:
    return sorted(p.stem for p in sub_dir("lists").glob("*.txt"))


def save_user_list(name: str, values: list[str]) -> str:
    safe = "".join(ch for ch in name if ch.isalnum() or ch in "-_ ").strip()
    if not safe or safe in BUILTIN:
        raise InputError("Choose a different list name")
    (sub_dir("lists") / f"{safe}.txt").write_text("\n".join(values) + "\n", encoding="utf-8")
    return safe


def delete_user_list(name: str) -> None:
    path = sub_dir("lists") / f"{Path(name).name}.txt"
    path.unlink(missing_ok=True)


def resolve(name: str) -> list[str]:
    """A list by built-in name, saved user list name, or file path."""
    if name in BUILTIN:
        return BUILTIN[name]
    saved = sub_dir("lists") / f"{Path(name).name}.txt"
    if saved.exists():
        return load_file(saved)
    if Path(name).is_file():
        return load_file(name)
    raise InputError(f"Sample list not found: {name}")
