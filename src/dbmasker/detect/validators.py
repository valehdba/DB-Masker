"""Value-level validators used to confirm what a column really contains."""

from __future__ import annotations

import ipaddress
import re

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(r"^\+?[\d\s().\-]{7,20}$")
_MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}$")
_SSN_RE = re.compile(r"^(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}$")
_JWT_RE = re.compile(r"^eyJ[\w\-]+\.[\w\-]+\.[\w\-]*$")
_PWHASH_RE = re.compile(r"^(\$2[aby]\$\d\d\$|\$argon2|\$[156]\$|SCRAM-SHA-256\$|md5[0-9a-f]{32}$|pbkdf2)")
_FIN_RE = re.compile(r"^(?=.*[A-Z])(?=.*\d)[0-9A-HJ-NP-Z]{7}$")
_PASSPORT_RE = re.compile(r"^(AZE?|AA|[A-Z])\d{7,8}$")


def is_email(value: str) -> bool:
    return bool(EMAIL_RE.fullmatch(value))


def is_phone(value: str) -> bool:
    if not _PHONE_RE.match(value):
        return False
    digits = sum(ch.isdigit() for ch in value)
    if not 7 <= digits <= 15:
        return False
    # bare integers are ambiguous; require a phone-like shape
    return value.startswith(("+", "0", "(")) or bool(re.search(r"\d[\s\-()]+\d", value))


def luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
    return total % 10 == 0


def is_credit_card(value: str) -> bool:
    digits = re.sub(r"[ \-]", "", value)
    return (
        digits.isdigit() and 13 <= len(digits) <= 19 and digits[0] in "23456" and luhn_ok(digits)
    )


def is_iban(value: str) -> bool:
    s = value.replace(" ", "").upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", s):
        return False
    moved = s[4:] + s[:4]
    return int("".join(str(int(c, 36)) for c in moved)) % 97 == 1


def is_tckn(value: str) -> bool:
    if not (len(value) == 11 and value.isdigit() and value[0] != "0"):
        return False
    d = [int(c) for c in value]
    tenth = (sum(d[0:9:2]) * 7 - sum(d[1:8:2])) % 10
    return d[9] == tenth and d[10] == sum(d[:10]) % 10


def is_ssn(value: str) -> bool:
    return bool(_SSN_RE.match(value))


def is_ip(value: str) -> bool:
    if "." not in value and ":" not in value:
        return False
    try:
        ipaddress.ip_address(value.split("/")[0])
    except ValueError:
        return False
    return True


def is_mac(value: str) -> bool:
    return bool(_MAC_RE.match(value))


def is_secret(value: str) -> bool:
    return bool(_JWT_RE.match(value) or _PWHASH_RE.match(value))


def is_az_fin(value: str) -> bool:
    return bool(_FIN_RE.match(value))


def is_passport(value: str) -> bool:
    return bool(_PASSPORT_RE.match(value))
