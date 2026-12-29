"""Masking methods.

Every method is deterministic for a given secret: the same input in the same
*domain* produces the same output, so joins across tables keep working.
NULL and empty strings are always left as they are.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import math
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from decimal import ROUND_HALF_UP, Decimal
from typing import Any

from dbmasker.detect import validators as v
from dbmasker.errors import InputError
from dbmasker.masking import documents, lists
from dbmasker.masking.contract import CANONICAL_METHODS, Contract, canonical_text
from dbmasker.models import Column, MaskRule

_LOWER = "abcdefghijklmnopqrstuvwxyz"
_UPPER = _LOWER.upper()


class MaskingError(InputError):
    """The value or configuration cannot be masked safely; the batch must not be written."""


class Keyed:
    """HMAC based pseudo randomness bound to a secret and a domain."""

    def __init__(self, secret: bytes, domain: str) -> None:
        self._args = (secret, domain)
        self._base = hmac.new(secret, domain.encode() + b"\x00", hashlib.sha256)

    def __reduce__(self) -> tuple:  # hash objects cannot be sent to helper processes
        return Keyed, self._args

    def digest(self, value: str) -> bytes:
        h = self._base.copy()
        h.update(value.encode("utf-8", "surrogatepass"))
        return h.digest()

    def number(self, value: str, size: int) -> int:
        return int.from_bytes(self.digest(value)[:16], "big") % size

    def permute(self, x: int, size: int, tweak: str) -> int:
        """Bijection on ``range(size)`` (Feistel network with cycle walking)."""
        if size <= 1:
            return 0
        half = math.isqrt(size - 1) + 1
        while True:
            left, right = divmod(x, half)
            for round_no in range(6):
                mix = int.from_bytes(self.digest(f"{tweak}|{size}|{round_no}|{right}"), "big")
                left, right = right, (left + mix) % half
            x = left * half + right
            if x < size:
                return x


def scramble(text: str, keyed: Keyed, keep_prefix: int = 0) -> str:
    """Format preserving: digits stay digits, letters stay letters (case kept), rest untouched.

    Digits and letters are each permuted as one number, so distinct values of the
    same shape stay distinct (unique constraints survive).
    """
    chars = list(text)
    digit_pos = [i for i in range(keep_prefix, len(chars)) if "0" <= chars[i] <= "9"]
    alpha_pos = [i for i in range(keep_prefix, len(chars)) if chars[i].isalpha()]
    # letters are keyed by the original digits as well, which keeps the mapping injective
    shape = "".join("d" if c.isdigit() else "a" if c.isalpha() else c for c in text)
    for positions, alphabet, other in ((digit_pos, "0123456789", alpha_pos), (alpha_pos, _LOWER, digit_pos)):
        if not positions:
            continue
        base = len(alphabet)
        # long strings are handled in blocks to keep the integers small
        for start in range(0, len(positions), 24):
            block = positions[start : start + 24]
            number = 0
            for i in block:
                ch = text[i].lower()
                index = alphabet.find(ch)
                number = number * base + (index if index >= 0 else ord(ch[0]) % base)
            tweak = f"{shape}|{start}|{text[:keep_prefix]}"
            if other is digit_pos:
                tweak += "|" + "".join(text[i] for i in digit_pos)
            number = keyed.permute(number, base ** len(block), tweak)
            for i in reversed(block):
                number, index = divmod(number, base)
                new = alphabet[index]
                chars[i] = new.upper() if text[i].isupper() else new
    return "".join(chars)


def _fit(text: str, column: Column) -> str:
    if column.max_length is None:
        return text
    if column.byte_length:
        return text.encode("utf-8")[: column.max_length].decode("utf-8", "ignore")
    return text[: column.max_length]


def _digits(keyed: Keyed, value: str, count: int) -> str:
    out, counter = "", 0
    while len(out) < count:
        out += str(int.from_bytes(keyed.digest(f"{value}|{counter}"), "big"))
        counter += 1
    return out[-count:] if count else ""


def _replace_digits(template: str, digits: str) -> str:
    it = iter(digits)
    return "".join(next(it) if "0" <= c <= "9" else c for c in template)


# -- individual methods: (value_as_text, keyed, params, column) -> str -----------------


def _fixed(s: str, k: Keyed, p: dict, c: Column) -> str:
    return str(p.get("value", "MASKED"))


def _redact(s: str, k: Keyed, p: dict, c: Column) -> str:
    first, last = int(p.get("keep_first", 0)), int(p.get("keep_last", 4))
    char = str(p.get("char", "*"))[:1] or "*"
    if len(s) <= first + last:
        return char * len(s)
    return s[:first] + char * (len(s) - first - last) + (s[-last:] if last else "")


def _hash(s: str, k: Keyed, p: dict, c: Column) -> str:
    return k.digest(s).hex()[: max(8, int(p.get("length", 32)))]


def _format_preserving(s: str, k: Keyed, p: dict, c: Column) -> str:
    keep = int(p.get("keep_prefix", 0))
    out = scramble(s, k, keep)
    if c.kind == "int" and s.isdigit():
        # cycle walk to a value of the same length that fits the type (stays a bijection)
        for _ in range(1000):
            if (len(out) == 1 or out[0] != "0") and (c.int_max is None or int(out) <= c.int_max):
                break
            out = scramble(out, k, keep)
    return out


def _email(s: str, k: Keyed, p: dict, c: Column) -> str:
    domain = str(p.get("domain", "example.com")).lstrip("@")
    token = k.digest(s.lower()).hex()
    first = lists.FIRST_NAMES[k.number("f" + s.lower(), len(lists.FIRST_NAMES))].lower()
    text = f"{first}.{token[:12]}@{domain}"
    if c.max_length is not None and len(text) > c.max_length:
        room = c.max_length - len(domain) - 1
        if room < 6:
            raise MaskingError(f"column {c.name} is too short for an address at {domain}")
        text = f"{token[:min(room, 24)]}@{domain}"
    return text


def _phone(s: str, k: Keyed, p: dict, c: Column) -> str:
    total = sum("0" <= ch <= "9" for ch in s)
    keep = int(p.get("keep_digits", 5 if s.startswith("+") else 3))
    keep = max(0, min(keep, total - 4)) if total > 4 else 0
    seen = prefix_end = 0
    for i, ch in enumerate(s):
        if seen >= keep:
            break
        if "0" <= ch <= "9":
            seen += 1
            prefix_end = i + 1
    return s[:prefix_end] + scramble(s, k, prefix_end)[prefix_end:]


def _from_list(name: str) -> Callable:
    def apply(s: str, k: Keyed, p: dict, c: Column) -> str:
        values = p.get("_values") or lists.resolve(name)
        return values[k.number(s, len(values))]

    return apply


def _custom_list(s: str, k: Keyed, p: dict, c: Column) -> str:
    values = p.get("_values")
    if not values:
        raise MaskingError("custom_list needs a sample list")
    return values[k.number(s, len(values))]


def _full_name(s: str, k: Keyed, p: dict, c: Column) -> str:
    first = lists.FIRST_NAMES[k.number("f" + s, len(lists.FIRST_NAMES))]
    last = lists.LAST_NAMES[k.number("l" + s, len(lists.LAST_NAMES))]
    return f"{first} {last}"


def _address(s: str, k: Keyed, p: dict, c: Column) -> str:
    street = lists.STREETS[k.number("s" + s, len(lists.STREETS))]
    city = lists.CITIES[k.number("c" + s, len(lists.CITIES))]
    return f"{1 + k.number('n' + s, 199)} {street}, {city}"


def _credit_card(s: str, k: Keyed, p: dict, c: Column) -> str:
    digits = "".join(ch for ch in s if "0" <= ch <= "9")
    if len(digits) < 12:
        return scramble(s, k)
    keep = 6 if p.get("keep_bin", True) else 1
    body = digits[:keep] + _digits(k, digits, len(digits) - keep - 1)
    check = next(d for d in "0123456789" if v.luhn_ok(body + d))
    return _replace_digits(s, body + check)


def _iban(s: str, k: Keyed, p: dict, c: Column) -> str:
    compact = s.replace(" ", "")
    if len(compact) < 10 or not compact[:2].isalpha():
        return scramble(s, k)
    country = compact[:2].upper()
    bban = scramble(compact[4:], k, int(p.get("keep_bank", 4)))
    number = int("".join(str(int(ch, 36)) for ch in bban + country + "00" if ch.isalnum()))
    result = f"{country}{98 - number % 97:02d}{bban}"
    if " " in s:
        result = " ".join(result[i : i + 4] for i in range(0, len(result), 4))
    return result


def _tckn(s: str, k: Keyed, p: dict, c: Column) -> str:
    if len(s) == 11 and s.isdigit():  # the last two digits are checksums of the first nine
        x = (int(s[:9]) - 100_000_000) % 900_000_000
    else:
        x = k.number(s, 900_000_000)
    base = str(100_000_000 + k.permute(x, 900_000_000, "tckn"))
    d = [int(x) for x in base]
    d.append((sum(d[0:9:2]) * 7 - sum(d[1:8:2])) % 10)
    d.append(sum(d) % 10)
    return "".join(map(str, d))


def _msisdn(s: str, k: Keyed, p: dict, c: Column) -> str:
    """One mapping for every notation of an Azerbaijani number; the notation itself is kept."""
    prefixes = tuple(x.strip() for x in str(p.get("prefixes", "")).split(",") if x.strip()) or v.AZ_PREFIXES
    number = v.az_number(s, prefixes)
    if number is None:
        if p.get("other", "fail") == "phone":
            return _phone(s, k, {}, c)
        raise MaskingError(f"column {c.name}: a value is not a valid Azerbaijani number in national or "
                           "international form. Review it, or set other = phone to mask it by shape")
    operator, subscriber = number[:2], number[2:]
    masked = f"{k.permute(int(subscriber), 10**7, f'az|{operator}'):07d}"
    chars, digits = list(s), [i for i, ch in enumerate(s) if "0" <= ch <= "9"]
    for position, digit in zip(digits[-7:], masked, strict=True):
        chars[position] = digit
    return "".join(chars)


def _check_id(s: str, k: Keyed, p: dict, c: Column) -> str:
    """Numeric identifier with a kept prefix and a recalculated check digit (IMEI, ICCID, IMSI, EID)."""
    keep, check = int(p.get("keep_prefix", 0)), str(p.get("check", "none"))
    size = {"none": 0, "luhn": 1, "mod97": 2}.get(check)
    if size is None:
        raise MaskingError(f"column {c.name}: unknown check '{check}'")
    if not (s.isascii() and s.isdigit()) or len(s) < keep + size + 4:
        raise MaskingError(f"column {c.name}: a value is not a complete numeric identifier")
    if (check == "luhn" and not v.luhn_ok(s)) or (check == "mod97" and int(s) % 97 != 1):
        raise MaskingError(f"column {c.name}: the check digit of a value is wrong, review it")
    end = len(s) - size
    body = s[:keep] + f"{k.permute(int(s[keep:end]), 10 ** (end - keep), f'{s[:keep]}|{len(s)}'):0{end - keep}d}"
    if check == "luhn":
        return body + next(d for d in "0123456789" if v.luhn_ok(body + d))
    return body + (f"{98 - int(body + '00') % 97:02d}" if check == "mod97" else "")


CARD_IN_TEXT = re.compile(r"\b(?:\d[ \-]?){13,19}\b")
PHONE_IN_TEXT = re.compile(r"(?<![\w.])\+?\d[\d ()\-]{7,16}\d(?![\w.])")
IBAN_IN_TEXT = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
DATE_LIKE = re.compile(r"^\d{4}-\d{2}-\d{2}|^\d{2}[./-]\d{2}[./-]\d{4}")


def _text_scrub(s: str, k: Keyed, p: dict, c: Column) -> str:
    column = Column("text", "text", "string")
    s = v.EMAIL_RE.sub(lambda m: _email(m.group(), k, {}, column), s)
    s = IBAN_IN_TEXT.sub(lambda m: _iban(m.group(), k, {}, column), s)
    s = CARD_IN_TEXT.sub(lambda m: _credit_card(m.group(), k, {}, column)
                          if v.is_credit_card(m.group().strip()) else m.group(), s)
    return PHONE_IN_TEXT.sub(lambda m: m.group() if DATE_LIKE.match(m.group())
                              else _phone(m.group(), k, {}, column), s)


@dataclass(frozen=True)
class Method:
    id: str
    label: str
    kinds: tuple[str, ...]
    help: str
    fn: Callable | None = None
    unique_safe: bool = False  # distinct inputs stay distinct (collisions practically impossible)
    params: dict = field(default_factory=dict)  # default parameters, shown in the UI

    def __reduce__(self) -> tuple:
        return _method, (self.id,)


def _method(method_id: str) -> Method:
    return METHODS[method_id]


_TEXT = ("string",)
_NUMTEXT = ("string", "int", "decimal")
_ANY = ("string", "int", "decimal", "float", "date", "datetime", "uuid", "binary", "bool", "json", "xml",
        "other")

METHODS: dict[str, Method] = {
    m.id: m
    for m in [
        Method("nullify", "Set to NULL", _ANY, "Remove the value. Column must be nullable."),
        Method("fixed", "Fixed value", ("string", "int", "decimal", "date", "datetime"),
               "Replace every value with one constant.", _fixed, params={"value": "MASKED"}),
        Method("redact", "Redact (partial ***)", _TEXT, "Keep a few characters, star the rest.", _redact,
               params={"keep_first": 0, "keep_last": 4, "char": "*"}),
        Method("hash", "Keyed hash", _TEXT, "HMAC-SHA256 pseudonym.", _hash, True, {"length": 32}),
        Method("format_preserving", "Format preserving", _NUMTEXT,
               "Digits to digits, letters to letters, same shape, stays unique.", _format_preserving, True,
               {"keep_prefix": 0}),
        Method("email", "Fake email", _TEXT, "Unique address on a reserved domain.", _email, True,
               {"domain": "example.com"}),
        Method("phone", "Phone (keep prefix)", _NUMTEXT, "Keep the prefix, replace the rest.", _phone, True),
        Method("msisdn", "Phone, one mapping for all AZ notations", _NUMTEXT,
               "+994501234567, 0501234567 and 994501234567 stay the same subscriber.", _msisdn, True,
               {"other": "fail"}),
        Method("check_id", "Numbered identifier", _NUMTEXT,
               "Keeps the first digits and recalculates the check digit (none, luhn or mod97).", _check_id, True,
               {"keep_prefix": 0, "check": "none"}),
        Method("first_name", "First name from list", _TEXT, "Built-in first names.",
               _from_list("first_names")),
        Method("last_name", "Last name from list", _TEXT, "Built-in last names.", _from_list("last_names")),
        Method("full_name", "Full name from lists", _TEXT, "First + last name.", _full_name),
        Method("city", "City from list", _TEXT, "Built-in cities.", _from_list("cities")),
        Method("address", "Synthetic address", _TEXT, "Number, street, city.", _address),
        Method("company", "Company from list", _TEXT, "Built-in company names.", _from_list("companies")),
        Method("custom_list", "My sample list", _NUMTEXT, "Pick from your own list.", _custom_list,
               params={"list": ""}),
        Method("credit_card", "Card number (Luhn valid)", _NUMTEXT, "Keeps BIN optionally.", _credit_card,
               params={"keep_bin": True}),
        Method("iban", "IBAN (valid checksum)", _TEXT, "Keeps country and bank code.", _iban,
               params={"keep_bank": 4}),
        Method("tckn", "Turkish ID (valid)", _NUMTEXT, "Checksum-valid TCKN.", _tckn, True),
        Method("date_shift", "Shift date", ("date", "datetime"), "Move by up to N days.", None,
               params={"max_days": 365}),
        Method("date_year", "Keep year only", ("date", "datetime"), "Set to 1 January of the year.", None),
        Method("number_noise", "Number noise", ("int", "decimal", "float"), "Vary by up to N percent.", None,
               params={"percent": 20}),
        Method("random_number", "Random number in range", ("int", "decimal", "float"),
               "Deterministic value in [min, max].", None, params={"min": 0, "max": 1000}),
        Method("text_scrub", "Scrub PII inside text", _TEXT, "Replace emails, phones, cards, IBANs.",
               _text_scrub),
        Method("document", "JSON / XML fields", ("string", "json", "xml"),
               "Mask chosen fields inside a document. One 'path = method' per line.", None,
               params={"fields": [], "scrub_other": True, "invalid_values": "fail"}),
    ]
}


def _convert_back(text: str, value: Any, column: Column) -> Any:
    """Give string methods applied to numeric columns a value of the right type."""
    if column.kind == "int":
        number = int(text)
        if column.int_max is not None and abs(number) > column.int_max:
            # keep the digit count but lead with 1 (smallest value of that length region)
            number = int("1" + str(abs(number))[1:])
            if number > column.int_max:
                number %= column.int_max
        return number
    if column.kind == "decimal":
        return Decimal(text)
    return text


def _temporal(method: str, value: Any, keyed: Keyed, params: dict) -> Any:
    if not isinstance(value, (dt.date, dt.datetime)):
        raise MaskingError(f"unsupported date value type {type(value).__name__}")
    if method == "date_year":
        if isinstance(value, dt.datetime):
            return value.replace(month=1, day=1, hour=0, minute=0, second=0, microsecond=0)
        return value.replace(month=1, day=1)
    span = max(1, int(params.get("max_days", 365)))
    offset = keyed.number(value.isoformat()[:10], 2 * span) - span
    offset += offset >= 0  # never zero
    delta = dt.timedelta(days=offset)
    try:
        return value + delta
    except OverflowError:
        return value - delta


def _numeric(method: str, value: Any, keyed: Keyed, params: dict, column: Column) -> Any:
    fraction = Decimal(keyed.number(str(value), 1_000_001)) / Decimal(1_000_000)  # 0..1
    number = Decimal(str(value))
    if method == "number_noise":
        percent = Decimal(str(params.get("percent", 20))) / 100
        result = number * (1 + percent * (2 * fraction - 1))
    else:
        low, high = Decimal(str(params.get("min", 0))), Decimal(str(params.get("max", 1000)))
        if high < low:
            raise MaskingError("random_number: max is lower than min")
        result = low + (high - low) * fraction
    if column.kind == "float":
        return float(result)
    if column.kind == "int":
        out = int(result.to_integral_value(ROUND_HALF_UP))
        if column.int_max is not None:
            out = max(-column.int_max, min(column.int_max, out))
        return out
    scale = column.scale if column.scale is not None else max(-number.as_tuple().exponent, 0)
    out = result.quantize(Decimal(1).scaleb(-scale), ROUND_HALF_UP)
    if column.precision is not None:
        limit = Decimal(10) ** (column.precision - scale) - Decimal(1).scaleb(-scale)
        out = max(-limit, min(limit, out))
    return out


class Masker:
    """A rule bound to a column, ready to transform values."""

    def __init__(self, rule: MaskRule, column: Column, secret: bytes, contract: Contract | None = None) -> None:
        if rule.method not in METHODS:
            raise MaskingError(f"unknown masking method: {rule.method}")
        self.method = METHODS[rule.method]
        self.column = column
        self.contract = contract
        self.params = {**self.method.params, **rule.params}
        if rule.method == "document":
            self.fields = self._document_fields(secret)
        if rule.method == "custom_list":
            self.params["_values"] = lists.resolve(str(self.params.get("list", "")))
        # equal values of one category mask equally, across tables and schemas
        domain = str(self.params.get("group") or f"{rule.method}:{rule.category}")
        if contract is not None:  # the domain alone decides, so every path to a value agrees
            domain = contract.domain(rule)
        self.keyed = Keyed(secret, domain)
        self.scrubbers: dict[str, Masker] = {}
        if rule.method in ("document", "text_scrub") and (contract is not None or self.params.get("canonical")):
            for category, method in CANONICAL_METHODS.items():
                part = contract.rule_for(category) if contract else None
                part = part or MaskRule("text", method, {"other": "phone"} if method == "msisdn" else {}, category)
                if part.method in METHODS and part.method not in ("document", "text_scrub"):
                    self.scrubbers[category] = Masker(part, Column("text", "text", "string"), secret, contract)

    def __call__(self, value: Any) -> Any:
        method, column = self.method.id, self.column
        if value is None or value == "":
            return value
        if method == "nullify":
            return None
        if method == "document":
            return self._document(value)
        if method == "fixed":
            return self._constant()
        if method in ("date_shift", "date_year"):
            return _temporal(method, value, self.keyed, self.params)
        if method == "text_scrub" and self.scrubbers:
            if not isinstance(value, str):
                raise MaskingError(f"column {column.name}: cannot scrub {type(value).__name__}")
            return self._fitted(self._scrub_canonical(value))
        if method in ("number_noise", "random_number"):
            if self.contract is not None and column.kind != "float":  # 1500.50 and 1500.5 are one number
                plain = Decimal(canonical_text(format(Decimal(str(value)), "f")))
                return _numeric(method, plain, self.keyed, self.params, column)
            return _numeric(method, value, self.keyed, self.params, column)
        if column.kind == "int":
            text = str(int(value))
        elif column.kind == "decimal":
            text = format(value, "f") if isinstance(value, Decimal) else str(value)
        elif isinstance(value, str):
            text = value
        else:
            raise MaskingError(f"column {column.name}: cannot apply {method} to {type(value).__name__}")
        core = text.rstrip(" ") if column.kind == "string" else text  # CHAR(n) padding
        assert self.method.fn is not None
        if self.contract is not None:
            out = self._shared(canonical_text(core))
        else:
            out = self.method.fn(core, self.keyed, self.params, column)
        if column.kind == "string":
            return self._fitted(out)
        try:
            return _convert_back(out, value, column)
        except (ValueError, ArithmeticError) as exc:
            raise MaskingError(f"column {column.name}: {method} produced a non-numeric value") from exc

    # -- shared mappings ------------------------------------------------------------
    def _fitted(self, text: str) -> str:
        """Cut to the column size; under a shared contract a cut value would no longer match others."""
        out = _fit(text, self.column)
        if self.contract is not None and out != text:
            raise MaskingError(f"column {self.column.name}: the shared mapping needs a longer column")
        return out

    def _shared(self, core: str) -> str:
        """The result depends on the value only, never on the type or size of this column."""
        neutral = Column(self.column.name, "text", "string")
        assert self.method.fn is not None
        out = self.method.fn(core, self.keyed, self.params, neutral)
        if self.method.id == "format_preserving" and core.isdigit() and core[0] != "0":
            keep = int(self.params.get("keep_prefix", 0))
            for _ in range(1000):  # a number stays a number of the same length in text columns too
                if out[0] != "0" or len(out) == 1:
                    break
                out = scramble(out, self.keyed, keep)
        limit = self.column.int_max
        if self.column.kind == "int" and limit is not None and out.lstrip("-").isdigit() and abs(int(out)) > limit:
            raise MaskingError(f"column {self.column.name}: the shared mapping does not fit this number type")
        return out

    def _scrub_canonical(self, text: str) -> str:
        """Emails, IBANs, cards and phones inside text, masked exactly like whole columns of them."""
        parts = self.scrubbers
        if v.az_number(text.strip()) and text.strip()[0] in "+09":
            return parts["phone"](text) if "phone" in parts else text
        if text.isdigit():
            return text
        done: list[str] = []

        def keep(value: str) -> str:  # later patterns must not touch what is already masked
            done.append(value)
            return f"\ue000{chr(0xE100 + len(done) - 1)}\ue001"

        def swap(category: str, value: str) -> str:
            return keep(str(parts[category](value))) if category in parts else value

        if len(re.findall(r"[@\d]", text)) and not re.search("[\ue000-\uf8ff]", text):
            text = v.EMAIL_RE.sub(lambda m: swap("email", m.group()), text)
            text = IBAN_IN_TEXT.sub(
                lambda m: swap("iban", m.group()) if v.is_iban(m.group()) else m.group(), text)
            text = CARD_IN_TEXT.sub(lambda m: swap("credit_card", m.group().strip()) + " " * (
                len(m.group()) - len(m.group().rstrip())) if v.is_credit_card(m.group().strip())
                else m.group(), text)
            text = PHONE_IN_TEXT.sub(lambda m: m.group() if DATE_LIKE.match(m.group())
                                      else swap("phone", m.group()), text)
            return re.sub("\ue000(.)\ue001", lambda m: done[ord(m.group(1)) - 0xE100], text, flags=re.DOTALL)
        return _text_scrub(text, self.keyed, {}, self.column)

    # -- documents ----------------------------------------------------------------
    def _document_fields(self, secret: bytes) -> dict[str, dict]:
        """Per path: a masker for each value type the field may hold."""
        found = {}
        for spec in self.params.get("fields") or []:
            method = spec.get("method", "")
            if method not in METHODS or method == "document":
                raise MaskingError(f"{spec.get('path')}: unknown method '{method}'")
            rule = MaskRule(spec["path"], method, dict(spec.get("params") or {}), spec.get("category", ""))
            found[spec["path"]] = {"rule": rule, "secret": secret, "maskers": {}}
        if not found and not self.params.get("scrub_other", True):
            raise MaskingError("document: list at least one field or keep scrub_other on")
        if self.params.get("invalid_values", "fail") not in ("fail", "mask"):
            raise MaskingError("invalid_values must be 'fail' or 'mask'")
        return found

    def _inner(self, field_: dict, kind: str) -> Masker:
        """The field's rule applied to a value of ``kind``, falling back when it does not fit."""
        if kind not in field_["maskers"]:
            rule = field_["rule"]
            if kind not in METHODS[rule.method].kinds:
                rule = MaskRule(rule.column, "format_preserving", {}, rule.category)
            column = Column(rule.column, kind, kind)
            field_["maskers"][kind] = Masker(rule, column, field_["secret"], self.contract)
        return field_["maskers"][kind]

    def _leaf_value(self, field_: dict, leaf: documents.Leaf) -> str | None:
        method = field_["rule"].method
        if method == "nullify":
            return None
        if leaf.value == "":
            return leaf.value
        if leaf.kind == "number":
            if method == "fixed":
                return "0"
            plain = re.fullmatch(r"-?\d+", leaf.value)
            number = int(leaf.value) if plain else Decimal(leaf.value)
            out = self._inner(field_, "int" if plain else "decimal")(number)
            return None if out is None else str(out)
        if method in ("date_shift", "date_year"):
            for kind in (dt.date, dt.datetime):
                try:
                    parsed = kind.fromisoformat(leaf.value)
                except ValueError:
                    continue
                masked = self._inner(field_, "date" if kind is dt.date else "datetime")(parsed)
                return masked.isoformat()
            return self._inner({**field_, "rule": MaskRule(leaf.path, "format_preserving", {}, ""),
                                "maskers": {}}, "string")(leaf.value)
        return str(self._inner(field_, "string")(leaf.value))

    def _scrub(self, text: str) -> str:
        if self.scrubbers:
            return self._scrub_canonical(text)
        if text.isdigit():  # bare numbers are usually identifiers of records, not phones
            return text
        return _text_scrub(text, self.keyed, {}, self.column)

    def _document(self, value: Any) -> str:
        if not isinstance(value, str):
            raise MaskingError(f"column {self.column.name}: expected document text, got {type(value).__name__}")
        try:
            found = documents.leaves(value)
        except documents.DocumentError as exc:
            if self.params.get("invalid_values") == "mask" and self.column.kind == "string":
                return _fit("MASKED", self.column)
            raise MaskingError(f"column {self.column.name}: {exc}") from exc
        changes = []
        for leaf in found:
            field_ = self.fields.get(leaf.path)
            if field_:
                new = self._leaf_value(field_, leaf)
            elif leaf.kind != "number" and self.params.get("scrub_other", True):
                new = self._scrub(leaf.value)
            else:
                continue
            if new != leaf.value:
                changes.append((leaf, new))
        out = documents.rewrite(value, changes)
        if self.column.max_length is not None and len(_fit(out, self.column)) < len(out):
            # cutting a document would corrupt it
            raise MaskingError(f"column {self.column.name}: masked document does not fit the column")
        return out

    def _constant(self) -> Any:
        raw, kind = self.params.get("value", "MASKED"), self.column.kind
        try:
            if kind == "string":
                return _fit(str(raw), self.column)
            if kind == "int":
                return int(raw)
            if kind == "decimal":
                return Decimal(str(raw))
            if kind == "date":
                return dt.date.fromisoformat(str(raw))
            if kind == "datetime":
                return dt.datetime.fromisoformat(str(raw))
        except (ValueError, ArithmeticError) as exc:
            raise MaskingError(f"'{raw}' is not a valid {kind} value for {self.column.name}") from exc
        raise MaskingError(f"fixed value is not supported for {kind} columns")


def default_params(method: str, category_params: dict | None = None) -> dict:
    return {**METHODS[method].params, **(category_params or {})}


def rule_from(column: Column, finding) -> MaskRule:
    """The rule for a finding: its own method when it names one, otherwise the category's."""
    from dbmasker.detect.rules import BY_ID

    known = BY_ID.get(finding.category)
    special = known is None or finding.method != known.method or bool(finding.params)
    if special and column.kind in METHODS[finding.method].kinds:
        return MaskRule(column.name, finding.method, dict(finding.params), finding.category)
    return suggest_rule(column, finding.category, finding.params)


def suggest_rule(column: Column, category_id: str, found_params: dict | None = None) -> MaskRule:
    """The recommended rule for a finding, adjusted to the column type and size."""
    from dbmasker.detect.rules import BY_ID

    category = BY_ID[category_id]
    method, params = category.method, dict(category.params)
    if category_id == "document":
        return MaskRule(column.name, method, {**params, **(found_params or {})}, category_id)
    if column.kind not in METHODS[method].kinds:
        method = "format_preserving" if column.kind in _NUMTEXT else "nullify"
        params = {}
    if method == "fixed" and column.kind != "string":
        method, params = "nullify", {}
    if method == "nullify" and not column.nullable:
        method, params = ("format_preserving", {}) if column.kind in _NUMTEXT else ("nullify", {})
    if method == "email" and column.max_length is not None and column.max_length < 20:
        method, params = "format_preserving", {}
    return MaskRule(column.name, method, params, category_id)
