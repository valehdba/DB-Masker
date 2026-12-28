import datetime as dt
from decimal import Decimal

import pytest

from dbmasker.detect import validators as v
from dbmasker.detect.rules import match_name
from dbmasker.detect.scanner import analyze_column
from dbmasker.engine.state import decode_key, encode_key
from dbmasker.masking import lists
from dbmasker.masking.methods import Keyed, Masker, MaskingError, scramble, suggest_rule
from dbmasker.models import Column, MaskRule, Table

SECRET = b"test-secret"


def col(kind="string", **kw):
    return Column("c", kw.pop("data_type", kind), kind, **kw)


def mask(method, value, column=None, category="x", **params):
    return Masker(MaskRule("c", method, params, category), column or col(), SECRET)(value)


def test_format_preserving_keeps_shape_and_is_injective():
    keyed = Keyed(SECRET, "d")
    inputs = [f"AB-{i:04d}" for i in range(10_000)]
    outputs = [scramble(x, keyed) for x in inputs]
    assert len(set(outputs)) == len(inputs)
    assert all(o[2] == "-" and o[:2].isupper() and o[3:].isdigit() for o in outputs)


def test_format_preserving_int_keeps_length_and_type_range():
    column = col("int", int_max=2**31 - 1)
    values = [1_000_000_000 + i * 997 for i in range(2000)]
    out = [mask("format_preserving", x, column) for x in values]
    assert len(set(out)) == len(values)
    assert all(1_000_000_000 <= x <= 2**31 - 1 for x in out)


@pytest.mark.parametrize("text", ["İlkin Şəfi", "Əli-123", "日本語 42", "ß"])
def test_non_ascii_does_not_crash(text):
    assert len(mask("format_preserving", text)) == len(text)


def test_deterministic_and_null_safe():
    assert mask("email", "a@b.com") == mask("email", "a@b.com")
    assert mask("email", "a@b.com") != mask("email", "c@b.com")
    assert mask("first_name", None) is None
    assert mask("first_name", "") == ""


def test_checksummed_methods():
    assert v.is_credit_card(mask("credit_card", "4111 1111 1111 1111"))
    assert mask("credit_card", "4111111111111111").startswith("411111")
    assert v.is_iban(mask("iban", "AZ21NABZ00000000137010001944"))
    assert v.is_tckn(mask("tckn", "10000000146"))


def test_phone_keeps_prefix_and_shape():
    out = mask("phone", "+994 50 123 45 67")
    assert out.startswith("+994 50 ") and out != "+994 50 123 45 67" and len(out) == 17


def test_length_limits():
    assert len(mask("full_name", "x", col(max_length=5))) <= 5
    assert len(mask("email", "a@b.com", col(max_length=22))) <= 22
    with pytest.raises(MaskingError):
        mask("email", "a@b.com", col(max_length=10))


def test_dates_and_numbers():
    day = dt.date(1990, 5, 17)
    shifted = mask("date_shift", day, col("date"), max_days=30)
    assert shifted != day and abs((shifted - day).days) <= 30
    assert mask("date_year", day, col("date")) == dt.date(1990, 1, 1)
    noisy = mask("number_noise", Decimal("1000.50"), col("decimal", precision=10, scale=2), percent=10)
    assert Decimal("900") <= noisy <= Decimal("1101") and noisy.as_tuple().exponent == -2
    assert 5 <= mask("random_number", 999, col("int"), min=5, max=9) <= 9


def test_scrub_and_custom_list(tmp_path):
    out = mask("text_scrub", "call +994501234567 or mail bob@corp.az on 2024-01-15")
    assert "bob@corp.az" not in out and "994501234567" not in out and "2024-01-15" in out
    path = tmp_path / "names.csv"
    path.write_text("Zed\nYan\n", encoding="utf-8")
    assert mask("custom_list", "anything", list=str(path)) in ("Zed", "Yan")
    lists.save_user_list("mine", ["Q"])
    assert mask("custom_list", "anything", list="mine") == "Q"


def test_detection_by_name_and_value():
    for name in ("email", "CustomerEMail", "E_MAIL", "eposta"):
        assert match_name(name, "t")[0].id == "email", name
    assert match_name("soyad", "t")[0].id == "last_name"
    assert match_name("name", "customers")[0].id == "full_name"
    assert match_name("name", "products") is None
    table = Table("s", "t")
    cards = ["4111111111111111", "5500005555555559"] * 5
    assert analyze_column(table, col(data_type="text"), cards).category == "credit_card"
    hidden = Column("col7", "text", "string")
    assert analyze_column(table, hidden, ["a@x.com", "b@y.org"] * 5).category == "email"
    assert analyze_column(table, Column("qty", "int", "int"), [1, 2, 3]) is None


def test_suggest_rule_respects_constraints():
    assert suggest_rule(col(nullable=False, max_length=4), "cvv").method == "format_preserving"
    assert suggest_rule(col("int"), "email").method == "format_preserving"


def test_checkpoint_key_roundtrip():
    key = (1, "a", Decimal("1.5"), dt.date(2020, 1, 2), dt.datetime(2020, 1, 2, 3, 4, 5, 6), b"\x01")
    assert decode_key(encode_key(key)) == key
