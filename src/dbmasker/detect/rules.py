"""Sensitive data categories: name dictionaries (EN, AZ, TR, RU translit), validators and advice."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field

from dbmasker.detect import validators as v


@dataclass(frozen=True)
class Category:
    id: str
    label: str
    names: str  # regex searched in the normalized column name "_a_b_c_"
    method: str
    advice: str
    kinds: tuple[str, ...] = ("string",)
    params: dict = field(default_factory=dict)
    validator: Callable[[str], bool] | None = None
    strong_value: bool = False  # the validator alone is enough (checksums, unambiguous shapes)

    @property
    def sensitivity(self) -> str:
        return LEVELS.get(self.id, "normal")


_CRITICAL = {"password", "credit_card", "cvv", "iban", "bank_account", "ssn", "tckn", "national_id", "passport",
             "health"}
_HIGH = {"email", "phone", "full_name", "birth_date", "address", "tax_id", "document", "free_text", "imsi", "iccid",
         "imei", "imeisv", "eid", "coordinates", "cell", "customer_key", "ambiguous_pin"}
#: How bad a leak would be. Custom rules add themselves.
LEVELS = {**dict.fromkeys(("city", "postal_code", "username", "mac"), "low"), **dict.fromkeys(_HIGH, "high"),
          **dict.fromkeys(_CRITICAL, "critical")}


def _t(*tokens: str) -> str:
    """Match whole underscore-separated tokens."""
    return "_(" + "|".join(tokens) + ")_"


# Order matters: the first name match wins, so specific categories come first.
CATEGORIES: list[Category] = [
    Category(
        "password", "Password / secret",
        _t("password", "passwd", "pwd", "pass_hash", "password_hash", "parol", "sifre", "secret",
           "secret_key", "api_key", "apikey", "token", "access_token", "refresh_token", "private_key",
           "salt", "pin", "pin_code"),
        "fixed", "Never keep real secrets in non-production. Replace with one known test value.",
        params={"value": "MASKED"}, validator=v.is_secret, strong_value=True,
    ),
    Category(
        "credit_card", "Payment card number",
        _t("card_number", "card_no", "cardno", "cardnumber", "credit_card", "creditcard", "cc_number",
           "ccnum", "pan", "kart_nomresi", "kart_no"),
        "credit_card",
        "PCI DSS: PAN must be unreadable outside production. Luhn-valid replacement keeps applications working.",
        kinds=("string", "int", "decimal"), validator=v.is_credit_card, strong_value=True,
    ),
    Category(
        "cvv", "Card security code", _t("cvv", "cvv2", "cvc", "cvc2", "card_code"), "nullify",
        "PCI DSS forbids storing CVV after authorization: remove it entirely.",
        kinds=("string", "int", "decimal"),
    ),
    Category(
        "iban", "IBAN", _t("iban", "iban_no", "iban_number"), "iban",
        "Replace with a checksum-valid IBAN of the same country.", validator=v.is_iban, strong_value=True,
    ),
    Category(
        "bank_account", "Bank account",
        _t("account_number", "account_no", "bank_account", "acc_no", "hesab", "hesab_nomresi",
           "swift", "routing_number"),
        "format_preserving", "Format-preserving replacement keeps length and uniqueness.",
        kinds=("string", "int", "decimal"),
    ),
    Category(
        "email", "Email address",
        _t("email", "e_mail", "mail", "email_address", "eposta", "e_posta", "elektron_poct", "poct"),
        "email", "Deterministic fake addresses on a reserved domain so no real mail can be sent.",
        validator=v.is_email, strong_value=True,
    ),
    Category(
        "phone", "Phone number",
        _t("phone", "phone_number", "phone_no", "mobile", "mobile_number", "msisdn", "tel", "telefon",
           "telephone", "fax", "gsm", "mobil", "cep_tel", "elaqe_nomresi"),
        "phone", "Keep the country/operator prefix, replace the subscriber digits.",
        kinds=("string", "int", "decimal"), validator=v.is_phone,
    ),
    Category(
        "ssn", "Social security number", _t("ssn", "social_security", "social_security_number", "ssn_no"),
        "format_preserving", "Format-preserving replacement.",
        kinds=("string", "int", "decimal"), validator=v.is_ssn, strong_value=True,
    ),
    Category(
        "tckn", "Turkish national ID (TCKN)", _t("tckn", "tc_kimlik", "tc_kimlik_no", "kimlik_no", "tc_no"),
        "tckn", "Checksum-valid fake identity numbers.",
        kinds=("string", "int", "decimal"), validator=v.is_tckn,
    ),
    Category(
        "national_id", "National / personal ID",
        _t("fin", "fin_code", "fin_kod", "fincode", "national_id", "personal_id", "person_id_number",
           "sexsiyyet", "sv_no", "seria_no", "id_card", "id_card_number", "identity_number", "pinfl", "snils"),
        "format_preserving", "Direct identifier (GDPR Art. 87, AZ Law on Personal Data). Keep format only.",
        kinds=("string", "int", "decimal"), validator=v.is_az_fin,
    ),
    Category(
        "passport", "Passport number", _t("passport", "passport_no", "passport_number", "pasport"),
        "format_preserving", "Direct identifier: replace while keeping the document format.",
        validator=v.is_passport,
    ),
    Category(
        "tax_id", "Tax ID", _t("voen", "tax_id", "tin", "vat_number", "inn", "vergi_no"),
        "format_preserving", "Format-preserving replacement.", kinds=("string", "int", "decimal"),
    ),
    Category(
        "birth_date", "Date of birth",
        _t("birth_date", "birthdate", "date_of_birth", "dob", "birthday", "dogum_tarixi", "dogum_tarihi",
           "tevellud", "data_rojdeniya"),
        "date_shift", "Quasi-identifier: shift by a random number of days, age distribution stays realistic.",
        kinds=("date", "datetime"), params={"max_days": 365},
    ),
    Category(
        "first_name", "First name",
        _t("first_name", "firstname", "fname", "given_name", "ad", "adi", "isim", "imya", "middle_name",
           "father_name", "ata_adi", "patronymic", "otchestvo"),
        "first_name", "Deterministic replacement from a name list.",
    ),
    Category(
        "last_name", "Last name",
        _t("last_name", "lastname", "lname", "surname", "family_name", "soyad", "soyadi", "soyisim", "familiya"),
        "last_name", "Deterministic replacement from a surname list.",
    ),
    Category(
        "full_name", "Person name",
        _t("full_name", "fullname", "customer_name", "client_name", "employee_name", "person_name",
           "patient_name", "contact_name", "cardholder", "card_holder", "holder_name", "owner_name",
           "ad_soyad", "soyad_ad", "ad_soyad_ata_adi", "musteri_adi", "fio"),
        "full_name", "Deterministic replacement from name lists.",
    ),
    Category(
        "username", "Login / user name", _t("username", "user_name", "login", "login_name", "nickname"),
        "format_preserving", "Format-preserving keeps uniqueness so logins still work in tests.",
    ),
    Category(
        "address", "Postal address",
        _t("address", "addr", "street", "address_line", "address_line1", "address_line2", "home_address",
           "unvan", "adres", "kuce"),
        "address", "Replace with a synthetic street address.",
    ),
    Category(
        "postal_code", "Postal code", _t("zip", "zipcode", "zip_code", "postal_code", "postcode", "poct_indeksi"),
        "format_preserving", "Quasi-identifier.", kinds=("string", "int", "decimal"),
    ),
    Category(
        "city", "City", _t("city", "town", "sheher", "seher", "sehir", "birth_place", "dogum_yeri"),
        "city", "Quasi-identifier: replace from a city list.",
    ),
    Category(
        "ip", "IP address", _t("ip", "ip_address", "ip_addr", "client_ip", "remote_ip", "remote_addr"),
        "format_preserving", "Online identifier under GDPR.", validator=v.is_ip, strong_value=True,
    ),
    Category(
        "mac", "MAC address", _t("mac", "mac_address", "mac_addr"), "format_preserving",
        "Device identifier.", validator=v.is_mac, strong_value=True,
    ),
    Category(
        "salary", "Salary / income",
        _t("salary", "income", "wage", "bonus", "maas", "maash", "emek_haqqi", "compensation", "balance"),
        "number_noise", "Financial data: add noise so totals stay plausible.",
        kinds=("int", "decimal"), params={"percent": 20},
    ),
    Category(
        "health", "Health / special category",
        _t("diagnosis", "disease", "medical_history", "blood_type", "blood_group", "disability", "diaqnoz",
           "religion", "ethnicity", "nationality"),
        "fixed", "Special category data (GDPR Art. 9): remove the real content.",
        params={"value": "N/A"},
    ),
    Category(
        "license_plate", "Vehicle / driver licence",
        _t("license_plate", "plate_number", "car_number", "vin", "driver_license", "driving_license",
           "dovlet_nomre_nisani", "avtomobil_nomresi", "qeydiyyat_nisani"),
        "format_preserving", "Identifier: keep format only.",
    ),
    Category(
        "free_text", "Free text",
        _t("comment", "comments", "notes", "note", "description", "remarks", "message", "qeyd", "aciklama"),
        "text_scrub", "Free text often hides emails, phones and card numbers: scrub them in place.",
    ),
    Category(
        "document", "JSON / XML with personal data", "(?!)",  # found by content only
        "document", "Sensitive fields inside the document: mask each one, keep the structure.",
        kinds=("string", "json", "xml"),
    ),
]

_NUMTEXT = ("string", "int", "decimal")

#: Found only with the AZ telecom profile, see az_telecom.py.
TELECOM: list[Category] = [
    Category("imeisv", "IMEI with software version", _t("imeisv", "imei_sv"), "check_id",
             "Keep the device type, replace the serial number.", kinds=_NUMTEXT,
             params={"keep_prefix": 8, "check": "none"}, validator=v.is_imeisv),
    Category("imei", "Device number (IMEI)", _t("imei", "imei_no", "device_imei"), "check_id",
             "Keep the device type (TAC), replace the serial number, recalculate the Luhn digit.", kinds=_NUMTEXT,
             params={"keep_prefix": 8, "check": "luhn"}, validator=v.is_imei),
    Category("imsi", "SIM subscriber identity (IMSI)", _t("imsi", "imsi_no", "imsi_number"), "check_id",
             "Keep country and network code, replace the subscriber part.", kinds=_NUMTEXT,
             params={"keep_prefix": 5, "check": "none"}, validator=v.is_imsi),
    Category("iccid", "SIM card number (ICCID)", _t("iccid", "sim_no", "sim_number", "sim_serial"), "check_id",
             "Keep the issuer, replace the serial number, recalculate the Luhn digit.", kinds=_NUMTEXT,
             params={"keep_prefix": 7, "check": "luhn"}, validator=v.is_iccid),
    Category("eid", "eSIM identity (EID)", _t("eid", "euicc_id"), "check_id",
             "Keep the issuer, replace the serial number, recalculate the check digits.", kinds=_NUMTEXT,
             params={"keep_prefix": 8, "check": "mod97"}, validator=v.is_eid),
    Category("coordinates", "Geographic coordinate",
             _t("latitude", "longitude", "lat", "lon", "lng", "site_latitude", "site_longitude", "geo_lat",
                "geo_lon"), "nullify",
             "A coordinate identifies a person's place only as a pair, and changing one half invents a place. "
             "No supported method keeps pairs valid: set both to NULL or exclude them with a reason.",
             kinds=("string", "int", "decimal", "float")),
    Category("cell", "Cell or area identifier", _t("cell_id", "cellid", "lac", "cgi", "ecgi", "cell_global_id"),
             "format_preserving", "Reveals location together with a subscriber. Usually also a technical key: decide "
             "for all related tables together.", kinds=_NUMTEXT),
    Category("customer_key", "Customer or contract key",
             _t("customer_id", "cust_id", "custcode", "cust_code", "co_id", "contract_id", "contract_no",
                "subscriber_id", "subs_id"),
             "format_preserving", "A technical key may be referenced without a foreign key: review the logical "
             "relationships first, then mask every member of the group together, or exclude it with a reason.",
             kinds=_NUMTEXT),
    Category("ambiguous_pin", "PIN (identity or secret)", "(?!)", "format_preserving",
             "In Azerbaijan PIN may be the personal identity code (FIN) or an authentication secret: decide which.",
             kinds=_NUMTEXT),
]

BY_ID = {c.id: c for c in [*CATEGORIES, *TELECOM]}

_PERSON_TABLE = re.compile(
    _t("user", "users", "customer", "customers", "client", "clients", "person", "persons", "people",
       "employee", "employees", "patient", "patients", "student", "students", "contact", "contacts",
       "member", "members", "staff", "musteri", "musteriler", "isciler", "personal")
)


def normalize(name: str) -> str:
    """``CustomerEMail`` / ``CUSTOMER_EMAIL`` / ``customer-email`` -> ``_customer_e_mail_``."""
    s = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name)
    s = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", "_", s)
    s = s.lower().translate(str.maketrans("əıöüğşçİ", "eiougsci"))
    s = re.sub(r"[^a-z0-9]+", "_", s).strip("_")
    return f"_{s}_"


def match_name(column: str, table: str) -> tuple[Category, float] | None:
    """Return the category suggested by the names and how sure that makes us (0..1)."""
    candidates = [normalize(column)]
    flat = f"_{column.lower()}_"  # catches EMail-style names that camel splitting breaks apart
    if flat not in candidates:
        candidates.append(flat)
    # also try without trailing digits: phone2, address1
    candidates.append(re.sub(r"\d+_$", "_", candidates[0]))
    for category in CATEGORIES:
        if any(re.search(category.names, c) for c in candidates):
            score = 0.55 if category.id == "free_text" else 0.7
            return category, score
    if re.search(r"_name_$", candidates[0]) and candidates[0] == "_name_" and _PERSON_TABLE.search(normalize(table)):
        return BY_ID["full_name"], 0.6
    return None
