"""A synthetic telecom database. Every value is generated: none belongs to a person."""

from __future__ import annotations

import random

import psycopg
from psycopg import sql

NAMES = "Aysel Leyla Nigar Sevinc Gunel Elvin Tural Rashad Orkhan Farid".split()
SURNAMES = "Demo Sample Example Synthetic Placeholder Fictional".split()

DDL = """
CREATE SCHEMA crm; CREATE SCHEMA billing; CREATE SCHEMA network;
CREATE TABLE crm.customers (customer_id bigint PRIMARY KEY, first_name varchar(60), last_name varchar(60),
    fin_code varchar(7), email varchar(120) UNIQUE, birth_date date, address varchar(200), status varchar(10));
CREATE TABLE crm.contracts (contract_id bigint PRIMARY KEY, customer_id bigint NOT NULL REFERENCES crm.customers,
    msisdn varchar(20), tariff_code varchar(12), signed_on date);
CREATE TABLE crm.notes (note_id bigint PRIMARY KEY, customer_id bigint REFERENCES crm.customers, note_text text);
CREATE TABLE billing.payments (payment_id bigint PRIMARY KEY, contract_id bigint REFERENCES crm.contracts,
    card_number varchar(19), amount numeric(12, 2), paid_at timestamp);
CREATE TABLE billing.accounts (account_id bigint PRIMARY KEY, customer_id bigint REFERENCES crm.customers,
    iban varchar(34), balance numeric(12, 2));
CREATE TABLE network.sim_cards (sim_id bigint PRIMARY KEY, iccid varchar(20), imsi varchar(15), msisdn varchar(20));
CREATE TABLE network.cdr (cdr_id bigint PRIMARY KEY, a_number varchar(20), b_number varchar(20), cell_id varchar(12),
    started_at timestamp, seconds int);
CREATE TABLE network.cell_sites (site_id int PRIMARY KEY, site_code varchar(12), technology varchar(4));
"""


def _luhn(body: str) -> str:
    total = sum(sum(divmod(int(d) * (2 - i % 2), 10)) for i, d in enumerate(reversed(body)))
    return body + str(-total % 10)


def _iban(number: int) -> str:
    body = f"DEMO{number:020}"
    digits = "".join(str(int(c, 36)) for c in body + "AZ00")
    return f"AZ{98 - int(digits) % 97:02}{body}"


def create(host: str, port: int, name: str, user: str, password: str, rows: int = 2000) -> None:
    """Creates ``name`` again. Only ever called for a database of the test containers."""
    if not name.startswith("dbm_demo"):
        raise ValueError("demo databases are called dbm_demo...")
    with psycopg.connect(host=host, port=port, dbname="postgres", user=user, password=password, autocommit=True) as c:
        c.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name)))
        c.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    r = random.Random(7)
    phone = [f"+99450{r.randrange(10**6, 10**7)}" for _ in range(rows)]
    data = {
        "crm.customers": [(i, r.choice(NAMES), r.choice(SURNAMES), "".join(r.choices("0123456789ABCDEFGH", k=7)),
                           f"user{i}@example.az", f"19{r.randrange(60, 99)}-0{r.randrange(1, 9)}-1{r.randrange(10)}",
                           f"Demo street {i}", "ACTIVE") for i in range(rows)],
        "crm.contracts": [(i, i, phone[i], f"T{i % 9}", "2024-01-15") for i in range(rows)],
        "crm.notes": [(i, i, f"Customer called from {phone[i]}, asked about the bill" if i % 3 else "No contact")
                      for i in range(rows)],
        "billing.payments": [(i, i % rows, _luhn(f"400000{r.randrange(10**8, 10**9)}"), i % 90, "2025-05-01 10:00")
                             for i in range(rows * 5)],
        "billing.accounts": [(i, i, _iban(i), i % 100) for i in range(rows)],
        "network.sim_cards": [(i, _luhn(f"8999401{r.randrange(10**10, 10**11)}"), f"40001{r.randrange(10**9, 10**10)}",
                               phone[i]) for i in range(rows)],
        "network.cdr": [(i, r.choice(phone), r.choice(phone), f"4000{i % 700}", "2025-06-01 12:00", i % 600)
                        for i in range(rows * 20)],
        "network.cell_sites": [(i, f"SITE{i:04}", "LTE") for i in range(50)],
    }
    with psycopg.connect(host=host, port=port, dbname=name, user=user, password=password) as c:
        c.execute(DDL)
        for table, values in data.items():
            with c.cursor() as cursor, cursor.copy(sql.SQL("COPY {} FROM STDIN").format(
                    sql.Identifier(*table.split(".")))) as copy:
                for row in values:
                    copy.write_row(row)
        c.execute("ANALYZE")


def drop(host: str, port: int, name: str, user: str, password: str) -> None:
    if not name.startswith("dbm_demo"):
        raise ValueError("demo databases are called dbm_demo...")
    with psycopg.connect(host=host, port=port, dbname="postgres", user=user, password=password, autocommit=True) as c:
        c.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name)))
