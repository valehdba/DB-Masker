"""JSON and XML: in place rewriting, discovery and masking on real column types."""

import json
from xml.dom import minidom

import pytest
from support import ApprovedRunner
from test_integration import ENGINES, Boom, Db, options

from dbmasker.detect.scanner import scan
from dbmasker.engine import runner as runner_module
from dbmasker.engine.state import JobState
from dbmasker.masking import documents
from dbmasker.masking.methods import Masker, MaskingError, suggest_rule
from dbmasker.models import Column, MaskPlan, MaskRule

SECRET = b"s" * 32


def masker(fields, **params):
    rule = MaskRule("doc", "document", {"fields": [{"path": p, "method": m, "category": c}
                                                    for p, m, c in fields], **params}, "document")
    return Masker(rule, Column("doc", "text", "string"), SECRET)


def test_json_rewrite_touches_only_the_targets():
    text = ('{"b": 1.10, "a":{"email":"a@corp.az","tags":["x", "y"]},\n'
            ' "big": 123456789012345678901234567890, "ok": true, "email": null}')
    out = masker([("/a/email", "email", "email")])(text)
    masked = json.loads(out)["a"]["email"]
    assert masked.endswith("@example.com")
    assert out == text.replace("a@corp.az", masked)  # order, spacing and numbers untouched
    column = Masker(MaskRule("e", "email", {}, "email"), Column("e", "text", "string"), SECRET)
    assert masked == column("a@corp.az")  # equal values mask equally inside and outside documents


def test_json_arrays_numbers_dates_and_null():
    fields = [("/people/*/phone", "phone", "phone"), ("/people/*/salary", "number_noise", "salary"),
              ("/people/*/born", "date_shift", "birth_date"), ("/people/*/pin", "nullify", "password"),
              ("/people/*/id", "hash", "national_id")]
    text = json.dumps({"people": [{"phone": "+994501234567", "salary": 2500, "born": "1985-03-12",
                                   "pin": 1234, "id": 5551234}]})
    person = json.loads(masker(fields)(text))["people"][0]
    assert person["phone"].startswith("+9945") and person["phone"] != "+994501234567"
    assert isinstance(person["salary"], int) and person["salary"] != 2500
    assert person["born"] != "1985-03-12" and len(person["born"]) == 10
    assert person["pin"] is None
    assert isinstance(person["id"], int) and person["id"] != 5551234  # hash does not fit: same shape


def test_xml_rewrite_keeps_structure():
    text = ('<?xml version="1.0"?>\n<p:root xmlns:p="urn:x"><!-- call boss@corp.az -->'
            '<user phone="+994501234567" note=\'a&amp;b\'><email>a&#64;corp.az</email>'
            '<bio><![CDATA[write to me@corp.az <now>]]></bio><empty/></user></p:root>')
    out = masker([("/p:root/user/@phone", "phone", "phone"),
                  ("/p:root/user/email", "email", "email")])(text)
    minidom.parseString(out)
    assert "corp.az" not in out and "+994501234567" not in out
    assert "note='a&amp;b'" in out and "<empty/>" in out and 'xmlns:p="urn:x"' in out
    assert "<![CDATA[write to " in out and "<now>]]>" in out


def test_keys_that_are_data_become_wildcards():
    found = documents.leaves('{"a@corp.az": {"name": "x"}, "994501234567": 1}')
    assert [leaf.path for leaf in found] == ["/*/name", "/*"]


@pytest.mark.parametrize("bad", ['{"a": ', "plain text a@corp.az", "<a><b></a>",
                                 '<!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>'])
def test_broken_documents_never_pass_through(bad):
    with pytest.raises(MaskingError):
        masker([])(bad)
    assert masker([], invalid_values="mask")(bad) == "MASKED"


def test_document_must_fit_its_column():
    rule = MaskRule("doc", "document", {"fields": [{"path": "/e", "method": "email"}]}, "document")
    with pytest.raises(MaskingError, match="fit"):
        Masker(rule, Column("doc", "text", "string", max_length=20), SECRET)('{"e":"a@b.az"}')


# -- real databases ---------------------------------------------------------------

TYPES = {
    "postgresql": {"js": "jsonb", "js2": "json", "x": "xml", "txt": "text"},
    "mysql": {"js": "JSON", "txt": "LONGTEXT"},
    "mssql": {"x": "xml", "txt": "nvarchar(max)"},
    "oracle": {"js": "JSON", "x": "XMLTYPE", "txt": "CLOB"},
}
DOCS = 700


def json_doc(i, padding=0):
    return json.dumps({"customer": {"first_name": f"Person{i}", "email": f"person{i}@corp.az",
                                    "phone": f"+99450{i:07d}"},
                       "note": f"mail boss{i}@corp.az", "order": i, "pad": "z " * padding})


def xml_doc(i, padding=0):
    return (f'<customer phone="+99450{i:07d}"><email>person{i}@corp.az</email><order>{i}</order>'
            f'<note>mail boss{i}@corp.az</note><pad>{"z " * padding}</pad></customer>')


def build(db, name, keyed=True):
    types = TYPES[db.engine]
    db.drop(name)
    columns = [f"{db.q('id')} {'NUMBER(10)' if db.engine == 'oracle' else 'INT'} NOT NULL"
               f"{' PRIMARY KEY' if keyed else ''}"]
    columns += [f"{db.q(c)} {t}" for c, t in types.items()]
    db.adapter.execute(f"CREATE TABLE {db.t(name)} ({', '.join(columns)})")
    names = ", ".join(db.q(c) for c in ["id", *types])
    marks = ["\x00"] + ["XMLTYPE(\x00)" if db.engine == "oracle" and c == "x" else "\x00" for c in types]
    rows = []
    for i in range(DOCS):
        padding = 20_000 if i < 3 else 0  # a few documents over 32 KB
        rows.append((i, *[(xml_doc if c == "x" else json_doc)(i, padding) for c in types]))
    for start in range(0, len(rows), 100):
        db.adapter.execute_many(
            f"INSERT INTO {db.t(name)} ({names}) VALUES ({', '.join(marks)})", rows[start : start + 100])
    db.adapter.commit()


@pytest.fixture(params=ENGINES)
def db(request, monkeypatch):
    database = Db(request.param)
    with monkeypatch.context() as patch:
        if request.param == "oracle" and database.adapter.version < 21:  # no native JSON type
            patch.setitem(TYPES, "oracle", {"x": "XMLTYPE", "txt": "CLOB"})
        yield database
    database.adapter.rollback()
    for job in JobState.unfinished():
        database.adapter.ensure_checkpoint_table()
        database.adapter.delete_checkpoints(job.job_id)
        job.delete()
    database.drop("dbm_t_docs")
    database.adapter.close()


def suggested(db, name):
    result = scan(db.adapter, [db.schema])
    tables = {t.name: t for t in result.tables}
    plan = MaskPlan()
    for f in result.findings:
        if f.table == db.n(name):
            plan.add(f.schema, f.table, suggest_rule(tables[f.table].column(f.column), f.category, f.params))
    db.adapter.rollback()
    return plan


def read_all(db, name):
    table = next(t for t in db.adapter.list_tables([db.schema]) if t.name == db.n(name))
    columns = [db.n("id"), *[db.n(c) for c in TYPES[db.engine]]]
    rows = [r for batch in db.adapter.stream_columns(table, columns, 100) for r in batch]
    db.adapter.rollback()
    return sorted(rows)


def assert_documents_masked(db, name):
    rows = read_all(db, name)
    assert len(rows) == DOCS
    for i, *values in rows:
        for column, text in zip(TYPES[db.engine], values, strict=True):
            assert "@corp.az" not in text and f"+99450{int(i):07d}" not in text, (column, i)
            assert f"Person{int(i)}\"" not in text
            if column == "x":
                root = minidom.parseString(text).documentElement
                assert root.getElementsByTagName("order")[0].firstChild.data == str(i)
            else:
                assert json.loads(text)["order"] == i


def test_scan_and_mask_documents(db):
    build(db, "dbm_t_docs")
    plan = suggested(db, "dbm_t_docs")
    rules = {r.column.lower(): r for t in plan.tables for r in t.rules}
    assert set(rules) == set(TYPES[db.engine])
    assert all(r.method == "document" for r in rules.values())
    paths = {f["path"] for r in rules.values() for f in r.params["fields"]}
    if "txt" in rules:
        assert {"/customer/email", "/customer/phone", "/customer/first_name"} <= paths
    if "x" in rules:
        assert {"/customer/email", "/customer/@phone"} <= paths
    preview = ApprovedRunner(db.config, plan, options(dry_run=True)).run()
    assert preview.ok, [t.error for t in preview.tables]
    result = ApprovedRunner(db.config, plan, options()).run()
    assert result.ok, ([t.error for t in result.tables], result.checks)
    assert_documents_masked(db, "dbm_t_docs")
    originals = [c for c in result.checks if c.name == "sampled originals"]
    assert len(originals) == len(rules) and all(c.status == "pass" for c in originals), originals


@pytest.mark.parametrize("local_journal", [False, True], ids=["db-checkpoint", "local-journal"])
def test_reformatted_documents_are_not_masked_twice(db, monkeypatch, local_journal):
    """The server may reformat what was written; crash recovery must still see the commit."""
    build(db, "dbm_t_docs")
    plan = suggested(db, "dbm_t_docs")
    if local_journal:
        monkeypatch.setattr(runner_module.JobRunner, "_setup_checkpoints", lambda self, a, i: False)
    with monkeypatch.context() as patch:
        if local_journal:  # die right after COMMIT, before the journal records it
            real = runner_module.JobRunner._save_state

            def save(self, table, **changes):
                if "rows" in changes:
                    raise Boom("crash")
                real(self, table, **changes)

            patch.setattr(runner_module.JobRunner, "_save_state", save)
        else:
            real_commit = runner_module.JobRunner._commit

            def commit(self, *args):
                real_commit(self, *args)
                raise Boom("crash")

            patch.setattr(runner_module.JobRunner, "_commit", commit)
        first = ApprovedRunner(db.config, plan, options(batch_size=100, workers=1)).run()
    assert not first.ok
    job = JobState.load(first.job_id)
    assert "corp.az" not in job.path.read_text()
    sizes = []
    real_update = type(db.adapter).update_batch

    def counting(self, table, keys, columns, rows):
        sizes.extend(int(key[0]) for key, _ in rows)
        real_update(self, table, keys, columns, rows)

    monkeypatch.setattr(type(db.adapter), "update_batch", counting)
    second = ApprovedRunner(db.config, plan, options(batch_size=100), resume=job).run()
    assert second.ok, ([t.error for t in second.tables], second.checks)
    assert sizes and min(sizes) == 100  # the committed first batch is not written again
    assert_documents_masked(db, "dbm_t_docs")


def test_documents_in_a_table_without_a_key(db):
    build(db, "dbm_t_docs", keyed=False)
    result = ApprovedRunner(db.config, suggested(db, "dbm_t_docs"), options()).run()
    assert result.ok, ([t.error for t in result.tables], result.checks)
    assert_documents_masked(db, "dbm_t_docs")
