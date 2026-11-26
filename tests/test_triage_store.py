import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from cwe_catalog import load_catalog  # noqa: E402
from triage_store import (TriageError, connect, embedding_text, fingerprint,  # noqa: E402
                          primary_cwe, resolve_db_path)


def finding(**over):
    f = {"id": "F-001", "title": "Order approval skips ownership", "finding_kind": "code",
         "attack_summary": "A customer approves another account's order.",
         "root_causes": [{"file": "storefront/src/orders.py", "line": 42, "scope": "approve_order", "mechanism": "m"}],
         "trace": [{"kind": "entrypoint", "file": "storefront/src/api.py", "line": 3, "scope": "post_approve", "description": "d"},
                   {"kind": "sink", "file": "storefront/src/orders.py", "line": 44, "scope": "OrderService.commit(order, user)", "description": "d"}],
         "cwe_relations": [{"cwe_id": 639, "role": "primary", "review": "confirmed"}]}
    f.update(over); return f


def test_fingerprint_ignores_line_and_normalizes_path_and_signature():
    a = finding()
    b = finding(root_causes=[{**a["root_causes"][0], "file": "./storefront\\src/orders.py", "line": 57}],
                trace=[a["trace"][0], {**a["trace"][1], "line": 90, "scope": "  OrderService.commit  "}])
    assert fingerprint(a) == fingerprint(b)
    assert fingerprint(a).startswith("v1:") and len(fingerprint(a)) == 3 + 64
    assert fingerprint(a) != fingerprint(finding(finding_kind="chain"))
    assert fingerprint(a) != fingerprint(finding(root_causes=[{**a["root_causes"][0], "file": "storefront/src/Orders.py"}]))  # case kept


def test_primary_cwe_is_not_part_of_fingerprint():
    a, b = finding(), finding(cwe_relations=[{"cwe_id": 284, "role": "primary", "review": "corrected"}])
    assert fingerprint(a) == fingerprint(b)
    assert (primary_cwe(a), primary_cwe(b)) == (639, 284)
    assert primary_cwe(finding(cwe_relations=[{"cwe_id": None, "role": "primary", "review": "no_precise_cwe"}])) is None
    assert primary_cwe(finding(cwe_relations=[{"cwe_id": 287, "role": "step", "primitive_id": "P-1"}])) is None


def test_embedding_text_lists_title_summary_functions_and_cwe_names():
    text = embedding_text(finding(), load_catalog())
    assert text == ("Order approval skips ownership\nA customer approves another account's order.\n"
                    "Functions: approve_order\nCWE: CWE-639 Authorization Bypass Through User-Controlled Key")


def test_fingerprint_and_text_tolerate_legacy_finding():
    legacy = finding(trace=[{"kind": "entrypoint", "file": "a.py", "line": 1, "scope": "x", "description": "d"}])
    del legacy["cwe_relations"]; del legacy["attack_summary"]
    assert fingerprint(legacy).startswith("v1:")        # function falls back to root_causes[0].scope
    assert primary_cwe(legacy) is None
    assert embedding_text(legacy, load_catalog()) == "Order approval skips ownership\nFunctions: approve_order"


def test_connect_creates_schema_wal_and_cwe_table(tmp_path):
    con = connect(tmp_path / "triage" / "triage.db")
    assert con.execute("PRAGMA user_version").fetchone()[0] == 1
    assert con.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")} >= {"cwe", "finding", "mark"}
    name, version = con.execute("SELECT name, catalog_version FROM cwe WHERE cwe_id=89").fetchone()
    assert name.startswith("Improper Neutralization") and version == load_catalog().version
    con.close(); connect(tmp_path / "triage" / "triage.db").close()   # reopening is idempotent


def test_db_path_refuses_scans_and_target(tmp_path, monkeypatch):
    monkeypatch.setenv("VULNOPS_CONFIG_PATH", str(tmp_path / "missing.toml"))
    assert resolve_db_path(tmp_path) == tmp_path / "triage" / "triage.db"
    assert resolve_db_path(tmp_path, "elsewhere/t.db") == tmp_path / "elsewhere" / "t.db"
    for bad in ("scans/run/t.db", "target/t.db", "triage/../scans/t.db"):
        with pytest.raises(TriageError): resolve_db_path(tmp_path, bad)
    assert not (tmp_path / "scans").exists()


def _cfg(tmp_path, monkeypatch, text):
    cfg = tmp_path / "c.toml"
    cfg.write_text(text)
    monkeypatch.setenv("VULNOPS_CONFIG_PATH", str(cfg))


def test_db_path_reads_config(tmp_path, monkeypatch):
    _cfg(tmp_path, monkeypatch, '[harness.triage]\ndb_path = "elsewhere/t.db"\n')
    assert resolve_db_path(tmp_path) == tmp_path / "elsewhere" / "t.db"


@pytest.mark.parametrize("text", ["[harness.triage\n", "[harness.triage]\ndb_path = 5\n"])
def test_db_path_bad_config_raises(tmp_path, monkeypatch, text):
    _cfg(tmp_path, monkeypatch, text)
    with pytest.raises(TriageError): resolve_db_path(tmp_path)
