import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from cwe_catalog import load_catalog  # noqa: E402
from triage_store import (TriageError, add_mark, connect, embedding_text, fingerprint,  # noqa: E402
                          import_marks, index_run, list_marks, primary_cwe, resolve_db_path, snapshot, status,
                          withdraw_mark, write_snapshot)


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
    assert con.execute("PRAGMA user_version").fetchone()[0] == 2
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


def scan(tmp_path, findings, run_id="run-1", application="shop"):
    base = tmp_path / f"scan-{run_id}"
    (base / "report").mkdir(parents=True)
    (base / "report/security-report.json").write_text(json.dumps(
        {"schema_version": "2.0", "run_id": run_id, "repository": application, "findings": findings}))
    return base


def test_index_run_reads_report_and_never_writes_into_scan(tmp_path):
    base = scan(tmp_path, [finding(), finding(id="F-002", finding_kind="dependency")])
    paths = lambda: sorted(base.rglob("*"))
    before_paths, before = paths(), {p: p.read_bytes() for p in base.rglob("*") if p.is_file()}
    con = connect(tmp_path / "t.db")
    assert index_run(con, base) == {"run_id": "run-1", "application": "shop", "indexed": 2}
    assert index_run(con, base)["indexed"] == 2                        # idempotent
    assert {p: p.read_bytes() for p in base.rglob("*") if p.is_file()} == before
    assert paths() == before_paths                                    # no new files or dirs either
    row = con.execute("SELECT application, primary_cwe, fingerprint FROM finding WHERE finding_id='F-001'").fetchone()
    assert row == ("shop", 639, fingerprint(finding()))


def test_index_run_rejects_missing_or_malformed_report(tmp_path):
    con = connect(tmp_path / "t.db")
    with pytest.raises(TriageError): index_run(con, tmp_path / "nope")
    bad = tmp_path / "bad"; (bad / "report").mkdir(parents=True)
    (bad / "report/security-report.json").write_text('{"run_id": "r"}')
    with pytest.raises(TriageError): index_run(con, bad)
    with pytest.raises(TriageError, match="run-1.*F-001"):
        index_run(con, scan(tmp_path, [finding(root_causes=[])]))
    noscope = [{"file": "a.py", "line": 1, "mechanism": "m"}]      # sink supplies fingerprint scope; embedding needs rc scope
    with pytest.raises(TriageError, match="run-2.*F-001"):
        index_run(con, scan(tmp_path, [finding(root_causes=noscope)], run_id="run-2"))
    with pytest.raises(TriageError, match="run-3.*F-001"):
        index_run(con, scan(tmp_path, [finding(root_causes=["x"])], run_id="run-3"))


def test_mark_requires_indexed_finding_and_reason(tmp_path):
    con = connect(tmp_path / "t.db"); index_run(con, scan(tmp_path, [finding()]))
    with pytest.raises(TriageError): add_mark(con, "run-1", "F-404", "ok")
    for reason in ("", "   "):
        with pytest.raises(TriageError): add_mark(con, "run-1", "F-001", reason)
    out = add_mark(con, "run-1", "F-001", "Compensating control: WAF rule 12")
    m = out["mark"]
    assert out["created"] and m["status"] == "accepted_risk" and m["application"] == "shop"
    assert m["fingerprint"] == fingerprint(finding()) and m["imported_from_export"] is False and m["withdrawn_at"] is None
    assert set(m) == {"mark_id", "application", "fingerprint", "origin_run_id", "origin_finding_id", "status",
                      "reason", "marked_at", "imported_from_export", "withdrawn_at"}


def test_one_active_mark_per_fingerprint_and_withdraw(tmp_path):
    con = connect(tmp_path / "t.db"); index_run(con, scan(tmp_path, [finding()]))
    first = add_mark(con, "run-1", "F-001", "reason A")["mark"]
    again = add_mark(con, "run-1", "F-001", "reason B")
    assert again == {"mark": first, "created": False}
    withdrawn = withdraw_mark(con, first["mark_id"])
    assert withdrawn["withdrawn_at"] is not None
    with pytest.raises(TriageError): withdraw_mark(con, first["mark_id"])
    with pytest.raises(TriageError): withdraw_mark(con, "no-such-id")
    assert add_mark(con, "run-1", "F-001", "reason C")["created"]       # re-accept after withdraw
    assert len(list_marks(con, "shop")) == 1 and len(list_marks(con, "shop", include_withdrawn=True)) == 2
    assert list_marks(con, "other") == []


def test_marks_cannot_be_deleted_or_rewritten(tmp_path):
    con = connect(tmp_path / "t.db"); index_run(con, scan(tmp_path, [finding()]))
    mid = add_mark(con, "run-1", "F-001", "reason")["mark"]["mark_id"]
    for sql in ("DELETE FROM mark", "UPDATE mark SET reason='x'", "UPDATE mark SET status='false_alarm'"):
        with pytest.raises(sqlite3.DatabaseError): con.execute(sql)
    withdraw_mark(con, mid)
    with pytest.raises(sqlite3.DatabaseError): con.execute("UPDATE mark SET withdrawn_at=NULL")


def test_cli_mark_list_withdraw_json_contract(tmp_path):
    base = scan(tmp_path, [finding()]); db = tmp_path / "t.db"
    run = lambda *a: subprocess.run([sys.executable, str(ROOT / "scripts/triage_store.py"), "--db", str(db), *a],
                                    capture_output=True, text=True, env={**os.environ, "VULNOPS_CONFIG_PATH": str(ROOT / "config.toml.example")})
    r = run("mark", "--run", str(base), "--finding", "F-001", "--reason", "accepted by risk board")
    assert r.returncode == 0, r.stdout + r.stderr
    mid = json.loads(r.stdout)["mark"]["mark_id"]
    assert [m["mark_id"] for m in json.loads(run("list", "--application", "shop").stdout)["marks"]] == [mid]
    assert json.loads(run("withdraw", mid).stdout)["withdrawn_at"]
    bad = run("mark", "--run", str(base), "--finding", "F-001", "--reason", " ")
    assert bad.returncode == 1 and "error" in json.loads(bad.stdout)


def export(*marks): return {"schema": "vulnops.triage-export.v1", "exported_at": "2026-11-26T10:00:00Z", "marks": list(marks)}
def item(**over):
    i = {"origin_run_id": "run-1", "origin_finding_id": "F-001", "fingerprint": fingerprint(finding()),
         "reason": "accepted by risk board", "marked_at": "2026-11-20T09:00:00Z", "withdrawn_at": None}
    i.update(over); return i

def test_import_creates_imported_marks_preserving_marked_at(tmp_path):
    con = connect(tmp_path / "t.db"); index_run(con, scan(tmp_path, [finding()]))
    out = import_marks(con, export(item()))
    [m] = list_marks(con, "shop")
    assert out == {"imported": [m["mark_id"]], "merged": [], "withdrawn": [], "skipped": []}
    assert m["imported_from_export"] is True and m["marked_at"] == "2026-11-20T09:00:00Z"

def test_import_merges_duplicates_by_fingerprint(tmp_path):
    con = connect(tmp_path / "t.db")
    index_run(con, scan(tmp_path / "a", [finding()], run_id="run-1"))
    index_run(con, scan(tmp_path / "b", [finding(root_causes=[{**finding()["root_causes"][0], "line": 80}])], run_id="run-2"))
    existing = add_mark(con, "run-1", "F-001", "local")["mark"]["mark_id"]
    out = import_marks(con, export(item(), item(origin_run_id="run-2")))   # same fingerprint, two runs
    assert out == {"imported": [], "merged": [existing, existing], "withdrawn": [], "skipped": []}
    assert len(list_marks(con, include_withdrawn=True)) == 1

def test_import_rejects_fingerprint_mismatch_and_unknown_origin(tmp_path):
    con = connect(tmp_path / "t.db"); index_run(con, scan(tmp_path, [finding()]))
    with pytest.raises(TriageError) as err:
        import_marks(con, export(item(), item(fingerprint="v1:" + "0" * 64), item(origin_finding_id="F-404"), item(reason="  ")))
    msg = str(err.value)
    assert "marks[1]" in msg and "marks[2]" in msg and "marks[3]" in msg and "marks[0]" not in msg
    assert list_marks(con, include_withdrawn=True) == []                    # atomic: nothing imported

def test_import_rejects_wrong_schema_and_skips_withdrawn(tmp_path):
    con = connect(tmp_path / "t.db"); index_run(con, scan(tmp_path, [finding()]))
    for doc in ({"schema": "other", "marks": []}, {"schema": "vulnops.triage-export.v1"}, []):
        with pytest.raises(TriageError): import_marks(con, doc)
    assert import_marks(con, export(item(withdrawn_at="2026-11-21T00:00:00Z"))) == {"imported": [], "merged": [], "withdrawn": [], "skipped": []}

def test_cli_import_indexes_runs_first(tmp_path):
    base = scan(tmp_path, [finding()]); db = tmp_path / "t.db"; f = tmp_path / "marks.json"
    f.write_text(json.dumps(export(item())))
    env = {**os.environ, "VULNOPS_CONFIG_PATH": str(ROOT / "config.toml.example")}
    def run(*a): return subprocess.run([sys.executable, str(ROOT / "scripts/triage_store.py"), "--db", str(db), *a],
                                       capture_output=True, text=True, env=env)
    r = run("import", str(f), "--run", str(base))
    assert r.returncode == 0, r.stdout + r.stderr
    assert len(json.loads(r.stdout)["imported"]) == 1
    f.write_text("{not json")
    for target in (f, tmp_path / "missing.json"):
        bad = run("import", str(target))
        assert bad.returncode == 1 and "error" in json.loads(bad.stdout)


# --- final-review fix wave ---

def test_fingerprint_separates_root_causes_sharing_a_sink():
    a = finding()
    b = finding(root_causes=[{**a["root_causes"][0], "line": 120, "scope": "render_note"}])
    assert fingerprint(a) != fingerprint(b)


def test_fingerprint_strips_only_the_last_call_signature():
    legacy = lambda scope: finding(trace=[], root_causes=[{**finding()["root_causes"][0], "scope": scope}])
    assert fingerprint(legacy("a(x).b(y)")) == fingerprint(legacy("a(x).b"))
    assert fingerprint(legacy("a(x).b(y)")) != fingerprint(legacy("a"))


def test_db_path_refuses_symlinked_scans_and_target_and_empty(tmp_path):
    root = tmp_path / "root"; root.mkdir()
    for name in ("scans", "target"):
        (tmp_path / f"real-{name}").mkdir()
        (root / name).symlink_to(tmp_path / f"real-{name}", target_is_directory=True)
        with pytest.raises(TriageError): resolve_db_path(root, f"{name}/x.db")
    with pytest.raises(TriageError): resolve_db_path(root, "")


def test_connect_refuses_newer_schema_and_refreshes_stale_catalog(tmp_path):
    db = tmp_path / "t.db"
    con = connect(db); con.execute("UPDATE cwe SET catalog_version='old'"); con.commit(); con.close()
    con = connect(db)
    assert {r[0] for r in con.execute("SELECT DISTINCT catalog_version FROM cwe")} == {load_catalog().version}
    con.execute("PRAGMA user_version = 3"); con.close()
    with pytest.raises(TriageError): connect(db)


def _cli(db, *a):
    return subprocess.Popen([sys.executable, str(ROOT / "scripts/triage_store.py"), "--db", str(db), *a],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            env={**os.environ, "VULNOPS_CONFIG_PATH": str(ROOT / "config.toml.example")})


def test_cli_corrupt_db_reports_json_error(tmp_path):
    db = tmp_path / "t.db"; db.write_bytes(b"this is not a sqlite database" * 100)
    out, err = _cli(db, "list").communicate()
    assert json.loads(out)["error"], err


def test_cli_concurrent_first_open_and_marks(tmp_path):
    for i in range(3):
        db, base = tmp_path / f"t{i}.db", scan(tmp_path / str(i), [finding()])
        procs = [_cli(db, "list") for _ in range(4)] + [_cli(db, "mark", "--run", str(base), "--finding", "F-001",
                                                              "--reason", "r") for _ in range(4)]
        results = [(p.communicate(), p.returncode) for p in procs]
        for (out, err), code in results:
            assert code == 0, out + err
            json.loads(out)
        marks = [json.loads(out) for (out, _), _ in results[4:]]
        assert sum(m["created"] for m in marks) == 1 and len({m["mark"]["mark_id"] for m in marks}) == 1


def test_import_applies_browser_withdrawal_of_older_active_mark(tmp_path):
    con = connect(tmp_path / "t.db"); index_run(con, scan(tmp_path, [finding()]))
    mid = add_mark(con, "run-1", "F-001", "local", marked_at="2026-11-20T09:00:00Z")["mark"]["mark_id"]
    late = item(withdrawn_at="2026-11-19T00:00:00Z")                       # withdrawal predates the mark: ignored
    assert import_marks(con, export(late)) == {"imported": [], "merged": [], "withdrawn": [], "skipped": []}
    out = import_marks(con, export(item(withdrawn_at="2026-11-21T00:00:00Z")))
    assert out == {"imported": [], "merged": [], "withdrawn": [mid], "skipped": []}
    [m] = list_marks(con, include_withdrawn=True)
    assert m["withdrawn_at"] == "2026-11-21T00:00:00Z"


def test_import_skips_marks_older_than_a_local_withdrawal(tmp_path):
    con = connect(tmp_path / "t.db"); index_run(con, scan(tmp_path, [finding()]))
    mid = add_mark(con, "run-1", "F-001", "local", marked_at="2026-11-10T00:00:00Z")["mark"]["mark_id"]
    con.execute("UPDATE mark SET withdrawn_at='2026-11-22T00:00:00Z' WHERE mark_id=?", (mid,)); con.commit()
    out = import_marks(con, export(item(), item(marked_at="2026-11-23T00:00:00Z")))
    assert out["skipped"] == ["marks[0]"] and len(out["imported"]) == 1 and out["withdrawn"] == []
    with pytest.raises(TriageError): import_marks(con, export(item(withdrawn_at=5)))


def test_import_compares_timestamps_of_mixed_precision_chronologically(tmp_path):
    con = connect(tmp_path / "t.db"); index_run(con, scan(tmp_path, [finding()]))
    mid = add_mark(con, "run-1", "F-001", "local", marked_at="2026-11-20T12:00:00Z")["mark"]["mark_id"]
    out = import_marks(con, export(item(withdrawn_at="2026-11-20T12:00:00.900Z")))   # browser ms, same second
    assert out["withdrawn"] == [mid]
    out = import_marks(con, export(item(marked_at="2026-11-20T12:00:01Z")))           # newer than that withdrawal
    assert len(out["imported"]) == 1 and out["skipped"] == []
    with pytest.raises(TriageError, match="ISO-8601"): import_marks(con, export(item(marked_at="yesterday")))


def test_import_names_a_stored_timestamp_without_offset(tmp_path):
    con = connect(tmp_path / "t.db"); index_run(con, scan(tmp_path, [finding()]))
    mid = add_mark(con, "run-1", "F-001", "local", marked_at="2026-11-20 12:00:00")["mark"]["mark_id"]   # legacy row
    with pytest.raises(TriageError, match=f"mark {mid} has a stored timestamp"):
        import_marks(con, export(item(withdrawn_at="2026-11-21T00:00:00Z")))


VECTORS = ROOT / "stake/tests/fixtures/fingerprint-vectors.json"


def test_status_reports_fingerprints_and_cross_run_marks(tmp_path):
    con = connect(tmp_path / "t.db")
    a = scan(tmp_path / "a", [finding()], run_id="run-1")
    b = scan(tmp_path / "b", [finding(root_causes=[{**finding()["root_causes"][0], "line": 99}]), finding(id="F-002", finding_kind="secret")], run_id="run-2")
    index_run(con, a); mark = add_mark(con, "run-1", "F-001", "accepted")["mark"]
    out = status(con, [b])
    assert [(e["run_id"], e["finding_id"]) for e in out["findings"]] == [("run-2", "F-001"), ("run-2", "F-002")]
    assert out["findings"][0]["mark"] == mark and out["findings"][1]["mark"] is None
    assert out["findings"][0]["fingerprint"] == fingerprint(finding()) and out["findings"][0]["application"] == "shop"


def test_cli_status_and_import_from_stdin(tmp_path):
    base = scan(tmp_path, [finding()]); db = tmp_path / "t.db"
    doc = {"schema": "vulnops.triage-export.v1", "exported_at": "2026-11-26T10:00:00Z", "marks": [
        {"origin_run_id": "run-1", "origin_finding_id": "F-001", "fingerprint": fingerprint(finding()),
         "reason": "risk board", "marked_at": "2026-11-20T09:00:00Z", "withdrawn_at": None}]}
    cli = lambda *a, stdin=None: subprocess.run([sys.executable, str(ROOT / "scripts/triage_store.py"), "--db", str(db), *a],
        input=stdin, capture_output=True, text=True, env={**os.environ, "VULNOPS_CONFIG_PATH": str(ROOT / "config.toml.example")})
    r = cli("import", "-", "--run", str(base), stdin=json.dumps(doc))
    assert r.returncode == 0, r.stdout + r.stderr
    assert len(json.loads(r.stdout)["imported"]) == 1
    s = json.loads(cli("status", "--run", str(base)).stdout)
    assert s["findings"][0]["mark"]["reason"] == "risk board"


def test_fingerprint_vectors_match_committed_file():
    vectors = json.loads(VECTORS.read_text(encoding="utf-8"))["vectors"]
    assert len(vectors) >= 8
    for v in vectors:
        assert fingerprint(v["finding"]) == v["fingerprint"], v["finding"]


def _validate_snapshot(doc):
    import importlib.util
    spec = importlib.util.spec_from_file_location("validator", ROOT / "scripts/validate-json.py")
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    schema = json.loads((ROOT / "schemas/v2/accepted-risk-snapshot.schema.json").read_text())
    assert module.Validator(schema).collect(doc, schema) == []


V1_FINDING = """CREATE TABLE finding (run_id TEXT NOT NULL, finding_id TEXT NOT NULL, application TEXT NOT NULL,
  fingerprint TEXT NOT NULL, finding_kind TEXT NOT NULL, primary_cwe INTEGER, title TEXT NOT NULL,
  embedding_text TEXT NOT NULL, cwe_relations TEXT NOT NULL, indexed_at TEXT NOT NULL,
  PRIMARY KEY (run_id, finding_id))"""


def test_schema_v1_db_migrates_to_v2_keeping_marks(tmp_path):
    import triage_store
    path = tmp_path / "t.db"
    raw = sqlite3.connect(path)
    for stmt in filter(str.strip, triage_store.SCHEMA.split(";\n")):
        raw.execute(V1_FINDING if stmt.strip().startswith("CREATE TABLE finding") else stmt)
    raw.execute("PRAGMA user_version = 1")
    raw.execute("INSERT INTO finding VALUES ('r','F-1','shop','v1:x','code',NULL,'t','e','[]','now')")
    raw.execute("INSERT INTO mark VALUES ('m1','shop','v1:x','r','F-1','accepted_risk','why','now',0,NULL)")
    raw.commit(); raw.close()
    con = connect(path)
    assert con.execute("PRAGMA user_version").fetchone()[0] == 2
    assert [m["mark_id"] for m in list_marks(con)] == ["m1"]
    assert con.execute("SELECT severity FROM finding").fetchone() == (None,)


def test_index_run_stores_severity(tmp_path):
    con = connect(tmp_path / "t.db")
    index_run(con, scan(tmp_path, [finding(severity="high"), finding(id="F-002", severity=5)]))
    assert dict(con.execute("SELECT finding_id, severity FROM finding")) == {"F-001": "high", "F-002": None}


def test_snapshot_lists_active_marks_with_origin(tmp_path):
    con = connect(tmp_path / "t.db")
    index_run(con, scan(tmp_path, [finding(severity="high"), finding(id="F-002", root_causes=[
        {"file": "a.py", "line": 1, "scope": "other", "mechanism": "m"}])]))
    keep = add_mark(con, "run-1", "F-001", "accepted")["mark"]
    gone = add_mark(con, "run-1", "F-002", "temporary")["mark"]
    withdraw_mark(con, gone["mark_id"])
    doc = snapshot(con, "shop")
    assert [m["mark_id"] for m in doc["marks"]] == [keep["mark_id"]] and doc["limitation"] is None
    m = doc["marks"][0]
    assert (m["origin_title"], m["origin_primary_cwe"], m["origin_severity"]) == ("Order approval skips ownership", 639, "high")
    assert m["origin_summary"] == con.execute("SELECT embedding_text FROM finding WHERE finding_id='F-001'").fetchone()[0]
    assert m["origin_summary"] and "Order approval skips ownership" in m["origin_summary"]
    assert snapshot(con, "other")["marks"] == []


def test_write_snapshot_without_db_does_not_create_it(tmp_path):
    db, out = tmp_path / "t.db", tmp_path / "x/snap.json"
    doc = write_snapshot(tmp_path, "shop", out, str(db))
    written = json.loads(out.read_text())
    assert written["marks"] == [] and written["limitation"] is None and doc["marks"] == []
    assert not db.exists()
    _validate_snapshot(written)


def test_write_snapshot_unreadable_db_records_limitation(tmp_path):
    db, out = tmp_path / "t.db", tmp_path / "snap.json"
    db.write_bytes(b"not sqlite")
    write_snapshot(tmp_path, "shop", out, str(db))
    written = json.loads(out.read_text())
    assert written["marks"] == [] and written["limitation"].startswith("triage.db unreadable: ")
    _validate_snapshot(written)


def test_write_snapshot_invalid_cwe_relations_json_records_limitation(tmp_path):
    db, out = tmp_path / "t.db", tmp_path / "snap.json"
    con = connect(db)
    index_run(con, scan(tmp_path, [finding()]))
    add_mark(con, "run-1", "F-001", "accepted")
    con.execute("UPDATE finding SET cwe_relations='{bad'"); con.commit(); con.close()
    write_snapshot(tmp_path, "shop", out, str(db))
    written = json.loads(out.read_text())
    assert written["marks"] == [] and written["limitation"].startswith("triage.db unreadable: ")


def test_index_run_reads_advantage_publication_repository(tmp_path):
    base = tmp_path / "adv"; (base / "report").mkdir(parents=True)
    (base / "report/security-report.json").write_text(json.dumps(
        {"run_id": "adv-1", "publication": {"repository": "Synthetic shop"}, "findings": [finding()]}))
    assert index_run(connect(tmp_path / "t.db"), base)["application"] == "Synthetic shop"
    for publication in ("Synthetic shop", None, ["x"]):   # not an object: a named error, not AttributeError
        (base / "report/security-report.json").write_text(json.dumps(
            {"run_id": "adv-2", "publication": publication, "findings": [finding()]}))
        with pytest.raises(TriageError, match="malformed report"):
            index_run(connect(tmp_path / "t.db"), base)
