import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from triage_store import add_mark, connect, index_run, withdraw_mark, write_snapshot  # noqa: E402


def init(tmp: Path, db: Path):
    target = tmp / "target"; target.mkdir()
    harness = tmp / "harness"; harness.mkdir()   # init reads <root>/config.toml; never create one in the repo
    shutil.copy(ROOT / "config.toml.example", harness / "config.toml")
    scan = harness / "scans" / "run"
    env = {**os.environ, "VULNOPS_CONFIG_PATH": "config.toml.example", "VULNOPS_TRIAGE_DB": str(db),
           "VULNOPS_AUDIT_CONTEXT": str(tmp / "context.json")}
    proc = subprocess.run([sys.executable, "scripts/init-run.py", "--harness-root", str(harness), "--repo-path", str(target),
                           "--scan-base", str(scan), "--run-id", "run", "--repo-name", "shop", "--remote-url", "local",
                           "--repo-id", "shop", "--commit", "abc", "--depth", "quick", "--reproduction-mode", "off"],
                          cwd=ROOT, env=env, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    context = json.loads(proc.stdout)
    snap = scan / "triage/accepted-risk-snapshot.json"
    return context, Path(context["paths"]["accepted_risk_snapshot"]), snap, json.loads(snap.read_text())


def test_init_freezes_active_marks():
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t); db = tmp / "t.db"
        base = tmp / "seed"; (base / "report").mkdir(parents=True)
        finding = {"id": "F-001", "title": "T", "finding_kind": "code", "severity": "high",
                   "root_causes": [{"file": "a.py", "line": 1, "scope": "f", "mechanism": "m"}]}
        (base / "report/security-report.json").write_text(json.dumps(
            {"run_id": "old", "repository": "shop", "findings": [finding]}))
        con = connect(db); index_run(con, base); add_mark(con, "old", "F-001", "accepted"); con.close()
        _, path, snap, doc = init(tmp, db)
        assert path == snap
        assert [m["origin_finding_id"] for m in doc["marks"]] == ["F-001"] and doc["application"] == "shop"


def test_init_without_db_snapshots_empty_and_creates_nothing():
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t); db = tmp / "missing.db"
        _, _, _, doc = init(tmp, db)
        assert doc["marks"] == [] and not db.exists()


def seeded_db(tmp: Path):
    db = tmp / "triage" / "t.db"
    base = tmp / "seed"; (base / "report").mkdir(parents=True)
    fs = [{"id": f"F-00{i}", "title": "T", "finding_kind": "code", "severity": "high",
           "root_causes": [{"file": f"a{i}.py", "line": 1, "scope": "f", "mechanism": "m"}]} for i in (1, 2)]
    (base / "report/security-report.json").write_text(json.dumps({"run_id": "old", "repository": "app", "findings": fs}))
    con = connect(db); index_run(con, base)
    active = add_mark(con, "old", "F-001", "accepted")["mark"]["mark_id"]
    gone = add_mark(con, "old", "F-002", "accepted")["mark"]["mark_id"]
    withdraw_mark(con, gone); con.close()
    for p in db.parent.glob("t.db-*"):
        p.unlink()
    return db, active


def test_readonly_snapshot_never_writes_db(tmp_path):
    db, active = seeded_db(tmp_path)
    before = {p.name: p.read_bytes() for p in db.parent.iterdir()}
    doc = write_snapshot(tmp_path, "app", tmp_path / "out.json", str(db), readonly=True)
    assert [m["mark_id"] for m in doc["marks"]] == [active] and doc["limitation"] is None
    assert {p.name: p.read_bytes() for p in db.parent.iterdir()} == before


def test_readonly_snapshot_missing_db_uses_fallback(tmp_path):
    audit = tmp_path / "audit.json"
    audit.write_text(json.dumps({"marks": [{"mark_id": "b" * 32, "fingerprint": "f"}]}))
    absent = tmp_path / "absent.db"
    doc = write_snapshot(tmp_path, "app", tmp_path / "out.json", str(absent), readonly=True, fallback=audit)
    assert doc["marks"] == json.loads(audit.read_text())["marks"]
    assert "triage.db" in doc["limitation"] and not absent.exists()


def test_snapshot_unchanged_after_later_withdraw(tmp_path):
    db, active = seeded_db(tmp_path); a, b = tmp_path / "a.json", tmp_path / "b.json"
    files = lambda: {p.name: p.read_bytes() for p in db.parent.iterdir()}
    before = files()
    write_snapshot(tmp_path, "app", a, str(db), readonly=True)
    assert files() == before
    first = a.read_bytes()
    assert [m["mark_id"] for m in json.loads(first)["marks"]] == [active]
    con = connect(db); withdraw_mark(con, active); con.close()
    for p in db.parent.glob("t.db-*"):
        p.unlink()
    before = files()
    write_snapshot(tmp_path, "app", b, str(db), readonly=True)
    assert files() == before
    assert json.loads(b.read_text())["marks"] == []
    assert a.read_bytes() == first
