import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from triage_store import add_mark, connect, index_run  # noqa: E402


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
