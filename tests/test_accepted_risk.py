import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))

from accepted_risk import candidates, load_snapshot, synthesis_accepted_risk_errors  # noqa: E402
from test_triage_store import finding  # noqa: E402
from triage_store import fingerprint  # noqa: E402

MID = "a" * 32


def write_snap(scan, f=None, cwe=639, mark_id=MID):
    d = scan / "triage"; d.mkdir(exist_ok=True)
    mark = {"mark_id": mark_id, "fingerprint": fingerprint(f or finding()), "origin_primary_cwe": cwe}
    (d / "accepted-risk-snapshot.json").write_text(json.dumps({"schema_version": "2.0", "limitation": None, "marks": [mark]}))


def dec(match="confirmed", mark_id=MID):
    return {"mark_id": mark_id, "match": match, "reason": "r"}


def test_candidate_by_exact_fingerprint_with_cwe_strength(tmp_path):
    write_snap(tmp_path)
    (c,) = candidates(load_snapshot(tmp_path), [finding()])
    assert c["cwe_match"] is True and c["mark_id"] == MID and c["finding_id"] == "F-001"
    write_snap(tmp_path, cwe=284)
    assert candidates(load_snapshot(tmp_path), [finding()])[0]["cwe_match"] is False
    other = finding(root_causes=[{"file": "x/y.py", "line": 1, "scope": "s", "mechanism": "m"}])
    assert candidates(load_snapshot(tmp_path), [other]) == []


def test_missing_decision_rejected(tmp_path):
    write_snap(tmp_path)
    assert synthesis_accepted_risk_errors(tmp_path, {"findings": [finding()]}) == [
        f"F-001 matches accepted-risk mark {MID}; record accepted_risk confirmed or rejected"]


def test_decision_must_name_the_candidate(tmp_path):
    write_snap(tmp_path)
    for f in (finding(accepted_risk=dec(mark_id="b" * 32)),):
        (e,) = synthesis_accepted_risk_errors(tmp_path, {"findings": [f]})
        assert "F-001" in e and "not a candidate" in e
    other = finding(root_causes=[{"file": "x/y.py", "line": 1, "scope": "s", "mechanism": "m"}], accepted_risk=dec())
    (e,) = synthesis_accepted_risk_errors(tmp_path, {"findings": [other]})
    assert "F-001" in e and "not a candidate" in e


def test_confirmed_and_rejected_both_valid(tmp_path):
    write_snap(tmp_path)
    for m in ("confirmed", "rejected"):
        assert synthesis_accepted_risk_errors(tmp_path, {"findings": [finding(accepted_risk=dec(m))]}) == []


def test_two_findings_one_mark_decided_independently(tmp_path):
    write_snap(tmp_path)
    a, b = finding(accepted_risk=dec("confirmed")), finding(id="F-002", accepted_risk=dec("rejected"))
    assert synthesis_accepted_risk_errors(tmp_path, {"findings": [a, b]}) == []
    b.pop("accepted_risk")
    (e,) = synthesis_accepted_risk_errors(tmp_path, {"findings": [a, b]})
    assert e.startswith("F-002 ")


def test_no_snapshot_means_no_marks(tmp_path):
    assert synthesis_accepted_risk_errors(tmp_path, {"findings": [finding()]}) == []
    assert synthesis_accepted_risk_errors(tmp_path, {"findings": [finding(accepted_risk=dec())]})


def test_candidates_never_read_triage_db(tmp_path, monkeypatch):
    write_snap(tmp_path)
    monkeypatch.setenv("VULNOPS_TRIAGE_DB", str(tmp_path / "nope.db"))
    monkeypatch.setattr(sqlite3, "connect", lambda *a, **k: (_ for _ in ()).throw(AssertionError("db read")))
    assert len(candidates(load_snapshot(tmp_path), [finding()])) == 1


def test_malformed_snapshot_raises(tmp_path):
    (tmp_path / "triage").mkdir()
    (tmp_path / "triage" / "accepted-risk-snapshot.json").write_text('{"marks": "x"}')
    with pytest.raises(ValueError):
        load_snapshot(tmp_path)


def test_cli_candidates(tmp_path):
    write_snap(tmp_path)
    (tmp_path / "synthesis").mkdir()
    (tmp_path / "synthesis/findings.json").write_text(json.dumps({"findings": [finding()]}))
    r = subprocess.run([sys.executable, str(ROOT / "scripts/accepted_risk.py"), "candidates", str(tmp_path)],
                       capture_output=True, text=True, env={**os.environ, "VULNOPS_CONFIG_PATH": "config.toml.example"})
    assert r.returncode == 0 and json.loads(r.stdout)["candidates"][0]["mark_id"] == MID
