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

from accepted_risk import accepted_baseline_ids, candidates, finalize_accepted_risk, load_snapshot, synthesis_accepted_risk_errors  # noqa: E402
from test_triage_store import finding  # noqa: E402
from triage_store import fingerprint  # noqa: E402

MID = "a" * 32


def write_snap(scan, f=None, cwe=639, mark_id=MID):
    d = scan / "triage"; d.mkdir(exist_ok=True)
    mark = {"mark_id": mark_id, "fingerprint": fingerprint(f or finding()), "origin_primary_cwe": cwe,
            "reason": "tracked", "marked_at": "2026-01-01T00:00:00Z", "origin_run_id": "run-0", "origin_finding_id": "F-009"}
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


REV = {"outcome": "holds", "reason": "same root cause, severity unchanged"}


def fin(match="confirmed", **over):
    return finding(severity="high", accepted_risk=dec(match), **over)


def test_confirmed_match_requires_review_and_copies_mark(tmp_path):
    write_snap(tmp_path)
    c = fin()
    out = finalize_accepted_risk(tmp_path, c, {"accepted_risk_review": REV}, dict(c))
    ar = out["accepted_risk"]
    assert ar["review"] == "holds" and ar["review_reason"] == REV["reason"] and ar["match"] == "confirmed"
    assert (ar["mark_reason"], ar["marked_at"], ar["origin_run_id"], ar["origin_finding_id"]) == (
        "tracked", "2026-01-01T00:00:00Z", "run-0", "F-009")
    with pytest.raises(ValueError, match="F-001"):
        finalize_accepted_risk(tmp_path, c, {}, dict(c))


def test_needs_rereview_keeps_verdict_and_severity(tmp_path):
    write_snap(tmp_path)
    c = fin(); f = dict(c)
    out = finalize_accepted_risk(tmp_path, c, {"accepted_risk_review": {**REV, "outcome": "needs_rereview"}}, f)
    assert out["accepted_risk"]["review"] == "needs_rereview"
    strip = lambda d: {k: v for k, v in d.items() if k != "accepted_risk"}
    assert strip(out) == strip(c)


def test_rejected_match_has_null_review_and_forbids_one(tmp_path):
    write_snap(tmp_path)
    c = fin("rejected")
    ar = finalize_accepted_risk(tmp_path, c, {}, dict(c))["accepted_risk"]
    assert ar["review"] is None and ar["review_reason"] is None
    with pytest.raises(ValueError, match="orphan accepted_risk_review"):
        finalize_accepted_risk(tmp_path, c, {"accepted_risk_review": REV}, dict(c))


def test_no_candidate_decision_strips_stray_copy(tmp_path):
    write_snap(tmp_path)
    c = finding(); f = {**c, "accepted_risk": dec()}
    assert "accepted_risk" not in finalize_accepted_risk(tmp_path, c, {}, f)
    with pytest.raises(ValueError, match="orphan accepted_risk_review"):
        finalize_accepted_risk(tmp_path, c, {"accepted_risk_review": REV}, f)


def test_corrected_finding_keeps_synthesis_decision(tmp_path):
    write_snap(tmp_path)
    c = fin()
    corrected = {**c, "root_causes": [{**c["root_causes"][0], "file": "other.py"}], "accepted_risk": dec("rejected")}
    out = finalize_accepted_risk(tmp_path, c, {"status": "corrected", "corrected_finding": corrected, "accepted_risk_review": REV}, corrected)
    assert out["accepted_risk"]["match"] == "confirmed"
    with pytest.raises(ValueError, match="F-001"):
        finalize_accepted_risk(tmp_path, c, {"status": "corrected", "corrected_finding": corrected}, corrected)


def test_unknown_mark_raises(tmp_path):
    write_snap(tmp_path, mark_id="c" * 32)
    c = fin()
    with pytest.raises(ValueError, match="mark"):
        finalize_accepted_risk(tmp_path, c, {"accepted_risk_review": REV}, dict(c))


def test_accepted_baseline_ids_by_fingerprint():
    f, g = finding(), finding(id="F-2", root_causes=[{"file": "other.py", "line": 1, "scope": "h", "mechanism": "m"}])
    assert accepted_baseline_ids({"marks": [{"mark_id": "a" * 32, "fingerprint": fingerprint(f)}]},
                                 {"F-1": f, "F-2": g}) == {"F-1": "a" * 32}


def test_accepted_baseline_ids_respects_the_audits_own_decision():
    a, b = "a" * 32, "b" * 32
    f = finding()
    snap = {"marks": [{"mark_id": a, "fingerprint": fingerprint(f)}]}
    dec = lambda **kw: {**f, "accepted_risk": {"mark_id": a, "match": "confirmed", "review": "holds", **kw}}
    assert accepted_baseline_ids(snap, {"F-1": dec()}) == {"F-1": a}
    assert accepted_baseline_ids(snap, {"F-1": dec(match="rejected", review=None)}) == {}   # not the marked finding
    assert accepted_baseline_ids(snap, {"F-1": dec(review="needs_rereview")}) == {}         # changed since marking
    two = {"marks": [{"mark_id": b, "fingerprint": fingerprint(f)}, {"mark_id": a, "fingerprint": fingerprint(f)}]}
    assert accepted_baseline_ids(two, {"F-1": dec()}) == {"F-1": a}                         # the decided mark wins
    assert accepted_baseline_ids(two, {"F-1": dec(match="rejected", review=None)}) == {"F-1": b}  # another mark
