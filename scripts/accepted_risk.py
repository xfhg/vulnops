#!/usr/bin/env python3
"""Read-only accepted-risk candidates from the run's frozen snapshot (never reads triage.db)."""
from __future__ import annotations
import argparse, json, sys
from pathlib import Path
from triage_store import fingerprint, primary_cwe

SNAPSHOT = "triage/accepted-risk-snapshot.json"
ADVANTAGE_SNAPSHOT = "baseline/accepted-risk-snapshot.json"


def load_snapshot(scan: Path) -> dict:
    p = Path(scan) / SNAPSHOT
    if not p.exists():
        return {"marks": [], "limitation": None}
    try:
        doc = json.loads(p.read_text())
    except (OSError, ValueError) as exc:
        raise ValueError(f"accepted-risk snapshot malformed: {exc}")
    marks = doc.get("marks") if isinstance(doc, dict) else None
    if not isinstance(marks, list) or not all(
            isinstance(m, dict) and isinstance(m.get("mark_id"), str) and isinstance(m.get("fingerprint"), str) for m in marks):
        raise ValueError("accepted-risk snapshot malformed: marks must be objects with string mark_id and fingerprint")
    return doc


def accepted_risk_counts(findings: list[dict]) -> dict:
    n = lambda review: sum((x.get("accepted_risk") or {}).get("match") == "confirmed"
                           and (x.get("accepted_risk") or {}).get("review") == review for x in findings)
    return {"accepted_risk": n("holds"), "accepted_risk_needs_rereview": n("needs_rereview")}


def candidates(snapshot: dict, findings: list[dict]) -> list[dict]:
    by_fp: dict[str, list[dict]] = {}
    for m in snapshot["marks"]:
        by_fp.setdefault(m["fingerprint"], []).append(m)
    out = []
    for f in findings:
        try:
            fp = fingerprint(f); cwe = primary_cwe(f)
        except (KeyError, IndexError, TypeError, AttributeError):
            continue  # the schema reports malformed findings
        for m in by_fp.get(fp, []):
            out.append({"finding_id": f.get("id"), "mark_id": m["mark_id"], "fingerprint": fp,
                        "cwe_match": cwe is not None and cwe == m.get("origin_primary_cwe"), "mark": m})
    return out


def accepted_baseline_ids(snapshot: dict, baseline: dict[str, dict]) -> dict[str, str]:
    """Baseline finding id -> mark_id (first mark per finding)."""
    by_fp = {}
    for m in snapshot["marks"]:
        by_fp.setdefault(m["fingerprint"], m["mark_id"])
    out = {}
    for fid, f in baseline.items():
        try:
            fp = fingerprint(f)
        except (KeyError, IndexError, TypeError, AttributeError):
            continue
        if fp in by_fp:
            out[fid] = by_fp[fp]
    return out


def synthesis_accepted_risk_errors(scan: Path, doc: dict) -> list[str]:
    try:
        snap = load_snapshot(scan)
    except ValueError as exc:
        return [str(exc)]
    findings = [f for f in doc.get("findings", []) if isinstance(f, dict)]
    want: dict = {}
    for c in candidates(snap, findings):
        want.setdefault(c["finding_id"], c["mark_id"])  # ponytail: first mark per finding; a decision names one mark
    errors = []
    for f in findings:
        fid, dec = f.get("id"), f.get("accepted_risk")
        if fid in want and dec is None:
            errors.append(f"{fid} matches accepted-risk mark {want[fid]}; record accepted_risk confirmed or rejected")
        elif dec is not None and (fid not in want or not isinstance(dec, dict) or dec.get("mark_id") != want[fid]):
            errors.append(f"{fid} accepted_risk names a mark that is not a candidate")
    return errors


def finalize_accepted_risk(scan: Path, candidate: dict, result: dict, finding: dict) -> dict:
    """Final accepted_risk from the Synthesis decision plus the verifier's review; never touches verdict/severity."""
    fid = candidate.get("id")
    dec = candidate.get("accepted_risk")
    review = result.get("accepted_risk_review")
    out = {k: v for k, v in finding.items() if k != "accepted_risk"}
    confirmed = isinstance(dec, dict) and dec.get("match") == "confirmed"
    if review is not None and not confirmed:
        raise ValueError(f"{fid}: orphan accepted_risk_review without a confirmed accepted-risk match")
    if not isinstance(dec, dict):
        return out
    if confirmed and review is None:
        raise ValueError(f"{fid}: confirmed accepted-risk match requires accepted_risk_review")
    mark = next((m for m in load_snapshot(scan)["marks"] if m["mark_id"] == dec.get("mark_id")), None)
    if mark is None:
        raise ValueError(f"{fid}: accepted-risk mark {dec.get('mark_id')} is not in the snapshot")
    out["accepted_risk"] = {
        "mark_id": dec["mark_id"], "match": dec["match"], "reason": dec["reason"],
        "review": review["outcome"] if review else None, "review_reason": review["reason"] if review else None,
        "mark_reason": mark.get("reason"), "marked_at": mark.get("marked_at"),
        "origin_run_id": mark.get("origin_run_id"), "origin_finding_id": mark.get("origin_finding_id")}
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("candidates"); c.add_argument("scan_base", type=Path); c.add_argument("--findings", type=Path)
    a = ap.parse_args(argv)
    try:
        doc = json.loads((a.findings or a.scan_base / "synthesis/findings.json").read_text())
        out = candidates(load_snapshot(a.scan_base), [f for f in doc.get("findings", []) if isinstance(f, dict)])
    except (OSError, ValueError) as exc:
        print(json.dumps({"error": str(exc)})); return 1
    print(json.dumps({"candidates": out}, indent=2)); return 0


if __name__ == "__main__":
    sys.exit(main())
