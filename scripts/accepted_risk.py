#!/usr/bin/env python3
"""Read-only accepted-risk candidates from the run's frozen snapshot (never reads triage.db)."""
from __future__ import annotations
import argparse, json, sys
from pathlib import Path
from triage_store import fingerprint, primary_cwe

SNAPSHOT = "triage/accepted-risk-snapshot.json"
ADVANTAGE_SNAPSHOT = "baseline/accepted-risk-snapshot.json"


def load_snapshot(scan: Path, relative: str = SNAPSHOT) -> dict:
    p = Path(scan) / relative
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
    """Baseline finding id -> mark_id. The audit's own decision wins: a mark it rejected for this finding,
    or one whose review found the finding changed (needs_rereview), does not make it accepted."""
    by_fp: dict[str, list[str]] = {}
    for m in snapshot["marks"]:
        by_fp.setdefault(m["fingerprint"], []).append(m["mark_id"])
    out = {}
    for fid, f in baseline.items():
        try:
            fp = fingerprint(f)
        except (KeyError, IndexError, TypeError, AttributeError):
            continue
        decision = f.get("accepted_risk") if isinstance(f.get("accepted_risk"), dict) else {}
        refused = decision.get("mark_id") if (decision.get("match") == "rejected"
                                              or decision.get("review") == "needs_rereview") else None
        marks = [m for m in by_fp.get(fp, []) if m != refused]
        if marks:
            out[fid] = decision["mark_id"] if decision.get("mark_id") in marks else marks[0]
    return out


def frozen_relations(finding: dict) -> list[dict]:
    return [r for r in finding.get("cwe_relations") or [] if "frozen" in r]


def frozen_cwe_errors(finding: dict, link: dict, baseline: dict[str, dict], accepted: dict[str, str],
                      inherited: dict[str, set[str]] | None = None) -> list[str]:
    """Advantage: CWEs of accepted-risk baseline findings are carried forward frozen, never re-mapped."""
    fid = finding.get("id", "?")
    strip = lambda r, keys: {k: v for k, v in r.items() if k not in keys}
    errors = []
    for r in frozen_relations(finding):
        ref = r["frozen"] if isinstance(r["frozen"], dict) else {}
        bid = ref.get("baseline_finding_id")
        if bid not in link["baseline_ids"] or accepted.get(bid) is None or accepted[bid] != ref.get("mark_id"):
            errors.append(f"{fid} frozen CWE-{r.get('cwe_id')} names no linked accepted-risk baseline finding and mark")
        elif strip(r, {"frozen", "role", "primitive_id"}) not in [
                strip(b, {"role", "primitive_id"}) for b in (baseline.get(bid) or {}).get("cwe_relations") or []]:
            errors.append(f"{fid} frozen CWE-{r.get('cwe_id')} differs from baseline {bid} relations")
    if link["classification"] == "baseline_revalidation":
        for bid in link["baseline_ids"]:
            prior = (baseline.get(bid) or {}).get("cwe_relations")
            if bid in accepted and prior:
                rels = finding.get("cwe_relations") or []
                if ([strip(r, {"frozen"}) for r in rels] != prior or
                        any(r.get("frozen") != {"baseline_finding_id": bid, "mark_id": accepted[bid]} for r in rels)):
                    errors.append(f"{fid} revalidates accepted-risk baseline {bid}: copy its cwe_relations unchanged, frozen")
    elif link["classification"] == "new_chain":
        # A step whose evidence cites an accepted-risk baseline finding is that finding: its CWE stays frozen.
        by_step = {r.get("primitive_id"): r for r in finding.get("cwe_relations") or []}
        for pid, bids in (inherited or {}).items():
            bids = {b for b in bids if (baseline.get(b) or {}).get("cwe_relations")}   # pre-CWE: mapped normally
            ref = (by_step.get(pid) or {}).get("frozen")
            if bids and not (isinstance(ref, dict) and ref.get("baseline_finding_id") in bids):
                errors.append(f"{fid} step {pid} is accepted-risk baseline {', '.join(sorted(bids))}: "
                              "copy its relation frozen")
    elif frozen_relations(finding):
        errors.append(f"{fid} {link['classification']} is a new assessment: frozen CWEs only revalidate an "
                      "accepted-risk baseline finding or supply a new chain's step")
    return errors


def advantage_accepted_view(context: dict) -> dict:
    """Read-only: accepted-risk baseline findings with the cwe_relations Advantage must copy frozen."""
    from advantage_pipeline import base_of, baseline_findings
    snap = load_snapshot(base_of(context), ADVANTAGE_SNAPSHOT)
    baseline = baseline_findings(context)
    # The user's mark reason is left out: the model does not need it, and it is untrusted free text.
    return {fid: {"mark_id": mid, "cwe_relations": baseline[fid].get("cwe_relations")}
            for fid, mid in accepted_baseline_ids(snap, baseline).items()}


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
    sub.add_parser("advantage-accepted", help="accepted-risk baseline findings of an Advantage execution").add_argument(
        "--context", type=Path, required=True)
    a = ap.parse_args(argv)
    if a.cmd == "advantage-accepted":
        try:
            print(json.dumps(advantage_accepted_view(json.loads(a.context.read_text())), indent=2)); return 0
        except (OSError, ValueError, KeyError) as exc:
            print(json.dumps({"error": str(exc)})); return 1
    try:
        doc = json.loads((a.findings or a.scan_base / "synthesis/findings.json").read_text())
        out = candidates(load_snapshot(a.scan_base), [f for f in doc.get("findings", []) if isinstance(f, dict)])
    except (OSError, ValueError) as exc:
        print(json.dumps({"error": str(exc)})); return 1
    print(json.dumps({"candidates": out}, indent=2)); return 0


if __name__ == "__main__":
    sys.exit(main())
