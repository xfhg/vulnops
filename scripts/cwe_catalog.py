"""Loader for the pinned CWE catalog (config/cwe-catalog.json)."""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

DEFAULT_PATH = Path(__file__).resolve().parents[1] / "config" / "cwe-catalog.json"


class Catalog:
    def __init__(self, data: dict):
        self.data = data
        self.version: str = data["version"]
        self._entries: dict = data["entries"]

    def get(self, cwe_id: int) -> dict | None:
        return self._entries.get(str(cwe_id))

    def is_view_1003_or_descendant(self, cwe_id: int) -> bool:
        seen: set[int] = set()
        stack = [cwe_id]
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            e = self.get(cur)
            if not e:
                continue
            if e.get("in_view_1003"):
                return True
            stack.extend(e.get("parents", []))
        return False


@lru_cache(maxsize=None)
def _load(path: Path) -> Catalog:
    return Catalog(json.loads(path.read_text(encoding="utf-8")))


def load_catalog(path: Path | None = None) -> Catalog:
    return _load(Path(path) if path else DEFAULT_PATH)


SECRET_CWE = 798
_BAD_STATUS = {"Deprecated", "Obsolete"}
_BAD_USAGE = {"Discouraged", "Prohibited"}
_SOURCE_REF = re.compile(r"(.+):[0-9]+(?:-[0-9]+)?(?:,[0-9]+(?:-[0-9]+)?)*")


def _ref_closure(finding: dict) -> tuple[set, set]:
    """Refs the finding already declares (validated elsewhere) and the root-cause/trace files."""
    from dossier_contract import dossier_evidence_groups
    try:
        refs = {r for _, rows, _ in dossier_evidence_groups(finding) for r in rows or []}
    except (KeyError, TypeError, AttributeError):
        refs = set()
    refs.update((finding.get("verification") or {}).get("source_validation_refs") or [])
    refs.update(s.get("artifact_ref") for s in finding.get("source_refs") or [] if isinstance(s, dict))
    files = {x.get("file") for x in [*(finding.get("root_causes") or []), *(finding.get("trace") or [])]
             if isinstance(x, dict)}
    return refs, files


def cwe_ref_allowed(ref: object, closure: tuple[set, set]) -> bool:
    refs, files = closure
    if ref in refs:
        return True
    m = _SOURCE_REF.fullmatch(ref) if isinstance(ref, str) else None
    return bool(m and m.group(1) in files)


def validate_cwe_relations(finding: dict, catalog: Catalog, *, stage: str,
                           advisory_cwes: list[int] | None = None) -> list[str]:
    """Return diagnostics (prefixed with the finding id) for a finding's cwe_relations."""
    fid = finding.get("id", "?")
    rels = finding.get("cwe_relations")
    errs: list[str] = []

    def err(msg: str) -> None:
        errs.append(f"{fid} {msg}")

    if not isinstance(rels, list) or not rels:
        return [f"{fid} cwe_relations required"]
    closure = _ref_closure(finding)
    for r in rels:
        cid, role, review, src = r.get("cwe_id"), r.get("role"), r.get("review"), r.get("source")
        tag = f"CWE-{cid}" if cid is not None else "CWE-null"
        if (role == "step") != (r.get("primitive_id") is not None):
            err(f"{tag} primitive_id must be set if and only if role is step")
        if (cid is None) != (review == "no_precise_cwe"):
            err(f"{tag} cwe_id null if and only if review is no_precise_cwe")
        if r.get("corrected_from") is not None and review != "corrected":
            err(f"{tag} corrected_from set only when review is corrected")
        for ref in r.get("evidence_refs") or []:
            if not cwe_ref_allowed(ref, closure):
                err(f"{tag} evidence_ref {ref} is not root_causes/trace source or declared finding evidence")
        if src == "model" and cid is not None and not r.get("evidence_refs"):
            err(f"{tag} model relation requires evidence_refs")
        if stage == "synthesis" and review not in ("proposed", "no_precise_cwe"):
            err(f"{tag} review {review} not allowed at synthesis stage")
        if stage == "final" and review == "proposed":
            err(f"{tag} review proposed not allowed at final stage")
        if r.get("catalog_version") != catalog.version:
            err(f"{tag} catalog_version {r.get('catalog_version')} != {catalog.version}")
        if cid is None:
            continue
        e = catalog.get(cid)
        if e is None:
            err(f"{tag} unknown CWE")
        elif src == "model":
            if e.get("kind") != "weakness":
                err(f"{tag} is a {e.get('kind')}, not a weakness")
            elif e.get("status") in _BAD_STATUS:
                err(f"{tag} status {e.get('status')} not allowed")
            elif e.get("mapping_usage") in _BAD_USAGE:
                err(f"{tag} mapping usage {e.get('mapping_usage')} not allowed")
            elif not catalog.is_view_1003_or_descendant(cid):
                err(f"{tag} is outside CWE view 1003")

    kind = finding.get("finding_kind")
    sig = [(r.get("role"), r.get("source")) for r in rels]
    if kind == "code":
        if sig != [("primary", "model")]:
            err("code finding requires exactly one primary model relation")
    elif kind == "secret":
        if sig != [("primary", "secret_table")] or rels[0].get("cwe_id") != SECRET_CWE:
            err(f"secret finding requires exactly one primary secret_table relation with CWE-{SECRET_CWE}")
    elif kind == "chain":
        want = [s.get("primitive_id") for s in finding.get("primitive_steps", [])]
        got = [r.get("primitive_id") for r in rels]
        if any(x != ("step", "model") for x in sig):
            err("chain finding allows only step model relations")
        if got != want:
            err(f"chain relations must follow primitive order {want}, got {got}")
    elif kind == "dependency":
        if any(x != ("advisory", "advisory") for x in sig) and not (
                len(rels) == 1 and rels[0].get("review") == "no_precise_cwe"
                and sig[0][1] == "advisory"):
            err("dependency relations must be advisory-sourced")
        elif advisory_cwes is not None:
            if advisory_cwes:
                if sorted(r.get("cwe_id") for r in rels if r.get("cwe_id") is not None) != sorted(advisory_cwes) \
                        or len(rels) != len(advisory_cwes):
                    err(f"dependency relations {[r.get('cwe_id') for r in rels]} must match advisory CWEs {sorted(advisory_cwes)}")
            elif len(rels) != 1 or rels[0].get("cwe_id") is not None:
                err("dependency without advisory CWEs requires a single no_precise_cwe relation")
    return errs


def synthesis_cwe_errors(scan: Path, doc: dict, catalog: Catalog) -> list[str]:
    """Validate every synthesis finding's cwe_relations; dependency findings use the advisory's CWEs."""
    advisories = None
    errs: list[str] = []
    for f in doc.get("findings", []):
        fid = f.get("id", "?")
        if "cwe_relations" not in f:
            errs.append(f"{fid} requires cwe_relations")
            continue
        adv_cwes = None
        if f.get("finding_kind") == "dependency":
            if advisories is None:
                try:
                    data = json.loads((Path(scan) / "tool-collection/sca-advisories.json").read_text(encoding="utf-8"))
                    advisories = {a.get("advisory_id"): a for a in data.get("advisories", [])}
                except (OSError, ValueError, AttributeError):
                    advisories = {}
            a = advisories.get(((f.get("dependency") or {}).get("advisory_id")))
            if a is None or not isinstance(a.get("cwe_ids"), list):
                errs.append(f"{fid} advisory CWE data unavailable")
                continue
            adv_cwes = a["cwe_ids"]
        errs.extend(validate_cwe_relations(f, catalog, stage="synthesis", advisory_cwes=adv_cwes))
    return errs


def apply_cwe_reviews(finding: dict, reviews: list[dict] | None, catalog: Catalog) -> dict:
    """Return the finding with independent CWE reviews applied; ValueError (with finding id) on problems."""
    fid = finding.get("id", "?")
    if "cwe_relations" not in finding:
        if reviews:
            raise ValueError(f"{fid} orphan cwe reviews for a finding without cwe_relations")
        return finding
    pending = {}
    for rv in reviews or []:
        key = (rv.get("role"), rv.get("primitive_id"))
        if key in pending:
            raise ValueError(f"{fid} duplicate cwe review for {key}")
        pending[key] = rv
    out = []
    for r in finding["cwe_relations"]:
        r = dict(r)
        if r.get("source") in ("advisory", "secret_table"):
            rv = pending.pop((r.get("role"), r.get("primitive_id")), None)
            if rv is not None and (rv.get("outcome") != "confirmed" or rv.get("cwe_id") != r.get("cwe_id")):
                raise ValueError(f"{fid} {r.get('source')} CWE-{r.get('cwe_id')} accepts only a confirmed no-op review")
            if r.get("review") == "proposed":
                r["review"] = "confirmed"
        else:
            rv = pending.pop((r.get("role"), r.get("primitive_id")), None)
            if rv is None:
                raise ValueError(f"{fid} missing cwe review for {(r.get('role'), r.get('primitive_id'))}")
            outcome, new, old = rv.get("outcome"), rv.get("cwe_id"), r.get("cwe_id")
            if outcome == "confirmed" and (new is None or new != old):
                raise ValueError(f"{fid} confirmed cwe review must keep CWE-{old}")
            if outcome == "corrected":
                if new is None or new == old:
                    raise ValueError(f"{fid} corrected cwe review needs a different non-null CWE")
                r["corrected_from"] = old
            if outcome == "no_precise_cwe":
                if new is not None:
                    raise ValueError(f"{fid} no_precise_cwe review must have null cwe_id")
                r["corrected_from"] = None
            if outcome not in ("confirmed", "corrected", "no_precise_cwe"):
                raise ValueError(f"{fid} unknown cwe review outcome {outcome}")
            r["cwe_id"], r["review"], r["rationale"] = new, outcome, rv["reason"]
            if rv.get("evidence_refs"):
                r["evidence_refs"] = rv["evidence_refs"]
        out.append(r)
    if pending:
        raise ValueError(f"{fid} orphan cwe reviews {sorted(pending, key=str)}")
    result = {**finding, "cwe_relations": out}
    errs = validate_cwe_relations(result, catalog, stage="final")
    if errs:
        raise ValueError("; ".join(errs))
    return result


def corrected_cwe_errors(scan: Path, candidate: dict, corrected: dict, catalog: Catalog) -> list[str]:
    """A verifier-corrected finding must keep synthesis-stage cwe_relations, checked like synthesis output."""
    if "cwe_relations" not in candidate:
        return []
    if "cwe_relations" not in corrected:
        return [f"{corrected.get('id', '?')} corrected finding must keep cwe_relations"]
    return synthesis_cwe_errors(scan, {"findings": [corrected]}, catalog)


def finalize_cwe(scan: Path, candidate: dict, result: dict, finding: dict, catalog: Catalog) -> dict:
    """Final-stage CWE closure shared by finalize-verification and the phase gate; ValueError on problems."""
    if result.get("status") == "corrected":
        errs = corrected_cwe_errors(scan, candidate, result.get("corrected_finding") or {}, catalog)
        if errs:
            raise ValueError("; ".join(errs))
    return apply_cwe_reviews(finding, result.get("cwe_reviews"), catalog)
