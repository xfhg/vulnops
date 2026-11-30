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


def model_cwe_problem(catalog: Catalog, cwe_id: int) -> str | None:
    """Why a model may not propose this CWE, or None when it may."""
    e = catalog.get(cwe_id)
    if e is None:
        return "unknown CWE"
    if e.get("kind") != "weakness":
        return f"is a {e.get('kind')}, not a weakness"
    if e.get("status") in _BAD_STATUS:
        return f"status {e.get('status')} not allowed"
    if e.get("mapping_usage") in _BAD_USAGE:
        return f"mapping usage {e.get('mapping_usage')} not allowed"
    if not catalog.is_view_1003_or_descendant(cwe_id):
        return "is outside CWE view 1003"
    return None


def _ref_closure(finding: dict) -> tuple[set, set]:
    """Refs the finding already declares (validated elsewhere) and the root-cause/trace files."""
    from dossier_contract import dossier_evidence_groups
    try:
        refs = {r for _, rows, _ in dossier_evidence_groups(finding) for r in rows or []}
    except (KeyError, TypeError, AttributeError):
        refs = set()
    refs.update((finding.get("verification") or {}).get("source_validation_refs") or [])
    # Advantage source_refs may bind another execution's artifact as an object; only string refs are citable here.
    refs.update(s.get("artifact_ref") for s in finding.get("source_refs") or []
                if isinstance(s, dict) and isinstance(s.get("artifact_ref"), str))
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
                           advisory_cwes: list[int] | None = None, allow_frozen: bool = False) -> list[str]:
    """Return diagnostics (prefixed with the finding id) for a finding's cwe_relations.

    A `frozen` relation (Advantage only) is copied from an accepted-risk baseline finding: its shape and the
    per-kind signature are checked here; its equality to the baseline is checked by accepted_risk.frozen_cwe_errors.
    """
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
        if "frozen" in r:
            if not allow_frozen:
                err(f"{tag} frozen relation allowed only in Advantage")
            elif not isinstance(r["frozen"], dict):
                err(f"{tag} frozen must name baseline_finding_id and mark_id")
            continue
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
        elif src == "model" and (problem := model_cwe_problem(catalog, cid)):
            err(f"{tag} {problem}")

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
        # A frozen step keeps its accepted baseline finding's source (e.g. secret_table or advisory).
        if any(r.get("role") != "step" or ("frozen" not in r and r.get("source") != "model") for r in rels):
            err("chain finding allows only step model relations (or frozen step relations)")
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


def synthesis_cwe_errors(scan: Path, doc: dict, catalog: Catalog, *, allow_frozen: bool = False) -> list[str]:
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
            # A Tool Collection checkpoint from before CWE data omits cwe_ids: it lists none (no_precise_cwe).
            if a is None or not isinstance(a.get("cwe_ids", []), list):
                errs.append(f"{fid} advisory CWE data unavailable")
                continue
            adv_cwes = a.get("cwe_ids", [])
        errs.extend(validate_cwe_relations(f, catalog, stage="synthesis", advisory_cwes=adv_cwes,
                                           allow_frozen=allow_frozen))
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
        if "frozen" in r:
            if (r.get("role"), r.get("primitive_id")) in pending:
                raise ValueError(f"{fid} frozen CWE accepts no review")
        elif r.get("source") in ("advisory", "secret_table"):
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
    # ponytail: frozen relations only reach here through Advantage synthesis, which already admitted them
    errs = validate_cwe_relations(result, catalog, stage="final", allow_frozen=True)
    if errs:
        raise ValueError("; ".join(errs))
    return result


def corrected_cwe_errors(scan: Path, candidate: dict, corrected: dict, catalog: Catalog, *,
                         allow_frozen: bool = False) -> list[str]:
    """A verifier-corrected finding must keep synthesis-stage cwe_relations, checked like synthesis output."""
    if "cwe_relations" not in candidate:
        return []
    if "cwe_relations" not in corrected:
        return [f"{corrected.get('id', '?')} corrected finding must keep cwe_relations"]
    return synthesis_cwe_errors(scan, {"findings": [corrected]}, catalog, allow_frozen=allow_frozen)


def finalize_cwe(scan: Path, candidate: dict, result: dict, finding: dict, catalog: Catalog, *,
                 allow_frozen: bool = False) -> dict:
    """Final-stage CWE closure shared by finalize-verification and the phase gate; ValueError on problems."""
    if result.get("status") == "corrected":
        errs = corrected_cwe_errors(scan, candidate, result.get("corrected_finding") or {}, catalog,
                                    allow_frozen=allow_frozen)
        if errs:
            raise ValueError("; ".join(errs))
    return apply_cwe_reviews(finding, result.get("cwe_reviews"), catalog)


# --- CLI for agents: look entries up without reading the whole catalog ---

_STOP = frozenset("a an and are as at be by for from in into is it its of on or that the this to with without "
                  "not no can does do when which".split())


def _words(text: str) -> list[str]:
    return [w for w in re.findall(r"[a-z0-9]+", text.lower()) if w not in _STOP and len(w) > 1]


def _allowed_descendants(catalog: Catalog, cwe_id: int, limit: int = 12) -> list[int]:
    out, seen, queue = [], {cwe_id}, list(catalog.get(cwe_id).get("children", []))
    while queue and len(out) < limit:
        cid = queue.pop(0)
        if cid in seen or catalog.get(cid) is None:
            continue
        seen.add(cid)
        if model_cwe_problem(catalog, cid) is None:
            out.append(cid)
        queue.extend(catalog.get(cid).get("children", []))
    return out


def search(catalog: Catalog, query: str, limit: int = 15) -> list[tuple[int, float]]:
    """BM25 over name (weighted x2), description and extended description of CWEs a model may propose."""
    import math
    docs = {}
    for key, e in catalog.data["entries"].items():
        cid = int(key)
        if model_cwe_problem(catalog, cid) is None:
            docs[cid] = _words(" ".join([e.get("name", "")] * 2 + [e.get("description", ""), e.get("extended_description", "")]))
    if not docs:
        return []
    avg = sum(map(len, docs.values())) / len(docs)
    df: dict[str, int] = {}
    for words in docs.values():
        for w in set(words):
            df[w] = df.get(w, 0) + 1
    terms = set(_words(query))
    scores = []
    for cid, words in docs.items():
        s = 0.0
        for t in terms:
            tf = words.count(t)
            if tf:
                idf = math.log(1 + (len(docs) - df[t] + 0.5) / (df[t] + 0.5))
                s += idf * tf * 2.5 / (tf + 1.5 * (0.25 + 0.75 * len(words) / avg))
        if s > 0:
            scores.append((cid, s))
    return sorted(scores, key=lambda x: (-x[1], x[0]))[:limit]


def _first_sentence(text: str, cap: int = 160) -> str:
    s = text.split(". ")[0].rstrip(".")
    return s if len(s) <= cap else s[:cap - 1] + "…"


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Look up the pinned CWE catalog. Agents use this instead of reading the file.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("show", help="one entry in full").add_argument("cwe_id", type=int)
    s = sub.add_parser("search", help="CWEs a model may propose, ranked by keyword match")
    s.add_argument("query")
    s.add_argument("--limit", type=int, default=15)
    sub.add_parser("check", help="may a model propose this CWE?").add_argument("cwe_id", type=int)
    args = ap.parse_args(argv)
    cat = load_catalog()
    print(f"catalog_version: {cat.version}")
    if args.cmd == "search":
        hits = search(cat, args.query, args.limit)
        for cid, _ in hits:
            e = cat.get(cid)
            print(f"CWE-{cid} [{e.get('abstraction')}] {e.get('name')} — {_first_sentence(e.get('description', ''))}")
        if not hits:
            print("no match; try other root-cause words, or use review no_precise_cwe")
        return 0
    e = cat.get(args.cwe_id)
    if e is None:
        print(f"CWE-{args.cwe_id}: unknown CWE")
        return 1
    problem = model_cwe_problem(cat, args.cwe_id)
    if args.cmd == "show":
        print(f"CWE-{args.cwe_id} {e.get('name')}")
        print(f"abstraction: {e.get('abstraction')} | status: {e.get('status')} | mapping usage: {e.get('mapping_usage')}")
        print(f"parents: {e.get('parents', [])} | children: {e.get('children', [])}")
        print(f"description: {e.get('description', '')}")
        if e.get("extended_description"):
            print(f"extended: {e['extended_description']}")
    print(f"model may propose: {'yes' if problem is None else 'no, ' + problem}")
    if problem and (alts := _allowed_descendants(cat, args.cwe_id)):
        print("allowed more specific CWEs: " + ", ".join(f"CWE-{c} {cat.get(c).get('name')}" for c in alts))
    return 0 if args.cmd == "show" or problem is None else 1


if __name__ == "__main__":
    raise SystemExit(main())
