# CWE mapping and accepted risk in Advantage (part 5 of 5) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Advantage findings carry validated, independently reviewed `cwe_relations`; CWEs of accepted-risk baseline findings are carried forward frozen; Advantage reads marks read-only at init; @stake can mark Advantage findings.

**Architecture:** Reuse parts 1–4 unchanged where possible. Advantage init writes `baseline/accepted-risk-snapshot.json` from `triage.db` opened read-only. `validate_synthesis` and `verification_projection` in `scripts/advantage_pipeline.py` (each already shared by its finalizer and phase gate) call the existing CWE validator and `finalize_cwe`. A relation copied from an accepted baseline finding carries a `frozen` marker that skips mapping/review and must equal the baseline relation.

**Tech Stack:** Python 3 stdlib (sqlite3, json), JSON Schema files under `schemas/v2/`, OMP agent prompts in `.omp/`, @stake TypeScript (React, vitest).

**Spec:** `docs/superpowers/specs/2026-11-26-cwe-mapping-accepted-risk-design.md` §8 and delivery step 8. Earlier plans: `docs/superpowers/plans/2026-11-2[6-7]-*.md`.

## Global Constraints

- All work on branch `feat/cwe-later-runs`; one commit per task. No `Co-Authored-By: Claude` (or any Claude attribution) in commit messages.
- Python: stdlib only; no new dependencies. @stake: no new npm dependencies.
- Never create `config.toml`. Python tests run with `VULNOPS_CONFIG_PATH=config.toml.example`.
- `target/` is read-only; never write in `scans/` or `target/`; completed bundles are never rewritten.
- Advantage never writes `triage.db` (spec: "read-only, immutable input"); `triage_store.py` stays its only writer.
- "Advantage does not re-investigate the CWEs of an accepted-risk finding: its `cwe_relations` are carried forward frozen, not re-mapped, re-reviewed or corrected."
- "The accepted finding may still serve as a step in a new chain … the accepted step keeps its frozen CWE, shown as `risk accepted`."
- Accepted-risk relations show "CWE applies · risk accepted", not "not applying".
- Legacy completed Advantage bundles without `cwe_relations` must stay readable (AGENTS.md §2.15: read old records by required structure, never rewrite).
- Advantage gates follow AGENTS.md §18: unusable child (reviewer) evidence is discarded and the finding stays unconfirmed; it does not fail the phase.

## Rulings made while planning

- Snapshot location `baseline/accepted-risk-snapshot.json` (inside the existing local `baseline` namespace, so no new bundle directory rules). Same schema as the ordinary snapshot.
- Source of marks: `triage.db` (current authority) opened read-only; if the db is missing or unreadable, fall back to the selected audit's `triage/accepted-risk-snapshot.json` marks and record a limitation.
- A baseline finding is "accepted" when its `triage_store.fingerprint` equals an active snapshot mark's fingerprint.
- Freezing applies to `baseline_revalidation` links (same finding) and to chain steps marked frozen. `impact_expansion` and `baseline_correction` are new judgments and map CWEs normally.
- A baseline finding without `cwe_relations` (audit older than part 1) has nothing to freeze; its revalidation maps normally.
- No Advantage "accepted risk still holds" review (spec does not ask for it); the frozen relation carries the mark id.

## Review Focus

1. A legacy completed Advantage bundle without any `cwe_relations` still passes `validate-advantage.py <base> --portable` and renders unchanged (Task 4 test).
2. A clean WAL-mode `triage.db` with no `-wal`/`-shm` files next to it is read read-only: marks come back, the db bytes are unchanged and no new file appears in its directory (Task 1 test).
3. A mark withdrawn after Advantage init does not change that invocation's snapshot (Task 1 test).
4. A verifier `corrected_finding` that drops or alters a frozen relation leaves the finding unconfirmed, not the phase failed (Task 3 test).
5. An accepted baseline finding produced before part 1 (no `cwe_relations`) revalidated by Advantage is mapped normally, not rejected for missing frozen relations (Task 2 test).

---

### Task 1: Read-only marks intake for Advantage, Advantage runs indexable

**Files:**
- Modify: `scripts/triage_store.py` (`connect_readonly`, `write_snapshot`, `index_run`)
- Modify: `scripts/accepted_risk.py` (`ADVANTAGE_SNAPSHOT`, `accepted_baseline_ids`)
- Modify: `scripts/advantage_lifecycle.py` (`initialize`, after `atomic_json(base / "baseline/catalog.json", catalog)`)
- Test: `tests/test_accepted_risk_snapshot.py`, `tests/test_triage_store.py`, `tests/test_advantage_lifecycle.py`

**Interfaces:**
- Produces: `triage_store.connect_readonly(db_path: Path) -> sqlite3.Connection`; `triage_store.write_snapshot(root, application, out, db=None, *, readonly: bool = False, fallback: Path | None = None) -> dict` (existing callers unchanged); `accepted_risk.ADVANTAGE_SNAPSHOT = "baseline/accepted-risk-snapshot.json"`; `accepted_risk.accepted_baseline_ids(snapshot: dict, baseline: dict[str, dict]) -> dict[str, str]` (baseline finding id → mark_id).

- [ ] **Step 1: Write failing tests**

```python
def test_readonly_snapshot_never_writes_db(tmp_path):        # tests/test_accepted_risk_snapshot.py
    # build db with one active + one withdrawn mark via triage_store, close it, remove -wal/-shm if present
    before = {p.name: p.read_bytes() for p in db.parent.iterdir()}
    doc = write_snapshot(root, "app", out, str(db), readonly=True)
    assert [m["mark_id"] for m in doc["marks"]] == [active_id] and doc["limitation"] is None
    assert {p.name: p.read_bytes() for p in db.parent.iterdir()} == before

def test_readonly_snapshot_missing_db_uses_fallback(tmp_path):
    doc = write_snapshot(root, "app", out, str(tmp_path / "absent.db"), readonly=True, fallback=audit_snapshot)
    assert doc["marks"] == json.loads(audit_snapshot.read_text())["marks"]
    assert "triage.db" in doc["limitation"] and not (tmp_path / "absent.db").exists()

def test_snapshot_unchanged_after_later_withdraw(tmp_path):
    write_snapshot(root, "app", out, str(db), readonly=True); first = out.read_bytes()
    withdraw_mark(connect(db), active_id)
    assert out.read_bytes() == first

def test_index_run_reads_advantage_publication_repository(tmp_path):   # tests/test_triage_store.py
    # report without top-level "repository" but with publication.repository == "Synthetic shop"
    assert index_run(con, adv_base)["application"] == "Synthetic shop"

def test_accepted_baseline_ids_by_fingerprint():                       # tests/test_accepted_risk.py
    assert accepted_baseline_ids({"marks": [{"mark_id": "a"*32, "fingerprint": fingerprint(f)}]}, {"F-1": f, "F-2": g}) == {"F-1": "a"*32}
```

Plus in `tests/test_advantage_lifecycle.py`: after a successful init, `baseline/accepted-risk-snapshot.json` exists, validates against `accepted-risk-snapshot`, and `application == context["repository"]`.

- [ ] **Step 2: Run tests, expect FAIL** — `VULNOPS_CONFIG_PATH=config.toml.example python3 -m pytest -q tests/test_accepted_risk_snapshot.py tests/test_triage_store.py tests/test_accepted_risk.py tests/test_advantage_lifecycle.py`

- [ ] **Step 3: Implement**
  - `connect_readonly`: `sqlite3.connect(f"file:{path}?mode=ro", uri=True)`; if opening or the first query raises `sqlite3.OperationalError`, copy the db (and `-wal` if present) into a `tempfile.TemporaryDirectory()` and open the copy. Raise `TriageError` when `PRAGMA user_version` < `SCHEMA_VERSION`. Never migrate, never refresh the CWE table.
  - `write_snapshot(..., readonly=True)` uses `connect_readonly`; when the db is missing or unreadable and `fallback` is an existing file, take its `marks` and set `limitation` to `"triage.db <missing|unreadable: …>; marks from the selected audit's snapshot"`.
  - `index_run`: `app = report.get("repository") or (report.get("publication") or {}).get("repository")`; same error when neither is a string.
  - `initialize`: `write_snapshot(ROOT, context["repository"], base / ADVANTAGE_SNAPSHOT, os.environ.get("VULNOPS_TRIAGE_DB"), readonly=True, fallback=scan / "triage/accepted-risk-snapshot.json")`. Any exception from it must not abort init (record limitation, as `write_snapshot` already does).

- [ ] **Step 4: Run tests, expect PASS** (same command, plus `tests/test_advantage_baseline.py`)

- [ ] **Step 5: Commit** — `git commit -m "feat(advantage): read-only accepted-risk snapshot at init, index Advantage runs"`

---

### Task 2: CWE relations in Advantage synthesis, frozen relations

**Files:**
- Modify: `schemas/v2/synthesis-findings.schema.json` (`$defs.cweRelation` gains optional `frozen`)
- Modify: `schemas/v2/advantage-synthesis.schema.json`, `schemas/v2/advantage-verification.schema.json` (`$defs.finding.properties.cwe_relations`, optional, same shape as ordinary: array of `synthesis-findings.schema.json#/$defs/cweRelation`, 1–64)
- Modify: `scripts/cwe_catalog.py`, `scripts/accepted_risk.py`, `scripts/advantage_pipeline.py` (`validate_synthesis`)
- Modify: `.omp/agents/vulnops-advantage-synthesis.md`, `.omp/skills/vulnops-cwe-mapping/SKILL.md`, `AGENTS.md` §18
- Modify: Advantage test fixtures that author synthesis dossiers (`tests/test_advantage_pipeline.py` helpers such as `authored_chain`, `tests/advantage_native_fixture.py`) so every authored finding carries valid `cwe_relations`
- Test: `tests/test_advantage_cwe.py` (new)

**Interfaces:**
- Consumes: Task 1 `ADVANTAGE_SNAPSHOT`, `accepted_baseline_ids`.
- Produces: `frozen` relation field `{"baseline_finding_id": str, "mark_id": str (32 hex)}`; `cwe_catalog.validate_cwe_relations(..., allow_frozen: bool = False)`; `synthesis_cwe_errors(scan, doc, catalog, *, allow_frozen=False)`; `corrected_cwe_errors(scan, candidate, corrected, catalog, *, allow_frozen=False)`; `finalize_cwe(scan, candidate, result, finding, catalog, *, allow_frozen=False)`; `apply_cwe_reviews` passes frozen relations through unchanged and raises on a review keyed to one; `accepted_risk.frozen_relations(finding) -> list[dict]`; `accepted_risk.frozen_cwe_errors(finding, link, baseline: dict[str, dict], accepted: dict[str, str]) -> list[str]`; `advantage_pipeline.advantage_accepted(context) -> dict[str, str]`.

- [ ] **Step 1: Write failing tests** in `tests/test_advantage_cwe.py`

```python
def test_frozen_rejected_outside_advantage():
    assert any("frozen" in e for e in validate_cwe_relations(code_finding(rel(639, frozen=F)), cat, stage="synthesis"))

def test_frozen_skips_stage_and_catalog_version_checks():
    f = code_finding(rel(639, review="confirmed", catalog_version="4.18", frozen=F))
    assert validate_cwe_relations(f, cat, stage="synthesis", allow_frozen=True) == []

def test_revalidation_of_accepted_baseline_must_copy_relations_frozen():
    link = {"classification": "baseline_revalidation", "baseline_ids": ["B-1"]}
    assert frozen_cwe_errors(copy_with_frozen(baseline["B-1"], "B-1", MARK), link, baseline, {"B-1": MARK}) == []
    assert frozen_cwe_errors(code_finding(rel(862)), link, baseline, {"B-1": MARK})          # re-mapped -> error
    assert frozen_cwe_errors(copy_with_frozen(baseline["B-1"], "B-1", "b"*32), link, baseline, {"B-1": MARK})  # wrong mark

def test_frozen_chain_step_must_match_a_baseline_relation():
    link = {"classification": "new_chain", "baseline_ids": ["B-1"]}
    ok = chain_finding([step_rel("P-1", 639, frozen={"baseline_finding_id": "B-1", "mark_id": MARK}), step_rel("P-2", 862)])
    assert frozen_cwe_errors(ok, link, baseline, {"B-1": MARK}) == []
    bad = chain_finding([step_rel("P-1", 22, frozen={"baseline_finding_id": "B-1", "mark_id": MARK}), step_rel("P-2", 862)])
    assert frozen_cwe_errors(bad, link, baseline, {"B-1": MARK})

def test_frozen_requires_accepted_linked_baseline():
    link = {"classification": "new_chain", "baseline_ids": []}
    assert frozen_cwe_errors(ok_chain, link, baseline, {"B-1": MARK})

def test_pre_part1_accepted_baseline_maps_normally():            # Review Focus 5
    baseline = {"B-1": without_cwe_relations(base_finding)}
    link = {"classification": "baseline_revalidation", "baseline_ids": ["B-1"]}
    assert frozen_cwe_errors(code_finding(rel(639)), link, baseline, {"B-1": MARK}) == []

def test_apply_reviews_passes_frozen_and_rejects_review_of_frozen():
    f = chain_finding([step_rel("P-1", 639, review="confirmed", frozen=F), step_rel("P-2", 862)])
    out = apply_cwe_reviews(f, [review("step", "P-2", "confirmed", 862)], cat)
    assert out["cwe_relations"][0] == f["cwe_relations"][0]
    with pytest.raises(ValueError): apply_cwe_reviews(f, [review("step", "P-1", "confirmed", 639), review("step", "P-2", "confirmed", 862)], cat)

def test_advantage_synthesis_requires_cwe_relations():
    # via the existing Advantage pipeline fixture: a synthesized dossier without cwe_relations -> validate_synthesis raises ValueError mentioning "cwe_relations"
```

- [ ] **Step 2: Run, expect FAIL** — `VULNOPS_CONFIG_PATH=config.toml.example python3 -m pytest -q tests/test_advantage_cwe.py`

- [ ] **Step 3: Implement**
  - `validate_cwe_relations`: a relation with `frozen` is an error unless `allow_frozen`; when allowed, skip that relation's stage, catalog-version, evidence-ref and `model_cwe_problem` checks (still enforce the `cwe_id`/`review`/`primitive_id` shape and the per-kind signature).
  - `apply_cwe_reviews`: frozen relations are kept as-is and are not counted as missing reviews; a review whose key matches a frozen relation raises `ValueError(f"{fid} frozen CWE accepts no review")`.
  - `frozen_cwe_errors` rules: every frozen relation's `baseline_finding_id` is in `link["baseline_ids"]` and in `accepted` with the same `mark_id`, and the relation minus `frozen`/`role`/`primitive_id` equals one of that baseline finding's relations minus `role`/`primitive_id`. For `baseline_revalidation` of an accepted baseline finding that has `cwe_relations`, the finding's relations minus `frozen` must equal the baseline's list exactly, each frozen to it.
  - `advantage_accepted(context)`: load `base_of(context) / ADVANTAGE_SNAPSHOT` (missing → no marks) and return `accepted_baseline_ids(snapshot, baseline_findings(context))`.
  - `validate_synthesis`, per finding (mode is never `actions` here): errors = `synthesis_cwe_errors(Path(context["baseline"]["root"]), {"findings": [finding]}, load_catalog(), allow_frozen=True)` + `frozen_cwe_errors(finding, link, baseline, accepted)`; raise `ValueError("; ".join(errors))` if any. The baseline root is the advisory source for dependency findings.
  - Prompt (`vulnops-advantage-synthesis.md`): every finding carries `cwe_relations` per `skill://vulnops-cwe-mapping`; for a baseline finding listed in `baseline/accepted-risk-snapshot.json` (fingerprint match), copy its `cwe_relations` unchanged with `frozen` on revalidation, and use its relation frozen for a chain step it supplies. Add the skill to the skill list.
  - Skill: short "Advantage: frozen relations" section with the rules above. AGENTS.md §18: one line, matching §7.6's style.
  - Update Advantage fixtures so existing Advantage tests author valid `cwe_relations` (and keep passing).

- [ ] **Step 4: Run, expect PASS** — `VULNOPS_CONFIG_PATH=config.toml.example python3 -m pytest -q tests/test_advantage_cwe.py tests/test_advantage_pipeline.py tests/test_advantage_integration.py tests/test_cwe_relations.py tests/test_synthesis_cwe.py tests/test_verification_cwe.py`

- [ ] **Step 5: Commit** — `git commit -m "feat(advantage): CWE relations in Advantage synthesis, frozen CWEs for accepted baseline findings"`

---

### Task 3: Advantage independent review of CWEs

**Files:**
- Modify: `schemas/v2/advantage-verification-result.schema.json` (optional `cwe_reviews`, `$ref` to `independent-verification-result.schema.json#/properties/cwe_reviews`)
- Modify: `scripts/advantage_pipeline.py` (`verification_projection`)
- Modify: `.omp/agents/vulnops-advantage-verify-one.md`, `AGENTS.md` §18
- Modify: Advantage review fixtures (`authored_review` etc.) to return `cwe_reviews` for model relations
- Test: `tests/test_advantage_cwe.py`

**Interfaces:**
- Consumes: Task 2 `finalize_cwe(..., allow_frozen=True)`, `frozen_relations`.

- [ ] **Step 1: Write failing tests** (pipeline fixture)

```python
def test_final_finding_applies_cwe_reviews():          # corrected review -> final relation cwe_id new, corrected_from old
def test_missing_cwe_review_leaves_finding_unconfirmed():
    # review without cwe_reviews for a model relation -> finding in value["unconfirmed"], phase projection still builds
def test_corrected_finding_cannot_change_frozen_relation():   # Review Focus 4
    # corrected_finding with a frozen relation altered or dropped -> unconfirmed
def test_frozen_relation_survives_to_final_unchanged():
```

- [ ] **Step 2: Run, expect FAIL**

- [ ] **Step 3: Implement** inside the existing `try` in `verification_projection`, after `effective` is chosen: if corrected, require `frozen_relations(effective) == frozen_relations(candidates[fid])` (else `ValueError`); then `effective = finalize_cwe(Path(context["baseline"]["root"]), candidates[fid], result, effective, load_catalog(), allow_frozen=True)`. Errors land in the existing `except` and make the finding unconfirmed. Move the `try` end if needed so this stays inside it. Prompt: return `cwe_reviews` for every non-frozen `source: model` relation per the skill; never review frozen relations.

- [ ] **Step 4: Run, expect PASS** — Task 2's command

- [ ] **Step 5: Commit** — `git commit -m "feat(advantage): independent verifiers review Advantage CWE relations"`

---

### Task 4: Advantage report shows CWEs and "risk accepted"

**Files:**
- Modify: `scripts/render-report.py` (`cwe_line`)
- Modify: `scripts/advantage_reporting.py` (`_finding_lines`)
- Test: `tests/test_report_cwe.py`, `tests/test_advantage_reporting.py`, `tests/test_advantage_publication.py`

- [ ] **Step 1: Write failing tests**

```python
def test_cwe_line_frozen_shows_risk_accepted():
    assert cwe_line({"cwe_relations": [rel(639, review="confirmed", frozen=F)]}, cat).endswith("(confirmed) · risk accepted")
def test_advantage_markdown_has_cwe_line():           # rendered Advantage finding contains "**CWE:** [CWE-639]"
def test_legacy_advantage_bundle_without_cwe_still_valid():   # Review Focus 1: portable validation + identical Markdown
```

- [ ] **Step 2: Run, expect FAIL**

- [ ] **Step 3: Implement** — `cwe_line` appends `" · risk accepted"` to a frozen relation's text; `_finding_lines` adds `renderer.cwe_line(finding, renderer.load_catalog())` (when not None) right after the severity/classification line, followed by `""`. Findings without `cwe_relations` render exactly as before.

- [ ] **Step 4: Run, expect PASS** — `VULNOPS_CONFIG_PATH=config.toml.example python3 -m pytest -q tests/test_report_cwe.py tests/test_advantage_reporting.py tests/test_advantage_publication.py tests/test_advantage_pipeline.py`

- [ ] **Step 5: Commit** — `git commit -m "feat(advantage): CWE line and risk-accepted label in the Advantage report"`

---

### Task 5: @stake marks Advantage findings, shows frozen CWEs

**Files:**
- Modify: `stake/src/data/triage.ts` (`canMark`), `stake/server/server.ts` (the three `source.kind === 'audit'` triage filters: status, mark, import)
- Modify: `stake/src/features/findings/CweRelations.tsx` and the CWE relation type (optional `frozen`)
- Test: `stake/tests/accept-risk.test.tsx`, the existing server triage route test file, CWE relations test

- [ ] **Step 1: Write failing tests**

```ts
expect(canMark({ runId: 'r', origin: 'assessed' } as never, a('advantage'))).toBe(true);
expect(canMark({ runId: 'r', origin: 'historical' } as never, a('advantage'))).toBe(false);
// server: POST /api/triage/marks with an Advantage runId spawns `mark --run <advantage inputPath>`; GET /api/triage passes Advantage runs to `status`
// CweRelations: a relation with frozen renders "risk accepted"
```

- [ ] **Step 2: Run, expect FAIL** — `cd stake && npx vitest run tests/accept-risk.test.tsx <server test> <cwe test>`

- [ ] **Step 3: Implement** — `canMark`: kind `audit` or `advantage`, origin `assessed`. Server: triage filters accept both kinds; error text "Supply an assessed runId and a findingId.". CWE section: frozen relation shows a "risk accepted" badge next to the review label.

- [ ] **Step 4: Run, expect PASS** — `cd stake && npx tsc --noEmit && npx vitest run`

- [ ] **Step 5: Commit** — `git commit -m "feat(stake): accept risk on Advantage findings, show frozen CWEs as risk accepted"`
