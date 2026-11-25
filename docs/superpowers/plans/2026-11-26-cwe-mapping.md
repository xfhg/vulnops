# CWE Mapping Implementation Plan (plan 1 of 5)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every new ordinary-audit finding carries validated, independently reviewed `cwe_relations`, backed by a pinned offline MITRE CWE catalog.

**Architecture:** A compact catalog JSON derived from the MITRE CWE XML is committed under `config/` and read by one module, `scripts/cwe_catalog.py`, which also owns relation validation. Synthesis proposes relations (dependency CWEs are copied from OSV advisories captured during Wraith normalization; secrets are fixed to CWE-798). `finalize-synthesis.py` validates them. Independent verifiers return `cwe_reviews`, which `finalize-verification.py` applies to final findings. The report renders a CWE line.

**Tech Stack:** Python 3.11 stdlib (`xml.etree`, `zipfile`, `json`), JSON Schema 2020-12 via `scripts/validate-json.py`, pytest, OMP agent/skill Markdown.

**Spec:** `docs/superpowers/specs/2026-11-26-cwe-mapping-accepted-risk-design.md` (delivery steps 1–3). Later plans: 2 triage DB + fingerprint, 3 @stake, 4 later-run matching, 5 Advantage.

## Global Constraints

- The audit runs offline: no network access at audit time. The catalog is committed, never fetched during a run.
- Schema `2.0`; new fields are **optional in JSON Schema** so legacy and retained bundles stay readable. Presence is enforced by finalizers for new output only.
- Never auto-correct a model-proposed CWE. Validators return diagnostics; finalizers never rewrite model judgments. Deterministic sources (`advisory`, `secret_table`) may be auto-confirmed.
- `no_precise_cwe` (with `cwe_id: null`) is a valid outcome, never an error.
- Model-sourced CWEs must be in MITRE View 1003 or a descendant of a View-1003 entry; never Category/View entries, Deprecated/Obsolete entries, or `Discouraged`/`Prohibited` mapping usage.
- Chains: one `step` relation per `primitive_steps` entry, in order; no chain-level CWE.
- Doctrine lives in a skill (`.omp/skills/vulnops-cwe-mapping/`), not duplicated in agent prompts (AGENTS.md §16).
- Advantage schemas and agents are untouched in this plan.

## Deviations from the spec (decided during planning, flag at review)

- **Catalog pinning (spec §4):** instead of a fetch script + lock + `offline-pack.sh` change, a derived `config/cwe-catalog.json` is committed. It records the MITRE version and the SHA-256 of the source zip. The pin is equally strict, with no runtime download, cache or packaging change.
- **Secret table (spec §2):** `exposure_path` is free text, so there is no deterministic key for 312/532/540. Secret findings get exactly CWE-798. Exposure-specific CWEs are deferred.

## Review Focus

1. **Legacy and retained documents without `cwe_relations`.** Report-only resume, retained synthesis drafts and old bundles must still pass schema validation and render. Test: Task 2 `test_schema_accepts_finding_without_cwe_relations`, Task 6 `test_render_without_cwe_relations`.
2. **Advisory ID not directly in the OSV zip** (PYSEC/CVE ID whose GHSA alias has `cwe_ids`; ID absent; record without `database_specific`). Expected: alias fallback, otherwise `[]`, never a crash. Test: Task 3 `test_lookup_uses_alias_and_tolerates_missing`.
3. **Model proposes a Category/Pillar/deprecated ID or a string like `"CWE-89"`.** Expected: a precise diagnostic naming the finding and ID, not an exception. Test: Task 2 `test_rejects_category_deprecated_and_discouraged`, `test_schema_rejects_string_cwe_id`.
4. **Chain step relations out of order, duplicated or missing a step.** Expected: rejection naming the primitive. Test: Task 2 `test_chain_requires_one_step_relation_per_primitive_in_order`.
5. **Verifier returns `corrected` with a `corrected_finding` whose primitives differ from the candidate.** Reviews are keyed to the *effective* finding's relations. Test: Task 5 `test_reviews_apply_to_effective_corrected_finding`.

---

### Task 1: Pinned CWE catalog and loader

**Files:**
- Create: `scripts/build-cwe-catalog.py` (dev-time builder, MITRE XML → compact JSON)
- Create: `scripts/cwe_catalog.py` (loader; Task 2 adds validation)
- Create: `config/cwe-catalog.json` (generated, committed)
- Test: `tests/test_cwe_catalog.py`

**Interfaces:**
- Produces: `build_catalog(xml_bytes: bytes, *, version: str, source_sha256: str) -> dict`; `load_catalog(path: Path | None = None) -> Catalog` (cached per path; default `config/cwe-catalog.json`); `Catalog(data: dict)`; `Catalog.data: dict` (the raw JSON); `Catalog.version: str`; `Catalog.get(cwe_id: int) -> dict | None`; `Catalog.is_view_1003_or_descendant(cwe_id: int) -> bool`.
- Catalog JSON shape:
  ```json
  {"schema": "vulnops.cwe-catalog.v1", "version": "4.x", "source_url": "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip",
   "source_sha256": "<64 hex>", "entries": {"89": {"kind": "weakness", "name": "...", "abstraction": "Base",
   "status": "Stable", "mapping_usage": "Allowed", "in_view_1003": true, "parents": [943], "children": [564],
   "description": "...", "extended_description": "...", "embedding_text": "CWE-89 <name>: <description>"}}}
  ```
  Category entries carry only `kind: "category"`, `name`, `status`, `mapping_usage`.

- [ ] **Step 1: Write failing tests** with an inline minimal XML fixture (namespace `http://cwe.mitre.org/cwe-7`) containing View 1003, Weakness 707 (Class), Weakness 89 (Base, ChildOf 707 in View 1000, member of 1003), Weakness 564 (Variant, ChildOf 89, not in 1003), Weakness 1 (Status `Deprecated`) and Category 1211 (Usage `Prohibited`).
  ```python
  def test_build_catalog_extracts_entries():
      cat = build_catalog(FIXTURE, version="4.99", source_sha256="a"*64)
      e = cat["entries"]["89"]
      assert e["kind"] == "weakness" and e["abstraction"] == "Base" and e["in_view_1003"] is True
      assert e["parents"] == [707] and e["children"] == [564]
      assert e["embedding_text"].startswith("CWE-89 ")
      assert cat["entries"]["1211"] == {"kind": "category", "name": ANY_STR, "status": ANY_STR, "mapping_usage": "Prohibited"}
  def test_descendant_of_view_1003():
      c = Catalog(build_catalog(FIXTURE, version="4.99", source_sha256="a"*64))
      assert c.is_view_1003_or_descendant(564) and c.is_view_1003_or_descendant(89)
      assert not c.is_view_1003_or_descendant(707)
  def test_committed_catalog_is_well_formed():
      c = load_catalog()
      assert re.fullmatch(r"[0-9a-f]{64}", c.data["source_sha256"])
      assert c.get(89)["in_view_1003"] and c.get(798)["kind"] == "weakness"
  ```
- [ ] **Step 2: Run** `python3 -m pytest tests/test_cwe_catalog.py -v`. Expected: FAIL (module missing).
- [ ] **Step 3: Implement the builder and loader.** XML facts the tests don't fix: parents come from `Related_Weakness[@Nature="ChildOf"][@View_ID="1000"]/@CWE_ID`. `in_view_1003` is true if the ID is a `Has_Member` of `View[@ID="1003"]` or has any `Related_Weakness` with `@View_ID="1003"`. Children are the inverse of parents. Use `"".join(el.itertext())` with whitespace collapsed for description fields (they contain XHTML). `mapping_usage` comes from `Mapping_Notes/Usage`, defaulting to `"Allowed"` when absent. `is_view_1003_or_descendant` walks parents with a visited set. CLI: `build-cwe-catalog.py <cwec_vX.Y.xml.zip> --out config/cwe-catalog.json`; it reads the single XML member, takes `version` from the root `Weakness_Catalog/@Version` and computes `source_sha256` over the zip bytes. Output is sorted-key, `separators=(",", ":")` JSON.
- [ ] **Step 4: Generate the real catalog.** Download `https://cwe.mitre.org/data/xml/cwec_latest.xml.zip` once (developer machine, needs network; ask the user first), then run the CLI. Check that the file is under 6 MB.
- [ ] **Step 5: Run** `python3 -m pytest tests/test_cwe_catalog.py -v`. Expected: PASS.
- [ ] **Step 6: Commit.** `git add scripts/build-cwe-catalog.py scripts/cwe_catalog.py config/cwe-catalog.json tests/test_cwe_catalog.py && git commit -m "feat(cwe): pinned MITRE CWE catalog and loader"`

### Task 2: Relation schema and validator

**Files:**
- Modify: `schemas/v2/synthesis-findings.schema.json` (add `$defs.cweRelation`; optional `cwe_relations` property on `$defs.finding`)
- Modify: `schemas/v2/final-findings.schema.json` (optional `cwe_relations` on `$defs.finding`, `$ref` to the synthesis def)
- Modify: `scripts/cwe_catalog.py`
- Test: `tests/test_cwe_relations.py`

**Interfaces:**
- Consumes: Task 1 `load_catalog`, `Catalog`.
- Produces: `validate_cwe_relations(finding: dict, catalog: Catalog, *, stage: Literal["synthesis", "final"], advisory_cwes: list[int] | None = None) -> list[str]`, which returns diagnostics prefixed `"<finding id> "`. Constant `SECRET_CWE = 798`.
- `cweRelation` (additionalProperties false; all required): `cwe_id` (integer ≥1 or null), `role` enum `primary|step|advisory`, `primitive_id` (string or null), `source` enum `advisory|secret_table|model`, `rationale` (string 1–8000), `evidence_refs` (array of strings 1–512, maxItems 64), `review` enum `proposed|confirmed|corrected|no_precise_cwe`, `corrected_from` (integer ≥1 or null), `catalog_version` (string 1–64). `cwe_relations`: array of `cweRelation`, minItems 1, maxItems 64.

Rules (all from the spec; the validator enforces exactly these):

| finding_kind | Required relations |
|---|---|
| `code` | exactly one, `role: primary`, `source: model` |
| `chain` | one `role: step`, `source: model` per `primitive_steps[i].primitive_id`, same order; no other roles |
| `dependency` | if `advisory_cwes` non-empty: one `role: advisory`, `source: advisory` per ID, same set; if empty: exactly one with `cwe_id: null`, `review: no_precise_cwe`, `source: advisory` |
| `secret` | exactly one, `role: primary`, `source: secret_table`, `cwe_id: 798` |

- `primitive_id` is non-null if and only if `role == "step"`.
- `cwe_id: null` if and only if `review == "no_precise_cwe"`.
- `corrected_from` is non-null if and only if `review == "corrected"`.
- `source: model` with a non-null `cwe_id` requires `evidence_refs` minItems 1.
- `stage == "synthesis"`: `review` ∈ {`proposed`, `no_precise_cwe`}. `stage == "final"`: `review` ≠ `proposed`.
- `catalog_version == catalog.version`.
- Catalog: every non-null ID exists. For `source: model`, the entry must have `kind == "weakness"`, status not in {`Deprecated`, `Obsolete`}, `mapping_usage` not in {`Discouraged`, `Prohibited`}, and `is_view_1003_or_descendant`. For `source: advisory`, existence only.

- [ ] **Step 1: Write failing tests** using `tests/test_dossiers.sample_finding()` plus a fixture `Catalog` built from Task 1's XML fixture extended with 798:
  `test_schema_accepts_finding_without_cwe_relations`, `test_schema_rejects_string_cwe_id` (`"CWE-89"` → schema error), `test_code_requires_single_model_primary`, `test_rejects_category_deprecated_and_discouraged` (1211, 1 and a Discouraged entry each produce a diagnostic containing `"F-001"` and the ID), `test_model_child_outside_1003_allowed_when_descendant` (564 ok), `test_chain_requires_one_step_relation_per_primitive_in_order` (swapped order, duplicate, missing step: each rejected with the primitive ID in the message), `test_dependency_matches_advisory_cwes` (set mismatch rejected; empty advisory list requires the single null relation), `test_secret_requires_798`, `test_stage_review_values`, `test_catalog_version_must_match`.
- [ ] **Step 2: Run** `python3 -m pytest tests/test_cwe_relations.py -v`. Expected: FAIL.
- [ ] **Step 3: Add the schema defs and implement `validate_cwe_relations`.**
- [ ] **Step 4: Run** `python3 -m pytest tests/test_cwe_relations.py tests/test_dossiers.py tests/test_report_dossiers.py -v`. Expected: PASS. Existing tests stay green because the field is optional.
- [ ] **Step 5: Commit.** `git commit -m "feat(cwe): finding-to-CWE relation schema and validator"`

### Task 3: Capture advisory CWEs during Wraith normalization

**Files:**
- Modify: `scripts/normalize-wraith.py` (new optional `--osv-cache <dir>`; adds `cwe_ids` to each advisory)
- Modify: `scripts/run-wraith.sh:79-` (pass `--osv-cache "$db"`)
- Modify: `schemas/v2/sca-advisories.schema.json` (optional `cwe_ids`: array of integers ≥1, uniqueItems, maxItems 32)
- Test: `tests/test_wraith_cwe.py`

**Interfaces:**
- Produces: `osv_cwe_ids(cache_root: Path, ecosystem: str, advisory_id: str) -> list[int]` in `normalize-wraith.py`, sorted and unique. Downstream readers get `advisory["cwe_ids"]` (absent in legacy files means unknown).
- OSV layout (from `osv_snapshot.target_path`): `<cache_root>/osv-scalibr/<ecosystem>/all.zip`, one member `<ID>.json` per record. CWE strings sit at `database_specific.cwe_ids` like `"CWE-89"`. If the ID's own record has none, try each entry of its `aliases` present in the same zip. A missing zip, record or field gives `[]`.

- [ ] **Step 1: Write failing tests** that build a temporary `all.zip` with `GHSA-x.json` (`cwe_ids: ["CWE-89","CWE-20"]`), `PYSEC-1.json` (no `database_specific`, `aliases: ["GHSA-x"]`) and `PYSEC-2.json` (no CWE, no alias):
  ```python
  def test_lookup_uses_alias_and_tolerates_missing(tmp_path):
      assert osv_cwe_ids(root, "PyPI", "GHSA-x") == [20, 89]
      assert osv_cwe_ids(root, "PyPI", "PYSEC-1") == [20, 89]
      assert osv_cwe_ids(root, "PyPI", "PYSEC-2") == []
      assert osv_cwe_ids(root, "PyPI", "NOPE") == []
      assert osv_cwe_ids(tmp_path / "absent", "PyPI", "GHSA-x") == []
  def test_normalized_output_carries_cwe_ids_and_validates(tmp_path): ...  # run main() via subprocess with a stub Wraith envelope on stdin; assert advisories[0]["cwe_ids"] == [20, 89] and the output validates against sca-advisories.schema.json
  ```
- [ ] **Step 2: Run** `python3 -m pytest tests/test_wraith_cwe.py -v`. Expected: FAIL.
- [ ] **Step 3: Implement.** Without `--osv-cache`, omit `cwe_ids` (backward compatible). Ignore malformed `CWE-` strings.
- [ ] **Step 4: Run** `python3 -m pytest tests/test_wraith_cwe.py -v`. Expected: PASS.
- [ ] **Step 5: Commit.** `git commit -m "feat(cwe): capture advisory CWE IDs from local OSV snapshot"`

### Task 4: Synthesis proposes and the finalizer enforces

**Files:**
- Create: `.omp/skills/vulnops-cwe-mapping/SKILL.md`
- Modify: `.omp/agents/vulnops-synthesis.md` (add `skill://vulnops-cwe-mapping` to its skill list at ~line 192, plus one sentence requiring `cwe_relations` on every finding)
- Modify: `scripts/finalize-synthesis.py:222` (after `semantic_synthesis`)
- Modify: `AGENTS.md` §7.6 (one sentence)
- Test: `tests/test_synthesis_cwe.py`

**Interfaces:**
- Consumes: Task 2 `validate_cwe_relations(..., stage="synthesis", advisory_cwes=...)`; Task 3 `cwe_ids` in `tool-collection/sca-advisories.json`.
- Produces: `synthesis_cwe_errors(scan: Path, doc: dict, catalog: Catalog) -> list[str]` in `scripts/cwe_catalog.py`. Every finding must have `cwe_relations` (missing → `"<id> requires cwe_relations"`). For dependency findings, `advisory_cwes` is the `cwe_ids` of the advisory whose `advisory_id == finding.dependency.advisory_id`. A missing advisory or a missing `cwe_ids` key gives the diagnostic `"<id> advisory CWE data unavailable"`.

Skill content (doctrine, ≤60 lines):
- Map the **root cause**, never the impact.
- Choose the most specific Base/Variant that the root-cause evidence supports; prefer View 1003.
- Never use Pillars, Categories, Views or Discouraged entries.
- Use `no_precise_cwe` with a rationale rather than forcing a CWE.
- Rationale cites `root_causes` / `trace` references in `evidence_refs`.
- The per-kind rules from the Task 2 table.
- Set `catalog_version` from `config/cwe-catalog.json`; look IDs up there and never from memory.

- [ ] **Step 1: Write failing tests** that call `synthesis_cwe_errors` on a temporary scan directory containing `tool-collection/sca-advisories.json`: `test_missing_relations_rejected`, `test_dependency_uses_advisory_cwes`, `test_dependency_without_advisory_data_rejected`, `test_valid_document_has_no_errors`.
- [ ] **Step 2: Run** `python3 -m pytest tests/test_synthesis_cwe.py -v`. Expected: FAIL.
- [ ] **Step 3: Implement**, then wire `errors.extend(synthesis_cwe_errors(a.scan_base, doc, load_catalog()))` immediately after `semantic_synthesis(...)` in `finalize-synthesis.py`. Write the skill and the prompt/AGENTS.md lines.
- [ ] **Step 4: Run** `python3 -m pytest tests/test_synthesis_cwe.py tests/test_offline_package.py tests/test_greenfield_v2.py -v`. Expected: PASS (the offline package validator accepts the new skill). If a synthesis fixture in an existing test now fails for missing `cwe_relations`, add valid relations to that fixture rather than loosening the finalizer.
- [ ] **Step 5: Commit.** `git commit -m "feat(cwe): synthesis proposes CWE relations, finalizer validates"`

### Task 5: Independent review of CWE relations

**Files:**
- Modify: `schemas/v2/independent-verification-result.schema.json` (optional `cwe_reviews`)
- Modify: `scripts/finalize-verification.py:~229-230` (apply reviews before `findings.append`)
- Modify: `scripts/cwe_catalog.py`
- Modify: `.omp/agents/vulnops-independent-verify-one.md` (add `skill://vulnops-cwe-mapping` at ~line 157, plus one sentence: challenge every `source: model` relation and return `cwe_reviews`)
- Modify: `AGENTS.md` §7.7 (one bullet)
- Test: `tests/test_verification_cwe.py`

**Interfaces:**
- Consumes: Task 2 validator.
- `cwe_reviews` item (additionalProperties false; all required): `role` enum `primary|step`, `primitive_id` (string or null), `outcome` enum `confirmed|corrected|no_precise_cwe`, `cwe_id` (integer ≥1 or null; the final ID), `reason` (string 1–8000), `evidence_refs` (array, maxItems 64).
- Produces: `apply_cwe_reviews(finding: dict, reviews: list[dict] | None, catalog: Catalog) -> dict`, which returns a new finding and raises `ValueError` with the finding ID on problems. Behavior:
  - A finding without `cwe_relations` (legacy) is returned unchanged.
  - `source` `advisory` / `secret_table` relations: set `review: "confirmed"` (deterministic).
  - Each `source: model` relation needs exactly one review matched on `(role, primitive_id)`. Missing, duplicate or orphan reviews raise.
  - `confirmed` requires `cwe_id` equal to the proposal. `corrected` requires a different non-null ID: set `corrected_from` to the old ID and `cwe_id` to the new one. `no_precise_cwe`: set `cwe_id` to null.
  - Copy `reason` over `rationale` and use the review's `evidence_refs` when non-empty.
  - Finally run `validate_cwe_relations(stage="final")` and raise on any diagnostic.
- Apply it to the **effective** finding (`corrected_finding` when status is `corrected`, as `effective_assessment` already selects).

- [ ] **Step 1: Write failing tests:** `test_confirm_correct_and_no_precise`, `test_missing_or_orphan_review_raises`, `test_deterministic_sources_auto_confirmed`, `test_legacy_finding_unchanged`, `test_reviews_apply_to_effective_corrected_finding` (a corrected chain with a re-ordered primitive: reviews keyed to the new order succeed, reviews keyed to the old order raise), `test_corrected_to_category_rejected` (1211 → error).
- [ ] **Step 2: Run** `python3 -m pytest tests/test_verification_cwe.py -v`. Expected: FAIL.
- [ ] **Step 3: Implement**, then call `finding = apply_cwe_reviews(finding, result.get("cwe_reviews"), load_catalog())` in `finalize-verification.py` just before the `finding["verdict"]=...` line. Update the prompt and AGENTS.md.
- [ ] **Step 4: Run** `python3 -m pytest tests/test_verification_cwe.py tests/test_greenfield_v2.py tests/test_redteam_workflow.py -v`. Expected: PASS. Fix fixtures (not the finalizer) if they now lack reviews.
- [ ] **Step 5: Commit.** `git commit -m "feat(cwe): independent verifiers review CWE relations"`

### Task 6: Report shows CWEs

**Files:**
- Modify: `scripts/render-report.py` `finding_lines` (line ~119)
- Test: `tests/test_report_cwe.py`

**Interfaces:**
- Consumes: final finding `cwe_relations`; Task 1 `load_catalog().get(id)["name"]`.
- JSON needs no change: `report.schema.json:121` already references the final finding def.
- Markdown: one line after the severity/kind header block: `**CWE:** CWE-89 <name> (confirmed); CWE-79 <name> (corrected from CWE-20)`. A `no_precise_cwe` relation renders as `no precise CWE`. Step relations are prefixed with their primitive ID (`P-001: CWE-639 …`). Advisory-sourced relations are suffixed `(per advisory)`. Pass names through the existing `markdown()` escaping. When `cwe_relations` is absent, emit no line.

- [ ] **Step 1: Write failing tests:** `test_render_cwe_line` (confirmed, corrected, step and advisory variants appear exactly as specified), `test_render_without_cwe_relations` (no `**CWE:**` line, no error).
- [ ] **Step 2: Run** `python3 -m pytest tests/test_report_cwe.py -v`. Expected: FAIL.
- [ ] **Step 3: Implement** `cwe_line(finding: dict, catalog: Catalog) -> str | None` in `render-report.py` and call it from `finding_lines`.
- [ ] **Step 4: Run** `python3 -m pytest tests/ -q`. Expected: the full suite passes.
- [ ] **Step 5: Commit.** `git commit -m "feat(cwe): render CWE relations in security report"`
