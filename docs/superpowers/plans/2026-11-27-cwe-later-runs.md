# Accepted risk in later audit runs: implementation plan (part 4 of 5)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A new ordinary audit run sees the application's active accepted-risk marks, Synthesis confirms or rejects each deterministic fingerprint match, Final Verification checks only "same finding, and has it got worse", and the report labels accepted findings without changing confirmed totals.

**Architecture:**
- `init-run.py` copies the active marks into the run as a frozen snapshot, `scans/<run>/triage/accepted-risk-snapshot.json`, using `triage_store.py` (still the only `triage.db` writer).
- From then on the run never reads `triage.db`. A new read-only module, `scripts/accepted_risk.py`, computes candidates by fingerprint from the snapshot. It also validates what Synthesis records and the verifier's review, and it builds the final `accepted_risk` object.
- `render-report.py` shows the label and adds two separate counts.

**Tech Stack:** Python 3 stdlib, sqlite3, JSON Schema (draft 2020-12, the repo's `validate-json.py`), pytest/unittest.

**Spec:** `docs/superpowers/specs/2026-11-26-cwe-mapping-accepted-risk-design.md`, §1 (mark shape), §5, §7 (this part), anti-goals.

**Branch:** `feat/cwe-later-runs`, created from `feat/cwe-stake-ui` tip `51fab46`.

## Global Constraints

- Accepted findings are always investigated, reviewed and reported. A mark never hides a finding, never removes it, and never stops agents investigating an area.
- A mark never changes Final Verification's verdict, severity or the report's confirmed totals (`summary.confirmed`, the per-severity counts, `summary.total`).
- Final Verification judges only "same finding, and has it got worse" (severity up, new impact, changed root cause) and returns `holds | needs_rereview`. It never judges whether the risk is acceptable.
- Synthesis records `accepted_risk: {mark_id, match: confirmed|rejected, reason}` on the finding.
- Snapshot path: `scans/<run>/triage/accepted-risk-snapshot.json`. It is written by run initialization before any phase, and it is read-only input from then on.
- Candidate rule: exact fingerprint (`triage_store.fingerprint`, which already covers file + root-cause function + sink function + kind), within the run's application. A CWE match strengthens a candidate but is never required.
- `scripts/triage_store.py` remains the only writer of `triage.db`. After initialization, nothing in the run reads or writes `triage.db`.
- Never write inside `target/`. Never write a completed `scans/` bundle. Old bundles and runs without a snapshot must stay valid; an absent snapshot means no marks.
- Tests run with `VULNOPS_CONFIG_PATH=config.toml.example`. Never create `config.toml`. Tests must never touch the real `triage/triage.db`: pass `VULNOPS_TRIAGE_DB` or `--db` to a tmp path.
- Application key = the run's `--repo-name` (`context.repo_name`). This is the same value `index_run` reads from `report.repository`.
- Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. **Two findings in one run share the fingerprint of one mark:** each finding must record its own decision, and both may confirm (Task 2 test).
2. **No snapshot (a legacy run, or a run with no `triage.db`):** Synthesis without `accepted_risk` passes. A stray `accepted_risk` fails (Task 2 test).
3. **A mark withdrawn in `triage.db` after the run started:** the run keeps using its frozen snapshot, because candidates never consult the database (Task 2 test deletes the db).
4. **A verifier corrects a matched finding** (its root cause, and so its fingerprint, may change): `accepted_risk` is still carried from Synthesis and still needs a review (Task 3 test).
5. **A mark reason containing Markdown, `|` or newlines:** it is escaped in the report label, not rendered as markup (Task 4 test).

## Calls made in this plan (rulings)

- **New `triage.db` column (schema v2): `finding.severity`.** Without it, "severity up" can't be judged. Existing rows stay NULL until they are re-indexed. The snapshot then gives `origin_severity: null`, and the verifier treats it as unknown.
- **A broken `triage.db` doesn't block audit initialization.** The snapshot gets empty marks plus a `limitation` string, and the report lists that limitation. An unlabelled finding is still reported, so this fails safe.
- **No `triage.db` file at all:** init writes an empty snapshot and does not create the database.
- **Resumed runs:** init writes the snapshot only when it creates a new run. Resumed runs keep theirs. A legacy run without one has no marks.
- **`accepted_risk` only for deterministic candidates.** Synthesis may record `accepted_risk` only for a deterministic candidate, never for a finding it merely thinks is similar. This keeps marks from attaching to the wrong finding invisibly.
- **`accepted_risk` is excluded from the dossier hash** (like `cwe_relations`), because it is reviewed separately.
- **Final `accepted_risk` takes Synthesis's decision,** not the corrected finding's copy, plus the review and the mark's reason and origin from the snapshot.

---

### Task 1: Snapshot at run initialization

**Files:**
- Modify: `scripts/triage_store.py`
- Modify: `scripts/init-run.py` (fresh-run branch only, just before the manifest/ledger `atomic_write` calls; add `paths["accepted_risk_snapshot"]`)
- Create: `schemas/v2/accepted-risk-snapshot.schema.json`
- Test: `tests/test_triage_store.py` (extend), `tests/test_accepted_risk_snapshot.py`

**Interfaces:**
- Produces:
  - `triage_store.SCHEMA_VERSION = 2`.
  - `finding` table: new `severity TEXT` column (nullable).
  - `index_run` stores `f.get("severity")` when it is a string, otherwise NULL.
  - `triage_store.snapshot(con, application: str) -> dict`.
  - `triage_store.write_snapshot(root: Path, application: str, out: Path, db: str | None = None) -> dict`.
  - Snapshot document:
    ```
    {"schema_version": "2.0", "application": str, "generated_at": ISO-8601 Z,
     "limitation": str | null,
     "marks": [{"mark_id", "fingerprint", "reason", "marked_at", "imported_from_export": bool,
                "origin_run_id", "origin_finding_id",
                "origin_title": str|null, "origin_severity": str|null,
                "origin_primary_cwe": int|null, "origin_cwe_relations": list}]}
    ```
    `marks` holds active marks only, ordered by `marked_at, mark_id`. The origin fields come from a LEFT JOIN on `finding (run_id, finding_id) = (origin_run_id, origin_finding_id)`.

- [ ] **Step 1: Write failing tests in `tests/test_triage_store.py`.**
  - `test_schema_v1_db_migrates_to_v2_keeping_marks`:
    - Build a v1 database with the old `SCHEMA` text: copy the v1 `CREATE TABLE finding` into the test, without `severity`.
    - Set `user_version=1`, then insert one finding row and one mark.
    - `connect()` it. Assert:
      - `PRAGMA user_version == 2`;
      - the mark is still listed;
      - `severity` is a column and is NULL for the old row.
  - `test_index_run_stores_severity`: index a report whose finding has `"severity": "high"`, and assert the column holds `"high"`.
  - `test_snapshot_lists_active_marks_with_origin`:
    - Index, mark, then add and withdraw a second mark.
    - `snapshot(con, app)` returns exactly the active mark, with `origin_title == "Order approval skips ownership"`, `origin_primary_cwe == 639`, `origin_severity == "high"` and `limitation is None`.
    - A different application returns `marks == []`.
  - `test_write_snapshot_without_db_does_not_create_it`: the db path doesn't exist. `write_snapshot(...)` writes `{"marks": [], "limitation": None, ...}`, and the db file still doesn't exist.
  - `test_write_snapshot_unreadable_db_records_limitation`: write `b"not sqlite"` to the db path. `out` gets `marks == []`, and `limitation` starts with `"triage.db unreadable: "`. No exception escapes.
  - In each test, validate the written document against the new schema with the repo's `scripts/validate-json.py` `Validator`, as `finalize-verification.py:30` does.

- [ ] **Step 2: Run them.** Run: `VULNOPS_CONFIG_PATH=config.toml.example python3 -m pytest tests/test_triage_store.py -q`. Expected: the new tests FAIL.

- [ ] **Step 3: Implement in `scripts/triage_store.py`.**
  - Migration: `_setup` keeps the v0 path (the full `SCHEMA`, now with `severity TEXT` added to `finding`). It gains `elif version == 1: ALTER TABLE finding ADD COLUMN severity TEXT`. Both paths then set `user_version = 2`.
  - `_current` already re-runs `_setup` when the version is behind.
  - `index_run` inserts with an explicit column list.
  - `write_snapshot`:
    - resolves the db with `resolve_db_path(root, db)`;
    - if the file is absent, writes the empty snapshot;
    - on `TriageError` or `sqlite3.Error`, writes empty marks with `limitation = f"triage.db unreadable: {exc}"[:1000]`;
    - writes the file atomically (tmp file plus `os.replace`), creating `out.parent`, and returns the document.
  - Add `snapshot` to the CLI only if a test needs it. No test does, so skip it.

- [ ] **Step 4: Write the failing init test `tests/test_accepted_risk_snapshot.py`.**
  - Run `init-run.py` with the arguments `tests/test_greenfield_v2.py:441` uses, a tmp target and a scan base under the harness `scans/` (clean it up), and env `VULNOPS_TRIAGE_DB=<tmp>/t.db`.
  - Before init, seed that db: `index_run` a fixture report whose `repository` equals `--repo-name`, then `add_mark`.
  - Assert:
    - `<scan>/triage/accepted-risk-snapshot.json` exists with that one mark;
    - the printed context's `paths.accepted_risk_snapshot` points to it.
  - A second test runs with `VULNOPS_TRIAGE_DB` pointing at a missing file and asserts `marks == []` and that the db was not created.

- [ ] **Step 5: Implement in `init-run.py`.** In the `else:` (new run) branch, record that a snapshot is due. After `paths` is built, call `write_snapshot(root, args.repo_name, paths["accepted_risk_snapshot"], os.environ.get("VULNOPS_TRIAGE_DB"))`, still before the manifest is written. On resume, do nothing.

- [ ] **Step 6: Run** `VULNOPS_CONFIG_PATH=config.toml.example python3 -m pytest tests/test_triage_store.py tests/test_accepted_risk_snapshot.py tests/test_greenfield_v2.py tests/test_run_compatibility.py -q`. Expected: all PASS.

- [ ] **Step 7: Commit:** `feat(triage): accepted-risk snapshot at run initialization, triage.db schema v2 with severity`.

---

### Task 2: Deterministic candidates and Synthesis decisions

**Files:**
- Create: `scripts/accepted_risk.py`
- Modify:
  - `schemas/v2/synthesis-findings.schema.json`: add `$defs.acceptedRisk`, plus the optional `accepted_risk` finding property.
  - `schemas/v2/final-findings.schema.json`: add an `accepted_risk` placeholder property so that Task 2's synthesis-shaped findings don't break final validation. Task 3 replaces it.
  - `scripts/dossier_contract.py:21`: add `"accepted_risk"` to `FINAL_FIELDS`.
  - `scripts/finalize-synthesis.py`: next to the `synthesis_cwe_errors` line.
  - `scripts/validate-phase-v2.py:346`: next to `synthesis_cwe_errors`.
  - `.omp/agents/vulnops-synthesis.md`: after the line at :182.
  - `AGENTS.md` §7.6: after the `cwe_relations` line.
- Test: `tests/test_accepted_risk.py`

**Interfaces:**
- Consumes: the snapshot document (Task 1) and `triage_store.fingerprint` / `primary_cwe`.
- Produces:
  - `SNAPSHOT = "triage/accepted-risk-snapshot.json"`.
  - `load_snapshot(scan: Path) -> dict`:
    - absent file → `{"marks": [], "limitation": None}`;
    - malformed file (not an object with a `marks` list of objects that each have string `mark_id` and `fingerprint`) → `ValueError("accepted-risk snapshot malformed: ...")`.
  - `candidates(snapshot: dict, findings: list[dict]) -> list[dict]`, each item `{"finding_id", "mark_id", "fingerprint", "cwe_match": bool, "mark": <the snapshot mark>}`:
    - one item per finding whose fingerprint equals an active mark's;
    - findings whose fingerprint can't be computed (KeyError, IndexError, TypeError, AttributeError) are skipped, since the schema reports them;
    - `cwe_match` = both primary CWEs are non-null and equal.
  - `synthesis_accepted_risk_errors(scan: Path, doc: dict) -> list[str]`.
  - CLI: `python3 scripts/accepted_risk.py candidates <scan_base> [--findings <path>]` prints `{"candidates": [...]}`. The default `--findings` is `<scan_base>/synthesis/findings.json`. Exit 1 prints `{"error": ...}`.
  - Schema `acceptedRisk`:
    ```
    {"type":"object","additionalProperties":false,"required":["mark_id","match","reason"],
     "properties":{"mark_id":{"type":"string","pattern":"^[0-9a-f]{32}$"},
       "match":{"enum":["confirmed","rejected"]},
       "reason":{"type":"string","minLength":1,"maxLength":8000}}}
    ```

- [ ] **Step 1: Write failing tests in `tests/test_accepted_risk.py`.** Reuse `finding()` from `tests/test_triage_store.py` and write snapshots into `tmp_path / "triage"`.
  - `test_candidate_by_exact_fingerprint_with_cwe_strength`: the mark's fingerprint equals `fingerprint(finding())` and `origin_primary_cwe` is 639, so there is one candidate with `cwe_match is True`. With origin CWE 284 the candidate is still there, with `cwe_match is False`. A finding in a different file gives no candidate.
  - `test_missing_decision_rejected`: a candidate exists and the finding has no `accepted_risk`. The errors contain `"F-001 matches accepted-risk mark <id>; record accepted_risk confirmed or rejected"`.
  - `test_decision_must_name_the_candidate`: an `accepted_risk` whose `mark_id` differs from the candidate's, and an `accepted_risk` on a finding with no candidate, each give an error containing `"F-001"` and `"not a candidate"`.
  - `test_confirmed_and_rejected_both_valid`: both give `[]`.
  - `test_two_findings_one_mark_decided_independently`: F-001 and F-002 have the same fingerprint, one confirmed and one rejected, so `[]`. If F-002 has no decision, the error names F-002 only.
  - `test_no_snapshot_means_no_marks`: with no snapshot file, a plain finding gives `[]` and a finding carrying `accepted_risk` gives an error.
  - `test_candidates_never_read_triage_db`:
    - Write a snapshot, then set `VULNOPS_TRIAGE_DB` to a nonexistent path and monkeypatch `sqlite3.connect` to raise.
    - `candidates(load_snapshot(tmp_path), [finding()])` still returns the candidate.
  - `test_malformed_snapshot_raises`: writing `{"marks": "x"}` makes `load_snapshot` raise `ValueError`.
  - `test_cli_candidates`: run the CLI via subprocess and check the JSON.

- [ ] **Step 2: Run.** Expected: FAIL (no module).

- [ ] **Step 3: Implement `scripts/accepted_risk.py`.**
  - It imports `fingerprint` and `primary_cwe` from `triage_store`, but never `connect`.
  - `synthesis_accepted_risk_errors`:
    - calls `load_snapshot`, turning a `ValueError` into the error list;
    - maps finding_id to its candidate;
    - checks each finding in both directions.
  - It does not re-check the schema.

- [ ] **Step 4: Wire it in.**
  - Schemas and `FINAL_FIELDS` as listed in Files.
  - In `finalize-synthesis.py` and `validate-phase-v2.py`: `errors.extend(synthesis_accepted_risk_errors(scan, doc))`.
  - Synthesis prompt line, verbatim:
    > Before finalizing, run `python3 scripts/accepted_risk.py candidates <scan_base>` on your draft. For every candidate, record on that finding `accepted_risk: {mark_id, match: confirmed|rejected, reason}`: confirmed only when it is the same weakness as the previously accepted finding, rejected otherwise. Record nothing for findings without a candidate. A mark never removes, hides or downgrades a finding; investigate and report it fully either way.
  - AGENTS.md §7.6 line:
    > Findings matching a mark in `triage/accepted-risk-snapshot.json` by fingerprint carry `accepted_risk` (confirmed or rejected); `finalize-synthesis.py` rejects a missing or non-candidate decision. Marks never hide or change findings.

- [ ] **Step 5: Run** `VULNOPS_CONFIG_PATH=config.toml.example python3 -m pytest tests/test_accepted_risk.py tests/test_synthesis_cwe.py tests/test_synthesis_contract.py tests/test_dossiers.py -q`. Expected: all PASS.

- [ ] **Step 6: Commit:** `feat(triage): deterministic accepted-risk candidates, synthesis decisions`.

---

### Task 3: Final Verification review and final shape

**Files:**
- Modify:
  - `scripts/accepted_risk.py`: add `finalize_accepted_risk`.
  - `schemas/v2/independent-verification-result.schema.json`: optional `accepted_risk_review`.
  - `schemas/v2/final-findings.schema.json`: replace Task 2's placeholder with `$defs.finalAcceptedRisk`.
  - `scripts/finalize-verification.py`: right after the `finalize_cwe` line, ~:231, with the same `try/except ValueError → errors.append(f"{fid}: {exc}"); continue`.
  - `scripts/validate-phase-v2.py:179`: right after `finalize_cwe`.
  - `.omp/agents/vulnops-independent-verify-one.md`: after :118.
  - `AGENTS.md` §7.7 verifier bullet list.
- Test: `tests/test_accepted_risk.py` (extend)

**Interfaces:**
- Produces:
  - `finalize_accepted_risk(scan: Path, candidate: dict, result: dict, finding: dict) -> dict`, which returns the finding with `accepted_risk` set, or removed when the candidate had none. It raises `ValueError` on any of these:
    - the candidate's match is `confirmed` and there is no `accepted_risk_review`;
    - there is an `accepted_risk_review` when the candidate has no confirmed match;
    - the candidate's `mark_id` is not in the snapshot.
  - `accepted_risk_review` (verifier result):
    ```
    {"type":"object","additionalProperties":false,"required":["outcome","reason"],
     "properties":{"outcome":{"enum":["holds","needs_rereview"]},
                   "reason":{"type":"string","minLength":1,"maxLength":8000}}}
    ```
  - `finalAcceptedRisk`: `mark_id`, `match` and `reason` (as in Synthesis), plus `review` (`"holds"|"needs_rereview"|null`), `review_reason` (`string|null`), `mark_reason` (string), `marked_at` (string), `origin_run_id` (string) and `origin_finding_id` (string). All are required, with `additionalProperties: false`. `review`/`review_reason` are null exactly when `match` is `rejected`.

- [ ] **Step 1: Write failing tests.**
  - `test_confirmed_match_requires_review_and_copies_mark`:
    - The review `{"outcome":"holds","reason":"same root cause, severity unchanged"}` produces a final `accepted_risk` with `review == "holds"`, plus `mark_reason`, `origin_run_id` and `origin_finding_id` equal to the snapshot's.
    - A missing review raises `ValueError` matching `"F-001"`.
  - `test_needs_rereview_keeps_verdict_and_severity`: with `outcome needs_rereview`, the finding's `severity` and every other key except `accepted_risk` are unchanged. The test compares the dicts without that key.
  - `test_rejected_match_has_null_review_and_forbids_one`: a rejected match gives `review is None`. Supplying `accepted_risk_review` raises an error matching `"orphan accepted_risk_review"`.
  - `test_no_candidate_decision_strips_stray_copy`: the candidate has no `accepted_risk` and the corrected finding has one, so the result has no `accepted_risk` key. A review in that case raises the orphan error.
  - `test_corrected_finding_keeps_synthesis_decision`:
    - `result.status == "corrected"`, and `corrected_finding` has a different root-cause file and `accepted_risk.match` set to `"rejected"`.
    - The final `accepted_risk.match` is the candidate's `"confirmed"`, and a review is still required.
  - `test_unknown_mark_raises`: a snapshot without that `mark_id` raises.

- [ ] **Step 2: Run.** Expected: FAIL.

- [ ] **Step 3: Implement `finalize_accepted_risk`, the schemas and both hooks.** The hooks pass `candidate` (the synthesis finding), `result` (the verifier JSON) and `finding` (the effective finding after `finalize_cwe`).

- [ ] **Step 4: Prompt and AGENTS lines, verbatim.**
  - Verifier prompt:
    > When the finding carries `accepted_risk` with `match: confirmed`, also return `accepted_risk_review: {outcome: holds|needs_rereview, reason}` comparing it with the snapshot mark's origin (`triage/accepted-risk-snapshot.json`): `needs_rereview` when it is not the same finding or it has got worse (severity up, new impact, changed root cause). Never judge whether the risk is acceptable, and never let the mark change your verdict, severity or other reviews.
  - AGENTS.md bullet:
    > for a finding with a confirmed `accepted_risk` match, return `accepted_risk_review` (`holds` or `needs_rereview`): same finding and not worse, never acceptability;

- [ ] **Step 5: Run** `VULNOPS_CONFIG_PATH=config.toml.example python3 -m pytest tests/test_accepted_risk.py tests/test_verification_cwe.py tests/test_investigation_closure.py tests/test_dossiers.py -q`. Expected: all PASS.

- [ ] **Step 6: Commit:** `feat(triage): final verification reviews accepted-risk matches`.

---

### Task 4: Report label and counts

**Files:**
- Modify:
  - `scripts/render-report.py`: `finding_lines`, after the CWE line; the summary build ~:722; the Markdown header ~:293; `limitations` ~:729.
  - `AGENTS.md` §7.8: one line, plus `triage/` in the delivered-directories sentence ("Include `gap-exploration/` …").
- Test: `tests/test_report_accepted_risk.py`, which subclasses `test_report_dossiers.ReportDossiers` the way `tests/test_report_cwe.py` does.

**Interfaces:**
- Consumes: the final `accepted_risk` (Task 3) and `load_snapshot` (Task 2).
- Produces:
  - `summary.accepted_risk`: count of findings with `match == "confirmed"` and `review == "holds"`.
  - `summary.accepted_risk_needs_rereview`: the same with `review == "needs_rereview"`.
  - `accepted_risk_line(finding) -> str | None`.

- [ ] **Step 1: Write failing tests.**
  - `test_label_holds`: build the finding with `mark_reason "WAF blocks it | reviewed\nsecond line"`, origin `R-1`/`F-004` and review_reason `"same root cause."`. Assert the label line equals `"**Accepted risk:** " + renderer.markdown(mark_reason) + " — previously accepted as R-1/F-004; still holds: same root cause."`, that it contains no raw newline, and that the raw `"| reviewed"` does not appear unescaped.
  - `test_label_needs_rereview`: the line starts with `"**Accepted risk (needs re-review):** "` and contains `"; changed: "` followed by the review reason.
  - `test_rejected_or_absent_has_no_label`: neither a rejected match nor a missing `accepted_risk` produces any line containing `"Accepted risk"`.
  - `test_summary_counts_do_not_touch_confirmed_totals`:
    - Render the fixture twice, once with the finding carrying a confirmed or holds `accepted_risk`.
    - `summary.confirmed`, `summary.total` and the severity counts are equal across both renders.
    - `accepted_risk` is 1 vs 0, and `accepted_risk_needs_rereview` is 0.
  - `test_snapshot_limitation_listed`: a snapshot with `limitation "triage.db unreadable: x"` appears in `report["limitations"]`.

- [ ] **Step 2: Run.** Expected: FAIL.

- [ ] **Step 3: Implement.**
  - The label lines use exactly these prefixes and separators:
    - `**Accepted risk:** {markdown(mark_reason)} — previously accepted as {markdown(origin_run_id)}/{markdown(origin_finding_id)}; still holds: {markdown(review_reason)}`
    - `**Accepted risk (needs re-review):** {markdown(mark_reason)} — previously accepted as {origin}; changed: {markdown(review_reason)}`
  - Add the header line `**Accepted risk:** N | **Accepted risk needing re-review:** M` after the confirmed/environment line, only when N+M > 0.
  - Append the snapshot limitation (from `load_snapshot`, ignoring a malformed-snapshot `ValueError` by adding `"accepted-risk snapshot unreadable"` instead).
  - AGENTS.md §7.8 line:
    > Findings with a confirmed `accepted_risk` match show an "Accepted risk" label; `summary.accepted_risk` and `summary.accepted_risk_needs_rereview` count them separately and confirmed totals are unchanged.

- [ ] **Step 4: Run** `VULNOPS_CONFIG_PATH=config.toml.example python3 -m pytest tests/test_report_accepted_risk.py tests/test_report_cwe.py tests/test_report_dossiers.py tests/test_report_outcome_categories.py -q`, then the full suite `VULNOPS_CONFIG_PATH=config.toml.example python3 -m pytest -q`. Expected: all PASS, with no new failures compared to the base (record the base's failure count before Task 1 if it isn't zero).

- [ ] **Step 5: Commit:** `feat(report): accepted-risk label and separate counts`.
