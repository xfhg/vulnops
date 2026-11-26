# CWE mapping and accepted-risk marks: design

Date: 2026-11-26 · Status: approved

## Intent

Findings currently carry no CWE. The only CWE text in the harness tells agents
*not* to group findings by CWE. We want:

1. **CWE mapping.** Every finding is linked to one or more CWE weaknesses through
   a structured, validated, independently reviewed relation, and each CWE is a
   first-class record whose text fields are ready for embeddings, so we can
   deduplicate and filter later.
2. **Accepted-risk marks.** Any user viewing a report in @stake can mark a finding
   as accepted risk: the finding is real, but the organisation chooses not to
   treat it as a danger. Marks persist in a database that later audit runs use.

## Goals

- A structured `cwe_relations` field on every new finding, in a form other tools
  can read.
- A pinned, offline MITRE CWE catalog as the single authority for CWE IDs.
- A persistent `triage.db` holding the CWE catalog, finding fingerprints and
  accepted-risk marks.
- Marking from @stake in both runtimes (local server and browser/hosted).
- Later runs recognise previously accepted findings and **still report them**,
  labelled.

## Non-goals

- Computing embeddings or vector search now. We only produce deterministic
  `embedding_text` fields. Vectors need a bundled local model, which is a later
  decision.
- User identity. Marks record no author (decided: "who marked, never mind").
- A shared server for hosted @stake.
- OWASP / Top 25 labels (possible later, display only).
- Rewriting or migrating completed scan bundles.

## Anti-goals (failure even if it "works")

- A mark that **hides** a finding or stops agents investigating an area.
  Accepted findings are always investigated, reviewed and reported.
- A mark changing Final Verification's verdict, severity or the report's
  confirmed totals. Final Verification stays the sole finding authority.
- A forced CWE on findings that have no precise match. `no_precise_cwe` is a
  valid, reviewed outcome.
- Marks attached to the wrong finding without anyone being able to see why.
- Any write inside `scans/<run>/` after completion.

## Constraints (from the codebase)

- Completed bundles are immutable (AGENTS.md §2, §5). Marks live outside `scans/`.
- Audits run offline. The CWE catalog is pinned and checksum-locked the same
  way as the OSV snapshot (`fetch-osv-db.sh`, offline packaging).
- Finding IDs are per run (`^F-[0-9]{3}$`, `synthesis-findings.schema.json:44`).
  Recognising a finding across runs needs a content fingerprint.
- Finding schemas use `additionalProperties: false`. New fields need schema
  changes in synthesis, independent-verification, final-findings and report.
  Old bundles must stay readable (new fields are absent there).
- @stake is read-only by design (`stake/server/server.ts:121`; README).
  `publication_bridge.py` declares itself a read-only protocol. Writing triage
  data is a new, separate capability and must not loosen that bridge.
- @stake runs in two modes: a local Node server plus Python bridge, or browser
  only (IndexedDB, no server).

## Approaches considered

| | Approach | Trade-off | Decision |
|---|---|---|---|
| A | SQLite `triage.db` via Python stdlib, written only by Python; @stake writes through a Python helper it spawns | Extra Node→Python hop; binary DB isn't reviewable in git | **Chosen** |
| B | Same, Node writes SQLite directly (`node:sqlite`) | Two writers (Node + Python) to keep consistent; `node:sqlite` experimental on Node 22.x | Rejected |
| C | JSON files next to reports | No queries/joins for catalog or future embeddings; drifts toward touching bundles | Rejected |

Browser/hosted marking: (1) read-only, (2) mark in IndexedDB and export a file
for import, (3) shared server. **Chose 2.** 1 contradicts "any user who sees the
report"; 3 contradicts the offline, serverless design.

Later-run behaviour for accepted findings: hide, label, or skip investigating.
**Chose label.** Prior input is a lead, never proof, and a stale mark must not
blind the audit.

## Design

### 1. Data shapes

**CWE record** (catalog, in `triage.db`; loaded from the pinned MITRE XML)

```
cwe_id (int) · name · abstraction (Pillar|Class|Base|Variant|Compound) · status
mapping_usage (Allowed|Allowed-with-Review|Discouraged|Prohibited)
in_view_1003 (bool) · parents[] · children[] · description · extended_description
catalog_version · embedding_text = "CWE-<id> <name>: <description>"   (generated)
```

**Finding↔CWE relation** (new `cwe_relations[]` on each finding, inside the scan)

```
cwe_id · role: primary | step | advisory · primitive_id (role=step only)
source: advisory | secret_table | model
rationale · evidence_refs[] (root-cause / trace references)
review: proposed | confirmed | corrected | no_precise_cwe
corrected_from (cwe_id, when corrected) · catalog_version
```

A finding with no precise match carries one relation with `cwe_id: null` and
`review: no_precise_cwe`, with a rationale.

**Finding fingerprint and embedding text** (computed deterministically for each final finding)

```
repository · root-cause file · function (trace sink `scope`) · finding_kind · primary cwe_id
embedding_text = title + attack_summary + root-cause functions + CWE names
```

**Accepted-risk mark** (`triage.db` only, never in a scan)

```
mark_id · application · fingerprint · origin run_id + finding_id
status: accepted_risk · reason (required, non-empty)
marked_at · imported_from_export (bool) · withdrawn_at (nullable)
```

Marks are withdrawn, never deleted.

### 2. CWE assignment per finding kind

| Kind | How | Reviewed by |
|---|---|---|
| `dependency` | Copy the advisory's CWE IDs. Wraith output does not obviously carry them (`normalize-wraith.py:42` keeps ID, severity, summary, refs), so look up `advisory_id` in the local OSV snapshot (`database_specific.cwe_ids`) during normalization. Add an optional `cwe_ids` field to `sca-advisories.schema.json`. | Catalog validation only. It is the advisory's claim, labelled as such |
| `secret` | Fixed table on `secret.type` + `exposure_path`: 798 always; plus 312 / 532 / 540 by exposure | Catalog validation (unit test over the table) |
| `code` | Synthesis proposes `role: primary` with rationale and evidence, limited to View 1003 (a more specific child only with rationale) | Validator + Final Verification |
| `chain` | One `role: step` relation per `primitive_step`; no chain-level CWE | Validator + Final Verification per step |

### 3. Validator (deterministic)

A new module (e.g. `scripts/cwe_catalog.py`) loads the pinned catalog and
rejects: unknown IDs, deprecated or obsolete entries, `Discouraged`/`Prohibited`
usage, and `model`-sourced IDs outside View 1003 without a child-of-View-1003
rationale. It is called from `finalize-synthesis.py` and
`finalize-verification.py`. A failure returns diagnostics to the owning worker
under the existing repair allowance and never auto-corrects.

### 4. Catalog pinning

`scripts/fetch-cwe-catalog.sh` with a lock file (version + SHA-256), following
the OSV snapshot pattern. Packaged by `offline-pack.sh`. Never fetched during an
audit.

### 5. Triage database

- One SQLite file, `triage/triage.db` at the harness root by default
  (configurable in `config.toml`), outside `scans/` and `target/`.
- One Python module, `scripts/triage_store.py`, is the **only writer**. It owns
  the schema, fingerprint, the required-reason rule and withdraw-not-delete.
  Stdlib `sqlite3`, WAL mode, schema version table.
- Tables: `cwe` (catalog), `finding` (fingerprint, embedding_text, run/finding
  origin, relations), `mark`.
- Completed runs are indexed into `finding` when they are imported or first
  opened in @stake, read from the published bundle and never written back.

### 6. @stake

- **CWE links:** every CWE ID shown in @stake or the report links to MITRE's
  definition page, `https://cwe.mitre.org/data/definitions/<id>.html`, built
  from the validated integer ID at render time (never stored). External links
  open in a new tab (`target="_blank" rel="noopener noreferrer"`) and need
  connectivity; everything else stays offline. The report Markdown already does
  this (`render-report.py` `cwe_link`).
- **Display:** CWE badges on findings and in the finding detail; a CWE filter in
  Findings; for marked findings, an "Accepted risk: <reason>" label and
  `CWE-89 · risk accepted` on the relation.
- **Local mode:** "Accept risk" / "Withdraw" actions in the finding detail. The
  server gets `POST /api/triage/marks` and `POST /api/triage/marks/<id>/withdraw`,
  spawning `triage_store.py` the same way `bridge.ts` spawns the publication
  bridge. `publication_bridge.py` stays read-only and unchanged in purpose.
  `server.ts:121` gains these routes explicitly.
- **Browser mode:** the same actions save to IndexedDB. **Export marks**
  downloads a JSON file (schema-versioned; origin run/finding IDs, fingerprint,
  reason, timestamps). **Import marks** in local Settings sends it to
  `triage_store.py import`, which checks that each origin run/finding exists in
  a known run, requires a reason and merges duplicates by fingerprint.

### 7. Later audit runs

1. **Snapshot:** run initialization copies active marks for this application
   into `scans/<run>/triage/accepted-risk-snapshot.json` (read-only input,
   written before any phase; new schema).
2. **Match:** a deterministic pre-step proposes candidates by fingerprint
   (exact on repository + file + function + kind; CWE match strengthens it).
   Synthesis confirms or rejects each candidate as the same weakness and records
   `accepted_risk: {mark_id, match: confirmed|rejected, reason}` on the finding.
3. **Review:** Final Verification checks only "same finding, and has it got
   worse" (severity up, new impact, changed root cause). It returns
   `holds | needs_rereview`. It never judges whether the risk is acceptable.
4. **Report:** `render-report.py` shows the label. Confirmed severity totals are
   unchanged; a separate "accepted risk" count is added.

### 8. Advantage and accepted-risk findings

Advantage findings get CWE mapping and accept-risk marking too, delivered after
the ordinary path works (delivery step 8), using the same relation shape,
validator and `triage_store.py`, applied to Advantage's own schemas
(`advantage-synthesis`, `advantage-verification-result`, `advantage-report`).

- Advantage **does not re-investigate the CWEs of an accepted-risk finding**:
  its `cwe_relations` are carried forward frozen, not re-mapped, re-reviewed
  or corrected.
- The accepted finding may still serve as a step in a **new** chain. That chain
  is a new finding with its own CWE relations for its new steps; the accepted
  step keeps its frozen CWE, shown as `risk accepted`.
- Advantage intake reads active marks from the snapshot of the selected
  completed audit plus `triage.db` at initialization (read-only, immutable input).

## Delivery order

1. Catalog pin + `cwe_catalog.py` validator.
2. Dependency CWEs (OSV lookup) + secret table.
3. `cwe_relations` in synthesis, verification, final findings and report schemas;
   agent prompt changes for Synthesis and Final Verification.
4. `triage_store.py` + `triage.db` + fingerprint.
5. @stake display + local-mode marking.
6. @stake browser marking + export/import.
7. Snapshot, match and review in later runs; report label.

8. Advantage: `cwe_relations` in Advantage schemas and prompts, accept-risk
   marking of Advantage findings in @stake, frozen CWEs for accepted findings.

Steps 1–3 deliver CWE mapping alone and are useful without the rest.

## Left to the builder

- Exact SQL schema, indexes and migration mechanics.
- Exact fingerprint normalisation (path case, function signature form), plus a
  test proving line-number shifts do not break matching.
- Which existing worker repair path carries validator diagnostics.
- UI layout details within @stake's existing components and styles.
- Whether `application` is keyed by the run's application name or its
  repository set (prefer whatever `run-audit.sh --application-name` already
  records).

## Calls made by Claude (please check)

- Accepted-risk relations show "CWE applies · risk accepted", not "not applying".
- Final Verification judges only sameness and worsening, never acceptability.
- A separate Python writer (`triage_store.py`) rather than extending the
  read-only publication bridge.
- `no_precise_cwe` is a reviewed outcome rather than forcing a CWE.
- Dependency CWEs come from the local OSV snapshot lookup, since Wraith output
  does not appear to carry them (to verify against real Wraith output).
- The default DB location is `triage/triage.db` at the harness root.
