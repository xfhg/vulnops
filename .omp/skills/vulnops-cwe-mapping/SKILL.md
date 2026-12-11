---
name: vulnops-cwe-mapping
description: VulnOps CWE mapping doctrine for proposing root-cause CWE relations on synthesized findings
---

# VulnOps CWE Mapping

Every finding carries `cwe_relations`. Look CWE IDs up in the pinned catalog
`config/cwe-catalog.json`; never rely on memory. Never read or grep that file directly
(it is very large); use its CLI:

- `python3 scripts/cwe_catalog.py search "<root cause in CWE terms>"`: ranked CWEs a
  model may propose. Describe the weakness, not the impact, in catalog vocabulary
  (e.g. "authorization user controlled key", "pathname restricted directory").
- `python3 scripts/cwe_catalog.py show <id>`: one entry with parents and children;
  walk children to the most specific fitting entry.
- `python3 scripts/cwe_catalog.py check <id>`: whether the validator accepts it, with
  allowed more specific CWEs when it does not. Check every model CWE before using it.

Each command prints `catalog_version`; copy it into every relation's `catalog_version`.

## Choosing a CWE

- Map the root cause, never the impact. "Data disclosure" is an impact; the missing
  authorization check that allows it is the root cause.
- Choose the most specific Base or Variant the root-cause evidence supports; prefer
  entries in View 1003 (or descendants of it).
- Never use Pillars, Categories, Groupings, Views, or entries whose status is
  Deprecated/Obsolete or whose mapping usage is Discouraged/Prohibited.
- When no catalog entry fits precisely, use `review: no_precise_cwe` with `cwe_id: null`
  and a rationale. Do not force a CWE.
- The rationale explains why the CWE matches and cites `root_causes` or `trace`
  references in `evidence_refs`. Each ref must be a `file:lines` source ref whose file
  appears in `root_causes` or `trace`, or a ref the finding already declares elsewhere
  (its `source_refs`, `source_validation_refs` or dossier `evidence_refs`).
- At synthesis, `review` is `proposed` or `no_precise_cwe`; later stages review it.

## Per-kind rules

- `code`: exactly one relation, `role: primary`, `source: model`.
- `secret`: exactly one relation, `role: primary`, `source: secret_table`, CWE-798.
- `chain`: one relation per primitive step, in primitive order, `role: step`,
  `source: model`, with `primitive_id` set to that step's primitive.
- `dependency`: `role: advisory`, `source: advisory`. Use exactly the advisory's own
  CWE IDs; if the advisory lists none (or has no `cwe_ids`, from before CWE data), one
  `no_precise_cwe` relation.
- `primitive_id` is set if and only if `role` is `step`.
- `cwe_id` is null if and only if `review` is `no_precise_cwe`.

## Advantage: frozen relations

Advantage does not re-investigate the CWEs of an accepted-risk baseline finding (one
whose fingerprint matches a mark in `baseline/accepted-risk-snapshot.json`). List them,
with the `mark_id` and `cwe_relations` to copy, using
`python3 scripts/accepted_risk.py advantage-accepted --context <context>`.

- A frozen relation is the baseline finding's relation copied unchanged (CWE, review,
  rationale, evidence refs, catalog version) plus `frozen: {baseline_finding_id, mark_id}`.
  Only `role` and `primitive_id` may change, to fit a chain step.
- The baseline finding must be in the dossier's link `baseline_ids` and `mark_id` must be
  its accepted-risk mark.
- Revalidating such a finding: its whole `cwe_relations` list, unchanged, each frozen.
- A chain step it supplies: its matching relation, frozen, as that step's relation. It
  keeps its original `source` (e.g. `secret_table`, `advisory`); other chain steps stay
  `model`. In a `new_chain`, a step whose evidence cites an accepted baseline finding
  must carry that finding's relation frozen.
- Impact expansions, baseline corrections and new roots are new assessments: map their
  CWEs normally; a frozen relation there fails the finding.
- A pre-CWE baseline finding without `cwe_relations` is mapped normally.
- Frozen relations skip stage, catalog-version and evidence checks and take no
  `cwe_reviews`; a review of one fails the finding. Outside Advantage they are invalid.

## Reviewing CWE relations (verifiers)

Independent verifiers return `cwe_reviews` for the effective finding (the corrected
finding when status is `corrected`).

- Return exactly one review per `source: model` relation, matched by the key
  `(role, primitive_id)`: `(primary, null)` for code findings, `(step, <primitive_id>)`
  for each chain step. Missing, duplicate or unmatched (orphan) reviews fail the finding.
- `confirmed`: keep the relation; `cwe_id` must equal the proposed ID.
- `corrected`: a different non-null `cwe_id` that itself passes the choosing rules
  above. Use it when evidence shows the proposal maps an impact, a parent/sibling, or a
  less precise weakness. A `no_precise_cwe` proposal may be corrected to a real CWE.
- `no_precise_cwe`: `cwe_id: null` when no catalog entry fits the root cause precisely.
  To keep a `no_precise_cwe` proposal, return `no_precise_cwe` again.
- `reason` explains the decision. `evidence_refs` follow the same rule as relation
  refs; non-empty refs replace the relation's refs, empty ones keep them.
- `advisory` and `secret_table` relations are deterministic and need no review. If you
  return one (e.g. `(primary, null)` on a secret finding) it must be `confirmed` with the
  same `cwe_id`; any other outcome fails the finding.
- Findings without `cwe_relations` (legacy) take no reviews.
