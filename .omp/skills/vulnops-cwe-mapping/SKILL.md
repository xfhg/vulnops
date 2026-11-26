---
name: vulnops-cwe-mapping
description: VulnOps CWE mapping doctrine for proposing root-cause CWE relations on synthesized findings
---

# VulnOps CWE Mapping

Every finding carries `cwe_relations`. Look CWE IDs up in `config/cwe-catalog.json`;
never rely on memory. Set each relation's `catalog_version` from that file's `version`.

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
  references in `evidence_refs`.
- At synthesis, `review` is `proposed` or `no_precise_cwe`; later stages review it.

## Per-kind rules

- `code`: exactly one relation, `role: primary`, `source: model`.
- `secret`: exactly one relation, `role: primary`, `source: secret_table`, CWE-798.
- `chain`: one relation per primitive step, in primitive order, `role: step`,
  `source: model`, with `primitive_id` set to that step's primitive.
- `dependency`: `role: advisory`, `source: advisory`. Use exactly the advisory's own
  CWE IDs; if the advisory lists none, one `no_precise_cwe` relation.
- `primitive_id` is set if and only if `role` is `step`.
- `cwe_id` is null if and only if `review` is `no_precise_cwe`.
