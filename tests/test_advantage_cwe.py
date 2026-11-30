"""CWE relations in Advantage synthesis and frozen relations of accepted-risk baseline findings."""
import copy
import sys
import unittest
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))

from accepted_risk import frozen_cwe_errors  # noqa: E402
from cwe_catalog import apply_cwe_reviews, load_catalog, validate_cwe_relations  # noqa: E402
from test_dossiers import sample_finding  # noqa: E402

cat = load_catalog()
MARK = "a" * 32
F = {"baseline_finding_id": "B-1", "mark_id": MARK}


def rel(cwe, review="proposed", catalog_version=None, frozen=None, role="primary", pid=None):
    r = {"cwe_id": cwe, "role": role, "primitive_id": pid, "source": "model", "rationale": "Root cause.",
         "evidence_refs": ["source.py:2"], "review": review, "corrected_from": None,
         "catalog_version": catalog_version or cat.version}
    if frozen:
        r["frozen"] = dict(frozen)
    return r


def step_rel(pid, cwe, frozen=None, review=None):
    return rel(cwe, review=review or ("confirmed" if frozen else "proposed"), frozen=frozen, role="step", pid=pid)


def code_finding(*rels):
    f = sample_finding()
    f["cwe_relations"] = list(rels)
    return f


def chain_finding(rels):
    f = sample_finding()
    f.update(finding_kind="chain", primitive_steps=[{"primitive_id": r["primitive_id"]} for r in rels])
    f["cwe_relations"] = rels
    return f


def copy_with_frozen(finding, bid, mark):
    f = copy.deepcopy(finding)
    for r in f["cwe_relations"]:
        r["frozen"] = {"baseline_finding_id": bid, "mark_id": mark}
    return f


def without_cwe_relations(finding):
    return {k: v for k, v in finding.items() if k != "cwe_relations"}


def review(role, pid, outcome, cwe):
    return {"role": role, "primitive_id": pid, "outcome": outcome, "cwe_id": cwe, "reason": "Reviewed.", "evidence_refs": []}


base_finding = code_finding(rel(639, review="confirmed"))
baseline = {"B-1": base_finding}
ok_chain = chain_finding([step_rel("P-1", 639, frozen=F), step_rel("P-2", 862)])


def test_frozen_rejected_outside_advantage():
    assert any("frozen" in e for e in validate_cwe_relations(code_finding(rel(639, frozen=F)), cat, stage="synthesis"))


def test_frozen_skips_stage_and_catalog_version_checks():
    f = code_finding(rel(639, review="confirmed", catalog_version="4.18", frozen=F))
    assert validate_cwe_relations(f, cat, stage="synthesis", allow_frozen=True) == []
    f["cwe_relations"][0]["role"] = "step"  # shape and per-kind signature still apply
    assert validate_cwe_relations(f, cat, stage="synthesis", allow_frozen=True)


def test_revalidation_of_accepted_baseline_must_copy_relations_frozen():
    link = {"classification": "baseline_revalidation", "baseline_ids": ["B-1"]}
    assert frozen_cwe_errors(copy_with_frozen(baseline["B-1"], "B-1", MARK), link, baseline, {"B-1": MARK}) == []
    assert frozen_cwe_errors(code_finding(rel(862)), link, baseline, {"B-1": MARK})
    assert frozen_cwe_errors(code_finding(rel(639, review="confirmed")), link, baseline, {"B-1": MARK})  # not frozen
    assert frozen_cwe_errors(copy_with_frozen(baseline["B-1"], "B-1", "b" * 32), link, baseline, {"B-1": MARK})


def test_frozen_chain_step_must_match_a_baseline_relation():
    link = {"classification": "new_chain", "baseline_ids": ["B-1"]}
    assert frozen_cwe_errors(ok_chain, link, baseline, {"B-1": MARK}) == []
    bad = chain_finding([step_rel("P-1", 22, frozen=F), step_rel("P-2", 862)])
    assert frozen_cwe_errors(bad, link, baseline, {"B-1": MARK})


def test_frozen_requires_accepted_linked_baseline():
    assert frozen_cwe_errors(ok_chain, {"classification": "new_chain", "baseline_ids": []}, baseline, {"B-1": MARK})
    assert frozen_cwe_errors(ok_chain, {"classification": "new_chain", "baseline_ids": ["B-1"]}, baseline, {})


def test_pre_part1_accepted_baseline_maps_normally():
    legacy = {"B-1": without_cwe_relations(base_finding)}
    link = {"classification": "baseline_revalidation", "baseline_ids": ["B-1"]}
    assert frozen_cwe_errors(code_finding(rel(639)), link, legacy, {"B-1": MARK}) == []


def test_apply_reviews_passes_frozen_and_rejects_review_of_frozen():
    f = chain_finding([step_rel("P-1", 639, review="confirmed", frozen=F), step_rel("P-2", 862)])
    out = apply_cwe_reviews(f, [review("step", "P-2", "confirmed", 862)], cat)
    assert out["cwe_relations"][0] == f["cwe_relations"][0]
    with pytest.raises(ValueError, match="frozen CWE accepts no review"):
        apply_cwe_reviews(f, [review("step", "P-1", "confirmed", 639), review("step", "P-2", "confirmed", 862)], cat)


import advantage_pipeline as pipeline  # noqa: E402
import test_advantage_pipeline as fixture  # noqa: E402


class AdvantageSynthesisCweTests(unittest.TestCase):
    # Reuse the pipeline fixture's setUp and helpers without re-collecting its tests.
    locals().update({k: v for k, v in vars(fixture.AdvantagePipelineTests).items()
                     if callable(v) and not k.startswith("test_")})

    def test_advantage_synthesis_requires_cwe_relations(self):
        draft = self.synthesis_fixture()
        pipeline.validate_synthesis(self.context, draft)
        del draft["findings"][0]["cwe_relations"]
        with self.assertRaisesRegex(ValueError, "cwe_relations"):
            pipeline.validate_synthesis(self.context, draft)

    def test_bad_cwe_dossier_is_excluded_without_losing_healthy_peer(self):
        draft = self.synthesis_fixture()
        draft["findings"][1]["cwe_relations"][0]["frozen"] = F
        admitted = pipeline.admitted_synthesis(self.context, draft)
        self.assertEqual([f["id"] for f in admitted["findings"]], ["F-001"])


def test_cross_execution_source_ref_object_is_not_citable_but_does_not_crash():
    f = code_finding(rel(639))
    f["source_refs"].append({"kind": "sast", "source_id": "B-1", "artifact_ref": {"execution_id": "audit", "artifact_ref": "x.json#B-1"}})
    assert validate_cwe_relations(f, cat, stage="synthesis") == []
