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


def test_chain_step_citing_accepted_baseline_must_be_frozen():
    link = {"classification": "new_chain", "baseline_ids": ["B-1"]}
    remapped = chain_finding([step_rel("P-1", 22), step_rel("P-2", 862)])   # P-1 is B-1, re-mapped
    assert frozen_cwe_errors(remapped, link, baseline, {"B-1": MARK}, {"P-1": {"B-1"}})
    assert frozen_cwe_errors(ok_chain, link, baseline, {"B-1": MARK}, {"P-1": {"B-1"}}) == []
    two = {**baseline, "B-2": code_finding(rel(352, review="confirmed"))}
    accepted = {"B-1": MARK, "B-2": "b" * 32}
    both = {"classification": "new_chain", "baseline_ids": ["B-1", "B-2"]}
    assert frozen_cwe_errors(ok_chain, both, two, accepted, {"P-1": {"B-1", "B-2"}}) == []   # froze one of them
    assert frozen_cwe_errors(remapped, both, two, accepted, {"P-1": {"B-1", "B-2"}})
    # B-1 cited only as supporting evidence, not as a step: steps are mapped normally
    assert frozen_cwe_errors(remapped, link, baseline, {"B-1": MARK}, {}) == []


def test_frozen_rejected_on_new_assessments():
    for cls in ("impact_expansion", "baseline_correction", "new_root"):
        link = {"classification": cls, "baseline_ids": ["B-1"]}
        assert frozen_cwe_errors(copy_with_frozen(base_finding, "B-1", MARK), link, baseline, {"B-1": MARK})
        assert frozen_cwe_errors(code_finding(rel(862)), link, baseline, {"B-1": MARK}) == []
        assert frozen_cwe_errors(ok_chain, link, baseline, {"B-1": MARK}, {"P-1": {"B-1"}})   # chains too


def test_frozen_requires_accepted_linked_baseline():
    assert frozen_cwe_errors(ok_chain, {"classification": "new_chain", "baseline_ids": []}, baseline, {"B-1": MARK})
    assert frozen_cwe_errors(ok_chain, {"classification": "new_chain", "baseline_ids": ["B-1"]}, baseline, {})


def test_pre_part1_accepted_baseline_maps_normally():
    legacy = {"B-1": without_cwe_relations(base_finding)}
    link = {"classification": "baseline_revalidation", "baseline_ids": ["B-1"]}
    assert frozen_cwe_errors(code_finding(rel(639)), link, legacy, {"B-1": MARK}) == []


def test_apply_reviews_passes_frozen_and_rejects_review_of_frozen():
    f = chain_finding([step_rel("P-1", 639, review="confirmed", frozen=F), step_rel("P-2", 862)])
    out = apply_cwe_reviews(f, [review("step", "P-2", "confirmed", 862)], cat, allow_frozen=True)
    assert out["cwe_relations"][0] == f["cwe_relations"][0]
    with pytest.raises(ValueError, match="frozen CWE accepts no review"):
        apply_cwe_reviews(f, [review("step", "P-1", "confirmed", 639), review("step", "P-2", "confirmed", 862)], cat,
                          allow_frozen=True)
    with pytest.raises(ValueError, match="frozen"):   # an ordinary audit never accepts frozen relations
        apply_cwe_reviews(f, [review("step", "P-2", "confirmed", 862)], cat)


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


def test_chain_step_may_be_frozen_from_an_accepted_secret_finding():
    secret = sample_finding()
    secret.update(finding_kind="secret", cwe_relations=[{**rel(798, review="confirmed"), "source": "secret_table"}])
    accepted_base = {"B-1": secret}
    link = {"classification": "new_chain", "baseline_ids": ["B-1"]}
    step = {**secret["cwe_relations"][0], "role": "step", "primitive_id": "P-1", "frozen": dict(F)}
    f = chain_finding([step, step_rel("P-2", 862)])
    assert validate_cwe_relations(f, cat, stage="synthesis", allow_frozen=True) == []
    assert frozen_cwe_errors(f, link, accepted_base, {"B-1": MARK}) == []
    del f["cwe_relations"][0]["frozen"]
    assert validate_cwe_relations(f, cat, stage="synthesis", allow_frozen=True)


class AcceptedRevalidationTests(unittest.TestCase):
    """End to end: a real Advantage snapshot whose mark matches a baseline finding."""
    locals().update({k: v for k, v in vars(fixture.AdvantagePipelineTests).items()
                     if callable(v) and not k.startswith("test_")})

    def accepted_fixture(self):
        import json
        from accepted_risk import ADVANTAGE_SNAPSHOT
        from triage_store import fingerprint
        result = copy.deepcopy(self.result)
        result["candidates"] = [fixture.candidate("C-CHAIN", "baseline_revalidation", baseline_ids=["F-003"])]
        relative = pipeline.result_path(self.packet)
        fixture.put(self.base / relative, result)
        finding, link = fixture.authored_chain(self.context, self.plan["objectives"][0], relative)
        prior = copy.deepcopy(finding)
        prior.update(id="F-003", verdict="confirmed", contributors=[{"actor": "vulnops-synthesis",
            "selector": "fixture/old:high", "artifact_ref": "synthesis/findings.json"}])
        for r in prior["cwe_relations"]:
            r.update(review="confirmed", catalog_version="4.18")
        fixture.put(Path(self.context["baseline"]["root"]) / "final-verification/findings.json", {"findings": [prior]})
        fixture.put(self.base / ADVANTAGE_SNAPSHOT, {"marks": [
            {"mark_id": MARK, "fingerprint": fingerprint(prior), "reason": "Accepted by the owner."}], "limitation": None})
        self.admit_fixture_result(result)
        link.update(classification="baseline_revalidation", baseline_ids=["F-003"])
        finding["contributors"] = pipeline.contributor_union(self.context, finding, link)
        fixture.put(self.base / "investigation/results.json", pipeline.investigation_projection(self.context))
        synthesis = fixture.core.envelope(self.context, status="completed", reason="Revalidate the accepted root.",
            provenance=fixture.author(self.context, "vulnops-advantage-synthesis", "synthesis/findings.json"),
            findings=[finding], links=[link],
            candidate_dispositions=[{"result_ref": relative, "candidate_id": "C-CHAIN", "disposition": "promoted",
                "finding_ids": [finding["id"]], "reason": "Independent review required."}],
            baseline_reconciliation=[{"baseline_id": "F-003", "status": "revalidated", "finding_ids": [finding["id"]],
                "result_refs": [relative], "reason": "Fresh source investigation."}])
        return synthesis, prior

    def test_frozen_revalidation_passes_and_remapped_is_excluded_with_reason(self):
        synthesis, prior = self.accepted_fixture()
        with self.assertRaisesRegex(ValueError, "revalidates accepted-risk baseline F-003"):
            pipeline.validate_synthesis(self.context, synthesis)
        dropped = pipeline.admitted_synthesis(self.context, copy.deepcopy(synthesis))
        self.assertEqual(dropped["findings"], [])
        self.assertTrue(any("Invalid cwe_relations" in d["explanation"] and "F-003" in d["explanation"]
                            for d in dropped["evidence_quality"]["diagnostics"]))
        synthesis["findings"][0]["cwe_relations"] = [
            {**r, "frozen": {"baseline_finding_id": "F-003", "mark_id": MARK}} for r in prior["cwe_relations"]]
        pipeline.validate_synthesis(self.context, synthesis)
        kept = pipeline.admitted_synthesis(self.context, copy.deepcopy(synthesis))
        self.assertEqual([f["id"] for f in kept["findings"]], ["F-001"])

    def test_chain_step_is_bound_to_the_accepted_finding_its_evidence_cites(self):
        self.accepted_fixture()
        accepted = pipeline.advantage_accepted(self.context)
        cite = {"execution_id": self.context["baseline"]["execution_id"],
                "artifact_ref": "final-verification/findings.json#F-003"}
        chain = {"primitive_steps": [{"primitive_id": "P-1", "evidence_refs": ["app.py:1", cite]},
                                     {"primitive_id": "P-2", "evidence_refs": ["app.py:2"]}]}
        self.assertEqual(pipeline.inherited_steps(self.context, chain, accepted), {"P-1": {"F-003"}})
        self.assertEqual(pipeline.inherited_steps(self.context, chain, {}), {})   # not accepted: no binding

    def test_advantage_accepted_cli_lists_relations_to_copy(self):
        import contextlib, io, json
        from accepted_risk import main
        _, prior = self.accepted_fixture()
        path = self.base / "input.json"
        path.write_text(json.dumps({k: v for k, v in self.context.items() if not k.startswith("_")}))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["advantage-accepted", "--context", str(path)]), 0)
        self.assertEqual(json.loads(out.getvalue()), {"F-003": {
            "mark_id": MARK, "cwe_relations": prior["cwe_relations"]}})


import json


def dump(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class AdvantageReviewCweTests(unittest.TestCase):
    locals().update({k: v for k, v in vars(fixture.AdvantagePipelineTests).items()
                     if callable(v) and not k.startswith("test_")})

    def projected(self, mutate, status="verified"):
        synthesis = pipeline.admitted_synthesis(self.context, self.synthesis_fixture())
        mutate(synthesis["findings"][0]) if mutate else None
        fixture.put(self.base / "synthesis/findings.json", synthesis)
        assignments = pipeline.verification_assignments(self.context)
        fixture.put(self.base / "final-verification/assignments.json", assignments)
        finding, assignment = synthesis["findings"][0], assignments["assignments"][0]
        result = fixture.authored_review(self.context, finding, assignment)
        return synthesis, assignment, result

    def project_with(self, result, assignment, finding):
        from unittest.mock import patch
        with patch.object(pipeline, "owned"):
            self.native_start("final-verification", finding["id"])
            self.publish("final-verification", result)
        return pipeline.verification_projection(self.context)

    def test_final_finding_applies_cwe_reviews(self):
        synthesis, assignment, result = self.projected(None)
        first = result["cwe_reviews"][0]
        first.update(outcome="corrected", cwe_id=564)
        out = self.project_with(result, assignment, synthesis["findings"][0])
        rel0 = out["findings"][0]["cwe_relations"][0]
        self.assertEqual((rel0["cwe_id"], rel0["corrected_from"], rel0["review"]), (564, 89, "corrected"))

    def test_missing_cwe_review_leaves_finding_unconfirmed(self):
        synthesis, assignment, result = self.projected(None)
        del result["cwe_reviews"]
        out = self.project_with(result, assignment, synthesis["findings"][0])
        self.assertEqual(out["findings"], [])
        self.assertEqual(out["unconfirmed"][0]["finding_id"], "F-001")

    def frozen(self, finding):
        finding["cwe_relations"][0]["frozen"] = dict(F)
        finding["cwe_relations"][0]["review"] = "confirmed"

    def test_frozen_relation_survives_to_final_unchanged(self):
        synthesis, assignment, result = self.projected(self.frozen)
        frozen = synthesis["findings"][0]["cwe_relations"][0]
        result["cwe_reviews"] = [r for r in result["cwe_reviews"] if r["primitive_id"] != frozen["primitive_id"]]
        out = self.project_with(result, assignment, synthesis["findings"][0])
        self.assertEqual(out["findings"][0]["cwe_relations"][0], frozen)

    def corrected_result(self, synthesis, assignment, edit):
        original = synthesis["findings"][0]
        corrected = copy.deepcopy(original)
        edit(corrected["cwe_relations"])
        corrected["impact"] = corrected["impact"] + " Adjusted."
        result = fixture.authored_review(self.context, corrected, assignment)
        corrections = [{"field": "impact", "before": original["impact"], "after": corrected["impact"], "reason": "Reviewed."}]
        if corrected["cwe_relations"] != original["cwe_relations"]:
            corrections.append({"field": "cwe_relations", "before": dump(original["cwe_relations"]),
                                "after": dump(corrected["cwe_relations"]), "reason": "Reviewed."})
        result.update(status="corrected", corrected_finding=corrected, corrections=corrections)
        result["cwe_reviews"] = [r for r in result["cwe_reviews"]
                                 if r["primitive_id"] != original["cwe_relations"][0]["primitive_id"]]
        return result

    def test_corrected_finding_cannot_change_frozen_relation(self):
        synthesis, assignment, _ = self.projected(self.frozen)
        result = self.corrected_result(synthesis, assignment, lambda rels: rels[0].update(cwe_id=862))
        out = self.project_with(result, assignment, synthesis["findings"][0])
        self.assertEqual(out["findings"], [])
        self.assertEqual(out["unconfirmed"][0]["finding_id"], "F-001")

    def test_corrected_finding_cannot_drop_frozen_relation(self):
        synthesis, assignment, _ = self.projected(self.frozen)
        result = self.corrected_result(synthesis, assignment, lambda rels: rels[0].pop("frozen"))
        relation = result["corrected_finding"]["cwe_relations"][0]  # now an ordinary model relation, reviewed
        result["cwe_reviews"].append(review(relation["role"], relation["primitive_id"], "confirmed", relation["cwe_id"]))
        out = self.project_with(result, assignment, synthesis["findings"][0])
        self.assertEqual(out["findings"], [])
        self.assertEqual(out["unconfirmed"][0]["finding_id"], "F-001")

    def test_corrected_finding_keeping_frozen_relation_is_confirmed(self):  # control for the two tests above
        synthesis, assignment, _ = self.projected(self.frozen)
        result = self.corrected_result(synthesis, assignment, lambda rels: None)
        out = self.project_with(result, assignment, synthesis["findings"][0])
        self.assertEqual([f["id"] for f in out["findings"]], ["F-001"])
