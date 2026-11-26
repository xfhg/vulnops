import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))

from cwe_catalog import apply_cwe_reviews  # noqa: E402
from test_cwe_relations import CAT, finding, rel  # noqa: E402


def rv(role="primary", pid=None, outcome="confirmed", cwe=89, **kw):
    return {"role": role, "primitive_id": pid, "outcome": outcome, "cwe_id": cwe,
            "reason": "checked", "evidence_refs": ["source.py:2"], **kw}


def chain(order):
    return finding([rel(89, "step", pid=p) for p in order], "chain", steps=order)


def test_confirm_correct_and_no_precise():
    f = finding([rel()])
    out = apply_cwe_reviews(f, [rv()], CAT)["cwe_relations"][0]
    assert (out["review"], out["cwe_id"], out["rationale"]) == ("confirmed", 89, "checked")
    out = apply_cwe_reviews(f, [rv(outcome="corrected", cwe=564)], CAT)["cwe_relations"][0]
    assert (out["review"], out["cwe_id"], out["corrected_from"]) == ("corrected", 564, 89)
    out = apply_cwe_reviews(f, [rv(outcome="no_precise_cwe", cwe=None)], CAT)["cwe_relations"][0]
    assert (out["review"], out["cwe_id"]) == ("no_precise_cwe", None)
    assert f["cwe_relations"][0]["review"] == "proposed"


def test_missing_or_orphan_review_raises():
    f = finding([rel()])
    with pytest.raises(ValueError, match="F-001"):
        apply_cwe_reviews(f, [], CAT)
    with pytest.raises(ValueError, match="orphan"):
        apply_cwe_reviews(f, [rv(), rv("step", "P-1")], CAT)
    with pytest.raises(ValueError, match="duplicate"):
        apply_cwe_reviews(f, [rv(), rv()], CAT)
    with pytest.raises(ValueError, match="keep"):
        apply_cwe_reviews(f, [rv(cwe=564)], CAT)


def test_deterministic_sources_auto_confirmed():
    f = finding([rel(798, source="secret_table")], "secret")
    assert apply_cwe_reviews(f, None, CAT)["cwe_relations"][0]["review"] == "confirmed"
    f = finding([rel(None, "primary", "advisory", "no_precise_cwe")], "dependency")
    assert apply_cwe_reviews(f, None, CAT)["cwe_relations"][0]["review"] == "no_precise_cwe"


def test_legacy_finding_unchanged():
    f = finding([rel()])
    del f["cwe_relations"]
    assert apply_cwe_reviews(f, None, CAT) is f


def test_reviews_bind_to_effective_corrected_chain(tmp_path):
    from cwe_catalog import finalize_cwe
    candidate, corrected = chain(["P-1", "P-2"]), chain(["P-3", "P-2"])
    result = {"status": "corrected", "corrected_finding": corrected,
              "cwe_reviews": [rv("step", "P-3"), rv("step", "P-2")]}
    out = finalize_cwe(tmp_path, candidate, result, corrected, CAT)
    assert [(r["primitive_id"], r["review"]) for r in out["cwe_relations"]] == [("P-3", "confirmed"), ("P-2", "confirmed")]
    result["cwe_reviews"] = [rv("step", "P-1"), rv("step", "P-2")]
    with pytest.raises(ValueError, match="missing cwe review"):
        finalize_cwe(tmp_path, candidate, result, corrected, CAT)
    result = {**result, "cwe_reviews": [rv("step", "P-3"), rv("step", "P-2")],
              "corrected_finding": {k: v for k, v in corrected.items() if k != "cwe_relations"}}
    with pytest.raises(ValueError, match="must keep cwe_relations"):
        finalize_cwe(tmp_path, candidate, result, corrected, CAT)


def test_corrected_to_category_rejected():
    with pytest.raises(ValueError, match="not a weakness"):
        apply_cwe_reviews(finding([rel()]), [rv(outcome="corrected", cwe=1211)], CAT)


def test_corrected_finding_cannot_drop_cwe_relations(tmp_path):
    from cwe_catalog import corrected_cwe_errors
    cand = finding([rel()])
    bad = {k: v for k, v in cand.items() if k != "cwe_relations"}
    assert "must keep cwe_relations" in corrected_cwe_errors(tmp_path, cand, bad, CAT)[0]
    assert corrected_cwe_errors(tmp_path, cand, cand, CAT) == []
    legacy = {k: v for k, v in cand.items() if k != "cwe_relations"}
    assert corrected_cwe_errors(tmp_path, legacy, legacy, CAT) == []


def test_corrected_finding_cannot_preconfirm_relations(tmp_path):
    from cwe_catalog import corrected_cwe_errors
    cand = finding([rel(798, source="secret_table")], "secret")
    bad = finding([rel(798, source="secret_table", review="confirmed")], "secret")
    assert any("not allowed at synthesis" in e for e in corrected_cwe_errors(tmp_path, cand, bad, CAT))
    assert corrected_cwe_errors(tmp_path, cand, cand, CAT) == []
    dep = finding([rel(89, "advisory", "advisory", "confirmed")], "dependency")
    dep["dependency"] = {"advisory_id": "GHSA-1"}
    assert corrected_cwe_errors(tmp_path, dep, dep, CAT)


def test_no_precise_proposal_can_be_corrected_to_real_cwe():
    f = finding([rel(None, review="no_precise_cwe", evidence_refs=[])])
    out = apply_cwe_reviews(f, [rv(outcome="corrected", cwe=89)], CAT)["cwe_relations"][0]
    assert (out["review"], out["cwe_id"], out["corrected_from"], out["evidence_refs"]) == ("corrected", 89, None, ["source.py:2"])


def test_deterministic_relation_review_only_confirmed_noop():
    f = finding([rel(798, source="secret_table")], "secret")
    out = apply_cwe_reviews(f, [rv(cwe=798, reason="other")], CAT)["cwe_relations"][0]
    assert (out["review"], out["cwe_id"], out["rationale"]) == ("confirmed", 798, "because")
    for bad in (rv(outcome="corrected", cwe=89), rv(outcome="no_precise_cwe", cwe=None), rv(cwe=89)):
        with pytest.raises(ValueError, match="secret_table"):
            apply_cwe_reviews(f, [bad], CAT)


def test_review_evidence_refs_must_come_from_finding():
    f = finding([rel()])
    assert apply_cwe_reviews(f, [rv(evidence_refs=["source.py:1-2"])], CAT)
    with pytest.raises(ValueError, match="evidence_ref elsewhere.py:1"):
        apply_cwe_reviews(f, [rv(evidence_refs=["elsewhere.py:1"])], CAT)


def test_reviews_on_legacy_finding_are_orphans():
    f = finding([rel()])
    del f["cwe_relations"]
    with pytest.raises(ValueError, match="orphan"):
        apply_cwe_reviews(f, [rv()], CAT)
