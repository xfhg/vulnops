import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))

from cwe_catalog import synthesis_cwe_errors  # noqa: E402
from test_cwe_relations import CAT, finding, rel  # noqa: E402


def scan(tmp_path, advisories):
    d = tmp_path / "tool-collection"
    d.mkdir(exist_ok=True)
    (d / "sca-advisories.json").write_text(json.dumps({"advisories": advisories}))
    return tmp_path


def dep(rels):
    f = finding(rels, "dependency")
    f["dependency"] = {"advisory_id": "GHSA-1"}
    return f


def adv(cwe):
    return rel(cwe, role="advisory", source="advisory", review="proposed")


def test_missing_relations_rejected(tmp_path):
    f = finding([rel()])
    del f["cwe_relations"]
    assert synthesis_cwe_errors(scan(tmp_path, []), {"findings": [f]}, CAT) == ["F-001 requires cwe_relations"]


def test_dependency_uses_advisory_cwes(tmp_path):
    s = scan(tmp_path, [{"advisory_id": "GHSA-1", "cwe_ids": [89]}])
    assert synthesis_cwe_errors(s, {"findings": [dep([adv(89)])]}, CAT) == []
    assert synthesis_cwe_errors(s, {"findings": [dep([adv(564)])]}, CAT)


def test_dependency_without_advisory_record_rejected(tmp_path):
    s = scan(tmp_path, [])
    assert synthesis_cwe_errors(s, {"findings": [dep([adv(89)])]}, CAT) == ["F-001 advisory CWE data unavailable"]


def test_legacy_advisory_without_cwe_ids_lists_none(tmp_path):
    s = scan(tmp_path, [{"advisory_id": "GHSA-1"}])          # Tool Collection checkpoint from before CWE data
    none = rel(cwe=None, role="advisory", source="advisory", review="no_precise_cwe", evidence_refs=[])
    assert synthesis_cwe_errors(s, {"findings": [dep([none])]}, CAT) == []
    assert synthesis_cwe_errors(s, {"findings": [dep([adv(89)])]}, CAT)
    scan(tmp_path, [{"advisory_id": "GHSA-1", "cwe_ids": 5}])   # malformed, not legacy
    assert synthesis_cwe_errors(s, {"findings": [dep([none])]}, CAT) == ["F-001 advisory CWE data unavailable"]


def test_valid_document_has_no_errors(tmp_path):
    assert synthesis_cwe_errors(tmp_path, {"findings": [finding([rel()])]}, CAT) == []
