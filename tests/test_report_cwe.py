from __future__ import annotations
import copy
import test_report_dossiers as base
renderer = base.renderer


def rel(cwe_id, review="confirmed", role="primary", pid=None, source="model", frm=None, frozen=None):
    return {"cwe_id": cwe_id, "role": role, "primitive_id": pid, "source": source, "review": review, "corrected_from": frm, **({"frozen": frozen} if frozen else {})}


class ReportCwe(base.ReportDossiers):
    def lines(self, relations):
        self.assertEqual(self.render().returncode, 0)  # seeds required evidence artifacts
        f = copy.deepcopy(self.finding)
        if relations is not None:
            f["cwe_relations"] = relations
        return renderer.finding_lines(f, self.scan, self.context["repositories"])

    def test_render_cwe_line(self):
        lines = self.lines([rel(89), rel(79, "corrected", frm=20), rel(None, "no_precise_cwe"),
                            rel(639, role="step", pid="P-001", source="advisory")])
        cwe = [l for l in lines if l.startswith("**CWE:**")]
        self.assertEqual(cwe, [
            "**CWE:** [CWE-89](https://cwe.mitre.org/data/definitions/89.html) Improper Neutralization of Special Elements used in an SQL Command (confirmed)"
            + "; [CWE-79](https://cwe.mitre.org/data/definitions/79.html) Improper Neutralization of Input During Web Page Generation"
            + " (corrected from [CWE-20](https://cwe.mitre.org/data/definitions/20.html))"
            + "; no precise CWE"
            + "; P-001: [CWE-639](https://cwe.mitre.org/data/definitions/639.html) Authorization Bypass Through User-Controlled Key (confirmed) (per advisory)"])
        self.assertEqual(lines[lines.index(cwe[0]) - 1], "")

    def test_cwe_line_frozen_shows_risk_accepted(self):
        f = {"baseline_finding_id": "F-1", "mark_id": "M-1"}
        line = renderer.cwe_line({"cwe_relations": [rel(639, frozen=f)]}, renderer.load_catalog())
        self.assertTrue(line.endswith("(confirmed) · risk accepted"))

    def test_render_without_cwe_relations(self):
        self.assertFalse([l for l in self.lines(None) if "**CWE:**" in l])
