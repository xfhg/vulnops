from __future__ import annotations
import copy, json, shutil
import test_report_dossiers as base
renderer = base.renderer

MARK = "WAF blocks it | reviewed\nsecond line"


def ar(match="confirmed", review="holds", reason="same root cause."):
    return {"mark_id": "a" * 32, "match": match, "reason": "r", "review": review, "review_reason": reason,
            "mark_reason": MARK, "marked_at": "2026-01-01T00:00:00Z", "origin_run_id": "R-1", "origin_finding_id": "F-004"}


class ReportAcceptedRisk(base.ReportDossiers):
    def lines(self, value):
        self.assertEqual(self.render().returncode, 0)
        f = copy.deepcopy(self.finding)
        if value is not None:
            f["accepted_risk"] = value
        return renderer.finding_lines(f, self.scan, self.context["repositories"])

    def report(self):
        return json.loads((self.scan / "report/security-report.json").read_text())

    def test_label_holds(self):
        label = [l for l in self.lines(ar()) if l.startswith("**Accepted risk")]
        self.assertEqual(label, ["**Accepted risk:** " + renderer.markdown(MARK)
                                 + " — previously accepted as R-1/F-004; still holds: same root cause."])
        self.assertNotIn("\n", label[0])
        self.assertNotIn("| reviewed", label[0].replace("\\|", ""))

    def test_label_needs_rereview(self):
        label = [l for l in self.lines(ar(review="needs_rereview", reason="code moved.")) if "Accepted risk" in l]
        self.assertEqual(len(label), 1)
        self.assertTrue(label[0].startswith("**Accepted risk (needs re-review):** "))
        self.assertIn("; changed: code moved.", label[0])

    def test_rejected_or_absent_has_no_label(self):
        for value in (ar(match="rejected", review=None, reason=None), None):
            self.assertFalse([l for l in self.lines(value) if "Accepted risk" in l])

    def test_summary_counts_do_not_touch_confirmed_totals(self):
        self.assertEqual(self.render().returncode, 0)
        plain = self.report()["summary"]
        self.finding["accepted_risk"] = ar()
        shutil.rmtree(self.scan / "report")  # a completed report is never overwritten
        r = self.render()
        self.assertEqual(r.returncode, 0, r.stderr)
        marked = self.report()["summary"]
        for key in ("confirmed", "total", "critical", "high", "medium", "low", "informational"):
            self.assertEqual(plain.get(key), marked.get(key), key)
        self.assertEqual((plain["accepted_risk"], marked["accepted_risk"], marked["accepted_risk_needs_rereview"]), (0, 1, 0))

    def test_header_count_line(self):
        self.assertEqual(self.render().returncode, 0)
        md = lambda: (self.scan / "report/security-report.md").read_text()
        self.assertNotIn("**Accepted risk (of all reported findings):**", md())
        self.finding["accepted_risk"] = ar()
        shutil.rmtree(self.scan / "report")
        self.assertEqual(self.render().returncode, 0)
        self.assertIn("**Accepted risk (of all reported findings):** 1 | **Accepted risk needing re-review:** 0", md())

    def test_snapshot_limitation_listed(self):
        self.save("triage/accepted-risk-snapshot.json", {"marks": [], "limitation": "triage.db unreadable: x"})
        self.assertEqual(self.render().returncode, 0)
        self.assertIn("triage.db unreadable: x", self.report()["limitations"])
