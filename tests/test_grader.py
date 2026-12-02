import unittest

from cloudlabseeker.grader import CHECKS, LAB_CHECKS, checks_for_lab, grade
from cloudlabseeker.scenarios import seed_clean, seed_for


class TestGraderStructure(unittest.TestCase):
    def test_check_count(self):
        self.assertEqual(len(CHECKS), 22)

    def test_check_ids_unique_and_numbered(self):
        ids = [c.check_id for c in CHECKS]
        self.assertEqual(ids, [f"CL-{i:03d}" for i in range(1, 23)])

    def test_every_check_has_evidence_and_ceh(self):
        for c in CHECKS:
            self.assertTrue(c.title)
            self.assertTrue(c.ceh_topic)
            self.assertIn(c.severity, ("critical", "high", "medium", "low"))

    def test_lab_check_mappings(self):
        self.assertEqual(len(checks_for_lab("lab1-s3")), 7)
        self.assertEqual(len(checks_for_lab("lab2-iam")), 6)
        self.assertEqual(len(checks_for_lab("lab3-metadata")), 5)
        self.assertEqual(len(checks_for_lab("scenario-full")), 22)
        self.assertEqual(len(checks_for_lab("all")), 22)

    def test_unknown_lab_raises(self):
        with self.assertRaises(ValueError):
            checks_for_lab("nope")


class TestGraderResults(unittest.TestCase):
    def test_clean_account_passes_all(self):
        report = grade(seed_clean(), "all")
        self.assertTrue(report.all_passed, [r.evidence for r in report.results if not r.passed])
        self.assertEqual(report.passed_count, 22)

    def test_lab1_seed_fails(self):
        report = grade(seed_for("lab1-s3"))
        self.assertFalse(report.all_passed)
        failed = {r.check_id for r in report.results if not r.passed}
        self.assertIn("CL-001", failed)
        self.assertIn("CL-022", failed)

    def test_lab2_seed_fails(self):
        report = grade(seed_for("lab2-iam"))
        failed = {r.check_id for r in report.results if not r.passed}
        self.assertTrue({"CL-007", "CL-008", "CL-010", "CL-011", "CL-013"} <= failed)

    def test_lab3_seed_fails(self):
        report = grade(seed_for("lab3-metadata"))
        failed = {r.check_id for r in report.results if not r.passed}
        self.assertTrue({"CL-015", "CL-016", "CL-017", "CL-018", "CL-021"} <= failed)

    def test_scenario_seed_fails_many(self):
        report = grade(seed_for("scenario-full"))
        self.assertLess(report.passed_count, 5)

    def test_every_result_has_evidence(self):
        report = grade(seed_for("scenario-full"))
        for r in report.results:
            self.assertTrue(r.evidence.strip(), r.check_id)

    def test_report_to_dict(self):
        d = grade(seed_clean(), "all").to_dict()
        self.assertEqual(d["total"], 22)
        self.assertTrue(d["all_passed"])

    def test_managed_admin_existence_alone_not_cl007_failure(self):
        # AdministratorAccess exists in every real account; attaching it is
        # the finding (CL-014), not its existence (CL-007).
        from cloudlabseeker.fixes import user_detach_policy

        state = seed_for("scenario-full")
        user_detach_policy(state, "lab-intern", "AdministratorAccess")
        report = grade(state)
        cl007 = next(r for r in report.results if r.check_id == "CL-007")
        cl014 = next(r for r in report.results if r.check_id == "CL-014")
        self.assertNotIn("AdministratorAccess", cl007.evidence.split(":")[1] if ":" in cl007.evidence else "")
        self.assertTrue(cl014.passed)

    def test_evidence_names_offending_resource(self):
        report = grade(seed_for("lab1-s3"))
        cl001 = next(r for r in report.results if r.check_id == "CL-001")
        self.assertIn("student-data-lab", cl001.evidence)


if __name__ == "__main__":
    unittest.main()
