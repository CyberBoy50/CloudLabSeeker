import unittest

from cloudlabseeker.fixes import (
    account_enable_cloudtrail,
    account_enable_root_mfa,
    account_set_password_policy,
    bucket_block_public,
    bucket_enable_encryption,
    bucket_enable_logging,
    bucket_enable_versioning,
    bucket_make_private,
    instance_close_port,
    instance_remove_public_ip,
    instance_require_imdsv2,
    instance_scrub_user_data,
    instance_set_hop_limit,
    policy_rewrite,
    user_detach_policy,
    user_enable_mfa,
    user_rotate_key,
)
from cloudlabseeker.grader import grade
from cloudlabseeker.scenarios import seed_for

GOOD_ACTIONS = ["s3:GetObject", "s3:ListBucket"]
GOOD_RESOURCES = ["arn:aws:s3:::student-data-lab", "arn:aws:s3:::student-data-lab/*"]


def fix_bucket(state, name):
    bucket_make_private(state, name)
    bucket_block_public(state, name)
    bucket_enable_encryption(state, name)
    bucket_enable_versioning(state, name)
    bucket_enable_logging(state, name)


def fix_instance(state):
    instance_require_imdsv2(state, "i-lab001")
    instance_set_hop_limit(state, "i-lab001", 1)
    instance_scrub_user_data(state, "i-lab001")
    instance_close_port(state, "i-lab001", 22)
    instance_close_port(state, "i-lab001", 3389)
    instance_remove_public_ip(state, "i-lab001")


class TestSolutions(unittest.TestCase):
    def test_lab1_solution_passes(self):
        state = seed_for("lab1-s3")
        fix_bucket(state, "student-data-lab")
        self.assertTrue(grade(state).all_passed)

    def test_lab2_solution_passes(self):
        state = seed_for("lab2-iam")
        policy_rewrite(state, "LabDevPolicy", GOOD_ACTIONS, GOOD_RESOURCES)
        user_enable_mfa(state, "lab-dev")
        user_rotate_key(state, "lab-dev")
        self.assertTrue(grade(state).all_passed)

    def test_lab3_solution_passes(self):
        state = seed_for("lab3-metadata")
        fix_instance(state)
        self.assertTrue(grade(state).all_passed)

    def test_scenario_solution_passes_all_22(self):
        state = seed_for("scenario-full")
        fix_bucket(state, "student-data-lab")
        fix_bucket(state, "backup-archive-lab")
        policy_rewrite(state, "LabDevPolicy", GOOD_ACTIONS, GOOD_RESOURCES)
        user_detach_policy(state, "lab-intern", "AdministratorAccess")
        user_enable_mfa(state, "lab-dev")
        user_enable_mfa(state, "lab-intern")
        user_rotate_key(state, "lab-dev")
        user_rotate_key(state, "lab-intern")
        fix_instance(state)
        account_enable_root_mfa(state)
        account_enable_cloudtrail(state)
        account_set_password_policy(state, min_length=14, require_uppercase=True,
                                    require_lowercase=True, require_numbers=True, require_symbols=True)
        report = grade(state)
        self.assertTrue(report.all_passed, [(r.check_id, r.evidence) for r in report.results if not r.passed])


class TestFixErrors(unittest.TestCase):
    def test_unknown_bucket_raises(self):
        with self.assertRaises(ValueError):
            bucket_make_private(seed_for("lab1-s3"), "nope")

    def test_unknown_user_raises(self):
        with self.assertRaises(ValueError):
            user_enable_mfa(seed_for("lab2-iam"), "nope")

    def test_unknown_instance_raises(self):
        with self.assertRaises(ValueError):
            instance_require_imdsv2(seed_for("lab3-metadata"), "i-nope")

    def test_unknown_policy_raises(self):
        with self.assertRaises(ValueError):
            policy_rewrite(seed_for("lab2-iam"), "nope", GOOD_ACTIONS, GOOD_RESOURCES)

    def test_policy_rewrite_needs_actions(self):
        with self.assertRaises(ValueError):
            policy_rewrite(seed_for("lab2-iam"), "LabDevPolicy", [], GOOD_RESOURCES)

    def test_detach_unattached_policy_raises(self):
        with self.assertRaises(ValueError):
            user_detach_policy(seed_for("scenario-full"), "lab-dev", "AdministratorAccess")

    def test_hop_limit_bounds(self):
        with self.assertRaises(ValueError):
            instance_set_hop_limit(seed_for("lab3-metadata"), "i-lab001", 0)

    def test_password_policy_bounds(self):
        with self.assertRaises(ValueError):
            account_set_password_policy(seed_for("scenario-full"), min_length=3)


class TestPartialFixes(unittest.TestCase):
    def test_private_only_still_fails_guardrails(self):
        state = seed_for("lab1-s3")
        bucket_make_private(state, "student-data-lab")
        report = grade(state)
        failed = {r.check_id for r in report.results if not r.passed}
        self.assertIn("CL-003", failed)
        self.assertIn("CL-004", failed)
        self.assertNotIn("CL-001", failed)

    def test_wildcard_resource_still_fails(self):
        state = seed_for("lab2-iam")
        policy_rewrite(state, "LabDevPolicy", ["s3:GetObject"], ["*"])
        report = grade(state)
        failed = {r.check_id for r in report.results if not r.passed}
        self.assertIn("CL-010", failed)

    def test_scrub_removes_secrets_keeps_script(self):
        state = seed_for("lab3-metadata")
        instance_scrub_user_data(state, "i-lab001")
        inst = state.instances["i-lab001"]
        self.assertFalse(inst.has_secret_in_user_data())
        self.assertIn("#!/bin/bash", inst.user_data)

    def test_rotate_key_deactivates_old(self):
        state = seed_for("lab2-iam")
        user_rotate_key(state, "lab-dev")
        keys = state.users["lab-dev"].access_keys
        self.assertTrue(any(not k.active and k.age_days == 240 for k in keys))
        self.assertTrue(any(k.active and k.age_days == 0 for k in keys))


if __name__ == "__main__":
    unittest.main()
