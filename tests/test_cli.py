import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from cloudlabseeker.cli import main


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class TestCliInfo(unittest.TestCase):
    def test_list_labs(self):
        code, out, _ = run(["list-labs"])
        self.assertEqual(code, 0)
        self.assertIn("lab1-s3", out)
        self.assertIn("scenario-full", out)

    def test_lab_both_languages(self):
        code, out, _ = run(["lab", "lab1-s3", "--lang", "both"])
        self.assertEqual(code, 0)
        self.assertIn("CEH", out)

    def test_hint(self):
        code, out, _ = run(["hint", "lab2-iam", "--level", "2", "--lang", "ur"])
        self.assertEqual(code, 0)
        self.assertTrue(out.strip())

    def test_solution(self):
        code, out, _ = run(["solution", "lab3-metadata"])
        self.assertEqual(code, 0)
        self.assertIn("require-imdsv2", out)

    def test_notes(self):
        code, out, _ = run(["notes", "lab2-iam"])
        self.assertEqual(code, 0)
        self.assertIn("least privilege", out.lower())

    def test_checks(self):
        code, out, _ = run(["checks"])
        self.assertEqual(code, 0)
        self.assertIn("CL-022", out)
        self.assertIn("Total checks: 22", out)

    def test_checks_json(self):
        code, out, _ = run(["checks", "--json"])
        data = json.loads(out)
        self.assertEqual(len(data), 22)


class TestCliWorkflow(unittest.TestCase):
    def test_lab1_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = str(Path(tmp) / "state.json")
            code, _, _ = run(["init", "--lab", "lab1-s3", "--state", state])
            self.assertEqual(code, 0)
            code, out, _ = run(["grade", "--state", state])
            self.assertEqual(code, 1)
            self.assertIn("FAIL", out)
            for cmd in ("make-private", "block-public", "enable-encryption", "enable-versioning", "enable-logging"):
                code, _, _ = run(["bucket", cmd, "student-data-lab", "--state", state])
                self.assertEqual(code, 0, cmd)
            code, out, _ = run(["grade", "--state", state])
            self.assertEqual(code, 0)
            self.assertIn("ALL CHECKS PASSED", out)

    def test_lab2_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = str(Path(tmp) / "state.json")
            run(["init", "--lab", "lab2-iam", "--state", state])
            code, _, _ = run(["policy", "rewrite", "LabDevPolicy",
                              "--actions", "s3:GetObject,s3:ListBucket",
                              "--resources", "arn:aws:s3:::student-data-lab,arn:aws:s3:::student-data-lab/*",
                              "--state", state])
            self.assertEqual(code, 0)
            run(["user", "enable-mfa", "lab-dev", "--state", state])
            run(["user", "rotate-key", "lab-dev", "--state", state])
            code, out, _ = run(["grade", "--state", state, "--json"])
            self.assertEqual(code, 0)
            self.assertTrue(json.loads(out)["all_passed"])

    def test_lab3_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = str(Path(tmp) / "state.json")
            run(["init", "--lab", "lab3-metadata", "--state", state])
            run(["instance", "require-imdsv2", "i-lab001", "--state", state])
            run(["instance", "set-hop-limit", "i-lab001", "1", "--state", state])
            run(["instance", "scrub-user-data", "i-lab001", "--state", state])
            run(["instance", "close-port", "i-lab001", "22", "--state", state])
            run(["instance", "close-port", "i-lab001", "3389", "--state", state])
            run(["instance", "remove-public-ip", "i-lab001", "--state", state])
            code, _, _ = run(["grade", "--state", state])
            self.assertEqual(code, 0)

    def test_scenario_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = str(Path(tmp) / "state.json")
            run(["init", "--lab", "scenario-full", "--state", state])
            for bucket in ("student-data-lab", "backup-archive-lab"):
                for cmd in ("make-private", "block-public", "enable-encryption", "enable-versioning", "enable-logging"):
                    run(["bucket", cmd, bucket, "--state", state])
            run(["policy", "rewrite", "LabDevPolicy", "--actions", "s3:GetObject,s3:ListBucket",
                 "--resources", "arn:aws:s3:::student-data-lab,arn:aws:s3:::student-data-lab/*", "--state", state])
            run(["user", "detach-policy", "lab-intern", "AdministratorAccess", "--state", state])
            for u in ("lab-dev", "lab-intern"):
                run(["user", "enable-mfa", u, "--state", state])
                run(["user", "rotate-key", u, "--state", state])
            run(["instance", "require-imdsv2", "i-lab001", "--state", state])
            run(["instance", "set-hop-limit", "i-lab001", "1", "--state", state])
            run(["instance", "scrub-user-data", "i-lab001", "--state", state])
            run(["instance", "close-port", "i-lab001", "22", "--state", state])
            run(["instance", "close-port", "i-lab001", "3389", "--state", state])
            run(["instance", "remove-public-ip", "i-lab001", "--state", state])
            run(["account", "enable-root-mfa", "--state", state])
            run(["account", "enable-cloudtrail", "--state", state])
            run(["account", "set-password-policy", "--min-length", "14", "--require-uppercase",
                 "--require-lowercase", "--require-numbers", "--require-symbols", "--state", state])
            code, out, _ = run(["grade", "--state", state])
            self.assertEqual(code, 0, out)
            self.assertIn("22/22", out)

    def test_init_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = str(Path(tmp) / "state.json")
            run(["init", "--lab", "lab1-s3", "--state", state])
            code, _, _ = run(["init", "--lab", "lab1-s3", "--state", state])
            self.assertEqual(code, 2)
            code, _, _ = run(["init", "--lab", "lab1-s3", "--state", state, "--force"])
            self.assertEqual(code, 0)

    def test_show(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = str(Path(tmp) / "state.json")
            run(["init", "--lab", "lab1-s3", "--state", state])
            code, out, _ = run(["show", "--state", state])
            self.assertEqual(code, 0)
            self.assertIn("student-data-lab", out)

    def test_bad_fix_returns_error_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = str(Path(tmp) / "state.json")
            run(["init", "--lab", "lab1-s3", "--state", state])
            code, _, err = run(["bucket", "make-private", "nope", "--state", state])
            self.assertEqual(code, 2)
            self.assertIn("not found", err)


if __name__ == "__main__":
    unittest.main()
