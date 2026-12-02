import json
import tempfile
import unittest
from pathlib import Path

from cloudlabseeker.model import AccountState, Bucket, Instance, Policy, PolicyStatement, User
from cloudlabseeker.scenarios import seed_clean, seed_for


class TestModel(unittest.TestCase):
    def test_bucket_defaults_private(self):
        b = Bucket(name="x")
        self.assertFalse(b.public_read)
        self.assertTrue(b.block_public_access)

    def test_bucket_roundtrip(self):
        b = Bucket(name="x", public_read=True, objects=["a.txt"])
        self.assertEqual(Bucket.from_dict(b.to_dict()).objects, ["a.txt"])

    def test_policy_actions(self):
        p = Policy(name="P", statements=[PolicyStatement(actions=["s3:GetObject"], resources=["r"])])
        self.assertEqual(p.all_actions(), ["s3:GetObject"])
        self.assertEqual(p.all_resources(), ["r"])

    def test_policy_roundtrip(self):
        p = Policy(name="P", statements=[PolicyStatement(actions=["*"], resources=["*"])], managed_admin=True)
        q = Policy.from_dict(p.to_dict())
        self.assertTrue(q.managed_admin)
        self.assertEqual(q.all_actions(), ["*"])

    def test_user_roundtrip(self):
        u = User(name="lab-dev", policies=["P"], mfa_enabled=True)
        self.assertEqual(User.from_dict(u.to_dict()).policies, ["P"])

    def test_instance_secret_detection(self):
        i = Instance(instance_id="i-1", user_data="export DB_PASSWORD=x")
        self.assertTrue(i.has_secret_in_user_data())

    def test_instance_no_secret(self):
        i = Instance(instance_id="i-1", user_data="systemctl start app")
        self.assertFalse(i.has_secret_in_user_data())

    def test_account_roundtrip_json(self):
        state = seed_clean()
        data = state.to_dict()
        again = AccountState.from_dict(json.loads(json.dumps(data)))
        self.assertEqual(again.summary()["buckets"], ["student-data-lab"])

    def test_account_save_load(self):
        state = seed_for("lab1-s3")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.json"
            state.save(path)
            loaded = AccountState.load(path)
            self.assertEqual(loaded.lab_id, "lab1-s3")
            self.assertIn("student-data-lab", loaded.buckets)

    def test_summary(self):
        s = seed_clean().summary()
        self.assertEqual(s["users"], ["lab-dev"])
        self.assertTrue(s["cloudtrail_enabled"])


if __name__ == "__main__":
    unittest.main()
