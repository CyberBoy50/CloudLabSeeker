import unittest

from cloudlabseeker.labs import LABS, get_lab, hint_text, lab_text
from cloudlabseeker.scenarios import SEEDS, seed_for


class TestLabs(unittest.TestCase):
    def test_three_labs_plus_scenario(self):
        self.assertEqual(sorted(LABS), ["lab1-s3", "lab2-iam", "lab3-metadata", "scenario-full"])

    def test_each_lab_complete(self):
        for lab in LABS.values():
            self.assertTrue(lab.scenario_en.strip(), lab.lab_id)
            self.assertTrue(lab.scenario_ur.strip(), lab.lab_id)
            self.assertGreaterEqual(len(lab.tasks_en), 4, lab.lab_id)
            self.assertEqual(len(lab.tasks_en), len(lab.tasks_ur), lab.lab_id)
            self.assertEqual(len(lab.hints_en), 3, lab.lab_id)
            self.assertEqual(len(lab.hints_ur), 3, lab.lab_id)
            self.assertTrue(lab.solution_commands, lab.lab_id)
            self.assertTrue(lab.notes_en.strip(), lab.lab_id)
            self.assertTrue(lab.notes_ur.strip(), lab.lab_id)
            self.assertIn("CEH", lab.ceh_topic, lab.lab_id)

    def test_lab_text_languages(self):
        lab = get_lab("lab1-s3")
        self.assertIn("Scenario:", lab_text(lab, "en"))
        self.assertIn("Urdu", lab_text(lab, "ur"))
        both = lab_text(lab, "both")
        self.assertIn("Notes (English)", both)
        self.assertIn("Notes (Urdu", both)

    def test_lab_text_bad_lang(self):
        with self.assertRaises(ValueError):
            lab_text(get_lab("lab1-s3"), "fr")

    def test_hints(self):
        lab = get_lab("lab2-iam")
        self.assertTrue(hint_text(lab, 1))
        self.assertTrue(hint_text(lab, 3, "ur"))
        with self.assertRaises(ValueError):
            hint_text(lab, 4)

    def test_unknown_lab(self):
        with self.assertRaises(ValueError):
            get_lab("nope")

    def test_solutions_end_with_grade(self):
        for lab in LABS.values():
            self.assertIn("grade", lab.solution_commands[-1], lab.lab_id)

    def test_seeds_match_labs(self):
        for lab_id in LABS:
            self.assertIn(lab_id, SEEDS)
            self.assertEqual(seed_for(lab_id).lab_id, lab_id)

    def test_unknown_seed(self):
        with self.assertRaises(ValueError):
            seed_for("nope")

    def test_no_real_looking_secrets_in_seeds(self):
        # Lab secrets must be clearly fake labels, never real-format AWS keys.
        state = seed_for("scenario-full")
        text = str(state.to_dict())
        self.assertNotIn("AKIA", text)
        self.assertIn("LABKEY", text)


if __name__ == "__main__":
    unittest.main()
