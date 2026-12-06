"""
test_awareness.py — Tests for AwarenessQuiz, pre/post comparison,
susceptibility profile, and TrainingModule.
"""

import os
import sys
import json
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.awareness import AwarenessQuiz, QUESTIONS, CATEGORIES, _performance_level
from modules.training  import TrainingModule
from modules.storage   import QuizResultStorage


def _make_quiz(tmp_dir: str) -> AwarenessQuiz:
    return AwarenessQuiz(QuizResultStorage(tmp_dir))


class TestQuizBank(unittest.TestCase):

    def test_at_least_20_questions(self):
        self.assertGreaterEqual(len(QUESTIONS), 20)

    def test_at_least_4_per_category(self):
        for cat in CATEGORIES:
            count = sum(1 for q in QUESTIONS if q["category"] == cat)
            self.assertGreaterEqual(count, 4, f"{cat} has fewer than 4 questions")

    def test_all_questions_have_required_keys(self):
        required = {"id", "category", "text", "options", "answer", "explanation"}
        for q in QUESTIONS:
            missing = required - set(q.keys())
            self.assertFalse(missing, f"Question {q.get('id')} missing: {missing}")

    def test_no_real_domain_names(self):
        """Questions must use example.com / example.org style domains."""
        # We just check that obvious real brand domains are absent
        forbidden = ["paypal.com", "gmail.com", "amazon.com", "microsoft.com",
                     "apple.com", "facebook.com"]
        for q in QUESTIONS:
            full = json.dumps(q).lower()
            for domain in forbidden:
                self.assertNotIn(domain, full,
                    f"Question {q['id']} contains real domain '{domain}'")


class TestPerformanceLevels(unittest.TestCase):

    def test_90_pct_is_expert(self):
        self.assertEqual(_performance_level(90), "Expert")

    def test_70_pct_is_proficient(self):
        self.assertEqual(_performance_level(70), "Proficient")

    def test_50_pct_is_developing(self):
        self.assertEqual(_performance_level(50), "Developing")

    def test_49_pct_is_needs_improvement(self):
        self.assertEqual(_performance_level(49), "Needs Improvement")

    def test_0_pct_is_needs_improvement(self):
        self.assertEqual(_performance_level(0), "Needs Improvement")


class TestQuizScoring(unittest.TestCase):

    def setUp(self):
        self.tmp  = tempfile.mkdtemp()
        self.quiz = _make_quiz(self.tmp)

    def test_all_correct(self):
        correct_answers = {q["id"]: q["answer"] for q in QUESTIONS}
        result = self.quiz.score_attempt("alice", "pre", correct_answers)
        self.assertEqual(result.score, len(QUESTIONS))
        self.assertEqual(result.percentage, 100.0)
        self.assertEqual(result.performance_level, "Expert")

    def test_all_wrong(self):
        wrong_map = {"A": "B", "B": "C", "C": "D", "D": "A"}
        wrong_answers = {
            q["id"]: wrong_map.get(q["answer"], "A")
            for q in QUESTIONS
        }
        result = self.quiz.score_attempt("alice", "pre", wrong_answers)
        self.assertEqual(result.score, 0)
        self.assertEqual(result.performance_level, "Needs Improvement")

    def test_targeted_quiz(self):
        correct_answers = {
            q["id"]: q["answer"]
            for q in QUESTIONS if q["category"] == "URL"
        }
        result = self.quiz.score_attempt("alice", "targeted", correct_answers, "URL")
        url_questions = [q for q in QUESTIONS if q["category"] == "URL"]
        self.assertEqual(result.total, len(url_questions))

    def test_result_persisted(self):
        answers = {q["id"]: q["answer"] for q in QUESTIONS}
        self.quiz.score_attempt("alice", "pre", answers)
        results = self.quiz.get_results_for_user("alice")
        self.assertEqual(len(results), 1)

    def test_attempt_type_stored(self):
        answers = {q["id"]: q["answer"] for q in QUESTIONS}
        self.quiz.score_attempt("alice", "post", answers)
        result = self.quiz.get_results_for_user("alice")[0]
        self.assertEqual(result.attempt_type, "post")


class TestPrePostComparison(unittest.TestCase):

    def setUp(self):
        self.tmp  = tempfile.mkdtemp()
        self.quiz = _make_quiz(self.tmp)

    def _take(self, attempt_type: str, pct: float, username: str = "alice") -> None:
        """Helper: submit a quiz with approximately *pct* % correct."""
        correct_map = {q["id"]: q["answer"] for q in QUESTIONS}
        wrong_map   = {"A": "B", "B": "C", "C": "D", "D": "A"}
        total = len(QUESTIONS)
        n_correct = round(pct * total / 100)
        answers = {}
        for i, q in enumerate(QUESTIONS):
            if i < n_correct:
                answers[q["id"]] = q["answer"]
            else:
                answers[q["id"]] = wrong_map.get(q["answer"], "A")
        self.quiz.score_attempt(username, attempt_type, answers)

    def test_improvement_calculated(self):
        self._take("pre",  50.0)
        self._take("post", 75.0)
        comp = self.quiz.pre_post_comparison("alice")
        self.assertIsNotNone(comp.get("improvement"))
        self.assertGreater(comp["improvement"], 0)

    def test_missing_post_handled(self):
        self._take("pre", 50.0)
        comp = self.quiz.pre_post_comparison("alice")
        self.assertIn("post-test", comp.get("note", "").lower())
        self.assertIsNone(comp.get("post_score"))

    def test_missing_pre_handled(self):
        self._take("post", 75.0)
        comp = self.quiz.pre_post_comparison("alice")
        self.assertIn("pre-test", comp.get("note", "").lower())
        self.assertIsNone(comp.get("pre_score"))

    def test_no_results_handled(self):
        comp = self.quiz.pre_post_comparison("nobody")
        self.assertIn("error", comp)


class TestSusceptibilityProfile(unittest.TestCase):

    def setUp(self):
        self.tmp  = tempfile.mkdtemp()
        self.quiz = _make_quiz(self.tmp)
        # All correct on everything except URL (all wrong)
        correct_map = {q["id"]: q["answer"] for q in QUESTIONS}
        wrong_map   = {"A": "B", "B": "C", "C": "D", "D": "A"}
        answers = {}
        for q in QUESTIONS:
            if q["category"] == "URL":
                answers[q["id"]] = wrong_map.get(q["answer"], "A")
            else:
                answers[q["id"]] = q["answer"]
        self.quiz.score_attempt("alice", "pre", answers)

    def test_weakest_category_identified(self):
        profile = self.quiz.susceptibility_profile("alice")
        self.assertNotIn("error", profile)
        self.assertEqual(profile["weakest_category"], "URL")

    def test_no_results_handled(self):
        profile = self.quiz.susceptibility_profile("nobody")
        self.assertIn("error", profile)


class TestTrainingModule(unittest.TestCase):

    def setUp(self):
        self.tmp      = tempfile.mkdtemp()
        quiz          = _make_quiz(self.tmp)
        self.training = TrainingModule(quiz)

    def test_lesson_exists_for_all_categories(self):
        for cat in CATEGORIES:
            lesson = self.training.get_lesson(cat)
            self.assertIsNotNone(lesson, f"No lesson for {cat}")
            self.assertGreater(len(lesson), 50)

    def test_unknown_category_returns_none(self):
        lesson = self.training.get_lesson("NonExistentCategory")
        self.assertIsNone(lesson)

    def test_recommendation_without_results(self):
        rec = self.training.get_recommendation("nobody")
        self.assertIn("pre-test", rec.lower())


if __name__ == "__main__":
    unittest.main()
