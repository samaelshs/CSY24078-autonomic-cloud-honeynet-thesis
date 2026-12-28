"""Offline test of the posture playbook: AI guardrail (stage 7), step-up and step-down (stage 6).

Runs the real expressions from posture.json.tftpl through a small evaluator that covers only the
workflow functions they use. Run with: python -m unittest (in this directory)
"""

import json
import re
import unittest
from pathlib import Path

HERE = Path(__file__).parent
NORMAL, ALERT, UNDER_ATTACK = 0, 1, 2
CALM_CYCLES = 2
NAMES = ["NORMAL", "ALERT", "UNDER_ATTACK"]
AI_TARGET = re.search(r'target_expression = local\.ai_drives \? "([^"]+)"', (HERE.parent / "posture.tf").read_text(encoding="utf-8"))[1]

FUNCTIONS = {
    "if_": lambda condition, yes, no: yes if condition else no,
    "less": lambda a, b: a < b,
    "greater": lambda a, b: a > b,
    "greaterOrEquals": lambda a, b: a >= b,
    "equals": lambda a, b: a == b,
    "add": lambda a, b: a + b,
    "sub": lambda a, b: a - b,
    "max": max,
    "int": int,
    "createArray": lambda *items: list(items),
}


def load_actions():
    text = (HERE / "posture.json.tftpl").read_text(encoding="utf-8")
    text = text.replace("${calm_cycles}", str(CALM_CYCLES))
    text = text.replace("${target_expression}", AI_TARGET)
    # The other placeholders are URLs, a query and authentication: no part of the logic.
    text = re.sub(r'(?<=[ ])\$\{\w+\}', "0", text)
    return json.loads(text)["actions"]


class Playbook:
    STEPS = ("Level", "Threshold_target", "Model_target", "Target", "Calm_count", "New_level", "New_calm_cycles", "New_posture")

    def __init__(self):
        self.actions = load_actions()
        self.state = {"Level": "0", "CalmCycles": "0"}

    def run(self, target, model=None):
        """One check. model is the model's posture; None means no valid answer."""
        outputs = {"State": self.state, "Features": {"Target": target}}
        status = {"status": "Succeeded" if model is not None else "Skipped"}
        answer = {"posture": NAMES[model]} if model is not None else {}
        scope = dict(FUNCTIONS, outputs=outputs.__getitem__, actions=lambda _: status, body=lambda _: answer, __builtins__={})
        for step in self.STEPS:
            expression = self.actions[step]["inputs"]
            assert expression.startswith("@")
            expression = re.sub(r"\bif\(", "if_(", expression[1:])
            outputs[step] = eval(re.sub(r"\?\[('\w+')\]", r".get(\1)", expression), scope)
        # The watchlist stores text, as the playbook writes it.
        self.state = {"Level": str(outputs["New_level"]), "CalmCycles": str(outputs["New_calm_cycles"])}
        self.target = outputs["Target"]
        return outputs["New_posture"]

    def run_all(self, targets):
        return [self.run(t) for t in targets]


class PostureLogic(unittest.TestCase):
    def test_quiet_stays_normal(self):
        self.assertEqual(Playbook().run_all([NORMAL] * 4), ["NORMAL"] * 4)

    def test_single_contact_raises_alert_only(self):
        self.assertEqual(Playbook().run_all([ALERT] * 3), ["ALERT"] * 3)

    def test_attack_climbs_one_level_per_check(self):
        self.assertEqual(Playbook().run_all([UNDER_ATTACK] * 3), ["ALERT", "UNDER_ATTACK", "UNDER_ATTACK"])

    def test_steps_down_one_level_after_two_calm_checks_each(self):
        playbook = Playbook()
        playbook.run_all([UNDER_ATTACK] * 2)
        self.assertEqual(playbook.run_all([NORMAL] * 5), ["UNDER_ATTACK", "ALERT", "ALERT", "NORMAL", "NORMAL"])

    def test_alternating_target_does_not_flap(self):
        playbook = Playbook()
        playbook.run_all([UNDER_ATTACK] * 2)
        self.assertEqual(playbook.run_all([ALERT, UNDER_ATTACK] * 3), ["UNDER_ATTACK"] * 6)

    def test_never_moves_more_than_one_level_and_always_returns(self):
        # Every sequence of six targets (3^6 = 729), each followed by quiet.
        for n in range(3**6):
            targets = [(n // 3**i) % 3 for i in range(6)]
            levels = [0] + [NAMES.index(p) for p in Playbook().run_all(targets + [NORMAL] * 2 * CALM_CYCLES)]
            self.assertTrue(all(abs(b - a) <= 1 for a, b in zip(levels, levels[1:])), targets)
            self.assertEqual(levels[-1], NORMAL, targets)


class ModelGuardrail(unittest.TestCase):
    def target(self, threshold, model):
        playbook = Playbook()
        playbook.run(threshold, model)
        return playbook.target

    def test_model_can_raise_but_never_lower(self):
        for threshold in (ALERT, UNDER_ATTACK):
            for model in (NORMAL, ALERT, UNDER_ATTACK):
                self.assertEqual(self.target(threshold, model), max(threshold, model))

    def test_no_activity_is_normal_whatever_the_model_says(self):
        for model in (NORMAL, ALERT, UNDER_ATTACK):
            self.assertEqual(self.target(NORMAL, model), NORMAL)

    def test_without_a_valid_answer_the_thresholds_decide(self):
        for threshold in (NORMAL, ALERT, UNDER_ATTACK):
            self.assertEqual(self.target(threshold, None), threshold)

    def test_model_moves_the_posture_one_level_per_check(self):
        playbook = Playbook()
        self.assertEqual([playbook.run(ALERT, UNDER_ATTACK) for _ in range(3)], ["ALERT", "UNDER_ATTACK", "UNDER_ATTACK"])


class PlaybookOrder(unittest.TestCase):
    def test_state_is_written_only_after_both_reads_succeeded(self):
        """A failed read must leave the posture alone; a failed model call must not."""
        actions = load_actions()

        def required(step):
            """Every action that must have succeeded before this one runs."""
            before = {a for a, statuses in actions[step]["runAfter"].items() if statuses == ["Succeeded"]}
            return before.union(*(required(a) for a in before))

        needed = required("Update_state")
        self.assertLessEqual({"Get_state", "Query_features"}, needed)
        self.assertTrue(needed.isdisjoint({"Ask_model", "Model_answer"}))

    def test_model_failure_in_any_form_is_handled(self):
        actions = load_actions()
        self.assertEqual(set(actions["Model_target"]["runAfter"]["Model_answer"]), {"Succeeded", "Failed", "Skipped", "TimedOut"})


if __name__ == "__main__":
    unittest.main()
