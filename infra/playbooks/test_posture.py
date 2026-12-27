"""Offline test of the posture playbook's step-up and step-down logic (stage 6).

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

FUNCTIONS = {
    "if_": lambda condition, yes, no: yes if condition else no,
    "less": lambda a, b: a < b,
    "greater": lambda a, b: a > b,
    "greaterOrEquals": lambda a, b: a >= b,
    "equals": lambda a, b: a == b,
    "add": lambda a, b: a + b,
    "sub": lambda a, b: a - b,
    "int": int,
    "createArray": lambda *items: list(items),
}


def load_actions():
    text = (HERE / "posture.json.tftpl").read_text(encoding="utf-8")
    text = text.replace("${calm_cycles}", str(CALM_CYCLES))
    # The other placeholders are URLs, a query and authentication: no part of the logic.
    text = re.sub(r'(?<=[ ])\$\{\w+\}', "0", text)
    return json.loads(text)["actions"]


class Playbook:
    STEPS = ("Level", "Target", "Calm_count", "New_level", "New_calm_cycles", "New_posture")

    def __init__(self):
        self.actions = load_actions()
        self.state = {"Level": "0", "CalmCycles": "0"}

    def run(self, target):
        outputs = {"State": self.state, "Features": {"Target": target}}
        scope = dict(FUNCTIONS, outputs=outputs.__getitem__, __builtins__={})
        for step in self.STEPS:
            expression = self.actions[step]["inputs"]
            assert expression.startswith("@")
            outputs[step] = eval(re.sub(r"\bif\(", "if_(", expression[1:]), scope)
        # The watchlist stores text, as the playbook writes it.
        self.state = {"Level": str(outputs["New_level"]), "CalmCycles": str(outputs["New_calm_cycles"])}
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
        names = ["NORMAL", "ALERT", "UNDER_ATTACK"]
        # Every sequence of six targets (3^6 = 729), each followed by quiet.
        for n in range(3**6):
            targets = [(n // 3**i) % 3 for i in range(6)]
            levels = [0] + [names.index(p) for p in Playbook().run_all(targets + [NORMAL] * 2 * CALM_CYCLES)]
            self.assertTrue(all(abs(b - a) <= 1 for a, b in zip(levels, levels[1:])), targets)
            self.assertEqual(levels[-1], NORMAL, targets)


class PlaybookOrder(unittest.TestCase):
    def test_state_is_written_only_after_both_reads_succeeded(self):
        """A failed read must leave the posture alone, so every link must require success."""
        actions = load_actions()
        chain, step = [], "Update_state"
        while actions[step]["runAfter"]:
            ((previous, statuses),) = actions[step]["runAfter"].items()
            self.assertEqual(statuses, ["Succeeded"], step)
            chain.append(previous)
            step = previous
        self.assertIn("Get_state", chain)
        self.assertIn("Query_features", chain)


if __name__ == "__main__":
    unittest.main()
