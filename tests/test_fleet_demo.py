"""The fleet demo's plan: nothing repeats, and only what the rules allow is ever allowed."""
import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts")))

from fleet_agent import MAX_AGENTS, TYPES, VERBS, plan_fleet  # noqa: E402
from fleet_demo import grant_rules  # noqa: E402


class TestFleetDemoPlan(unittest.TestCase):
    def test_no_two_agents_share_a_person_host_or_mission(self):
        fleet = plan_fleet(MAX_AGENTS, "seed")
        for field in ("person", "host", "mission"):
            self.assertEqual(len({a[field] for a in fleet}), MAX_AGENTS, field)

    def test_rules_cover_the_work_and_never_delete(self):
        rules = {(r["agent_type"], r["action"]) for r in grant_rules()}
        for kind, (_, allowed, _) in TYPES.items():
            for resource, what in allowed:
                self.assertIn(what, ("read", VERBS[resource]))
                self.assertIn((kind, f"{resource}.{what}"), rules)
        self.assertFalse([a for _, a in rules if a.endswith(".delete")])


if __name__ == "__main__":
    unittest.main()
