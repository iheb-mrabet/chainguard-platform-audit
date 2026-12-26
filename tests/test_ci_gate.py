"""Regression tests for the CI status gate; no live credentials or network."""
from unittest import TestCase
from scripts.verify_status import decision, CONTEXT

ACTOR = "chain-guard-test[bot]"


def status(state="success", creator=ACTOR):
    return {"context": CONTEXT, "state": state, "creator": {"login": creator, "type": "Bot", "id": 123},
            "description": "Source assessment only: ALLOW" if state == "success" else "Source assessment only: DENY"}


class CIGateTests(TestCase):
    def test_exact_trusted_actor_is_required(self):
        self.assertEqual(decision([status()], ACTOR, 123), "ALLOW")
        self.assertEqual(decision([status(creator="untrusted-bot[bot]")], ACTOR, 123), "DENY")
        row = status(); row["creator"]["type"] = "User"
        self.assertEqual(decision([row], ACTOR, 123), "DENY")
        self.assertEqual(decision([status()], ACTOR, 124), "DENY")

    def test_latest_decision_wins(self):
        self.assertEqual(decision([status("failure"), status()], ACTOR, 123), "DENY")
        self.assertEqual(decision([status("pending"), status()], ACTOR, 123), "WAIT")
        self.assertEqual(decision([status(creator="untrusted-bot[bot]"), status()], ACTOR, 123), "DENY")

    def test_missing_and_malformed_evidence_fails_closed(self):
        self.assertEqual(decision([], ACTOR, 123), "WAIT")
        self.assertEqual(decision([None], ACTOR, 123), "DENY")
        row = status(); row.pop("description")
        self.assertEqual(decision([row], ACTOR, 123), "DENY")
