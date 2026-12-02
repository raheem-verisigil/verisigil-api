import importlib.util
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).with_name("replay_recovery_demo.py")
spec = importlib.util.spec_from_file_location("replay_recovery_demo", MODULE_PATH)
demo = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(demo)


class ReplayRecoveryDemoTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "authority.sqlite3")
        self.action = demo.digest_action("payments.approve", {"amount_minor": 777})

    def tearDown(self):
        self.tmp.cleanup()

    def test_one_time_consume_and_restart_replay_denial(self):
        demo.issue(self.db, "c1", self.action)
        first = demo.consume(self.db, "c1", self.action, "api-A")
        after_restart = demo.consume(self.db, "c1", self.action, "api-B")
        self.assertTrue(first["authorized"])
        self.assertEqual(after_restart["reason"], "ALREADY_CONSUMED")
        self.assertEqual(demo.inspect(self.db, "c1")["state"], "CONSUMED")

    def test_parameter_binding_prevents_substitution(self):
        demo.issue(self.db, "c2", self.action)
        altered = demo.digest_action("payments.approve", {"amount_minor": 778})
        result = demo.consume(self.db, "c2", altered, "api-B")
        self.assertEqual(result["reason"], "ACTION_BINDING_MISMATCH")
        self.assertEqual(demo.inspect(self.db, "c2")["state"], "PENDING")

    def test_ambiguous_response_retry_fails_closed(self):
        demo.issue(self.db, "c3", self.action)
        with self.assertRaises(TimeoutError):
            demo.consume(self.db, "c3", self.action, "api-A", lose_response_after_commit=True)
        retry = demo.consume(self.db, "c3", self.action, "api-B")
        self.assertEqual(retry["reason"], "ALREADY_CONSUMED")

    def test_missing_store_fails_closed(self):
        missing_db = str(Path(self.tmp.name) / "absent" / "authority.sqlite3")
        with self.assertRaises(demo.StoreUnavailable):
            demo.consume(missing_db, "unknown", self.action, "api-A")

    def test_two_process_demo_invariants(self):
        report = demo.run_demo()
        self.assertTrue(report["passed"], report)


if __name__ == "__main__":
    unittest.main()
