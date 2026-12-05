import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cti_workbench.__main__ import save_candidate
from cti_workbench.engine import MAX_BYTES, Rejected, Settings, Source, check_release, digest, generate
from cti_workbench.scorer import score

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.path = FIXTURES / "inputs" / "d01.json"
        self.raw = self.path.read_bytes()

    def test_deterministic_offline_candidate(self):
        with patch("requests.sessions.Session.request", side_effect=AssertionError("network access")):
            source = Source.load(self.raw)
            first = generate(source, Settings())
            self.assertEqual(first.raw, generate(source, Settings()).raw)
            check_release(first)
        self.assertEqual(source.inventory()[0]["count"], 2)
        self.assertEqual(first.raw.count(b"[redacted]"), 2)
        self.assertNotIn(b"ws01.ops.test", first.raw)
        self.assertIn(b"amber.example", first.raw)
        self.assertNotEqual(json.loads(first.raw)["objects"][0]["id"], source.bundle["objects"][0]["id"])
        self.assertEqual(self.raw, self.path.read_bytes())
        self.assertIn("ws01.ops.test", source.bundle["objects"][0]["description"])

    def test_benign_bundle_content_preserved(self):
        source = Source.load((FIXTURES / "inputs" / "benign.json").read_bytes())
        candidate = generate(source, Settings())
        metadata = {"id", "created", "modified"}
        actual = json.loads(candidate.raw)["objects"][0]
        self.assertEqual(
            {k: v for k, v in actual.items() if k not in metadata},
            {k: v for k, v in source.bundle["objects"][0].items() if k not in metadata},
        )
        self.assertEqual(candidate.changes, ())

    def test_intake_failure_codes(self):
        invalid_marking = json.loads(self.raw)
        invalid_marking["objects"][0]["granular_markings"] = []
        invalid_timestamp = json.loads(self.raw)
        invalid_timestamp["objects"][0]["valid_from"] = "yesterday"
        cases = [
            (b'{"private_sample":', "MALFORMED_JSON"),
            (b'{"type":1,"type":2}', "DUPLICATE_KEY"),
            (b" " * (MAX_BYTES + 1), "TOO_LARGE"),
            (b"[" * 15 + b"0" + b"]" * 15, "TOO_DEEP"),
            (b"\xff", "INVALID_ENCODING"),
            (b'{"type":"unknown"}', "UNSUPPORTED_BUNDLE"),
            (json.dumps(invalid_marking).encode(), "UNSUPPORTED_MARKING"),
            (json.dumps(invalid_timestamp).encode(), "INVALID_STIX"),
            ((FIXTURES / "inputs" / "broken-reference.json").read_bytes(), "UNRESOLVED_REFERENCE"),
        ]
        for data, code in cases:
            with self.subTest(code=code), self.assertRaises(Rejected) as failure:
                Source.load(data)
            self.assertEqual(failure.exception.code, code)
            self.assertNotIn("private_sample", str(failure.exception))

    def test_residual_host_withheld(self):
        bundle = json.loads(self.raw)
        bundle["objects"][0]["name"] = "Incident at\nWS01.OPS.TEST."
        candidate = generate(Source.load(json.dumps(bundle).encode()), Settings())
        with self.assertRaises(Rejected) as failure:
            check_release(candidate)
        self.assertEqual(failure.exception.code, "RESIDUAL_HOST")

    def test_private_replay_atomic_and_scored(self):
        candidate = generate(Source.load(self.raw), Settings())
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "replay.json"
            save_candidate(destination, candidate.raw)
            with self.assertRaises(Rejected) as failure:
                save_candidate(destination, b"new bytes")
            self.assertEqual(failure.exception.code, "DESTINATION_EXISTS")
            self.assertEqual(list(Path(directory).iterdir()), [destination])
            self.assertEqual(digest(destination.read_bytes()), digest(candidate.raw))
            self.assertTrue(score(destination, FIXTURES / "scorer" / "d01-answer.json")["passed"])


if __name__ == "__main__":
    unittest.main()
