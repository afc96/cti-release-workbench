import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cti_workbench.engine import Rejected, Settings
from cti_workbench.measurement import measure, pair_metrics, score_pair
from cti_workbench.pilot import complete_run, load_json, pilot, timed_candidate
from cti_workbench.recipient import predict, predict_case

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
MANIFEST = FIXTURES / "development" / "manifest.json"
CONFIG = MANIFEST.with_name("recipient.json")
ANSWERS = FIXTURES / "scorer" / "m3-development-answers.json"
KEY = bytes(range(32))


class PilotTests(unittest.TestCase):
    def test_unavailable_pair_has_zero_planned_disclosures_and_undefined_conditional(self):
        bundle = {"objects": [
            {"type": "indicator", "id": "first", "description": "host a.ops.test"},
            {"type": "indicator", "id": "second", "description": "host a.ops.test"},
        ]}
        rule = {"members": [1, 2], "target": "host", "prior_links": {"blocking": []}}
        observed = predict_case(bundle, [1, 2], [1], rule)["pairs"][0]
        scored = score_pair(observed, {(1, 2)}, {"blocking": set()})
        self.assertTrue(scored["candidate"])
        self.assertFalse(scored["release"])
        self.assertEqual(scored["availability"], [True, False])
        metrics = pair_metrics([scored])
        self.assertEqual(metrics["additional_true_links"], {"numerator": 0, "denominator": 1, "rate": 0})
        self.assertIsNone(metrics["conditional_true_links"]["rate"])

    def test_validated_timing_and_gate_failure_boundaries(self):
        raw = (FIXTURES / "inputs" / "d01.json").read_bytes()
        candidate, failure, observed = timed_candidate(raw, Settings())
        self.assertIsNone(failure)
        self.assertEqual(observed["end_to_end_ns"], sum(observed[stage] for stage in ("intake_ns", "transform_ns", "validation_ns")))
        with patch("cti_workbench.pilot.validate_candidate", side_effect=Rejected("FIXTURE_FAILURE", "Test validation gate.")):
            rejected_candidate, failure, observed = timed_candidate(raw, Settings())
        self.assertEqual(rejected_candidate.raw, candidate.raw)
        self.assertEqual(failure, "FIXTURE_FAILURE")
        self.assertEqual(observed["failed_stage"], "validation")
        self.assertIsNone(observed["end_to_end_ns"])
        self.assertGreater(observed["failure_ns"], observed["transform_ns"])

    def test_manifest_runner_predictor_and_hand_calculated_scores(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            run = base / "run"
            predictions = base / "predictions.json"
            score = base / "score.json"
            read_bytes = Path.read_bytes

            def guarded_read(path):
                if path == ANSWERS:
                    raise AssertionError("The runner or predictor opened the answer key")
                return read_bytes(path)

            with patch.object(Path, "read_bytes", guarded_read), patch(
                "requests.sessions.Session.request", side_effect=AssertionError("Network access")
            ):
                result = pilot(MANIFEST, run, KEY, 31, 2)
                self.assertEqual(result, {"groups": 4, "objects": 40, "trials": 160, "timings": 32})
                self.assertEqual(predict(run, CONFIG, predictions), {"cases": 16, "pair_predictions": 96})
                replay = base / "replay"
                pilot(MANIFEST, replay, KEY, 31, 2)
                self.assertEqual((run / "cases.json").read_bytes(), (replay / "cases.json").read_bytes())
                self.assertEqual((run / "trials.json").read_bytes(), (replay / "trials.json").read_bytes())
                for name in (item["candidate"] for item in load_json(run / "cases.json") if item["candidate"]):
                    self.assertEqual((run / name).read_bytes(), (replay / name).read_bytes())

            measure(run, predictions, ANSWERS, score)
            rows = {(row["group"], row["condition"]): row for row in load_json(score)["scores"]}

            def metrics(group, condition):
                return pair_metrics([row for row in rows[group, condition]["pairs"] if row["purpose"] == "blocking"])

            self.assertEqual(metrics("D01", "C3")["target_attributed_links"]["rate"], 1)
            self.assertEqual(metrics("D01", "C2")["additional_false_links"]["rate"], 1)
            self.assertEqual(metrics("D01", "C1")["additional_true_links"]["rate"], 0)
            self.assertIsNone(metrics("D02", "C1")["additional_true_links"]["rate"])
            self.assertIsNone(metrics("D03", "C1")["conditional_true_links"]["rate"])
            self.assertEqual(metrics("D03", "C3")["target_attributed_links"]["rate"], 0)
            redacted = rows["D03", "C1"]
            self.assertTrue(all(not row["delivered"] and row["exact_exposure"] is None for row in redacted["objects"]))
            self.assertTrue(all(not row["success"] for row in redacted["tasks"]))
            d04 = rows["D04", "C1"]
            first = next(row for row in d04["objects"] if row["record"] == 1)
            self.assertEqual(first["exact_exposure"], {"numerator": 1, "denominator": 2, "rate": 0.5})
            self.assertEqual(d04["detector"]["labelled"] - d04["detector"]["true_positive"], 1)
            d01_c1 = next(row for row in rows["D01", "C1"]["tasks"] if row["task"] == "correlation")
            self.assertEqual(d01_c1["missed_links"], [[1, 2]])
            d01_c2 = next(row for row in rows["D01", "C2"]["tasks"] if row["task"] == "correlation")
            self.assertEqual(d01_c2["false_links"], [[1, 3], [2, 3]])
            timings = load_json(run / "timings.json")
            self.assertEqual(len({(row["group"], row["condition"], row["repetition"]) for row in timings}), 32)

    def test_incomplete_run_cannot_be_scored(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "started.json").write_text(json.dumps({"split": "development"}))
            with self.assertRaises(Rejected) as exc:
                complete_run(path)
            self.assertEqual(exc.exception.code, "INCOMPLETE_RUN")
