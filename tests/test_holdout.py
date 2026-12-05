import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from cti_workbench.engine import Rejected, Settings, digest
from cti_workbench.holdout import heldout, review_inputs, software_revision, verify_freeze
from cti_workbench.pilot import load_json, pilot, timed_candidate

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
MANIFEST = FIXTURES / "development" / "manifest.json"
RECIPIENT = MANIFEST.with_name("recipient.json")


class HoldoutTests(unittest.TestCase):
    def rejects(self, code, operation, *args):
        with self.assertRaises(Rejected) as failure:
            operation(*args)
        self.assertEqual(failure.exception.code, code)

    def test_development_manifest_and_relabelled_bundle_rejected(self):
        self.rejects("SPLIT_REQUIRED", review_inputs, MANIFEST, RECIPIENT)
        original = load_json(MANIFEST)
        config = load_json(RECIPIENT)
        group = original["groups"][0]
        bundle = (MANIFEST.parent / group["source"]).read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "copy.json").write_bytes(bundle)
            disguised = {**group, "id": "H99", "template": "new-template", "source": "copy.json", "sha256": digest(bundle)}
            manifest = root / "manifest.json"
            manifest.write_text(json.dumps({"split": "heldout", "groups": [disguised]}))
            configuration = root / "recipient.json"
            configuration.write_text(json.dumps({"matcher": config["matcher"], "groups": {"H99": config["groups"][group["id"]]}}))
            self.rejects("SPLIT_OVERLAP", review_inputs, manifest, configuration)

    def test_freeze_binds_protocol_inputs_and_timing_decision(self):
        review = {
            "manifest_sha256": "a" * 64, "configuration_sha256": "b" * 64, "software_sha256": software_revision(),
            "policy": "policy", "detector": "detector", "matcher": "matcher", "timing_plan": "timing", "repetitions": 10,
            "group_origins": {"synthetic": 8},
        }
        approved = {
            **review, "protocol_revision": "P1", "analysis_revision": "A1", "approved_by": "Test only",
            "recipient": "Recipient", "evidence_sufficiency": "Test minimum", "answers_sha256": "c" * 64, "seed": 1,
        }
        self.rejects("COVERAGE_NOTE", verify_freeze, approved, review)
        approved["coverage_note"] = "Synthetic unit test"
        verify_freeze(approved, review)
        self.rejects("FREEZE_MISMATCH", verify_freeze, {**approved, "timing_plan": "other"}, review)
        self.rejects("FREEZE_INCOMPLETE", verify_freeze, {**approved, "answers_sha256": None}, review)

    def test_instrumentation_preserves_outcome_and_conserves_bundle_time(self):
        raw = (FIXTURES / "inputs" / "m2-linked.json").read_bytes()
        plain, _, _ = timed_candidate(raw, Settings())
        times = {}
        instrumented, failure, bundle_time = timed_candidate(raw, Settings(), object_times=times)
        self.assertIsNone(failure)
        self.assertEqual(plain, instrumented)
        self.assertEqual(len(times), 9)
        self.assertGreater(min(times.values()), 0)
        self.assertLessEqual(sum(times.values()), bundle_time["transform_ns"])

    def test_review_and_dispatch_on_disposable_qa_corpus(self):
        original = load_json(FIXTURES / "inputs" / "benign.json")["objects"][0]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            groups, rules = [], {}
            for index, family in enumerate(("phishing", "credential abuse", "malware activity", "malicious infrastructure")):
                group = f"QA{index}"
                filename = group + ".json"
                items = [{**original, "id": f"indicator--{uuid4()}"} for _ in range(20)]
                raw = json.dumps({"type": "bundle", "id": f"bundle--{uuid4()}", "objects": items}).encode()
                (root / filename).write_bytes(raw)
                groups.append({"id": group, "family": family, "source": filename, "sha256": digest(raw),
                               "template": group, "objects": 20,
                               "origin": {"kind": "synthetic", "description": "Disposable QA only"}})
                rules[group] = {"members": [1, 2], "target": "host", "prior_links": {"blocking": [], "correlation": []}}
            manifest, config, freeze = (root / name for name in ("manifest.json", "recipients.json", "freeze.json"))
            manifest.write_text(json.dumps({"split": "heldout", "groups": groups}))
            config.write_text(json.dumps({"matcher": load_json(RECIPIENT)["matcher"], "groups": rules}))
            review = review_inputs(manifest, config)[2]
            self.assertEqual(sum(review["counted_objects_by_family"].values()), 80)
            freeze.write_text(json.dumps({**review, "protocol_revision": "QA", "analysis_revision": "QA",
                                         "approved_by": "Test only", "recipient": "Recipient",
                                         "evidence_sufficiency": "QA", "answers_sha256": "c" * 64,
                                         "seed": 4, "coverage_note": "Disposable QA corpus"}))
            with patch("cti_workbench.holdout.run_experiment", return_value={"dispatched": True}) as run:
                self.assertEqual(heldout(manifest, config, freeze, root / "output", bytes(32)), {"dispatched": True})
                args, kwargs = run.call_args
                self.assertEqual(args[-2:], (4, 10))
                self.assertTrue(kwargs["object_timing"])
                self.assertEqual(len(args[2]), 4)

    def test_calibration_keeps_bypass_and_failure_slots(self):
        with tempfile.TemporaryDirectory() as directory, patch(
            "requests.sessions.Session.request", side_effect=AssertionError("network access")
        ):
            run = Path(directory) / "calibration"
            result = pilot(MANIFEST, run, bytes(range(32)), 31, 1, object_timing=True)
            self.assertEqual(result["object_timing_slots"], 160)
            rows = load_json(run / "object-timings.json")
            self.assertEqual(len({(row["group"], row["record"], row["condition"], row["repetition"]) for row in rows}), 160)
            baselines = [row for row in rows if row["condition"] == "C0"]
            self.assertTrue(all(row["status"] == "baseline_bypass" and row["scan_edit_ns"] is None for row in baselines))
            self.assertEqual(sum(row["status"] == "measured" for row in rows), 120)
            self.assertEqual(sum(row["bundle_failure"] == "REQUIRED_REFERENCE" for row in rows), 10)
