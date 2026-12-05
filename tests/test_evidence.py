import json
import tempfile
import unittest
from pathlib import Path

from cti_workbench.engine import POLICY, RULE, Rejected
from cti_workbench.evidence import CountRate, EvidenceRow, decision, open_catalogue, publish, selection
from cti_workbench.holdout import TIMING_PLAN
from cti_workbench.measurement import rate


def row(condition, *, success=9, conformant=10, direct=0, links=0, pairs=3, ms=99.9, groups=2):
    return EvidenceRow(condition=condition, groups=groups, direct_groups=groups, linkage_groups=groups,
                       timing_groups=groups, task=CountRate(**rate(success, 10)),
                       task_interval=[0.8, 1.0], conformance=CountRate(**rate(conformant, 10)), direct=direct,
                       linkage=CountRate(**rate(links, pairs)), false_links=CountRate(**rate(0, 1)), median_ms=ms)


def write_qa_catalogue(directory):
    """Use deliberately authored QA counts, separate from the real pilot and release."""
    score_path, review_path, output = (directory / name for name in ("qa-scores.json", "qa-review.json", "qa-catalogue.json"))
    groups = ["QA1", "QA2"]
    score = {
        "split": "heldout",
        "freeze": {"timing_plan": TIMING_PLAN, "policy": POLICY, "detector": RULE, "seed": 42,
                   "manifest_sha256": "e" * 64, "protocol_revision": "QA only", "analysis_revision": "QA only"},
        "scores": [], "object_timing": [],
    }
    for group in groups:
        for condition in ("C0", "C1", "C2", "C3"):
            score["scores"].append({
                "group": group, "condition": condition, "target_field": "host",
                "objects": [{"conformant": True, "exact_exposure": rate(0, 1), "unchanged_direct_values": 0,
                             "eligible_direct_values": 1}],
                "pairs": [{"purpose": "blocking", "eligible": True, "availability": [True, True],
                           "disclosed": condition == "C3", "target_attributed": condition == "C3",
                           "false_link": False, "false_eligible": False}],
                "tasks": [{"task": "blocking", "success": True}],
            })
            score["object_timing"].append({"group": group, "condition": condition,
                                           "completed_scan_edit": {"count": 1, "median_ns": 1_000_000}})
    score_path.write_text(json.dumps(score))
    review_path.write_text(json.dumps({
        "revision": "QA fixture only", "reviewer": "QA", "minimum_groups": 2,
        "cells": [{"field": "host", "purpose": "blocking", "groups": groups}],
    }))
    publish(score_path, review_path, output)
    return output


class EvidenceTests(unittest.TestCase):
    def test_thresholds_and_missing_denominators(self):
        self.assertEqual(selection(row("C1"), "blocking", 2)["status"], "qualifies")
        for bad in (row("C1", success=8), row("C1", direct=1), row("C1", conformant=9),
                    row("C1", ms=100), row("C1", links=1)):
            self.assertEqual(selection(bad, "blocking", 2)["status"], "disqualified")
        self.assertEqual(selection(row("C1", links=1), "correlation", 2)["status"], "qualifies")
        for missing in (row("C1", groups=1), row("C1", pairs=0), row("C1", ms=None), row("C1", direct=None)):
            self.assertEqual(selection(missing, "blocking", 2)["status"], "insufficient")

    def test_one_several_zero_insufficient_and_pending(self):
        with tempfile.TemporaryDirectory() as directory:
            catalogue = open_catalogue(write_qa_catalogue(Path(directory)))
            self.assertEqual(decision(None, "host", "blocking")["outcome"], "pending")
            self.assertEqual(decision(catalogue, "ip", "blocking")["outcome"], "insufficient")
            loaded = decision(catalogue, "host", "blocking")
            self.assertEqual(loaded["choices"], ["C1", "C2"])
            self.assertEqual(loaded["rows"][0]["task_interval"], [1.0, 1.0])
            self.assertEqual(loaded["rows"][2]["linkage"]["denominator"], 2)
            cell = catalogue.cells[0]
            cell.rows = [row("C1"), row("C2", conformant=9), row("C3", links=1)]
            self.assertEqual(decision(catalogue, "host", "blocking")["outcome"], "one")
            cell.rows[0] = row("C1", direct=1)
            self.assertEqual(decision(catalogue, "host", "blocking")["outcome"], "zero")
            cell.rows[0] = row("C1", pairs=0)
            self.assertEqual(decision(catalogue, "host", "blocking")["outcome"], "insufficient")

    def test_promotion_rejects_development_report_and_wrong_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_qa_catalogue(root)
            scores, review = root / "qa-scores.json", root / "qa-review.json"
            destination = root / "invalid.json"
            request = json.loads(review.read_text())
            request["cells"][0]["field"] = "ip"
            review.write_text(json.dumps(request))
            with self.assertRaises(Rejected) as failure:
                publish(scores, review, destination)
            self.assertEqual(failure.exception.code, "EVIDENCE_SCOPE")
            with self.assertRaises(Rejected) as failure:
                publish(Path(__file__).parents[1] / "evidence" / "M3-pilot-summary.json", review, destination)
            self.assertEqual(failure.exception.code, "HELDOUT_EVIDENCE_REQUIRED")
            self.assertFalse(destination.exists())
