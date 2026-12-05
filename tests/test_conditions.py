import json
import unittest
from ipaddress import IPv4Address
from pathlib import Path
from unittest.mock import patch

from cti_workbench.engine import CONDITIONS, Rejected, Settings, Source, check_release, generate
from cti_workbench.profile import DEMO_NETWORKS, WHITE

INPUTS = Path(__file__).resolve().parents[1] / "fixtures" / "inputs"
# Public test vector. Browser parity uses a separately generated temporary key file.
KEY = bytes(range(32))


class ConditionTests(unittest.TestCase):
    def setUp(self):
        self.source = Source.load((INPUTS / "m2-linked.json").read_bytes())

    def build(self, condition, **overrides):
        return generate(self.source, Settings(condition, key=KEY, **overrides))

    def rejected(self, code, callback, *args):
        with self.assertRaises(Rejected) as failure:
            callback(*args)
        self.assertEqual(failure.exception.code, code)

    def test_c0_original_bytes_private_including_formatting(self):
        candidate = self.build("C0")
        self.assertEqual(candidate.raw, self.source.raw)
        self.rejected("BASELINE_PRIVATE", check_release, candidate)

    def test_reference_integrity_markings_and_originals(self):
        original = self.source.raw
        for condition in CONDITIONS[1:]:
            with self.subTest(condition=condition), patch("requests.sessions.Session.request", side_effect=AssertionError("egress")):
                candidate = self.build(condition)
                objects = Source.load(candidate.raw).bundle["objects"]
                ids = {item["id"] for item in objects}
                for item in self.source.bundle["objects"]:
                    if item["id"] != WHITE["id"]:
                        self.assertNotIn(item["id"].encode(), candidate.raw)
                self.assertIn(WHITE, objects)
                indicated = next(item for item in objects if item["type"] == "indicator")
                observed = next(item for item in objects if item["type"] == "observed-data")
                related = next(item for item in objects if item["type"] == "relationship")
                self.assertEqual(related["source_ref"], indicated["id"])
                self.assertEqual(related["target_ref"], observed["id"])
                self.assertEqual(indicated["object_marking_refs"], [WHITE["id"]])
                self.assertTrue(set(observed["object_refs"]) <= ids)
                self.assertEqual(indicated["pattern"], "[domain-name:value = 'amber.example']")
                self.assertNotIn(b"analyst@ops.test", candidate.raw.lower())
                self.assertNotIn(b"ws01.ops.test", candidate.raw.lower())
        self.assertEqual(self.source.raw, original)
        self.assertEqual(self.source.bundle, json.loads(original))

    def test_c1_drops_required_typed_values_as_whole_objects(self):
        candidate = self.build("C1")
        objects = json.loads(candidate.raw)["objects"]
        observed = next(item for item in objects if item["type"] == "observed-data")
        self.assertEqual(len(observed["object_refs"]), 1)
        self.assertNotIn(b"ipv4-addr", candidate.raw)
        check_release(candidate)
        source = json.loads(self.source.raw)
        item = next(item for item in source["objects"] if item["type"] == "observed-data")
        item["object_refs"] = [ref for ref in item["object_refs"] if ref.startswith("ipv4-addr--")]
        self.rejected("REQUIRED_REFERENCE", generate, Source.load(json.dumps(source).encode()), Settings())

    def test_c2_reports_generalisation_collision_with_distinct_ids(self):
        candidate = self.build("C2")
        addresses = [item for item in json.loads(candidate.raw)["objects"] if item["type"] == "ipv4-addr"]
        self.assertEqual(candidate.generalisation_collisions, 1)
        self.assertEqual({item["value"] for item in addresses}, {"10.44.8.0/24"})
        self.assertEqual(len({item["id"] for item in addresses}), 2)
        check_release(candidate)

    def test_c3_scope_separation_case_normalisation_and_blocking_gate(self):
        candidate = self.build("C3")
        self.assertEqual(candidate.raw, self.build("C3").raw)
        self.assertEqual(candidate.raw, self.build("C3", scope=" D01 ").raw)
        addresses = [item["value"] for item in json.loads(candidate.raw)["objects"] if item["type"] == "ipv4-addr"]
        self.assertTrue(all(any(IPv4Address(value) in net for net in DEMO_NETWORKS) for value in addresses))
        host = next(row.candidate for row in candidate.changes if row.path == "value" and row.original == "ws01.ops.test")
        self.assertEqual(sum(host in row.candidate for row in candidate.changes if row.path == "description"), 2)
        for other in (self.build("C3", scope="another"), self.build("C3", recipient="another")):
            self.assertNotIn(host.encode(), other.raw)
        self.rejected("LINKAGE_NOT_AUTHORISED", check_release, candidate)
        check_release(candidate, "correlation")
        self.rejected("KEY_REQUIRED", generate, self.source, Settings("C3"))

    def test_c3_collision_fails_closed(self):
        with patch("cti_workbench.engine.hmac.digest", return_value=bytes(32)):
            self.rejected("TOKEN_COLLISION", self.build, "C3")

    def test_reject_changed_marking_wrong_reference_type_and_invalid_address(self):
        bundle = json.loads(self.source.raw)
        bundle["objects"][-1]["definition"]["tlp"] = "green"
        self.rejected("UNSUPPORTED_MARKING", Source.load, json.dumps(bundle).encode())
        bundle = json.loads(self.source.raw)
        relationship = next(item for item in bundle["objects"] if item["type"] == "relationship")
        relationship["target_ref"] = relationship["source_ref"]
        self.rejected("REFERENCE_TYPE", Source.load, json.dumps(bundle).encode())
        bundle = json.loads(self.source.raw)
        address = next(item for item in bundle["objects"] if item["type"] == "ipv4-addr")
        address["value"] = "h-0102030405060708090a.token.example"
        self.rejected("INVALID_IPV4", Source.load, json.dumps(bundle).encode())

    def test_embedded_original_identifier_blocks_analyst_release(self):
        bundle = json.loads(self.source.raw)
        bundle["objects"][0]["description"] += " Source record " + bundle["objects"][1]["id"]
        candidate = generate(Source.load(json.dumps(bundle).encode()), Settings())
        self.rejected("SOURCE_ID_RETAINED", check_release, candidate)
