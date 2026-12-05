"""Check the researcher's held-out inputs before running the frozen evaluation."""

import re
from collections import Counter
from pathlib import Path

from .engine import POLICY, RULE, Rejected, digest, serialise
from .pilot import FAMILIES, load_groups, load_json, manifest_inputs, read_json_file, run_experiment
from .recipient import MATCHER, validate_configuration

TIMING_PLAN = "object-scan-edit-and-bundle-end-to-end-v1"
DIGEST = re.compile(r"[0-9a-f]{64}")


def software_revision():
    folder = Path(__file__).resolve().parent
    paths = sorted(folder.glob("*.py")) + [folder.parents[1] / "requirements.lock"]
    return digest(serialise({path.name: digest(path.read_bytes()) for path in paths}).encode())


def review_inputs(manifest_path, configuration):
    manifest, manifest_digest = manifest_inputs(manifest_path, "heldout", with_digest=True)
    config, config_digest = read_json_file(configuration)
    validate_configuration(config, manifest)
    groups = load_groups(manifest_path, manifest)
    development = Path(__file__).resolve().parents[2] / "fixtures" / "development" / "manifest.json"
    dev_manifest = manifest_inputs(development)
    dev_groups = load_groups(development, dev_manifest)
    dev_ids = {group["id"] for group, _ in dev_groups}
    dev_templates = {group["template"] for group, _ in dev_groups}
    dev_digests = {group["sha256"] for group, _ in dev_groups}
    dev_objects = {item["id"] for _, source in dev_groups for item in source.bundle["objects"]}
    counts, origins = Counter(), Counter()
    used_ids, used_digests, used_templates = set(), set(), set()
    for group, source in groups:
        ids = {item["id"] for item in source.bundle["objects"] if item["type"] != "marking-definition"}
        if (group["id"] in dev_ids or group.get("template") in dev_templates or group["sha256"] in dev_digests
            or ids & dev_objects):
            raise Rejected("SPLIT_OVERLAP", "A held-out group overlaps the development split.")
        if ids & used_ids or group["sha256"] in used_digests or group.get("template") in used_templates:
            raise Rejected("GROUP_OVERLAP", "Place related or repeated source objects in one held-out group.")
        used_ids.update(ids)
        used_digests.add(group["sha256"])
        origin = group.get("origin", {})
        kind = origin.get("kind")
        fields = ("source", "retrieved", "reuse_terms", "retained_structure", "changes")
        if kind not in {"synthetic", "public-adapted"} or not group.get("template") or not origin.get("description"):
            raise Rejected("CORPUS_PROVENANCE", "Record the template and origin for each held-out group.")
        if kind == "public-adapted" and any(not origin.get(field) for field in fields):
            raise Rejected("CORPUS_PROVENANCE", "Record retrieval, reuse and adaptation details for each public source.")
        used_templates.add(group["template"])
        origins[kind] += 1
        counts[group["family"]] += len(ids)
    if set(counts) != FAMILIES or any(counts[name] < 20 for name in FAMILIES):
        raise Rejected("HELDOUT_COUNTS", "Supply at least twenty held-out source objects in each of the four scenario families.")
    return manifest, groups, {
        "manifest_sha256": manifest_digest, "configuration_sha256": config_digest,
        "software_sha256": software_revision(), "policy": POLICY, "detector": RULE, "matcher": MATCHER,
        "timing_plan": TIMING_PLAN, "repetitions": 10, "groups": len(groups),
        "counted_objects_by_family": dict(counts), "group_origins": dict(origins),
    }


def verify_freeze(freeze, review):
    binding = ("manifest_sha256", "configuration_sha256", "software_sha256", "policy",
               "detector", "matcher", "timing_plan", "repetitions")
    if not isinstance(freeze, dict) or any(freeze.get(name) != review[name] for name in binding):
        raise Rejected("FREEZE_MISMATCH", "The freeze differs from the current inputs, software or measurement revisions.")
    required = ("protocol_revision", "analysis_revision", "approved_by", "recipient", "evidence_sufficiency")
    if (not all(isinstance(freeze.get(name), str) and freeze[name].strip() for name in required)
        or not isinstance(freeze.get("answers_sha256"), str) or not DIGEST.fullmatch(freeze["answers_sha256"])
        or type(freeze.get("seed")) is not int):
        raise Rejected("FREEZE_INCOMPLETE", "Record the protocol, analyst decisions, seed and held-out answer checksum.")
    if not review["group_origins"].get("public-adapted") and not str(freeze.get("coverage_note", "")).strip():
        raise Rejected("COVERAGE_NOTE", "Record the coverage limit when independently authored public structures are unavailable.")


def heldout(manifest_path, configuration, freeze_path, destination, key):
    manifest, groups, review = review_inputs(manifest_path, configuration)
    freeze = load_json(freeze_path)
    verify_freeze(freeze, review)
    return run_experiment(manifest_path, manifest, groups, destination, key, freeze["seed"], 10,
                          object_timing=True, freeze=freeze)
