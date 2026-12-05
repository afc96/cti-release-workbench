"""Prespecified recipient predictions using visible records and prior links."""

import re
from collections import defaultdict
from itertools import combinations
from pathlib import Path

from .engine import Rejected, digest
from .pilot import candidate_bundle, complete_run, read_json_file, write_json

MATCHER = "visible-equality-v1"
HOST = re.compile(r"(?<![\w.@-])(?:[a-z0-9-]+\.ops\.test|internal-host\.generalised\.example|h-[0-9a-f]{20}\.token\.example)(?![\w-]|\.[\w-])", re.I)
IP = re.compile(r"(?<![\w.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:/[0-9]{1,2})?(?![\w/]|\.[0-9])")
DOMAIN_PATTERN = re.compile(r"\[domain-name:value\s*=\s*'([^']+)'\]")
SCENARIO_CUES = {
    "lure message": "phishing",
    "password spray": "credential abuse",
    "implant callback": "malware activity",
    "relay cluster": "malicious infrastructure",
}


def pair_set(values):
    return {tuple(sorted(pair)) for pair in values}


def cues(item):
    text = " ".join(item.get(key, "") for key in ("name", "description")).lower()
    matched = [label for cue, label in SCENARIO_CUES.items() if cue in text]
    return matched[0] if len(matched) == 1 else None


def view(bundle, positions, available):
    indexed = dict(zip(positions, bundle["objects"], strict=True))
    indexed = {number: indexed[number] for number in available}
    by_id = {item["id"]: (index, item) for index, item in indexed.items()}
    edges = set()
    observations = defaultdict(list)
    for item in indexed.values():
        if item["type"] != "relationship" or item.get("relationship_type") != "based-on":
            continue
        left, right = by_id.get(item.get("source_ref")), by_id.get(item.get("target_ref"))
        if left and right:
            edges.add((left[0], right[0]))
            observations[left[0]].append(right[1]["id"])
    result = {}
    for number, item in indexed.items():
        features = defaultdict(set)
        pending = [(item, "record")]
        pending.extend((by_id[ref][1], "related observation") for ref in observations[number])
        seen = set()
        while pending:
            visible, path = pending.pop()
            if visible["id"] in seen:
                continue
            seen.add(visible["id"])
            if path != "record":
                features["reference", visible["id"]].add(path)
            for prop in ("description", "value"):
                text = visible.get(prop, "").lower()
                for field, pattern in (("host", HOST), ("ip", IP)):
                    for hit in pattern.finditer(text):
                        features[field, hit.group()].add(f"{path}.{prop}")
            for prop in ("object_refs", "resolves_to_refs"):
                pending.extend((by_id[ref][1], prop) for ref in visible.get(prop, []) if ref in by_id)
        match = DOMAIN_PATTERN.fullmatch(item.get("pattern", ""))
        result[number] = {"features": features, "blocking": match[1] if match else None, "scenario": cues(item)}
    return result, sorted(edges)


def task_outputs(records, edges):
    return {
        "blocking": {str(index): row["blocking"] for index, row in records.items() if row["blocking"] is not None},
        "scenario": {str(index): row["scenario"] for index, row in records.items() if row["scenario"] is not None},
        "relationships": edges,
    }


def predict_case(bundle, positions, delivered, rule):
    before, pre_edges = view(bundle, positions, positions)
    after, post_edges = view(bundle, positions, delivered)
    pairs = []
    for purpose, background in sorted(rule["prior_links"].items()):
        known = pair_set(background)
        for first, second in combinations(sorted(rule["members"]), 2):
            both = first in after and second in after
            prior = (first, second) in known
            supports, hidden_supports = set(), set()
            candidate_link = first in before and second in before and bool(
                before[first]["features"].keys() & before[second]["features"].keys()
            )
            if both:
                for feature in after[first]["features"].keys() & after[second]["features"].keys():
                    evidence = {f"{feature[0]}:{path}" for path in after[first]["features"][feature] | after[second]["features"][feature]}
                    supports.update(evidence)
                    if feature[0] != rule["target"]:
                        hidden_supports.update(evidence)
            pairs.append({
                "purpose": purpose, "pair": (first, second), "availability": [first in after, second in after],
                "background": prior, "candidate": prior or candidate_link, "release": prior or bool(supports),
                "target_hidden": prior or bool(hidden_supports),
                "supports": sorted(supports), "hidden_supports": sorted(hidden_supports),
            })
    return {"pairs": pairs, "candidate_tasks": task_outputs(before, pre_edges),
            "delivered_tasks": task_outputs(after, post_edges)}


def validate_configuration(config, manifest):
    groups = {row["id"]: row["objects"] for row in manifest["groups"]}
    if (not isinstance(config, dict) or config.get("matcher") != MATCHER
        or not isinstance(config.get("groups"), dict) or config["groups"].keys() != groups.keys()):
        raise Rejected("MATCH_CONFIGURATION", "Use the matching development recipient configuration.")
    for group, rule in config["groups"].items():
        if not isinstance(rule, dict) or not isinstance(rule.get("members"), list) or not isinstance(rule.get("prior_links"), dict):
            raise Rejected("MATCH_CONFIGURATION", "Declare case members and prior links for this group.")
        members = rule["members"]
        if (sorted(set(members)) != members or any(type(member) is not int or not 1 <= member <= groups[group] for member in members)
            or rule["target"] not in {"host", "ip"} or set(rule["prior_links"]) != {"blocking", "correlation"}
            or any(len(pair) != 2 or len(set(pair)) != 2 or not set(pair) <= set(members)
                   for pairs in rule["prior_links"].values() for pair in pairs)):
            raise Rejected("MATCH_CONFIGURATION", "Declare ordered members, an ablation target and valid prior links for both purposes.")


def predict(run: Path, configuration: Path, destination: Path):
    started, cases, _ = complete_run(run)
    config, config_digest = read_json_file(configuration)
    if started.get("freeze") and config_digest != started["freeze"]["configuration_sha256"]:
        raise Rejected("PREDICTION_REVISION", "Use the recipient configuration recorded in the freeze.")
    validate_configuration(config, started["manifest"])
    rows = []
    for case in cases:
        bundle = candidate_bundle(run, case)
        rule = config["groups"][case["group"]]
        row = predict_case(bundle, case["candidate_positions"], case["delivered_positions"], rule)
        if started.get("freeze"):
            row["target_field"] = rule["target"]
        rows.append({"group": case["group"], "condition": case["condition"], **row})
    write_json(destination, {
        "matcher": MATCHER, "manifest_digest": started["manifest_digest"],
        "cases_digest": digest((run / "cases.json").read_bytes()),
        "configuration_digest": config_digest, "predictions": rows,
    })
    return {"cases": len(rows), "pair_predictions": sum(len(row["pairs"]) for row in rows)}
