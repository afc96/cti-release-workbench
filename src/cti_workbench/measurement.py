"""Join frozen predictions to restricted truth and report development measures."""

import math
import re
from collections import Counter, defaultdict
from random import Random
from statistics import median, quantiles

from .engine import CONDITIONS, Rejected, digest
from .pilot import candidate_bundle, complete_run, load_json, read_json_file, write_json
from .recipient import MATCHER, pair_set


def rate(numerator, denominator):
    return {"numerator": numerator, "denominator": denominator,
            "rate": numerator / denominator if denominator else None}


def all_strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for child in value.values():
            yield from all_strings(child)
    elif isinstance(value, list):
        for child in value:
            yield from all_strings(child)


def exposed(value, material):
    pattern = re.compile(rf"(?<![\w.@-]){re.escape(value)}(?![\w/@-]|\.[\w-])", re.I | re.ASCII)
    return any(pattern.search(text) for text in material)


def score_pair(row, truth, permissions):
    pair = tuple(row["pair"])
    same = pair in truth
    permitted = pair in permissions[row["purpose"]]
    available = all(row["availability"])
    new_prediction = available and row["release"] and not row["background"]
    eligible = same and not permitted and not row["background"]
    false_eligible = not same and not row["background"]
    return {**row, "same_entity": same, "permitted": permitted, "eligible": eligible,
            "disclosed": eligible and new_prediction,
            "target_attributed": eligible and new_prediction and not row["target_hidden"],
            "false_eligible": false_eligible, "false_link": false_eligible and new_prediction}


def pair_metrics(rows):
    eligible = [row for row in rows if row["eligible"]]
    delivered = [row for row in eligible if all(row["availability"])]
    disclosures = sum(row["disclosed"] for row in eligible)
    return {
        "additional_true_links": rate(disclosures, len(eligible)),
        "conditional_true_links": rate(disclosures, len(delivered)),
        "eligible_pair_coverage": rate(len(delivered), len(eligible)),
        "target_attributed_links": rate(sum(row["target_attributed"] for row in eligible), len(eligible)),
        "additional_false_links": rate(sum(row["false_link"] for row in rows), sum(row["false_eligible"] for row in rows)),
    }


def score_tasks(prediction, truth, before, delivered):
    tasks = []
    candidate_tasks, delivered_tasks = prediction["candidate_tasks"], prediction["delivered_tasks"]
    for task in ("blocking", "scenario"):
        for member, expected in sorted(truth[task].items()):
            tasks.append({"task": task, "record": int(member), "available": int(member) in delivered,
                          "before_success": candidate_tasks[task].get(member) == expected,
                          "success": delivered_tasks[task].get(member) == expected})
    correlation = [row for row in prediction["pairs"] if row["purpose"] == "correlation"]
    expected_links = pair_set(truth["links"])
    before_links = {tuple(row["pair"]) for row in correlation if row["candidate"]}
    after_links = {tuple(row["pair"]) for row in correlation if row["release"] and all(row["availability"])}
    members = {member for row in correlation for member in row["pair"]}
    if truth["correlation_eligible"]:
        available = bool(members) and members <= delivered
        tasks.append({"task": "correlation", "available": available,
                      "before_success": bool(members) and members <= before and before_links == expected_links,
                      "success": available and after_links == expected_links,
                      "false_links": sorted(after_links - expected_links), "missed_links": sorted(expected_links - after_links),
                      "required_elements": len(expected_links), "retained_elements": len(after_links & expected_links)})
    found_before = pair_set(candidate_tasks["relationships"])
    found_after = pair_set(delivered_tasks["relationships"])
    for edge in map(tuple, truth["relationships"]):
        tasks.append({"task": "relationships", "edge": edge, "available": set(edge) <= delivered,
                      "before_success": edge in found_before, "success": edge in found_after})
    return tasks


def occurrence_key(row):
    return tuple(row[name] for name in ("record", "path", "class", "start", "end"))


def score_case(case, predicted, truth, bundle, trials):
    before, delivered = set(case["candidate_positions"]), set(case["delivered_positions"])
    visible = [item for position, item in zip(case["candidate_positions"], bundle["objects"], strict=True) if position in delivered]
    material = list(all_strings(visible))
    labelled, detected = set(map(occurrence_key, truth["occurrences"])), set(map(occurrence_key, case["detections"]))
    by_object = defaultdict(dict)
    for label in truth["occurrences"]:
        key = label["value"].lower()
        by_object[label["record"]][key] = label["direct"] or by_object[label["record"]].get(key, False)
    object_rows = []
    for trial in trials:
        index = trial["record"]
        values = by_object[index]
        exposed_values = [value for value in values if index in delivered and exposed(value, material)]
        object_rows.append({**trial, "exact_exposure": rate(len(exposed_values), len(values)) if index in delivered else None,
                            "eligible_direct_values": sum(values.values()) if index in delivered else None,
                            "unchanged_direct_values": sum(values[value] for value in exposed_values) if index in delivered else None})
    true_links = pair_set(truth["links"])
    permissions = {purpose: pair_set(pairs) for purpose, pairs in truth["permissions"].items()}
    pairs = [score_pair(row, true_links, permissions) for row in predicted["pairs"]]
    tasks = score_tasks(predicted, truth, before, delivered)
    return {
        "group": case["group"], "condition": case["condition"], "objects": object_rows, "pairs": pairs, "tasks": tasks,
        "detector": {"true_positive": len(labelled & detected), "detected": len(detected), "labelled": len(labelled)},
    }


def summarise_tasks(rows):
    result = {}
    for kind in ("blocking", "correlation", "scenario", "relationships"):
        eligible = [row for row in rows if row["task"] == kind]
        conditional = [row for row in eligible if row["available"]]
        result[kind] = {
            "before_gate": rate(sum(row["before_success"] for row in eligible), len(eligible)),
            "planned": rate(sum(row["success"] for row in eligible), len(eligible)),
            "conditional": rate(sum(row["success"] for row in conditional), len(conditional)),
            "utility_retention": rate(sum(row.get("retained_elements", row["success"]) for row in eligible),
                                      sum(row.get("required_elements", 1) for row in eligible)),
        }
    return result


def distribution(values):
    if not values:
        return {"count": 0, "median_ns": None, "iqr_ns": None, "p95_ns": None}
    ordered = sorted(values)
    quartiles = quantiles(ordered, n=4, method="inclusive") if len(ordered) > 1 else None
    return {"count": len(ordered), "median_ns": median(ordered),
            "iqr_ns": quartiles[2] - quartiles[0] if quartiles else None,
            "p95_ns": ordered[math.ceil(0.95 * len(ordered)) - 1]}


def object_timing_summary(rows):
    grouped = defaultdict(list)
    for row in rows:
        grouped[row["group"], row["record"], row["condition"]].append(row)
    return [
        {"group": group, "record": record, "condition": condition,
         "statuses": dict(Counter(row["status"] for row in samples)),
         "scan_edit": distribution([row["scan_edit_ns"] for row in samples if row["scan_edit_ns"] is not None]),
         "completed_scan_edit": distribution([row["scan_edit_ns"] for row in samples
                                              if row["scan_edit_ns"] is not None and row["bundle_failure"] is None])}
        for (group, record, condition), samples in sorted(grouped.items())
    ]


def contrast(cases, left, right, metric, seed):
    groups = defaultdict(dict)
    for case in cases:
        if case["condition"] in (left, right):
            if metric == "blocking_disclosure":
                value = pair_metrics([row for row in case["pairs"] if row["purpose"] == "blocking"])["additional_true_links"]
            else:
                value = summarise_tasks(case["tasks"])["correlation"]["planned"]
            groups[case["group"]][case["condition"]] = value
    matched = [pair for _, pair in sorted(groups.items()) if left in pair and right in pair
               and pair[left]["denominator"] and pair[right]["denominator"]]
    def difference(sample):
        def pooled(condition):
            return sum(pair[condition]["numerator"] for pair in sample) / sum(pair[condition]["denominator"] for pair in sample)
        return pooled(left) - pooled(right)

    if len(matched) < 2:
        return {"contrast": f"{left} − {right}", "metric": metric, "groups": len(matched),
                "difference": difference(matched) if matched else None, "interval_95": None}
    rng = Random(seed)
    boot = sorted(difference(rng.choices(matched, k=len(matched))) for _ in range(1000))
    return {"contrast": f"{left} − {right}", "metric": metric, "groups": len(matched),
            "difference": difference(matched), "interval_95": [boot[24], boot[974]]}


def statistics(cases, timings, seed):
    stages = ("intake_ns", "transform_ns", "validation_ns", "end_to_end_ns", "failure_ns")
    def timing_summary(rows):
        rows = tuple(rows)
        return {stage: distribution([row[stage] for row in rows if row[stage] is not None]) for stage in stages}

    result = {}
    for condition in CONDITIONS:
        selected = [case for case in cases if case["condition"] == condition]
        objects = [row for case in selected for row in case["objects"]]
        delivered = [row for row in objects if row["delivered"]]
        pairs = [row for case in selected for row in case["pairs"]]
        detector = {k: sum(case["detector"][k] for case in selected) for k in ("true_positive", "detected", "labelled")}
        exposure = [row["exact_exposure"] for row in delivered if row["exact_exposure"]["denominator"]]
        measured = [row for row in timings if row["condition"] == condition]
        result[condition] = {
            "groups": len(selected), "conformance": rate(sum(row["conformant"] for row in objects), len(objects)),
            "delivery": rate(len(delivered), len(objects)),
            "exact_exposure": rate(sum(row["numerator"] for row in exposure), sum(row["denominator"] for row in exposure)),
            "unchanged_direct_values": sum(row["unchanged_direct_values"] for row in delivered),
            "failures": dict(Counter(row["failure"] for row in objects if row["failure"])),
            "detector_precision": rate(detector["true_positive"], detector["detected"]),
            "detector_recall": rate(detector["true_positive"], detector["labelled"]),
            "tasks": summarise_tasks([row for case in selected for row in case["tasks"]]),
            "linkage": {purpose: pair_metrics([row for row in pairs if row["purpose"] == purpose])
                        for purpose in ("blocking", "correlation")},
            "timing": timing_summary(measured),
            "timing_by_group": {case["group"]: timing_summary(row for row in measured if row["group"] == case["group"])
                                for case in selected},
        }
    return {"conditions": result, "contrasts": [
        contrast(cases, "C3", "C1", "blocking_disclosure", seed),
        contrast(cases, "C2", "C3", "correlation_success", seed),
    ]}


def measure(run, prediction_path, answers_path, destination):
    started, cases, trials = complete_run(run)
    predictions = load_json(prediction_path)
    if (predictions.get("matcher") != MATCHER or predictions.get("manifest_digest") != started["manifest_digest"]
        or predictions.get("cases_digest") != digest((run / "cases.json").read_bytes())):
        raise Rejected("PREDICTION_REVISION", "Predictions must match this run and matcher revision.")
    answers, answer_digest = read_json_file(answers_path)
    if started.get("freeze") and (
        answer_digest != started["freeze"]["answers_sha256"]
        or predictions.get("configuration_digest") != started["freeze"]["configuration_sha256"]
    ):
        raise Rejected("ANSWER_REVISION", "Use the answer and recipient revisions recorded in the freeze.")
    if (answers.get("manifest_digest") != started["manifest_digest"]
        or answers.get("configuration_digest") != predictions.get("configuration_digest")):
        raise Rejected("ANSWER_REVISION", "Use the development answer key for this manifest revision.")
    lookup = {(row["group"], row["condition"]): row for row in predictions["predictions"]}
    trial_groups = defaultdict(list)
    for row in trials:
        trial_groups[row["group"], row["condition"]].append(row)
    scored = []
    for case in cases:
        key = case["group"], case["condition"]
        bundle = candidate_bundle(run, case)
        row = score_case(case, lookup[key], answers["groups"][case["group"]], bundle, trial_groups[key])
        if started.get("freeze"):
            row["target_field"] = lookup[key]["target_field"]
        scored.append(row)
    report = statistics(scored, load_json(run / "timings.json"), started["seed"])
    if started.get("object_timing_unit"):
        report["object_timing_unit"] = started["object_timing_unit"]
        report["object_timing"] = object_timing_summary(load_json(run / "object-timings.json"))
    write_json(destination, {
        "split": started["manifest"]["split"], "timing_unit": started["timing_unit"],
        "answer_digest": answer_digest, "prediction_digest": digest(prediction_path.read_bytes()),
        "freeze": started.get("freeze"),
        "scores": scored, **report,
    })
    return {"cases": len(scored), "object_trials": len(trials), "conditions": list(CONDITIONS)}
