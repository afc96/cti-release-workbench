"""Run the four development conditions without access to expected answers."""

import json
import platform
from collections import Counter
from pathlib import Path
from random import Random
from time import perf_counter_ns

from .engine import CONDITIONS, POLICY, RULE, Rejected, Settings, Source, detect, digest, prepare, read_local, serialise, validate_candidate
from .storage import save_candidate

TIMING_UNIT = "whole bundle with validation and reference context"
OBJECT_TIMING_UNIT = "per-object detector and field edit work within a bundle"
FAMILIES = {"phishing", "credential abuse", "malware activity", "malicious infrastructure"}


def read_json_file(path: Path):
    try:
        data = path.read_bytes()
        return json.loads(data), digest(data)
    except (OSError, ValueError, RecursionError):
        raise Rejected("INVALID_RESEARCH_INPUT", "Use a readable JSON research input.") from None


def load_json(path: Path):
    return read_json_file(path)[0]


def write_json(path: Path, value):
    save_candidate(path, (json.dumps(value, sort_keys=True, indent=2) + "\n").encode())


def start_dir(directory: Path):
    try:
        directory.mkdir(mode=0o700)
    except OSError:
        raise Rejected("OUTPUT_DIRECTORY", "Choose a fresh private output directory under a writable parent.") from None


def manifest_inputs(path, split="development", *, with_digest=False):
    manifest, sha256 = read_json_file(path)
    if not isinstance(manifest, dict) or manifest.get("split") != split:
        raise Rejected("SPLIT_REQUIRED", f"Supply a {split} manifest for this command.")
    groups = manifest.get("groups")
    if not isinstance(groups, list) or not groups or any(not isinstance(group, dict) for group in groups):
        raise Rejected("MANIFEST_GROUPS", "Declare one or more corpus groups.")
    ids = [group.get("id") for group in groups]
    if any(not isinstance(name, str) or not name.isascii() or not name.isalnum() for name in ids) or len(set(ids)) != len(ids):
        raise Rejected("GROUP_ID", "The manifest requires distinct alphanumeric group IDs.")
    if any(group.get("family") not in tuple(FAMILIES) or type(group.get("objects")) is not int for group in groups):
        raise Rejected("MANIFEST_GROUPS", "Each group requires its scenario family and object count.")
    return (manifest, sha256) if with_digest else manifest


def read_source(manifest_path, group):
    name = group.get("source")
    if not isinstance(name, str) or Path(name).name != name or not name.endswith(".json"):
        raise Rejected("SOURCE_PATH", "Manifest sources must be JSON files next to the manifest.")
    raw = read_local(manifest_path.parent / name)
    if digest(raw) != group.get("sha256"):
        raise Rejected("SOURCE_DIGEST", "A source file differs from the development manifest.")
    return raw


def timed_candidate(raw, settings, *, object_times=None):
    start = perf_counter_ns()
    stages = {"intake_ns": None, "transform_ns": None, "validation_ns": None}
    stage = "intake"
    candidate = None
    try:
        source = Source.load(raw)
        now = perf_counter_ns()
        stages["intake_ns"] = now - start
        stage = "transform"
        candidate = prepare(source, settings, object_times=object_times)
        transformed = perf_counter_ns()
        stages["transform_ns"] = transformed - now
        stage = "validation"
        validate_candidate(candidate)
        end = perf_counter_ns()
        stages["validation_ns"] = end - transformed
        return candidate, None, {**stages, "end_to_end_ns": end - start, "failure_ns": None, "failed_stage": None}
    except Rejected as exc:
        return candidate, exc.code, {
            **stages, "end_to_end_ns": None, "failure_ns": perf_counter_ns() - start, "failed_stage": stage,
        }


def load_groups(manifest_path, manifest):
    groups = []
    for group in manifest["groups"]:
        source = Source.load(read_source(manifest_path, group))
        if len(source.bundle["objects"]) != group["objects"]:
            raise Rejected("MANIFEST_COUNT", "A source bundle differs from its declared object count.")
        groups.append((group, source))
    return groups


def pilot(manifest_path, directory, key, seed, repetitions, *, object_timing=False):
    if not 1 <= repetitions <= 20 or len(key) != 32:
        raise Rejected("PILOT_SETTINGS", "Use a 32-byte token key and 1 to 20 timing repetitions.")
    manifest = manifest_inputs(manifest_path)
    groups = load_groups(manifest_path, manifest)
    counts = Counter(group["family"] for group, source in groups for _ in source.bundle["objects"])
    if counts != Counter({name: 10 for name in FAMILIES}):
        raise Rejected("DEVELOPMENT_COUNTS", "The pilot requires ten source objects in each of the four scenario families.")
    return run_experiment(manifest_path, manifest, groups, directory, key, seed, repetitions,
                          object_timing=object_timing)


def run_experiment(manifest_path, manifest, groups, directory, key, seed, repetitions, *,
                   object_timing=False, freeze=None):
    start_dir(directory)
    write_json(directory / "started.json", {
        "manifest": manifest, "manifest_digest": freeze["manifest_sha256"] if freeze else digest(manifest_path.read_bytes()), "seed": seed,
        "repetitions": repetitions, "warmups_per_group_condition": 1, "timing_unit": TIMING_UNIT,
        "python": platform.python_version(), "platform": platform.platform(), "machine": platform.machine(),
        "policy": POLICY, "detector": RULE, "clock": "perf_counter_ns",
        "runner": "frozen-holdout-v1" if freeze else "development-pilot-v1",
        "object_timing_unit": OBJECT_TIMING_UNIT if object_timing else None, "freeze": freeze,
        "requirements_digest": digest((Path(__file__).resolve().parents[2] / "requirements.lock").read_bytes()),
    })
    rng = Random(seed)
    cases, trials, timings, object_rows = [], [], [], []
    for group, source in groups:
        group_id = group["id"]
        recipient = freeze["recipient"] if freeze else "Development recipient"
        settings = {condition: Settings(condition, recipient, group_id, key) for condition in CONDITIONS}
        detections = [{"record": hit.index, "path": hit.path, "class": hit.kind, "start": hit.start, "end": hit.end}
                      for hit in detect(source.bundle)]
        for condition in CONDITIONS:
            timed_candidate(source.raw, settings[condition], object_times={} if object_timing else None)
        signatures = {}
        for repetition in range(1, repetitions + 1):
            order = rng.sample(CONDITIONS, len(CONDITIONS))
            for position, condition in enumerate(order, 1):
                object_times = {} if object_timing else None
                candidate, failure, timing = timed_candidate(source.raw, settings[condition], object_times=object_times)
                timings.append({"group": group_id, "condition": condition, "repetition": repetition,
                                "order": position, **timing})
                if object_times is not None:
                    for index in range(1, len(source.bundle["objects"]) + 1):
                        measured = object_times.get(index)
                        status = "measured" if measured is not None else (
                            "baseline_bypass" if condition == "C0" and failure is None else "stage_unavailable"
                        )
                        object_rows.append({
                            "group": group_id, "condition": condition, "repetition": repetition,
                            "record": index, "scan_edit_ns": measured, "status": status, "bundle_failure": failure,
                        })
                positions = list(candidate.source_positions) if candidate else []
                signature = (digest(candidate.raw) if candidate else None, positions, failure)
                if repetition > 1:
                    if signatures[condition] != signature:
                        raise Rejected("NONDETERMINISTIC_RUN", "Candidate outcome changed between timing repetitions.")
                    continue
                signatures[condition] = signature
                name = f"{group_id}-{condition}.json" if candidate else None
                if candidate:
                    save_candidate(directory / name, candidate.raw)
                cases.append({"group": group_id, "condition": condition, "candidate": name,
                              "digest": signature[0], "candidate_positions": positions, "failure": failure,
                              "delivered_positions": [] if failure else positions, "detections": detections})
                delivered = set(positions) if not failure else set()
                for index, item in enumerate(source.bundle["objects"], 1):
                    trials.append({
                        "group": group_id, "condition": condition, "record": index, "type": item["type"],
                        "delivered": index in delivered, "conformant": index in delivered,
                        "failure": failure or (None if index in delivered else "TARGET_REMOVED"),
                    })
    for name, value in (("cases", cases), ("trials", trials), ("timings", timings)):
        write_json(directory / f"{name}.json", sorted(value, key=serialise) if name != "timings" else value)
    result = {"groups": len(groups), "objects": sum(len(source.bundle["objects"]) for _, source in groups),
              "trials": len(trials), "timings": len(timings)}
    if object_timing:
        write_json(directory / "object-timings.json", object_rows)
        result["object_timing_slots"] = len(object_rows)
    write_json(directory / "complete.json", result)
    return result


def complete_run(path: Path):
    if not (path / "complete.json").is_file():
        raise Rejected("INCOMPLETE_RUN", "Complete the development run before predicting or scoring.")
    return load_json(path / "started.json"), load_json(path / "cases.json"), load_json(path / "trials.json")


def candidate_bundle(run: Path, case):
    if case["candidate"] is None:
        return {"objects": []}
    name = f"{case['group']}-{case['condition']}.json"
    if case["candidate"] != name:
        raise Rejected("CANDIDATE_PATH", "Use the local candidates recorded by the runner.")
    raw = read_local(run / name)
    if digest(raw) != case["digest"]:
        raise Rejected("CANDIDATE_DIGEST", "A candidate file differs from the completed run.")
    return json.loads(raw)
