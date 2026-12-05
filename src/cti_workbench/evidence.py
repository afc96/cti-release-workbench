"""Promote reviewed held-out aggregates and evaluate the selection criteria."""

from pathlib import Path
from random import Random
from statistics import median
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from .engine import POLICY, RULE, Rejected
from .measurement import pair_metrics, rate
from .pilot import read_json_file, write_json

METHOD = "cti-selection-v1"
TIMING_LABEL = "Object detector and field-edit time"
SHA = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
Label = Annotated[str, Field(min_length=1, max_length=160)]
Count = Annotated[int, Field(ge=0)]
Purpose = Literal["blocking", "correlation"]
FieldClass = Literal["host", "ip", "email"]
Condition = Literal["C1", "C2", "C3"]


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class CountRate(Model):
    numerator: Count
    denominator: Count
    rate: float | None

    @model_validator(mode="after")
    def reconcile(self):
        expected = self.numerator / self.denominator if self.denominator else None
        if self.numerator > self.denominator or self.rate != expected:
            raise ValueError("The count and rate must agree.")
        return self


class EvidenceRow(Model):
    condition: Condition
    groups: Count
    direct_groups: Count
    linkage_groups: Count
    timing_groups: Count
    task: CountRate
    task_interval: list[float] | None
    conformance: CountRate
    direct: Count | None
    linkage: CountRate
    false_links: CountRate
    median_ms: Annotated[float, Field(ge=0, allow_inf_nan=False)] | None


class ReviewCell(Model):
    field: FieldClass
    purpose: Purpose
    groups: Annotated[list[Label], Field(min_length=1)]


class Review(Model):
    revision: Label
    reviewer: Label
    minimum_groups: Annotated[int, Field(gt=0)]
    cells: Annotated[list[ReviewCell], Field(min_length=1)]


class EvidenceCell(Model):
    field: FieldClass
    purpose: Purpose
    groups: list[Label]
    rows: list[EvidenceRow]


class Catalogue(Model):
    method: Literal["cti-selection-v1"]
    policy: Label
    detector: Label
    revision: Label
    reviewer: Label
    minimum_groups: Annotated[int, Field(gt=0)]
    score_sha256: SHA
    corpus_sha256: SHA
    protocol_revision: Label
    analysis_revision: Label
    cells: list[EvidenceCell]


def selection(row: EvidenceRow, purpose: Purpose, minimum_groups: int):
    missing, failed = [], []
    if row.groups < minimum_groups:
        missing.append("Too few task groups.")
    if row.direct_groups < minimum_groups or row.timing_groups < minimum_groups:
        missing.append("Too few groups with exposure or timing measurements.")
    if row.direct is None:
        missing.append("Direct identifier exposure is undefined.")
    elif row.direct:
        failed.append("Unchanged direct identifiers observed.")
    if not row.conformance.denominator:
        missing.append("No planned conformance trials.")
    elif row.conformance.numerator < row.conformance.denominator:
        failed.append("Incomplete conformance.")
    if not row.task.denominator:
        missing.append("No eligible task opportunities.")
    elif row.task.numerator * 10 < row.task.denominator * 9:
        failed.append("Task success is below 90%.")
    if row.median_ms is None:
        missing.append("No measured transformation median.")
    elif row.median_ms >= 100:
        failed.append("Median transformation time is 100 ms or higher.")
    if purpose == "blocking":
        if row.linkage_groups < minimum_groups:
            missing.append("Too few groups with eligible unauthorised pairs.")
        if not row.linkage.denominator:
            missing.append("No eligible unauthorised pairs.")
        elif row.linkage.numerator:
            failed.append("Additional unauthorised true links observed.")
    status = "insufficient" if missing else "disqualified" if failed else "qualifies"
    return {**row.model_dump(), "status": status, "reasons": missing + failed,
            "task_margin_pp": row.task.rate * 100 - 90 if row.task.rate is not None else None,
            "timing_margin_ms": 100 - row.median_ms if row.median_ms is not None else None}


def decision(catalogue: Catalogue | None, field: FieldClass, purpose: Purpose):
    if catalogue is None:
        return {"outcome": "pending"}
    cell = next((item for item in catalogue.cells if (item.field, item.purpose) == (field, purpose)), None)
    if cell is None:
        return {"outcome": "insufficient"}
    rows = [selection(row, purpose, catalogue.minimum_groups) for row in cell.rows]
    choices = [row["condition"] for row in rows if row["status"] == "qualifies"]
    outcome = ("several" if len(choices) > 1 else "one" if choices else
               "insufficient" if any(row["status"] == "insufficient" for row in rows) else "zero")
    return {
        "outcome": outcome, "choices": choices, "rows": rows, "groups": cell.groups, "timing_label": TIMING_LABEL,
        "revision": catalogue.revision, "policy": catalogue.policy, "minimum_groups": catalogue.minimum_groups,
        "score_sha256": catalogue.score_sha256, "corpus_sha256": catalogue.corpus_sha256,
        "protocol_revision": catalogue.protocol_revision, "analysis_revision": catalogue.analysis_revision,
    }


def open_catalogue(path: Path):
    raw, _ = read_json_file(path)
    try:
        catalogue = Catalogue.model_validate(raw)
    except ValidationError:
        raise Rejected("EVIDENCE_FORMAT", "Supply a published evidence catalogue.") from None
    if catalogue.policy != POLICY or catalogue.detector != RULE:
        raise Rejected("EVIDENCE_REVISION", "The catalogue targets a different release policy or detector.")
    keys = {(cell.field, cell.purpose) for cell in catalogue.cells}
    if len(keys) != len(catalogue.cells) or any(
        [row.condition for row in cell.rows] != ["C1", "C2", "C3"] for cell in catalogue.cells
    ):
        raise Rejected("EVIDENCE_CELLS", "Supply unique evidence cells with the three active conditions.")
    return catalogue


def task_interval(groups, seed):
    contributing = [items for items in groups if items]
    if len(contributing) < 2:
        return None
    rng = Random(seed)
    results = []
    for _ in range(1000):
        sampled = rng.choices(contributing, k=len(contributing))
        results.append(sum(map(sum, sampled)) / sum(map(len, sampled)))
    results.sort()
    return [results[24], results[974]]


def aggregate(scores, timing, condition, cell, seed):
    cases = [scores[group, condition] for group in cell.groups if (group, condition) in scores]
    tasks = [[row["success"] for row in case["tasks"] if row["task"] == cell.purpose] for case in cases]
    objects = [row for case in cases for row in case["objects"]]
    direct = [row["unchanged_direct_values"] for row in objects if row["eligible_direct_values"]]
    pairs = pair_metrics([row for case in cases for row in case["pairs"] if row["purpose"] == cell.purpose])
    completed = [row for row in timing if row["group"] in cell.groups and row["condition"] == condition
                 and row["completed_scan_edit"]["count"]]
    medians = [row["completed_scan_edit"]["median_ns"] for row in completed]
    return EvidenceRow(
        condition=condition, groups=sum(bool(group) for group in tasks),
        direct_groups=sum(any(row["eligible_direct_values"] for row in case["objects"]) for case in cases),
        linkage_groups=sum(any(row["eligible"] and row["purpose"] == cell.purpose for row in case["pairs"]) for case in cases),
        timing_groups=len({row["group"] for row in completed}),
        task=CountRate(**rate(sum(map(sum, tasks)), sum(map(len, tasks)))), task_interval=task_interval(tasks, seed),
        conformance=CountRate(**rate(sum(row["conformant"] for row in objects), len(objects))),
        direct=sum(direct) if direct else None, linkage=CountRate(**pairs["additional_true_links"]),
        false_links=CountRate(**pairs["additional_false_links"]),
        median_ms=median(medians) / 1_000_000 if medians else None,
    )


def publish(score_path: Path, review_path: Path, destination: Path):
    from .holdout import TIMING_PLAN

    score, score_digest = read_json_file(score_path)
    freeze = score.get("freeze") if isinstance(score, dict) else None
    if not freeze or score.get("split") != "heldout" or freeze.get("timing_plan") != TIMING_PLAN:
        raise Rejected("HELDOUT_EVIDENCE_REQUIRED", "Publish from a scored, frozen held-out run using the agreed timing plan.")
    if freeze.get("policy") != POLICY or freeze.get("detector") != RULE:
        raise Rejected("EVIDENCE_REVISION", "The run used a different policy or detector.")
    try:
        review = Review.model_validate(read_json_file(review_path)[0])
    except ValidationError:
        raise Rejected("EVIDENCE_REVIEW", "Supply the reviewer, revision, minimum groups and field/purpose cells.") from None
    scores = {(case["group"], case["condition"]): case for case in score["scores"]}
    seen, cells = set(), []
    for cell in review.cells:
        key = cell.field, cell.purpose
        if (key in seen or len(set(cell.groups)) != len(cell.groups) or any(
            scores.get((group, condition), {}).get("target_field") != cell.field
            for group in cell.groups for condition in ("C0", "C1", "C2", "C3")
        )):
            raise Rejected("EVIDENCE_SCOPE", "Use distinct cells and scored groups with the matching frozen field.")
        seen.add(key)
        rows = [aggregate(scores, score["object_timing"], condition, cell, freeze["seed"]) for condition in ("C1", "C2", "C3")]
        cells.append(EvidenceCell(field=cell.field, purpose=cell.purpose, groups=cell.groups, rows=rows))
    catalogue = Catalogue(
        method=METHOD, policy=POLICY, detector=RULE, revision=review.revision, reviewer=review.reviewer,
        minimum_groups=review.minimum_groups, score_sha256=score_digest, corpus_sha256=freeze["manifest_sha256"],
        protocol_revision=freeze["protocol_revision"], analysis_revision=freeze["analysis_revision"], cells=cells,
    )
    write_json(destination, catalogue.model_dump())
    return {"revision": catalogue.revision, "reviewed_cells": len(cells), "score_sha256": score_digest}
