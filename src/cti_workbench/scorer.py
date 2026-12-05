"""Independent blocking scorer. Only this module reads the answer key."""

import json
import re
from pathlib import Path

from .engine import Rejected, read_local


def score(candidate: Path, answer: Path) -> dict:
    try:
        bundle = json.loads(read_local(candidate))
        expected = json.loads(read_local(answer))["blocking_domains"]
        if not isinstance(expected, list) or not expected or not all(isinstance(item, str) for item in expected):
            raise ValueError
        actual = set()
        for obj in bundle["objects"]:
            if obj["type"] != "indicator":
                continue
            match = re.fullmatch(r"\[domain-name:value\s*=\s*'([^']+)'\]", obj["pattern"])
            if match:
                actual.add(match[1])
        return {"task": "blocking", "passed": set(expected) == actual, "observed_domains": sorted(actual)}
    except (ValueError, KeyError, TypeError, RecursionError):
        raise Rejected("INVALID_SCORE_INPUT", "Use a research candidate and its separate blocking answer file.") from None
