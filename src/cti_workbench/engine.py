"""Shared intake, candidate generation and offline release checks."""

import hashlib
import hmac
import json
import re
from collections import Counter, defaultdict
from copy import deepcopy
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from time import perf_counter_ns
from unicodedata import normalize
from uuid import UUID, uuid5

from .profile import ARRAYS, DEMO_NETWORKS, DOMAIN, HOSTNAME, REFERENCE_TYPES, Rejected, is_private, validate

MAX_BYTES = 256 * 1024
POLICY = "synthetic-release-v2"
RULE = "synthetic-field-inventory-v2"
CONDITIONS = ("C0", "C1", "C2", "C3")
DEFAULT_RECIPIENT = "Partner SOC (external)"
DEFAULT_SCOPE = "D01"
DEVELOPMENT_TIME = "2026-12-01T00:00:00.000Z"
CANDIDATE_NAMESPACE = UUID("d9207df4-9248-470a-8ab2-2d89ebed2a9d")
TEXT = re.compile(
    rf"(?<![\w.@-])(?:(?P<email>[a-z0-9._+-]+@ops\.test)|"
    rf"(?P<host>{HOSTNAME})|(?P<ip>(?:[0-9]{{1,3}}\.){{3}}[0-9]{{1,3}}(?:/[0-9]{{1,2}})?))"
    r"(?![\w/-]|\.[\w-])", re.I | re.ASCII,
)
KIND = {"email": "Private email", "host": "Internal host", "ip": "Internal IPv4"}
TYPED_FIELDS = {"domain-name": "host", "ipv4-addr": "ip"}
PUBLISHED_TOKEN = re.compile(r"(?<![\w.-])(?:[he]-[0-9a-f]{20}\.token\.example|(?:[0-9]{1,3}\.){3}[0-9]{1,3})(?![\w-]|\.[\w-])", re.I | re.ASCII)


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Rejected("DUPLICATE_KEY", "The JSON contains a duplicate property.")
        result[key] = value
    return result


def invalid_constant(_value):
    raise Rejected("MALFORMED_JSON", "Use standard JSON values.")


def parse(data: bytes):
    if len(data) > MAX_BYTES:
        raise Rejected("TOO_LARGE", "Choose a JSON file of 256 KiB or less.")
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=unique_keys, parse_constant=invalid_constant)
    except UnicodeDecodeError:
        raise Rejected("INVALID_ENCODING", "Save the file as UTF-8 JSON.") from None
    except json.JSONDecodeError as exc:
        raise Rejected("MALFORMED_JSON", f"Check JSON syntax at line {exc.lineno}, column {exc.colno}.") from None
    except (RecursionError, ValueError):
        raise Rejected("MALFORMED_JSON", "The JSON contains excessive nesting or an unsupported number.") from None
    pending = [(value, 0)]
    while pending:
        item, depth = pending.pop()
        if depth > 12:
            raise Rejected("TOO_DEEP", "Reduce nested JSON to at most 12 levels.")
        if isinstance(item, str) and any(0xD800 <= ord(char) <= 0xDFFF for char in item):
            raise Rejected("INVALID_ENCODING", "Remove invalid Unicode code points.")
        children = item.values() if isinstance(item, dict) else item if isinstance(item, list) else ()
        pending.extend((child, depth + 1) for child in children)
    return value


def read_local(path: Path) -> bytes:
    try:
        if not path.is_file():
            raise OSError
        with path.open("rb") as stream:
            return stream.read(MAX_BYTES + 1)
    except OSError:
        raise Rejected("READ_FAILED", "Choose a readable regular file.") from None


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def serialise(value) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def scope_label(value: str) -> str:
    return normalize("NFC", value.strip())


def canonical(kind: str, value: str) -> str | None:
    if kind != "ip":
        return value.lower()
    try:
        if value.endswith("/32"):
            value = value[:-3]
        address = IPv4Address(value)
        return str(address) if is_private(address) else None
    except ValueError:
        return None


@dataclass(frozen=True)
class Finding:
    index: int
    path: str
    kind: str
    canonical: str
    start: int = 0
    end: int = 0


def detect_record(index, item):
    for hit in TEXT.finditer(item.get("description", "")):
        value = canonical(hit.lastgroup, hit.group())
        if value is not None:
            yield Finding(index, "description", hit.lastgroup, value, hit.start(), hit.end())
    kind = TYPED_FIELDS.get(item["type"])
    if kind is None:
        return
    value = item["value"]
    hit = TEXT.fullmatch(value)
    if hit and hit.lastgroup == kind and (normal := canonical(kind, value)) is not None:
        yield Finding(index, "value", kind, normal)


def detect(bundle):
    for index, item in enumerate(bundle["objects"], 1):
        yield from detect_record(index, item)


@dataclass(frozen=True)
class Source:
    raw: bytes
    bundle: dict

    @classmethod
    def load(cls, raw: bytes):
        bundle = parse(raw)
        validate(bundle)
        return cls(raw, bundle)

    def summary(self):
        return dict(Counter(item["type"] for item in self.bundle["objects"]))

    def inventory(self):
        counts = Counter((hit.index, hit.path, hit.kind, hit.canonical) for hit in detect(self.bundle))
        rows = [dict(record=index, path=path, kind=KIND[kind], count=count, value=None)
                for (index, path, kind, _), count in counts.items()]
        for index, item in enumerate(self.bundle["objects"], 1):
            if item["type"] == "indicator":
                rows.append(dict(record=index, path="pattern", kind="External indicator", count=1,
                                 value=DOMAIN.fullmatch(item["pattern"]).group(1)))
        return rows


@dataclass(frozen=True)
class Settings:
    condition: str = "C1"
    recipient: str = DEFAULT_RECIPIENT
    scope: str = DEFAULT_SCOPE
    key: bytes = field(default=b"", repr=False)


@dataclass(frozen=True)
class Change:
    record: int
    path: str
    original: str
    candidate: str


@dataclass(frozen=True)
class Candidate:
    raw: bytes
    condition: str
    changes: tuple[Change, ...] = ()
    repeated_tokens: int = 0
    generalisation_collisions: int = 0
    source_id_retained: bool = False
    source_positions: tuple[int, ...] = ()


def string_values(bundle):
    for item in bundle["objects"]:
        for value in item.values():
            values = value if isinstance(value, list) else [value]
            yield from (part for part in values if isinstance(part, str))


def replacement(hit: Finding, settings: Settings) -> str | None:
    if settings.condition == "C1":
        return None if hit.path == "value" else "[redacted]"
    if settings.condition == "C2":
        if hit.kind == "ip":
            return str(IPv4Network(f"{hit.canonical}/24", strict=False))
        if hit.kind == "host":
            return "internal-host.generalised.example"
        return "[internal email]"
    payload = serialise([POLICY, settings.recipient, settings.scope, hit.kind, hit.canonical]).encode()
    token = hmac.digest(settings.key, payload, "sha256")
    if hit.kind == "ip":
        slot = int.from_bytes(token[:8], "big") % (len(DEMO_NETWORKS) * 254)
        net, offset = divmod(slot, 254)
        return str(DEMO_NETWORKS[net].network_address + offset + 1)
    prefix = "h" if hit.kind == "host" else "e"
    return f"{prefix}-{token[:10].hex()}.token.example"


def rewrite_graph(bundle, removed, settings):
    retained = [item for item in bundle["objects"] if item["id"] not in removed]
    for item in retained:
        for path in ("object_refs", "resolves_to_refs"):
            if path not in item:
                continue
            item[path] = [ref for ref in item[path] if ref not in removed]
            if item[path]:
                continue
            if path == "object_refs":
                raise Rejected("REQUIRED_REFERENCE", "Removing the sensitive observable would leave an observation empty.")
            del item[path]
        if item["type"] in {"indicator", "observed-data", "relationship"}:
            item["created"] = item["modified"] = DEVELOPMENT_TIME
    # Use positions for the graph fingerprint, keeping source identities outside generated IDs.
    positions = {item["id"]: index for index, item in enumerate(retained, 1)}
    projected = [
        {path: ([positions[ref] for ref in value] if path in ARRAYS else positions[value])
         if path in REFERENCE_TYPES else value for path, value in item.items() if path != "id"}
        for item in retained
    ]
    identity = serialise([POLICY, settings.condition, settings.recipient, settings.scope, projected])
    namespace = uuid5(CANDIDATE_NAMESPACE, identity)
    ids = {item["id"]: f"{item['type']}--{uuid5(namespace, str(index))}"
           for index, item in enumerate(retained, 1) if item["type"] != "marking-definition"}
    if any(old == new for old, new in ids.items()):
        raise Rejected("REISSUE_COLLISION", "The bundle already uses these release identities. Choose a new release scope.")
    for item in retained:
        if item["id"] in ids:
            item["id"] = ids[item["id"]]
        for path in item.keys() & REFERENCE_TYPES.keys():
            if path in ARRAYS:
                item[path] = [ids.get(ref, ref) for ref in item[path]]
            else:
                item[path] = ids.get(item[path], item[path])
    bundle["objects"] = retained
    bundle["id"] = f"bundle--{uuid5(namespace, 'bundle')}"


def prepare(source: Source, settings: Settings, *, object_times: dict[int, int] | None = None) -> Candidate:
    """Build a candidate before the STIX validation gate."""
    condition = settings.condition
    if condition not in CONDITIONS:
        raise Rejected("UNSUPPORTED_CONDITION", "Choose a release condition from C0 to C3.")
    if condition == "C0":
        return Candidate(source.raw, condition, source_positions=tuple(range(1, len(source.bundle["objects"]) + 1)))
    settings = Settings(condition, scope_label(settings.recipient), scope_label(settings.scope), settings.key)
    if not settings.recipient or not settings.scope:
        raise Rejected("SCOPE_REQUIRED", "Declare a recipient and a release scope.")
    if condition == "C3" and len(settings.key) != 32:
        raise Rejected("KEY_REQUIRED", "C3 replay requires the workbench's 32-byte scope key.")
    bundle = deepcopy(source.bundle)
    removed, changes = set(), []
    original_by_substitute = defaultdict(set)
    token_sites = defaultdict(set)
    observers = defaultdict(set)
    for index, item in enumerate(bundle["objects"], 1):
        for ref in item.get("object_refs", []):
            observers[ref].add(index)
    for item in bundle["objects"]:
        for ref in item.get("resolves_to_refs", []):
            observers[ref].update(observers[item["id"]])
    for index, item in enumerate(bundle["objects"], 1):
        start = perf_counter_ns() if object_times is not None else None
        fields = defaultdict(list)
        for hit in detect_record(index, item):
            fields[hit.path].append((hit, replacement(hit, settings)))
        for path, edits in fields.items():
            before = item[path]
            if path == "value":
                after = edits[0][1]
                if after is None:
                    removed.add(item["id"])
                else:
                    item[path] = after
            else:
                after = before
                for hit, value in reversed(edits):
                    after = after[:hit.start] + value + after[hit.end:]
                item[path] = after
            changes.append(Change(index, path, before, after if after is not None else "[observable removed]"))
            for hit, value in edits:
                if value is None:
                    continue
                original_by_substitute[hit.kind, value].add(hit.canonical)
                sites = observers[item["id"]] if path == "value" else set()
                token_sites[hit.kind, value].update(sites or {index})
        if object_times is not None:
            object_times[index] = perf_counter_ns() - start
    collisions = sum(len(originals) > 1 for originals in original_by_substitute.values())
    if condition == "C3":
        occupied = {match.group().lower() for text in string_values(source.bundle) for match in PUBLISHED_TOKEN.finditer(text)}
        if collisions or any(value in occupied for _, value in original_by_substitute):
            raise Rejected("TOKEN_COLLISION", "A scoped token collides with a distinct or existing value. Change the release scope.")
    positions = tuple(index for index, item in enumerate(bundle["objects"], 1) if item["id"] not in removed)
    rewrite_graph(bundle, removed, settings)
    raw = (json.dumps(bundle, sort_keys=True, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    if len(raw) > MAX_BYTES:
        raise Rejected("CANDIDATE_TOO_LARGE", "The candidate exceeds the supported size. Use a smaller bundle.")
    original_ids = {item["id"].lower() for item in source.bundle["objects"] if item["type"] != "marking-definition"}
    original_ids.add(source.bundle["id"].lower())
    source_id_retained = any(original in text.lower() for text in string_values(bundle) for original in original_ids)
    return Candidate(raw, condition, tuple(changes),
                     sum(len(sites) > 1 for sites in token_sites.values()) if condition == "C3" else 0,
                     collisions if condition == "C2" else 0, source_id_retained, positions)


def validate_candidate(candidate: Candidate):
    if candidate.condition != "C0":
        Source.load(candidate.raw)


def generate(source: Source, settings: Settings) -> Candidate:
    candidate = prepare(source, settings)
    validate_candidate(candidate)
    return candidate


def check_release(candidate: Candidate, purpose: str = "blocking"):
    if candidate.condition == "C0":
        raise Rejected("BASELINE_PRIVATE", "The unchanged baseline is available for private comparison only.")
    if purpose == "blocking" and candidate.repeated_tokens:
        raise Rejected("LINKAGE_NOT_AUTHORISED", "A repeated scoped token can link records beyond the blocking purpose.")
    if candidate.source_id_retained:
        raise Rejected("SOURCE_ID_RETAINED", "A source identity remains in candidate content outside the reference graph.")
    source = Source.load(candidate.raw)
    for text in string_values(source.bundle):
        if any(canonical(hit.lastgroup, hit.group()) is not None for hit in TEXT.finditer(text)):
            raise Rejected("RESIDUAL_HOST", "A sensitive development value remains in a field this condition cannot change.")


