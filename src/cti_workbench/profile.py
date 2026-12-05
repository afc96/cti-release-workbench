"""The bounded M2 STIX 2.1 profile and its local reference rules."""

import re
from ipaddress import IPv4Address, IPv4Network

from stix2validator import ValidationOptions, validate_instance


class Rejected(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


MAX_OBJECTS = 100
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
EXAMPLE = rf"(?:{LABEL}\.){{1,3}}example"
HOSTNAME = rf"{LABEL}\.ops\.test"
DOMAIN = re.compile(rf"\[domain-name:value = '({EXAMPLE})'\]")
DOMAIN_VALUE = re.compile(rf"(?:{EXAMPLE}|{HOSTNAME})", re.I | re.ASCII)
WHITE_ID = "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
WHITE = {
    "type": "marking-definition", "spec_version": "2.1", "id": WHITE_ID,
    "created": "2017-01-20T00:00:00.000Z", "definition_type": "tlp",
    "name": "TLP:WHITE", "definition": {"tlp": "white"},
}
ADDRESS_TYPES = {"domain-name", "ipv4-addr"}
TIMED = {"created", "modified"}
PROFILE = {
    "indicator": (TIMED | {"pattern", "pattern_type", "valid_from"},
                  {"name", "description", "indicator_types", "pattern_version", "valid_until"}),
    "observed-data": (TIMED | {"first_observed", "last_observed", "number_observed", "object_refs"}, set()),
    "domain-name": ({"value"}, {"resolves_to_refs"}),
    "ipv4-addr": ({"value"}, set()),
    "relationship": (TIMED | {"relationship_type", "source_ref", "target_ref"}, {"description"}),
}
REFERENCE_TYPES = {
    "object_refs": ADDRESS_TYPES,
    "resolves_to_refs": {"ipv4-addr"},
    "source_ref": {"indicator"},
    "target_ref": {"observed-data"},
    "object_marking_refs": {"marking-definition"},
}
ARRAYS = {"indicator_types", "object_refs", "resolves_to_refs", "object_marking_refs"}
PRIVATE_NETWORKS = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
DEMO_NETWORKS = tuple(map(IPv4Network, ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")))


def is_private(address: IPv4Address) -> bool:
    return any(address in network for network in PRIVATE_NETWORKS)


def check_properties(item, kind):
    if kind == "marking-definition":
        if item != WHITE:
            raise Rejected("UNSUPPORTED_MARKING", "Only the standard in-bundle TLP:WHITE marking is supported.")
        return
    required, optional = PROFILE[kind]
    required = required | {"type", "id", "spec_version"}
    if "created_by_ref" in item:
        raise Rejected("UNRESOLVED_REFERENCE", "The profile does not include creator Identity objects.")
    if "granular_markings" in item:
        raise Rejected("UNSUPPORTED_MARKING", "Granular markings require a supported selector profile.")
    if item.keys() - required - optional - {"object_marking_refs"}:
        raise Rejected("UNSUPPORTED_PROPERTY", "A STIX object uses a property outside the development profile.")
    if required - item.keys():
        raise Rejected("INVALID_STIX", "A STIX object is missing a required property.")
    for key in item.keys() & ARRAYS:
        values = item[key]
        if not isinstance(values, list) or not values or any(not isinstance(value, str) for value in values):
            raise Rejected("INVALID_STIX", "List properties must contain one or more strings.")
        if key != "indicator_types" and len(set(values)) != len(values):
            raise Rejected("DUPLICATE_REFERENCE", "Use a unique list of references per property.")
    if any(not isinstance(item[key], str) for key in item.keys() - ARRAYS - {"number_observed"}):
        raise Rejected("INVALID_STIX", "A STIX object contains a property of the wrong type.")
    if kind == "indicator" and (
        item["pattern_type"] != "stix" or item.get("pattern_version", "2.1") != "2.1" or
        not DOMAIN.fullmatch(item["pattern"])
    ):
        raise Rejected("UNSUPPORTED_PATTERN", "Use one STIX 2.1 domain equality pattern with a fictional .example domain.")
    if kind == "observed-data" and type(item["number_observed"]) is not int:
        raise Rejected("INVALID_STIX", "The observation count must be an integer.")
    if kind == "relationship" and item["relationship_type"] != "based-on":
        raise Rejected("UNSUPPORTED_RELATIONSHIP", "The profile supports Indicator based-on Observed Data relationships.")
    if kind == "domain-name" and not DOMAIN_VALUE.fullmatch(item["value"]):
        raise Rejected("UNSUPPORTED_DOMAIN", "Use a fictional .example domain or an .ops.test host.")
    if kind == "ipv4-addr":
        try:
            value = item["value"]
            if "/" in value:
                network = IPv4Network(value)
                allowed = network.prefixlen == 24 and is_private(network.network_address)
            else:
                address = IPv4Address(value)
                allowed = is_private(address) or any(address in net for net in DEMO_NETWORKS)
        except ValueError:
            raise Rejected("INVALID_IPV4", "An IPv4 observable must contain a valid address or CIDR range.") from None
        if not allowed:
            raise Rejected("UNSUPPORTED_IPV4", "Use an RFC1918 address or /24, or a TEST-NET address.")


def validate(bundle):
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
        raise Rejected("UNSUPPORTED_BUNDLE", "Choose a STIX bundle with an objects array.")
    if bundle.keys() != {"type", "id", "objects"} or not isinstance(bundle["id"], str):
        raise Rejected("UNSUPPORTED_PROFILE", "The bundle must contain type, id and objects.")
    objects = bundle["objects"]
    if not 1 <= len(objects) <= MAX_OBJECTS:
        raise Rejected("OBJECT_LIMIT", "Use a bundle containing 1 to 100 supported STIX objects.")
    types = {}
    for item in objects:
        kind = item.get("type") if isinstance(item, dict) else None
        if not isinstance(kind, str) or kind not in PROFILE.keys() | {"marking-definition"} or item.get("spec_version") != "2.1":
            raise Rejected("UNSUPPORTED_PROFILE", "An object type or version falls outside the STIX 2.1 development profile.")
        check_properties(item, kind)
        if item["id"] in types:
            raise Rejected("DUPLICATE_ID", "Use one version of each object in this profile.")
        types[item["id"]] = kind
    for item in objects:
        for path in item.keys() & REFERENCE_TYPES.keys():
            values = item[path] if path in ARRAYS else [item[path]]
            for ref in values:
                if ref not in types:
                    raise Rejected("UNRESOLVED_REFERENCE", "Every reference must resolve within the bundle.")
                if types[ref] not in REFERENCE_TYPES[path]:
                    raise Rejected("REFERENCE_TYPE", "A reference points to a type outside the profile for that property.")
    result = validate_instance(bundle, ValidationOptions(version="2.1", silent=True, enforce_refs=True))
    if not result.is_valid:
        raise Rejected("INVALID_STIX", "Check object identifiers, timestamps and required STIX values.")
