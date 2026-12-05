# M2 development profile

Input is UTF-8 JSON in a STIX 2.1 bundle with `type`, `id` and `objects`. Limits are 256 KiB, 12 levels of nesting and 100 objects. Each object declares `type`, `id` and `spec_version`. One instance of each ID is accepted. The OASIS validator checks the supported objects with installed schemas. The workbench adds these local rules.

| Type | Additional fields | Local restrictions |
|---|---|---|
| Indicator | Required `created`, `modified`, `pattern`, `pattern_type`, `valid_from`. Optional `name`, `description`, `indicator_types`, `pattern_version`, `valid_until`. | One literal equality expression `[domain-name:value = 'name.example']`. Preserves the pattern through all four conditions. |
| Observed Data | Required `created`, `modified`, `first_observed`, `last_observed`, `number_observed`, `object_refs`. | `object_refs` resolves to at least one in-bundle Domain Name or IPv4 Address. |
| Domain Name | Required `value`. Optional `resolves_to_refs`. | Value is a fictional `.example` domain or a single-label `.ops.test` hostname. Resolutions point to IPv4 Address objects in the bundle. |
| IPv4 Address | Required `value`. | RFC1918 host address or canonical /24 network, or TEST-NET host address. |
| Relationship | Required `created`, `modified`, `relationship_type`, `source_ref`, `target_ref`. Optional `description`. | `based-on` from an Indicator to Observed Data in the same bundle. |
| Marking Definition | Canonical STIX 2.1 TLP:WHITE definition. | The other supported types may point to this exact object with `object_marking_refs`. The marking and references are preserved. Other markings and granular selectors are rejected. |

Reference lists contain unique entries. Unknown fields, extensions, creator identities and deprecated embedded Observed Data objects are outside the development profile. See [OASIS STIX 2.1](https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html).

## Conditions

All active conditions use detector `synthetic-field-inventory-v2`. It detects single-label `.ops.test` hosts, email addresses at `ops.test` and RFC1918 host addresses in Indicator and Relationship descriptions. It also detects private host values in the two supported observable types. On this synthetic data, letters in email addresses and hostnames are folded to lowercase. IPv4 addresses are parsed and canonicalised.

| Condition | Narrative representation | Typed observable behaviour |
|---|---|---|
| C0 · Original | Returns the validated input bytes exactly. | Private comparison and research only. The analyst service rejects approval and export. |
| C1 · Redact | Each match becomes `[redacted]`. | Removes a targeted observable and references to it. An empty mandatory observation aborts the candidate. Optional resolution lists are removed when empty. |
| C2 · Generalise | Hosts become `internal-host.generalised.example`, emails become `[internal email]`, and IPv4 hosts become canonical /24s. | Hosts and IPv4 use the same valid category and CIDR. Several sources mapping to one category creates a warning. Each object retains distinct graph identity. |
| C3 · Scoped token | A keyed HMAC-SHA-256 representation uses the configured recipient, scope, field class and canonical value. Host and email codes carry different prefixes. IPv4 is represented by a TEST-NET host. | Host and IPv4 use the same typed values as narrative matches. The service rejects collisions between distinct inputs and collisions with existing observed values. TEST-NET has 762 slots, so different scopes can coincidentally produce the same IPv4 token. |

Recipient and release scope labels are case-sensitive, trimmed and Unicode NFC-normalised. C1–C3 deterministically reissue the bundle and non-marking objects using a fingerprint of the candidate graph with source identifiers replaced by positions. Reissued SDOs and SROs receive the fixed development timestamp. Candidate descriptions can still carry a pasted source identifier. The analyst gate checks for and withholds such candidates.

## Analyst and research handling

Policy `synthetic-release-v2` detects repeated generated tokens across distinct records or observations sharing a transformed observable. Blocking-only withholds those candidates. Authorised same-host correlation permits review within the declared scope. Generalised categories report overlap and carry no benchmark-derived link claims. The gate also checks residual configured private values in fields the transformation cannot edit.

Changing input, purpose, recipient, scope or condition invalidates the review. C0 and policy-withheld candidates remain available to the local research runner for measurement. Only its independent scorer reads expected task answers. The development detector and release checks are scoped to the declared fixture types and values. The Evidence screen awaits measured outcomes from the paired study.
