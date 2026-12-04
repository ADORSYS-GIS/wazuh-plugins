# ADR-0004: Fetch YARA and Suricata rules at runtime instead of baking them at build time

> We will ship a rule-fetching service that keeps YARA and Suricata rules current on the endpoint, instead of baking a snapshot into each package.

## Metadata

| Field | Value |
| :--- | :--- |
| **Document ID** | ADR-0004 |
| **Status** | `Proposed` |
| **Date** | 2026-12-04 |
| **Deciders** | Wazuh maintainers |
| **Governs** | `builders/yara`, `builders/suricata`, rule delivery |
| **Amends** | N/A |
| **Amended by** | N/A |
| **Supersedes** | N/A |
| **Superseded by** | N/A |

## Context

Today, YARA and Suricata rules are fetched at build time and baked into the
packages (see [Rule management](../development/rules.md)). The build pins a rule
source in `source.json`, fetches and verifies the bundle, and copies it into
`/opt/wazuh/<tool>/rules`.

A package therefore ships the rules that were current when it was built. Threats
are created every day, and the ET Open feed rolls several times a day. To get new
detections we must rebuild and redeploy the package. Between releases, endpoints
run stale rules.

The deciding forces are:

- Detections must track the upstream feeds closely (daily, not per-release).
- Rule updates must be verified; the feeds are third-party.
- The endpoint must not need a full package upgrade to get new rules.
- The tool binaries must stay reproducible; only the rules should move.

## Decision

We will introduce a rule-fetching service that runs on the endpoint and
periodically fetches, verifies, and installs the latest YARA and Suricata rules,
independent of the package build.

The service will:

- Read the same `source.json` metadata (source, tag, digest) so the pinned
  sources remain the single source of truth.
- Fetch the latest bundle, verify it (sha256 for YARA, the publisher's md5
  sidecar for ET Open), and install it atomically.
- Keep the previous bundle for rollback.
- Report the installed rule tag to the manager so the fleet's rule version is
  observable.

The packages will still ship a baseline bundle so a fresh install has rules
before the first fetch.

## Options considered

| Option | Verdict | Why (one line) |
| :--- | :--- | :--- |
| Runtime rule-fetching service on the endpoint | Adopted | Rules track the feeds daily without a package release. |
| Keep baking rules at build time (status quo) | Rejected | Detections lag until the next package release. |
| Rebuild and redeploy packages on a schedule | Rejected | Heavy, slow, and couples rule freshness to the release pipeline. |
| Fetch rules from the Wazuh manager (central push) | Rejected | Adds manager load and a new distribution path; the endpoint can fetch directly. |

## Consequences

**Not part of this decision:** the tool binaries stay baked and reproducible. The
baseline bundle shipped in the package is unchanged.

### Impact

**Benefits**

- New detections reach endpoints daily, without a package release.
- The same `source.json` pins and verification logic are reused.
- The installed rule tag is observable per endpoint.

**Costs**

- A new service to build, package, monitor, and secure on the endpoint.
- The endpoint needs outbound access to the rule feeds (or a proxy).
- Rule updates become a runtime concern, not only a build concern.

**Risks**

- A bad upstream bundle could break detection; mitigated by verification and
  keeping the previous bundle for rollback.
- The service is a new privileged component on the endpoint.

### Accepted limits

- The service fetches from the public feeds; air-gapped endpoints need a mirror.
- The first fetch happens after install; the baseline bundle covers the gap.

### Done when

- [ ] A rule-fetching service fetches, verifies, and installs YARA and Suricata
      rules on a schedule.
- [ ] The service reuses `source.json` and the existing verification logic.
- [ ] The previous bundle is retained for rollback.
- [ ] The installed rule tag is reported to the manager.

### Revisit when

- The upstream feeds change their distribution or digest scheme.
- The endpoint cannot reach the feeds directly and a mirror is required.

## Rollback

Disable the service and keep the baked baseline bundle; endpoints fall back to
the rules shipped in the package.

## Evidence

| Claim | Where |
| :--- | :--- |
| Rules are fetched at build time and bundled | [`builders/common/python/wazuh_build/rules.py`](https://github.com/ADORSYS-GIS/wazuh-plugins/blob/main/builders/common/python/wazuh_build/rules.py) |
| YARA pins a sha256 per asset | [`builders/yara/rules/source.json`](https://github.com/ADORSYS-GIS/wazuh-plugins/blob/main/builders/yara/rules/source.json) |
| Suricata verifies the ET Open md5 sidecar | [`builders/suricata/rules/source.json`](https://github.com/ADORSYS-GIS/wazuh-plugins/blob/main/builders/suricata/rules/source.json) |
| Rules are copied into the package | [`builders/yara/build/modules/packaging.py`](https://github.com/ADORSYS-GIS/wazuh-plugins/blob/main/builders/yara/build/modules/packaging.py) |

## References

- [Rule management](../development/rules.md)
- [ADR template](https://github.com/ADORSYS-GIS/wazuh/blob/main/docs/adr/template.md)
- [ADR writing guide](https://github.com/ADORSYS-GIS/wazuh/blob/main/docs/adr/GUIDE.md)

## Solution implementation

| Kind | Tracking | Status | What it covers |
| :--- | :--- | :--- | :--- |
| Issue | TBD | Open | Tracks the runtime rule-fetching service |
| PR | TBD | Open | Adds this ADR |
