# Rule Management

How YARA and Suricata rules are sourced, verified, and bundled into the
packages.

## Overview

Rules are fetched at **build time** and baked into the packages. The endpoint
does not fetch rules at install time. Each builder pins its rule source in
`builders/<builder>/rules/source.json`.

| Builder | Source | Pinned in |
| :--- | :--- | :--- |
| YARA | [YARA Forge](https://github.com/YARAHQ/yara-forge) | `builders/yara/rules/source.json` |
| Suricata | [ET Open](https://rules.emergingthreats.net/open/) | `builders/suricata/rules/source.json` |

## Rule sources

### YARA

`builders/yara/rules/source.json` pins a YARA Forge release:

- `tag`: the YARA Forge release tag (for example `20251116`).
- `assets`: `core`, `extended`, and `full`, each with `name`, `sha256`,
  `bundle_path`, and `url`.

YARA Forge assets are immutable, so each asset carries a `sha256` pin.

### Suricata

`builders/suricata/rules/source.json` pins the ET Open feed:

- `tag`: the feed tag (for example `open-8.0.2-all`).
- `assets.open`: `name`, `bundle_path`, `md5_url`, and `url`.

ET Open is a rolling feed (regenerated several times a day), so it publishes no
stable digest. The archive is verified against the publisher's `.md5` sidecar
instead.

## Fetching

`builders/<builder>/utils/fetch_rules.py` calls the shared `rules.fetch_rules()`
in `builders/common/python/wazuh_build/rules.py`:

1. Download the archive into `rules-cache/` (gitignored).
2. Verify the archive:
   - YARA: against the `sha256` in `source.json`.
   - Suricata: against the `.md5` sidecar; a cached archive that no longer
     matches is refetched, because the feed rolls.
3. Extract the bundle into `rules-cache/<tag>/<flavor>/`.

## Resolution at build time

`resolve_rule_bundle()` picks the bundle in this order:

1. `RULE_BUNDLE` environment variable (manual override).
2. Cache hit at `rules-cache/<tag>/<flavor>`.
3. Local `rules/*.rules` (Suricata pattern).
4. Run the fetcher script.

The flavor is `RULES_FLAVOR` or the builder default (`full` for YARA, `open`
for Suricata).

## Bundling

`install_rules_and_scripts()` copies the rules into the package
(`/opt/wazuh/yara/rules`, `/opt/wazuh/suricata/...`). `BUILDINFO.txt` records
`RULES_SOURCE`, `RULES_TAG`, and `RULES_FLAVOR` so a shipped package can be
traced back to the rules it contains.

## Updating the rules

There is no scheduled or automated rule-update workflow. To update:

1. Edit `builders/<builder>/rules/source.json`:
   - **YARA**: bump `tag`, the three `url`s, and the three `sha256` values from
     the new YARA Forge release.
   - **Suricata**: the `tag`/`url` point at the rolling ET Open feed; the
     `md5_url` sidecar is verified at fetch time, so there is no digest to
     maintain by hand.
2. Bump `builders/<builder>/release.txt` so a new release is published.
3. Commit. The `builders.yaml` workflow triggers on `builders/**` changes (and
   `workflow_dispatch`), rebuilds, and publishes `<builder>-v<release.txt>`.

## Environment variables

| Variable | Purpose |
| :--- | :--- |
| `RULE_BUNDLE` | Use an existing rule bundle path instead of fetching. |
| `RULES_FLAVOR` | Override the rule flavor (`core`/`extended`/`full` for YARA, `open` for Suricata). |
| `RULES_CACHE` | Override the cache directory (default `builders/<builder>/rules-cache`). |

## Limitations

Rules are baked at build time, so a package ships the rules that were current
when it was built. New threats are not covered until a new release is built and
deployed. See [ADR-0004](../adr/0004-runtime-rule-fetching-service.md) for the
proposed runtime rule-fetching service.
