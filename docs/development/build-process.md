# Build Process

How builds are initiated, orchestrated, and published.

## Initiating a Build

A build is initiated by running the main runner script and passing a builder's
configuration file:

```bash
python3 .github/scripts/run_builder.py builders/<builder_name>/config.yaml
```

## Role of `run_builder.py`

The `run_builder.py` script executes the build process based on the
configuration in `config.yaml`. It orchestrates the pipeline, ensuring all
steps run in the correct order.

## Configuration (`config.yaml`)

Each builder has a `config.yaml` that defines its pipeline:

- The path to the native build script (`build/main.py`).
- Pre-build and post-build commands (linting, tests).
- Package metadata.
- Build dependencies (`apt`, `brew`, `bash`).

## Builder structure

Each builder under `builders/<builder>/` follows the same layout:

| Path | Contents |
| :--- | :--- |
| `build/` | The main build script (`main.py`) and its modules. |
| `system/` | System-level scripts (`postinstall.sh`, service units). |
| `tests/` | Builder-specific tests. |
| `utils/` | Utility scripts, including the rule fetcher. |
| `rules/` | Rule source metadata (`source.json`). |
| `scripts/` | Install and uninstall scripts shipped with the package. |
| `config.yaml` | Pipeline configuration. |
| `version.txt` | Upstream tool version. |
| `release.txt` | adorsys package version. |

## Version and release files

- `version.txt` is the upstream tool version (for example `v4.5.5` for YARA,
  `8.0.2` for Suricata).
- `release.txt` is the adorsys package version. The published release tag is
  `<builder>-v<release.txt>` (for example `yara-v0.5.2`).

Bump `release.txt` whenever a change should produce a new release.

## Rules

YARA and Suricata rules are fetched at build time and bundled into the package.
See [Rule management](./rules.md) for the sources, verification, and update
process.

## Environment variables

| Variable | Purpose |
| :--- | :--- |
| `ARTIFACT_TRIPLET` | Target triplet (for example `linux-amd64`). |
| `ARTIFACT_DEST` | Output directory for the build. |
| `PIPELINE_VERSION` | Upstream tool version passed to the build. |
| `PIPELINE_COMMIT` | Commit recorded in the build revision header. |
| `RULE_BUNDLE` | Use an existing rule bundle instead of fetching. |
| `RULES_FLAVOR` | Override the rule flavor. |
| `RULES_CACHE` | Override the rule cache directory. |

## CI/CD

The `builders.yaml` workflow:

1. Discovers the builders with `.github/scripts/discover_matrix.py`.
2. Builds each builder for Linux (amd64/arm64) and macOS (amd64/arm64).
3. Packages the artifacts with `.github/scripts/package_artifacts.py`.
4. Publishes a release `<builder>-v<version>` on push to `main` (or a merged
   pull request).

The `cache-builders.yaml` workflow builds the builder container images used by
the Linux jobs. The macOS jobs run on self-hosted runners.

## Common modules

Shared Python code lives in `builders/common/python/wazuh_build/` and is used by
all builders: dependency resolution, packaging, downloads, rule handling, SBOM
generation, and shell execution.
