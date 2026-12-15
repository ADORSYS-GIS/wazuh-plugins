#!/usr/bin/env python3
from __future__ import annotations

import os
import tarfile
from pathlib import Path
from typing import Tuple

from builders.common.python.wazuh_build import platform as wb_platform, rules, shell

_YARA_X_TARGETS = {
    ("linux", "amd64"): "x86_64-unknown-linux-gnu",
    ("linux", "arm64"): "aarch64-unknown-linux-gnu",
    ("macos", "amd64"): "x86_64-apple-darwin",
    ("macos", "arm64"): "aarch64-apple-darwin",
}


def resolve_rule_bundle(builder_root: Path) -> Tuple[Path, dict]:
    return rules.resolve_rule_bundle(
        builder_root,
        default_flavor="full",
        fetcher_script_name="utils/fetch_rules.py",
        source_name="yara-forge",
    )


def release_asset_name(version: str, os_id: str | None = None, arch_id: str | None = None) -> str:
    if not version.startswith("v"):
        version = f"v{version}"
    resolved_os = os_id or wb_platform.os_id()
    resolved_arch = arch_id or wb_platform.arch_id()
    target_triple = _YARA_X_TARGETS.get((resolved_os, resolved_arch))
    if not target_triple:
        raise SystemExit(f"Unsupported YARA-X target: {resolved_os}/{resolved_arch}")
    return f"yara-x-{version}-{target_triple}.tar.gz"


def download_and_unpack(version: str, target: Path) -> Path:
    if not version.startswith("v"):
        version = f"v{version}"

    asset_name = release_asset_name(version)
    url = f"https://github.com/VirusTotal/yara-x/releases/download/{version}/{asset_name}"
    tarball = target / asset_name
    shell.run(["curl", "-fsSL", url, "-o", str(tarball)])

    bin_dir = target / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    yr_bin = bin_dir / "yr"
    with tarfile.open(tarball, "r:gz") as tf:
        yr_member = next(
            (
                m
                for m in tf.getmembers()
                if m.isfile() and Path(m.name).name == "yr" and ".." not in Path(m.name).parts
            ),
            None,
        )
        if yr_member is None:
            raise SystemExit(f"Expected 'yr' binary not found in {asset_name}")
        extracted = tf.extractfile(yr_member)
        if extracted is None:
            raise SystemExit(f"Failed to read 'yr' binary from {asset_name}")
        with extracted, yr_bin.open("wb") as out_fh:
            out_fh.write(extracted.read())

    yr_bin.chmod(0o755)
    return bin_dir


def _bool_env(name: str) -> bool:
    val = os.environ.get(name, "")
    return val.lower() in {"1", "true", "yes", "y"}


def _feature_enabled(env_name: str, default: bool) -> bool:
    val = os.environ.get(env_name)
    if val is None or val == "":
        return default
    return _bool_env(env_name)
