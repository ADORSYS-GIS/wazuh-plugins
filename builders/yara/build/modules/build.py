#!/usr/bin/env python3
from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

from builders.common.python.wazuh_build import packaging, platform as wb_platform, shell, utils
from builders.yara.build.modules.download import download_and_unpack
from builders.yara.build.modules.packaging import (
    install_rules_and_scripts,
    write_metadata,
)


def prepare_dest(release_root: Path, component_root: Path, dest: Path) -> None:
    if release_root.exists():
        shutil.rmtree(release_root)
    component_root.mkdir(parents=True, exist_ok=True)
    (dest / "artifacts").mkdir(parents=True, exist_ok=True)


def _compile_rules_if_supported(yr_bin: Path, rules_dir: Path) -> None:
    """Compile .yar files to .yarc when yr can execute on the build host."""
    compiler_bin = yr_bin
    try:
        shell.run([str(compiler_bin), "--version"], capture=True)
    except Exception:
        host_yr = shutil.which("yr")
        if not host_yr:
            return
        compiler_bin = Path(host_yr)

    for yar_file in sorted(rules_dir.glob("*.yar")):
        compiled_file = yar_file.with_suffix(".yarc")
        shell.run([str(compiler_bin), "compile", str(yar_file), "-o", str(compiled_file)])


def build_yara(
    dest: Path,
    triplet: str,
    version: str,
    rule_bundle: Path,
    rules_info: dict,
) -> None:
    platform_os = wb_platform.os_id()
    platform_arch = wb_platform.arch_id()
    release_name = f"yara-{version}-{platform_os}-{platform_arch}"
    release_root = dest / "release" / release_name
    component_prefix = "/opt/wazuh/yara"
    component_root = release_root / component_prefix.lstrip("/")
    prepare_dest(release_root, component_root, dest)

    yara_version = os.environ.get("PIPELINE_VERSION", "").strip()
    if not yara_version:
        raise SystemExit("PIPELINE_VERSION not provided")

    bin_dest = component_root / "bin"
    bin_dest.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="yara-x-build-") as build_dir_raw:
        build_dir = Path(build_dir_raw)
        unpacked_bin_dir = download_and_unpack(yara_version, build_dir)
        yr_src = unpacked_bin_dir / "yr"
        yr_dest = bin_dest / "yr"
        shutil.copy2(yr_src, yr_dest)
        yr_dest.chmod(0o755)

    # Compatibility symlink for tools/installers checking /opt/wazuh/yara/bin/yara --version
    yara_compat = bin_dest / "yara"
    if yara_compat.exists() or yara_compat.is_symlink():
        yara_compat.unlink()
    yara_compat.symlink_to("yr")

    packaging.prune_payload_directory(component_root)
    install_rules_and_scripts(
        release_root, rule_bundle, component_root, Path(__file__).parent.parent.parent / "system"
    )
    _compile_rules_if_supported(yr_dest, component_root / "rules")
    write_metadata(
        component_root, triplet, release_name, version, yara_version, rules_info
    )
    utils.fix_permissions(component_root)
