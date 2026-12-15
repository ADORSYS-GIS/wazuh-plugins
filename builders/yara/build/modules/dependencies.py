#!/usr/bin/env python3
from __future__ import annotations

from pathlib import Path

from builders.common.python.wazuh_build import config as wb_config
from builders.common.python.wazuh_build import deps, platform as wb_platform, shell, utils


def ensure_dependencies(cfg: wb_config.BuilderConfig) -> None:
    if wb_platform.os_id() == "linux" and shell.command_exists("apt-get"):
        apt_deps = cfg.dependency_section("apt")
        if apt_deps:
            deps.install_apt(apt_deps)
        bash_cmds = cfg.dependency_section("bash")
        if bash_cmds:
            deps.run_bash_commands(bash_cmds)
    if wb_platform.os_id() == "macos" and shell.command_exists("brew"):
        brew_deps = cfg.dependency_section("brew")
        if brew_deps:
            deps.install_brew(brew_deps)


def setup_environment() -> None:
    utils.prepend_path_if_missing(str(Path.home() / ".cargo" / "bin"))
    if wb_platform.os_id() == "macos":
        hb = Path("/opt/homebrew/bin")
        if hb.exists():
            utils.prepend_path_if_missing(str(hb))
