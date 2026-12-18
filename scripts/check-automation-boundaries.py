#!/usr/bin/env python3
"""Check production dependency directions for the local vault and automation."""
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def check(package, forbidden, *features):
    tree = subprocess.check_output(
        ["cargo", "tree", "--locked", "--edges", "normal,build", "--prefix", "none",
         "--format", "{p}", "-p", package, *features],
        cwd=ROOT, text=True, encoding="utf-8",
    )
    dependencies = {row.split()[0] for row in tree.splitlines() if row.strip()}
    if offenders := dependencies.intersection(forbidden):
        raise SystemExit(f"{package} unexpectedly depends on {sorted(offenders)}")
    print(f"{package} dependency check passed")


if __name__ == "__main__":
    extensions = {"persona-automation", "persona-ssh-config", "persona-connect-server"}
    check("persona-core", extensions)
    check("persona-automation", {"persona-core", "persona-connect-server", "persona-cli"})
    check("persona-cli", extensions, "--no-default-features", "--features", "interactive")
