#!/usr/bin/env python3
"""Package ghlab for an offline machine: ghlab wheel + the Ghidra-bundled wheelhouse.

Nothing here touches the network. A fresh target machine needs only:

    pip install --no-index --find-links wheelhouse ghlab jpype1 pyghidra setuptools wheel
    ghlab setup --ghidra <Ghidra install> --project-dir <dir> --project-name <name> --port 8765
    ghlab setup --install-skill        # drop SKILL.md where the agent client finds it
    ghlab start && ghlab doctor

`--dry-run` prints the plan without building anything, so you can see the layout first.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUNDLE_NAME = "ghlab-bundle"
PAYLOAD = ("jpype1", "pyghidra", "setuptools", "wheel")


def ghidra_wheel_dir(ghidra: Path | None) -> Path | None:
    """The PyGhidra wheel directory that ships inside a Ghidra install tree."""
    if not ghidra:
        return None
    dist = ghidra / "Ghidra" / "Features" / "PyGhidra" / "pypkg" / "dist"
    return dist if dist.is_dir() else None


def find_ghidra(explicit: str | None) -> Path | None:
    """--ghidra wins, then GHLAB's saved config, then $GHIDRA_INSTALL_DIR."""
    if explicit:
        return Path(explicit).expanduser()
    for candidate in (os.environ.get("GHLAB_GHIDRA"), os.environ.get("GHIDRA_INSTALL_DIR")):
        if candidate:
            return Path(candidate).expanduser()
    try:
        from ghlab.config import load_config

        saved = load_config().get("ghidra")
        if saved:
            return Path(str(saved)).expanduser()
    except Exception:  # noqa: BLE001 - ghlab may not be importable from here
        pass
    return None


def wheel_for(tag: str, wheels: list[str]) -> list[str]:
    """The wheels in a dist dir that this interpreter can install (its cp tag or any)."""
    return [w for w in wheels if tag in w or w.endswith("-any.whl")]


def plan_bundle(out: Path, dist: Path | None, tag: str) -> dict:
    """The files a bundle would contain and what blocks it, without copying anything."""
    wheels = sorted(p.name for p in dist.glob("*.whl")) if dist else []
    usable = wheel_for(tag, wheels)
    problems = []
    if dist is None:
        problems.append("no PyGhidra wheel directory (pass --ghidra <install>)")
    elif not usable:
        problems.append(f"the bundle has no wheel for {tag}")
    return {
        "out": str(out / BUNDLE_NAME),
        "wheelhouse": str(out / BUNDLE_NAME / "wheelhouse"),
        "wheels": usable,
        "wheel_count": len(usable),
        "payload": list(PAYLOAD),
        "problems": problems,
    }


def build_ghlab_wheel(python: str, dest: Path) -> Path:
    """Build ghlab's own wheel offline (no deps, no build isolation, no network).

    Prefers `uv build` (which does not need setuptools inside the interpreter, only at
    build time in its own env), then falls back to `python -m pip wheel`.
    """
    dest.mkdir(parents=True, exist_ok=True)
    uv = shutil.which("uv")
    attempts = []
    if uv:
        attempts.append([uv, "build", "--wheel", "--no-build-isolation", "-o", str(dest), "."])
    attempts.append(
        [python, "-m", "pip", "wheel", ".", "--no-deps", "--no-build-isolation", "-w", str(dest)]
    )
    last = ""
    for cmd in attempts:
        proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8")
        if proc.returncode == 0:
            whl = sorted(dest.glob("ghlab-*.whl"))
            if whl:
                return whl[-1]
        last = ((proc.stdout or "") + (proc.stderr or "")).strip().splitlines()[-12:]
        last = "\n  ".join(last)
    raise SystemExit("ghlab wheel build failed:\n  " + last)


_INSTALL_PS1 = """\
# Offline install of ghlab + its Ghidra deps, then wire it up. No network.
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$wh = Join-Path $here "wheelhouse"
python -m pip install --no-index --find-links $wh ghlab jpype1 pyghidra setuptools wheel
ghlab setup --install-skill
if ($env:GHLAB_GHIDRA) { ghlab setup --ghidra $env:GHLAB_GHIDRA }
Write-Host "next: ghlab setup --ghidra <Ghidra install> --project-dir <dir> --project-name <name> --port 8765"
Write-Host "      ghlab start; ghlab doctor"
"""

_INSTALL_SH = """\
#!/bin/sh
# Offline install of ghlab + its Ghidra deps, then wire it up. No network.
set -e
here=$(cd "$(dirname "$0")" && pwd)
python -m pip install --no-index --find-links "$here/wheelhouse" ghlab jpype1 pyghidra setuptools wheel
ghlab setup --install-skill
if [ -n "$GHLAB_GHIDRA" ]; then ghlab setup --ghidra "$GHLAB_GHIDRA"; fi
echo "next: ghlab setup --ghidra <Ghidra install> --project-dir <dir> --project-name <name> --port 8765"
echo "      ghlab start; ghlab doctor"
"""

_README = """\
ghlab offline bundle
====================

Contents
  wheelhouse/     ghlab's wheel + jpype1/pyghidra/setuptools/wheel from the Ghidra bundle
  install.ps1     Windows one-shot installer (no network)
  install.sh      POSIX one-shot installer (no network)

Install on a machine with no network
  Windows:  powershell -ExecutionPolicy Bypass -File install.ps1
  POSIX:    sh install.sh
  (or by hand:)
    python -m pip install --no-index --find-links wheelhouse ghlab jpype1 pyghidra setuptools wheel
    ghlab setup --install-skill
    ghlab setup --ghidra <Ghidra install> --project-dir <dir> --project-name <name> --port 8765
    ghlab start && ghlab doctor

This bundle does NOT include Ghidra itself (~880 MB). Put a matching
Ghidra 12.x install on the target machine and point GHLAB_GHIDRA / --ghidra at it.
"""


def write_launchers(bundle: Path) -> list[Path]:
    written = []
    for name, body in (
        ("install.ps1", _INSTALL_PS1),
        ("install.sh", _INSTALL_SH),
        ("README.txt", _README),
    ):
        path = bundle / name
        path.write_text(body, encoding="utf-8", newline="\n")
        written.append(path)
    with contextlib.suppress(OSError):
        (bundle / "install.sh").chmod(0o755)
    return written


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="build an offline ghlab bundle")
    ap.add_argument(
        "--ghidra", help="Ghidra install folder (default: saved config / $GHIDRA_INSTALL_DIR)"
    )
    ap.add_argument("--out", default=str(ROOT / "dist"), help="output directory (default: ./dist)")
    ap.add_argument(
        "--python", default=sys.executable, help="interpreter used to build the ghlab wheel"
    )
    ap.add_argument("--dry-run", action="store_true", help="print the plan, build nothing")
    args = ap.parse_args(argv)

    tag = f"cp{sys.version_info.major}{sys.version_info.minor}"
    out = Path(args.out).expanduser()
    dist = ghidra_wheel_dir(find_ghidra(args.ghidra))
    plan = plan_bundle(out, dist, tag)

    if args.dry_run:
        print(f"bundle   {plan['out']}")
        print(f"wheelhouse {plan['wheel_count']} wheel(s): {', '.join(plan['wheels'][:4])} ...")
        print(f"payload  {', '.join(plan['payload'])}")
        if plan["problems"]:
            for p in plan["problems"]:
                print(f"BLOCKED  {p}")
            return 2
        print("dry run only; nothing written")
        return 0

    if plan["problems"]:
        for p in plan["problems"]:
            print(f"ghlab: {p}", file=sys.stderr)
        return 2

    bundle = out / BUNDLE_NAME
    wh = bundle / "wheelhouse"
    if bundle.exists():
        shutil.rmtree(bundle)
    wh.mkdir(parents=True)

    print(f"copying {plan['wheel_count']} Ghidra wheel(s) from {dist}")
    assert dist is not None
    for name in plan["wheels"]:
        shutil.copy2(dist / name, wh / name)

    print("building ghlab wheel (offline)...")
    with tempfile.TemporaryDirectory() as tmp:
        built = build_ghlab_wheel(args.python, Path(tmp))
        shutil.copy2(built, wh / built.name)
        print(f"  {built.name}")

    write_launchers(bundle)
    total = len(list(wh.glob("*.whl")))
    print(f"ok: {bundle}  ({total} wheel(s) + install.ps1/install.sh/README.txt)")
    print("    copy that folder to the offline machine and run install.ps1 / install.sh")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
