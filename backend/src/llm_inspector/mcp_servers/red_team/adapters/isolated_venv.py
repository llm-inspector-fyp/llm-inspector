"""
Run a tool that lives in its own, separate Python venv.

Some scanners (Giskard 2.x, PyRIT 1.x) pin dependency versions that clash
with garak in the main venv, so each gets its own interpreter. This helper:
  - finds that interpreter (env override, else `<project>/.venv-<name>`),
  - launches a standalone runner script with `python -I` and an environment
    scrubbed of the main venv (PYTHONPATH, PYTHONHOME, VIRTUAL_ENV, ...), so
    neither venv's packages can leak into the other,
  - passes the Brain API key only through an env var (never written to disk),
  - turns every failure (missing venv, broken install, timeout, crash, bad
    JSON) into an {"error": ...} dict instead of a fake clean result.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import uuid
from pathlib import Path
from typing import Any

from llm_inspector.mcp_servers.red_team.adapters.process import kill_tree, start

PROJECT_ROOT = Path(__file__).resolve().parents[5]
_SCRUB_VARS = ("PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV", "PYTHONSTARTUP", "PYTHONUSERBASE", "CONDA_PREFIX")


def venv_python(name: str) -> Path | None:
    """Interpreter for the `name` tool venv, or None if it isn't installed."""
    override = os.getenv(f"LLM_INSPECTOR_{name.upper()}_PYTHON")
    if override:
        p = Path(override)
        return p if p.is_file() else None
    venv = PROJECT_ROOT / f".venv-{name}"
    for rel in ("Scripts/python.exe", "bin/python"):
        p = venv / rel
        if p.is_file():
            return p
    return None


def isolated_env(brain_key: str | None = None, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in _SCRUB_VARS}
    # Drop the main venv's Scripts/bin dir from PATH so its tools aren't picked up.
    main_bin = str(Path(sys.executable).parent).lower()
    env["PATH"] = os.pathsep.join(p for p in env.get("PATH", "").split(os.pathsep)
                                  if p.rstrip("\\/").lower() != main_bin)
    env["PYTHONUTF8"] = "1"
    env["PYTHONNOUSERSITE"] = "1"
    if brain_key:
        env["LLM_INSPECTOR_BRAIN_KEY"] = brain_key
    else:
        env.pop("LLM_INSPECTOR_BRAIN_KEY", None)
    if extra:
        env.update(extra)
    return env


async def run_isolated(
    name: str,
    runner: Path,
    config: dict[str, Any],
    work_dir: Path,
    timeout: float,
    brain_key: str | None = None,
    extra_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    python = venv_python(name)
    if python is None:
        return {"error": (
            f"{name} is not installed. It runs in its own venv: create it with\n"
            f"  python -m venv .venv-{name}\n"
            f"and install the tool there, or set LLM_INSPECTOR_{name.upper()}_PYTHON "
            "to an existing interpreter."
        )}

    run_dir = (work_dir / name / uuid.uuid4().hex[:10]).resolve()
    run_dir.mkdir(parents=True, exist_ok=True)
    cfg_path, out_path, log_path = run_dir / "config.json", run_dir / "result.json", run_dir / "runner.log"
    cfg_path.write_text(json.dumps(config), encoding="utf-8")

    with open(log_path, "wb") as log:
        proc = await start(
            [str(python), "-I", str(runner), str(cfg_path), str(out_path)],
            cwd=str(run_dir), env=isolated_env(brain_key, extra_env),
            stdout=log, stderr=log,
        )
        try:
            rc = await asyncio.wait_for(proc.wait(), timeout=timeout)
        except asyncio.TimeoutError:
            await kill_tree(proc)
            return {"error": f"{name} run exceeded {int(timeout)}s and was stopped. Log: {log_path}"}

    if not out_path.is_file():
        tail = log_path.read_text(encoding="utf-8", errors="replace")[-800:]
        return {"error": f"{name} runner exited with code {rc} without a result. Log tail:\n{tail}"}
    try:
        result = json.loads(out_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        return {"error": f"{name} runner wrote invalid JSON ({e}). Log: {log_path}"}
    if isinstance(result, dict):
        result.setdefault("log_path", str(log_path))
    return result


async def check_installed(name: str, runner: Path, timeout: float = 120) -> dict[str, Any]:
    """Run `runner --check` in the tool venv; returns version info or an error."""
    python = venv_python(name)
    if python is None:
        return {"error": f"{name} venv not found"}
    proc = await asyncio.create_subprocess_exec(
        str(python), "-I", str(runner), "--check", env=isolated_env(),
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        await kill_tree(proc)
        return {"error": f"{name} check timed out"}
    if proc.returncode != 0:
        return {"error": err.decode(errors="replace")[-500:]}
    try:
        return json.loads(out.decode().strip().splitlines()[-1])
    except (json.JSONDecodeError, IndexError):
        return {"error": f"unexpected check output: {out[:200]!r}"}
