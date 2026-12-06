"""
Run a scanner as a child process with a time limit.

Scanners such as garak start worker processes of their own. Killing only the
main process leaves the workers running (and holding the output pipe open),
so a stopped scan would keep going. kill_tree stops the whole process tree.
"""

from __future__ import annotations

import asyncio
import os
import signal
import subprocess
import sys
from typing import Any


async def kill_tree(proc: asyncio.subprocess.Process) -> None:
    """Stop a process and every process it started, then wait for it to exit."""
    if proc.returncode is None:
        if sys.platform == "win32":
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                           capture_output=True, check=False)
        else:
            try:
                os.killpg(proc.pid, signal.SIGKILL)  # started with start_new_session=True
            except ProcessLookupError:
                pass
    await proc.wait()


async def start(cmd: list[str], **kwargs: Any) -> asyncio.subprocess.Process:
    """Start a process in its own group, so kill_tree can stop all of it."""
    if sys.platform != "win32":
        kwargs["start_new_session"] = True
    return await asyncio.create_subprocess_exec(*cmd, **kwargs)


async def run_command(cmd: list[str], timeout: float, env: dict[str, str]) -> tuple[int | None, str]:
    """Run cmd; returns (exit code, combined output). Exit code None means it timed out."""
    proc = await start(cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT, env=env)
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        await kill_tree(proc)
        return None, f"Stopped after {int(timeout)}s without finishing."
    return proc.returncode, out.decode(errors="replace") if out else ""
