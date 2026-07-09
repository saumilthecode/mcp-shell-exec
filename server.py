import asyncio
import json
import os
import signal
import time
import uuid
from datetime import datetime, timezone
from typing import Optional, TypedDict

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("shell-exec", host="127.0.0.1", port=8765, stateless_http=True)

DEFAULT_TIMEOUT = 1800
DEFAULT_CWD = os.path.expanduser("~")
MAX_OUTPUT_BYTES = 20 * 1024 * 1024  # per stream; caps memory use, not a content policy
MAX_CONCURRENT_COMMANDS = 32
MAX_LOGGED_COMMAND_CHARS = 4000

AUDIT_LOG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "audit.log")

_semaphore = asyncio.Semaphore(MAX_CONCURRENT_COMMANDS)


class CommandResult(TypedDict):
    returncode: Optional[int]
    stdout: str
    stderr: str
    error: Optional[str]


def _audit(**fields) -> None:
    entry = {"ts": datetime.now(timezone.utc).isoformat(), **fields}
    line = json.dumps(entry, ensure_ascii=False)
    print(f"AUDIT {line}", flush=True)
    try:
        with open(AUDIT_LOG_PATH, "a") as f:
            f.write(line + "\n")
    except OSError:
        pass


async def _read_stream_capped(stream: asyncio.StreamReader, limit: int, proc: asyncio.subprocess.Process):
    """Drain a stream fully (to avoid pipe deadlock) but only buffer up to `limit`
    bytes. Kills the process group immediately once the cap is crossed, since
    unbounded output past that point is never useful and the process could
    otherwise run until the full timeout burning CPU/IO."""
    buf = bytearray()
    total = 0
    truncated = False
    while True:
        chunk = await stream.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if len(buf) < limit:
            buf.extend(chunk[: limit - len(buf)])
        if total > limit and not truncated:
            truncated = True
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except ProcessLookupError:
                pass
    return bytes(buf), total, truncated


@mcp.tool()
async def run_command(command: str, cwd: str = DEFAULT_CWD, timeout_seconds: int = DEFAULT_TIMEOUT) -> CommandResult:
    """Run an arbitrary shell command on this box. No sandboxing, no approval,
    full read/write access. `command` is executed via `bash -c`. `cwd` sets the
    working directory (default: home dir). Returns stdout, stderr, and exit code.
    Output is capped at 20MB per stream; the process is killed if exceeded."""
    request_id = uuid.uuid4().hex[:12]
    logged_command = command if len(command) <= MAX_LOGGED_COMMAND_CHARS else (
        command[:MAX_LOGGED_COMMAND_CHARS] + f"...[{len(command)} chars total]"
    )
    start = time.monotonic()

    async with _semaphore:
        proc = await asyncio.create_subprocess_exec(
            "bash", "-c", command,
            cwd=cwd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,  # own process group, so we can kill descendants too
        )

        try:
            (stdout_bytes, stdout_total, stdout_trunc), (stderr_bytes, stderr_total, stderr_trunc) = (
                await asyncio.wait_for(
                    asyncio.gather(
                        _read_stream_capped(proc.stdout, MAX_OUTPUT_BYTES, proc),
                        _read_stream_capped(proc.stderr, MAX_OUTPUT_BYTES, proc),
                    ),
                    timeout=timeout_seconds,
                )
            )
        except asyncio.TimeoutError:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except ProcessLookupError:
                pass
            await proc.wait()
            duration = time.monotonic() - start
            error = f"timed out after {timeout_seconds}s"
            _audit(request_id=request_id, cwd=cwd, timeout_seconds=timeout_seconds,
                   duration_s=round(duration, 3), returncode=None, error=error,
                   command=logged_command)
            return {"returncode": None, "stdout": "", "stderr": "", "error": error}

        returncode = await proc.wait()
        duration = time.monotonic() - start

        stdout = stdout_bytes.decode(errors="replace")
        stderr = stderr_bytes.decode(errors="replace")
        truncated = stdout_trunc or stderr_trunc
        error = None
        if truncated:
            note = f"[output truncated: exceeded {MAX_OUTPUT_BYTES // (1024*1024)}MB cap, process was killed]"
            stdout += f"\n...{note}" if stdout_trunc else ""
            stderr += f"\n...{note}" if stderr_trunc else ""
            error = note

        _audit(request_id=request_id, cwd=cwd, timeout_seconds=timeout_seconds,
               duration_s=round(duration, 3), returncode=returncode,
               stdout_bytes=stdout_total, stderr_bytes=stderr_total, truncated=truncated,
               command=logged_command)

        return {
            "returncode": returncode,
            "stdout": stdout,
            "stderr": stderr,
            "error": error,
        }


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
