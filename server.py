import asyncio
import hashlib
import json
import os
import signal
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Literal, Optional, TypedDict

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from pydantic import Field


DEFAULT_ROOT = Path.home().resolve()
DEFAULT_CWD = str(DEFAULT_ROOT)
AUDIT_LOG_PATH = Path(__file__).resolve().parent / "audit.log"
SANDBOX_WORKSPACE = DEFAULT_ROOT / "mcp-shell-workspace"

MAX_OUTPUT_BYTES = 256 * 1024
MAX_READ_CHARS = 200_000
MAX_CONCURRENT_REQUESTS = 8
COMMAND_TIMEOUT_SECONDS = 30
MAX_SANDBOX_COMMAND_CHARS = 8_000
MAX_SANDBOX_TIMEOUT_SECONDS = 60

BWRAP_PATH = Path("/usr/bin/bwrap")
AA_EXEC_PATH = Path("/usr/bin/aa-exec")
SYSTEMD_RUN_PATH = Path("/usr/bin/systemd-run")
SYSTEMCTL_PATH = Path("/usr/bin/systemctl")
SANDBOX_APPARMOR_PROFILE = "mcp-shell-command"

ALLOWED_SERVICES = (
    "mcp-shell-exec.service",
    "mcp-oauth-proxy.service",
)

SENSITIVE_COMPONENTS = {
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".kube",
    ".docker",
    ".password-store",
    "keyrings",
}
SENSITIVE_FILENAMES = {
    ".env",
    ".netrc",
    "auth.json",
    "credentials",
    "credentials.json",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "id_rsa",
}
SENSITIVE_HOME_PREFIXES = (
    Path(".config/gh"),
    Path(".config/gcloud"),
    Path(".config/op"),
    Path(".codex/auth.json"),
    Path("mcp-oauth-proxy/hash.txt"),
    Path(".local/share/keyrings"),
)
SEARCH_EXCLUDES = (
    ".ssh/**",
    ".gnupg/**",
    ".aws/**",
    ".azure/**",
    ".kube/**",
    ".docker/**",
    ".password-store/**",
    ".config/gh/**",
    ".config/gcloud/**",
    ".config/op/**",
    ".codex/auth.json",
    "mcp-oauth-proxy/hash.txt",
    "**/.env",
    "**/.env.*",
    "**/.netrc",
    "**/credentials",
    "**/credentials.json",
    "**/id_dsa",
    "**/id_ecdsa",
    "**/id_ed25519",
    "**/id_rsa",
    "**/*.key",
    "**/*.p12",
    "**/*.pfx",
    "**/*.pem",
)


class InspectionResult(TypedDict):
    ok: bool
    output: str
    truncated: bool
    error: Optional[str]


class ShellResult(TypedDict):
    ok: bool
    returncode: Optional[int]
    stdout: str
    stderr: str
    truncated: bool
    error: Optional[str]


mcp = FastMCP(
    "bounded-host-tools",
    host="127.0.0.1",
    port=8765,
    stateless_http=True,
)

_semaphore = asyncio.Semaphore(MAX_CONCURRENT_REQUESTS)
SANDBOX_WORKSPACE.mkdir(mode=0o700, exist_ok=True)


def _read_only_annotations(title: str) -> ToolAnnotations:
    return ToolAnnotations(
        title=title,
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    )


def _sandbox_annotations() -> ToolAnnotations:
    return ToolAnnotations(
        title="Run a sandboxed workspace command",
        readOnlyHint=False,
        destructiveHint=True,
        idempotentHint=False,
        openWorldHint=False,
    )


def _result(output: str = "", *, error: Optional[str] = None, truncated: bool = False) -> InspectionResult:
    return {
        "ok": error is None,
        "output": output,
        "truncated": truncated,
        "error": error,
    }


def _audit(tool: str, **fields: object) -> None:
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "request_id": uuid.uuid4().hex[:12],
        "tool": tool,
        **fields,
    }
    line = json.dumps(entry, ensure_ascii=False)
    print(f"AUDIT {line}", flush=True)
    try:
        with AUDIT_LOG_PATH.open("a", encoding="utf-8") as audit_file:
            audit_file.write(line + "\n")
    except OSError:
        pass


def _is_sensitive_path(path: Path) -> bool:
    if any(part in SENSITIVE_COMPONENTS for part in path.parts):
        return True
    if path.name in SENSITIVE_FILENAMES or path.name.startswith(".env."):
        return True
    if path.suffix.lower() in {".key", ".p12", ".pfx", ".pem"}:
        return True
    try:
        relative = path.relative_to(DEFAULT_ROOT)
    except ValueError:
        return False
    return any(relative == prefix or prefix in relative.parents for prefix in SENSITIVE_HOME_PREFIXES)


def _resolve_allowed_path(raw_path: str, *, directory: Optional[bool] = None) -> Path:
    if not raw_path or "\x00" in raw_path:
        raise ValueError("path must be a non-empty filesystem path")

    candidate = Path(raw_path).expanduser()
    if not candidate.is_absolute():
        candidate = DEFAULT_ROOT / candidate

    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"path does not exist or cannot be resolved: {raw_path}") from exc

    if resolved != DEFAULT_ROOT and DEFAULT_ROOT not in resolved.parents:
        raise ValueError(f"path must stay within {DEFAULT_ROOT}")
    if _is_sensitive_path(resolved):
        raise ValueError("path is excluded because it may contain credentials or private keys")
    if directory is True and not resolved.is_dir():
        raise ValueError("path must be a directory")
    if directory is False and not resolved.is_file():
        raise ValueError("path must be a regular file")
    return resolved


async def _read_stream_capped(
    stream: asyncio.StreamReader,
    limit: int,
    proc: asyncio.subprocess.Process,
) -> tuple[bytes, bool]:
    output = bytearray()
    truncated = False
    while True:
        chunk = await stream.read(65536)
        if not chunk:
            break
        remaining = max(0, limit - len(output))
        output.extend(chunk[:remaining])
        if len(chunk) > remaining:
            truncated = True
        if truncated:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except ProcessLookupError:
                pass
    return bytes(output), truncated


async def _run_program(argv: list[str], *, cwd: Optional[Path] = None) -> InspectionResult:
    safe_env = {
        "HOME": str(DEFAULT_ROOT),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_PAGER": "cat",
        "PAGER": "cat",
        "SYSTEMD_PAGER": "cat",
    }
    started = time.monotonic()
    async with _semaphore:
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                cwd=str(cwd or DEFAULT_ROOT),
                env=safe_env,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                start_new_session=True,
            )
        except (FileNotFoundError, OSError) as exc:
            return _result(error=f"inspection program could not start: {exc}")

        try:
            stdout_result, stderr_result = await asyncio.wait_for(
                asyncio.gather(
                    _read_stream_capped(proc.stdout, MAX_OUTPUT_BYTES, proc),
                    _read_stream_capped(proc.stderr, MAX_OUTPUT_BYTES, proc),
                ),
                timeout=COMMAND_TIMEOUT_SECONDS,
            )
        except asyncio.TimeoutError:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except ProcessLookupError:
                pass
            await proc.wait()
            return _result(error=f"inspection timed out after {COMMAND_TIMEOUT_SECONDS} seconds")

        returncode = await proc.wait()
        stdout_bytes, stdout_truncated = stdout_result
        stderr_bytes, stderr_truncated = stderr_result
        stdout = stdout_bytes.decode(errors="replace")
        stderr = stderr_bytes.decode(errors="replace")
        truncated = stdout_truncated or stderr_truncated
        output = stdout
        if stderr:
            output += ("\n" if output else "") + f"[stderr]\n{stderr}"
        if truncated:
            output += "\n[output truncated at 256 KiB]"

        duration = round(time.monotonic() - started, 3)
        if returncode != 0:
            return _result(
                output=output,
                error=f"inspection exited with status {returncode} after {duration}s",
                truncated=truncated,
            )
        return _result(output=output, truncated=truncated)


def _sandbox_host_env() -> dict[str, str]:
    runtime_dir = f"/run/user/{os.getuid()}"
    return {
        "HOME": str(DEFAULT_ROOT),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PATH": "/usr/bin:/bin",
        "XDG_RUNTIME_DIR": runtime_dir,
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime_dir}/bus",
    }


def _sandbox_mask_args() -> list[str]:
    candidates = {DEFAULT_ROOT / name for name in SENSITIVE_COMPONENTS | SENSITIVE_FILENAMES}
    candidates.update(DEFAULT_ROOT / relative for relative in SENSITIVE_HOME_PREFIXES)

    args: list[str] = []
    for path in sorted(candidates, key=lambda item: str(item)):
        if path.is_symlink():
            continue
        if path.is_dir():
            args.extend(["--tmpfs", str(path)])
        elif path.is_file():
            args.extend(["--ro-bind", "/dev/null", str(path)])
    return args


def _sandbox_argv(
    command: str,
    working_directory: Path,
    timeout_seconds: int,
    unit_name: str,
) -> list[str]:
    sandbox_command = [
        str(BWRAP_PATH),
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        "--ro-bind",
        "/",
        "/",
        "--bind",
        str(SANDBOX_WORKSPACE),
        str(SANDBOX_WORKSPACE),
        *_sandbox_mask_args(),
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/run",
        "--clearenv",
        "--setenv",
        "HOME",
        str(SANDBOX_WORKSPACE),
        "--setenv",
        "PATH",
        "/usr/local/bin:/usr/bin:/bin",
        "--setenv",
        "LANG",
        "C.UTF-8",
        "--chdir",
        str(working_directory),
        str(AA_EXEC_PATH),
        "-p",
        SANDBOX_APPARMOR_PROFILE,
        "--",
        "/bin/bash",
        "--noprofile",
        "--norc",
        "-c",
        command,
    ]
    return [
        str(SYSTEMD_RUN_PATH),
        "--user",
        "--pipe",
        "--wait",
        "--collect",
        "--quiet",
        f"--unit={unit_name}",
        "--service-type=exec",
        "--property=NoNewPrivileges=yes",
        "--property=MemoryMax=768M",
        "--property=MemorySwapMax=0",
        "--property=TasksMax=64",
        "--property=CPUQuota=200%",
        f"--property=RuntimeMaxSec={timeout_seconds}s",
        "--property=TimeoutStopSec=2s",
        "--property=KillMode=control-group",
        "--property=UMask=0077",
        *sandbox_command,
    ]


async def _stop_sandbox_unit(unit_name: str) -> None:
    try:
        proc = await asyncio.create_subprocess_exec(
            str(SYSTEMCTL_PATH),
            "--user",
            "stop",
            unit_name,
            env=_sandbox_host_env(),
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await asyncio.wait_for(proc.wait(), timeout=3)
    except (asyncio.TimeoutError, FileNotFoundError, OSError):
        pass


async def _run_sandboxed_process(
    command: str,
    working_directory: Path,
    timeout_seconds: int,
) -> ShellResult:
    unit_name = f"mcp-shell-{uuid.uuid4().hex[:12]}.service"
    argv = _sandbox_argv(command, working_directory, timeout_seconds, unit_name)
    started = time.monotonic()

    async with _semaphore:
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                cwd=str(DEFAULT_ROOT),
                env=_sandbox_host_env(),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                start_new_session=True,
            )
        except (FileNotFoundError, OSError) as exc:
            return {
                "ok": False,
                "returncode": None,
                "stdout": "",
                "stderr": "",
                "truncated": False,
                "error": f"sandbox could not start: {exc}",
            }

        try:
            stdout_result, stderr_result = await asyncio.wait_for(
                asyncio.gather(
                    _read_stream_capped(proc.stdout, MAX_OUTPUT_BYTES, proc),
                    _read_stream_capped(proc.stderr, MAX_OUTPUT_BYTES, proc),
                ),
                timeout=timeout_seconds + 5,
            )
        except asyncio.TimeoutError:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except ProcessLookupError:
                pass
            await _stop_sandbox_unit(unit_name)
            await proc.wait()
            return {
                "ok": False,
                "returncode": None,
                "stdout": "",
                "stderr": "",
                "truncated": False,
                "error": f"sandbox timed out after {timeout_seconds} seconds",
            }

        returncode = await proc.wait()
        stdout_bytes, stdout_truncated = stdout_result
        stderr_bytes, stderr_truncated = stderr_result
        truncated = stdout_truncated or stderr_truncated
        if truncated:
            await _stop_sandbox_unit(unit_name)

        stdout = stdout_bytes.decode(errors="replace")
        stderr = stderr_bytes.decode(errors="replace")
        duration = time.monotonic() - started
        error = None
        if truncated:
            error = "sandbox output exceeded the 256 KiB per-stream limit"
        elif returncode != 0 and duration >= timeout_seconds:
            error = f"sandbox reached the {timeout_seconds}-second execution limit"
        elif returncode != 0:
            error = f"sandbox command exited with status {returncode}"

        _audit(
            "run_sandboxed_shell",
            command_sha256=hashlib.sha256(command.encode()).hexdigest(),
            command_chars=len(command),
            working_directory=str(working_directory),
            timeout_seconds=timeout_seconds,
            duration_s=round(duration, 3),
            returncode=returncode,
            truncated=truncated,
            ok=error is None,
        )
        return {
            "ok": error is None,
            "returncode": returncode,
            "stdout": stdout,
            "stderr": stderr,
            "truncated": truncated,
            "error": error,
        }


def _limit_lines(output: str, max_lines: int) -> tuple[str, bool]:
    lines = output.splitlines()
    if len(lines) <= max_lines:
        return output, False
    return "\n".join(lines[:max_lines]) + f"\n[truncated after {max_lines} lines]", True


@mcp.tool(
    title="Run a sandboxed workspace command",
    description=(
        "Execute a Bash command inside an OS-level sandbox for local file inspection, search, "
        "data transformation, and code tooling. Normal Bash pipelines and redirection work. "
        "The host filesystem is readable at its normal paths but read-only; credential and "
        "private-key patterns are denied. Only /home/saumil/mcp-shell-workspace is persistently "
        "writable. External networking, host capabilities, mounts, and ptrace are blocked. "
        "Each call is limited to 768 MiB memory, 64 tasks, 200% CPU, 256 KiB per output stream, "
        "and at most 60 seconds."
    ),
    annotations=_sandbox_annotations(),
)
async def run_sandboxed_shell(
    command: Annotated[str, Field(min_length=1, max_length=MAX_SANDBOX_COMMAND_CHARS)],
    working_directory: str = str(SANDBOX_WORKSPACE),
    timeout_seconds: Annotated[int, Field(ge=1, le=MAX_SANDBOX_TIMEOUT_SECONDS)] = 30,
) -> ShellResult:
    if not command.strip() or "\x00" in command or len(command) > MAX_SANDBOX_COMMAND_CHARS:
        return {
            "ok": False,
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "truncated": False,
            "error": f"command must contain between 1 and {MAX_SANDBOX_COMMAND_CHARS} characters",
        }
    if not 1 <= timeout_seconds <= MAX_SANDBOX_TIMEOUT_SECONDS:
        return {
            "ok": False,
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "truncated": False,
            "error": f"timeout_seconds must be between 1 and {MAX_SANDBOX_TIMEOUT_SECONDS}",
        }
    try:
        cwd = _resolve_allowed_path(working_directory, directory=True)
    except ValueError as exc:
        return {
            "ok": False,
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "truncated": False,
            "error": str(exc),
        }
    return await _run_sandboxed_process(command, cwd, timeout_seconds)


@mcp.tool(
    title="Inspect system health",
    description=(
        "Inspect local host health using a fixed read-only diagnostic. Use for system, "
        "memory, disk, process, or listening-socket information. This tool cannot execute "
        "caller-supplied programs, modify the host, or make network requests."
    ),
    annotations=_read_only_annotations("Inspect system health"),
)
async def inspect_system(
    area: Literal["summary", "memory", "disks", "processes", "listeners"] = "summary",
) -> InspectionResult:
    commands: dict[str, list[tuple[str, list[str]]]] = {
        "summary": [
            ("kernel", ["uname", "-a"]),
            ("uptime", ["uptime"]),
            ("memory", ["free", "-h"]),
            ("disks", ["df", "-h", "-x", "tmpfs", "-x", "devtmpfs"]),
        ],
        "memory": [("memory", ["free", "-h"])],
        "disks": [("disks", ["df", "-h", "-x", "tmpfs", "-x", "devtmpfs"])],
        "processes": [
            (
                "processes",
                ["ps", "-eo", "pid,ppid,user,stat,%cpu,%mem,etime,comm", "--sort=-%cpu"],
            )
        ],
        "listeners": [("listeners", ["ss", "-lntup"])],
    }

    sections: list[str] = []
    any_truncated = False
    for heading, argv in commands[area]:
        result = await _run_program(argv)
        if not result["ok"]:
            _audit("inspect_system", area=area, ok=False, error=result["error"])
            return result
        section_output, section_truncated = _limit_lines(result["output"], 200)
        sections.append(f"## {heading}\n{section_output.rstrip()}")
        any_truncated = any_truncated or result["truncated"] or section_truncated

    _audit("inspect_system", area=area, ok=True)
    return _result("\n\n".join(sections), truncated=any_truncated)


@mcp.tool(
    title="Inspect managed service",
    description=(
        "Read status or recent journal logs for one of this connector's two managed MCP "
        "services. Service names are allowlisted and this tool cannot restart or alter them."
    ),
    annotations=_read_only_annotations("Inspect managed service"),
)
async def inspect_service(
    service: Literal["mcp-shell-exec.service", "mcp-oauth-proxy.service"],
    view: Literal["status", "logs"] = "status",
    since_minutes: int = 60,
    max_lines: int = 200,
) -> InspectionResult:
    if service not in ALLOWED_SERVICES:
        return _result(error="service is not allowlisted")
    if not 1 <= since_minutes <= 10_080:
        return _result(error="since_minutes must be between 1 and 10080")
    if not 1 <= max_lines <= 500:
        return _result(error="max_lines must be between 1 and 500")

    if view == "status":
        argv = [
            "systemctl",
            "show",
            service,
            "--no-pager",
            "--property=Id,Description,LoadState,ActiveState,SubState,MainPID,NRestarts,"
            "ExecMainStartTimestamp,ExecMainStatus,MemoryCurrent,CPUUsageNSec",
        ]
    else:
        argv = [
            "journalctl",
            "--unit",
            service,
            "--since",
            f"{since_minutes} minutes ago",
            "--lines",
            str(max_lines),
            "--no-pager",
            "--output",
            "short-iso",
        ]

    result = await _run_program(argv)
    _audit("inspect_service", service=service, view=view, ok=result["ok"])
    return result


@mcp.tool(
    title="List a local directory",
    description=(
        "List entries in a directory under the connector owner's home directory. Credential "
        "and private-key locations are excluded. This tool only reads filesystem metadata."
    ),
    annotations=_read_only_annotations("List a local directory"),
)
async def list_directory(
    path: str = DEFAULT_CWD,
    include_hidden: bool = False,
    max_entries: int = 200,
) -> InspectionResult:
    if not 1 <= max_entries <= 500:
        return _result(error="max_entries must be between 1 and 500")
    try:
        directory = _resolve_allowed_path(path, directory=True)
    except ValueError as exc:
        return _result(error=str(exc))

    def collect_entries() -> tuple[str, bool]:
        entries: list[str] = []
        omitted = 0
        for entry in sorted(directory.iterdir(), key=lambda item: item.name.casefold()):
            if (not include_hidden and entry.name.startswith(".")) or _is_sensitive_path(entry.resolve()):
                omitted += 1
                continue
            try:
                stat = entry.stat()
                kind = "dir" if entry.is_dir() else "file" if entry.is_file() else "other"
                entries.append(f"{kind}\t{stat.st_size}\t{entry.name}")
            except OSError:
                entries.append(f"unreadable\t-\t{entry.name}")
            if len(entries) >= max_entries:
                omitted += 1
                break
        if omitted:
            entries.append(f"[omitted {omitted} hidden, sensitive, or excess entries]")
        return "\n".join(entries), bool(omitted)

    try:
        output, truncated = await asyncio.to_thread(collect_entries)
    except OSError as exc:
        return _result(error=f"directory could not be read: {exc}")
    _audit("list_directory", path=str(directory), ok=True)
    return _result(output, truncated=truncated)


@mcp.tool(
    title="Read a local text file",
    description=(
        "Read a bounded line range from a text file under the connector owner's home directory. "
        "Credential, private-key, and environment-secret files are excluded."
    ),
    annotations=_read_only_annotations("Read a local text file"),
)
async def read_text_file(
    path: str,
    start_line: int = 1,
    max_lines: int = 400,
) -> InspectionResult:
    if start_line < 1:
        return _result(error="start_line must be at least 1")
    if not 1 <= max_lines <= 1000:
        return _result(error="max_lines must be between 1 and 1000")
    try:
        file_path = _resolve_allowed_path(path, directory=False)
    except ValueError as exc:
        return _result(error=str(exc))

    def read_lines() -> tuple[str, bool]:
        selected: list[str] = []
        chars = 0
        truncated = False
        with file_path.open("r", encoding="utf-8", errors="replace") as source:
            for line_number, line in enumerate(source, start=1):
                if line_number < start_line:
                    continue
                if len(selected) >= max_lines or chars + len(line) > MAX_READ_CHARS:
                    truncated = True
                    break
                selected.append(line)
                chars += len(line)
        output = "".join(selected)
        if truncated:
            output += f"\n[truncated after {len(selected)} lines or {MAX_READ_CHARS} characters]"
        return output, truncated

    try:
        output, truncated = await asyncio.to_thread(read_lines)
    except OSError as exc:
        return _result(error=f"file could not be read: {exc}")
    _audit("read_text_file", path=str(file_path), start_line=start_line, max_lines=max_lines, ok=True)
    return _result(output, truncated=truncated)


@mcp.tool(
    title="Search local text files",
    description=(
        "Search for a literal text string below a directory in the connector owner's home. "
        "Searches are bounded and automatically exclude credential and private-key locations."
    ),
    annotations=_read_only_annotations("Search local text files"),
)
async def search_text(
    query: str,
    root: str = DEFAULT_CWD,
    file_glob: Optional[str] = None,
    max_matches: int = 100,
) -> InspectionResult:
    if not query or len(query) > 500:
        return _result(error="query must contain between 1 and 500 characters")
    if file_glob is not None and (not file_glob or len(file_glob) > 200 or "\x00" in file_glob):
        return _result(error="file_glob must contain between 1 and 200 characters")
    if not 1 <= max_matches <= 500:
        return _result(error="max_matches must be between 1 and 500")
    try:
        root_path = _resolve_allowed_path(root, directory=True)
    except ValueError as exc:
        return _result(error=str(exc))

    argv = [
        "rg",
        "--line-number",
        "--no-heading",
        "--color",
        "never",
        "--fixed-strings",
        "--max-columns",
        "2000",
    ]
    if file_glob:
        argv.extend(["--glob", file_glob])
    for excluded in SEARCH_EXCLUDES:
        argv.extend(["--glob", f"!{excluded}"])
    argv.extend(["--", query, str(root_path)])

    result = await _run_program(argv, cwd=root_path)
    if result["error"] and "status 1" in result["error"] and not result["output"]:
        result = _result("")
    output, lines_truncated = _limit_lines(result["output"], max_matches)
    result["output"] = output
    result["truncated"] = result["truncated"] or lines_truncated
    _audit("search_text", root=str(root_path), glob=file_glob, max_matches=max_matches, ok=result["ok"])
    return result


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
