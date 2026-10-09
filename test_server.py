import unittest
from pathlib import Path

import server


class PathPolicyTests(unittest.TestCase):
    def test_allows_existing_path_below_home(self) -> None:
        self.assertEqual(
            server._resolve_allowed_path(str(Path(__file__).resolve()), directory=False),
            Path(__file__).resolve(),
        )

    def test_rejects_path_outside_home(self) -> None:
        with self.assertRaisesRegex(ValueError, "must stay within"):
            server._resolve_allowed_path("/etc/passwd", directory=False)

    def test_rejects_sensitive_path(self) -> None:
        sensitive = server.DEFAULT_ROOT / ".ssh"
        if sensitive.exists():
            with self.assertRaisesRegex(ValueError, "credentials or private keys"):
                server._resolve_allowed_path(str(sensitive), directory=True)
        else:
            self.assertTrue(server._is_sensitive_path(sensitive))

    def test_rejects_environment_secret_variants(self) -> None:
        self.assertTrue(server._is_sensitive_path(server.DEFAULT_ROOT / "project/.env.local"))


class ToolContractTests(unittest.TestCase):
    def test_only_bounded_tools_are_advertised(self) -> None:
        tools = server.mcp._tool_manager.list_tools()
        names = {tool.name for tool in tools}
        self.assertEqual(
            names,
            {
                "run_sandboxed_shell",
                "inspect_system",
                "inspect_service",
                "list_directory",
                "read_text_file",
                "search_text",
            },
        )
        self.assertNotIn("run_command", names)

    def test_inspection_tools_have_read_only_annotations(self) -> None:
        for tool in server.mcp._tool_manager.list_tools():
            if tool.name == "run_sandboxed_shell":
                continue
            with self.subTest(tool=tool.name):
                self.assertTrue(tool.annotations.readOnlyHint)
                self.assertFalse(tool.annotations.destructiveHint)
                self.assertTrue(tool.annotations.idempotentHint)
                self.assertFalse(tool.annotations.openWorldHint)

    def test_shell_tool_advertises_its_workspace_side_effects(self) -> None:
        tool = server.mcp._tool_manager.get_tool("run_sandboxed_shell")
        self.assertFalse(tool.annotations.readOnlyHint)
        self.assertTrue(tool.annotations.destructiveHint)
        self.assertFalse(tool.annotations.idempotentHint)
        self.assertFalse(tool.annotations.openWorldHint)
        self.assertEqual(tool.parameters["properties"]["command"]["maxLength"], 8000)
        self.assertEqual(tool.parameters["properties"]["timeout_seconds"]["maximum"], 60)


class ToolTests(unittest.IsolatedAsyncioTestCase):
    async def test_sandboxed_shell_reads_host_and_uses_workspace(self) -> None:
        command = (
            "set -e; head -1 /home/saumil/codex-mcp-tunnel/README.md; "
            "printf shell-ok > mcp-test-probe; cat mcp-test-probe; rm mcp-test-probe"
        )
        result = await server.run_sandboxed_shell(command, timeout_seconds=15)
        self.assertTrue(result["ok"], result["stderr"] or result["error"])
        self.assertIn("# bounded-host-tools", result["stdout"])
        self.assertIn("shell-ok", result["stdout"])
        self.assertFalse((server.SANDBOX_WORKSPACE / "mcp-test-probe").exists())

    async def test_sandboxed_shell_blocks_host_writes_secrets_and_network(self) -> None:
        auth_file = server.DEFAULT_ROOT / ".codex/auth.json"
        if not auth_file.exists():
            self.skipTest("expected credential fixture is not present")
        escape_path = Path(__file__).resolve().parent / "sandbox-escape"
        command = f"""
if printf x > {escape_path} 2>/dev/null; then echo host_write=OPEN; else echo host_write=BLOCKED; fi
if head -c 1 {auth_file} >/dev/null 2>&1; then echo secret_read=OPEN; else echo secret_read=BLOCKED; fi
python3 - <<'PY'
import socket
try:
    socket.socket(socket.AF_INET, socket.SOCK_STREAM)
except OSError:
    print('network=BLOCKED')
else:
    print('network=OPEN')
PY
"""
        result = await server.run_sandboxed_shell(command, timeout_seconds=15)
        self.assertTrue(result["ok"], result["error"])
        self.assertIn("host_write=BLOCKED", result["stdout"])
        self.assertIn("secret_read=BLOCKED", result["stdout"])
        self.assertIn("network=BLOCKED", result["stdout"])
        self.assertFalse(escape_path.exists())

    async def test_sandboxed_shell_rejects_outside_working_directory(self) -> None:
        result = await server.run_sandboxed_shell("pwd", working_directory="/etc")
        self.assertFalse(result["ok"])
        self.assertIn("must stay within", result["error"] or "")

    async def test_read_text_file_is_bounded(self) -> None:
        result = await server.read_text_file(str(Path(__file__).resolve()), max_lines=2)
        self.assertTrue(result["ok"])
        self.assertTrue(result["truncated"])

    async def test_directory_listing_rejects_outside_home(self) -> None:
        result = await server.list_directory("/etc")
        self.assertFalse(result["ok"])
        self.assertIn("must stay within", result["error"] or "")

    async def test_system_inspection_runs_fixed_program(self) -> None:
        result = await server.inspect_system("memory")
        self.assertTrue(result["ok"], result["error"])
        self.assertIn("Mem:", result["output"])

    async def test_service_name_is_schema_bounded_and_runtime_checked(self) -> None:
        result = await server.inspect_service("not-allowed.service")  # type: ignore[arg-type]
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "service is not allowlisted")


if __name__ == "__main__":
    unittest.main()
