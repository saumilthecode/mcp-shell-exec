# bounded-host-tools

Source snapshot preserved before retiring the original deployment on 2026-10-09. See [deployment notes](DEPLOYMENT.md) for dependencies, proxy provenance, and excluded private state.

This MCP server exposes bounded Linux-host tools for ChatGPT:

- `run_sandboxed_shell` runs normal Bash syntax inside an OS sandbox.
- `inspect_system` reads fixed system-health views.
- `inspect_service` reads status or journal logs for the MCP backend and OAuth proxy.
- `list_directory` lists files below the connector owner's home directory.
- `read_text_file` reads bounded portions of local text files.
- `search_text` performs bounded literal searches with ripgrep.

## Sandboxed shell

The shell can read host files at their normal paths, including `/home/saumil`, so commands such as `find`, `rg`, `cat`, Git, Python, and pipelines work normally. The host filesystem is mounted read-only. Only `/home/saumil/mcp-shell-workspace` is persistently writable.

Each shell call runs through Bubblewrap and a transient systemd user service. It receives isolated user, mount, PID, IPC, UTS, cgroup, and network namespaces; no host capabilities; a synthetic `/dev`; private `/tmp` and `/run`; and limits of 768 MiB memory, 64 tasks, 200% CPU, 60 seconds, and 256 KiB per output stream. AppArmor denies network access, mounting, ptrace, credential stores, private keys, and secret-like filenames such as `.env`.

The tool advertises `readOnlyHint=false`, `destructiveHint=true`, `idempotentHint=false`, and `openWorldHint=false` because commands can change or delete files in the dedicated workspace but cannot write elsewhere or contact external systems. The five inspection tools advertise read-only, non-destructive annotations.

## Host setup

Install the distribution Bubblewrap package and load the included AppArmor profiles:

```bash
sudo apt-get install -y bubblewrap
sudo install -o root -g root -m 0644 apparmor/usr.bin.bwrap /etc/apparmor.d/usr.bin.bwrap
sudo install -o root -g root -m 0644 apparmor/mcp-shell-command /etc/apparmor.d/mcp-shell-command
sudo apparmor_parser -r /etc/apparmor.d/usr.bin.bwrap
sudo apparmor_parser -r /etc/apparmor.d/mcp-shell-command
```

The public MCP endpoint must remain behind the OAuth-gating reverse proxy. OAuth limits who can invoke a tool; the sandbox and path checks limit what an authenticated caller can do.
