# mcp-shell-exec

This is a minimal MCP server exposing one tool, `run_command`, for unrestricted shell execution. It is meant only for disposable personal infrastructure behind an OAuth-gating reverse proxy that you control.

The hardening design uses a structured audit log written to journald and a local file, a 20MB per-stream output cap that kills the process group on overflow, process-group launch so timeouts kill the whole tree rather than only `bash`, and a 32-slot concurrency ceiling. It deliberately does no command filtering, because pretending string filters make unrestricted shell execution safe would be security theater.

To generate a bcrypt password hash for the proxy, install bcrypt with `pip install bcrypt`, then run `python3 -c 'import bcrypt, getpass; print(bcrypt.hashpw(getpass.getpass().encode(), bcrypt.gensalt()).decode())'`.

Do not point this at anything you are not prepared to lose.
