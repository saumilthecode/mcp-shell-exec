# Retired deployment snapshot

This repository preserves the custom source and reusable configuration from the deployment retired on 2026-10-09. It is not a currently running endpoint or a claim of a complete security review.

## Components

- `codex-mcp-tunnel`: this repository's Python backend, tests, and AppArmor profiles.
- `mcp-oauth-proxy`: an upstream compiled proxy plus private deployment state, not a separate custom source repository. Its reusable launcher and service examples are under `proxy/` and `systemd/`.
- `mcp-shell-workspace`: an otherwise empty writable workspace; `workspace/.gitkeep` records its scaffold. The backend creates the actual workspace under the service user's home.

The retired Python environment used Python 3.14, `mcp==1.28.1`, and `pydantic==2.13.4`. These are observed direct dependency versions, not a complete transitive lockfile. Use a dedicated virtual environment for any future deployment and review dependency compatibility before enabling a service.

The proxy binary's embedded Go build metadata identifies `github.com/sigbit/mcp-auth-proxy/v2` version `v2.10.2`, revision `c8868adee557e793b73c7e8a3b3d37e080854c20`, built with Go 1.26.3 for Linux ARM64. Obtain any replacement from that upstream project's reviewed release or source. The binary is not committed here.

## Private state excluded

Live launcher configuration, passwords and password hashes, TLS/private keys, OAuth databases and signing secrets, audit logs, Python environments, and caches are deliberately excluded from this public repository. They must not be copied into a future commit. Old credentials are not required to rebuild the code; provision fresh credentials for any new deployment.

## Deployment-specific assumptions

The supplied examples use `YOUR_USER` and `YOUR_HOST`. Some source descriptions, tests, and AppArmor rules still reference the original `/home/saumil` deployment. Review all paths before using another account. The systemd backend example expects a repository-local `.venv`; the retired host instead used a separate Python 3.14 environment via a systemd drop-in.

The command sandbox requires a functioning systemd user manager, Bubblewrap, and loaded AppArmor policy. The general Bubblewrap profile may be shared with other applications; do not remove or overwrite a host's existing policy without checking its ownership and consumers. Keep the backend on loopback and do not expose it without independently configured authentication.

## Snapshot verification

Before removal, 12 local path-policy, tool-contract, bounded-read, and fixed-diagnostic tests passed. The two sandbox integration tests were not rerun for this archival task. This preserves the existing implementation; it is not a new end-to-end deployment certification.
