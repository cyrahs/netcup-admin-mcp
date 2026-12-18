# netcup-admin-mcp

MCP server for the netcup Server Control Panel (SCP) REST API: servers,
firewall policies, rDNS, power state, tasks, metrics and logs. `server.py` is
a small bridge on the official `mcp` SDK (Streamable HTTP). netcup's own
`/api/v1/openapi/mcp` only explains the API, and the community servers are
stdio-only with a generic "call any endpoint" tool.

Image: `ghcr.io/<owner>/netcup-admin-mcp`, tags `latest` (moves with `main`)
and `sha-<commit>`, built by `.github/workflows/build.yml`. Deployed from
[charys117/nas-gitops](https://github.com/charys117/nas-gitops): the cluster
copy in `apps/mcp/netcup` and the Fly.io copy in `fly/mcp`.

## Run

| Port | Serves |
|---|---|
| 8000 | sign-in page (`LOGIN_BASE_PATH` + `/`), `/healthz`, `POST /auth/keepalive` |
| 8001 | MCP at `/mcp` |

| Variable | Default | Meaning |
|---|---|---|
| `DATA_DIR` | `/data` | where the refresh token lives (`netcup.json`, 0600); mount a volume |
| `LOGIN_BASE_PATH` | empty | path prefix of the sign-in page behind a proxy |
| `LOGIN_PORT` / `MCP_PORT` | `8000` / `8001` | listen ports |
| `MCP_ALLOWED_HOSTS` | see `server.py` | Host headers the MCP transport accepts (others get 421) |
| `SIGNIN_HINT` | `https://mcp.s117.me/netcup` | where tool errors tell you to sign in |
| `TASK_WAIT_SECONDS` | `90` | how long write tools wait for an SCP task |
| `NETCUP_BASE_URL` | `https://www.servercontrolpanel.de` | SCP base URL |

The sign-in port has no auth of its own: keep it private or behind an
access proxy.

## Sign-in

The SCP REST API only accepts OIDC tokens from its Keycloak realm, obtained
with a device-code login using the CCP customer number. There are no API keys
and no scoped sub-users. Open the sign-in page, press **Sign in with netcup**,
open the link and confirm the code. The server keeps only the offline refresh
token, in `$DATA_DIR/netcup.json`.

netcup drops an offline token after 30 days without use, so the server
refreshes it once the last refresh is 12 hours old (checked by wall clock every
10 minutes; `POST /auth/keepalive` does the same on demand, for copies that
sleep between calls). If it is ever revoked or expired, tool calls say so;
sign in again. **Sign out** revokes the token at netcup and deletes it.

Optional hardening: in the SCP, restrict REST API access to the egress IPs
the server runs from.

## Tools

A token can do anything the account can, so the bridge, not netcup, decides
what is exposed.

| Kind | Tools |
|---|---|
| Read | `whoami`, `list_servers`, `get_server`, `list_interfaces`, `get_interface_firewall`, `list_firewall_policies`, `get_firewall_policy`, `list_tasks`, `get_task`, `server_metrics`, `server_logs`, `list_vlans`, `get_rdns` |
| Write | `create_firewall_policy`, `update_firewall_policy`, `delete_firewall_policy`, `set_interface_firewall`, `reapply_interface_firewall`, `set_rdns`, `delete_rdns`, `set_server_state` |
| Not exposed | disk format, image / user-image install, snapshots, ISOs, SSH keys, user settings, root password, failover IP routing, storage optimization |

netcup firewall model: rules live in policies; each public interface (by MAC)
has a list of attached user policies and copied policies plus an implicit
ingress/egress rule. Updates replace whole lists. Firewall and power changes
are async SCP tasks; the write tools wait up to `TASK_WAIT_SECONDS` (set it to 45 s behind a
Cloudflare MCP portal, whose limit is 60 s) and return the task,
which `get_task` follows from there. Every call is logged with its arguments.

## Update dependencies

Edit `requirements.in`, then regenerate the hash-locked `requirements.txt`:

```sh
uv pip compile --generate-hashes --universal --python-version 3.12 requirements.in -o requirements.txt --no-header
```

History: `server.py` and this README come from `apps/mcp/netcup` in
charys117/nas-gitops (history kept); the lock file from `netcup/` in
cyrahs/nas-mcp.
