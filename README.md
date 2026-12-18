# netcup_ops

MCP access to the netcup Server Control Panel (SCP) for the account that hosts
nas-us, nas-us-1 and nas-us-2, through the LiteLLM gateway
(`https://llm.s117.me/mcp/netcup_ops`). `server.py` is a small bridge on the
official `mcp` SDK; there is no upstream server worth running (netcup's own
`/api/v1/openapi/mcp` only explains the API, and the community servers are
stdio-only with a generic "call any endpoint" tool).

## Sign-in

The SCP REST API only accepts OIDC tokens from its Keycloak realm, obtained
with a device-code login using the CCP customer number. There are no API keys
and no scoped sub-users. Open <https://mcp.s117.me/netcup>, press **Sign in
with netcup**, open the link and confirm the code. The bridge keeps only the
offline refresh token, in `/data/netcup.json` (0600) on the `netcup-data`
PVC.

netcup drops an offline token after 30 days without use, so the bridge
refreshes it once the last refresh is 12 hours old (checked by wall clock every
10 minutes; `POST /auth/keepalive` does the same on demand, for the Fly copy in
`fly/` that sleeps between calls). If it is ever revoked or expired, tool calls say
so and the portal card turns red; sign in again. **Sign out** revokes the
token at netcup and deletes it.

Optional hardening: in the SCP, restrict REST API access to the three nodes'
public IPs (the pod can run on any of them).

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
are async SCP tasks; the write tools wait up to `TASK_WAIT_SECONDS` (45 s in
`deployment.yaml`, under the Cloudflare portal's 60 s limit) and return the task,
which `get_task` follows from there
(LiteLLM `timeout: 150`). Every call is logged with its arguments
(`kubectl -n mcp logs deploy/netcup`).

## Network

The MCP port (8001, Service port 80) is reachable only from the `litellm`
namespace (NetworkPolicy); the sign-in port 8000 is routed at
`mcp.s117.me/netcup` behind Cloudflare Access.

## Update dependencies

Dependencies live in the image `ghcr.io/cyrahs/nas-mcp:netcup`, built from
`netcup/requirements.txt` in [cyrahs/nas-mcp](https://github.com/cyrahs/nas-mcp)
(see its README to regenerate the lock). Flux rolls the pod when the tag moves.
