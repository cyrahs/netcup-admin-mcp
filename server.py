"""netcup SCP MCP bridge for the LiteLLM MCP gateway (LiteLLM server `netcup_ops`).

The netcup Server Control Panel REST API only takes OIDC tokens from its
Keycloak realm (device-code login with the CCP customer number). There are no
API keys and no scoped sub-users: a token can do everything the account can,
including formatting disks and reinstalling servers. So this bridge keeps the
offline refresh token itself and exposes a curated set of tools: reads,
firewall policies and their assignment, rDNS, and power state. Disk format,
image installs, snapshot revert/delete, ISOs, SSH keys, user settings, root
passwords and failover IP routing are not exposed at all.

Port 8000 (mcp.s117.me/netcup, behind Cloudflare Access; LOGIN_BASE_PATH is
that prefix):
  /                 connection status and sign-in
  /auth/start       start a device-code login (POST)
  /auth/poll        try to finish it (POST, the page polls)
  /auth/logout      revoke and delete the stored token (POST)
  /auth/status      {"connected": bool} for the mcp.s117.me landing page
  /auth/keepalive   refresh the token if the last refresh is over 12 h old
                    (POST; for hosts that sleep, e.g. the Fly copy in fly/mcp)
  /healthz          liveness/readiness

Port 8001 (in-cluster only, LiteLLM; NetworkPolicy):
  /mcp              streamable HTTP MCP endpoint

The refresh token sits in $DATA_DIR/netcup.json (0600) on the PVC. netcup
drops an offline token after 30 days without use, so a background task
refreshes it once the last refresh is 12 hours old, checked by wall clock every
KEEPALIVE_CHECK_SECONDS (a suspended VM's sleep timers do not count the time it
was suspended). Every tool call is logged with its arguments.
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import html
import ipaddress
import json
import logging
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Literal

import httpx
import uvicorn
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse
from starlette.routing import Route

log = logging.getLogger("netcup-mcp")

BASE_URL = os.environ.get("NETCUP_BASE_URL", "https://www.servercontrolpanel.de").rstrip("/")
OIDC = f"{BASE_URL}/realms/scp/protocol/openid-connect"
API = f"{BASE_URL}/scp-core/api/v1"
CLIENT_ID = "scp"
SCOPE = "offline_access openid"
DATA_DIR = Path(os.environ.get("DATA_DIR", "/data"))
TOKEN_FILE = DATA_DIR / "netcup.json"
BASE_PATH = os.environ.get("LOGIN_BASE_PATH", "").rstrip("/")
LOGIN_PORT = int(os.environ.get("LOGIN_PORT", "8000"))
MCP_PORT = int(os.environ.get("MCP_PORT", "8001"))
ALLOWED_HOSTS = [
    h.strip()
    for h in os.environ.get(
        "MCP_ALLOWED_HOSTS", "netcup.mcp.svc.cluster.local,netcup.mcp.svc,127.0.0.1:*,localhost:*"
    ).split(",")
    if h.strip()
]
KEEPALIVE_SECONDS = 12 * 3600
KEEPALIVE_CHECK_SECONDS = 600
# Where tool errors send Max to sign in (the Fly copy has no public page).
SIGNIN_HINT = os.environ.get("SIGNIN_HINT", "https://mcp.s117.me/netcup")
# How long write tools follow an async SCP task before returning it as is
# (get_task reads it later). The Cloudflare MCP portal stops a call at 60 s.
TASK_WAIT_SECONDS = int(os.environ.get("TASK_WAIT_SECONDS", "90"))
HTTP_TIMEOUT = 30.0
MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$")
UUID_RE = re.compile(r"^[0-9a-fA-F-]{8,64}$")


class AuthError(Exception):
    pass


# ---------- token store ----------


class TokenStore:
    """Offline refresh token on disk, access token in memory."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.lock = asyncio.Lock()
        self.access_token = ""
        self.access_expires = 0.0
        self.user_id: int | None = None
        self.last_error = ""
        self.pending: dict[str, Any] | None = None

    def load(self) -> dict[str, Any] | None:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) and data.get("refresh_token") else None

    def save(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        os.replace(tmp, self.path)

    def delete(self) -> None:
        with contextlib.suppress(FileNotFoundError):
            self.path.unlink()
        self.access_token = ""
        self.access_expires = 0.0
        self.user_id = None

    def store(self, tok: dict[str, Any], previous: dict[str, Any] | None = None) -> None:
        now = time.time()
        data = dict(previous or {})
        data["refresh_token"] = tok.get("refresh_token") or data.get("refresh_token")
        data["refreshed_at"] = now
        data.setdefault("connected_at", now)
        self.save(data)
        self.access_token = tok["access_token"]
        self.access_expires = now + float(tok.get("expires_in", 300))
        self.last_error = ""

    async def refresh(self, client: httpx.AsyncClient) -> None:
        data = self.load()
        if not data:
            raise AuthError(f"Not signed in to netcup. Sign in at {SIGNIN_HINT}.")
        resp = await client.post(
            f"{OIDC}/token",
            data={"grant_type": "refresh_token", "client_id": CLIENT_ID, "refresh_token": data["refresh_token"]},
        )
        if resp.status_code != 200:
            self.last_error = f"Token refresh failed ({resp.status_code}): {resp.text[:200]}"
            if resp.status_code in (400, 401):
                # invalid_grant: expired or revoked; a new sign-in is needed.
                self.access_token = ""
            raise AuthError(f"{self.last_error} Sign in again at {SIGNIN_HINT}.")
        self.store(resp.json(), data)

    async def token(self, client: httpx.AsyncClient, force: bool = False) -> str:
        async with self.lock:
            if force or not self.access_token or time.time() > self.access_expires - 30:
                await self.refresh(client)
            return self.access_token


tokens = TokenStore(TOKEN_FILE)
_client: httpx.AsyncClient | None = None


def client() -> httpx.AsyncClient:
    global _client
    if _client is None:
        _client = httpx.AsyncClient(timeout=HTTP_TIMEOUT, headers={"User-Agent": "s117-netcup-mcp"})
    return _client


# ---------- SCP API ----------


async def api(method: str, path: str, *, params: dict | None = None, body: Any = None, content_type: str = "application/json") -> Any:
    c = client()
    params = {k: v for k, v in (params or {}).items() if v is not None}
    for attempt in (0, 1):
        tok = await tokens.token(c, force=attempt == 1)
        headers = {"Authorization": f"Bearer {tok}", "Accept": "application/json"}
        kwargs: dict[str, Any] = {"params": params, "headers": headers}
        if body is not None:
            headers["Content-Type"] = content_type
            kwargs["content"] = json.dumps(body)
        resp = await c.request(method, f"{API}{path}", **kwargs)
        if resp.status_code == 401 and attempt == 0:
            continue
        break
    if resp.status_code >= 400:
        raise ToolError(f"netcup API {method} {path} -> {resp.status_code}: {resp.text[:1500]}")
    if not resp.content:
        return {"status": resp.status_code}
    try:
        return resp.json()
    except ValueError:
        return {"status": resp.status_code, "body": resp.text[:4000]}


async def user_id() -> int:
    if tokens.user_id is None:
        c = client()
        tok = await tokens.token(c)
        resp = await c.get(f"{OIDC}/userinfo", headers={"Authorization": f"Bearer {tok}"})
        if resp.status_code != 200:
            raise ToolError(f"userinfo failed ({resp.status_code}): {resp.text[:300]}")
        info = resp.json()
        tokens.user_id = int(info["id"])
    return tokens.user_id


async def wait_task(task: Any) -> Any:
    """Follow an async SCP task until it ends or TASK_WAIT_SECONDS pass."""
    if not isinstance(task, dict):
        return task
    info = task.get("taskInfo") if isinstance(task.get("taskInfo"), dict) else task
    uuid = info.get("uuid")
    if not uuid:
        return task
    deadline = time.monotonic() + TASK_WAIT_SECONDS
    while info.get("state") in (None, "PENDING", "RUNNING", "WAITING_FOR_CANCEL") and time.monotonic() < deadline:
        await asyncio.sleep(3)
        info = await api("GET", f"/tasks/{uuid}")
    if "taskInfo" in task:
        return {**task, "taskInfo": info}
    return info


def _mac(mac: str) -> str:
    if not MAC_RE.match(mac):
        raise ToolError("mac must look like aa:bb:cc:dd:ee:ff (see list_interfaces)")
    return mac.lower()


def _ip(ip: str, version: int) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        raise ToolError(f"not an IP address: {ip}") from None
    if addr.version != version:
        raise ToolError(f"expected an IPv{version} address")
    return str(addr)


# ---------- read tools ----------


async def whoami() -> dict:
    """The signed-in SCP user (id, customer number, settings) and API reachability."""
    uid = await user_id()
    return {"userId": uid, "user": await api("GET", f"/users/{uid}")}


async def list_servers(q: str | None = None, ip: str | None = None, limit: int = 50, offset: int = 0) -> Any:
    """List servers. q: free-text filter (name, nickname, hostname); ip: filter by IP address."""
    return await api("GET", "/servers", params={"q": q, "ip": ip, "limit": limit, "offset": offset})


async def get_server(server_id: int, live: bool = True) -> Any:
    """One server: template, disks, interfaces, IPs, state. live=true also loads live info (power state, uptime)."""
    return await api("GET", f"/servers/{server_id}", params={"loadServerLiveInfo": str(live).lower()})


async def list_interfaces(server_id: int) -> Any:
    """Network interfaces of a server with MACs, IPs, routed IPs and rDNS. Firewall calls need the MAC."""
    return await api("GET", f"/servers/{server_id}/interfaces")


async def get_interface_firewall(server_id: int, mac: str) -> Any:
    """Firewall of one interface: attached user and copied policies, implicit ingress/egress rule, active, consistent."""
    return await api("GET", f"/servers/{server_id}/interfaces/{_mac(mac)}/firewall")


async def list_firewall_policies(q: str | None = None, limit: int = 100, offset: int = 0) -> Any:
    """The account's firewall policies with their rules."""
    uid = await user_id()
    return await api("GET", f"/users/{uid}/firewall-policies", params={"q": q, "limit": limit, "offset": offset})


async def get_firewall_policy(policy_id: int) -> Any:
    """One firewall policy with its rules."""
    uid = await user_id()
    return await api("GET", f"/users/{uid}/firewall-policies/{policy_id}")


async def list_tasks(server_id: int | None = None, state: str | None = None, limit: int = 20) -> Any:
    """Recent SCP tasks (firewall updates, power changes, ...). state: PENDING, RUNNING, FINISHED, ERROR, ..."""
    return await api("GET", "/tasks", params={"serverId": server_id, "state": state, "limit": limit})


async def get_task(uuid: str) -> Any:
    """One SCP task by UUID."""
    if not UUID_RE.match(uuid):
        raise ToolError("invalid task uuid")
    return await api("GET", f"/tasks/{uuid}")


async def server_metrics(server_id: int, kind: Literal["cpu", "disk", "network", "network/packet"] = "cpu", hours: int = 24) -> Any:
    """CPU, disk, network or packet metrics of a server over the last `hours`."""
    return await api("GET", f"/servers/{server_id}/metrics/{kind}", params={"hours": hours})


async def server_logs(server_id: int, limit: int = 50) -> Any:
    """SCP action log of one server (who changed what, when)."""
    return await api("GET", f"/servers/{server_id}/logs", params={"limit": limit})


async def list_vlans() -> Any:
    """The account's cloud vLANs."""
    uid = await user_id()
    return await api("GET", f"/users/{uid}/vlans")


async def get_rdns(ip: str) -> Any:
    """Reverse DNS entry of an IPv4 or IPv6 address."""
    version = ipaddress.ip_address(ip).version
    return await api("GET", f"/rdns/ipv{version}/{ip}")


# ---------- write tools ----------


def _rules(rules: list[dict]) -> list[dict]:
    allowed = {"description", "direction", "protocol", "action", "sources", "sourcePorts", "destinations", "destinationPorts"}
    out = []
    for r in rules:
        extra = set(r) - allowed - {"numberOfEffectiveRules"}
        if extra:
            raise ToolError(f"unknown rule fields: {sorted(extra)}")
        out.append({k: v for k, v in r.items() if k in allowed})
    return out


async def create_firewall_policy(name: str, rules: list[dict], description: str | None = None) -> Any:
    """Create a firewall policy. It does nothing until attached to an interface (set_interface_firewall).

    Each rule: {"direction": "INGRESS"|"EGRESS", "protocol": "TCP"|"UDP"|"ICMP"|"ICMPv6",
    "action": "ACCEPT"|"DROP", "sources": ["198.51.100.7/32"] (empty = any),
    "destinationPorts": "6443" or "30000-32767" (null = any), "sourcePorts", "destinations",
    "description"}. Each source/destination counts as one rule; at most 500 per policy.
    """
    uid = await user_id()
    body = {"name": name, "description": description, "rules": _rules(rules)}
    return await api("POST", f"/users/{uid}/firewall-policies", body=body)


async def update_firewall_policy(policy_id: int, name: str, rules: list[dict], description: str | None = None) -> Any:
    """Replace a policy's name, description and full rule list (get_firewall_policy first and send all
    rules you want to keep). Servers using the policy are updated by an async task, which this waits for."""
    uid = await user_id()
    body = {"name": name, "description": description, "rules": _rules(rules)}
    return await wait_task(await api("PUT", f"/users/{uid}/firewall-policies/{policy_id}", body=body))


async def delete_firewall_policy(policy_id: int) -> Any:
    """Delete a firewall policy. netcup refuses while it is attached to an interface."""
    uid = await user_id()
    return await api("DELETE", f"/users/{uid}/firewall-policies/{policy_id}")


async def set_interface_firewall(server_id: int, mac: str, user_policy_ids: list[int], copied_policy_ids: list[int] | None = None, active: bool = True) -> Any:
    """Set which policies apply to one interface, replacing the current list (get_interface_firewall
    first). copied_policy_ids defaults to the copied policies already attached. active=false turns the
    firewall off for the interface. Waits for the async task."""
    mac = _mac(mac)
    if copied_policy_ids is None:
        current = await api("GET", f"/servers/{server_id}/interfaces/{mac}/firewall")
        copied_policy_ids = [p["id"] for p in current.get("copiedPolicies", []) if "id" in p]
    body = {
        "userPolicies": [{"id": int(i)} for i in user_policy_ids],
        "copiedPolicies": [{"id": int(i)} for i in copied_policy_ids],
        "active": active,
    }
    return await wait_task(await api("PUT", f"/servers/{server_id}/interfaces/{mac}/firewall", body=body))


async def reapply_interface_firewall(server_id: int, mac: str) -> Any:
    """Reapply an interface's firewall (needed when a policy update timed out, consistent=false)."""
    return await wait_task(await api("POST", f"/servers/{server_id}/interfaces/{_mac(mac)}/firewall:reapply"))


async def set_rdns(ip: str, rdns: str) -> Any:
    """Set the reverse DNS name of one of the account's IPv4 or IPv6 addresses."""
    version = ipaddress.ip_address(ip).version
    return await api("POST", f"/rdns/ipv{version}", body={"ip": _ip(ip, version), "rdns": rdns})


async def delete_rdns(ip: str) -> Any:
    """Remove the reverse DNS entry of an address."""
    version = ipaddress.ip_address(ip).version
    return await api("DELETE", f"/rdns/ipv{version}/{_ip(ip, version)}")


async def set_server_state(server_id: int, state: Literal["ON", "OFF", "SUSPENDED"], option: Literal["POWERCYCLE", "RESET", "POWEROFF"] | None = None) -> Any:
    """Power a server on, shut it down (OFF = ACPI shutdown; option POWEROFF = hard off) or suspend it;
    ON with option POWERCYCLE or RESET restarts it. Rebooting a k3s worker for more than ~5 minutes
    evicts its pods onto nas-us; never do this unless the user asked for it."""
    if option in ("POWERCYCLE", "RESET") and state != "ON":
        raise ToolError("POWERCYCLE and RESET go with state ON")
    if option == "POWEROFF" and state != "OFF":
        raise ToolError("POWEROFF goes with state OFF")
    return await wait_task(
        await api("PATCH", f"/servers/{server_id}", params={"stateOption": option}, body={"state": state}, content_type="application/merge-patch+json")
    )


READ_TOOLS = [
    whoami, list_servers, get_server, list_interfaces, get_interface_firewall, list_firewall_policies,
    get_firewall_policy, list_tasks, get_task, server_metrics, server_logs, list_vlans, get_rdns,
]
WRITE_TOOLS = [
    create_firewall_policy, update_firewall_policy, delete_firewall_policy, set_interface_firewall,
    reapply_interface_firewall, set_rdns, delete_rdns, set_server_state,
]

INSTRUCTIONS = f"""netcup Server Control Panel (SCP) for the account that hosts the k3s nodes nas-us,
nas-us-1 and nas-us-2. Read tools: servers, interfaces, firewall state and policies, tasks, metrics,
logs, vLANs, rDNS. Write tools: firewall policies and their assignment to interfaces, rDNS, power
state. Use write tools only for what the user asked for.

netcup firewall model: rules live in policies (list_firewall_policies); each public interface of a
server (list_interfaces, by MAC) has a list of attached policies plus an implicit rule
(get_interface_firewall). Updates replace whole lists: read first, change, write back. Firewall
and power changes run as async tasks; the write tools wait up to {TASK_WAIT_SECONDS} s and return the task; if it is
still running then, follow it with get_task."""


def _audited(fn: Any) -> Any:
    @functools.wraps(fn)
    async def wrapper(*args: Any, **kwargs: Any) -> Any:
        started = time.monotonic()
        outcome = "ok"
        try:
            return await fn(*args, **kwargs)
        except AuthError as exc:
            outcome = f"auth: {exc}"
            raise ToolError(str(exc)) from None
        except ToolError as exc:
            outcome = f"refused: {exc}"
            raise
        except Exception as exc:
            outcome = f"error: {exc!r}"
            log.exception("tool %s failed", fn.__name__)
            raise ToolError(f"{fn.__name__} failed: {exc!r}") from None
        finally:
            entry = {"tool": fn.__name__, "args": kwargs, "outcome": outcome[:300], "seconds": round(time.monotonic() - started, 2)}
            log.info("call %s", json.dumps(entry, ensure_ascii=False, default=str))

    return wrapper


def build_mcp() -> FastMCP:
    mcp = FastMCP(
        name="netcup_ops",
        instructions=INSTRUCTIONS,
        streamable_http_path="/mcp",
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True, allowed_hosts=ALLOWED_HOSTS, allowed_origins=[]
        ),
    )
    for fn in READ_TOOLS:
        mcp.add_tool(_audited(fn), annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=True))
    for fn in WRITE_TOOLS:
        mcp.add_tool(_audited(fn), annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=True))
    return mcp


# ---------- sign-in pages ----------

_STYLE = """
body{font:15px/1.5 system-ui,sans-serif;max-width:680px;margin:2rem auto;padding:0 1rem;color:#222}
h1{font-size:1.4rem}button{padding:.5rem 1rem;font:inherit;cursor:pointer}.nav{margin:0 0 1rem}
.ok{color:#176b2c}.err{color:#b3261e}.box{border:1px solid #ddd;border-radius:6px;padding:1rem;margin:1rem 0}
.code{font:600 1.6rem monospace;letter-spacing:.15em}code{word-break:break-all}form{display:inline}
@media (prefers-color-scheme:dark){body{background:#161616;color:#ddd}.box{border-color:#444}a{color:#8ab4f8}
.ok{color:#6fcf87}.err{color:#f28b82}}
"""


def _page(body: str, status: int = 200) -> HTMLResponse:
    doc = (
        "<!doctype html><html><head><meta charset=utf-8>"
        '<meta name=viewport content="width=device-width,initial-scale=1">'
        f'<base href="{html.escape(BASE_PATH)}/">'
        f"<title>netcup MCP</title><style>{_STYLE}</style></head><body>"
        '<p class=nav><a href="/">&larr; All MCP servers</a></p>'
        f"<h1>netcup SCP MCP</h1>{body}</body></html>"
    )
    return HTMLResponse(doc, status_code=status, headers={"Cache-Control": "no-store"})


def _status_html() -> str:
    data = tokens.load()
    if not data:
        msg = '<p class="err">Not connected.</p>'
    else:
        since = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(data.get("connected_at", 0)))
        last = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(data.get("refreshed_at", 0)))
        msg = f'<p class="ok">Connected since {since}; token last refreshed {last} (kept alive every 12 h).</p>'
    if tokens.last_error:
        msg += f'<p class="err">{html.escape(tokens.last_error)}</p>'
    return msg


def _home(notice: str = "") -> HTMLResponse:
    connected = tokens.load() is not None
    pending = ""
    p = tokens.pending
    if p and time.time() < p["expires_at"]:
        link = html.escape(p["verification_uri_complete"])
        pending = (
            '<div class="box"><p>Open this link, sign in with your CCP customer number and confirm the code:</p>'
            f'<p><a href="{link}" target="_blank" rel="noopener">{link}</a></p>'
            f'<p class="code">{html.escape(p["user_code"])}</p>'
            '<p id="poll">Waiting for confirmation…</p></div>'
            "<script>(async function poll(){try{const r=await fetch('auth/poll',{method:'POST'});"
            "const j=await r.json();if(j.done){location.href='./';return}"
            "if(j.error){document.getElementById('poll').textContent=j.error;return}}catch(e){}"
            "setTimeout(poll,5000)})()</script>"
        )
    actions = (
        '<form method="post" action="auth/start"><button>'
        + ("Sign in again" if connected else "Sign in with netcup")
        + "</button></form> "
    )
    if connected:
        actions += '<form method="post" action="auth/logout"><button>Sign out</button></form>'
    return _page(
        notice
        + _status_html()
        + pending
        + f"<p>{actions}</p>"
        + "<p>The bridge stores only the offline refresh token and exposes a curated tool set "
        "(reads, firewall, rDNS, power) to LiteLLM as <code>netcup_ops</code>.</p>"
    )


async def home(_request: Request) -> HTMLResponse:
    return _home()


async def auth_start(_request: Request) -> HTMLResponse:
    resp = await client().post(f"{OIDC}/auth/device", data={"client_id": CLIENT_ID, "scope": SCOPE})
    if resp.status_code != 200:
        return _page(f'<p class="err">Device login failed ({resp.status_code}): {html.escape(resp.text[:300])}</p>', 502)
    d = resp.json()
    tokens.pending = {
        "device_code": d["device_code"],
        "user_code": d["user_code"],
        "verification_uri_complete": d.get("verification_uri_complete") or d["verification_uri"],
        "expires_at": time.time() + float(d.get("expires_in", 600)),
    }
    return _home()


async def auth_poll(_request: Request) -> JSONResponse:
    p = tokens.pending
    if not p:
        return JSONResponse({"done": tokens.load() is not None})
    if time.time() > p["expires_at"]:
        tokens.pending = None
        return JSONResponse({"error": "The code expired. Start the sign-in again."})
    resp = await client().post(
        f"{OIDC}/token",
        data={"grant_type": "urn:ietf:params:oauth:grant-type:device_code", "client_id": CLIENT_ID, "device_code": p["device_code"]},
    )
    if resp.status_code == 200:
        tokens.store(resp.json())
        tokens.pending = None
        tokens.user_id = None
        log.info("signed in")
        return JSONResponse({"done": True})
    err = resp.json().get("error", "") if resp.headers.get("content-type", "").startswith("application/json") else ""
    if err in ("authorization_pending", "slow_down"):
        return JSONResponse({"done": False})
    tokens.pending = None
    return JSONResponse({"error": f"Sign-in failed: {err or resp.status_code}"})


async def auth_logout(_request: Request) -> HTMLResponse:
    data = tokens.load()
    if data:
        with contextlib.suppress(httpx.HTTPError):
            await client().post(
                f"{OIDC}/revoke",
                data={"client_id": CLIENT_ID, "token": data["refresh_token"], "token_type_hint": "refresh_token"},
            )
    tokens.delete()
    log.info("signed out")
    return _home('<p class="ok">Signed out.</p>')


async def auth_status(_request: Request) -> JSONResponse:
    return JSONResponse({"connected": tokens.load() is not None and not tokens.last_error}, headers={"Cache-Control": "no-store"})


async def healthz(_request: Request) -> JSONResponse:
    return JSONResponse({"ok": True})


def build_login_app() -> Starlette:
    return Starlette(
        routes=[
            Route("/", home),
            Route("/auth/start", auth_start, methods=["POST"]),
            Route("/auth/poll", auth_poll, methods=["POST"]),
            Route("/auth/logout", auth_logout, methods=["POST"]),
            Route("/auth/status", auth_status),
            Route("/auth/keepalive", auth_keepalive, methods=["POST"]),
            Route("/healthz", healthz),
        ]
    )


async def refresh_if_stale() -> str:
    """Refresh the offline token once its last refresh is KEEPALIVE_SECONDS old."""
    data = tokens.load()
    if not data:
        return "signed_out"
    if time.time() - float(data.get("refreshed_at", 0)) < KEEPALIVE_SECONDS:
        return "fresh"
    try:
        await tokens.token(client(), force=True)
    except Exception as exc:  # noqa: BLE001
        log.warning("keepalive refresh failed: %s", exc)
        return "failed"
    log.info("keepalive refresh ok")
    return "refreshed"


async def keepalive() -> None:
    """Keep the offline token alive so netcup's 30-day idle limit never hits.

    Checked by wall clock, not by one long sleep: on a VM that suspends (Fly
    auto-suspend) the sleep timer stops while suspended, so a 12 h sleep could
    span weeks. POST /auth/keepalive does the same check on demand.
    """
    while True:
        await refresh_if_stale()
        await asyncio.sleep(KEEPALIVE_CHECK_SECONDS)


async def auth_keepalive(_request: Request) -> JSONResponse:
    result = await refresh_if_stale()
    return JSONResponse({"result": result}, status_code=502 if result == "failed" else 200)


async def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s", stream=sys.stderr)
    logging.getLogger("mcp").setLevel(logging.WARNING)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    mcp = build_mcp()
    mcp_app = mcp.streamable_http_app()
    servers = [
        uvicorn.Server(uvicorn.Config(build_login_app(), host="0.0.0.0", port=LOGIN_PORT, log_level="warning", proxy_headers=False)),
        uvicorn.Server(uvicorn.Config(mcp_app, host="0.0.0.0", port=MCP_PORT, log_level="warning")),
    ]
    task = asyncio.create_task(keepalive())
    try:
        await asyncio.gather(*(s.serve() for s in servers))
    finally:
        task.cancel()


if __name__ == "__main__":
    asyncio.run(main())
