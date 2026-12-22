#!/usr/bin/env python3
"""Zero-dependency Python 3 client for StackCaliper REST API & MCP."""

from __future__ import annotations

import json
import os
import urllib.parse
import urllib.request

BASE_URL = (os.environ.get("STACKCALIPER_BASE_URL") or os.environ.get("STACKCALIPER_URL") or "https://stackcaliper.ca").rstrip("/")
API_KEY = os.environ.get("STACKCALIPER_API_KEY", "").strip()


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _validate_base_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").lower()
    if parsed.username or parsed.password:
        raise ValueError("Credentials are forbidden in STACKCALIPER_BASE_URL.")
    if parsed.scheme == "https" and host:
        return url
    if parsed.scheme == "http" and host in {"127.0.0.1", "localhost", "::1"}:
        return url
    raise ValueError("STACKCALIPER_BASE_URL must use https:// (or http:// on loopback).")


_OPENER = urllib.request.build_opener(_NoRedirectHandler(), urllib.request.ProxyHandler({}))


def api_get(path: str, params: dict[str, str] | None = None) -> dict[str, object]:
    url = f"{_validate_base_url(BASE_URL)}{path}"
    if params:
        url = f"{url}?{urllib.parse.urlencode(params)}"
    headers = {"Accept": "application/json", "User-Agent": "StackCaliper-Python-Example/1.6"}
    if API_KEY:
        headers["Authorization"] = f"Bearer {API_KEY}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    with _OPENER.open(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def mcp_call(tool_name: str, arguments: dict[str, object]) -> dict[str, object]:
    headers = {"Content-Type": "application/json", "User-Agent": "StackCaliper-Python-Example/1.6"}
    if API_KEY:
        headers["Authorization"] = f"Bearer {API_KEY}"
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": arguments},
    }
    req = urllib.request.Request(f"{_validate_base_url(BASE_URL)}/mcp", data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")
    with _OPENER.open(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


if __name__ == "__main__":
    if not API_KEY:
        raise SystemExit("Export STACKCALIPER_API_KEY=sc_live_... (free key at https://stackcaliper.ca/account/) before running this client.")
    kevs = api_get("/api/v1/advisories", {"q": "netscaler", "only_kev": "true", "currency": "CAD", "lang": "en"})
    print(f"Matched NetScaler KEV advisories: {kevs.get('count', 0)} (total {kevs.get('total_available', 0)})")

    rec = api_get("/api/v1/benchmarks/recommend", {
        "task": "coding",
        "input_millions": "25",
        "output_millions": "5",
        "currency": "CAD",
        "current_sku": "gpt-4o",
    })
    recs = rec.get("recommendations") if isinstance(rec.get("recommendations"), list) else []
    print("Top Coding Model Recommendation:", json.dumps(recs[0] if recs else None, indent=2))

    mcp_res = mcp_call("audit_cve_and_eol", {"only_kev": True})
    if mcp_res.get("error"):
        raise RuntimeError(f"MCP tool error: {mcp_res['error']}")
    print("MCP tools/call result keys:", list((mcp_res.get("result") or {}).keys()))
