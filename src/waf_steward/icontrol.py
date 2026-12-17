"""Thin, read-only iControl REST client (optional; not used by the CLI in v0.1).

Design:

* Only HTTP GET is possible: the transport interface has a single get() method,
  and the client exposes no write operations.
* The transport is injected, so tests use a fake and on-prem users can plug in
  their own HTTP stack (proxy, client certs, CA bundle).
* Credentials are never logged; the default transport uses token auth only if a
  token is passed in by the caller.

Endpoints used (BIG-IP iControl REST):

* GET /mgmt/tm/asm/policies                      list policies
* GET /mgmt/tm/asm/policies/{id}/urls            URL entities
* GET /mgmt/tm/asm/policies/{id}/parameters      parameter entities
* GET /mgmt/tm/asm/policies/{id}/signatures      per-policy signature settings
* GET /mgmt/tm/asm/events/requests               request log (with $filter / $top)

A full JSON policy export uses an export *task* (POST /mgmt/tm/asm/tasks/export-policy),
which creates a file on the device. It is intentionally not implemented in v0.1:
export the policy through your usual process and pass the file to the CLI.
"""

from __future__ import annotations

import json
import ssl
import urllib.parse
import urllib.request
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any, Protocol


class Transport(Protocol):
    def get(self, path: str, params: dict[str, str] | None = None) -> dict[str, Any]: ...


@dataclass
class UrllibTransport:
    """Minimal GET-only transport using the standard library."""

    base_url: str
    token: str | None = None
    verify: bool | str = True
    timeout: float = 30.0

    def __post_init__(self) -> None:
        if not self.base_url.lower().startswith(("https://", "http://")):
            raise ValueError("base_url must be an http(s) URL")

    def get(self, path: str, params: dict[str, str] | None = None) -> dict[str, Any]:
        url = self.base_url.rstrip("/") + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        req = urllib.request.Request(url, method="GET")  # noqa: S310 - scheme checked
        req.add_header("Accept", "application/json")
        if self.token:
            req.add_header("X-F5-Auth-Token", self.token)
        ctx = ssl.create_default_context(cafile=self.verify if isinstance(self.verify, str) else None)
        if self.verify is False:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        with urllib.request.urlopen(req, timeout=self.timeout, context=ctx) as resp:  # noqa: S310 - scheme checked
            return json.loads(resp.read().decode("utf-8"))


class ReadOnlyIControlClient:
    def __init__(self, transport: Transport) -> None:
        self._t = transport

    def list_policies(self) -> list[dict[str, Any]]:
        return list(self._t.get("/mgmt/tm/asm/policies").get("items", []))

    def find_policy_id(self, name: str) -> str | None:
        for p in self.list_policies():
            if p.get("name") == name or p.get("fullPath") == name:
                return str(p.get("id"))
        return None

    def _sub(self, policy_id: str, sub: str) -> list[dict[str, Any]]:
        if not policy_id.replace("-", "").replace("_", "").isalnum():
            raise ValueError("invalid policy id")
        return list(self._t.get(f"/mgmt/tm/asm/policies/{policy_id}/{sub}").get("items", []))

    def urls(self, policy_id: str) -> list[dict[str, Any]]:
        return self._sub(policy_id, "urls")

    def parameters(self, policy_id: str) -> list[dict[str, Any]]:
        return self._sub(policy_id, "parameters")

    def signatures(self, policy_id: str) -> list[dict[str, Any]]:
        return self._sub(policy_id, "signatures")

    def iter_requests(
        self, odata_filter: str | None = None, page_size: int = 500
    ) -> Iterator[dict[str, Any]]:
        skip = 0
        while True:
            params = {"$top": str(page_size), "$skip": str(skip)}
            if odata_filter:
                params["$filter"] = odata_filter
            items = self._t.get("/mgmt/tm/asm/events/requests", params).get("items", [])
            yield from items
            if len(items) < page_size:
                return
            skip += page_size
