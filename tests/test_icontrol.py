from __future__ import annotations

import pytest

from waf_steward.icontrol import ReadOnlyIControlClient, UrllibTransport


class FakeTransport:
    def __init__(self, pages):
        self.pages = pages
        self.calls = []

    def get(self, path, params=None):
        self.calls.append((path, dict(params or {})))
        if path == "/mgmt/tm/asm/policies":
            return {"items": [{"name": "ebank_portal", "fullPath": "/Common/ebank_portal", "id": "AbC-123"}]}
        if path.endswith("/urls"):
            return {"items": [{"name": "/a"}]}
        if path == "/mgmt/tm/asm/events/requests":
            skip = int(params["$skip"])
            return {
                "items": self.pages[skip // int(params["$top"])]
                if skip // int(params["$top"]) < len(self.pages)
                else []
            }
        return {"items": []}


def test_policy_lookup_and_subcollections():
    t = FakeTransport([])
    c = ReadOnlyIControlClient(t)
    assert c.find_policy_id("/Common/ebank_portal") == "AbC-123"
    assert c.find_policy_id("nope") is None
    assert c.urls("AbC-123") == [{"name": "/a"}]
    assert ("/mgmt/tm/asm/policies/AbC-123/urls", {}) in t.calls


def test_paging_and_filter():
    t = FakeTransport([[{"id": 1}, {"id": 2}], [{"id": 3}]])
    c = ReadOnlyIControlClient(t)
    items = list(c.iter_requests("requestStatus eq 'blocked'", page_size=2))
    assert [i["id"] for i in items] == [1, 2, 3]
    assert t.calls[0][1]["$filter"] == "requestStatus eq 'blocked'"


def test_rejects_path_injection():
    with pytest.raises(ValueError):
        ReadOnlyIControlClient(FakeTransport([])).urls("../../sys/config")


def test_client_has_no_write_methods():
    public = [m for m in dir(ReadOnlyIControlClient) if not m.startswith("_")]
    assert not any(
        w in m for m in public for w in ("post", "put", "patch", "delete", "apply", "update", "create")
    )


def test_transport_requires_http_scheme():
    with pytest.raises(ValueError):
        UrllibTransport("file:///etc/passwd")
    assert UrllibTransport("https://bigip.example.test").base_url.startswith("https://")
