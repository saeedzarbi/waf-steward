"""Built-in adapters. F5 remains the default for backwards compatibility."""

from waf_steward.adapters.base import BaseWAFAdapter
from waf_steward.adapters.f5 import F5Adapter
from waf_steward.adapters.modsecurity import ModSecurityAdapter

ADAPTERS = {"f5": F5Adapter, "modsecurity": ModSecurityAdapter}


def get_adapter(name: str) -> BaseWAFAdapter:
    try:
        return ADAPTERS[name]()
    except KeyError:
        raise ValueError(f"unknown WAF adapter: {name}") from None
