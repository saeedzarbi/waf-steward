"""Minimal OpenAPI 2/3 reader: endpoints and their parameters.

JSON is supported out of the box; YAML needs PyYAML (pip install "waf-steward[yaml]").
Only local "$ref"s (#/...) are resolved.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")


@dataclass
class SpecParam:
    name: str
    location: str  # query / path / header / cookie / body / formData
    type: str | None = None
    format: str | None = None
    max_length: int | None = None


@dataclass
class SpecEndpoint:
    method: str
    path: str
    params: list[SpecParam] = field(default_factory=list)


def _resolve(doc: dict[str, Any], node: Any, depth: int = 0) -> Any:
    if depth > 10 or not isinstance(node, dict) or "$ref" not in node:
        return node
    ref = str(node["$ref"])
    if not ref.startswith("#/"):
        return {}
    cur: Any = doc
    for part in ref[2:].split("/"):
        cur = cur.get(part.replace("~1", "/").replace("~0", "~"), {}) if isinstance(cur, dict) else {}
    return _resolve(doc, cur, depth + 1)


def _schema_params(doc: dict[str, Any], schema: Any, location: str) -> list[SpecParam]:
    schema = _resolve(doc, schema)
    out = []
    if isinstance(schema, dict):
        for name, prop in (schema.get("properties") or {}).items():
            prop = _resolve(doc, prop)
            prop = prop if isinstance(prop, dict) else {}
            out.append(
                SpecParam(str(name), location, prop.get("type"), prop.get("format"), prop.get("maxLength"))
            )
    return out


def parse_openapi(doc: dict[str, Any]) -> list[SpecEndpoint]:
    endpoints: list[SpecEndpoint] = []
    base = ""
    if "swagger" in doc:
        base = str(doc.get("basePath") or "").rstrip("/")
    for path, item in (doc.get("paths") or {}).items():
        item = _resolve(doc, item)
        if not isinstance(item, dict):
            continue
        shared = item.get("parameters") or []
        for method in HTTP_METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            ep = SpecEndpoint(method.upper(), base + str(path))
            for p in list(shared) + list(op.get("parameters") or []):
                p = _resolve(doc, p)
                if not isinstance(p, dict) or "name" not in p:
                    continue
                if p.get("in") == "body":
                    ep.params.extend(_schema_params(doc, p.get("schema"), "body"))
                    continue
                schema = _resolve(doc, p.get("schema") or p)
                schema = schema if isinstance(schema, dict) else {}
                ep.params.append(
                    SpecParam(
                        str(p["name"]),
                        str(p.get("in", "query")),
                        schema.get("type"),
                        schema.get("format"),
                        schema.get("maxLength"),
                    )
                )
            body = _resolve(doc, op.get("requestBody") or {})
            for ctype, media in ((body or {}).get("content") or {}).items():
                if "json" in ctype or "form" in ctype:
                    ep.params.extend(_schema_params(doc, (media or {}).get("schema"), "body"))
            endpoints.append(ep)
    return endpoints


def load_openapi(path: str | Path) -> list[SpecEndpoint]:
    text = Path(path).read_text(encoding="utf-8")
    if str(path).endswith((".yaml", ".yml")):
        try:
            import yaml  # type: ignore[import-untyped]
        except ImportError as exc:  # pragma: no cover - depends on environment
            raise RuntimeError('YAML specs need PyYAML: pip install "waf-steward[yaml]"') from exc
        doc = yaml.safe_load(text)
    else:
        doc = json.loads(text)
    if not isinstance(doc, dict):
        raise ValueError("OpenAPI document must be an object")
    return parse_openapi(doc)
