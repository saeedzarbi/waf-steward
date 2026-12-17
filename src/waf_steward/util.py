"""Small shared helpers: path templating, evidence building, hashing."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path

from waf_steward.masking import safe_sample
from waf_steward.models import Evidence, RequestRecord

_ID_SEGMENT = re.compile(
    r"^(?:\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"|[0-9a-fA-F]{16,}|[A-Za-z0-9_\-]{24,})$"
)


def path_template(path: str) -> str:
    """Collapse identifier-like path segments: /api/accounts/123 -> /api/accounts/{id}."""
    segs = path.split("/")
    return "/".join("{id}" if s and _ID_SEGMENT.match(s) else s for s in segs) or "/"


def template_to_wildcard(template: str) -> str:
    return re.sub(r"\{[^/}]+\}", "*", template)


def template_matches(template: str, path: str) -> bool:
    """True if a {param}-style template (OpenAPI or ours) matches a path or template."""
    rx = "^" + re.sub(r"\\\{[^/}]+\\\}", r"[^/]+", re.escape(template)) + "$"
    if re.match(rx, path):
        return True
    return path_template(path) == path_template(template) or re.sub(
        r"\{[^/}]+\}", "{id}", template
    ) == re.sub(r"\{[^/}]+\}", "{id}", path)


def protocol_of(record: RequestRecord) -> str:
    return "https"


def fmt_time(t: datetime | None) -> str | None:
    return t.isoformat(sep=" ") if t else None


def build_evidence(
    records: Iterable[RequestRecord],
    sample_texts: Iterable[str] = (),
    max_samples: int = 3,
) -> Evidence:
    recs = list(records)
    times = sorted(r.time for r in recs if r.time)
    ev = Evidence(
        count=len(recs),
        distinct_clients=len({r.client_ip for r in recs if r.client_ip}),
        first_seen=fmt_time(times[0]) if times else None,
        last_seen=fmt_time(times[-1]) if times else None,
    )
    seen: set[str] = set()
    for s in sample_texts:
        masked = safe_sample(s)
        if masked not in seen:
            seen.add(masked)
            ev.samples.append(masked)
        if len(ev.samples) >= max_samples:
            break
    ev.support_ids = [r.support_id for r in recs if r.support_id][:5]
    return ev


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def short_hash(*parts: object) -> str:
    return hashlib.sha1("|".join(map(str, parts)).encode()).hexdigest()[:8]
