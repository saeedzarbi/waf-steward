"""Parsers for F5 ASM request logs.

Supported formats (auto-detected, see :func:`load_requests`):

1. **JSON Lines / JSON array** using ASM remote-logging field names
   (attack_type, date_time, ip_client, method, uri, query_string, request,
   request_status, response_code, policy_name, sig_ids, sig_names, support_id,
   violations, violation_details, sub_violations, ...). This is what most SIEM
   pipelines (syslog -> Logstash/Fluentd -> JSON) produce from an ASM logging
   profile with the default or a custom storage format.
2. **Key=value remote logging lines**, e.g. the Splunk storage format
   (f5_asm=Splunk-F5-ASM,attack_type="...",ip_client=...,req_status="...",...).
   Short Splunk aliases (req_status, query_str, req, violate_details, ...) are
   accepted, and a syslog prefix before the first key is ignored.
3. **CSV** with a header row using either of the naming schemes above.
4. **iControl REST** event JSON ({"items": [...]}) from /mgmt/tm/asm/events/requests
   is accepted with tolerant camelCase aliases (requestStatus, clientIp, uri,
   queryString, supportId, ...). Field names there vary between versions, so
   this path is best effort.

violation_details is the XML document ASM puts in remote logs (BAD_MSG /
request-violations / violation). We read viol_name, context, parameter_data
(name/value, base64), sig_data (sig_id, kw_data buffer/offset/length, base64) and
any *meta_char* element. When a signature match has no parameter_data, the
parameter is recovered from the kw_data buffer and offset when the buffer looks
like a name=value&... string.

Optional enrichment columns that are not native ASM fields but are handy when
logs were pre-processed: parameter, parameter_value, host, content_type.

Raw values are kept in memory only, for deterministic classification. Anything
written out goes through waf_steward.masking first.
"""

from __future__ import annotations

import base64
import binascii
import csv
import io
import json
import re
import warnings
import xml.etree.ElementTree as ET
from collections.abc import Iterable, Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from waf_steward.models import RequestRecord, Violation

# Human-readable violation names (as written by remote logging) -> internal codes.
VIOLATION_NAME_MAP = {
    "attack signature detected": "VIOL_ATTACK_SIGNATURE",
    "illegal meta character in value": "VIOL_PARAMETER_VALUE_METACHAR",
    # Older BIG-IP versions (seen in the IBM QRadar ASM sample events) use this wording.
    "illegal meta character in parameter value": "VIOL_PARAMETER_VALUE_METACHAR",
    "illegal meta character in parameter name": "VIOL_PARAMETER_NAME_METACHAR",
    "illegal meta character in header": "VIOL_HEADER_METACHAR",
    "illegal meta character in url": "VIOL_URL_METACHAR",
    "illegal parameter value length": "VIOL_PARAMETER_VALUE_LENGTH",
    "illegal parameter data type": "VIOL_PARAMETER_DATA_TYPE",
    "illegal parameter numeric value": "VIOL_PARAMETER_NUMERIC_VALUE",
    "illegal parameter": "VIOL_PARAMETER",
    "illegal empty parameter value": "VIOL_PARAMETER_EMPTY_VALUE",
    "illegal repeated parameter name": "VIOL_PARAMETER_REPEATED",
    "illegal base64 value": "VIOL_PARAMETER_VALUE_BASE64",
    "illegal url": "VIOL_URL",
    "illegal url length": "VIOL_URL_LENGTH",
    "illegal file type": "VIOL_FILETYPE",
    "illegal method": "VIOL_METHOD",
    "illegal request length": "VIOL_REQUEST_LENGTH",
    "illegal query string length": "VIOL_QUERY_STRING_LENGTH",
    "illegal post data length": "VIOL_POST_DATA_LENGTH",
    "illegal header length": "VIOL_HEADER_LENGTH",
    "illegal cookie length": "VIOL_COOKIE_LENGTH",
    "http protocol compliance failed": "VIOL_HTTP_PROTOCOL",
    "evasion technique detected": "VIOL_EVASION",
    "malformed json data": "VIOL_JSON_MALFORMED",
    "malformed xml data": "VIOL_XML_MALFORMED",
    "json data does not comply with format settings": "VIOL_JSON_FORMAT",
    "xml data does not comply with format settings": "VIOL_XML_FORMAT",
    "modified asm cookie": "VIOL_ASM_COOKIE_MODIFIED",
    "modified domain cookie(s)": "VIOL_COOKIE_MODIFIED",
    "threat campaign detected": "VIOL_THREAT_CAMPAIGN",
    "request length exceeds defined buffer size": "VIOL_REQUEST_MAX_LENGTH",
    "illegal request content type": "VIOL_URL_CONTENT_TYPE",
    "csrf attack detected": "VIOL_CSRF",
}

_ALIASES: dict[str, tuple[str, ...]] = {
    "date_time": ("date_time", "dateTime", "time", "timestamp", "@timestamp", "requestDatetime"),
    "ip_client": ("ip_client", "clientIp", "client_ip", "src_ip", "ip", "source_ip"),
    "method": ("method", "http_method"),
    "uri": ("uri", "url", "path"),
    "query_string": ("query_string", "query_str", "queryString", "qs"),
    "request": ("request", "req", "rawRequest", "request_raw"),
    "request_status": ("request_status", "req_status", "requestStatus", "status"),
    "response_code": ("response_code", "resp_code", "responseCode"),
    "policy_name": ("policy_name", "policyName", "policy"),
    "sig_ids": ("sig_ids", "sigIds", "signature_ids"),
    "sig_names": ("sig_names", "sigNames", "signature_names"),
    "support_id": ("support_id", "supportId", "id"),
    "violations": ("violations", "violation"),
    "violation_details": ("violation_details", "violate_details", "violationDetails"),
    "attack_type": ("attack_type", "attackType", "attack_types"),
    # Not "hostname": in ASM logs that is the BIG-IP system name (unit_hostname), not the Host header.
    "host": ("host", "http_host"),
    "content_type": ("content_type", "contentType"),
    "parameter": ("parameter", "param", "parameter_name"),
    "parameter_value": ("parameter_value", "param_value"),
}

# key=value pairs. A quoted value may contain doubled quotes ("") as written by some CSV
# exporters, and values may contain commas.
_KV_RE = re.compile(r'([A-Za-z_][\w.]*)=("(?:[^"]|"")*"|[^,]*)')

# Start of a syslog message: optional leading quote, <PRI>, or a BSD timestamp "Mon dd hh:mm:ss".
_RECORD_START_RE = re.compile(r'^\s*"?(?:<\d{1,3}>|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{1,2}:\d{2}:\d{2}\b)')
# "Remote Server" storage format: ASM:"...","..." positional CSV.
_POSITIONAL_RE = re.compile(r'ASM:\s*"')
_CEF_RE = re.compile(r"ASM:\s*CEF:")


def _get(d: dict[str, Any], key: str) -> Any:
    for alias in _ALIASES.get(key, (key,)):
        if alias in d and not _is_empty(d[alias]):
            return d[alias]
    return None


def _is_empty(value: Any) -> bool:
    """ASM writes "N/A" (any case) for fields that do not apply to a request."""
    if value is None:
        return True
    if isinstance(value, str):
        return value.strip() == "" or value.strip().upper() == "N/A"
    return False


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        out: list[str] = []
        for v in value:
            if isinstance(v, dict):
                v = v.get("name") or v.get("viol_name") or v.get("violationName") or ""
            out.append(str(v).strip())
        return [v for v in out if v]
    return [p.strip() for p in str(value).split(",") if p.strip()]


def normalize_violation_name(name: str) -> str:
    n = name.strip()
    if n.upper().startswith("VIOL_"):
        return n.upper()
    return VIOLATION_NAME_MAP.get(n.lower(), n)


def parse_time(value: Any) -> datetime | None:
    if value in (None, ""):
        return None
    if isinstance(value, int | float):
        ts = value / 1000 if value > 1e11 else value
        return datetime.fromtimestamp(ts, tz=timezone.utc)
    s = str(value).strip()
    if s.isdigit():
        return parse_time(int(s))
    m = re.fullmatch(r"(\d{4})-(\d{2})-(\d{2})([ T].*)", s)
    if m and int(m.group(2)) > 12 and int(m.group(3)) <= 12:
        # Seen in the IBM QRadar ASM sample: "2009-18-08 11:16:28" (YYYY-DD-MM).
        s = f"{m.group(1)}-{m.group(3)}-{m.group(2)}{m.group(4)}"
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%b %d %Y %H:%M:%S"):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            pass
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


def _b64(value: str | None) -> str | None:
    if value is None:
        return None
    v = value.strip()
    if not v:
        return ""
    try:
        raw = base64.b64decode(v + "=" * (-len(v) % 4), validate=True)
        return raw.decode("utf-8", errors="replace")
    except (binascii.Error, ValueError):
        return v  # not base64: assume it was logged in clear


def _param_at_offset(buffer: str, offset: int) -> tuple[str | None, str | None]:
    """Find which name=value pair of an urlencoded buffer contains offset."""
    if "=" not in buffer:
        return None, None
    pos = 0
    for part in buffer.split("&"):
        end = pos + len(part)
        if pos <= offset <= end and "=" in part:
            name, _, value = part.partition("=")
            return _unquote(name), _unquote(value)
        pos = end + 1
    return None, None


def _pct_decode(s: str) -> str:
    if "%" not in s:
        return s
    return unquote(s)


def _unquote(s: str) -> str:
    pairs = parse_qsl("x=" + s, keep_blank_values=True)
    return pairs[0][1] if pairs else s


def _metachars(viol: ET.Element) -> list[str]:
    """Meta characters of a violation, as ``0xNN``.

    Real violation_details use ``<metachar_index>40</metachar_index>`` (decimal character
    code, repeated once per offending character). ``wrong_meta_char`` (hex) is also accepted.
    """
    out: list[str] = []
    for el in viol.iter():
        tag = el.tag.lower()
        if not el.text or not ("meta_char" in tag or "metachar" in tag):
            continue
        val = el.text.strip()
        if tag == "metachar_index" and val.isdigit():
            val = f"0x{int(val):02x}"
        if val not in out:
            out.append(val)
    return out


def parse_violation_details(xml_text: str | None) -> list[Violation]:
    if not xml_text or "<" not in xml_text:
        return []
    text = xml_text.strip()
    text = re.sub(r"^<\?xml[^>]*\?>", "", text)
    if "<!" in text:
        # DTDs / entities are never part of ASM violation details: refuse them so
        # no entity expansion (billion laughs, XXE) can happen on untrusted logs.
        return []
    try:
        root = ET.fromstring(text)  # noqa: S314 - DTD/entities rejected above
    except ET.ParseError:
        return []
    out: list[Violation] = []
    for viol in root.iter("violation"):
        name = normalize_violation_name(viol.findtext("viol_name") or "")
        context = viol.findtext("context")
        p_name = _b64(viol.findtext("parameter_data/name"))
        p_value = _b64(viol.findtext("parameter_data/value"))
        metachars = _metachars(viol)
        sig_elems = viol.findall("sig_data")
        if not sig_elems:
            # Several <metachar_index> elements describe one violation: keep one Violation and
            # join the characters with commas so the request is not counted twice.
            out.append(
                Violation(
                    name,
                    parameter=p_name,
                    parameter_value=p_value,
                    context=context,
                    metachar=",".join(metachars) or None,
                )
            )
            continue
        for sig in sig_elems:
            sig_id = (sig.findtext("sig_id") or "").strip() or None
            s_name, s_value = p_name, p_value
            if s_name is None:
                buf = _b64(sig.findtext("kw_data/buffer"))
                try:
                    off = int(sig.findtext("kw_data/offset") or -1)
                except ValueError:
                    off = -1
                if buf and off >= 0:
                    s_name, s_value = _param_at_offset(buf, off)
            out.append(
                Violation(
                    name or "VIOL_ATTACK_SIGNATURE",
                    sig_id=sig_id,
                    parameter=s_name,
                    parameter_value=s_value,
                    context=context,
                )
            )
    return out


def _split_request(raw: str | None) -> tuple[str | None, str | None, str]:
    """Return (host, content_type, body) from a raw HTTP request string."""
    if not raw:
        return None, None, ""
    text = raw.replace("\\r\\n", "\r\n")
    head, sep, body = text.partition("\r\n\r\n")
    if not sep:
        head, sep, body = text.partition("\n\n")
    host = ctype = None
    for line in head.splitlines()[1:]:
        k, _, v = line.partition(":")
        if k.strip().lower() == "host":
            host = v.strip()
        elif k.strip().lower() == "content-type":
            ctype = v.strip()
    return host, ctype, body


def _extract_params(query: str, body: str, ctype: str | None) -> dict[str, list[str]]:
    params: dict[str, list[str]] = {}
    for k, v in parse_qsl(query or "", keep_blank_values=True):
        params.setdefault(k, []).append(v)
    if body:
        ct = (ctype or "").lower()
        if "json" in ct or body.lstrip().startswith("{"):
            try:
                obj = json.loads(body)
            except ValueError:
                obj = None
            if isinstance(obj, dict):
                for k, v in obj.items():
                    sval = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
                    params.setdefault(str(k), []).append(sval)
                return params
        if "multipart" not in ct and "=" in body:
            for k, v in parse_qsl(body, keep_blank_values=True):
                params.setdefault(k, []).append(v)
    return params


def normalize_record(d: dict[str, Any]) -> RequestRecord:
    uri = str(_get(d, "uri") or "/")
    query = str(_get(d, "query_string") or "")
    if "?" in uri:
        parts = urlsplit(uri)
        uri, query = parts.path or "/", query or parts.query
    raw = _get(d, "request")
    host, ctype, body = _split_request(str(raw) if raw else None)
    status = str(_get(d, "request_status") or "unknown").strip().lower()
    if status in ("blocked", "block"):
        status = "blocked"
    elif status in ("alerted", "alarmed", "illegal"):
        status = "alerted"
    elif status in ("passed", "legal"):
        status = "passed"

    violations = parse_violation_details(_get(d, "violation_details"))
    names = [normalize_violation_name(v) for v in _as_list(_get(d, "violations"))]
    sig_ids = _as_list(_get(d, "sig_ids"))
    # F5 escapes quotes inside signature names as %22 (techdocs example:
    # 'Automated client access %22wget%22').
    sig_names = [_pct_decode(n) for n in _as_list(_get(d, "sig_names"))]
    sig_name_by_id = dict(zip(sig_ids, sig_names, strict=False))
    for v in violations:
        if v.sig_id and not v.sig_name:
            v.sig_name = sig_name_by_id.get(v.sig_id)
    enrich_param = _get(d, "parameter")
    enrich_value = _get(d, "parameter_value")
    params = _extract_params(query, body, ctype or _get(d, "content_type"))
    if not violations:
        # Build from flat fields: one violation per signature, plus other names.
        for sid in sig_ids:
            violations.append(
                Violation("VIOL_ATTACK_SIGNATURE", sig_id=sid, sig_name=sig_name_by_id.get(sid))
            )
        for n in names:
            if n != "VIOL_ATTACK_SIGNATURE" or not sig_ids:
                violations.append(Violation(n))
    else:
        seen = {v.name for v in violations}
        for n in names:
            if n not in seen:
                violations.append(Violation(n))
    for v in violations:
        if v.parameter is None and enrich_param:
            v.parameter = str(enrich_param)
            v.parameter_value = str(enrich_value) if enrich_value is not None else None
        if v.parameter and v.parameter_value is None and v.parameter in params:
            v.parameter_value = params[v.parameter][0]
    return RequestRecord(
        time=parse_time(_get(d, "date_time")),
        client_ip=(str(_get(d, "ip_client")) if _get(d, "ip_client") else None),
        method=str(_get(d, "method") or "GET").upper(),
        uri=uri,
        query_string=query,
        status=status,
        policy=(str(_get(d, "policy_name")) if _get(d, "policy_name") else None),
        support_id=(str(_get(d, "support_id")) if _get(d, "support_id") else None),
        violations=violations,
        attack_types=_as_list(_get(d, "attack_type")),
        raw_request=str(raw) if raw else None,
        response_code=(str(_get(d, "response_code")) if _get(d, "response_code") else None),
        host=host or (str(_get(d, "host")) if _get(d, "host") else None),
        content_type=ctype or (str(_get(d, "content_type")) if _get(d, "content_type") else None),
        params=params,
    )


def parse_kv_line(line: str) -> dict[str, str]:
    """Parse one remote-logging key=value line (Splunk-style storage format)."""
    out: dict[str, str] = {}
    # Skip any syslog prefix: start at the first key=value token.
    m = re.search(r"[A-Za-z_][\w.]*=", line)
    if not m:
        return out
    for key, value in _KV_RE.findall(line[m.start() :]):
        if value.startswith('"') and value.endswith('"') and len(value) >= 2:
            value = value[1:-1].replace('""', '"').replace('\\"', '"')
        out[key] = value.strip()
    return out


def _quotes_balanced(text: str) -> bool:
    return text.count('"') % 2 == 0


def join_kv_lines(text: str) -> list[str]:
    """Join physical lines that belong to one key=value record.

    Remote-logging records are one per line, but a record can span lines when a quoted
    value contains a line break, or when the text was copied from documentation that wraps
    long lines (the F5 techdocs examples do). A line continues the previous record when it
    does not itself start a syslog message and one of these holds:

    * the previous record has an open quote (line break inside a quoted value);
    * the previous line is only a syslog header (no ``key=``);
    * the previous line ends with ``,`` and this line starts with ``key=``.

    Otherwise the line starts a new record.
    """
    records: list[str] = []
    for raw in text.splitlines():
        if not raw.strip():
            continue
        if not records:
            records.append(raw)
            continue
        prev = records[-1]
        starts_new = bool(_RECORD_START_RE.match(raw))
        prev_open = not _quotes_balanced(prev)
        # Syslog header wrapped onto its own line: ``<134>Sep 19 13:40:27 bigip`` then ``ASM:...``.
        prev_header_only = "=" not in prev and bool(_RECORD_START_RE.match(prev))
        wrapped_after_comma = (
            prev.rstrip().endswith(",") and _quotes_balanced(prev) and re.match(r"\s*[A-Za-z_][\w.]*=", raw)
        )
        if not starts_new and (prev_open or prev_header_only or wrapped_after_comma):
            records[-1] = prev + " " + raw.strip()
        else:
            records.append(raw)
    return records


def _unsupported_reason(record: str) -> str | None:
    if _CEF_RE.search(record):
        return "ArcSight CEF"
    if _POSITIONAL_RE.search(record) and not re.search(r"[A-Za-z_][\w.]*=", record.split("ASM:", 1)[-1][:40]):
        return "positional 'Remote Server' CSV"
    return None


def iter_records_from_text(text: str, fmt: str = "auto") -> Iterator[RequestRecord]:
    text = text.lstrip("\ufeff")
    stripped = text.lstrip()
    if fmt == "auto":
        if stripped.startswith("[") or stripped.startswith('{"items"'):
            fmt = "json"
        elif stripped.startswith("{"):
            fmt = "jsonl"
        elif stripped.split("\n", 1)[0].count(",") >= 2 and "=" not in stripped.split("\n", 1)[0]:
            fmt = "csv"
        else:
            fmt = "kv"
    if fmt == "json":
        doc = json.loads(text)
        items: Iterable[Any] = doc.get("items", []) if isinstance(doc, dict) else doc
        for d in items:
            if isinstance(d, dict):
                yield normalize_record(_flatten_event(d))
    elif fmt == "jsonl":
        for line in text.splitlines():
            line = line.strip()
            if line:
                yield normalize_record(_flatten_event(json.loads(line)))
    elif fmt == "csv":
        for row in csv.DictReader(io.StringIO(text)):
            yield normalize_record({k.strip(): v for k, v in row.items() if k})
    elif fmt == "kv":
        skipped: dict[str, int] = {}
        for record in join_kv_lines(text):
            reason = _unsupported_reason(record)
            if reason:
                skipped[reason] = skipped.get(reason, 0) + 1
                continue
            d = parse_kv_line(record)
            if d:
                yield normalize_record(d)
        for reason, n in skipped.items():
            warnings.warn(
                f"skipped {n} record(s) in {reason} format, which waf-steward does not parse; "
                "use the key=value remote-logging storage format instead",
                stacklevel=2,
            )
    else:
        raise ValueError(f"unknown log format: {fmt}")


def _flatten_event(d: dict[str, Any]) -> dict[str, Any]:
    """Flatten iControl REST request events.

    /mgmt/tm/asm/events/requests items keep the raw request in a nested object
    ``rawRequest.httpRequestUnescaped`` (or ``httpRequest``) and the violations in a
    ``violations`` list of objects. Field names vary by version, so this is best effort.
    """
    raw = d.get("rawRequest")
    if isinstance(raw, dict) and "request" not in d:
        value = raw.get("httpRequestUnescaped") or raw.get("httpRequest")
        if isinstance(value, str):
            d = {**d, "request": value}
    return d


def load_requests(paths: Iterable[str | Path], fmt: str = "auto") -> list[RequestRecord]:
    records: list[RequestRecord] = []
    for p in paths:
        text = Path(p).read_text(encoding="utf-8", errors="replace")
        records.extend(iter_records_from_text(text, fmt))
    return records
