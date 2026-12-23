"""Conservative ModSecurity v3 JSON audit reader and CRS review workflow.

An alert does not establish a block or a false positive. Raw match data,
request bodies, query values, cookies and authorization headers are not
retained by this adapter.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import asdict
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from waf_steward.adapters.base import BaseWAFAdapter, ExclusionScope, PolicySnapshot, RuleRef
from waf_steward.jsonutil import loads
from waf_steward.models import Evidence, Finding, Proposal, RequestRecord, Severity, Violation
from waf_steward.triage import TriageOptions
from waf_steward.util import short_hash

MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_LINE_BYTES = 1024 * 1024
MAX_TRANSACTIONS = 10_000
MAX_MESSAGES = 256

# Real libModSecurity v3 messages use backticks; accept a conservative quoted form too.
_TARGET = re.compile(
    r"against variable [`']("
    r"(?:ARGS(?:_GET|_POST|_NAMES)?|REQUEST_URI(?:_RAW)?|REQUEST_FILENAME|REQUEST_BASENAME|"
    r"QUERY_STRING|REQUEST_HEADERS|REQUEST_COOKIES|REQUEST_BODY|XML|TX|REQBODY_ERROR)"
    r")(?::([^`']{1,128}))?[`']",
    re.ASCII,
)
_CRS_VER = re.compile(r"OWASP_CRS/([34]\.\d+\.\d+(?:[-.][A-Za-z0-9]+)*)", re.ASCII)
_CRS_COMPONENT = re.compile(r"OWASP_CRS/([34]\.\d+\.\d+(?:[-.][A-Za-z0-9]+)*)", re.ASCII)
_RULE = re.compile(r"[0-9]{1,12}", re.ASCII)
_CRS_RULE = re.compile(r"9[0-9]{5}", re.ASCII)
_PARAM = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", re.ASCII)
_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_PATH = re.compile(r"/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]*", re.ASCII)
_HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(?::[0-9]{1,5})?", re.ASCII)
_ENGINE = {
    "enabled": "Enabled",
    "on": "Enabled",
    "detectiononly": "DetectionOnly",
    "detection_only": "DetectionOnly",
    "off": "Off",
}
_EXCLUSION_COLLECTIONS = frozenset({"ARGS", "ARGS_GET", "ARGS_POST"})


def _fail(message: str) -> None:
    raise ValueError(message)


def _object(value: Any, what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        _fail(f"invalid ModSecurity {what}")
    return value


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _read_text(path: Path) -> str:
    try:
        size = path.stat().st_size
    except OSError:
        raise
    if size > MAX_FILE_BYTES:
        _fail("ModSecurity audit log exceeds the maximum supported size")
    data = path.read_bytes()
    if len(data) > MAX_FILE_BYTES:
        _fail("ModSecurity audit log exceeds the maximum supported size")
    if b"\x00" in data:
        _fail("ModSecurity audit log contains binary data")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        _fail("ModSecurity audit log is not valid UTF-8")
        raise  # pragma: no cover


def _read(path: Path, fmt: str) -> Iterable[dict[str, Any]]:
    text = _read_text(path)
    if not text.strip():
        _fail("empty ModSecurity audit log")
    if fmt in ("auto", "json"):
        try:
            data = loads(text)
        except ValueError as exc:
            if "duplicate JSON key" in str(exc):
                raise
            if fmt == "json":
                _fail("invalid ModSecurity JSON audit log")
        else:
            items = data if isinstance(data, list) else [data]
            if isinstance(data, list) and not data:
                _fail("empty ModSecurity audit transaction array")
            if len(items) > MAX_TRANSACTIONS:
                _fail("ModSecurity audit log contains too many transactions")
            for item in items:
                yield _object(item, "JSON audit object")
            return
    if fmt not in ("auto", "jsonl"):
        _fail("ModSecurity supports JSON and JSONL audit logs only")
    count = 0
    for line_no, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        if len(line.encode("utf-8")) > MAX_LINE_BYTES:
            _fail("ModSecurity JSONL audit record exceeds the maximum supported size")
        count += 1
        if count > MAX_TRANSACTIONS:
            _fail("ModSecurity audit log contains too many transactions")
        try:
            parsed = loads(line)
        except ValueError as exc:
            if "duplicate JSON key" in str(exc):
                raise
            _fail(f"invalid ModSecurity JSONL audit record at line {line_no}")
        yield _object(parsed, "JSON audit object")
    if count == 0:
        _fail("empty ModSecurity audit log")


def _headers(raw: Any) -> dict[str, str]:
    if raw in (None, ""):
        return {}
    headers = _object(raw, "request headers")
    out: dict[str, str] = {}
    for key, value in headers.items():
        if not isinstance(key, str) or not isinstance(value, str):
            _fail("invalid ModSecurity request header")
        out[key] = value
    return out


def _host(req: dict[str, Any], headers: dict[str, str]) -> str:
    header_hosts = [v.strip() for k, v in headers.items() if k.lower() == "host"]
    hostname = _text(req.get("hostname")).strip()
    chosen = ""
    if len(header_hosts) == 1:
        chosen = header_hosts[0]
    elif len(header_hosts) > 1:
        return ""
    if hostname:
        if chosen and chosen.lower() != hostname.lower():
            return ""
        if not chosen:
            chosen = hostname
    host = chosen.lower().rstrip(".")
    return host if host and _HOST.fullmatch(host) else ""


def _path(uri: str) -> str:
    if not uri.startswith("/") or uri.startswith("//") or "#" in uri or any(ord(c) < 32 for c in uri):
        _fail("unsupported ModSecurity request target")
    return urlsplit(uri).path


def _engine_mode(tx: dict[str, Any]) -> str | None:
    producer = tx.get("producer")
    if producer is None:
        return None
    producer = _object(producer, "producer object")
    raw = _text(producer.get("secrules_engine")).strip()
    if not raw:
        return None
    return _ENGINE.get(raw.lower().replace(" ", ""), raw)


def _producer_crs_versions(tx: dict[str, Any]) -> list[str]:
    producer = tx.get("producer")
    if not isinstance(producer, dict):
        return []
    components = producer.get("components")
    if not isinstance(components, list):
        return []
    found: list[str] = []
    for item in components:
        if not isinstance(item, str):
            continue
        match = _CRS_COMPONENT.search(item.strip().strip('"'))
        if match and match.group(1) not in found:
            found.append(match.group(1))
    return found


def _rule_id(details: dict[str, Any]) -> str:
    rid = details.get("ruleId", details.get("id"))
    if type(rid) is int and rid >= 0:
        return str(rid)
    if isinstance(rid, str) and _RULE.fullmatch(rid):
        return rid
    return ""


def _targets(match: str) -> list[tuple[str, str | None]]:
    found: list[tuple[str, str | None]] = []
    for item in _TARGET.finditer(match):
        collection = item.group(1)
        name = item.group(2)
        pair = (collection, name)
        if pair not in found:
            found.append(pair)
    return found


def _crs_version(details: dict[str, Any], producer_versions: list[str]) -> tuple[str | None, str | None]:
    raw = _text(details.get("ver")).strip()
    matched_ver = _CRS_VER.fullmatch(raw) if raw else None
    detail_ver = matched_ver.group(1) if matched_ver else None
    producer_ver = producer_versions[0] if len(producer_versions) == 1 else None
    if raw and not detail_ver:
        return None, "unrecognized CRS version string"
    if detail_ver and producer_ver and detail_ver != producer_ver:
        return None, "CRS version in rule metadata conflicts with producer components"
    if detail_ver:
        return detail_ver, None
    if producer_ver:
        return producer_ver, None
    if len(producer_versions) > 1:
        return None, "multiple CRS versions in producer components"
    return None, "CRS version missing"


def _http_code(tx: dict[str, Any]) -> str | None:
    response = tx.get("response")
    if response is None:
        return None
    response = _object(response, "response object")
    code = response.get("http_code")
    if type(code) is int and 100 <= code <= 599:
        return str(code)
    if isinstance(code, str) and re.fullmatch(r"[1-5][0-9]{2}", code):
        return code
    if code in (None, "", 0, "0"):
        return None
    _fail("invalid ModSecurity response status")
    raise AssertionError  # pragma: no cover


def _interrupted(tx: dict[str, Any]) -> bool | None:
    value = tx.get("is_interrupted")
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    _fail("invalid ModSecurity interruption flag")
    raise AssertionError  # pragma: no cover


def _status(violations: list[Violation], interrupted: bool | None) -> str:
    # Confirmed WAF intervention requires the engine interruption flag.
    # HTTP 403 alone is not treated as a block.
    if interrupted is True:
        return "blocked"
    if violations:
        return "alerted"
    if interrupted is False:
        return "passed"
    return "unknown"


def _normalize(item: dict[str, Any]) -> RequestRecord:
    tx = _object(item.get("transaction"), "transaction object")
    req = _object(tx.get("request"), "request object")
    messages = tx.get("messages")
    if messages is None:
        _fail("ModSecurity transaction has no messages array")
    if not isinstance(messages, list):
        _fail("ModSecurity transaction has no messages array")
    if len(messages) > MAX_MESSAGES:
        _fail("ModSecurity transaction contains too many messages")
    method = _text(req.get("method")).upper()
    uri = _text(req.get("uri"))
    if not method or method == "-" or not uri:
        _fail("ModSecurity transaction has no method or URI")
    path = _path(uri)
    headers = _headers(req.get("headers", {}))
    host = _host(req, headers)
    producer_versions = _producer_crs_versions(tx)
    violations: list[Violation] = []
    for msg in messages:
        message = _object(msg, "message object")
        details_raw = message.get("details", {})
        details = _object(details_raw, "message details") if details_raw != {} else {}
        if details_raw not in ({}, None) and not isinstance(details_raw, dict):
            _fail("invalid ModSecurity message details")
        rule = _rule_id(details)
        version, _reason = _crs_version(details, producer_versions)
        targets = _targets(_text(details.get("match")))
        collection = parameter = None
        if len(targets) == 1:
            collection, raw_name = targets[0]
            if collection in _EXCLUSION_COLLECTIONS and raw_name and _PARAM.fullmatch(raw_name):
                parameter = raw_name
        crs_rule = bool(version and _CRS_RULE.fullmatch(rule))
        violations.append(
            Violation(
                name="CRS_RULE_MATCH" if crs_rule else "MODSEC_RULE_MATCH",
                sig_id=rule or None,
                sig_name=version,
                parameter=parameter,
                context=collection,
            )
        )
    interrupted = _interrupted(tx)
    return RequestRecord(
        time=None,
        client_ip=None,
        method=method,
        uri=path,
        query_string="",
        status=_status(violations, interrupted),
        policy=None,
        support_id=None,
        violations=violations,
        response_code=_http_code(tx),
        host=host or None,
        interrupted=interrupted,
        engine_mode=_engine_mode(tx),
    )


def _scope(record: RequestRecord, violation: Violation) -> ExclusionScope | None:
    if (
        violation.name != "CRS_RULE_MATCH"
        or not violation.sig_id
        or not violation.sig_name
        or not violation.parameter
        or violation.context not in _EXCLUSION_COLLECTIONS
        or record.method not in _METHODS
        or not _HOST.fullmatch(record.host or "")
        or not _PATH.fullmatch(record.uri)
        or any(p in {".", ".."} for p in record.uri.split("/"))
    ):
        return None
    # CRS setup/reporting/blocking evaluation rules are not tuning candidates.
    if not 910000 <= int(violation.sig_id) < 949000:
        return None
    return ExclusionScope(
        RuleRef(violation.sig_id, "OWASP CRS", violation.sig_name),
        record.host or "",
        record.method,
        record.uri,
        violation.parameter,
        violation.context or "",
    )


def _outcome_notes(records: list[RequestRecord]) -> list[str]:
    interrupted = sum(1 for r in records if r.interrupted is True)
    not_interrupted = sum(1 for r in records if r.interrupted is False)
    unknown_interrupt = sum(1 for r in records if r.interrupted is None)
    codes = sorted({r.response_code for r in records if r.response_code})
    engines = sorted({r.engine_mode for r in records if r.engine_mode})
    notes = [
        "Evidence provenance: local ModSecurity JSON audit transactions.",
        "Labels: unlabeled; a rule match is not an analyst-confirmed false positive.",
        (
            f"Observed interruption: interrupted={interrupted}, "
            f"not_interrupted={not_interrupted}, unknown={unknown_interrupt}."
        ),
        "HTTP status is recorded as an observation only; 403 is not treated as a WAF block.",
    ]
    if codes:
        notes.append("Observed HTTP status codes: " + ", ".join(codes) + ".")
    if engines:
        notes.append("Observed SecRuleEngine values: " + ", ".join(engines) + ".")
    notes.append("Classification abstained: independently labeled false-positive evidence is absent.")
    notes.append("No raw request, query value, matched value, cookie or authorization header retained.")
    return notes


class ModSecurityAdapter(BaseWAFAdapter):
    name = "modsecurity"
    supports_policy = True

    def load_policy(self, path: str | Path) -> PolicySnapshot:
        from waf_steward.seclang import import_modsecurity_policy

        return PolicySnapshot(self.name, import_modsecurity_policy(path))

    def load_events(self, paths: Iterable[str | Path], fmt: str = "auto") -> list[RequestRecord]:
        records: list[RequestRecord] = []
        for path in paths:
            for item in _read(Path(path), fmt):
                records.append(_normalize(item))
                if len(records) > MAX_TRANSACTIONS:
                    _fail("ModSecurity audit log contains too many transactions")
        return records

    def triage(
        self,
        records: list[RequestRecord],
        policy: PolicySnapshot | None,
        options: TriageOptions,
        reviewed_cases: frozenset[str] = frozenset(),
    ) -> list[Finding]:
        if policy is not None and policy.adapter != self.name:
            raise ValueError("policy snapshot is not a ModSecurity policy")
        if options.min_count < 1 or (options.top is not None and options.top < 1):
            raise ValueError("ModSecurity limits must be positive")
        grouped: dict[tuple[str, ...], list[tuple[RequestRecord, ExclusionScope | None]]] = defaultdict(list)
        for record in records:
            seen: set[tuple[str, ...]] = set()
            for violation in record.violations:
                scope = _scope(record, violation)
                key = (
                    violation.name,
                    violation.sig_id or "",
                    violation.sig_name or "",
                    record.host or "",
                    record.method,
                    record.uri,
                    violation.context or "",
                    violation.parameter or "",
                )
                if key not in seen:
                    grouped[key].append((record, scope))
                    seen.add(key)
        findings = []
        eligible = set()
        for key, items in sorted(grouped.items()):
            if len(items) < options.min_count:
                continue
            fid = "MS-" + short_hash(*key)
            scopes = [scope for _record, scope in items]
            group_records = [record for record, _scope in items]
            scope = scopes[0] if scopes and all(s == scopes[0] for s in scopes) else None
            if scope is not None:
                eligible.add(fid)
            proposal = None
            if scope is not None and fid in reviewed_cases:
                proposal = Proposal(
                    kind="crs_parameter_exclusion_review",
                    summary="Review a single rule/parameter exclusion in this exact application scope.",
                    scope=asdict(scope),
                    policy_fragment={
                        "review_only": True,
                        "scope": asdict(scope),
                        "requires": [
                            "explicit analyst acknowledgement",
                            "independent owner confirmation",
                            "installed-policy verification",
                            "staging regression test",
                            "installed ruleset and target verification",
                            "change approval",
                        ],
                    },
                    validated=False,
                    validation_errors=["Not verified against installed policy or staging traffic"],
                )
            notes = _outcome_notes(group_records)
            if scope is None:
                notes.insert(
                    0,
                    "Insufficient or unsupported scope; no exclusion can be proposed.",
                )
            else:
                notes.insert(
                    0,
                    (
                        f"Observed scope (unverified): {scope.host} {scope.method} {scope.path} "
                        f"{scope.collection}:{scope.parameter}; CRS {scope.rule.version}."
                    ),
                )
            if any(not item[0].violations or item[1] is None for item in items) and scope is None:
                notes.append("Parser limitation: matched variable, CRS version or host was incomplete.")
            findings.append(
                Finding(
                    id=fid,
                    category="triage",
                    rule="modsecurity/needs_review",
                    title=f"Rule {key[1] or 'unknown'} match ({key[0]})",
                    severity=Severity.LOW,
                    detail=(
                        "Audit match only; neither blocking nor false-positive status is established "
                        "from the match itself."
                    ),
                    evidence=Evidence(count=len(items), notes=notes),
                    proposal=proposal,
                    tags=["modsecurity", "needs_review"],
                )
            )
        if reviewed_cases - eligible:
            raise ValueError("reviewed case is absent or has insufficient/unsupported scope")
        findings.sort(key=lambda f: (-f.evidence.count, f.id))
        return findings[: options.top] if options.top is not None else findings
