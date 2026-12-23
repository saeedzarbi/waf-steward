"""Conservative ModSecurity v3 JSON audit reader and CRS review workflow.

An alert does not establish a block or a false positive. Raw match data and
request bodies are intentionally not retained by this adapter.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import asdict
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from waf_steward.adapters.base import BaseWAFAdapter, ExclusionScope, PolicySnapshot, RuleRef
from waf_steward.models import Evidence, Finding, Proposal, RequestRecord, Severity, Violation
from waf_steward.triage import TriageOptions
from waf_steward.util import short_hash

# Only a recognized match-variable position is accepted, not arbitrary log text.
_TARGET = re.compile(r"\bagainst variable `(ARGS(?:_GET|_POST)?):([A-Za-z_][A-Za-z0-9_.-]{0,63})'\s+\(Value:")
_CRS = re.compile(r"OWASP_CRS/([34]\.\d+\.\d+(?:[-.][A-Za-z0-9]+)*)", re.ASCII)
_RULE = re.compile(r"9[0-9]{5}", re.ASCII)
_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_PATH = re.compile(r"/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]*", re.ASCII)
_HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(?::[0-9]{1,5})?", re.ASCII)


def _object(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("invalid ModSecurity JSON audit object")
    return value


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _read(path: Path, fmt: str) -> Iterable[dict[str, Any]]:
    text = path.read_text(encoding="utf-8-sig")
    if not text.strip():
        raise ValueError("empty ModSecurity audit log")
    if fmt in ("auto", "json"):
        try:
            data = json.loads(text)
        except ValueError:
            if fmt == "json":
                raise ValueError("invalid ModSecurity JSON audit log") from None
        else:
            if isinstance(data, list) and not data:
                raise ValueError("empty ModSecurity audit transaction array")
            for item in data if isinstance(data, list) else [data]:
                yield _object(item)
            return
    if fmt not in ("auto", "jsonl"):
        raise ValueError("ModSecurity supports JSON and JSONL audit logs only")
    for line in text.splitlines():
        if line.strip():
            try:
                yield _object(json.loads(line))
            except ValueError:
                raise ValueError("invalid ModSecurity JSONL audit record") from None


def _normalize(item: dict[str, Any]) -> RequestRecord:
    tx = _object(item.get("transaction"))
    req = _object(tx.get("request"))
    messages = tx.get("messages")
    if not isinstance(messages, list):
        raise ValueError("ModSecurity transaction has no messages array")
    method = _text(req.get("method"))
    uri = _text(req.get("uri"))
    if not method or not uri:
        raise ValueError("ModSecurity transaction has no method or URI")
    # Keep only path, never query values, body, headers or message payloads.
    # Reject ambiguous request targets rather than silently normalizing them.
    if not uri.startswith("/") or uri.startswith("//") or "#" in uri or any(ord(c) < 32 for c in uri):
        raise ValueError("unsupported ModSecurity request target")
    path = urlsplit(uri).path
    headers = _object(req.get("headers", {}))
    hosts = [v for k, v in headers.items() if k.lower() == "host"]
    host = _text(hosts[0]).lower() if len(hosts) == 1 else ""
    violations = []
    for msg in messages:
        details = _object(_object(msg).get("details", {}))
        rid = details.get("ruleId")
        rule = str(rid) if type(rid) in (str, int) else ""
        version = _CRS.fullmatch(_text(details.get("ver")))
        matches = list(_TARGET.finditer(_text(details.get("match"))))
        match = matches[0] if len(matches) == 1 else None
        # Keep the rule even if the target or provenance is uncertain.
        violations.append(
            Violation(
                name="CRS_RULE_MATCH" if version and _RULE.fullmatch(rule) else "MODSEC_RULE_MATCH",
                sig_id=rule if re.fullmatch(r"[0-9]{1,12}", rule) else None,
                sig_name=version.group(1) if version else None,
                parameter=match.group(2) if match else None,
                context=match.group(1) if match else None,
            )
        )
    return RequestRecord(
        time=None,
        client_ip=None,
        method=method,
        uri=path,
        query_string="",
        status="alerted" if violations else "unknown",
        policy=None,
        support_id=None,
        violations=violations,
        host=host or None,
    )


def _scope(record: RequestRecord, violation: Violation) -> ExclusionScope | None:
    if (
        violation.name != "CRS_RULE_MATCH"
        or not violation.sig_id
        or not violation.sig_name
        or not violation.parameter
        or violation.context not in {"ARGS", "ARGS_GET", "ARGS_POST"}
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
        violation.context,
    )


class ModSecurityAdapter(BaseWAFAdapter):
    name = "modsecurity"

    def load_events(self, paths: Iterable[str | Path], fmt: str = "auto") -> list[RequestRecord]:
        return [_normalize(item) for path in paths for item in _read(Path(path), fmt)]

    def triage(
        self,
        records: list[RequestRecord],
        policy: PolicySnapshot | None,
        options: TriageOptions,
        reviewed_cases: frozenset[str] = frozenset(),
    ) -> list[Finding]:
        if policy is not None:
            raise ValueError("ModSecurity policy import is not supported")
        if options.min_count < 1 or (options.top is not None and options.top < 1):
            raise ValueError("ModSecurity limits must be positive")
        groups: dict[tuple[str, ...], list[ExclusionScope | None]] = defaultdict(list)
        for record in records:
            seen = set()
            for v in record.violations:
                scope = _scope(record, v)
                key = (
                    v.name,
                    v.sig_id or "",
                    v.sig_name or "",
                    record.host or "",
                    record.method,
                    record.uri,
                    v.context or "",
                    v.parameter or "",
                )
                if key not in seen:
                    groups[key].append(scope)
                    seen.add(key)
        findings = []
        eligible = set()
        for key, scopes in sorted(groups.items()):
            if len(scopes) < options.min_count:
                continue
            fid = "MS-" + short_hash(*key)
            scope = scopes[0] if all(s == scopes[0] for s in scopes) else None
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
                            "independent owner confirmation",
                            "staging regression test",
                            "installed ruleset and target verification",
                            "change approval",
                        ],
                    },
                    # This is deliberately not a validated or deployable configuration.
                    validated=False,
                    validation_errors=["Not verified against installed policy or staging traffic"],
                )
            findings.append(
                Finding(
                    id=fid,
                    category="triage",
                    rule="modsecurity/needs_review",
                    title=f"Rule {key[1] or 'unknown'} match ({key[0]})",
                    severity=Severity.LOW,
                    detail="Audit match only; neither blocking nor false-positive status is established.",
                    evidence=Evidence(
                        count=len(scopes),
                        notes=[
                            f"Observed scope (unverified): {scope.host} {scope.method} {scope.path} "
                            f"{scope.collection}:{scope.parameter}; CRS {scope.rule.version}."
                            if scope
                            else "Insufficient or unsupported scope; no exclusion can be proposed.",
                            "No raw request or matched value retained.",
                        ],
                    ),
                    proposal=proposal,
                    tags=["modsecurity", "needs_review"],
                )
            )
        if reviewed_cases - eligible:
            raise ValueError("reviewed case is absent or has insufficient/unsupported scope")
        findings.sort(key=lambda f: (-f.evidence.count, f.id))
        return findings[: options.top] if options.top is not None else findings
