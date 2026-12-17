"""Parser for F5 BIG-IP ASM / Advanced WAF policies exported as JSON.

Supported input:

* The declarative / JSON policy export (BIG-IP 15.1+; GUI "Export Policy" with
  format JSON, or iControl REST /mgmt/tm/asm/tasks/export-policy with
  format "json"). The document has a top-level "policy" object holding
  sections such as "urls", "parameters", "signatures", "signature-sets",
  "blocking-settings", "whitelist-ips", "cookies", "headers", "filetypes".
* A bare policy object (the content of "policy" without the wrapper).
* Optional "modifications" list (entityType/entity/entityChanges/action),
  which F5 applies on top of the policy body.

Field names follow F5's declarative policy schema (e.g. "signatureOverrides",
"attackSignaturesCheck", "performStaging", "wildcardOrder", "valueMetacharOverrides").
Unknown fields are kept in "raw" so analyzers can be extended without changing
the parser. Parsing is tolerant: a missing section is an empty list.
"""

from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class SignatureOverride:
    signature_id: int | None
    enabled: bool
    name: str | None = None


@dataclass
class PolicyUrl:
    name: str
    method: str = "*"
    protocol: str = "http"
    type: str = "explicit"
    attack_signatures_check: bool = True
    signature_overrides: list[SignatureOverride] = field(default_factory=list)
    perform_staging: bool = False
    description: str = ""
    is_allowed: bool = True
    wildcard_includes_slash: bool = True
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def is_wildcard(self) -> bool:
        return self.type == "wildcard" or any(ch in self.name for ch in "*?[")

    def matches(self, path: str, method: str | None = None) -> bool:
        if method and self.method not in ("*", "", None) and self.method.upper() != method.upper():
            return False
        if not self.is_wildcard:
            return self.name == path
        if not self.wildcard_includes_slash and "/" in path.lstrip("/") and "*" in self.name:
            # "*" must not cross "/" boundaries: compare segment by segment.
            return _segment_match(self.name, path)
        return fnmatch.fnmatchcase(path, self.name)


@dataclass
class PolicyParameter:
    name: str
    type: str = "explicit"
    level: str = "global"  # global / url / flow
    url: str | None = None
    url_method: str | None = None
    attack_signatures_check: bool = True
    signature_overrides: list[SignatureOverride] = field(default_factory=list)
    value_metachar_overrides: list[dict[str, Any]] = field(default_factory=list)
    check_metachars: bool = True
    is_base64: bool = False
    value_type: str | None = None
    data_type: str | None = None
    perform_staging: bool = False
    sensitive: bool = False
    description: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def is_wildcard(self) -> bool:
        return self.type == "wildcard" or any(ch in self.name for ch in "*?[")

    def matches(self, name: str, path: str | None = None) -> bool:
        if (
            self.level == "url"
            and self.url
            and path is not None
            and not fnmatch.fnmatchcase(path, self.url)
            and self.url != path
        ):
            return False
        if self.is_wildcard:
            return fnmatch.fnmatchcase(name, self.name)
        return name == self.name


@dataclass
class SignatureSetting:
    signature_id: int | None
    enabled: bool
    perform_staging: bool | None = None
    name: str | None = None


@dataclass
class SignatureSet:
    name: str
    block: bool = True
    alarm: bool = True
    learn: bool = False


@dataclass
class ViolationSetting:
    name: str
    block: bool | None = None
    alarm: bool | None = None
    learn: bool | None = None


@dataclass
class WhitelistIp:
    ip_address: str
    ip_mask: str
    block_requests: str = "policy-default"  # policy-default / never / always
    trusted_by_policy_builder: bool = False
    never_log_requests: bool = False
    ignore_anomalies: bool = False
    never_learn_requests: bool = False
    description: str = ""

    @property
    def prefix_len(self) -> int:
        try:
            parts = [int(p) for p in self.ip_mask.split(".")]
            return sum(bin(p).count("1") for p in parts)
        except ValueError:
            return 32


@dataclass
class EntityWithChecks:
    """Cookies and headers: we only need their signature-check exceptions."""

    kind: str  # cookie / header
    name: str
    type: str = "explicit"
    attack_signatures_check: bool = True
    signature_overrides: list[SignatureOverride] = field(default_factory=list)
    description: str = ""

    @property
    def is_wildcard(self) -> bool:
        return self.type == "wildcard" or any(ch in self.name for ch in "*?[")


@dataclass
class Policy:
    name: str
    enforcement_mode: str = "blocking"
    full_path: str | None = None
    urls: list[PolicyUrl] = field(default_factory=list)
    parameters: list[PolicyParameter] = field(default_factory=list)
    signatures: list[SignatureSetting] = field(default_factory=list)
    signature_sets: list[SignatureSet] = field(default_factory=list)
    violations: list[ViolationSetting] = field(default_factory=list)
    whitelist_ips: list[WhitelistIp] = field(default_factory=list)
    cookies: list[EntityWithChecks] = field(default_factory=list)
    headers: list[EntityWithChecks] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)

    def url_for(self, path: str, method: str | None = None) -> PolicyUrl | None:
        """Return the explicit URL entry for path, else the best matching wildcard."""
        for u in self.urls:
            if not u.is_wildcard and u.matches(path, method):
                return u
        wildcards = sorted(
            (u for u in self.urls if u.is_wildcard),
            key=lambda u: u.raw.get("wildcardOrder", 1_000_000),
        )
        for u in wildcards:
            if u.matches(path, method):
                return u
        return None

    def parameter_for(self, name: str, path: str | None = None) -> PolicyParameter | None:
        def order(p: PolicyParameter) -> tuple[int, int, int]:
            return (
                0 if p.level == "url" else 1,
                1 if p.is_wildcard else 0,
                int(p.raw.get("wildcardOrder", 1_000_000)),
            )

        for p in sorted(self.parameters, key=order):
            if p.matches(name, path):
                return p
        return None


def _segment_match(pattern: str, path: str) -> bool:
    pp = pattern.strip("/").split("/")
    sp = path.strip("/").split("/")
    if len(pp) != len(sp):
        return False
    return all(fnmatch.fnmatchcase(s, p) for p, s in zip(pp, sp, strict=True))


def _bool(value: Any, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("true", "yes", "1", "enabled")
    return bool(value)


def _int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _sig_overrides(items: Any) -> list[SignatureOverride]:
    out = []
    for o in items or []:
        if isinstance(o, dict):
            out.append(
                SignatureOverride(
                    signature_id=_int(o.get("signatureId")),
                    enabled=_bool(o.get("enabled"), True),
                    name=o.get("name"),
                )
            )
    return out


def _url_ref(value: Any) -> tuple[str | None, str | None]:
    if isinstance(value, dict):
        return value.get("name"), value.get("method")
    if isinstance(value, str):
        return value, None
    return None, None


def parse_policy(doc: dict[str, Any]) -> Policy:
    body = doc.get("policy", doc)
    if not isinstance(body, dict):
        raise ValueError("policy document must be a JSON object")
    general = body.get("general") or {}
    policy = Policy(
        name=str(body.get("name") or body.get("fullPath") or "unnamed-policy"),
        full_path=body.get("fullPath"),
        enforcement_mode=str(body.get("enforcementMode") or general.get("enforcementMode") or "blocking"),
        raw=body,
    )
    for u in body.get("urls") or []:
        if not isinstance(u, dict) or "name" not in u:
            continue
        policy.urls.append(
            PolicyUrl(
                name=str(u["name"]),
                method=str(u.get("method", "*")),
                protocol=str(u.get("protocol", "http")),
                type=str(u.get("type", "explicit")),
                attack_signatures_check=_bool(u.get("attackSignaturesCheck"), True),
                signature_overrides=_sig_overrides(u.get("signatureOverrides")),
                perform_staging=_bool(u.get("performStaging"), False),
                description=str(u.get("description") or ""),
                is_allowed=_bool(u.get("isAllowed"), True),
                wildcard_includes_slash=_bool(u.get("wildcardIncludesSlash"), True),
                raw=u,
            )
        )
    for p in body.get("parameters") or []:
        if not isinstance(p, dict) or "name" not in p:
            continue
        url_name, url_method = _url_ref(p.get("url"))
        policy.parameters.append(
            PolicyParameter(
                name=str(p["name"]),
                type=str(p.get("type", "explicit")),
                level=str(p.get("level", "url" if url_name else "global")),
                url=url_name,
                url_method=url_method,
                attack_signatures_check=_bool(p.get("attackSignaturesCheck"), True),
                signature_overrides=_sig_overrides(p.get("signatureOverrides")),
                value_metachar_overrides=[
                    m for m in p.get("valueMetacharOverrides") or [] if isinstance(m, dict)
                ],
                check_metachars=_bool(p.get("metacharsOnParameterValueCheck", p.get("checkMetachars")), True),
                is_base64=_bool(p.get("isBase64"), False),
                value_type=p.get("valueType"),
                data_type=p.get("dataType"),
                perform_staging=_bool(p.get("performStaging"), False),
                sensitive=_bool(p.get("sensitiveParameter"), False),
                description=str(p.get("description") or ""),
                raw=p,
            )
        )
    for s in body.get("signatures") or []:
        if isinstance(s, dict):
            policy.signatures.append(
                SignatureSetting(
                    signature_id=_int(s.get("signatureId")),
                    enabled=_bool(s.get("enabled"), True),
                    perform_staging=s.get("performStaging"),
                    name=s.get("name"),
                )
            )
    for s in body.get("signature-sets") or []:
        if isinstance(s, dict) and "name" in s:
            policy.signature_sets.append(
                SignatureSet(
                    name=str(s["name"]),
                    block=_bool(s.get("block"), True),
                    alarm=_bool(s.get("alarm"), True),
                    learn=_bool(s.get("learn"), False),
                )
            )
    for v in (body.get("blocking-settings") or {}).get("violations") or []:
        if isinstance(v, dict) and "name" in v:
            policy.violations.append(
                ViolationSetting(
                    name=str(v["name"]),
                    block=v.get("block"),
                    alarm=v.get("alarm"),
                    learn=v.get("learn"),
                )
            )
    for ip in body.get("whitelist-ips") or []:
        if isinstance(ip, dict) and "ipAddress" in ip:
            policy.whitelist_ips.append(
                WhitelistIp(
                    ip_address=str(ip["ipAddress"]),
                    ip_mask=str(ip.get("ipMask", "255.255.255.255")),
                    block_requests=str(ip.get("blockRequests", "policy-default")),
                    trusted_by_policy_builder=_bool(ip.get("trustedByPolicyBuilder"), False),
                    never_log_requests=_bool(ip.get("neverLogRequests"), False),
                    ignore_anomalies=_bool(ip.get("ignoreAnomalies"), False),
                    never_learn_requests=_bool(ip.get("neverLearnRequests"), False),
                    description=str(ip.get("description") or ""),
                )
            )
    for kind, key, check_key in (
        ("cookie", "cookies", "attackSignaturesCheck"),
        ("header", "headers", "checkSignatures"),
    ):
        for e in body.get(key) or []:
            if isinstance(e, dict) and "name" in e:
                entity = EntityWithChecks(
                    kind=kind,
                    name=str(e["name"]),
                    type=str(e.get("type", "explicit")),
                    attack_signatures_check=_bool(e.get(check_key), True),
                    signature_overrides=_sig_overrides(e.get("signatureOverrides")),
                    description=str(e.get("description") or ""),
                )
                (policy.cookies if kind == "cookie" else policy.headers).append(entity)
    _apply_modifications(policy, doc.get("modifications") or [])
    return policy


def _apply_modifications(policy: Policy, mods: list[Any]) -> None:
    """Apply the subset of "modifications" relevant to exception analysis.

    Only signature enable/disable is modelled in v0.1; other modification types are
    kept untouched in policy.raw and listed as a note by the audit.
    """
    for m in mods:
        if not isinstance(m, dict):
            continue
        if m.get("entityType") == "signature" and m.get("action", "add-or-update") == "add-or-update":
            entity = m.get("entity") or {}
            changes = m.get("entityChanges") or {}
            if "enabled" in changes:
                policy.signatures.append(
                    SignatureSetting(
                        signature_id=_int(entity.get("signatureId")),
                        enabled=_bool(changes.get("enabled"), True),
                    )
                )


#: Sections that identify a declarative ASM / Advanced WAF policy body.
_POLICY_MARKERS = frozenset(
    {
        "urls",
        "parameters",
        "signatures",
        "signature-sets",
        "blocking-settings",
        "whitelist-ips",
        "cookies",
        "headers",
        "filetypes",
        "general",
        "policy-builder",
        "enforcementMode",
        "applicationLanguage",
        "fullPath",
        "template",
    }
)


def unwrap_policy_document(doc: Any) -> Any:
    """Unwrap containers that carry a policy export.

    * ``{"policy": {...}}`` is returned unchanged (handled by :func:`parse_policy`).
    * An iControl REST export-policy task state (``GET /mgmt/tm/asm/tasks/export-policy/<id>``
      with ``inline: true``) stores the exported policy as a JSON *string* in
      ``result.file`` (sometimes ``file``). Without unwrapping, such a file would parse as
      an empty policy and every analysis would silently report nothing.
    """
    if not isinstance(doc, dict) or "policy" in doc:
        return doc
    kind = str(doc.get("kind", ""))
    candidates: list[Any] = []
    result = doc.get("result")
    if isinstance(result, dict):
        candidates.append(result.get("file"))
    elif isinstance(result, str):
        candidates.append(result)
    candidates.append(doc.get("file"))
    if not ("export-policy" in kind or any(c is not None for c in candidates)):
        return doc
    for c in candidates:
        if isinstance(c, dict):
            return c
        if isinstance(c, str) and c.lstrip().startswith("{"):
            try:
                return json.loads(c)
            except ValueError:
                continue
    return doc


def load_policy(path: str | Path) -> Policy:
    # utf-8-sig: exports saved by Windows tools may start with a UTF-8 BOM.
    text = Path(path).read_text(encoding="utf-8-sig")
    if text.lstrip().startswith(("<?xml", "<policy")):
        raise ValueError(
            f"{Path(path).name}: this looks like an XML policy export; waf-steward reads the JSON "
            "policy export (GUI 'Export Policy' with format JSON, or export-policy with format json)"
        )
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{Path(path).name}: not valid JSON ({exc.msg} at line {exc.lineno})") from exc
    doc = unwrap_policy_document(doc)
    if isinstance(doc, dict) and "items" in doc and "policy" not in doc:
        raise ValueError(
            f"{Path(path).name}: this is an iControl REST collection (e.g. GET /mgmt/tm/asm/policies), "
            "not a policy export; export the policy as JSON first"
        )
    body = doc.get("policy", doc) if isinstance(doc, dict) else None
    if not isinstance(body, dict) or not (_POLICY_MARKERS & body.keys()):
        raise ValueError(
            f"{Path(path).name}: not an ASM / Advanced WAF policy export "
            "(no 'policy' object or known policy sections found)"
        )
    return parse_policy(doc)
