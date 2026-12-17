"""Generate the synthetic example data used by the README quickstart and the tests.

Everything here is fake: the application, IPs, card numbers, national IDs and
IBANs are generated (checksums are valid on purpose, so masking can be shown).
Signature IDs and names are illustrative placeholders, not real F5 signature data.

Run:  python examples/generate_fixtures.py   (writes into examples/)
"""

from __future__ import annotations

import base64
import csv
import json
import random
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import quote_plus, urlencode

OUT = Path(__file__).resolve().parent
RNG = random.Random(20261217)
START = datetime(2026, 12, 1, 8, 0, 0)

SIGS = {
    "200001088": "Cross Site Scripting (XSS) HTML tag (Parameter) [synthetic]",
    "200000098": "XSS script-like tag (Parameter) [synthetic]",
    "200002147": "SQL-INJ expressions (Parameter) [synthetic]",
    "200002333": "SQL comment sequence (Parameter) [synthetic]",
    "200003041": "Generic base64-like payload (Parameter) [synthetic]",
    "200007002": "Directory traversal (Parameter) [synthetic]",
}


# ---------------------------------------------------------------- fake PII
def luhn_complete(prefix: str, length: int = 16) -> str:
    body = prefix + "".join(str(RNG.randint(0, 9)) for _ in range(length - len(prefix) - 1))
    total = 0
    for i, ch in enumerate(reversed(body)):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return body + str((10 - total % 10) % 10)


def national_id() -> str:
    while True:
        first = "".join(str(RNG.randint(0, 9)) for _ in range(9))
        s = sum(int(first[i]) * (10 - i) for i in range(9)) % 11
        nid = first + str(s if s < 2 else 11 - s)
        if len(set(nid)) > 1:
            return nid


def sheba() -> str:
    bban = "0" + "".join(str(RNG.randint(0, 9)) for _ in range(21))
    numeric = bban + "1827" + "00"  # I=18, R=27
    check = 98 - int(numeric) % 97
    return f"IR{check:02d}{bban}"


def mobile() -> str:
    return "09" + "".join(str(RNG.randint(0, 9)) for _ in range(9))


def client_ip(pool: int) -> str:
    return f"172.16.{pool // 250}.{pool % 250 + 1}"


# ---------------------------------------------------------------- records
records: list[dict[str, object]] = []
support = [700000000000000000]


def b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def viol_xml(viols: list[dict[str, object]]) -> str:
    parts = []
    for v in viols:
        x = f"<violation><viol_index>{v.get('index', 42)}</viol_index><viol_name>{v['name']}</viol_name>"
        x += f"<context>{v.get('context', 'parameter')}</context>"
        if "param" in v and not v.get("kw_only"):
            x += f"<parameter_data><name>{b64(str(v['param']))}</name><value>{b64(str(v['value']))}</value></parameter_data>"
        if "metachar" in v:
            x += f"<wrong_meta_char>{v['metachar']}</wrong_meta_char>"
        if "sig" in v:
            x += f"<sig_data><sig_id>{v['sig']}</sig_id><blocking_mask>7</blocking_mask>"
            if v.get("kw_only"):
                buf = str(v["buffer"])
                x += f"<kw_data><buffer>{b64(buf)}</buffer><offset>{v['offset']}</offset><length>8</length></kw_data>"
            x += "</sig_data>"
        x += "</violation>"
        parts.append(x)
    return (
        "<?xml version='1.0' encoding='UTF-8'?><BAD_MSG><request-violations>"
        + "".join(parts)
        + "</request-violations></BAD_MSG>"
    )


def add(
    t: datetime,
    ip: str,
    method: str,
    uri: str,
    status: str,
    params: dict[str, str] | None = None,
    query: dict[str, str] | None = None,
    viols: list[dict[str, object]] | None = None,
    json_body: bool = False,
    attack_type: str = "",
) -> None:
    support[0] += RNG.randint(1, 999)
    qs = urlencode(query or {})
    body = ""
    ctype = ""
    if params:
        if json_body:
            body, ctype = json.dumps(params, ensure_ascii=False), "application/json"
        else:
            body, ctype = urlencode(params), "application/x-www-form-urlencoded"
    sid = "".join(RNG.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(24))
    raw = (
        f"{method} {uri}{'?' + qs if qs else ''} HTTP/1.1\r\nHost: ebank.example.test\r\n"
        f"Cookie: ASP.NET_SessionId={sid}; TS01a2b3c4=01{sid[:10]}ff\r\n"
        + (f"Content-Type: {ctype}\r\n" if ctype else "")
        + f"\r\n{body}"
    )
    viols = viols or []
    sig_ids = [str(v["sig"]) for v in viols if "sig" in v]
    names = []
    for v in viols:
        names.append(
            {
                "VIOL_ATTACK_SIGNATURE": "Attack signature detected",
                "VIOL_PARAMETER_VALUE_METACHAR": "Illegal meta character in value",
                "VIOL_PARAMETER_VALUE_LENGTH": "Illegal parameter value length",
            }[str(v["name"])]
        )
    records.append(
        {
            "date_time": t.strftime("%Y-%m-%d %H:%M:%S"),
            "unit_hostname": "bigip-dmz-01.example.test",
            "policy_name": "/Common/ebank_portal",
            "ip_client": ip,
            "method": method,
            "protocol": "HTTPS",
            "uri": uri,
            "query_string": qs,
            "request_status": status,
            "response_code": "0" if status == "blocked" else "200",
            "support_id": str(support[0]),
            "violations": ",".join(dict.fromkeys(names)),
            "sig_ids": ",".join(sig_ids),
            "sig_names": ",".join(SIGS[s] for s in sig_ids),
            "attack_type": attack_type,
            "violation_details": viol_xml(viols) if viols else "",
            "request": raw,
        }
    )


def ts(day_span: int = 7) -> datetime:
    return START + timedelta(seconds=RNG.randint(0, day_span * 86400))


# 1. ViewState blobs on the legacy WebForms transfer page -> FP (signature, param from kw_data)
for i in range(60):
    vs = base64.b64encode(bytes(RNG.randint(0, 255) for _ in range(180))).decode()
    params = {
        "__VIEWSTATE": vs,
        "__EVENTVALIDATION": base64.b64encode(bytes(RNG.randint(0, 255) for _ in range(48))).decode(),
        "amount": str(RNG.randint(10, 900) * 10000),
        "destSheba": sheba(),
        "btnSubmit": "Transfer",
    }
    body = urlencode(params)
    offset = body.index("__VIEWSTATE=") + 20
    add(
        ts(),
        client_ip(RNG.randint(0, 120)),
        "POST",
        "/Transfer.aspx",
        "blocked",
        params,
        viols=[
            {
                "name": "VIOL_ATTACK_SIGNATURE",
                "sig": "200001088",
                "kw_only": True,
                "buffer": body,
                "offset": offset,
            }
        ],
    )

# 2. Rich text in the support ticket body -> FP (signature)
snippets = [
    "<p>Hello, my <strong>card</strong> was charged twice.</p>",
    "<p>Please check <em>transaction</em> from yesterday<br>Thanks</p>",
    "<ul><li>Card ending 1234</li><li>Amount 500,000 IRR</li></ul>",
    '<p dir="rtl">\u0633\u0644\u0627\u0645\u060c \u0645\u0628\u0644\u063a \u062f\u0648 \u0628\u0627\u0631 \u06a9\u0633\u0631 \u0634\u062f</p>',
]
for i in range(40):
    val = RNG.choice(snippets)
    add(
        ts(),
        client_ip(RNG.randint(0, 200)),
        "POST",
        "/support/ticket",
        "blocked",
        {"subject": "Double charge", "body": val, "email": f"user{i}@mail.example.test"},
        viols=[{"name": "VIOL_ATTACK_SIGNATURE", "sig": "200000098", "param": "body", "value": val}],
    )

# 3. Base64 metadata in the JSON payment API -> FP, proposal: isBase64
for i in range(35):
    meta = base64.b64encode(
        f"ref={RNG.randint(10**8, 10**9)}&channel=mobile&v=3.{RNG.randint(0, 9)}".encode()
    ).decode()
    p = {
        "amount": str(RNG.randint(1, 99) * 100000),
        "currency": "IRR",
        "destinationIban": sheba(),
        "metadata": meta,
    }
    add(
        ts(),
        client_ip(RNG.randint(0, 150)),
        "POST",
        "/api/v1/payments",
        "blocked",
        p,
        json_body=True,
        viols=[{"name": "VIOL_ATTACK_SIGNATURE", "sig": "200003041", "param": "metadata", "value": meta}],
    )

# 4. Persian search text with parentheses -> FP (meta character)
queries = [
    "\u0642\u0633\u0637 (\u0648\u0627\u0645)",
    "\u06a9\u0627\u0631\u062a (\u0634\u062a\u0627\u0628)",
    "\u0627\u0646\u062a\u0642\u0627\u0644 \u0648\u062c\u0647 (\u067e\u0627\u06cc\u0627)",
]
for i in range(30):
    q = RNG.choice(queries)
    add(
        ts(),
        client_ip(RNG.randint(0, 220)),
        "GET",
        "/Search.aspx",
        "blocked",
        query={"q": q},
        viols=[{"name": "VIOL_PARAMETER_VALUE_METACHAR", "param": "q", "value": q, "metachar": "0x28"}],
    )

# 5. Long Persian description on transfer -> FP (length)
for i in range(12):
    desc = (
        "\u0628\u0627\u0628\u062a \u0627\u062c\u0627\u0631\u0647 \u0645\u0627\u0647 \u0622\u0630\u0631 "
        * RNG.randint(8, 14)
    )
    add(
        ts(),
        client_ip(RNG.randint(0, 220)),
        "POST",
        "/Transfer.aspx",
        "blocked",
        {"description": desc, "amount": "1000000"},
        viols=[{"name": "VIOL_PARAMETER_VALUE_LENGTH", "param": "description", "value": desc}],
    )

# 6. Attacks -> likely true positives
attackers = ["185.220.101.7", "45.155.205.99"]
for i in range(15):
    val = RNG.choice(["1 union select username,password from users--", "1) union all select null,null--"])
    add(
        ts(),
        RNG.choice(attackers),
        "GET",
        f"/api/v1/accounts/{RNG.randint(1000, 9999)}",
        "blocked",
        query={"sort": val},
        attack_type="SQL-Injection",
        viols=[{"name": "VIOL_ATTACK_SIGNATURE", "sig": "200002147", "param": "sort", "value": val}],
    )
for i in range(10):
    val = "admin' or 1=1--"
    add(
        ts(),
        attackers[0],
        "POST",
        "/login.aspx",
        "blocked",
        {"username": val, "password": "x"},
        attack_type="SQL-Injection",
        viols=[{"name": "VIOL_ATTACK_SIGNATURE", "sig": "200002147", "param": "username", "value": val}],
    )
for i in range(5):
    val = "<script>alert(document.cookie)</script>"
    add(
        ts(),
        attackers[1],
        "POST",
        "/support/ticket",
        "blocked",
        {"subject": val, "body": "x"},
        attack_type="Cross Site Scripting (XSS)",
        viols=[{"name": "VIOL_ATTACK_SIGNATURE", "sig": "200000098", "param": "subject", "value": val}],
    )
for i in range(6):
    val = "../../../../etc/passwd"
    add(
        ts(),
        attackers[1],
        "GET",
        "/download.aspx",
        "blocked",
        query={"file": val},
        attack_type="Path Traversal",
        viols=[{"name": "VIOL_ATTACK_SIGNATURE", "sig": "200007002", "param": "file", "value": val}],
    )

# 7. Ambiguous free text -> needs review
for i in range(8):
    val = RNG.choice(["Unit 4 -- Block B, Tehran", "No. 12 -- 3rd floor, Shiraz"])
    add(
        ts(),
        client_ip(RNG.randint(0, 220)),
        "POST",
        "/api/v1/profile",
        "blocked",
        {"address": val, "email": f"c{i}@mail.example.test", "mobile": mobile()},
        json_body=True,
        viols=[{"name": "VIOL_ATTACK_SIGNATURE", "sig": "200002333", "param": "address", "value": val}],
    )

# 8. Normal (passed) traffic, with PII to show masking and value typing
for i in range(220):
    t = ts()
    ip = client_ip(RNG.randint(0, 240))
    kind = RNG.randint(0, 6)
    if kind == 0:
        add(
            t,
            ip,
            "POST",
            "/login.aspx",
            "passed",
            {
                "username": f"user{RNG.randint(1, 999)}",
                "password": "S3cret!" + str(i),
                "nationalCode": national_id(),
            },
        )
    elif kind == 1:
        add(
            t,
            ip,
            "GET",
            f"/api/v1/accounts/{RNG.randint(1000, 9999)}",
            "passed",
            query={"sort": "date", "page": str(RNG.randint(1, 9))},
        )
    elif kind == 2:
        add(
            t,
            ip,
            "POST",
            "/api/v1/payments",
            "passed",
            {
                "amount": str(RNG.randint(1, 99) * 100000),
                "currency": "IRR",
                "destinationIban": sheba(),
                "cardNumber": luhn_complete("603799"),
            },
            json_body=True,
        )
    elif kind == 3:
        add(
            t,
            ip,
            "GET",
            "/Search.aspx",
            "passed",
            query={"q": RNG.choice(["loan", "card", "\u0648\u0627\u0645"])},
        )
    elif kind == 4:
        add(
            t,
            ip,
            "POST",
            "/api/v1/profile",
            "passed",
            {"address": "Valiasr St, Tehran", "email": f"p{i}@mail.example.test", "mobile": mobile()},
            json_body=True,
        )
    elif kind == 5:
        add(t, ip, "GET", "/api/v1/internal/export", "passed", query={"from": "2026-12-01", "format": "csv"})
    else:
        add(t, ip, "GET", f"/static/js/app.{RNG.randint(1, 3)}.js", "passed")

records.sort(key=lambda r: str(r["date_time"]))

with open(OUT / "requests.jsonl", "w", encoding="utf-8") as fh:
    for r in records:
        fh.write(json.dumps(r, ensure_ascii=False) + "\n")

# Same data, 25 blocked lines, in the Splunk key=value storage format.
SPLUNK_KEYS = [
    ("attack_type", "attack_type"),
    ("date_time", "date_time"),
    ("ip_client", "ip_client"),
    ("method", "method"),
    ("policy_name", "policy_name"),
    ("query_str", "query_string"),
    ("req_status", "request_status"),
    ("sig_ids", "sig_ids"),
    ("sig_names", "sig_names"),
    ("support_id", "support_id"),
    ("uri", "uri"),
    ("violate_details", "violation_details"),
    ("violations", "violations"),
]
blocked = [r for r in records if r["request_status"] == "blocked"]
with open(OUT / "requests.splunk.log", "w", encoding="utf-8") as fh:
    for r in blocked[:25]:
        kv = ",".join(f'{k}="{str(r[src]).replace(chr(34), chr(39))}"' for k, src in SPLUNK_KEYS)
        fh.write(f"Dec  1 08:00:00 bigip-dmz-01 ASM:f5_asm=Splunk-F5-ASM,{kv}\n")

with open(OUT / "requests.csv", "w", encoding="utf-8", newline="") as fh:
    cols = [
        "date_time",
        "ip_client",
        "method",
        "uri",
        "query_string",
        "request_status",
        "policy_name",
        "support_id",
        "violations",
        "sig_ids",
        "sig_names",
        "violation_details",
    ]
    wcsv = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
    wcsv.writeheader()
    for r in blocked[:25]:
        wcsv.writerow(r)

# ---------------------------------------------------------------- policy
policy = {
    "policy": {
        "name": "ebank_portal",
        "fullPath": "/Common/ebank_portal",
        "description": "Synthetic example policy for waf-steward (not a real organisation)",
        "template": {"name": "POLICY_TEMPLATE_RAPID_DEPLOYMENT"},
        "applicationLanguage": "utf-8",
        "enforcementMode": "blocking",
        "signature-sets": [
            {"name": "Generic Detection Signatures (High/Medium Accuracy)", "block": True, "alarm": True},
            {"name": "Low Accuracy Signatures", "block": False, "alarm": True},
        ],
        "signatures": [{"signatureId": 200004461, "enabled": False}],
        "blocking-settings": {
            "violations": [
                {"name": "VIOL_ATTACK_SIGNATURE", "alarm": True, "block": True, "learn": True},
                {"name": "VIOL_PARAMETER_VALUE_METACHAR", "alarm": True, "block": True, "learn": True},
                {"name": "VIOL_PARAMETER_VALUE_LENGTH", "alarm": True, "block": True, "learn": True},
                {"name": "VIOL_EVASION", "alarm": True, "block": False, "learn": True},
            ]
        },
        "urls": [
            {"name": "/login.aspx", "method": "POST", "protocol": "https", "type": "explicit"},
            {"name": "/Transfer.aspx", "method": "POST", "protocol": "https", "type": "explicit"},
            {"name": "/Search.aspx", "method": "GET", "protocol": "https", "type": "explicit"},
            {"name": "/api/v1/payments", "method": "POST", "protocol": "https", "type": "explicit"},
            {
                "name": "/api/v1/accounts/*",
                "method": "GET",
                "protocol": "https",
                "type": "wildcard",
                "wildcardOrder": 2,
            },
            {"name": "/support/ticket", "method": "POST", "protocol": "https", "type": "explicit"},
            {
                "name": "/legacy/report.asp",
                "method": "*",
                "protocol": "https",
                "type": "explicit",
                "signatureOverrides": [{"signatureId": 200001475, "enabled": False}],
            },
            {
                "name": "/static/*",
                "method": "GET",
                "protocol": "https",
                "type": "wildcard",
                "wildcardOrder": 1,
                "attackSignaturesCheck": False,
                "description": "static assets, CR-1182 (2021)",
            },
            {
                "name": "*",
                "method": "*",
                "protocol": "https",
                "type": "wildcard",
                "wildcardOrder": 99,
                "signatureOverrides": [{"signatureId": 200000098, "enabled": False}],
            },
        ],
        "parameters": [
            {
                "name": "*",
                "type": "wildcard",
                "level": "global",
                "metacharsOnParameterValueCheck": True,
                "valueMetacharOverrides": [{"metachar": "0x27", "isAllowed": True}],
            },
            {
                "name": "__VIEWSTATE",
                "type": "explicit",
                "level": "global",
                "description": "ASP.NET WebForms state",
            },
            {"name": "password", "type": "explicit", "level": "global", "sensitiveParameter": True},
            {
                "name": "comment",
                "type": "explicit",
                "level": "url",
                "url": {"name": "/support/ticket", "method": "POST", "protocol": "https", "type": "explicit"},
                "attackSignaturesCheck": False,
            },
            {
                "name": "body",
                "type": "explicit",
                "level": "url",
                "url": {"name": "/support/ticket", "method": "POST", "protocol": "https", "type": "explicit"},
                "performStaging": True,
                "description": "ticket body; staged since 2024",
            },
        ],
        "whitelist-ips": [
            {
                "ipAddress": "10.0.0.0",
                "ipMask": "255.0.0.0",
                "blockRequests": "never",
                "neverLearnRequests": False,
            },
            {
                "ipAddress": "192.168.50.10",
                "ipMask": "255.255.255.255",
                "trustedByPolicyBuilder": True,
                "description": "QA scanner host",
            },
        ],
    },
    "modifications": [
        {
            "entityChanges": {"enabled": False},
            "entity": {"signatureId": 200101609},
            "entityType": "signature",
            "action": "add-or-update",
        }
    ],
}
(OUT / "policy.json").write_text(json.dumps(policy, indent=2) + "\n", encoding="utf-8")

# ---------------------------------------------------------------- OpenAPI (partial on purpose)
openapi = {
    "openapi": "3.0.3",
    "info": {"title": "ebank public API (synthetic)", "version": "1.4.0"},
    "paths": {
        "/api/v1/payments": {
            "post": {
                "requestBody": {
                    "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Payment"}}}
                }
            }
        },
        "/api/v1/accounts/{accountId}": {
            "get": {
                "parameters": [
                    {"name": "accountId", "in": "path", "required": True, "schema": {"type": "integer"}},
                    {"name": "sort", "in": "query", "schema": {"type": "string", "enum": ["date", "amount"]}},
                    {"name": "page", "in": "query", "schema": {"type": "integer"}},
                ]
            }
        },
        "/api/v1/profile": {
            "post": {
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "address": {"type": "string", "maxLength": 200},
                                    "email": {"type": "string", "format": "email"},
                                    "mobile": {"type": "string", "maxLength": 11},
                                },
                            }
                        }
                    }
                }
            }
        },
    },
    "components": {
        "schemas": {
            "Payment": {
                "type": "object",
                "properties": {
                    "amount": {"type": "string"},
                    "currency": {"type": "string", "maxLength": 3},
                    "destinationIban": {"type": "string", "maxLength": 26},
                    "metadata": {"type": "string", "format": "byte"},
                },
            }
        }
    },
}
(OUT / "openapi.json").write_text(json.dumps(openapi, indent=2) + "\n", encoding="utf-8")
print(f"wrote {len(records)} records, policy, openapi into {OUT}")
_ = quote_plus  # keep import for readers experimenting with encodings
