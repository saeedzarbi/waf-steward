"""Read-only importer for a documented subset of ModSecurity SecLang.

The importer never executes configuration, never writes to a WAF, and never
treats unsupported directives as if they had been applied. Include resolution
is confined to an explicit root and rejects traversal, loops and oversized
input.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path

from waf_steward.canonical import (
    CanonicalExclusion,
    CanonicalPolicy,
    CanonicalRule,
    Provenance,
    UnsupportedItem,
)

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_TOTAL_BYTES = 8 * 1024 * 1024
MAX_FILES = 64
MAX_INCLUDE_DEPTH = 8
MAX_LINE_CHARS = 16_384

_ENGINE = {"on": "On", "off": "Off", "detectiononly": "DetectionOnly"}
_ID = re.compile(r"\bid:([0-9]{1,12})\b", re.I)
_PHASE = re.compile(r"\bphase:([0-9]+)\b", re.I)
_SEVERITY = re.compile(r"\bseverity:['\"]?([A-Za-z0-9]+)['\"]?", re.I)
_TAG = re.compile(r"\btag:['\"]([^'\"]+)['\"]", re.I)
_CRS_VER = re.compile(r"tx\.crs_setup_version\s*=\s*([0-9]{3,6})", re.I)
_RANGE = re.compile(r"^([0-9]+)-([0-9]+)$")
_SUPPORTED = {
    "secruleengine",
    "secrule",
    "secruleremovebyid",
    "secruleremovebytag",
    "secruleupdatetargetbyid",
    "secruleupdatetargetbytag",
    "include",
    "secaction",
    "secdefaultaction",
    "sec何种",
}
# The last item is a placeholder removed below; keep the set explicit.
_SUPPORTED.discard("sec何种")
_SETTINGS = {
    "secrequestbodyaccess",
    "secresponsebodyaccess",
    "secauditengine",
    "secauditlogformat",
    "secauditlogtype",
    "secauditlogparts",
    "secargumentslimit",
    "secrequestbodynofileslimit",
}
_CONF_SUFFIXES = {".conf", ".config"}
_CTL = re.compile(r"\bctl:", re.I)


@dataclass
class ImportResult:
    policy: CanonicalPolicy
    files: list[str] = field(default_factory=list)


def _fail(message: str) -> None:
    raise ValueError(message)


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def _read_file(path: Path) -> str:
    size = path.stat().st_size
    if size > MAX_FILE_BYTES:
        _fail("ModSecurity configuration file exceeds the maximum supported size")
    data = path.read_bytes()
    if len(data) > MAX_FILE_BYTES:
        _fail("ModSecurity configuration file exceeds the maximum supported size")
    if b"\x00" in data:
        _fail("ModSecurity configuration contains binary data")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        _fail("ModSecurity configuration is not valid UTF-8")
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        _fail("file looks like JSON, not ModSecurity SecLang")
    return text


def _strip_comment(line: str) -> str:
    out: list[str] = []
    quote: str | None = None
    escaped = False
    for ch in line:
        if quote:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in {'"', "'"}:
            quote = ch
            out.append(ch)
            continue
        if ch == "#":
            break
        out.append(ch)
    return "".join(out).rstrip()


def _join_lines(text: str) -> list[tuple[int, str]]:
    joined: list[tuple[int, str]] = []
    buf = ""
    start = 1
    for idx, raw in enumerate(text.splitlines(), 1):
        if len(raw) > MAX_LINE_CHARS:
            _fail("ModSecurity configuration line exceeds the maximum supported size")
        line = _strip_comment(raw)
        if not buf:
            start = idx
        if line.endswith("\\"):
            buf += line[:-1]
            continue
        buf += line
        if buf.strip():
            joined.append((start, buf.strip()))
        buf = ""
    if buf.strip():
        joined.append((start, buf.strip()))
    return joined


def _split_tokens(line: str) -> list[str]:
    tokens: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    escaped = False
    for ch in line:
        if quote:
            if escaped:
                buf.append(ch)
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            else:
                buf.append(ch)
            continue
        if ch in {'"', "'"}:
            quote = ch
            continue
        if ch.isspace():
            if buf:
                tokens.append("".join(buf))
                buf = []
            continue
        buf.append(ch)
    if quote:
        _fail("unterminated quoted string in ModSecurity configuration")
    if buf:
        tokens.append("".join(buf))
    return tokens


def _expand_ids(tokens: list[str]) -> list[str]:
    ids: list[str] = []
    for token in tokens:
        ranged = _RANGE.fullmatch(token)
        if ranged:
            start, end = int(ranged.group(1)), int(ranged.group(2))
            if start > end or end - start > 10_000:
                _fail("invalid ModSecurity rule id range")
            ids.extend(str(i) for i in range(start, end + 1))
            continue
        if not token.isdigit():
            _fail("invalid ModSecurity rule id")
        ids.append(token)
    if not ids:
        _fail("ModSecurity remove/update directive has no rule id")
    return ids


def _short_id(*parts: object) -> str:
    return hashlib.sha256("|".join(map(str, parts)).encode("utf-8")).hexdigest()[:12]


class _Importer:
    def __init__(self, root: Path, origin: Path) -> None:
        self.root = root.resolve()
        self.origin = origin.resolve()
        self.seen: set[Path] = set()
        self.stack: list[Path] = []
        self.total_bytes = 0
        self.files: list[str] = []
        self.rules: list[CanonicalRule] = []
        self.exclusions: list[CanonicalExclusion] = []
        self.unsupported: list[UnsupportedItem] = []
        self.settings: dict[str, str] = {}
        self.mode: str | None = None
        self.ruleset_version: str | None = None
        self.notes: list[str] = [
            "Observed configuration only; this is not proof of the installed effective policy."
        ]

    def rel(self, path: Path) -> str:
        try:
            return path.resolve().relative_to(self.root).as_posix()
        except ValueError:
            return path.name

    def load(self, path: Path, depth: int) -> None:
        resolved = path.resolve()
        if depth > MAX_INCLUDE_DEPTH:
            _fail("ModSecurity include depth exceeds the maximum supported limit")
        if not _is_within(resolved, self.root):
            _fail("ModSecurity include path escapes the policy root")
        if resolved in self.stack:
            _fail("ModSecurity include loop detected")
        if resolved in self.seen:
            return
        if not resolved.is_file():
            _fail("ModSecurity include target is not a readable file")
        if resolved.suffix.lower() not in _CONF_SUFFIXES:
            _fail("ModSecurity include target is not a supported configuration file")
        if len(self.seen) >= MAX_FILES:
            _fail("ModSecurity configuration includes too many files")
        text = _read_file(resolved)
        self.total_bytes += len(text.encode("utf-8"))
        if self.total_bytes > MAX_TOTAL_BYTES:
            _fail("ModSecurity configuration exceeds the maximum supported size")
        self.seen.add(resolved)
        self.stack.append(resolved)
        self.files.append(self.rel(resolved))
        source = self.rel(resolved)
        for line_no, line in _join_lines(text):
            self._directive(source, line_no, line, resolved.parent, depth)
        self.stack.pop()

    def include(self, spec: str, current_dir: Path, depth: int) -> None:
        if not spec or spec.startswith("~") or spec.startswith("\\\\"):
            _fail("unsupported ModSecurity include path")
        spec_path = Path(spec)
        base = spec_path if spec_path.is_absolute() else (current_dir / spec)
        if "*" in spec or "?" in spec:
            if "**" in spec:
                _fail("recursive ModSecurity include globs are not supported")
            parent = base.parent
            if not _is_within(parent, self.root):
                _fail("ModSecurity include path escapes the policy root")
            matches = sorted(
                p for p in parent.glob(base.name) if p.is_file() and p.suffix.lower() in _CONF_SUFFIXES
            )
            if not matches:
                self.unsupported.append(
                    UnsupportedItem(
                        "Include",
                        "include glob matched no files",
                        Provenance("missing", self.rel(current_dir), None),
                    )
                )
                return
            for match in matches:
                self.load(match, depth + 1)
            return
        self.load(base, depth + 1)

    def _directive(self, source: str, line_no: int, line: str, current_dir: Path, depth: int) -> None:
        tokens = _split_tokens(line)
        if not tokens:
            return
        name = tokens[0]
        key = name.lower()
        prov = Provenance("observed", source, line_no)
        if key == "include":
            if len(tokens) != 2:
                _fail("Include requires a single path")
            self.include(tokens[1], current_dir, depth)
            return
        if key in {"secrule", "secaction", "secdefaultaction"} and _CTL.search(line):
            self.unsupported.append(
                UnsupportedItem(
                    name,
                    "runtime ctl action is outside the supported import subset",
                    Provenance("unsupported", source, line_no),
                )
            )
        if key == "secruleengine":
            if len(tokens) != 2 or tokens[1].lower() not in _ENGINE:
                _fail("invalid SecRuleEngine value")
            self.mode = _ENGINE[tokens[1].lower()]
            self.settings["SecRuleEngine"] = self.mode
            return
        if key == "secrule":
            self._secrule(tokens, prov)
            return
        if key == "secruleremovebyid":
            for rule_id in _expand_ids(tokens[1:]):
                self.exclusions.append(
                    CanonicalExclusion(
                        id=_short_id("remove_by_id", rule_id, source, line_no),
                        kind="remove_by_id",
                        rule_id=rule_id,
                        broad=True,
                        provenance=prov,
                    )
                )
            return
        if key == "secruleremovebytag":
            if len(tokens) < 2:
                _fail("SecRuleRemoveByTag requires a tag")
            for tag in tokens[1:]:
                self.exclusions.append(
                    CanonicalExclusion(
                        id=_short_id("remove_by_tag", tag, source, line_no),
                        kind="remove_by_tag",
                        tag=tag,
                        broad=True,
                        uncertain=True,
                        provenance=prov,
                    )
                )
            return
        if key == "secruleupdatetargetbyid":
            if len(tokens) < 3:
                _fail("SecRuleUpdateTargetById requires a rule id and target")
            rule_id = tokens[1]
            target = ",".join(tokens[2:])
            collection, _, parameter = target.partition(":")
            collection = collection.lstrip("!")
            self.exclusions.append(
                CanonicalExclusion(
                    id=_short_id("update_target_by_id", rule_id, target, source, line_no),
                    kind="update_target_by_id",
                    rule_id=rule_id,
                    target=target,
                    collection=collection or None,
                    parameter=parameter or None,
                    broad=not parameter or "*" in target,
                    uncertain=True,
                    provenance=prov,
                )
            )
            return
        if key == "secruleupdatetargetbytag":
            if len(tokens) < 3:
                _fail("SecRuleUpdateTargetByTag requires a tag and target")
            tag = tokens[1]
            target = ",".join(tokens[2:])
            self.exclusions.append(
                CanonicalExclusion(
                    id=_short_id("update_target_by_tag", tag, target, source, line_no),
                    kind="update_target_by_tag",
                    tag=tag,
                    target=target,
                    broad=True,
                    uncertain=True,
                    provenance=prov,
                )
            )
            return
        if key in {"secaction", "secdefaultaction"}:
            actions = tokens[1] if len(tokens) > 1 else ""
            match = _CRS_VER.search(actions)
            if match:
                raw = match.group(1)
                if len(raw) >= 3:
                    decoded = _decode_crs_setup_version(raw)
                    if decoded:
                        self.ruleset_version = decoded
            self.settings[name] = actions
            return
        if key in _SETTINGS:
            self.settings[name] = " ".join(tokens[1:])
            return
        self.unsupported.append(
            UnsupportedItem(
                name,
                "directive is outside the supported import subset",
                Provenance("unsupported", source, line_no),
            )
        )

    def _secrule(self, tokens: list[str], prov: Provenance) -> None:
        if len(tokens) < 3:
            _fail("SecRule requires variables and an operator")
        variables = tokens[1]
        actions = tokens[3] if len(tokens) > 3 else ""
        rule_id_match = _ID.search(actions)
        rule_id = rule_id_match.group(1) if rule_id_match else f"unidentified:{prov.file}:{prov.line}"
        phase = _PHASE.search(actions)
        severity = _SEVERITY.search(actions)
        tags = tuple(_TAG.findall(actions))
        targets = tuple(part.strip() for part in variables.split("|") if part.strip())
        enabled = None if not rule_id_match else True
        if not rule_id_match:
            self.unsupported.append(
                UnsupportedItem("SecRule", "rule has no id action; identity is incomplete", prov)
            )
        self.rules.append(
            CanonicalRule(
                id=rule_id,
                enabled=enabled,
                severity=severity.group(1) if severity else None,
                phase=phase.group(1) if phase else None,
                tags=tags,
                targets=targets,
                provenance=prov,
            )
        )
        match = _CRS_VER.search(actions)
        if match and not self.ruleset_version:
            decoded = _decode_crs_setup_version(match.group(1))
            if decoded:
                self.ruleset_version = decoded


def _decode_crs_setup_version(raw: str) -> str | None:
    """Decode CRS setup integers such as 4253 -> 4.25.3 when the encoding is unambiguous."""
    if not raw.isdigit():
        return None
    if len(raw) == 4:
        return f"{raw[0]}.{raw[1:3]}.{raw[3]}"
    if len(raw) == 5:
        return f"{raw[0]}.{raw[1:3]}.{raw[3:]}"
    return raw


def import_modsecurity_policy(path: str | Path) -> CanonicalPolicy:
    origin = Path(path)
    if not origin.exists():
        raise OSError(f"policy path not found: {origin.name}")
    if origin.is_file() and origin.suffix.lower() not in _CONF_SUFFIXES:
        _fail("ModSecurity policy file must use a .conf or .config suffix")
    if origin.is_dir():
        root = origin
        entries = sorted(
            p for p in origin.iterdir() if p.is_file() and p.suffix.lower() in {".conf", ".config"}
        )
        if not entries:
            _fail("ModSecurity policy directory contains no .conf files")
        importer = _Importer(root, origin)
        for entry in entries:
            importer.load(entry, 0)
        policy_id = origin.name
    else:
        root = origin.parent
        importer = _Importer(root, origin)
        importer.load(origin, 0)
        policy_id = origin.name
    seen_ids: set[str] = set()
    duplicate_ids: list[str] = []
    for rule in importer.rules:
        if rule.id in seen_ids and rule.id not in duplicate_ids:
            duplicate_ids.append(rule.id)
        seen_ids.add(rule.id)
    if duplicate_ids:
        importer.unsupported.append(
            UnsupportedItem(
                "SecRule",
                "duplicate rule identifiers were observed: " + ", ".join(sorted(duplicate_ids)),
                Provenance("unsupported", importer.files[0] if importer.files else None, None),
            )
        )
    if origin.is_dir():
        importer.notes.append(
            "Directory import observes matching files in sorted order. That listing is not a ModSecurity Include graph."
        )
    completeness = "complete" if not importer.unsupported else "incomplete"
    if importer.unsupported:
        importer.notes.append(
            "Unsupported or incompletely interpreted directives were present; comparison must not claim full semantic equivalence."
        )
    importer.notes.append(
        "Completeness means every observed directive was in the supported subset. It is not proof of the installed effective policy."
    )
    ruleset = (
        "OWASP CRS"
        if importer.ruleset_version or any("OWASP_CRS" in t for r in importer.rules for t in r.tags)
        else None
    )
    return CanonicalPolicy(
        adapter="modsecurity",
        vendor="OWASP",
        engine="ModSecurity",
        policy_id=policy_id,
        completeness=completeness,
        ruleset=ruleset,
        ruleset_version=importer.ruleset_version,
        mode=importer.mode,
        rules=tuple(importer.rules),
        exclusions=tuple(importer.exclusions),
        settings=tuple(sorted(importer.settings.items())),
        unsupported=tuple(importer.unsupported),
        source_files=tuple(importer.files),
        notes=tuple(importer.notes),
    )
