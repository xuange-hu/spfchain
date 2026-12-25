"""spfchain - SPF/DKIM/DMARC chain verifier.

Zero dependency. Reads a simplified DNS zone file, resolves SPF include chains,
detects loops and lookup-limit breaches, and checks DMARC/DKIM presence.
Every finding carries the zone line and the raw record.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_ORDER = {s: i for i, s in enumerate(SEVERITIES)}
MAX_LOOKUPS = 10


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    why: str


RULES: tuple[Rule, ...] = (
    Rule("SP001", "multiple SPF records", "critical", "a domain may publish exactly one SPF record"),
    Rule("SP002", "SPF lookup chain too long", "high", "more than 10 DNS lookups break SPF evaluation"),
    Rule("SP003", "SPF include loop", "critical", "include cycle makes SPF evaluation undefined"),
    Rule("SP004", "DMARC missing or p=none", "high", "no enforcement policy for domain spoofing"),
    Rule("SP005", "DKIM selector missing", "high", "no DKIM key published for the domain"),
    Rule("SP006", "SPF uses +all", "high", "SPF explicitly allows every sender"),
)
RULE_BY_ID = {r.id: r for r in RULES}


@dataclass(frozen=True)
class Finding:
    source: str
    line: int
    rule: str
    title: str
    severity: str
    why: str
    evidence: str

    def as_dict(self) -> dict:
        return {"source": self.source, "line": self.line, "rule": self.rule,
                "title": self.title, "severity": self.severity, "why": self.why,
                "evidence": self.evidence}


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    records: int = 0
    spf_names: int = 0
    max_lookups: int = 0

    def sorted(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (SEV_ORDER[f.severity], f.source, f.line, f.rule))

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def as_dict(self) -> dict:
        return {"findings": [f.as_dict() for f in self.sorted()],
                "finding_count": len(self.findings), "counts": self.counts(),
                "records": self.records, "spf_names": self.spf_names,
                "max_lookups": self.max_lookups,
                "notes": self.notes, "errors": self.errors}


def parse_zone(text: str) -> list[tuple[int, str, str]]:
    """Parse a tiny zone-file subset: name IN TXT "value"."""
    out: list[tuple[int, str, str]] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        m = re.match(r'^\s*(\S+)\s+IN\s+TXT\s+"([^"]*)"', raw, re.I)
        if m:
            out.append((lineno, m.group(1).rstrip(".").lower(), m.group(2)))
    return out


def scan_zone(text: str, source: str = "<zone>") -> Report:
    report = Report()
    records = parse_zone(text)
    report.records = len(records)

    def add(rule_id: str, line: int, evidence: str) -> None:
        r = RULE_BY_ID[rule_id]
        report.findings.append(Finding(source, line, r.id, r.title, r.severity, r.why, evidence[:200]))

    spf_by_name: dict[str, list[tuple[int, str]]] = {}
    dmarc: list[tuple[int, str]] = []
    dkim: list[tuple[int, str]] = []
    for line, name, value in records:
        low = value.lower()
        if "v=spf1" in low:
            spf_by_name.setdefault(name, []).append((line, value))
            if re.search(r"\+all\b", low):
                add("SP006", line, f"name={name} | {value}")
        elif "v=dmarc1" in low:
            dmarc.append((line, value))
        elif "v=dkim1" in low:
            dkim.append((line, value))
    report.spf_names = len(spf_by_name)

    for name, entries in spf_by_name.items():
        if len(entries) > 1:
            add("SP001", entries[1][0], f"name={name} count={len(entries)}")

    def walk(name: str, visiting: frozenset[str], depth: int) -> int:
        if name in visiting:
            add("SP003", 0, f"include loop at {name}")
            return depth
        entries = spf_by_name.get(name.lower(), [])
        if not entries:
            return depth
        line, value = entries[0]
        includes = [x.lower() for x in re.findall(r"include:([^\s]+)", value, re.I)]
        # RFC 7208: include, a, mx, ptr, exists and redirect each consume one DNS lookup.
        total = depth + len(includes) + len(re.findall(r"\b(?:a|mx|ptr|exists:|redirect=)\b", value, re.I))
        report.max_lookups = max(report.max_lookups, total)
        if total > MAX_LOOKUPS:
            add("SP002", line, f"lookups={total} limit={MAX_LOOKUPS} name={name}")
        for inc in includes:
            total = max(total, walk(inc, visiting | {name}, total))
        return total

    for name in list(spf_by_name):
        walk(name, frozenset(), 0)
    names = {name for _, name, _ in records}
    seen_dmarc_owner = any(n == "_dmarc" or n.startswith("_dmarc.") for n in names)
    seen_dkim_owner = any("._domainkey." in n or n.endswith("._domainkey") for n in names)

    def add_with(rule_id: str, line: int, evidence: str, severity: str) -> None:
        r = RULE_BY_ID[rule_id]
        report.findings.append(Finding(source, line, r.id, r.title, severity, r.why, evidence[:200]))

    if not dmarc:
        if seen_dmarc_owner:
            add("SP004", 0, "no DMARC record")
        else:
            # A partial zone dump (only the main name's TXT) cannot prove DMARC is
            # absent: DMARC lives at _dmarc.<domain>. Report low, not high, and say why.
            add_with("SP004", 0,
                     "no DMARC TXT in this dump and no _dmarc.* owner present; verify _dmarc.<domain> directly",
                     "low")
            report.notes.append("dump looks partial: include _dmarc.<domain> and <selector>._domainkey.<domain> records to verify DMARC/DKIM")
    else:
        line, value = dmarc[0]
        if re.search(r"\bp\s*=\s*none\b", value, re.I):
            add("SP004", line, value)
    if not dkim:
        if seen_dkim_owner:
            add("SP005", 0, "no DKIM record")
        else:
            add_with("SP005", 0,
                     "no DKIM TXT in this dump and no ._domainkey. owner present; verify <selector>._domainkey.<domain> directly",
                     "low")
    if not report.findings:
        report.notes.append("mail authentication chain complete; absence of findings is not proof of deliverability")
    report.notes.append("DNS is read from a zone dump; live resolution requires a separate step")
    return report


def audit_file(path: str) -> Report:
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(f"{path}: {exc}")
        return report
    return scan_zone(text, path.split("/")[-1].split("\\")[-1])


def render_text(report: Report) -> str:
    lines = ["spfchain report",
             f"  records     : {report.records}",
             f"  SPF names   : {report.spf_names}",
             f"  max lookups : {report.max_lookups}",
             f"  findings    : {len(report.findings)}"]
    for f in report.sorted():
        lines.append(f"  [{f.severity:<8}] {f.rule} {f.source}:{f.line} {f.title}")
        lines.append(f"             evidence: {f.evidence}")
    lines += [f"  note: {n}" for n in report.notes]
    lines += [f"  error: {e}" for e in report.errors]
    return "\n".join(lines)


def render_json(report: Report) -> str:
    return json.dumps(report.as_dict(), indent=2, ensure_ascii=False)


def passes(report: Report, fail_on: str | None) -> bool:
    if not fail_on or fail_on == "none":
        return True
    limit = SEV_ORDER.get(fail_on, len(SEVERITIES))
    return all(SEV_ORDER[f.severity] > limit for f in report.findings)
