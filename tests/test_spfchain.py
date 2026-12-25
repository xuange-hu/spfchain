"""spfchain tests: include graph, loop detection, DMARC/DKIM checks, exit gate."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from spfchain import audit_file, passes, render_json, render_text, scan_zone  # noqa: E402

CLEAN = (
    'example.com. IN TXT "v=spf1 include:_spf.a.example ~all"\n'
    '_spf.a.example. IN TXT "v=spf1 ip4:192.0.2.1 ~all"\n'
    'example.com. IN TXT "v=DMARC1; p=reject"\n'
    's1._domainkey.example.com. IN TXT "v=DKIM1; k=rsa; p=abc"\n'
)


def test_clean_chain():
    report = scan_zone(CLEAN)
    assert not report.findings
    assert report.spf_names == 2


def test_multiple_spf(tmp_path):
    zone = tmp_path / "z.txt"
    zone.write_text(CLEAN + 'example.com. IN TXT "v=spf1 -all"\n', encoding="utf-8")
    report = audit_file(str(zone))
    assert "SP001" in {f.rule for f in report.findings}


def test_include_loop(tmp_path):
    zone = tmp_path / "z.txt"
    zone.write_text(
        'example.com. IN TXT "v=spf1 include:loop.example ~all"\n'
        'loop.example. IN TXT "v=spf1 include:example.com ~all"\n',
        encoding="utf-8")
    report = audit_file(str(zone))
    assert "SP003" in {f.rule for f in report.findings}


def test_plus_all(tmp_path):
    zone = tmp_path / "z.txt"
    zone.write_text('example.com. IN TXT "v=spf1 +all"\n', encoding="utf-8")
    report = audit_file(str(zone))
    assert "SP006" in {f.rule for f in report.findings}


def test_dmarc_none(tmp_path):
    zone = tmp_path / "z.txt"
    zone.write_text(CLEAN.replace("p=reject", "p=none"), encoding="utf-8")
    report = audit_file(str(zone))
    assert "SP004" in {f.rule for f in report.findings}


def test_missing_dmarc_and_dkim():
    report = scan_zone('example.com. IN TXT "v=spf1 -all"\n')
    rules = {f.rule for f in report.findings}
    assert {"SP004", "SP005"} <= rules


def test_lookup_chain_over_limit():
    lines = []
    for i in range(12):
        nxt = f"s{i + 1}.example" if i < 11 else "end.example"
        lines.append(f's{i}.example. IN TXT "v=spf1 include:{nxt} ~all"')
    report = scan_zone("\n".join(lines))
    assert "SP002" in {f.rule for f in report.findings}
    assert report.max_lookups > 10


def test_text_json_and_gate():
    report = scan_zone('example.com. IN TXT "v=spf1 +all"\n')
    payload = json.loads(render_json(report))
    assert [f["rule"] for f in payload["findings"]] == [f.rule for f in report.sorted()]
    assert all(f.rule in render_text(report) for f in report.findings)
    assert not passes(report, "high")

def test_missing_input_exits_two(tmp_path):
    import importlib
    cli = importlib.import_module("spfchain.__main__")
    assert cli.main(['--zone', str(tmp_path / "missing-input")]) == 2
