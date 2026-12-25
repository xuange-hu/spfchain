# spfchain


[![ci](https://github.com/xuange-hu/spfchain/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/spfchain/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/spfchain/releases/tag/v1)

SPF/DKIM/DMARC chain verifier。零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd spfchain
python -m pip install "spfchain @ git+https://github.com/xuange-hu/spfchain@v1"
python -m spfchain --zone config/example.zone
python -m spfchain --zone config/example.zone --format json
python -m spfchain --zone config/example.zone --fail-on critical
```

第一条命令输出：

```text
spfchain report
  records     : 3
  SPF names   : 2
  max lookups : 3
  findings    : 4
  [critical] SP003 example.zone:0 SPF include loop
             evidence: include loop at example.com
  [critical] SP003 example.zone:0 SPF include loop
             evidence: include loop at _spf.a.example
  [high    ] SP004 example.zone:3 DMARC missing or p=none
             evidence: v=DMARC1; p=none; rua=mailto:d@example.com
  [low     ] SP005 example.zone:0 DKIM selector missing
             evidence: no DKIM TXT in this dump and no ._domainkey. owner present; verify <selector>._domainkey.<domain> directly
  note: DNS is read from a zone dump; live resolution requires a separate step
```

## 设计要点

- SPF include chains are walked as a graph with loop detection.
- Lookup count is accumulated along the walk, not per record.
- DMARC p=none is treated as no enforcement, same as a missing record.
- A partial zone dump (no `_dmarc.*` / `.*_domainkey.*` owner names) cannot prove DMARC/DKIM is missing: SP004/SP005 are reported as `low` with a note instead of `high` (real-world regression found on google.com TXT-only dump).

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 许可

MIT
