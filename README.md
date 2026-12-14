# spfchain

SPF/DKIM/DMARC chain verifier。零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd spfchain
python -m pip install -e .
python -m spfchain --zone config/example.zone
python -m spfchain --zone config/example.zone --format json
python -m spfchain --zone config/example.zone --fail-on critical
```

## 设计要点

- SPF include chains are walked as a graph with loop detection.
- Lookup count is accumulated along the walk, not per record.
- DMARC p=none is treated as no enforcement, same as a missing record.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- `--fail-on` 控制退出码；`none` 恒为 0。

## 许可

MIT
