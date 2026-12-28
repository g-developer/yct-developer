# 冲突处理规则

## 冲突类型

- wording_conflict
- scope_conflict
- priority_conflict
- direct_rule_conflict
- coverage_impact
- runtime_impact

## 资产生命周期

- `active`：可进入 runtime 解析。
- `draft`：草稿，不进入 runtime。
- `review_required`：需要人工确认，不进入 runtime。
- `deprecated`：保留历史，不进入 runtime。
- `superseded`：已被替代，不进入 runtime。
- `archived`：仅留审计，不进入 runtime。

## 处理原则

1. 不静默覆盖 active 资产
2. 记录冲突类型和影响范围
3. 需要时进入人工 review
4. 如果出现替代关系，必须写入 `asset -> asset` trace
5. 如果只是 framework overlay 补充语言资产，使用 `partial_override`
6. 如果语言资产之间并存，使用 `coexist`
7. 如果资产需要回退，优先根据 catalog archive 和 trace 链定位上一版本

## 报告

对比报告必须包含：

- Import Summary
- Dedup Summary
- Conflict Summary
- Coverage Summary
- Trace Summary
- Change Impact
- Recommended Actions

命令：

```bash
PYTHONDONTWRITEBYTECODE=1 uv run python scripts/compare_sources.py --root . --write-report
```
