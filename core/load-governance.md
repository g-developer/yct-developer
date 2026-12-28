# Load 治理说明

## 输入与落盘

支持输入：

- folder
- md
- txt
- zip
- tar.gz

所有输入必须保留原始结构，落盘到 `sources/raw/src_*`。`sources/curated/INDEX.md` 与
`sources/archived/INDEX.md` 只作为治理索引，不替代 raw source。

## 必做检查

1. completeness check
2. duplication check
3. conflict check
4. coverage check
5. traceability check

## Catalog 重建

主重建命令：

```bash
PYTHONDONTWRITEBYTECODE=1 uv run python scripts/rebuild_catalog.py --root . --apply --no-archive
```

重建会生成：

- `catalog/source-map.json`
- `catalog/unit-map.json`
- `catalog/asset-map.json`
- `catalog/trace-map.json`
- `catalog/coverage-matrix.json`
- per-source comparison reports

资产字段必须包含 `status`、`inheritance_mode`、`override_strategy`、
`resolution_strategy`、`source_ids`、`derived_from_units`、`resolution_rank`。

## 双向核验

```bash
PYTHONDONTWRITEBYTECODE=1 uv run python scripts/verify_bidirectional_extraction.py --root .
```

核验要求：

- 提取物必须来自输入文件：unit excerpt 必须能在 source 文本中找到。
- 输入文件必须被提取：每个非空文本文件至少有 file unit。
- asset 必须能回溯到 unit，unit 必须能回溯到 source。
- source 若不能追到 asset，必须有 ignored、rejected 或 archived 原因。
- `asset -> asset` version edge 不得 orphan。

## 导入原则

- 保留原始资料
- 不强行拆散 mixed source 的物理结构
- 必须输出 comparison report
- 不允许把非 active asset 推入 runtime 主链
- 不允许跨语言专属 topic 造成 coverage 缺口误报
