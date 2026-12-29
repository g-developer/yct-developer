# 跨语言固定金标

`paired.json` 保存独立编写并已与候选联调的 13 对固定样本，共 26 个正负样本，涉及 10 个适配器。规则、快照、金标和评测脚本直接采用已验候选。本次落库不重新生成规则或期望。工程审校记录保留在仓外，不代表人工签核，也不填写虚假的 `human_reviewer`。

正式种子位于 `catalog/v2-seeds/playbooks.json` 和 `catalog/v2-seeds/cards.json`。公开编译器从种子生成 `catalog/cards-v2.snapshot.json`。本代 `v2-phase1b2-g1` 包含 8 个战术包、20 张卡，其中 17 张卡的 `stack` 为 `lang_agnostic`；L0 列表为空。运行时高阶信号登记为 6 域、29 种。快照 `single_source_tables.scene_domains` 记录的是场景域，不能当作这 6 个高阶信号域。

## 加载与复跑

从 `/Users/g_developer/skills/yct-developer` 执行以下命令。Python 使用项目既有环境，不同步或添加依赖。构建、重建结果和诊断状态均放在仓外。

```sh
cd /Users/g_developer/skills/yct-developer
crosslang_tmp=$(mktemp -d /tmp/yct-crosslang-replay.XXXXXX)
env -u GOROOT GOCACHE=/tmp/yct-phase1b2-go-cache \
  go build -C yct-developer -o "$crosslang_tmp/yct-developer" ./cmd/yct-developer

UV_CACHE_DIR=/tmp/yct-phase1b2-uv-cache PYTHONDONTWRITEBYTECODE=1 \
  uv run --no-sync python -B scripts/v2/v2_snapshot_compiler.py \
  --root "$PWD" --generation-id v2-phase1b2-g1 \
  --playbooks catalog/v2-seeds/playbooks.json \
  --cards catalog/v2-seeds/cards.json \
  --output "$crosslang_tmp/rebuilt.json"
cmp catalog/cards-v2.snapshot.json "$crosslang_tmp/rebuilt.json"

UV_CACHE_DIR=/tmp/yct-phase1b2-uv-cache PYTHONDONTWRITEBYTECODE=1 \
  uv run --no-sync python -B eval/gold_v2/crosslang/eval_crosslang.py \
  --binary "$crosslang_tmp/yct-developer" \
  --snapshot "$PWD/catalog/cards-v2.snapshot.json" \
  --gold "$PWD/eval/gold_v2/crosslang/paired.json"
```

评测脚本把样本文本写入临时仓库，再通过真实 CLI 的 `deep-audit --no-external` 和 `event --host claude` 读取。它显式传递正式快照，不依赖已安装入口。它核对信号、行号、符号、绑卡、分审隔离和事件义务，再检查核销与拒绝路径。样本中的程序、SQL 和配置均不执行。正常诊断不是执行夹具，也不是第二方盲样。

`--use-default-snapshot` 可检查运行时的默认发现路径。使用前须准备能发现该正式快照的隔离布局；此时 `--snapshot` 只提供期望代号。上述显式加载命令不验证默认发现。`--external` 会另行调用本机已安装分析器，不下载工具；外部工具结果不能替代金标比较。

## 报告口径

只对固定样本报告 TP、FP、FN 和精确绑卡数，不宣称覆盖全部 29 种登记信号。金标与规则分开编写，但已经进行候选联调；不能将它描述为独立第二方盲测。候选阶段的通过记录不能替代正式文件与最终二进制的复跑结果。

`VIOLATED` 附有有效的最小重构方案，可以满足该诊断核销协议；它不表示方案已执行，也不表示代码已修复。`SAFE` 需要同站点证据和理由。`DEFERRED` 即使有批准、原因、负责人或工单，仍然失败，不能计为闭合。

脚本还要求重复核销、未知义务、跨文件证据、空重构方案和缺少延期责任人的输入被拒绝。预期的 CLI 拒绝退出码为 1；只有全部预期成立，评测脚本才以 0 退出。评测不启用 S4 L2 或 Codex 完整 Hook。
