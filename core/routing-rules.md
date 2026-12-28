# 路由规则

## Runtime 路由

优先顺序：

1. active 资产
2. scope 更精确
3. phase_priority 更高
4. runtime_priority 更高
5. source_trust 更高
6. curation_level 更高
7. version 更新

`resolution_rank` 是 active status、scope、phase priority、runtime priority、
source trust 和 curation level 的确定性排序值；version 不在该值中重复计入，
只由解析器外层排序作为最后 tie-breaker 使用。显式的高优先级规则优先于自动排序，
自动排序只用于同一 scope 下的稳定选择。

## 可执行解析

Runtime 只能消费 `catalog/asset-map.json` 中 `status=active` 的 Final Asset。
需要程序化解析时使用：

```bash
PYTHONDONTWRITEBYTECODE=1 uv run python scripts/resolve_assets.py --language typescript --framework react --topic testing
PYTHONDONTWRITEBYTECODE=1 uv run python scripts/resolve_assets.py --language python --framework fastapi --task implementation
PYTHONDONTWRITEBYTECODE=1 uv run python scripts/runtime_task_checklist.py --language go --framework gin --task review
```

解析规则：

1. framework overlay 优先于 language asset。
2. topic 命中时只返回对应 topic 和 framework overlay。
3. 存在 conflict_status 时必须在输出中显式提示。
4. deprecated、superseded、archived asset 不得作为主引用。
5. 未指定 topic 但指定 task 时，必须加载该语言的全部 core topic 和语言特有 topic。
6. implementation、review、cr、refactor、debug 都是 runtime task，不能只在 CR 时使用 skill。

## 继承与覆盖

- language guideline：`inheritance_mode=inherit`，`override_strategy=coexist`。
- framework overlay：`inheritance_mode=partial_override`，`override_strategy=partial_override`。
- lifecycle sample：`resolution_strategy=non_runtime_lifecycle_sample`，不得参与 runtime。

框架资产只覆盖框架相关行为，不删除语言级 P0 规则。解析结果中应同时保留 framework
overlay 和对应 language topic asset，除非存在显式冲突处理结论。
当 `language=java` 且 `framework=spring` 时，`asset_framework_spring` 必须排在
`asset_java_spring_style` 前；前者只覆盖 Spring Bean、Transactional、AOP、profile
等框架配置和运行时覆盖规则，后者只作为 Java 语言内 Spring 编码约定回退资产。

## Task Profile 边界

所有 runtime task 都必须覆盖：

- core topics：`style/project_layout/error_handling/logging/testing/dependency_management/api_design/comments/security_basics/performance/resilience`
- language-specific topics：当前语言声明的专属 topic
- framework overlay：当 framework 被识别时必须排在第一位

任务 focus topic 只影响排序和输出重点，不得缩小可用资产集合：

- implementation：优先关注结构、API、依赖、错误处理和测试
- review/cr：优先关注风格、测试、错误处理、日志、注释和安全
- refactor：优先关注结构、API、依赖、错误处理、测试和注释
- debug：优先关注错误处理、日志、测试和安全

## Coverage 边界

Coverage 只按适用范围检查：

- 四语言共享 P0 topic 对所有语言适用。
- Go、Java、TypeScript、Python 的语言特有 topic 只对本语言适用。
- framework overlay 只对声明的 framework 适用。

跨语言专属 topic 不构成 missing coverage。

查询会自动打开所需主题，并将它们加入工作集。带 query 时，先返回每资产最多 3 条相关书籍预览。显式 `--topic` 按 30 条一页累计加载。无 query 保留来源顺序和 focus 首页面。框架优先；其他规则按跨资产可比的相关度展示。每条 core 始终加载。书籍参考不能覆盖硬约束；冲突记录必须透传。
