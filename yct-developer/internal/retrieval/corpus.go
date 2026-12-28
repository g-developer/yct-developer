package retrieval

// RuleItem represents an engineering rule, design pattern, or defect audit item.
type RuleItem struct {
	ID               string   `json:"id"`
	Title            string   `json:"title"`
	Summary          string   `json:"summary"`
	Action           string   `json:"action"`
	Category         string   `json:"category"` // architecture_pattern | contract_reuse | pitfall | language_pitfall | idiom_pattern | defect_audit | conformance_plan_drift
	Stages           []string `json:"stages"`   // pre_flight | in_flight | post_flight
	Tags             []string `json:"tags"`
	Keywords         []string `json:"keywords"`
	Source           string   `json:"source"`
	Language         string   `json:"language,omitempty"`
	Tier             string   `json:"tier,omitempty"`
	Authority        string   `json:"authority,omitempty"`
	Topic            string   `json:"topic,omitempty"`
	BookTitle        string   `json:"book_title,omitempty"`
	OriginalLocation string   `json:"original_location,omitempty"`
	BodySHA          string   `json:"body_sha256,omitempty"`
	Score            float64  `json:"score"`
	AlreadySeen      bool     `json:"already_seen,omitempty"`
}

// BuiltinCorpus returns curated design-pattern, Go idiom, concurrency, and audit rules
// used both offline and as fallback alongside live Qdrant hybrid retrieval.
func BuiltinCorpus() []RuleItem {
	var out []RuleItem
	out = append(out, builtinArchitectureRules()...)
	out = append(out, builtinGoConcurrencyAndIORules()...)
	out = append(out, builtinGoResilienceAndSafetyRules()...)
	out = append(out, builtinVerificationAndKernelRules()...)
	return out
}

func builtinArchitectureRules() []RuleItem {
	return append(builtinArchitectureDesignRules(), builtinArchitectureBoundaryRules()...)
}

func builtinArchitectureDesignRules() []RuleItem {
	return []RuleItem{
		{
			ID:       "arch_prior_reuse_first",
			Title:    "复用现有实现与共享 Helper，杜绝平行复制",
			Summary:  "动手前先跑 yct-ca prior 与 CodeGraph，确认仓库已有符号与调用契约，优先扩展或抽取共享 helper。",
			Action:   "在 Pre-Flight 明确列出拟复用的 PRIOR_ART 符号；若新增类似逻辑，说明为何现有符号不可兼容。",
			Category: "contract_reuse",
			Stages:   []string{"pre_flight", "post_flight"},
			Tags:     []string{"refactor", "reuse", "prior_art", "exported_api"},
			Keywords: []string{"reuse", "duplicate", "helper", "prior", "refactor", "shared", "common"},
		},
		{
			ID:       "arch_strategy_table_driven",
			Title:    "用策略接口或表驱动替代膨胀的 if/else 与 switch 分支",
			Summary:  "当同一控制流出现 3 种以上变体格式/状态处理时，优先提取注册表、映射表或轻量策略函数以保持开闭原则。",
			Action:   "将分支条件抽象为 map[Kind]Handler 或统一接口，把公共前后置流程收敛到单一调度函数。",
			Category: "architecture_pattern",
			Stages:   []string{"pre_flight", "in_flight"},
			Tags:     []string{"design", "strategy", "factory", "exported_api"},
			Keywords: []string{"switch", "branch", "strategy", "factory", "dispatch", "handler", "variant", "if"},
		},
		{
			ID:       "arch_consumer_small_interface",
			Title:    "接口隔离（ISP）：在使用方包定义小接口而非实现方大接口",
			Summary:  "Go 接口应当由调用方按最小需求定义（1–3 个方法），避免实现方导出臃肿 interface 造成包耦合和 mock 困难。",
			Action:   "让构造函数返回具体结构体，把抽象 interface 留在调用侧包内，只暴露必要方法签名。",
			Category: "architecture_pattern",
			Stages:   []string{"pre_flight", "in_flight"},
			Tags:     []string{"interface", "exported_api", "design"},
			Keywords: []string{"interface", "isp", "decouple", "dependency", "client", "store", "adapter"},
		},
		{
			ID:       "arch_lsp_contract_preservation",
			Title:    "里氏替换（LSP）：接口实现不得强化前置条件或突变错误语义",
			Summary:  "新实现或替换现有接口时，必须保持 nil/零值语义、上下文取消行为与 sentinel error（errors.Is）一致性。",
			Action:   "核对现有实现及调用方对 nil、空切片与特定错误码的依赖，避免新实现隐式 panic 或吞错。",
			Category: "contract_reuse",
			Stages:   []string{"pre_flight", "post_flight"},
			Tags:     []string{"interface", "exported_api", "context"},
			Keywords: []string{"liskov", "lsp", "interface", "contract", "nil", "error", "implement", "compat"},
		},
		{
			ID:       "arch_singleton_sync_once",
			Title:    "单例与懒加载初始化：用 sync.OnceValue 明确生命周期与清理边界",
			Summary:  "需要跨请求复用的客户端或缓存尽量避免可写包级全局变量，优先显式注入，必要时使用 sync.Once/OnceValue 并绑定关闭路径。",
			Action:   "确认单例是否需要测试隔离（提供 Reset 或依赖注入构造器）以及并发首次初始化安全性。",
			Category: "architecture_pattern",
			Stages:   []string{"pre_flight", "in_flight"},
			Tags:     []string{"mutex", "goroutine", "exported_api"},
			Keywords: []string{"singleton", "once", "init", "global", "cache", "client", "lifecycle"},
		},
		{
			ID:       "arch_factory_registry_boundary",
			Title:    "工厂模式注册表要显式返回错误并禁止 init() 隐式副作用",
			Summary:  "通过显式 New/Build 工厂组装依赖，避免 init() 隐式注册导致的测试顺序敏感与不可控状态。",
			Action:   "未知 key 必须返回明确 error（包含合法候选集），不要静默回退到错误实现。",
			Category: "architecture_pattern",
			Stages:   []string{"pre_flight"},
			Tags:     []string{"factory", "design", "exported_api"},
			Keywords: []string{"factory", "registry", "builder", "init", "plugin", "provider"},
		},
		{
			ID:       "arch_mutable_global_state",
			Title:    "减少可导出的包级可变全局 map/slice，防止隐藏耦合与并发竞态",
			Summary:  "公开的可变全局变量易被外部包意外篡改，也无法隔离单元测试并行执行。",
			Action:   "将状态注入结构体，或对只读映射使用返回副本函数 / 私有常量表隔离。",
			Category: "architecture_pattern",
			Stages:   []string{"pre_flight", "in_flight"},
			Tags:     []string{"global_state", "exported_api", "mutex"},
			Keywords: []string{"global", "var", "mutable", "state", "map", "singleton", "race"},
		},
	}
}

func builtinArchitectureBoundaryRules() []RuleItem {
	return []RuleItem{
		{
			ID:       "arch_srp_god_struct",
			Title:    "单一职责（SRP）：拆分臃肿结构体与超过 15 个方法的大对象",
			Summary:  "字段或方法过多的上帝对象混杂传输、存储、缓存与业务规则，难以独立测试与演进。",
			Action:   "按聚合边界拆出纯域模型、仓储适配器和应用协调器，用组合代替大而全。",
			Category: "architecture_pattern",
			Stages:   []string{"pre_flight", "in_flight", "post_flight"},
			Tags:     []string{"srp", "design", "exported_api"},
			Keywords: []string{"srp", "god", "struct", "cohesion", "split", "fields", "methods"},
		},
		{
			ID:       "arch_dip_layer_boundaries",
			Title:    "依赖倒置（DIP）：领域核心层禁止反向导入 HTTP / SQL / 具体适配器",
			Summary:  "kernel 或 domain 直接依赖 pgx / net/http / redis 会让核心逻辑绑死基础设施且无法独立单测。",
			Action:   "由领域层定义窄接口端口，由 adapter 层实现并注入。",
			Category: "architecture_pattern",
			Stages:   []string{"pre_flight", "in_flight", "post_flight"},
			Tags:     []string{"architecture", "interface"},
			Keywords: []string{"layer", "dip", "domain", "kernel", "import", "adapter", "clean"},
		},
	}
}

func builtinGoConcurrencyAndIORules() []RuleItem {
	return append(builtinGoConcurrencyCoreRules(), builtinGoIOCloseRules()...)
}

func builtinGoConcurrencyCoreRules() []RuleItem {
	return []RuleItem{
		{
			ID:       "go_mutex_no_copy",
			Title:    "严禁按值传递或拷贝 sync.Mutex / sync.RWMutex",
			Summary:  "含 sync.Mutex 的结构体只能以指针传递，按值复制会导致两份锁状态分裂而彻底失效。",
			Action:   "检查方法接收者与参数签名，统一改为指针（*T / *sync.Mutex）并通过 go vet copylocks 校验。",
			Category: "language_pitfall",
			Stages:   []string{"in_flight", "post_flight"},
			Tags:     []string{"mutex"},
			Keywords: []string{"mutex", "rwmutex", "lock", "copy", "receiver", "sync"},
		},
		{
			ID:       "go_no_io_inside_lock",
			Title:    "禁止在持有互斥锁期间发起阻塞 I/O（网络/DB/磁盘/Sleep）",
			Summary:  "锁内执行网络或磁盘 I/O 会阻塞所有并发协程并极易因下游超时引发级联雪崩或重入死锁。",
			Action:   "缩小临界区：先复制所需内存快照，解锁后再做 RPC/HTTP/DB 调用；必要时使用 singleflight 去重。",
			Category: "defect_audit",
			Stages:   []string{"in_flight", "post_flight"},
			Tags:     []string{"mutex", "http_client", "sql", "file_io", "exec"},
			Keywords: []string{"mutex", "lock", "io", "http", "sql", "blocking", "deadlock", "singleflight"},
		},
		{
			ID:       "go_goroutine_ctx_shutdown",
			Title:    "所有后台 Goroutine 必须绑定退出信号（ctx.Done/done chan）且由调用方等待收尾",
			Summary:  "无退出通道或未纳入 WaitGroup/errgroup 的后台 goroutine 会在取消或重启后长期泄漏并阻塞测试清理。",
			Action:   "确认 goroutine 内部监听 <-ctx.Done() 并带 bounded stop，配合 g.Wait() 或 wg.Wait() 回收。",
			Category: "defect_audit",
			Stages:   []string{"pre_flight", "in_flight", "post_flight"},
			Tags:     []string{"goroutine", "channel", "context"},
			Keywords: []string{"goroutine", "leak", "ctx", "done", "cancel", "errgroup", "waitgroup", "shutdown"},
		},
		{
			ID:       "go_waitgroup_add_before_go",
			Title:    "sync.WaitGroup.Add 必须在启动 go func 之前于父协程执行",
			Summary:  "把 wg.Add(1) 写在子 goroutine 内部会与主协程 wg.Wait() 构成数据竞争并提前返回。",
			Action:   "确保 wg.Add(1) 紧邻 go func(...) 之前调用，并在子协程第一行 defer wg.Done()。",
			Category: "language_pitfall",
			Stages:   []string{"in_flight", "post_flight"},
			Tags:     []string{"goroutine", "mutex"},
			Keywords: []string{"waitgroup", "wg", "add", "done", "race", "goroutine"},
		},
		{
			ID:       "go_bounded_concurrency_semaphore",
			Title:    "批量并发扇出必须设并发上限（errgroup.SetLimit 或信号量）并限流本机构建",
			Summary:  "无界循环起 goroutine 或全核并发编译极易打爆连接池、文件句柄与本机 48GB 内存。",
			Action:   "为扇出任务设置明确并发度上限（如 SetLimit / buffered chan），执行 Go 编译测试遵循 GOMAXPROCS=2 -p 2 -cpu 2。",
			Category: "idiom_pattern",
			Stages:   []string{"pre_flight", "in_flight", "post_flight"},
			Tags:     []string{"goroutine", "channel"},
			Keywords: []string{"fanout", "worker", "pool", "limit", "semaphore", "concurrency", "oom"},
		},
	}
}

func builtinGoIOCloseRules() []RuleItem {
	return []RuleItem{
		{
			ID:       "go_http_body_drain_and_close",
			Title:    "HTTP Response Body 必须检查 err 后 defer Close 并按需排空以复用连接",
			Summary:  "遗漏 resp.Body.Close() 或未读完残余字节会造成文件描述符泄漏与 TCP 连接无法回池复用。",
			Action:   "if err != nil 之后立刻 defer resp.Body.Close()；对需复用的短响应在 Close 前 io.Copy(io.Discard, ...)。",
			Category: "language_pitfall",
			Stages:   []string{"in_flight", "post_flight"},
			Tags:     []string{"http_client", "defer"},
			Keywords: []string{"http", "response", "body", "close", "transport", "leak"},
		},
		{
			ID:       "go_sql_rows_close_and_err",
			Title:    "sql.Rows 遍历必须 defer rows.Close() 并在循环后检查 rows.Err()",
			Summary:  "rows.Next() 因中途网络断连或类型扫描提前结束返回 false 时，唯有 rows.Err() 会暴露真实失败。",
			Action:   "检查每处 Query/QueryContext 均包含 defer rows.Close() 以及最终 return rows.Err()。",
			Category: "defect_audit",
			Stages:   []string{"in_flight", "post_flight"},
			Tags:     []string{"sql", "defer"},
			Keywords: []string{"sql", "rows", "close", "err", "query", "database"},
		},
		{
			ID:       "go_defer_in_loop_leak",
			Title:    "严禁在长循环内直接写 defer 释放资源",
			Summary:  "Go 的 defer 在当前函数返回时才执行，循环内 defer 会导致文件描述符或互斥锁在整个循环结束前持续堆积。",
			Action:   "将单次迭代体抽为独立小函数（closure 或 helper func），确保每轮结束立即执行 defer 释放。",
			Category: "pitfall",
			Stages:   []string{"in_flight", "post_flight"},
			Tags:     []string{"defer", "file_io", "mutex"},
			Keywords: []string{"defer", "loop", "for", "file", "lock", "leak"},
		},
		{
			ID:       "go_map_concurrent_access",
			Title:    "原生 Go map 并发读写会直接触发不可恢复的 fatal error",
			Summary:  "即使只有写入与遍历同时发生也会 crash 整个进程（recover 无法捕获）。",
			Action:   "明确并发所有权：单协程归属、sync.RWMutex 保护，或读多写极少固定 key 场景使用 sync.Map。",
			Category: "language_pitfall",
			Stages:   []string{"pre_flight", "in_flight", "post_flight"},
			Tags:     []string{"mutex", "goroutine"},
			Keywords: []string{"map", "concurrent", "race", "rwmutex", "sync.map"},
		},
		{
			ID:       "go_channel_close_sender_only",
			Title:    "仅由发送方负责 close(channel)，避免向已关闭或 nil channel 发送数据",
			Summary:  "接收方关 channel 或多发送方重复关 channel 会直接 panic；向 nil channel 发送会永久阻塞泄漏。",
			Action:   "明确唯一关闭责任者（或用 sync.Once / errgroup），并始终保留 ctx.Done() 分支避免发送永久卡死。",
			Category: "language_pitfall",
			Stages:   []string{"in_flight", "post_flight"},
			Tags:     []string{"channel", "goroutine"},
			Keywords: []string{"channel", "close", "panic", "select", "send"},
		},
		{
			ID:       "go_lock_defer_unlock",
			Title:    "获取互斥锁后立即写 defer Unlock()，防止提前 return 死锁",
			Summary:  "手动释放锁一旦遭遇中间新增 error return 分支，就会永久持锁导致服务整体假死。",
			Action:   "锁获取下一行优先使用 defer mu.Unlock()，需要缩小临界区时抽小函数。",
			Category: "defect_audit",
			Stages:   []string{"in_flight", "post_flight"},
			Tags:     []string{"mutex", "defer"},
			Keywords: []string{"mutex", "lock", "unlock", "defer", "deadlock", "early", "return"},
		},
		{
			ID:       "go_timer_leak_in_loop",
			Title:    "严禁在循环内高频调用 time.After()，防止未到期计时器堆积泄漏",
			Summary:  "time.After 在计时结束前不会被 GC 回收，热循环内每轮都会分配新 Timer 对象。",
			Action:   "在循环外复用 time.NewTimer 并显式 Stop()+drain 后 Reset()。",
			Category: "language_pitfall",
			Stages:   []string{"in_flight", "post_flight"},
			Tags:     []string{"concurrency", "goroutine", "select"},
			Keywords: []string{"timer", "time.after", "loop", "leak", "select", "memory"},
		},
	}
}

func builtinGoResilienceAndSafetyRules() []RuleItem {
	return append(builtinGoResilienceRules(), builtinGoSecuritySafetyRules()...)
}

func builtinGoResilienceRules() []RuleItem {
	return []RuleItem{
		{
			ID:       "go_sql_parameterized_only",
			Title:    "禁止通过字符串拼接或 fmt.Sprintf 构造 SQL 语句",
			Summary:  "SQL 字符串拼接存在直接注入风险并破坏数据库执行计划缓存。",
			Action:   "统一改用驱动参数占位符（$1 / ?）传递用户输入；动态列名/排序字段必须经过静态白名单映射。",
			Category: "defect_audit",
			Stages:   []string{"in_flight", "post_flight"},
			Tags:     []string{"sql"},
			Keywords: []string{"sql", "injection", "sprintf", "concat", "placeholder", "exec", "query"},
		},
		{
			ID:       "go_context_propagation_boundary",
			Title:    "业务链禁止中途新起 context.TODO()/Background()，透传上层取消与超时",
			Summary:  "在请求链中途重置为 context.Background() 会切断取消传播与链路追踪，产生孤儿长尾操作。",
			Action:   "首参接收 ctx context.Context；确需异步脱离请求生命期（如审计落库）应使用 context.WithoutCancel 并显式加超时。",
			Category: "language_pitfall",
			Stages:   []string{"pre_flight", "in_flight"},
			Tags:     []string{"context"},
			Keywords: []string{"context", "todo", "background", "timeout", "cancel", "propagate"},
		},
		{
			ID:       "go_error_wrap_and_matching",
			Title:    "使用 %w 包装边界错误并用 errors.Is / errors.As 判别，不吞 error",
			Summary:  "字符串 == 对比或 %v 会丢失原始哨兵错误链，导致重试与权限分支静默失效。",
			Action:   "跨包透传用 fmt.Errorf(\"op: %w\", err)；显式处理或包装写操作 Close() 返回的错误。",
			Category: "idiom_pattern",
			Stages:   []string{"in_flight", "post_flight"},
			Tags:     []string{"defer", "file_io"},
			Keywords: []string{"error", "wrap", "errors.is", "errors.as", "sentinel", "close"},
		},
		{
			ID:       "go_slice_aliasing_capacity",
			Title:    "注意切片共享底层数组与 append 覆盖隐患，返回前按需 clips/clone",
			Summary:  "子切片 s[:n] 与原切片共享底层数组，若 len < cap 时直接 append 会意外覆写原数据或锁住大内存无法 GC。",
			Action:   "使用三索引切片 s[:n:n] 或 slices.Clone() 隔离所有权，避免热路径隐式串改。",
			Category: "language_pitfall",
			Stages:   []string{"in_flight"},
			Tags:     []string{"slice"},
			Keywords: []string{"slice", "append", "cap", "clone", "aliasing", "memory"},
		},
		{
			ID:       "go_http_client_timeout",
			Title:    "禁止使用零超时的默认 http.Get 或无 Timeout 的 http.Client",
			Summary:  "http.DefaultClient 默认无超时，下游挂死会永久占满 goroutine 与连接句柄导致级联雪崩。",
			Action:   "显式构造 &http.Client{Timeout: ...} 并传入带 deadline 的 request ctx。",
			Category: "language_pitfall",
			Stages:   []string{"in_flight", "post_flight"},
			Tags:     []string{"http_client", "context"},
			Keywords: []string{"http", "client", "timeout", "defaultclient", "get", "post", "hang"},
		},
	}
}

func builtinGoSecuritySafetyRules() []RuleItem {
	return []RuleItem{
		{
			ID:       "go_sql_tx_rollback",
			Title:    "开启数据库事务后必须紧随 defer tx.Rollback() 兜底回滚",
			Summary:  "遗漏 defer Rollback() 在 panic 或提前 return 错误路径下会长期占用 DB 事务锁与连接。",
			Action:   "Begin/BeginTx 成功判错后第一行即写 defer tx.Rollback(ctx)（pgx.Tx 提交后 Rollback 安全无害）。",
			Category: "defect_audit",
			Stages:   []string{"in_flight", "post_flight"},
			Tags:     []string{"sql", "defer"},
			Keywords: []string{"sql", "tx", "transaction", "begin", "rollback", "commit", "defer"},
		},
		{
			ID:       "sql_repeatable_read_stale_lock",
			Title:    "PostgreSQL REPEATABLE READ 事务严禁混用 FOR SHARE 或局部 FOR UPDATE 读未加锁兄弟表",
			Summary:  "REPEATABLE READ 事务建立首个快照后，FOR SHARE 或局部 FOR UPDATE 仍会读到已提交兄弟表的陈旧快照，导致并发写偏序（write skew）。",
			Action:   "跨表状态校验升级为 SERIALIZABLE（配合 40001 重试），或对全部相关行加 FOR UPDATE 并显式校验版本号/CAS 守卫。",
			Category: "defect_audit",
			Stages:   []string{"pre_flight", "in_flight", "post_flight"},
			Tags:     []string{"sql", "concurrency", "tx"},
			Keywords: []string{"repeatable", "read", "for share", "for update", "snapshot", "stale", "serializable", "write skew"},
		},
		{
			ID:       "decimal_sql_double_rounding",
			Title:    "禁止在 SQL ROUND(..., N) 内嵌套除法/乘法后做精确等值（= / <>）比对",
			Summary:  "SQL 中间 NUMERIC 除法叠加 ROUND 会在边界产生与 Go 单步 DivRound 不同的 ULP 舍入漂移，触发对账或断言误判。",
			Action:   "在单一层完成高精度定点计算，或在跨语言比对时使用显式有界容差（ABS(a - b) <= eps）替代严格 = / <>。",
			Category: "defect_audit",
			Stages:   []string{"pre_flight", "in_flight", "post_flight"},
			Tags:     []string{"precision", "money", "sql"},
			Keywords: []string{"decimal", "round", "rounding", "divround", "ulp", "precision", "numeric", "division"},
		},
		{
			ID:       "go_ignored_error_critical",
			Title:    "禁止用下划线丢弃 Exec/Commit/WriteFile/Unmarshal 等关键调用错误",
			Summary:  "用 `_ =` 吞掉核心副作用或反序列化错误会静默放过脏状态与数据损坏。",
			Action:   "显式判断并向上透传 error；确属尽力而为清理操作须在同/前一行加 // yct-dev:allow 注释说明理由。",
			Category: "defect_audit",
			Stages:   []string{"in_flight", "post_flight"},
			Tags:     []string{"file_io", "sql"},
			Keywords: []string{"error", "ignore", "underscore", "unmarshal", "exec", "commit", "writefile"},
		},
		{
			ID:       "sec_http_server_timeouts_and_limit",
			Title:    "对外 http.Server 须配 ReadHeaderTimeout，Body 读取须限字节上限",
			Summary:  "缺超时易受慢连接耗尽攻击（Slowloris）；无 LimitReader/MaxBytesReader 的 ReadAll 可被打爆内存。",
			Action:   "设置 ReadHeaderTimeout/ReadTimeout/WriteTimeout，Body 读取套用 MaxBytesReader 或 LimitReader。",
			Category: "defect_audit",
			Stages:   []string{"pre_flight", "in_flight", "post_flight"},
			Tags:     []string{"http_server", "security"},
			Keywords: []string{"http.server", "readheadertimeout", "slowloris", "readall", "limitreader", "oom", "dos"},
		},
		{
			ID:       "domain_decimal_not_float",
			Title:    "金额、账本、价格、费用与结算数量严禁使用 float32/float64",
			Summary:  "IEEE-754 二进制浮点无法精确表示 0.1 等十进制小数，累积核算必定出现分厘漂移。",
			Action:   "统一使用定点 Decimal 或最小货币整数单位（分/厘）。",
			Category: "defect_audit",
			Stages:   []string{"pre_flight", "in_flight", "post_flight"},
			Tags:     []string{"precision", "money"},
			Keywords: []string{"float", "float64", "decimal", "money", "ledger", "price", "fee", "precision"},
		},
		{
			ID:       "sec_crypto_rand_not_math",
			Title:    "Token / 密码 / Nonce / Secret 必须使用 crypto/rand 而非 math/rand",
			Summary:  "伪随机数种子可预测，会直接击穿会话凭证、邀请码与签名防御边界。",
			Action:   "安全随机字节统一使用 crypto/rand.Read 或 rand.Text()。",
			Category: "defect_audit",
			Stages:   []string{"in_flight", "post_flight"},
			Tags:     []string{"security"},
			Keywords: []string{"rand", "crypto", "token", "secret", "password", "nonce", "salt"},
		},
	}
}

func builtinVerificationAndKernelRules() []RuleItem {
	return append(builtinVerificationRules(), builtinKernelDesignRules()...)
}

func builtinVerificationRules() []RuleItem {
	return []RuleItem{
		{
			ID:       "post_plan_vs_code_conformance",
			Title:    "事后一致性：逐项核对实际 diff 与事前草案的文件边界、复用声明与导出面",
			Summary:  "编码过程中容易发生边界漂移：声明复用旧符号却另写了实现、或顺手修改了超出草案的公共 API。",
			Action:   "运行 CodeGraph callers/affected 检查新增导出面下游影响，确认变更保持内聚与最小化。",
			Category: "conformance_plan_drift",
			Stages:   []string{"post_flight"},
			Tags:     []string{"exported_api", "refactor"},
			Keywords: []string{"plan", "drift", "conformance", "scope", "export", "diff", "audit"},
		},
		{
			ID:       "post_verify_real_commands_throttled",
			Title:    "事后验真：限流实弹跑 build/vet/单测/定向 -race 并区分 mock 与真端到端",
			Summary:  "只跑单测或 mock 测试不得宣称端到端通过；全仓无限制并发测试会打爆本机内存。",
			Action:   "强制带 GOMAXPROCS=2 nice -n 15 -p 2 -cpu 2 跑实际包，并发改动补跑定向 -race，报告如实标注测试边界。",
			Category: "defect_audit",
			Stages:   []string{"post_flight"},
			Tags:     []string{"mutex", "goroutine", "channel", "testing"},
			Keywords: []string{"test", "race", "vet", "build", "e2e", "benchmark", "verify"},
		},
		{
			ID:       "perf_benchmark_allocs_reset",
			Title:    "性能热路径优化须附带 b.ReportAllocs() 与 b.ResetTimer() 基准对比",
			Summary:  "仅靠直觉微调可能带来逃逸堆分配增加或锁竞争退化，缺少分配数与纳秒基线难以验证收益。",
			Action:   "隔离 setup 耗时后调用 b.ResetTimer()，重点关注 allocs/op 与 bytes/op 变化。",
			Category: "idiom_pattern",
			Stages:   []string{"post_flight", "in_flight"},
			Tags:     []string{"slice", "testing"},
			Keywords: []string{"bench", "benchmark", "alloc", "perf", "latency", "hotpath"},
		},
		{
			ID:       "post_missing_tests_for_change",
			Title:    "改动或新增生产逻辑必须同步补全或更新同包单元测试",
			Summary:  "只运行已有旧测试通过不能证明新分支与边界条件正确，未测代码极易隐性回归。",
			Action:   "为新增导出函数与高风险分支补写对应 *_test.go 用例并实弹验证。",
			Category: "conformance_plan_drift",
			Stages:   []string{"post_flight"},
			Tags:     []string{"testing"},
			Keywords: []string{"test", "coverage", "unit", "regression", "new", "exported"},
		},
		{
			ID:       "multi_lang_security_and_errors",
			Title:    "多语言通用红线：TS 禁 eval/XSS、Python 禁 shell=True/空 except、C/Java 禁缓冲区溢出与空 catch",
			Summary:  "跨语言开发中常见隐式注入、异常静默吞掉、可变默认参数和无超时请求同样属于高危阻断。",
			Action:   "遵循各语言安全加载与显式错误处理范式，并在执行构建时遵守多语言并发限流策略。",
			Category: "language_pitfall",
			Stages:   []string{"in_flight", "post_flight"},
			Tags:     []string{"frontend", "python", "cpp", "java", "security", "errors"},
			Keywords: []string{"typescript", "python", "cpp", "java", "eval", "shell", "except", "strcpy", "catch"},
		},
	}
}

func builtinKernelDesignRules() []RuleItem {
	return []RuleItem{
		{
			ID:       "arch_state_machine_invariants",
			Title:    "状态机设计：显式表驱动迁移矩阵 + 终态不可逆 + 非法跃迁显式报错",
			Summary:  "分散的 if/switch 改写 status 极易产生并发竞态跃迁或把终态/作废态拉回中间态。",
			Action:   "事前在 Pre-Flight 写出允许的 (FromState, Event) -> ToState 迁移表与幂等重入语义，事中收口为单一 CAS/表驱动转移函数。",
			Category: "architecture_pattern",
			Stages:   []string{"pre_flight", "in_flight", "post_flight"},
			Tags:     []string{"fsm", "state_machine", "strategy", "design"},
			Keywords: []string{"state", "status", "fsm", "transition", "lifecycle", "terminal", "idempotent", "cas"},
		},
		{
			ID:       "arch_event_driven_outbox_idempotency",
			Title:    "事件驱动：Transactional Outbox 原子落盘 + 消费者幂等去重 + 死信退避",
			Summary:  "DB 提交成功后再裸发事件会因进程崩溃导致丢消息；重复投递缺幂等键会导致双花或重复执行。",
			Action:   "写状态与写 outbox 同事务提交；消费端强制按 event_id/idempotency_key 去重，配置有界重试、背压与 DLQ。",
			Category: "architecture_pattern",
			Stages:   []string{"pre_flight", "in_flight", "post_flight"},
			Tags:     []string{"event", "outbox", "sql", "concurrency"},
			Keywords: []string{"event", "outbox", "dlq", "idempotency", "consumer", "broker", "mq", "webhook", "backpressure"},
		},
		{
			ID:       "sys_kernel_top_bottom_half_decoupling",
			Title:    "类内核上下半部解耦：热路径/持锁区只更新内存状态，耗时 I/O 下沉异步执行",
			Summary:  "借鉴 Linux 中断上半部/下半部思想，关键路径或持锁区只做极快校验与入队，严禁阻塞写库/网络 RPC。",
			Action:   "将慢速同步与持久化剥离到底半部工作队列（Bounded Worker/Outbox），缩短临界区并消除锁内阻塞风险。",
			Category: "architecture_pattern",
			Stages:   []string{"pre_flight", "in_flight", "post_flight"},
			Tags:     []string{"mutex", "goroutine", "architecture", "kernel_pattern"},
			Keywords: []string{"interrupt", "top-half", "bottom-half", "defer", "queue", "fastpath", "lock", "async"},
		},
		{
			ID:       "sys_kernel_rcu_immutable_snapshot",
			Title:    "类 RCU 无锁读多写少：写侧离线构全量新副本，atomic.Pointer 原子切换只读快照",
			Summary:  "借鉴 Linux RCU 思想，读多写少的配置表/目录/路由表不应全局暴露可变 map 或高频持重锁读写。",
			Action:   "由写侧后台构造只读不可变快照后用 atomic.Pointer.Store 替换，读侧无锁只读 Load()。",
			Category: "architecture_pattern",
			Stages:   []string{"pre_flight", "in_flight"},
			Tags:     []string{"global_state", "mutex", "kernel_pattern"},
			Keywords: []string{"rcu", "snapshot", "atomic", "immutable", "read-mostly", "copy-on-write", "catalog"},
		},
		{
			ID:       "sys_kernel_lock_hierarchy_and_ownership",
			Title:    "内核式锁分级与所有权边界：严禁嵌套持多锁乱序、明确对象创建/销毁唯一归属",
			Summary:  "多锁交叉顺序不一必然导致 AB-BA 死锁；生命周期归属不清会导致野指针/goroutine 泄漏。",
			Action:   "事前标注锁偏序等级或改单所有者 actor/channel；显式绑定 WaitGroup/Close 回收责任。",
			Category: "defect_audit",
			Stages:   []string{"pre_flight", "in_flight", "post_flight"},
			Tags:     []string{"mutex", "goroutine", "kernel_pattern"},
			Keywords: []string{"hierarchy", "ordering", "deadlock", "ownership", "slab", "pool", "lifecycle"},
		},
	}
}
