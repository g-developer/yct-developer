package tokenize

import (
	"strings"
	"testing"
)

func TestCountTokensCanonicalFormulaAndRFCExamples(t *testing.T) {
	// RFC-001 v1.2.1 §2.5.5 Example Playbook 1 canonical short projection:
	// exact documented breakdown: cjk_chars=164, non_cjk_utf8_bytes=232, total_chars=396, utf8_bytes=724, tokens=231.
	pb1 := strings.Join([]string{
		"[yct-developer S1:cache.negative_and_invalidation] 空值负缓存隔离、穿透拦截与写后失效一致性战术包",
		"- PB-CACHE-01[原书+推导]: 确认为空设短TTL；下游超时/5xx禁写缓存，改限流降级。",
		"- PB-CACHE-02[原书]: 源库新增原空值键时，通过通知或写链主动清对应空缓存。",
		"- PB-CACHE-03[原书]: 禁读脏数据时，更新源库须同步使缓存失效或按成本直更。",
		"- PB-CACHE-04[原书]: 低命中且固定集合可用布隆过滤器前置拦截不存在键。",
		"避坑: [推导]err!=nil降级空值写长TTL缓存；[推导]更新源库后不清旧/空缓存或Commit前删缓存",
		"详查: yct-developer explain --playbook playbook.cache.negative_and_invalidation",
	}, "\n")

	got1 := CountTokens(pb1)
	if got1.Tokens != 231 || got1.CJKChars != 164 || got1.NonCJKUTF8Bytes != 232 || got1.TotalChars != 396 || got1.UTF8Bytes != 724 {
		t.Fatalf("playbook 1 count mismatch: got %+v, want tokens=231 cjk=164 non_cjk_bytes=232 total_chars=396 utf8_bytes=724", got1)
	}

	// RFC-001 v1.2.1 §2.5.5 Example Playbook 2 canonical short projection:
	// exact documented breakdown: cjk_chars=175, non_cjk_utf8_bytes=236, total_chars=411, utf8_bytes=761, tokens=243.
	pb2 := strings.Join([]string{
		"[yct-developer S1:resilience.timeout_and_retry] 跨进程调用显式超时、有限次重试与服务端幂等战术包",
		"- PB-RES-01[原书]: 跨进程调用设显式超时与默认值，并启用取连接池等待超时。",
		"- PB-RES-02[原书]: 仅对可恢复瞬时故障有限次重试，仍失败须升级处理或切实例。",
		"- PB-RES-03[原书]: 可重试写须带唯一幂等键由服务端保障幂等，勿凭动词假定安全。",
		"- PB-RES-04[推导]: 退避重试须按父ctx剩余deadline裁剪，禁脱离取消孤儿写入。",
		"避坑: [原书]默认无超时http.Client{}或漏设取池等待超时；[推导]非幂等写盲目重试或用context.Background()脱离取消",
		"详查: yct-developer explain --playbook playbook.resilience.timeout_and_retry",
	}, "\n")

	got2 := CountTokens(pb2)
	if got2.Tokens != 243 || got2.CJKChars != 175 || got2.NonCJKUTF8Bytes != 236 || got2.TotalChars != 411 || got2.UTF8Bytes != 761 {
		t.Fatalf("playbook 2 count mismatch: got %+v, want tokens=243 cjk=175 non_cjk_bytes=236 total_chars=411 utf8_bytes=761", got2)
	}
}

func TestCountTokensEdgeCasesAndHostPrefix(t *testing.T) {
	if got := CountTokens(""); got.Tokens != 0 || got.TotalChars != 0 {
		t.Fatalf("empty text should yield 0 tokens, got %+v", got)
	}
	// Pure ASCII: 7 bytes -> ceil(7 / 3.5) = 2
	if got := CountTokens("abcdefg"); got.Tokens != 2 || got.CJKChars != 0 || got.NonCJKUTF8Bytes != 7 {
		t.Fatalf("7 ascii bytes mismatch: %+v", got)
	}
	// Pure ASCII: 8 bytes -> ceil(8 / 3.5) = 3
	if got := CountTokens("abcdefgh"); got.Tokens != 3 {
		t.Fatalf("8 ascii bytes mismatch: %+v", got)
	}
	// CJK Ext-A (U+3400), CJK punct (U+3002), Fullwidth (U+FF01) all count as 1.0 each
	cjkEdge := "\u3400\u3002\uFF01"
	if got := CountTokens(cjkEdge); got.CJKChars != 3 || got.NonCJKUTF8Bytes != 0 || got.Tokens != 3 {
		t.Fatalf("CJK range boundary mismatch: %+v", got)
	}
	// Host prefix must be accounted for in final visible token count
	withoutPrefix := CountTokens("禁止持锁执行阻塞IO。")
	withPrefix := CountWithHostPrefix("[yct-developer S3] ", "禁止持锁执行阻塞IO。")
	if withPrefix.Tokens <= withoutPrefix.Tokens {
		t.Fatalf("expected host prefix to increase token count: with=%d without=%d", withPrefix.Tokens, withoutPrefix.Tokens)
	}
}

func TestS1PackingNeverTruncatesEntity(t *testing.T) {
	pb1 := PackEntity{
		ID:         "playbook.cache.negative_and_invalidation",
		Kind:       "L1_scene_playbook",
		Priority:   95,
		HostPrefix: "[yct-developer S1:cache.negative_and_invalidation] ",
		Text:       "空值负缓存隔离。\n- PB-CACHE-01[原书+推导]: 确认为空设短TTL；下游超时/5xx禁写缓存。\n避坑: [推导]err!=nil降级空值写长TTL缓存",
		MaxTokens:  300,
	}
	bigCard := PackEntity{
		ID:         "card.resilience.oversized",
		Kind:       "L1_card",
		Priority:   80,
		Required:   false,
		HostPrefix: "[yct-developer S1] ",
		Text:       strings.Repeat("禁止在持锁临界区内执行外部网络或磁盘阻塞调用并忽略错误返回。", 15),
		MaxTokens:  250,
	}
	smallCard := PackEntity{
		ID:         "card.cache.negative_result_poisoning",
		Kind:       "L1_card",
		Priority:   90,
		HostPrefix: "[yct-developer S1] ",
		Text:       "区分确认为空与下游瞬时故障，严禁将错误降级空值写入长TTL缓存。",
		MaxTokens:  250,
	}

	// Budget tightly fits pb1 + smallCard, must never truncate bigCard if passed
	tightBudget := CountTokens(pb1.VisibleText()).Tokens + 15
	res := PackEntities([]PackEntity{pb1, smallCard}, tightBudget, "\n\n")
	if len(res.Packed) != 1 || res.Packed[0].Entity.ID != pb1.ID {
		t.Fatalf("expected only whole pb1 packed, got packed=%d", len(res.Packed))
	}
	if len(res.Skipped) != 1 || res.Skipped[0].ID != smallCard.ID {
		t.Fatalf("expected smallCard skipped cleanly, got %+v", res.Skipped)
	}
	if res.Rendered != pb1.VisibleText() {
		t.Fatalf("whole-entity invariant violated: rendered text modified or truncated")
	}
	if CountTokens(res.Rendered).Tokens > tightBudget {
		t.Fatalf("rendered tokens %d exceeded budget %d", CountTokens(res.Rendered).Tokens, tightBudget)
	}

	// Required overflow must be explicitly reported via RemainingRequiredCount
	reqOverflow := PackEntity{
		ID:         "card.storage.required_extra",
		Kind:       "L1_card",
		Priority:   50,
		Required:   true,
		HostPrefix: "[yct-developer required] ",
		Text:       "历史事件快照表禁止就地UPDATE覆盖历史列。",
	}
	reqFirst := PackEntity{
		ID:         "card.storage.required_first",
		Kind:       "L1_card",
		Priority:   100,
		Required:   true,
		HostPrefix: "[yct-developer required] ",
		Text:       "ON CONFLICT DO UPDATE须保护非空列防零值覆盖。",
	}
	ovBudget := CountTokens(reqFirst.VisibleText()).Tokens + 2
	ovRes := PackEntities([]PackEntity{reqOverflow, reqFirst}, ovBudget, "\n\n")
	if len(ovRes.Packed) != 1 || ovRes.Packed[0].Entity.ID != reqFirst.ID {
		t.Fatalf("expected higher-priority required card packed first, got %+v", ovRes.Packed)
	}
	if ovRes.RemainingRequiredCount != 1 || len(ovRes.OverflowRequired) != 1 || ovRes.OverflowRequired[0].ID != reqOverflow.ID {
		t.Fatalf("expected explicit remaining_required_count=1, got %+v", ovRes)
	}

	// PackS1 selects at most 1 playbook + 1 card within 600 tokens and rejects oversized entities
	s1Res := PackS1([]PackEntity{pb1}, []PackEntity{bigCard}, DefaultBudgetS1)
	if len(s1Res.Packed) != 1 || s1Res.Packed[0].Entity.ID != pb1.ID {
		t.Fatalf("oversized card should be skipped whole, not truncated: %+v", s1Res)
	}
	s1Ok := PackS1([]PackEntity{pb1}, []PackEntity{smallCard}, DefaultBudgetS1)
	if len(s1Ok.Packed) != 2 || s1Ok.TotalTokens > DefaultBudgetS1 {
		t.Fatalf("expected 1 playbook + 1 card within S1 budget, got packed=%d tokens=%d", len(s1Ok.Packed), s1Ok.TotalTokens)
	}
}

func TestSnapshotStrictKnownFieldsAndLegacyCompat(t *testing.T) {
	validSnapshotJSON := `{
		"schema_version": "2.1",
		"generation_id": "v2-test-g1",
		"tokenizer_version": "v2.1",
		"token_counter_formula": "ceil(cjk_chars*1.0+non_cjk_utf8_bytes/3.5)",
		"content_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"single_source_tables": {
			"total_scenes": 50,
			"scene_domains": ["storage", "cache"],
			"total_components": 29,
			"total_fingerprints": 20,
			"deterministic_fingerprints": 19
		},
		"counts": {"l0_core": 0, "l1_scene_playbooks": 0, "l1_cards": 2, "support_ledger_entries": 0},
		"l0_core": [],
		"l1_scene_playbooks": [],
		"l1_cards": [
			{
				"card_id": "card.storage.legacy_no_activation",
				"version": "1.1.0",
				"status": "active",
				"authority_tier": "L1_card",
				"family_id": "data_persistence",
				"source_kind": "engineering_canon",
				"content_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
				"title": "旧版无activation卡片仍保持向后兼容可读",
				"abstraction_layer": "storage_engine",
				"scope": "domain",
				"applicable_languages": ["any"],
				"requires_components": [],
				"related_components": ["sql_generic"],
				"stages": ["post", "review"],
				"unlock_predicates": [],
				"failure_mode": "旧版无activation卡片在v2单源快照加载器中必须保持可读。",
				"anti_pattern": {
					"summary": "在未提供activation扩展字段时错误拒绝历史卡片。",
					"code_indicators": ["legacy card without activation"],
					"safe_alternative": "允许activation为空并按静态指纹与检索通道运行。"
				},
				"falsifier_question": "历史卡片在缺失activation字段时是否仍能被严格解码器正常加载？",
				"verification_steps": ["验证JSON严格解码通过", "验证旧family_id别名规范化至storage"],
				"severity_hint": "audit_required",
				"claims": [{"claim_id": "c1", "text": "旧版无activation卡片应保持100%向后兼容可读。", "origin": "maintainer_derivation", "is_core": true, "support": []}],
				"source_refs": [],
				"confidence": 0.9,
				"confidence_basis": "human_verified",
				"provenance": {"authoring_mode": "human_seed", "generation_id": "v2-test-g1"}
			},
			{
				"card_id": "card.cache.active_narrowed",
				"version": "1.2.1",
				"status": "active",
				"authority_tier": "L1_card",
				"family_id": "cache",
				"source_kind": "engineering_canon",
				"content_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
				"title": "活性检查卡将response_mode下移至每条trigger_spec",
				"abstraction_layer": "storage_engine",
				"scope": "universal",
				"applicable_languages": ["any"],
				"requires_components": [],
				"related_components": ["redis"],
				"stages": ["in", "post"],
				"unlock_predicates": [],
				"trigger_fingerprints": ["negative_result_caching"],
				"activation": {
					"lifecycle_events": ["S3_CODING_IN_FLIGHT"],
					"trigger_specs": [
						{
							"kind": "code_transition",
							"response_mode": "arm_obligation",
							"fingerprints": ["negative_result_caching"],
							"transition": "introduced",
							"min_confidence": "high"
						}
					],
					"cooldown_scope": "on_reintroduce",
					"auto_resolve_by": ["fingerprint_removed"],
					"max_inject_tokens": 220,
					"priority": 90
				},
				"failure_mode": "瞬时故障降级空值写入缓存导致下游恢复后持续返回错误空数据。",
				"anti_pattern": {
					"summary": "下游报错分支未return直接写入缓存。",
					"code_indicators": ["err != nil falls into cache.Set"],
					"safe_alternative": "瞬时错误分支提前返回跳过缓存写入。"
				},
				"falsifier_question": "当下游报错时是否提前返回跳过缓存写入？",
				"verification_steps": ["检查错误分支控制流", "检查明确空值短TTL"],
				"severity_hint": "audit_required",
				"claims": [{"claim_id": "c1", "text": "瞬时错误降级空值严禁写入缓存。", "origin": "maintainer_derivation", "is_core": true, "support": []}],
				"source_refs": [],
				"confidence": 0.93,
				"confidence_basis": "human_verified",
				"provenance": {"authoring_mode": "human_seed", "generation_id": "v2-test-g1"}
			}
		],
		"idf_map": {"cache": 1.2},
		"support_ledger": {"unique_claim_anchor_entries": 0, "unique_claim_body_entries": 0, "entries": []}
	}`

	snap, err := DecodeSnapshotJSON([]byte(validSnapshotJSON))
	if err != nil {
		t.Fatalf("valid snapshot failed strict JSON decode: %v", err)
	}
	if len(snap.L1Cards) != 2 {
		t.Fatalf("expected 2 cards, got %d", len(snap.L1Cards))
	}
	if snap.L1Cards[0].Activation != nil {
		t.Fatalf("expected legacy card Activation == nil")
	}
	if snap.L1Cards[0].FamilyID != "storage" {
		t.Fatalf("expected legacy family_id data_persistence normalized to storage, got %q", snap.L1Cards[0].FamilyID)
	}
	if snap.L1Cards[1].Activation == nil || snap.L1Cards[1].Activation.TriggerSpecs[0].ResponseMode != "arm_obligation" {
		t.Fatalf("expected active card trigger_spec response_mode decoded cleanly")
	}

	// YAML KnownFields(true) must also accept identical valid snapshot
	if _, err := DecodeSnapshotYAML([]byte(validSnapshotJSON)); err != nil {
		t.Fatalf("valid snapshot failed strict YAML KnownFields(true) decode: %v", err)
	}

	// Negative 1: top-level activation.response_mode MUST be rejected by strict decoders!
	badTopLevelResponseMode := strings.Replace(
		validSnapshotJSON,
		`"cooldown_scope": "on_reintroduce",`,
		`"response_mode": "arm_obligation", "cooldown_scope": "on_reintroduce",`,
		1,
	)
	if _, err := DecodeSnapshotJSON([]byte(badTopLevelResponseMode)); err == nil {
		t.Fatalf("expected strict JSON decoder to reject forbidden top-level activation.response_mode")
	}
	if _, err := DecodeSnapshotYAML([]byte(badTopLevelResponseMode)); err == nil {
		t.Fatalf("expected strict YAML KnownFields(true) decoder to reject forbidden top-level activation.response_mode")
	}

	// Negative 2: arbitrary unknown top-level field MUST be rejected!
	badUnknownTop := strings.Replace(
		validSnapshotJSON,
		`"schema_version": "2.1",`,
		`"schema_version": "2.1", "unexpected_field": true,`,
		1,
	)
	if _, err := DecodeSnapshotJSON([]byte(badUnknownTop)); err == nil {
		t.Fatalf("expected strict JSON decoder to reject unknown top-level field")
	}
	if _, err := DecodeSnapshotYAML([]byte(badUnknownTop)); err == nil {
		t.Fatalf("expected strict YAML KnownFields(true) decoder to reject unknown top-level field")
	}
}
