package fsm

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archgraph"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/eventbus"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/worktree"
)

type sessionVersionSpec struct {
	useV3Evidence    bool
	trackBHintSuffix string
	s3SiteNoteSuffix string
	enforceHint      string
}

var sessionVersionRegistry = map[string]sessionVersionSpec{
	SessionExpand: {
		trackBHintSuffix: "；需 SAFE/VIOLATED/DEFERRED 源码证据核销。",
		s3SiteNoteSuffix: "；连续 2 次无错解析确认消除或 S5 复核后自动消警。",
		enforceHint:      "\n[enforce] 请先通过 `yct-developer obligations --resolve ...` 提交真实磁盘源码行号+原句引文核销 audit_required 义务；severity=block 项须直接修复源码。",
	},
	SessionV3: {
		useV3Evidence:    true,
		trackBHintSuffix: "。",
	},
}

func resolveSessionVersionSpec(version string) sessionVersionSpec {
	if spec, ok := sessionVersionRegistry[version]; ok {
		return spec
	}
	return sessionVersionRegistry[SessionExpand]
}

type hostSpec struct {
	normalize                     func(rawStdin []byte, repoRoot, rawEventHint string) (eventbus.EnvelopeV2, bool, error)
	formatResponse                func(rawEvent string, out eventbus.HostOutput) ([]byte, error)
	supportsPreInvocationFastPath bool
	queueSameTurnInjection        bool
	timeoutStdout                 string
	timeoutExitCode               int
	timeoutAllowEvents            map[string]bool
	enforceStopDecision           string
}

func (h hostSpec) isDelivery() bool {
	return h.timeoutExitCode != 0
}

var defaultHostSpec = hostSpec{
	enforceStopDecision: "block",
	formatResponse: func(_ string, _ eventbus.HostOutput) ([]byte, error) {
		return []byte("{}"), nil
	},
}

var hostRegistry = map[string]hostSpec{
	eventbus.HostAGY: {
		normalize: func(rawStdin []byte, repoRoot, _ string) (eventbus.EnvelopeV2, bool, error) {
			env, err := eventbus.NormalizeAGY(rawStdin, repoRoot, 0)
			return env, false, err
		},
		formatResponse:                eventbus.FormatAGYResponse,
		supportsPreInvocationFastPath: true,
		queueSameTurnInjection:        true,
		timeoutAllowEvents:            map[string]bool{"Stop": true, "PreToolUse": true},
		enforceStopDecision:           "continue",
	},
	eventbus.HostClaude: {
		normalize: func(rawStdin []byte, repoRoot, _ string) (eventbus.EnvelopeV2, bool, error) {
			env, err := eventbus.NormalizeClaude(rawStdin, repoRoot, 0)
			return env, false, err
		},
		formatResponse:      eventbus.FormatClaudeResponse,
		enforceStopDecision: "block",
	},
	eventbus.HostGit: {
		normalize: func(rawStdin []byte, repoRoot, rawEventHint string) (eventbus.EnvelopeV2, bool, error) {
			env, err := eventbus.NormalizeGitOrCI(eventbus.HostGit, rawEventHint, repoRoot, "")
			if err == nil && rawEventHint == "pre-push" && strings.TrimSpace(string(rawStdin)) != "" {
				env.DeliveryRefsProvided = true
				env.DeliveryCommits, err = eventbus.ParsePrePushCommits(rawStdin)
			}
			return env, false, err
		},
		formatResponse: func(_ string, out eventbus.HostOutput) ([]byte, error) {
			return []byte(out.StopAdvisory), nil
		},
		timeoutStdout:       "delivery review incomplete: session lock timeout",
		timeoutExitCode:     2,
		enforceStopDecision: "block",
	},
	eventbus.HostCI: {
		normalize: func(_ []byte, repoRoot, rawEventHint string) (eventbus.EnvelopeV2, bool, error) {
			env, err := eventbus.NormalizeGitOrCI(eventbus.HostCI, rawEventHint, repoRoot, "")
			return env, false, err
		},
		formatResponse: func(_ string, out eventbus.HostOutput) ([]byte, error) {
			return []byte(out.StopAdvisory), nil
		},
		timeoutStdout:       "delivery review incomplete: session lock timeout",
		timeoutExitCode:     2,
		enforceStopDecision: "block",
	},
	eventbus.HostCodex: {
		normalize: func(rawStdin []byte, repoRoot, rawEventHint string) (eventbus.EnvelopeV2, bool, error) {
			if strings.TrimSpace(string(rawStdin)) == "" {
				if strings.TrimSpace(rawEventHint) == "" {
					// Empty stdin with no event hint: fail-open cleanly with `{}`.
					return eventbus.EnvelopeV2{}, true, nil
				}
				rawStdin = []byte(fmt.Sprintf(`{"hook_event_name":%q}`, rawEventHint))
			}
			env, err := eventbus.NormalizeCodex(rawStdin, repoRoot, 0)
			return env, false, err
		},
		formatResponse:      eventbus.FormatCodexResponse,
		enforceStopDecision: "block",
	},
}

func resolveHostSpec(host string) hostSpec {
	if spec, ok := hostRegistry[host]; ok {
		return spec
	}
	return defaultHostSpec
}

type s2PrefetchData struct {
	targets       []workspaceEditTarget
	contentByFile map[string][]byte
	preEditRaw    map[string][]byte
	resolvedPaths map[string]string
	prefetched    bool
}

type fsmTransitionContext struct {
	ctx         context.Context
	env         eventbus.EnvelopeV2
	localEnv    eventbus.EnvelopeV2
	targets     []workspaceEditTarget
	s2          s2PrefetchData
	st          *SessionStateV2
	snap        tokenize.SnapshotV2
	pack        *archgraph.VerifiedPack
	s3          *S3Diagnostic
	knownStart  time.Time
	versionSpec sessionVersionSpec
	hostOut     *eventbus.HostOutput
	res         *ProcessResult
	exitCode    *int
}

type fsmStateSpec struct {
	gcExpiredOnSuccess  bool
	failClosedAgentLock bool
	run                 func(e *Engine, tc *fsmTransitionContext) (bool, error)
}

var fsmStateHandlers = map[string]fsmStateSpec{
	eventbus.StateS0SessionInit: {
		gcExpiredOnSuccess: true,
		run: func(e *Engine, tc *fsmTransitionContext) (bool, error) {
			tc.st.CurrentState = eventbus.StateS0SessionInit
			tc.st.RepoProfile = probeRepoProfile(e.opts.RepoRoot)
			if changes, _, cErr := worktree.ListWorktreeChanges(tc.ctx, e.opts.RepoRoot, 200, 200*time.Millisecond); cErr == nil {
				tc.st.StopGuard.BaselineDirtyFilesCount = len(changes)
			}
			if wtSHA, wErr := worktree.ComputeWorktreeTreeSHA(tc.ctx, e.opts.RepoRoot); wErr == nil {
				tc.st.StopGuard.LastWorktreeSHA = &wtSHA
				tc.res.WorktreeTreeSHA = wtSHA
			}
			return true, nil
		},
	},
	eventbus.StateS1IntentReceived: {
		run: func(e *Engine, tc *fsmTransitionContext) (bool, error) {
			// Increment turn_index on AGY PreInvocation(0) or Claude/Codex UserPromptSubmit.
			tc.st.TurnIndex++
			tc.st.CurrentState = eventbus.StateS1IntentReceived
			tc.st.StopGuard.ContinuationCount = 0
			tc.st.TokenBudget.CurrentTurnInjectedTokens = 0
			tc.st.DropUnemittedTurnInjections()
			if !tc.versionSpec.useV3Evidence {
				if err := os.RemoveAll(evidenceCoordinator{engine: e}.preEditDir(tc.st)); err != nil {
					return false, err
				}
			}
			tc.st.TokenBudget.advanceWindow(tc.st.TurnIndex-1, tc.st.TurnIndex)

			// First drain any eligible same-turn queue items (defensive).
			emitted := tc.st.DequeueSameTurnInjections(tc.env.StepIdx)
			if len(emitted) > 0 && tc.hostOut.InjectMessages == nil {
				tc.hostOut.InjectMessages = make([]string, 0, len(emitted))
			}
			for _, item := range emitted {
				tc.hostOut.InjectMessages = append(tc.hostOut.InjectMessages, item.PayloadMarkdown)
				tc.res.InjectedTokens += item.TokenEstimate
			}

			if tc.env.PromptText != nil && strings.TrimSpace(*tc.env.PromptText) != "" {
				matchRes := MatchIntentsS1(*tc.env.PromptText, tc.snap.L1ScenePlaybooks, tc.st.RepoProfile)
				if !matchRes.Abstained && len(matchRes.Matches) > 0 {
					lifecycleHelper{engine: e}.applyS1Matches(tc.st, tc.snap, matchRes.Matches, tc.hostOut, tc.res)
				}
			}
			return true, nil
		},
	},
	eventbus.StateS2ContractTouched: {
		run: func(e *Engine, tc *fsmTransitionContext) (bool, error) {
			queuedBefore := len(tc.st.PendingInjections)
			tc.st.CurrentState = eventbus.StateS2ContractTouched
			if tc.s2.prefetched {
				lifecycleHelper{engine: e}.handleS2Prefetched(tc)
			} else {
				lifecycleHelper{engine: e}.handleS2(tc.ctx, tc.env, tc.st, tc.snap, tc.hostOut, tc.res)
			}
			tc.res.deferredDisplay = len(tc.st.PendingInjections) > queuedBefore
			return true, nil
		},
	},
	eventbus.StateS3CodingInFlight: {
		run: func(e *Engine, tc *fsmTransitionContext) (bool, error) {
			queuedBefore := len(tc.st.PendingInjections)
			tc.st.CurrentState = eventbus.StateS3CodingInFlight
			analysisStart := tc.s3.stageStart()
			s3StageRunner{engine: e}.run(tc.ctx, s3StageInput{
				env:        tc.localEnv,
				targets:    tc.targets,
				state:      tc.st,
				snapshot:   tc.snap,
				hostOut:    tc.hostOut,
				result:     tc.res,
				prepared:   tc.pack,
				knownStart: tc.knownStart,
			})
			if tc.s3 != nil {
				tc.s3.S3AnalysisMS = durationMS(time.Since(analysisStart))
			}
			tc.res.deferredDisplay = len(tc.st.PendingInjections) > queuedBefore
			return true, nil
		},
	},
	eventbus.StateS4DebuggingFailure: {
		run: func(e *Engine, tc *fsmTransitionContext) (bool, error) {
			queuedBefore := len(tc.st.PendingInjections)
			tc.st.CurrentState = eventbus.StateS4DebuggingFailure
			lifecycleHelper{engine: e}.handleS4(tc.env, tc.st, tc.snap, tc.hostOut, tc.res)
			tc.res.deferredDisplay = len(tc.st.PendingInjections) > queuedBefore
			return true, nil
		},
	},
	eventbus.StateS5PreDeliveryStop: {
		failClosedAgentLock: true,
		run: func(e *Engine, tc *fsmTransitionContext) (bool, error) {
			tc.st.CurrentState = eventbus.StateS5PreDeliveryStop
			*tc.exitCode = lifecycleHelper{engine: e}.handleS5(tc.ctx, tc.env, tc.st, tc.snap, tc.hostOut, tc.res)
			return true, nil
		},
	},
}

func (h lifecycleHelper) applyS1Matches(st *SessionStateV2, snap tokenize.SnapshotV2, matches []IntentMatch, out *eventbus.HostOutput, res *ProcessResult) {
	pbByID, cardByID := indexS1Snapshot(snap)
	pbEntities := make([]tokenize.PackEntity, 0, len(matches))
	var cardEntities []tokenize.PackEntity

	for _, m := range matches {
		pb, ok := pbByID[m.PlaybookID]
		if !ok {
			continue
		}
		pbEnt, cardEnt, admitted := applySingleS1Match(st, pb, cardByID, len(cardEntities) == 0, res)
		if !admitted {
			continue
		}
		pbEntities = append(pbEntities, pbEnt)
		if cardEnt.ID != "" {
			cardEntities = append(cardEntities, cardEnt)
		}
	}

	if len(pbEntities) > 0 {
		packed := tokenize.PackS1(pbEntities, cardEntities, tokenize.DefaultBudgetS1)
		if strings.TrimSpace(packed.Rendered) != "" {
			out.InjectMessages = append(out.InjectMessages, packed.Rendered)
			res.InjectedTokens += packed.TotalTokens
		}
	}
}

func indexS1Snapshot(snap tokenize.SnapshotV2) (map[string]tokenize.PlaybookV2, map[string]tokenize.CardV2) {
	pbByID := make(map[string]tokenize.PlaybookV2, len(snap.L1ScenePlaybooks))
	for _, pb := range snap.L1ScenePlaybooks {
		pbByID[pb.PlaybookID] = pb
	}
	cardByID := make(map[string]tokenize.CardV2, len(snap.L1Cards))
	for _, c := range snap.L1Cards {
		cardByID[c.CardID] = c
	}
	return pbByID, cardByID
}

func applySingleS1Match(
	st *SessionStateV2,
	pb tokenize.PlaybookV2,
	cardByID map[string]tokenize.CardV2,
	allowCard bool,
	res *ProcessResult,
) (tokenize.PackEntity, tokenize.PackEntity, bool) {
	isNovelScene := !containsStr(st.ActiveScenes, pb.SceneTag)
	if isNovelScene {
		st.ActiveScenes = append(st.ActiveScenes, pb.SceneTag)
	}
	// Cooldown check (keyed by context_id|entity_id|session): suppresses display ONLY!
	ck := CooldownKey(st.ContextID, pb.PlaybookID, "session")
	if _, cooled := st.CooldownRegistry[ck]; cooled && pb.CooldownScope == "once_per_session" {
		recordDisplaySuppressed(st, "L1_scene_playbook", pb.PlaybookID, "session")
		return tokenize.PackEntity{}, tokenize.PackEntity{}, false
	}

	projText := pb.CanonicalShortProjection
	if strings.TrimSpace(projText) == "" {
		projText = "[yct-developer S1:" + pb.SceneTag + "] " + pb.Title
	}
	tokCost := tokenize.CountTokens(projText).Tokens

	// Check sliding window budget + novelty reserve (RFC §4.3.2 gate #3).
	allowed, usedNovelty := checkAndConsumeBudget(st, tokCost, isNovelScene, false)
	if !allowed {
		res.BudgetSuppressed = true
		res.telemetryEvents = append(res.telemetryEvents, TelemetryEvent{
			Host:       st.Host,
			FSMState:   eventbus.StateS1IntentReceived,
			RawEvent:   "S1",
			EntityType: "L1_scene_playbook",
			EntityID:   pb.PlaybookID,
			SceneTag:   pb.SceneTag,
			Outcome:    OutcomeBudgetSuppressed,
		})
		return tokenize.PackEntity{}, tokenize.PackEntity{}, false
	}
	if usedNovelty {
		res.NoveltyReserveUsed = true
	}

	pbEnt := tokenize.PackEntity{
		ID:        pb.PlaybookID,
		Kind:      "L1_scene_playbook",
		Priority:  100,
		Text:      projText,
		MaxTokens: tokenize.DefaultPlaybookMaxTokens,
	}
	var cardEnt tokenize.PackEntity
	if allowCard {
		if c := selectS1LinkedCard(pb, cardByID, st.RepoProfile.Languages); c.CardID != "" {
			cardEnt = tokenize.PackEntity{
				ID:        c.CardID,
				Kind:      "L1_card",
				Priority:  80,
				Text:      c.ShortProjectionText,
				MaxTokens: tokenize.DefaultCardMaxTokens,
			}
		}
	}

	// Record rule instance (playbooks are NEVER open_required — obligation_status="none").
	upsertRuleInstance(st, ruleInstanceUpsert{
		EntityType:       "L1_scene_playbook",
		EntityID:         pb.PlaybookID,
		ScopeKey:         "session",
		ObligationStatus: "none",
		DisplayState:     "FIRED",
	})
	st.CooldownRegistry[ck] = CooldownEntryV2{
		LastFiredTurn: st.TurnIndex,
		CooldownScope: pb.CooldownScope,
		RearmEligible: pb.CooldownScope == "on_reintroduce",
	}
	return pbEnt, cardEnt, true
}

func selectS1LinkedCard(pb tokenize.PlaybookV2, cards map[string]tokenize.CardV2, repoLanguages []string) tokenize.CardV2 {
	var stack string
	if len(repoLanguages) == 1 && playbookMatchesRepoLang(pb.ApplicableLanguages, repoLanguages) {
		stack = repoLanguages[0]
	}
	var generic tokenize.CardV2
	for _, id := range pb.LinkedCardIDs {
		card := cards[id]
		if card.Status != "active" || strings.TrimSpace(card.ShortProjectionText) == "" {
			continue
		}
		if stack != "" && card.Stack == stack {
			return card
		}
		if card.Stack == "lang_agnostic" && generic.CardID == "" {
			generic = card
		}
	}
	return generic
}

func (h lifecycleHelper) handleS2(ctx context.Context, env eventbus.EnvelopeV2, st *SessionStateV2, snap tokenize.SnapshotV2, out *eventbus.HostOutput, res *ProcessResult) {
	e := h.engine
	// Spike S-2 remote guard: NEVER read local workspace files when tool_target_is_remote == true.
	if env.ToolTargetIsRemote {
		if out.Decision == "" {
			out.Decision = "allow"
		}
		return
	}

	targets, err := workspaceEditTargets(ctx, e.opts.RepoRoot, env)
	if err != nil {
		out.Decision = "deny"
		out.Reason = "S2: " + err.Error()
		return
	}
	env.TouchedFiles = workspaceObservationPaths(targets)
	contentByFile, preEditRaw, resolvedPaths := readS2FileContents(e.opts.RepoRoot, env)
	if reason := checkS2HardContracts(ctx, e.opts.RepoRoot, targets, resolvedPaths, snap); reason != "" {
		out.Decision, out.Reason = "deny", reason
		return
	}
	h.handleS2Prefetched(&fsmTransitionContext{
		ctx: ctx, localEnv: env, st: st, snap: snap, hostOut: out, res: res,
		s2: s2PrefetchData{
			targets: targets, contentByFile: contentByFile, preEditRaw: preEditRaw, resolvedPaths: resolvedPaths, prefetched: true,
		},
	})
}

func (h lifecycleHelper) handleS2Prefetched(tc *fsmTransitionContext) {
	ctx, env, st, snap, out, res := tc.ctx, tc.localEnv, tc.st, tc.snap, tc.hostOut, tc.res
	if env.ToolTargetIsRemote {
		if out.Decision == "" {
			out.Decision = "allow"
		}
		return
	}
	e := h.engine
	ev := evidenceCoordinator{engine: e}
	versionSpec := resolveSessionVersionSpec(e.store.version)
	if !versionSpec.useV3Evidence {
		for _, rel := range env.TouchedFiles {
			norm := tc.s2.resolvedPaths[rel]
			data, ok := tc.s2.preEditRaw[norm]
			if !ok || norm == "" {
				continue
			}
			if err := ev.capturePreEditObservation(st, env, norm, data, ev.eventStateScope(ctx, env, norm, data, res)); err != nil {
				res.DeltaSuppressed = "pre_edit_capture_failed"
			}
		}
	}
	applyS2SoftContracts(ctx, e.opts.RepoRoot, tc.s2.targets, tc.s2.resolvedPaths, snap, st)
	h.runS2ProactiveAndLateBinding(env, st, snap, tc.s2.contentByFile, out, res)
	if out.Decision == "" {
		out.Decision = "allow"
	}
	if versionSpec.useV3Evidence {
		ev.captureV3Operations(env, tc.s2.targets, st, snap, ev.v3Topology(ctx, env, res))
	}
}

func readS2FileContents(repoRoot string, env eventbus.EnvelopeV2) (map[string][]byte, map[string][]byte, map[string]string) {
	contentByFile := make(map[string][]byte, len(env.TouchedFiles))
	preEditRaw := make(map[string][]byte, len(env.TouchedFiles))
	resolvedPaths := make(map[string]string, len(env.TouchedFiles))
	for _, rel := range env.TouchedFiles {
		normRel := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(rel), "./"))
		norm, data, err := crosslang.ReadWorkspaceFile(repoRoot, rel)
		resolvedPaths[rel] = norm
		if err == nil {
			preEditRaw[norm] = data
			contentByFile[norm] = data
			normRel = norm
		}
		appendPreEditSnippet(contentByFile, normRel, env.PreEditSnippet)
	}
	return contentByFile, preEditRaw, resolvedPaths
}

func appendPreEditSnippet(contentByFile map[string][]byte, normRel, snippet string) {
	if snippet == "" || normRel == "" || normRel == "." || strings.HasPrefix(normRel, "../") {
		return
	}
	if existing, ok := contentByFile[normRel]; ok && len(existing) > 0 {
		combined := make([]byte, 0, len(existing)+1+len(snippet))
		combined = append(combined, existing...)
		combined = append(combined, '\n')
		combined = append(combined, snippet...)
		contentByFile[normRel] = combined
		return
	}
	contentByFile[normRel] = []byte(snippet)
}

type contractPathRule struct {
	card tokenize.CardV2
	spec tokenize.TriggerSpecV2
}

func collectContractPathRules(cards []tokenize.CardV2) []contractPathRule {
	rules := make([]contractPathRule, 0, len(cards))
	for _, card := range cards {
		rules = appendCardContractPathRules(rules, card)
	}
	return rules
}

func appendCardContractPathRules(rules []contractPathRule, card tokenize.CardV2) []contractPathRule {
	if card.Status != "active" || card.Activation == nil {
		return rules
	}
	for _, spec := range card.Activation.TriggerSpecs {
		if spec.Kind == "contract_path" {
			rules = append(rules, contractPathRule{card: card, spec: spec})
		}
	}
	return rules
}

func (h lifecycleHelper) runS2ProactiveAndLateBinding(
	env eventbus.EnvelopeV2,
	st *SessionStateV2,
	snap tokenize.SnapshotV2,
	contentByFile map[string][]byte,
	out *eventbus.HostOutput,
	res *ProcessResult,
) {
	if len(env.TouchedFiles) == 0 {
		return
	}
	proactive := MatchPreEditProactiveS2(env.TouchedFiles, contentByFile, snap, st.RepoProfile)
	proactiveHandled := len(proactive.Cards) > 0
	usedS2Tokens := h.applyS2ProactiveCards(st, proactive, env, out, res, tokenize.DefaultBudgetS2)

	remainingS2 := tokenize.DefaultBudgetS2 - usedS2Tokens
	if remainingS2 <= 0 || len(snap.L1ScenePlaybooks) == 0 {
		return
	}
	lbMatches := MatchLateBinding("s2_late_binding", snap.L1ScenePlaybooks, env.TouchedFiles, nil, nil, st.RepoProfile)
	if len(lbMatches) == 0 && !proactiveHandled && len(proactive.Playbooks) > 0 {
		lbMatches = make([]IntentMatch, 0, len(proactive.Playbooks))
		for _, pb := range proactive.Playbooks {
			lbMatches = append(lbMatches, IntentMatch{
				PlaybookID: pb.PlaybookID,
				SceneTag:   pb.SceneTag,
				Score:      1.0,
				Source:     "s2_proactive",
			})
		}
	}
	if len(lbMatches) > 0 && (!proactiveHandled || usedS2Tokens > 0) {
		h.applyLateBindingPlaybooks(lateBindingInput{
			state:    st,
			snapshot: snap,
			matches:  lbMatches,
			env:      env,
			hostOut:  out,
			result:   res,
			budget:   remainingS2,
		})
	}
}

func (h lifecycleHelper) applyS2ProactiveCards(
	st *SessionStateV2,
	proactive PreEditProactiveMatch,
	env eventbus.EnvelopeV2,
	out *eventbus.HostOutput,
	res *ProcessResult,
	budget int,
) int {
	if len(proactive.Cards) == 0 || budget <= 0 {
		return 0
	}
	entities, candidateCards := collectS2ProactiveEntities(st, proactive.Cards)
	if len(entities) == 0 {
		return 0
	}
	packed := tokenize.PackEntities(entities, budget, "\n\n")
	if strings.TrimSpace(packed.Rendered) == "" || len(packed.Packed) == 0 {
		return 0
	}
	isNovel := hasNovelScene(st.ActiveScenes, proactive.SceneTags)
	allowed, usedNovelty := checkAndConsumeBudget(st, packed.TotalTokens, isNovel, false)
	if !allowed {
		res.BudgetSuppressed = true
		return 0
	}
	if usedNovelty {
		res.NoveltyReserveUsed = true
	}
	activeSet := buildStringSet(st.ActiveScenes)
	for _, sc := range proactive.SceneTags {
		if !activeSet[sc] {
			activeSet[sc] = true
			st.ActiveScenes = append(st.ActiveScenes, sc)
		}
	}
	packedIDs := recordS2ProactiveCooldowns(st, candidateCards, packed.Packed)
	deliverS2ProactiveInjection(st, env, packed, packedIDs, out, res)
	return packed.TotalTokens
}

func collectS2ProactiveEntities(st *SessionStateV2, cards []tokenize.CardV2) ([]tokenize.PackEntity, []tokenize.CardV2) {
	entities := make([]tokenize.PackEntity, 0, len(cards))
	candidateCards := make([]tokenize.CardV2, 0, len(cards))
	for _, card := range cards {
		ck := CooldownKey(st.ContextID, card.CardID, "s2_proactive")
		if _, cooled := st.CooldownRegistry[ck]; cooled {
			recordDisplaySuppressed(st, "L1_card", card.CardID, "s2_proactive")
			continue
		}
		txt := strings.TrimSpace(card.ShortProjectionText)
		if txt == "" {
			txt = "[yct-developer S2:" + card.CardID + "] " + card.Title
		}
		entities = append(entities, tokenize.PackEntity{
			ID:        card.CardID,
			Kind:      "L1_card",
			Priority:  90,
			Text:      txt,
			MaxTokens: tokenize.DefaultCardMaxTokens,
		})
		candidateCards = append(candidateCards, card)
	}
	return entities, candidateCards
}

func hasNovelScene(active, candidate []string) bool {
	activeSet := buildStringSet(active)
	for _, sc := range candidate {
		if !activeSet[sc] {
			return true
		}
	}
	return false
}

func recordS2ProactiveCooldowns(st *SessionStateV2, candidateCards []tokenize.CardV2, packedEntries []tokenize.PackedEntity) []string {
	packedSet := make(map[string]bool, len(packedEntries))
	packedIDs := make([]string, 0, len(packedEntries))
	for _, entry := range packedEntries {
		packedSet[entry.Entity.ID] = true
		packedIDs = append(packedIDs, entry.Entity.ID)
	}
	for _, card := range candidateCards {
		if !packedSet[card.CardID] {
			continue
		}
		// S2 proactive hints are strictly non-obligatory before coding (`obligation_status = "none"`).
		upsertRuleInstance(st, ruleInstanceUpsert{
			EntityType:       "L1_card",
			EntityID:         card.CardID,
			ScopeKey:         "s2_proactive",
			ObligationStatus: "none",
			DisplayState:     "FIRED",
		})
		ck := CooldownKey(st.ContextID, card.CardID, "s2_proactive")
		st.CooldownRegistry[ck] = CooldownEntryV2{
			LastFiredTurn: st.TurnIndex,
			CooldownScope: "once_per_session",
			RearmEligible: false,
		}
	}
	return packedIDs
}

func deliverS2ProactiveInjection(
	st *SessionStateV2,
	env eventbus.EnvelopeV2,
	packed tokenize.PackResult,
	packedIDs []string,
	out *eventbus.HostOutput,
	res *ProcessResult,
) {
	if resolveHostSpec(env.Host).queueSameTurnInjection {
		st.EnqueueSameTurnInjection(PendingInjectionV2{
			InjectionID:     fmt.Sprintf("inj_s2_t%d_%d", st.TurnIndex, len(st.PendingInjections)+1),
			EventDedupKey:   fmt.Sprintf("agy:%s:s2:%s:t%d", HashIdentifier(st.ContextID), strings.Join(packedIDs, ","), st.TurnIndex),
			SourceEvent:     env.RawEvent,
			FSMState:        eventbus.StateS2ContractTouched,
			EntityIDs:       packedIDs,
			TokenEstimate:   packed.TotalTokens,
			PayloadMarkdown: packed.Rendered,
		})
		return
	}
	out.InjectMessages = append(out.InjectMessages, packed.Rendered)
	res.InjectedTokens += packed.TotalTokens
}
