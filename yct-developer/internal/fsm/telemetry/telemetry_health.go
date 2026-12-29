package telemetry

// EntityHealthReport summarizes debiased telemetry metrics for one playbook or card (RFC §4.5).
type EntityHealthReport struct {
	EntityID            string  `json:"entity_id"`
	ShownFires          int     `json:"shown_fires"`
	LabeledShownFires   int     `json:"labeled_shown_fires"`
	PreventedCount      int     `json:"prevented_count"`
	AdoptedCount        int     `json:"adopted_count"`
	IgnoredCount        int     `json:"ignored_count"`
	IrrelevantCount     int     `json:"irrelevant_count"`
	NAFalsePositive     int     `json:"na_false_positive_count"`
	BudgetSuppressed    int     `json:"budget_suppressed_count"`
	UnknownCount        int     `json:"unknown_count"`
	DistinctSessions    int     `json:"distinct_sessions"`
	NoiseRate           float64 `json:"noise_rate"`
	UnknownOutcomeRatio float64 `json:"unknown_outcome_ratio"`
	AdoptionRate        float64 `json:"adoption_rate"`
	StatusFlag          string  `json:"status_flag"` // healthy | review_needed (NEVER mutates snapshot!)
}

var entityHealthOutcomeHandlers = map[string]func(*EntityHealthReport){
	OutcomePrevented: func(rep *EntityHealthReport) {
		rep.PreventedCount++
		rep.ShownFires++
		rep.LabeledShownFires++
	},
	OutcomeAdopted: func(rep *EntityHealthReport) {
		rep.AdoptedCount++
		rep.ShownFires++
		rep.LabeledShownFires++
	},
	OutcomeIgnored: func(rep *EntityHealthReport) {
		rep.IgnoredCount++
		rep.ShownFires++
		rep.LabeledShownFires++
	},
	OutcomeIrrelevant: func(rep *EntityHealthReport) {
		rep.IrrelevantCount++
		rep.ShownFires++
		rep.LabeledShownFires++
	},
	OutcomeNAFalsePositive: func(rep *EntityHealthReport) {
		rep.NAFalsePositive++
		rep.ShownFires++
		rep.LabeledShownFires++
	},
	OutcomeUnknown: func(rep *EntityHealthReport) {
		rep.UnknownCount++
		rep.ShownFires++
	},
	OutcomeBudgetSuppressed: func(rep *EntityHealthReport) {
		// Budget-suppressed items were NOT shown and are NEVER counted as noise!
		rep.BudgetSuppressed++
	},
}

// EvaluateEntityHealth computes RFC §4.5 debiased metrics and exact threshold governance:
//   - noise_rate = (irrelevant + na_false_positive) / labeled_shown_fires
//   - prevented and budget_suppressed are NEVER counted in noise numerator!
//   - Boundary: 18/30 (60.0%) -> healthy; 19/30 (63.3% > 60%) AND distinct_sessions >= 5 AND hasSecondSignal -> review_needed.
//   - NEVER modifies cards-v2.snapshot.json!
func EvaluateEntityHealth(entityID string, events []TelemetryEvent, hasSecondSignal bool) EntityHealthReport {
	rep := EntityHealthReport{
		EntityID:   entityID,
		StatusFlag: "healthy",
	}
	sessions := make(map[string]bool)
	for _, ev := range events {
		if ev.EntityID != entityID {
			continue
		}
		if ev.SessionHash != "" {
			sessions[ev.SessionHash] = true
		}
		if apply := entityHealthOutcomeHandlers[ev.Outcome]; apply != nil {
			apply(&rep)
		}
	}
	finalizeEntityHealthReport(&rep, len(sessions), hasSecondSignal)
	return rep
}

func finalizeEntityHealthReport(rep *EntityHealthReport, distinctSessions int, hasSecondSignal bool) {
	rep.DistinctSessions = distinctSessions
	if rep.LabeledShownFires > 0 {
		rep.NoiseRate = float64(rep.IrrelevantCount+rep.NAFalsePositive) / float64(rep.LabeledShownFires)
	}
	if rep.ShownFires > 0 {
		rep.UnknownOutcomeRatio = float64(rep.UnknownCount) / float64(rep.ShownFires)
	}
	if rep.AdoptedCount+rep.IgnoredCount > 0 {
		rep.AdoptionRate = float64(rep.AdoptedCount) / float64(rep.AdoptedCount+rep.IgnoredCount)
	}
	// Exact RFC §4.5 boundary: strictly > 0.60 (18/30 = 0.60 passes; 19/30 = 0.633 triggers review_needed),
	// minimum sample >= 30 labeled shown fires, >= 5 distinct sessions, plus second signal.
	if rep.LabeledShownFires >= 30 && rep.NoiseRate > 0.60 && rep.DistinctSessions >= 5 && hasSecondSignal {
		rep.StatusFlag = "review_needed"
	}
}

// DerivePlaybookOutcome derives a playbook's debiased outcome from whether it was shown,
// whether related files were edited in the session, and whether any linked deterministic card fired.
func DerivePlaybookOutcome(shown, editedRelatedFiles bool, linkedCardFired, linkedCardResolved bool) string {
	if !shown {
		return OutcomeBudgetSuppressed
	}
	if !editedRelatedFiles {
		return OutcomeIrrelevant
	}
	if !linkedCardFired {
		// Pre-write prevention succeeded: zero defect fingerprint ever appeared -> prevented (NEVER noise!).
		return OutcomePrevented
	}
	if linkedCardResolved {
		return OutcomeAdopted
	}
	return OutcomeIgnored
}
