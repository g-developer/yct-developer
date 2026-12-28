package findings

import (
	"encoding/json"
	"testing"
)

func TestEvaluationOutcomeJSON(t *testing.T) {
	for _, tc := range []struct {
		outcome EvaluationOutcome
		json    string
	}{
		{"", `{"source":"track_b","severity":"advisory"}`},
		{OutcomeConfirmedViolation, `{"source":"track_b","severity":"advisory","evaluation_outcome":"confirmed_violation"}`},
		{OutcomeProbableViolation, `{"source":"track_b","severity":"advisory","evaluation_outcome":"probable_violation"}`},
		{OutcomeInsufficientEvidence, `{"source":"track_b","severity":"advisory","evaluation_outcome":"insufficient_evidence"}`},
		{OutcomeNotApplicable, `{"source":"track_b","severity":"advisory","evaluation_outcome":"not_applicable"}`},
	} {
		t.Run(string(tc.outcome), func(t *testing.T) {
			finding := Finding{Source: "track_b", Severity: "advisory", EvaluationOutcome: tc.outcome}
			raw, err := json.Marshal(finding)
			if err != nil || string(raw) != tc.json {
				t.Fatalf("Marshal(Finding) = %s, %v; want %s", raw, err, tc.json)
			}
			var decoded Finding
			if err := json.Unmarshal(raw, &decoded); err != nil || decoded != finding {
				t.Fatalf("Unmarshal(Finding) = %+v, %v; want %+v", decoded, err, finding)
			}
		})
	}

	if _, err := json.Marshal(Finding{EvaluationOutcome: "block"}); err == nil {
		t.Fatal("Marshal accepted an unknown evaluation_outcome")
	}
	for _, value := range []string{`"block"`, `""`, `null`, `false`} {
		var finding Finding
		raw := `{"evaluation_outcome":` + value + `}`
		if err := json.Unmarshal([]byte(raw), &finding); err == nil {
			t.Fatalf("Unmarshal accepted %s", raw)
		}
	}
}
