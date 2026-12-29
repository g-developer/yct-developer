package pre

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
	"bytes"
	"errors"
	"fmt"
	"io"
		"strings"
	"time"

	"gopkg.in/yaml.v3"
)


// ParsePlan reads a contracts.PlanInput strictly from YAML or JSON bytes (rejecting unknown keys and unsafe IDs).
func ParsePlan(data []byte) (contracts.PlanInput, error) {
	var p contracts.PlanInput
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 {
		dec := yaml.NewDecoder(bytes.NewReader(trimmed))
		dec.KnownFields(true)
		if err := dec.Decode(&p); err != nil && !errors.Is(err, io.EOF) {
			return p, fmt.Errorf("parse plan: %w", err)
		}
	}
	if strings.TrimSpace(p.ID) == "" {
		p.ID = generatePlanID(p.Title, p.Summary)
	}
	p.ID = strings.TrimSpace(p.ID)
	if err := contracts.ValidatePlanID(p.ID); err != nil {
		return p, err
	}
	p.SavedAt = time.Now().UTC().Format(time.RFC3339)
	return p, nil
}
