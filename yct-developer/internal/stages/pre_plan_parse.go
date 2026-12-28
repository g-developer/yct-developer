package stages

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

var validPlanIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func validatePlanID(id string) error {
	id = strings.TrimSpace(id)
	if !validPlanIDRe.MatchString(id) || id == "." || id == ".." || strings.Contains(id, "..") {
		return fmt.Errorf("invalid plan id %q: must match ^[A-Za-z0-9._-]{1,64}$ without '..'", id)
	}
	return nil
}

// ParsePlan reads a PlanInput strictly from YAML or JSON bytes (rejecting unknown keys and unsafe IDs).
func ParsePlan(data []byte) (PlanInput, error) {
	var p PlanInput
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
	if err := validatePlanID(p.ID); err != nil {
		return p, err
	}
	p.SavedAt = time.Now().UTC().Format(time.RFC3339)
	return p, nil
}
