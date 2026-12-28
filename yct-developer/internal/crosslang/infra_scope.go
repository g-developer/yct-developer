package crosslang

import "github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"

// InfraScopeGap records an inconclusive static check at a configuration scope.
type InfraScopeGap struct {
	archfacts.Coverage
	File      string `json:"file"`
	LineStart int    `json:"line_start"`
	LineEnd   int    `json:"line_end"`
	Reason    string `json:"reason"`
}
