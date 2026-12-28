package crosslang

import (
	"regexp"
)

// maskNonCode keeps positions stable for line-based thin adapters.
func maskNonCode(src string, pattern *regexp.Regexp) string {
	return pattern.ReplaceAllStringFunc(src, func(nonCode string) string {
		masked := []byte(nonCode)
		for i, b := range masked {
			if b != '\n' {
				masked[i] = ' '
			}
		}
		return string(masked)
	})
}
