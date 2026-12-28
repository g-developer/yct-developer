package stages

import (
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
	"regexp"
)

// PostOptions configures Post-Flight verification.
type PostOptions struct {
	CaptureFindings bool
	GoLoads         *analyzer.GoLoads
	PlanID          string
	PlanExplicit    bool
	BaseRef         string
	SessionID       string
	Packages        []string
	AuditAll        bool
	DeepReview      bool
	RunBench        bool
	SkipExec        bool
	SkipPlanCheck   bool
	Query           string
	ReadOnly        bool
	Strict          bool
	FailOnNewOnly   bool
}

type modPkgGroup struct {
	all        []string
	concurrent []string
}

var (
	outboxTopicIdentRe = regexp.MustCompile(`\bTopic[A-Z][A-Za-z0-9_]*\b`)
)

var (
	nonGoBlockCommentRe = regexp.MustCompile(`(?s)/\*.*?\*/`)
	nonGoIdentTokenRe   = regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*`)
)
