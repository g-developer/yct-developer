package post

import (
	"regexp"
)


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
