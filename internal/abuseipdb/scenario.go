package abuseipdb

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

const (
	// manualReason is the scenario reported for a cscli decision that carries
	// the reason cscli generates when none is given.
	manualReason = "manual decision"
	// maxCommentLength is the longest comment AbuseIPDB accepts, in characters.
	maxCommentLength = 1024
)

// cscliDefaultReason matches the reason `cscli decisions add` records when it
// runs without -R/--reason: "manual '<type>' from '<machine login>'". The
// machine login can embed a host name or the host's machine ID.
var cscliDefaultReason = regexp.MustCompile(`(?s)^manual '.*' from '.*'$`)

// publicScenario returns the scenario to report for a decision of the given
// origin. cscli's generated reason is replaced by manualReason, so the machine
// login never reaches a public report. A reason given with -R/--reason, and
// every scenario of another origin, is returned unchanged.
func publicScenario(origin, scenario string) string {
	if origin == originManual && cscliDefaultReason.MatchString(scenario) {
		return manualReason
	}
	return scenario
}

// stripAuthor returns the scenario name without its author:
// "crowdsecurity/ssh-bf" becomes "ssh-bf".
func stripAuthor(scenario string) string {
	return scenario[strings.LastIndex(scenario, "/")+1:]
}

// reportComment builds the public comment of a report: valid UTF-8 without
// control characters, at most maxCommentLength characters long.
func reportComment(scenario string) string {
	comment := []rune(strings.Map(func(c rune) rune {
		if unicode.IsControl(c) {
			return -1
		}
		return c
	}, strings.ToValidUTF8("CrowdSec detection | scenario: "+stripAuthor(scenario), "")))
	return string(comment[:min(len(comment), maxCommentLength)])
}

func formatCategories(categories []int) string {
	parts := make([]string, len(categories))
	for i, c := range categories {
		parts[i] = strconv.Itoa(c)
	}
	return strings.Join(parts, ",")
}
