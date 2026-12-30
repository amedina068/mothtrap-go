package mothtrap

import (
	"regexp"
	"slices"
	"strings"
)

// rules choose the events that the app reports. A rule runs before the SDK reads the frames and
// the source lines, so an ignored event costs almost nothing.
type rules struct {
	minLevel     Level
	errors       []error
	types        []string
	messages     []string
	patterns     []*regexp.Regexp
	transactions []*regexp.Regexp
}

func newRules(o *Options) rules {
	out := rules{
		minLevel: o.MinLevel, errors: slices.Clone(o.IgnoreErrors), types: slices.Clone(o.IgnoreErrorTypes),
		messages: slices.Clone(o.IgnoreMessages), patterns: slices.Clone(o.IgnoreMessagePatterns),
	}
	for _, text := range o.IgnoreTransactions {
		parts := strings.Split(text, "*")
		for index, part := range parts {
			parts[index] = regexp.QuoteMeta(part)
		}
		out.transactions = append(out.transactions, regexp.MustCompile(`(?s)^`+strings.Join(parts, ".*")+`$`))
	}
	return out
}

func (r *rules) isTooLow(level Level) bool {
	return r.minLevel != "" && levelRanks[level] < levelRanks[r.minLevel]
}

func (r *rules) ignoresMessage(texts []string) bool {
	return slices.ContainsFunc(texts, func(text string) bool {
		return slices.ContainsFunc(r.messages, func(part string) bool { return strings.Contains(text, part) }) ||
			slices.ContainsFunc(r.patterns, func(pattern *regexp.Regexp) bool { return pattern.MatchString(text) })
	})
}

func (r *rules) ignoresTransaction(name string) bool {
	return slices.ContainsFunc(r.transactions, func(pattern *regexp.Regexp) bool { return pattern.MatchString(name) })
}
