package mothtrap

import (
	"strings"
	"time"
	"unicode/utf8"
)

const (
	filtered  = "[Filtered]"
	truncated = "[Truncated]"

	// cutMargin is the number of characters that the scrubber reads after a cut. A cut inside
	// "https://user:password@host" hides the password from the rules, because they look for
	// the "@". So the SDK cuts a text two times: with this margin before the scrubber, and to
	// the real limit after it.
	cutMargin = 1024
	// cutSearch is the part before the first cut where the SDK looks for the end of a word.
	cutSearch = 512
)

// cut limits a text to a number of characters, with "..." at the end. It also replaces the bytes
// that are not valid UTF-8.
func cut(text string, limit int) string {
	text = strings.ToValidUTF8(text, "\uFFFD")
	if len(text) <= limit || utf8.RuneCountInString(text) <= limit {
		return text
	}
	if limit <= 3 {
		return text[:runeOffset(text, limit)]
	}
	return text[:runeOffset(text, limit-3)] + "..."
}

// cutForScrub limits a text to a number of characters plus the margin. It ends at the end of a
// word, so that the last word is not a part of a secret that no rule can read.
func cutForScrub(text string, limit int) string {
	if len(text) <= limit {
		return strings.ToValidUTF8(text, "\uFFFD")
	}
	// The next step reads each character, so a very long text gets a cut by bytes first.
	if most := (limit + cutMargin) * utf8.UTFMax; len(text) > most {
		text = text[:most]
	}
	text = strings.ToValidUTF8(text, "\uFFFD")
	if utf8.RuneCountInString(text) <= limit+cutMargin {
		return text
	}
	text = text[:runeOffset(text, limit+cutMargin)]
	if end := strings.LastIndexAny(text, " \t\r\n,;&\"'"); end > len(text)-cutSearch {
		return text[:end+1]
	}
	return text
}

// runeOffset gives the byte offset after a number of characters.
func runeOffset(text string, count int) int {
	for offset := range text {
		if count == 0 {
			return offset
		}
		count--
	}
	return len(text)
}

// formatTime gives an RFC 3339 time in UTC with milliseconds.
func formatTime(moment time.Time) string {
	return moment.UTC().Format("2006-01-02T15:04:05.000Z")
}
