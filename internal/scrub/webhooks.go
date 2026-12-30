package scrub

import (
	"strings"
	"unicode"
)

// This file has the rules for the secret part of a webhook URL. A person who knows the URL can send
// messages. For most services the path is the secret, and the host stays. For a Teams workflow and for
// Google Chat, a parameter is the secret.

var (
	// webhookStart is the part of the URL that stays, in one of the groups. The secret comes after it.
	// In JSON text, a "/" can have backslashes before it, and in a query it can be "%2F".
	webhookStart = pattern(strings.NewReplacer(
		// "@" is the start of the host, "~" is one or more slashes, and "^" is the port.
		"@", `(?:\b|%2F)`, "~", `(?:\\*/|%2F)+`, "^", `(?::[0-9]+)?`,
	).Replace(`(?i)(?:(@hooks\.slack\.com^~(?:services|workflows|triggers)~)` +
		// The path of Slack with no host.
		`|(/services~)T[A-Z0-9]{7,}~B[A-Z0-9]{7,}~[A-Z0-9]{16}` +
		`|(@discord(?:app)?\.com^~api~(?:v[0-9]+~)?webhooks~)` +
		// The path of Discord with no host.
		`|(/api~(?:v[0-9]+~)?webhooks~)[0-9]{15,20}~[A-Z0-9_\-]{30}` +
		`|(@hook\.(?:[a-z0-9\-]+\.)*(?:make|integromat)\.com^~)` +
		`|(@hooks\.zapier\.com^~hooks~)` +
		`|(@api\.telegram\.org^~(?:file~)?bot)` +
		`|(\.webhook\.office\.com^~)` +
		`|(@outlook\.office(?:365)?\.com^~webhook~))`))
	// slackPath is the start of the path of Slack with no host.
	slackPath = pattern(`(?i)/services\\*/T[A-Z0-9]`)
	// webhookHost is the host of a webhook with its secret in the query: a workflow of Power
	// Automate, which Microsoft Teams uses, and Google Chat.
	webhookHost = pattern(`(?i)\.logic\.azure\.(?:com|us|cn)\b` +
		`|\.api\.(?:(?:gov|high)\.)?powerplatform\.(?:com|microsoft\.us|partner\.microsoftonline\.cn)\b` +
		`|\.api\.appsplatform\.us\b` +
		`|(?:\b|%(?:25)*2F)chat\.googleapis\.com\b`)
	// webhookSecret is a secret parameter of such a webhook and its value. The rules for a key with a
	// value know the usual form. This rule also knows "&" and "=" as `\u0026` and `\u003d` in JSON text,
	// and each character as "%26" or "%2526" in the query of another URL.
	webhookSecret = pattern(`(?i)((?:[?&;]|\\u0026|%(?:25)*(?:26|3F))(?:sig|key|token)(?:=|\\u003d|%(?:25)*3D))` +
		`(?:[A-Z0-9_.~+/=*\-]|\\u003d|\\/|%(?:25)*(?:2B|2D|2E|2F|3D|5F|7E))+`)
)

// telegramGroup is the group of webhookStart for Telegram. The method after the token stays.
const telegramGroup = 7

var pathEnds = setOf("\"'`<>?#&,;()[]{}|")

// hasFoldedLetter tells if the text has one of the two characters that are an "s" or a "k" for a regular
// expression with no case.
func hasFoldedLetter(text string, found marks) bool {
	return found.has(hasFold) && (strings.Contains(text, "\u017f") || strings.Contains(text, "\u212a"))
}

// hasWebhookHint tells if the text has a part that each match of webhookStart needs.
func hasWebhookHint(text string, found marks) bool {
	if !found.has(hasSlash | hasPercent) {
		return false
	}
	return found.has(hasHook|hasTelegram) || (found.has(hasServices) && slackPath().MatchString(text)) ||
		hasFoldedLetter(text, found)
}

// hasQueryHint tells if the text has a part that each match of webhookHost needs.
func hasQueryHint(text string, found marks) bool {
	return found.has(hasDot) && (found.has(hasQueryHook) || hasFoldedLetter(text, found))
}

// filterWebhooks applies the two rules to a URL or to a query before the other rules divide it.
func filterWebhooks(text string) (string, bool) {
	found := marksOf(text)
	c := cleaner{text: text}
	if hasWebhookHint(text, found) {
		c.apply(filterWebhookPaths)
	}
	if hasQueryHint(text, found) {
		c.apply(filterWebhookQueries)
	}
	return c.text, c.changed
}

// filterWebhookQueries filters the secret parameters of each webhook that has its secret in the query.
func filterWebhookQueries(text string) (string, bool) {
	e := edits{text: text}
	end := 0
	for _, host := range webhookHost().FindAllStringIndex(text, -1) {
		if host[0] < end {
			// The host is in the URL that the loop read.
			continue
		}
		start := host[1]
		size := strings.IndexFunc(text[start:], func(char rune) bool {
			return unicode.IsSpace(char) || (char < 0x80 && (quotes[byte(char)] || char == '<' || char == '>'))
		})
		end = len(text)
		if size >= 0 {
			end = start + size
		}
		for _, secret := range webhookSecret().FindAllStringSubmatchIndex(text[start:end], -1) {
			e.replace(start+secret[3], start+secret[1], filtered)
		}
	}
	return e.finish()
}

// filterWebhookPaths filters the path of each webhook.
func filterWebhookPaths(text string) (string, bool) {
	e := edits{text: text}
	index := 0
	for {
		// A path ends before a mark, so `\b` does not need the character before the index.
		groups := webhookStart().FindStringSubmatchIndex(text[index:])
		if groups == nil {
			break
		}
		group := 1
		for groups[2*group] < 0 {
			group++
		}
		start := index + groups[2*group+1]
		index = webhookPathEnd(text, start, group == telegramGroup)
		if index > start {
			e.replace(start, index, filtered)
		}
	}
	return e.finish()
}

// webhookPathEnd returns the end of the path that starts at the index. With isOnePart, it is the end of
// the first part of the path. A mark at the end is a part of the sentence.
func webhookPathEnd(text string, start int, isOnePart bool) int {
	end := start
scan:
	for end < len(text) {
		char := text[end]
		switch {
		case char == '\\':
			size := length(text[end:], slashChars)
			if isOnePart || byteAt(text, end+size) != '/' {
				break scan
			}
			end += size
		case char == '/' && isOnePart:
			break scan
		case char == '%' && isOnePart && startsWith(text[end+1:], "2f"):
			break scan
		case pathEnds[char] || char <= ' ' || char == 0x7f:
			break scan
		default:
			end++
		}
	}
	return start + len(strings.TrimRight(text[start:end], ".:!"))
}
