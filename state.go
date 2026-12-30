package mothtrap

import (
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	itemEvent = "event"
	// refusedTime is how long the client stays off after the server refused the key.
	refusedTime = 10 * time.Minute
	allTypes    = "*"
)

// sendState has the outage pause, the rate limits and the refusal of the key (PROTOCOL.md,
// sections 6 and 7).
//
// After the end of a pause, the state needs a probe until the server answers: the next send is
// one request with no retry.
type sendState struct {
	mutex        sync.Mutex
	pausedUntil  time.Time
	refusedUntil time.Time
	refusal      string
	blocks       map[string]time.Time
	cause        string
	isClosing    bool
}

func newSendState() *sendState {
	return &sendState{blocks: map[string]time.Time{}}
}

// pause starts an outage pause. It never makes an active pause shorter.
func (s *sendState) pause(length time.Duration, cause string) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.cause = cause
	if until := time.Now().Add(length); until.After(s.pausedUntil) {
		s.pausedUntil = until
	}
}

// resume ends the pause and its probe. The server is back.
func (s *sendState) resume() {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.pausedUntil = time.Time{}
}

func (s *sendState) isPaused() bool {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return time.Now().Before(s.pausedUntil)
}

func (s *sendState) needsProbe() bool {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return !s.pausedUntil.IsZero() && !time.Now().Before(s.pausedUntil)
}

func (s *sendState) refuse(answer string) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.refusal, s.cause = answer, "the answer "+answer
	s.refusedUntil = time.Now().Add(refusedTime)
}

// block stops the items of some types for a time. An empty list means all the types.
func (s *sendState) block(types []string, length time.Duration) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if len(types) == 0 {
		types = []string{allTypes}
	}
	until := time.Now().Add(length)
	for _, name := range types {
		if until.After(s.blocks[name]) {
			s.blocks[name] = until
		}
	}
}

func (s *sendState) blockedFor(itemType string) time.Duration {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return max(0, time.Until(s.blocks[allTypes]), time.Until(s.blocks[itemType]))
}

// stop tells why the SDK sends no event now, or gives an empty text.
func (s *sendState) stop() string {
	if s.isPaused() {
		return "an outage pause"
	}
	s.mutex.Lock()
	refusal, isRefused := s.refusal, time.Now().Before(s.refusedUntil)
	s.mutex.Unlock()
	if isRefused {
		return "that the server refused the key or the URL with " + refusal
	}
	if s.blockedFor(itemEvent) > 0 {
		return "a rate limit"
	}
	return ""
}

func (s *sendState) setCause(cause string) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.cause = cause
}

func (s *sendState) getCause() string {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return s.cause
}

// close stops the log lines about a pause and about a rate limit. The worker writes one line at
// its end in their place.
func (s *sendState) close() {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.isClosing = true
}

func (s *sendState) closing() bool {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return s.isClosing
}

// applyRateLimits reads a Mothtrap-Rate-Limits header, for example "60:event:project:quota". It
// returns true when the header had a valid entry.
func (s *sendState) applyRateLimits(header string) bool {
	isApplied := false
	for entry := range strings.SplitSeq(header, ",") {
		parts := strings.Split(strings.TrimSpace(entry), ":")
		if len(parts) < 3 {
			continue
		}
		length, ok := wholeSeconds(parts[0])
		if !ok {
			continue
		}
		var types []string
		for name := range strings.SplitSeq(parts[1], ";") {
			if name = strings.TrimSpace(name); name != "" {
				types = append(types, name)
			}
		}
		s.block(types, length)
		isApplied = true
	}
	return isApplied
}

// maxWait is the longest wait that the SDK reads from a header. A larger number does not fit in a
// time.Duration.
const maxWait = 365 * 24 * time.Hour

func wholeSeconds(text string) (time.Duration, bool) {
	text = strings.TrimSpace(text)
	if text == "" || strings.Trim(text, "0123456789") != "" {
		return 0, false
	}
	seconds, err := strconv.ParseInt(text, 10, 64)
	if err != nil || seconds > int64(maxWait/time.Second) {
		return maxWait, true
	}
	return time.Duration(seconds) * time.Second, true
}
