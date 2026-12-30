package mothtrap

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

const logPrefix = "[mothtrap] "

// keyText finds a key of Mothtrap in a text, also the key of another project.
var keyText = regexp.MustCompile(`\b(?:mt|rb)[sp]_[0-9A-Za-z]{8,}`)

// maxSeen is the number of lines that the log remembers.
const maxSeen = 256

// sdkLog writes the problems of the SDK itself. It never writes the key.
type sdkLog struct {
	writer  func(string)
	isDebug bool

	mutex sync.Mutex
	seen  map[string]struct{}
}

func newLog(writer func(string), isDebug bool) *sdkLog {
	return &sdkLog{writer: writer, isDebug: isDebug, seen: map[string]struct{}{}}
}

// once writes a line one time for each client, so that a wrong setup does not fill the log.
func (l *sdkLog) once(line string) {
	l.mutex.Lock()
	_, found := l.seen[line]
	if !found && len(l.seen) < maxSeen {
		l.seen[line] = struct{}{}
	}
	l.mutex.Unlock()
	if !found {
		l.write(line)
	}
}

// problem writes a line one time, or each time when the option Debug is on.
func (l *sdkLog) problem(line string) {
	if l.isDebug {
		l.write(line)
		return
	}
	l.once(line)
}

func (l *sdkLog) debug(line string) {
	if l.isDebug {
		l.write(line)
	}
}

// lost tells why events did not go out. It has no data of the events.
func (l *sdkLog) lost(cause string, count int) {
	if l.isDebug {
		l.write("The SDK did not send " + countEvents(count) + ". The cause is " + cause + ".")
	}
}

func (l *sdkLog) write(line string) {
	line = logPrefix + keyText.ReplaceAllString(line, filtered)
	if l.writer == nil {
		_, _ = os.Stderr.WriteString(line + "\n")
		return
	}
	// The logger of the app can panic, and it can call the SDK.
	safely(func() { l.writer(line) })
}

// isOwnLine reports if a log line comes from the SDK. An app can give the lines to its own log,
// and they must not become events.
func isOwnLine(line string) bool {
	return strings.HasPrefix(line, logPrefix)
}

func countEvents(count int) string {
	if count == 1 {
		return "1 event"
	}
	return strconv.Itoa(count) + " events"
}
