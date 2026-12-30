package mothtrap

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	maxItems       = 100
	maxBatchBytes  = 5 << 20
	compressOver   = 1 << 10
	maxAnswerBytes = 64 << 10
	// maxBatchTime is the total time of the requests and the waits of one batch.
	maxBatchTime = 15 * time.Second
	// maxForeignWait is the limit of a Retry-After from an answer with no error code of Mothtrap.
	maxForeignWait = time.Hour
	defaultWait    = time.Minute
	maxBackoff     = time.Minute
)

// sender sends batches to POST /api/ingest/v1/batch with the retry rules of PROTOCOL.md,
// sections 6 and 7.
type sender struct {
	endpoint string
	host     string
	// authorization gives the value of the header. A function hides the key from each print of
	// this struct.
	authorization func() string
	client        *http.Client
	log           *sdkLog
	state         *sendState
	sdk           func() map[string]any
	maxRetries    int
	maxRetryWait  time.Duration
	outagePause   time.Duration
	isPlain       bool
}

func newSender(o *Options, key string, log *sdkLog, state *sendState, sdk func() map[string]any) *sender {
	endpoint := strings.TrimRight(o.URL, "/") + ingestPath
	return &sender{
		endpoint: endpoint, host: hostOf(endpoint),
		authorization: func() string { return "Bearer " + key },
		client:        newHTTPClient(o.Timeout), log: log, state: state, sdk: sdk,
		maxRetries: o.MaxRetries, maxRetryWait: o.MaxRetryWait, outagePause: o.OutagePause,
		isPlain: o.DisableCompression,
	}
}

// newHTTPClient makes a client with its own connections. It uses the certificates of the
// operating system and the proxy variables of the environment. It never follows a redirect,
// because the next server can read the key.
func newHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:                  http.ProxyFromEnvironment,
			DialContext:            (&net.Dialer{Timeout: timeout}).DialContext,
			TLSHandshakeTimeout:    timeout,
			ForceAttemptHTTP2:      true,
			MaxIdleConns:           1,
			IdleConnTimeout:        30 * time.Second,
			DisableCompression:     true,
			MaxResponseHeaderBytes: maxAnswerBytes,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// answer is an HTTP answer with the parts that the rules need.
type answer struct {
	status        int
	header        http.Header
	isJSON        bool
	hasItems      bool
	code, message string
	rejected      []string
}

func (a *answer) name() string {
	if a.code == "" {
		return strconv.Itoa(a.status)
	}
	return strconv.Itoa(a.status) + " " + a.code
}

func (a *answer) rateLimits() string {
	if header := a.header.Get("Mothtrap-Rate-Limits"); header != "" {
		return header
	}
	return a.header.Get("Rustybar-Rate-Limits")
}

// send sends the items. It returns the number of the items that have a final answer of Mothtrap.
func (s *sender) send(ctx context.Context, items []Item) int {
	taken := 0
	for _, chunk := range splitItems(items) {
		taken += s.sendBatch(ctx, chunk, true)
	}
	return taken
}

// splitItems makes batches of 100 items and 5 MiB or less.
func splitItems(items []Item) [][]Item {
	var out [][]Item
	start, size := 0, 0
	for index, item := range items {
		if index > start && (index-start >= maxItems || size+len(item.Data) > maxBatchBytes) {
			out = append(out, items[start:index])
			start, size = index, 0
		}
		size += len(item.Data)
	}
	if start < len(items) {
		out = append(out, items[start:])
	}
	return out
}

// batch is the state of the retries of one batch.
type batch struct {
	items      []Item
	attempt    int
	maxRetries int
	spent      time.Duration
	isTold     bool
	canSplit   bool
}

func (s *sender) sendBatch(ctx context.Context, items []Item, canSplit bool) int {
	b := &batch{items: items, maxRetries: s.maxRetries, canSplit: canSplit}
	if cause := s.state.stop(); cause != "" {
		s.log.lost(cause, len(items))
		return 0
	}
	if s.state.needsProbe() {
		b.maxRetries = 0
	}
	for {
		b.attempt++
		started := time.Now()
		found, err := s.post(ctx, items)
		b.spent += time.Since(started)
		if ctx.Err() != nil {
			// Close stopped the request. The worker tells about the events.
			return 0
		}
		var taken int
		var isAgain bool
		if err != nil {
			isAgain = s.afterFailure(ctx, b, networkCause(err))
		} else {
			taken, isAgain = s.afterAnswer(ctx, b, found)
		}
		if !isAgain {
			return taken
		}
	}
}

// waits waits before a retry. It returns false when no retry is possible.
func (s *sender) waits(ctx context.Context, b *batch, wait time.Duration) bool {
	if b.attempt > b.maxRetries || b.spent+wait > maxBatchTime || ctx.Err() != nil {
		return false
	}
	b.spent += wait
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *sender) afterFailure(ctx context.Context, b *batch, cause string) (isAgain bool) {
	s.state.setCause(cause)
	if s.waits(ctx, b, backoff(b.attempt)) {
		return true
	}
	if ctx.Err() == nil {
		s.startPause(cause, 0)
	}
	return false
}

func (s *sender) afterAnswer(ctx context.Context, b *batch, found *answer) (taken int, isAgain bool) {
	name := "the answer " + found.name()
	if found.status == http.StatusRequestTimeout || found.status >= 500 {
		return 0, s.afterServerError(ctx, b, found, name)
	}
	if !found.isFromMothtrap() {
		wait, _ := retryAfter(found.header, "")
		s.startPause(found.foreign(), wait)
		return 0, false
	}
	// Mothtrap answered, so an outage is over.
	s.state.resume()
	if found.status < 300 || found.status == http.StatusUnprocessableEntity {
		s.state.setCause("")
		if len(found.rejected) > 0 {
			s.log.problem("The server refused " + countEvents(len(found.rejected)) + ". The cause is " +
				cut(found.rejected[0], 100) + ".")
		}
		if s.state.applyRateLimits(found.rateLimits()) {
			s.tellLimit("a rate limit of the server", 0)
		}
		return len(b.items), false
	}
	s.state.setCause(name)
	switch {
	case found.status == http.StatusTooManyRequests:
		return 0, s.afterLimit(ctx, b, found, name)
	case (found.status == http.StatusRequestEntityTooLarge || found.code == "too_many_items") &&
		b.canSplit && len(b.items) > 1:
		half := len(b.items) / 2
		return s.sendBatch(ctx, b.items[:half], false) + s.sendBatch(ctx, b.items[half:], false), false
	case found.isRefusal():
		s.state.refuse(found.name())
		s.log.once(found.refusalLine())
	default:
		detail := ""
		if !found.isJSON {
			detail = " with a body that is not JSON"
		}
		s.log.problem("The server answered " + found.name() + detail + ". The SDK dropped the batch.")
	}
	return 0, false
}

func (s *sender) afterServerError(ctx context.Context, b *batch, found *answer, name string) (isAgain bool) {
	s.state.setCause(name)
	header, hasHeader := retryAfter(found.header, found.code)
	wait := header
	if !hasHeader {
		wait = backoff(b.attempt)
	}
	switch found.status {
	case 408, 500, 502, 503, 504:
		// The option MaxRetryWait is a limit for the header only, not for the backoff.
		if (!hasHeader || header <= s.maxRetryWait) && s.waits(ctx, b, wait) {
			return true
		}
	default:
	}
	if ctx.Err() == nil {
		s.state.applyRateLimits(found.rateLimits())
		s.startPause(name, header)
	}
	return false
}

func (s *sender) afterLimit(ctx context.Context, b *batch, found *answer, name string) (isAgain bool) {
	wait, hasHeader := retryAfter(found.header, found.code)
	if !hasHeader {
		wait = defaultWait
	}
	if !s.state.applyRateLimits(found.rateLimits()) {
		s.state.block(nil, wait)
	}
	canRetry := wait <= s.maxRetryWait && b.attempt <= b.maxRetries && b.spent+wait <= maxBatchTime
	// One line for the retries of a batch, and one line for its loss.
	if !canRetry {
		s.tellLimit(name, len(b.items))
		return false
	}
	if !b.isTold {
		s.tellLimit(name, 0)
		b.isTold = true
	}
	return s.waits(ctx, b, wait)
}

// startPause starts an outage pause and writes one line. The worker drops the waiting events.
func (s *sender) startPause(cause string, header time.Duration) {
	length := max(s.outagePause, header)
	s.state.pause(length, cause)
	if s.state.closing() {
		return
	}
	s.log.write(fmt.Sprintf("The send to %s failed. The cause is %s. The SDK drops all events for %d seconds.",
		s.host, cause, seconds(length)))
}

func (s *sender) tellLimit(cause string, dropped int) {
	length := s.state.blockedFor(itemEvent)
	if length > 0 {
		s.state.setCause(cause)
	}
	if s.state.closing() || (length == 0 && dropped == 0) {
		return
	}
	line := "The server " + s.host + " limits the events. The cause is " + cause + "."
	if dropped > 0 {
		line += " The SDK dropped " + countEvents(dropped) + "."
	}
	if length > 0 {
		line += fmt.Sprintf(" The SDK drops all events for %d seconds.", seconds(length))
	}
	s.log.write(line)
}

func seconds(length time.Duration) int {
	return max(1, int(math.Round(length.Seconds())))
}

// body is the batch request of the protocol.
type body struct {
	SentAt string         `json:"sent_at"`
	SDK    map[string]any `json:"sdk"`
	Items  []Item         `json:"items"`
}

func (s *sender) post(ctx context.Context, items []Item) (*answer, error) {
	data, err := encode(body{SentAt: formatTime(time.Now()), SDK: s.sdk(), Items: items})
	if err != nil {
		return nil, err
	}
	isCompressed := !s.isPlain && len(data) > compressOver
	if isCompressed {
		data = compress(data)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", s.authorization())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Mothtrap-Protocol", protocolVersion)
	request.Header.Set("User-Agent", sdkName+"/"+Version)
	if isCompressed {
		request.Header.Set("Content-Encoding", "gzip")
	}
	response, err := s.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	return readAnswer(response)
}

func compress(data []byte) []byte {
	var out bytes.Buffer
	writer := gzip.NewWriter(&out)
	_, _ = writer.Write(data) // A buffer gives no error.
	_ = writer.Close()
	return out.Bytes()
}

// encode makes JSON with no escape of "<" and "&", so that the size is the size of the text.
func encode(value any) ([]byte, error) {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), nil
}

// readAnswer reads 64 KiB of the body at most. A longer body is not from Mothtrap.
func readAnswer(response *http.Response) (*answer, error) {
	found := &answer{status: response.StatusCode, header: response.Header}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxAnswerBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxAnswerBytes {
		return found, nil
	}
	var parsed struct {
		Items []struct {
			Status string `json:"status"`
			Error  struct {
				Code string `json:"code"`
			} `json:"error"`
		} `json:"items"`
	}
	var refused struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	found.isJSON = json.Valid(data)
	if json.Unmarshal(data, &refused) == nil {
		found.code, found.message = refused.Error.Code, refused.Error.Message
	}
	if json.Unmarshal(data, &parsed) == nil && parsed.Items != nil {
		found.hasItems = true
		for _, item := range parsed.Items {
			if item.Status == "rejected" {
				found.rejected = append(found.rejected, item.Error.Code)
			}
		}
	}
	return found, nil
}

func (a *answer) isRefusal() bool {
	switch a.status {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusMethodNotAllowed:
		return true
	default:
		return false
	}
}

// isFromMothtrap tells an answer of Mothtrap from an answer of a proxy or of another server
// (PROTOCOL.md, section 7). A 2xx has the result of the batch in its body. A 3xx is never from
// Mothtrap. A refusal has an error code: with no code, it can be a proxy that fails for a short
// time.
func (a *answer) isFromMothtrap() bool {
	switch {
	case a.status < 300:
		return a.hasItems
	case a.status < 400:
		return false
	default:
		return !a.isRefusal() || a.code != ""
	}
}

// foreign tells the cause of a pause for an answer that is not from Mothtrap.
func (a *answer) foreign() string {
	if a.status >= 300 && a.status < 400 {
		target := "no address"
		if location := a.header.Get("Location"); location != "" {
			target = hostOf(location)
		}
		return fmt.Sprintf("the answer %d, a redirect to %s. The SDK does not follow a redirect", a.status, target)
	}
	text := fmt.Sprintf("the answer %d, which is not from Mothtrap", a.status)
	if a.status == http.StatusNotFound {
		text += ". The server is older than v0.4.0, or the URL is wrong"
	}
	return text
}

const keyFix = "Set the option Key (MOTHTRAP_KEY) to the server key of the project. " +
	"A server key starts with mts_, or with rbs_ for a key from before the rename."

var refusalFixes = map[string]string{
	"missing_key":           keyFix,
	"malformed_key":         keyFix,
	"invalid_key":           "Copy the current server key from the Keys page of the project.",
	"key_disabled":          "Turn the key on in the Keys page, or use another key.",
	"key_in_query":          "Send the server key in the Authorization header.",
	"server_key_in_browser": "A Go app does not send Origin. Look for a proxy that adds it.",
	"unknown_version":       "The server is older than v0.4.0. Upgrade the server.",
}

func (a *answer) refusalLine() string {
	fix, found := refusalFixes[a.code]
	if !found {
		fix = "Read the answer of the server."
	}
	detail := ""
	if a.message != "" {
		detail = " (" + cut(a.message, 500) + ")"
	}
	return "The server refused the batch with " + a.name() + detail +
		". The SDK sends nothing more for 10 minutes. " + fix
}

// retryAfter reads Retry-After: whole seconds, or an HTTP date. With no error code of Mothtrap,
// the answer is from a proxy or from another server. Then the wait is 1 hour at most.
func retryAfter(header http.Header, code string) (time.Duration, bool) {
	text := header.Get("Retry-After")
	wait, ok := wholeSeconds(text)
	if !ok {
		moment, err := http.ParseTime(strings.TrimSpace(text))
		if err != nil {
			return 0, false
		}
		wait = min(max(0, time.Until(moment)), maxWait)
	}
	if code == "" {
		wait = min(wait, maxForeignWait)
	}
	return wait, true
}

// backoff gives a random time from 0 to 1, 2, 4 and more seconds (full jitter).
func backoff(attempt int) time.Duration {
	most := maxBackoff
	if attempt < 7 {
		most = time.Second << (attempt - 1)
	}
	return rand.N(most) //nolint:gosec // The jitter is not a secret.
}

var urlUser = regexp.MustCompile(`//[^/\s"]*@`)

// networkCause gives the cause of a failed request. The address of a proxy can have a password.
func networkCause(err error) string {
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return "a timeout"
	}
	var wrapped *url.Error
	if errors.As(err, &wrapped) {
		err = wrapped.Err
	}
	return "a network error (" + cut(urlUser.ReplaceAllString(err.Error(), "//"+filtered+"@"), 300) + ")"
}
