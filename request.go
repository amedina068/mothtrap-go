package mothtrap

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
)

const (
	smallBody = 10 << 10
	largeBody = 64 << 10
	maxHeader = 1024
)

// allowedHeaders are the request headers that go out by default.
var allowedHeaders = []string{
	"Accept", "Accept-Language", "Content-Type", "Content-Length", "Host", "Origin", "Referer",
	"User-Agent", "X-Request-Id",
}

var traceParent = regexp.MustCompile(`^[0-9a-f]{2}-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$`)

// requestInfo has the data of one request. The SDK copies it at the start of the request, because
// a goroutine can capture an error while the handler changes the request.
type requestInfo struct {
	method, url, query string
	headers            http.Header
	contentType        string
	length             int64
	ip                 string
	trace              map[string]any
	body               *bodyCopy

	// transaction and user read the request at the time of the capture.
	transaction func() string
	user        func() User
}

// newRequestInfo copies the request. The headers of the app come from the option RequestHeaders.
func newRequestInfo(request *http.Request, more []string) *requestInfo {
	info := &requestInfo{
		method: requestMethod(request.Method), headers: http.Header{},
		contentType: strings.ToLower(request.Header.Get("Content-Type")), length: request.ContentLength,
	}
	scheme := "http"
	if request.TLS != nil {
		scheme = "https"
	}
	if request.URL != nil {
		info.url = scheme + "://" + request.Host + request.URL.EscapedPath()
		info.query = request.URL.RawQuery
	}
	for _, name := range slices.Concat(allowedHeaders, more) {
		name = http.CanonicalHeaderKey(strings.TrimSpace(name))
		values := request.Header.Values(name)
		if name == "Host" {
			values = []string{request.Host}
		}
		if text := strings.Join(values, ", "); text != "" {
			info.headers[name] = []string{cutForScrub(text, maxHeader)}
		}
	}
	parent := strings.ToLower(strings.TrimSpace(request.Header.Get("Traceparent")))
	if match := traceParent.FindStringSubmatch(parent); match != nil {
		info.trace = map[string]any{"trace_id": match[1], "parent_span_id": match[2]}
	}
	return info
}

func requestMethod(method string) string {
	out := strings.Map(func(letter rune) rune {
		if letter >= 'A' && letter <= 'Z' {
			return letter
		}
		return -1
	}, strings.ToUpper(method))
	if out == "" {
		return http.MethodGet
	}
	return out[:min(len(out), 16)]
}

// clientAddress reads an address such as "192.0.2.1:1234". A Unix socket gives another text.
func clientAddress(text string) string {
	if host, _, err := net.SplitHostPort(text); err == nil {
		text = host
	}
	address, err := netip.ParseAddr(strings.TrimSpace(text))
	if err != nil {
		return ""
	}
	return address.Unmap().WithZone("").String()
}

// wire gives the request the form of the protocol.
func (r *requestInfo) wire(policy RequestBodyPolicy, calls *appCalls) map[string]any {
	out := map[string]any{"method": r.method, "url": cutForScrub(r.url, maxURL)}
	if query := queryData(r.query); len(query) > 0 {
		out["query"] = query
	}
	if len(r.headers) > 0 {
		headers := make(map[string]any, len(r.headers))
		for name, values := range r.headers {
			headers[name] = values[0]
		}
		out["headers"] = headers
	}
	body, omitted := r.readBody(policy, calls)
	if body != nil {
		out["body"] = body
	}
	if omitted != "" {
		out["body_omitted"] = omitted
	}
	return out
}

// queryData reads a query string. A name with more than one value keeps a list.
func queryData(query string) map[string]any {
	if query == "" {
		return nil
	}
	// An error is only about some of the pairs. The other pairs are in the values.
	values, _ := url.ParseQuery(query)
	out := make(map[string]any, min(len(values), maxKeys))
	for name, list := range values {
		if len(out) >= maxKeys {
			break
		}
		items := make([]any, 0, min(len(list), maxKeys))
		for _, value := range list[:min(len(list), maxKeys)] {
			items = append(items, cutForScrub(value, maxString))
		}
		name = cutForScrub(name, maxName)
		if len(items) == 1 {
			out[name] = items[0]
		} else {
			out[name] = items
		}
	}
	return out
}

func bodyLimit(policy RequestBodyPolicy) int {
	switch policy {
	case RequestBodySmall:
		return smallBody
	case RequestBodyAlways:
		return largeBody
	case RequestBodyNever:
	}
	return 0
}

// readBody applies the policy. It gives the body, or the reason of a missing body.
func (r *requestInfo) readBody(policy RequestBodyPolicy, calls *appCalls) (body any, omitted string) {
	limit := bodyLimit(policy)
	if limit == 0 {
		return nil, "policy"
	}
	isJSON := strings.Contains(r.contentType, "json")
	isForm := strings.Contains(r.contentType, "application/x-www-form-urlencoded")
	switch {
	case strings.Contains(r.contentType, "multipart/form-data") || (!isJSON && !isForm && r.length != 0):
		return nil, "binary"
	case r.length > int64(limit):
		return nil, "too_large"
	case !isJSON && !isForm:
		return nil, ""
	case r.body == nil:
		return nil, "not_read"
	}
	data, isWhole := r.body.read()
	switch {
	case len(data) > limit:
		return nil, "too_large"
	case !isWhole:
		// The handler did not read the body to its end, and the SDK never reads it itself.
		return nil, "not_read"
	case len(bytes.TrimSpace(data)) == 0:
		return nil, ""
	case isForm:
		return queryData(string(data)), ""
	}
	var decoded any
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&decoded); err != nil {
		return string(data), ""
	}
	switch decoded.(type) {
	case map[string]any, []any:
		return serialize(decoded, maxDepth, calls), ""
	default:
		return string(data), ""
	}
}

// bodyCopy keeps the first part of a request body while the handler reads it.
type bodyCopy struct {
	io.ReadCloser

	limit  int
	length int64

	mutex sync.Mutex
	data  []byte
	total int64
	isEnd bool
}

func (b *bodyCopy) Read(buffer []byte) (int, error) {
	count, err := b.ReadCloser.Read(buffer)
	b.mutex.Lock()
	defer b.mutex.Unlock()
	// One more byte than the limit tells that the body is too large.
	if room := b.limit + 1 - len(b.data); room > 0 && count > 0 {
		b.data = append(b.data, buffer[:min(count, room)]...)
	}
	b.total += int64(count)
	if err == io.EOF { //nolint:errorlint // The contract of io.Reader is the value itself.
		b.isEnd = true
	}
	return count, err
}

func (b *bodyCopy) read() (data []byte, isWhole bool) {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	// A JSON decoder can stop after the last byte of the value, before the end of the reader.
	return slices.Clone(b.data), b.isEnd || (b.length > 0 && b.total >= b.length)
}
