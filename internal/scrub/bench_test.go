package scrub

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
)

// usualEvent has 20 frames with source lines and 50 breadcrumbs.
func usualEvent() fields {
	lines := []string{
		"	response, err := s.client.Do(request.WithContext(ctx))",
		"	if err != nil {",
		"		return nil, fmt.Errorf(\"charge the order %d: %w\", order.ID, err)",
		"	}",
		"	defer response.Body.Close()",
		"	token := response.Header.Get(\"X-Request-Id\")",
		"	s.logger.Info(\"charged\", \"order\", order.ID, \"token\", token)",
		"	var result Charge",
		"	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {",
		"	for key, value := range result.Metadata {",
		"		order.Metadata[key] = value",
	}
	frames := make([]any, 20)
	for i := range frames {
		around := func(start int) []any {
			var out []any
			for j := range 5 {
				out = append(out, lines[(start+j)%len(lines)])
			}
			return out
		}
		frames[i] = fields{
			"file": fmt.Sprintf("internal/orders/charge_%d.go", i), "function": "orders.(*Service).Charge", "line": 40 + i,
			"in_app": true, "context": fields{"line": lines[i%len(lines)], "pre": around(i + 1), "post": around(i + 6)},
		}
	}
	crumbs := make([]any, 50)
	for i := range crumbs {
		crumb := fields{"timestamp": "2026-12-28T10:00:00.000000Z", "level": "info"}
		switch i % 3 {
		case 0:
			crumb["type"], crumb["category"] = "http", "http"
			crumb["data"] = fields{
				"method": "GET", "url": fmt.Sprintf("https://api.example.com/v1/orders/%d?page=2&sort=name", i), "status_code": 200,
			}
		case 1:
			crumb["type"], crumb["message"] = "query", "SELECT id, name FROM orders WHERE customer_id = $1 AND state = $2 LIMIT 20"
			crumb["data"] = fields{"duration_ms": 1.25, "connection": "primary"}
		default:
			crumb["type"], crumb["message"] = "default", fmt.Sprintf("The order %d has the state paid", i)
			crumb["data"] = fields{"order_id": i, "customer": "c-17", "state": "paid"}
		}
		crumbs[i] = crumb
	}
	return fields{
		"message": fields{"formatted": "charge the order 42: Post \"https://api.example.com/v1/charges\": EOF"},
		"exceptions": []any{
			fields{"type": "*fmt.wrapError", "message": "charge the order 42: Post \"https://api.example.com/v1/charges\": EOF", "frames": frames},
			fields{"type": "*url.Error", "message": "Post \"https://api.example.com/v1/charges\": EOF"},
		},
		"transaction": "POST /orders/{id}/charge", "breadcrumbs": crumbs,
		"request": fields{
			"method": "POST", "url": "https://shop.example.com/orders/42/charge?page=2", "query": "page=2",
			"headers": fields{
				"Accept": "application/json", "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/143.0.0.0",
				"Content-Type": "application/json", "Authorization": "Bearer abc.def-123456", "Referer": "https://shop.example.com/cart",
			},
			"cookies": fields{"session": "abc"}, "body": `{"order":42,"card":{"number":"4111111111111111","cvc":"123"},"note":"gift"}`,
		},
		"user": fields{"id": "42"}, "tags": fields{"region": "mx"}, "extra": fields{"order_id": 42, "attempt": 2},
		"contexts": fields{
			"runtime": fields{"name": "go", "version": "1.27.5", "goroutines": 12}, "os": fields{"name": "linux", "version": "7.2"},
		},
	}
}

func BenchmarkUsualEvent(b *testing.B) {
	s := New(Options{})
	usual := usualEvent()
	events := make([]fields, 64)
	var processor time.Duration
	b.ReportAllocs()
	for b.Loop() {
		b.StopTimer()
		for i := range events {
			events[i] = clone(usual).(fields)
		}
		start := processorTime()
		b.StartTimer()
		for _, event := range events {
			s.Event(event)
		}
		processor += processorTime() - start
	}
	b.ReportMetric(float64(processor.Nanoseconds())/float64(b.N*len(events)), "cpu-ns/event")
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*len(events)), "ns/event")
}

// largestEvent fills each limit of an event with one text.
func largestEvent(text string) fields {
	const maxText = 8192
	fill := func(size int) []any {
		var texts []any
		for part := strings.Repeat(text, maxText/len(text)); size > 0; size -= maxText {
			texts = append(texts, part)
		}
		return texts
	}
	return fields{
		"extra": fields{"a": fill(1 << 20)},
		"request": fields{
			"url": "https://a.test/?" + strings.Repeat(text, maxText/len(text)), "query": strings.Repeat(text, maxText/len(text)),
			"headers": fields{"A": fill(1 << 17)}, "body": fields{"a": fill(1 << 18)},
		},
	}
}

var largestTexts = append([]string{
	"The user opened the cart. ", `{"password":"a b","a":[1,2]},`, "password='a b' ", "a=b&", "token: abc1 ", "é", "aB", "1 ",
	"https://ana:hunter2@db.test/a?token=b ", "x-api-key: a, ", "SELECT * FROM a WHERE b = 'c' ", "basic YW5hOmh1bnRlcjI= ",
}, hostileParts...)

// The slowest text of the list shows the worst time of an event. The metrics are the time of one event. The
// processor time does not depend on the other programs.
func BenchmarkLargestEvent(b *testing.B) {
	s := New(Options{})
	var worst, processor time.Duration
	var name string
	for b.Loop() {
		for _, text := range largestTexts {
			event := largestEvent(text)
			startProcessor, start := processorTime(), time.Now()
			s.Event(event)
			processor = max(processor, processorTime()-startProcessor)
			if spent := time.Since(start); spent > worst {
				worst, name = spent, text
			}
		}
	}
	b.ReportMetric(float64(worst.Microseconds())/1000, "ms/worst")
	b.ReportMetric(float64(processor.Microseconds())/1000, "cpu-ms/worst")
	b.Logf("%q", name)
}

// The app pays this time one time, for its first event.
func TestTheFirstEventCompilesTheExpressions(t *testing.T) {
	expressions := []func() *regexp.Regexp{
		moreWords, encodedURLStart, encodedHostLogin, userInfo, webToken, bearerToken, basicLogin, passwordHash, knownToken,
		botToken, keyBegin, keyLine, keyBody, webhookStart, slackPath, webhookHost, webhookSecret,
	}
	start := time.Now()
	for _, expression := range expressions {
		expression()
	}
	t.Logf("%d expressions in %s", len(expressions), time.Since(start))
}
