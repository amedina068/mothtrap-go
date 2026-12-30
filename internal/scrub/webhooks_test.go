package scrub

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
)

func TestTheHostOfAWebhookStays(t *testing.T) {
	pairs := []pair{
		{"(https://hook.make.com/abc).", "(https://hook.make.com/[Filtered])."},
		{"https://hook.make.com/ is down", "https://hook.make.com/ is down"},
		{"u=https%3A%2F%2Fapi.telegram.org%2Fbot1%3AAA%2Fgetme&b=1", "u=https%3A%2F%2Fapi.telegram.org%2Fbot[Filtered]%2Fgetme&b=1"},
		{"https://API.telegram.org:443/file/bot1:AA/a.jpg", "https://API.telegram.org:443/file/bot[Filtered]/a.jpg"},
		{"https://hook.make.com/[Filtered]", "https://hook.make.com/[Filtered]"},
		{"https://outlook.office.com/webhook/a@b/c https://hook.make.com/a?b=1", "https://outlook.office.com/webhook/[Filtered] https://hook.make.com/[Filtered]?b=1"},
		{"/services/Tax/Billing/run", "/services/Tax/Billing/run"},
	}
	checkPairs(t, first(filterWebhookPaths), pairs)
	for _, pair := range pairs {
		if !hasWebhookHint(pair.text, marksOf(pair.text)) {
			t.Errorf("the first check does not find %q", pair.text)
		}
	}
}

func TestTheSecretParameterOfAWebhookGoesAway(t *testing.T) {
	const teams = "https://a.b.environment.api.powerplatform.com:443/workflows/1/triggers/manual/paths/invoke" +
		"?api-version=1&sp=%2Frun&sig="
	pairs := []pair{
		{teams + "aB-c_1 failed", teams + "[Filtered] failed"},
		{`https://prod-1.westus.logic.azure.com/x?sv=1.0\u0026sig=aB-c_1`, `https://prod-1.westus.logic.azure.com/x?sv=1.0\u0026sig=[Filtered]`},
		{`{"u":"https:\/\/chat.googleapis.com\/v1\/spaces\/A\/messages?key\u003dK1\u0026token\u003dT1\u003d","b":1}`, `{"u":"https:\/\/chat.googleapis.com\/v1\/spaces\/A\/messages?key\u003d[Filtered]\u0026token\u003d[Filtered]","b":1}`},
		{"u=https%3A%2F%2Fchat.googleapis.com%2Fv1%3Fkey%3DK1%26token%3DT-1%253D&b=1", "u=https%3A%2F%2Fchat.googleapis.com%2Fv1%3Fkey%3D[Filtered]%26token%3D[Filtered]&b=1"},
		{"u=x.logic.azure.us%252Fw%253Fsv%253D1%2526sig%253DaB%25252Bc%2526b%253D1", "u=x.logic.azure.us%252Fw%253Fsv%253D1%2526sig%253D[Filtered]%2526b%253D1"},
		{"https://chat.googleapis.com/v1/spaces/A/messages is down. See https://a.test/?key=name", "https://chat.googleapis.com/v1/spaces/A/messages is down. See https://a.test/?key=name"},
	}
	checkStays(t, first(filterWebhookQueries), pairs)
	for _, pair := range pairs {
		if !hasQueryHint(pair.text, marksOf(pair.text)) {
			t.Errorf("the first check does not find %q", pair.text)
		}
	}
}

// The URL of a Teams workflow has its secret in "sig", and the URL of Google Chat has it in "token". A log line
// or an error text can have the URL in more than one form.
func TestTheSecretOfATeamsOrGoogleChatWebhookNeverStays(t *testing.T) {
	sig := "AbC-dEf" + "_123ghiJKL456mnoPQR789stuVWX0yzABC"
	token := "tOkEnAbC" + "dEf_123-ghiJKL456mnoPQR789stu"
	hasSecret := func(text string) bool { return strings.Contains(text, sig) || strings.Contains(text, token) }
	const workflow = "triggers/manual/paths/invoke?api-version=1&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0"
	for _, address := range []string{
		"https://default0a1b.c2.environment.api.powerplatform.com:443/workflows/0a1b/" + workflow + "&sig=" + sig,
		"https://prod-12.westus.logic.azure.com:443/workflows/0a1b/" + workflow + "&sig=" + sig,
		"https://chat.googleapis.com/v1/spaces/AAAAbCdEfGh/messages?key=" + sig + "&token=" + token + "%3D",
	} {
		for _, form := range []string{
			address, strings.ReplaceAll(address, "&", `\u0026`), strings.ReplaceAll(address, "&", "&amp;"),
			strings.ReplaceAll(address, "/", `\/`), url.QueryEscape(address), url.QueryEscape(url.QueryEscape(address)),
		} {
			for _, s := range []*Scrubber{New(Options{}), scrubberOf(serverMode, Options{})} {
				for _, text := range []string{
					"POST " + form + " failed (400), stop", `{"url":"` + form + `"}`,
					fmt.Sprintf(`Get "%s": dial tcp`, form), "https://proxy.test/?u=" + form,
				} {
					if clean := message(s, text); hasSecret(clean) {
						t.Error(clean)
					}
				}
			}
			for _, place := range []string{"url", "request.query", "request.data"} {
				if clean := through(New(Options{}), place, form, nil).(string); hasSecret(clean) {
					t.Errorf("%s: %s", place, clean)
				}
			}
		}
		event := map[string]any{
			"request":     map[string]any{"url": address},
			"breadcrumbs": []any{map[string]any{"data": map[string]any{"url": address}}},
			"extra":       map[string]any{"hook": address},
		}
		New(Options{}).Event(event)
		if out := asJSON(event); hasSecret(out) {
			t.Error(out)
		}
	}
}
