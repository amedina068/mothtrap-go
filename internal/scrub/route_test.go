package scrub

import (
	"reflect"
	"testing"
)

func TestTheTemplateGivesTheNamesOfThePath(t *testing.T) {
	input := rulesOf(serverMode).ofInput()
	for _, test := range []struct {
		transaction, path string
		expected          []pathPart
	}{
		{"GET /reset/{token}", "/reset/a", []pathPart{anyPart, anyPart, secretPart}},
		// The app is in the folder "/shop" of the host.
		{"/reset/{token?}/", "/shop/reset/a/", []pathPart{anyPart, anyPart, anyPart, secretPart, anyPart}},
		{"GET /s/{session}", "/s/88", []pathPart{anyPart, anyPart, anyPart}},
		{"GET /s/{key}/{token}", "/s/a1/88", []pathPart{anyPart, anyPart, secretPart, secretPart}},
		{"GET /f/<str:hash>", "/f/a", []pathPart{anyPart, anyPart, usualPart}},
		{`GET /f/:slug/:id(\d+)`, "/f/a/1", []pathPart{anyPart, anyPart, usualPart, anyPart}},
		// The form of net/http.
		{"GET /reset/{token...}", "/reset/a", []pathPart{anyPart, anyPart, secretPart}},
		{"GET /reset/{token}", "/other/a", nil},
		{"GET /reset/{token}", "/a", nil},
		{"GET /reset/a", "/reset/a", nil},
		{`App\Jobs\Send`, "/reset/a", nil},
		{"App/Jobs/{a}", "/Jobs/a", nil},
	} {
		actual := pathParts(test.transaction, test.path, func(name, before, value string) bool {
			return isSecretPart(name, before, value, input.rule(name, before))
		})
		if len(actual) != len(test.expected) || (len(actual) > 0 && !reflect.DeepEqual(actual, test.expected)) {
			t.Errorf("%s with %s: expected %v, actual %v", test.transaction, test.path, test.expected, actual)
		}
	}
}

// "{key}" can be the name of a setting, but not after "api", and not when the app has the word.
func TestAParameterOfARouteObeysTheWordsOfTheApp(t *testing.T) {
	words := Options{Fields: []string{"key", "session"}}
	for _, test := range []struct {
		options              Options
		route, url, expected string
	}{
		{Options{}, "/s/{key}", "https://a.test/s/site_name", "https://a.test/s/site_name"},
		{words, "/s/{key}", "https://a.test/s/site_name", "https://a.test/s/[Filtered]"},
		{words, "/s/{session}", "https://a.test/s/88", "https://a.test/s/[Filtered]"},
		{Options{}, "/api/{key}", "https://a.test/api/4821", "https://a.test/api/[Filtered]"},
	} {
		if actual := through(New(test.options), "url", test.url, &test.route); actual != test.expected {
			t.Errorf("%s: expected %s, actual %s", test.route, test.expected, actual)
		}
	}
}
