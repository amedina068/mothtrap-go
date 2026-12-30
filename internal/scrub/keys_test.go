package scrub

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestTheFormsOfAKey(t *testing.T) {
	for _, test := range []struct{ actual, expected string }{
		{normalKey("X-Api Key"), "x_api_key"},
		{exactKey("Auth-Provider_id"), "authproviderid"},
		{splitKey("userOTPCode", true), "user_otp_code"},
		{splitKey("CVCs", true), "cv_cs"},
		{splitKey("CVCs", false), "cvcs"},
		{splitKey("sha256Key", true), "sha256_key"},
		{joinShort("user_sID"), "user_sid"},
		{joinShort("someId"), "someId"},
	} {
		if test.actual != test.expected {
			t.Errorf("expected %q, actual %q", test.expected, test.actual)
		}
	}
}

func TestAUsualWordGoesAwayAndTheOtherPartsStay(t *testing.T) {
	checkPairs(t, func(key string) string { return withoutUsualWords(key, true) }, []pair{
		{"author_id", "__id"},
		{"authority", "_"},
		{"authorssn", "_ssn"},
		{"authorspin", "_pin"},
		{"authorizacion", "authorizacion"},
		{"author_ization", "author_ization"},
		{"token_count", "_"},
		{"token_count_x", "token_count_x"},
		{"user[tokens_limit]", "user[_]"},
		{"authenticity", "_ity"},
		{"authenticated", "authenticated"},
		{"possession_token", "__token"},
		{"assessid", "_id"},
		{"canvassessid", "canvassessid"},
		{"secretarias", "_"},
		{"secretary_name", "__name"},
		{"secretaryname", "secretaryname"},
	})
	// The form with no split does not show the end of a word.
	checkPairs(t, func(key string) string { return withoutUsualWords(key, false) }, []pair{
		{"secretaryname", "_name"}, {"riskassessid", "risk_id"},
	})
}

func TestACommonWordIsNotLikeASecret(t *testing.T) {
	for _, test := range []struct {
		key, parent string
		expected    secret
	}{
		{"code", "", common}, {"user[code]", "", common}, {"code", "errors", no}, {"password", "errors", yes},
		{"status_code", "", no},
	} {
		if actual := defaultRule(test.key, test.parent); actual != test.expected {
			t.Errorf("%s in %q: expected %d, actual %d", test.key, test.parent, test.expected, actual)
		}
	}
}

// The first check of a key is fast. It must not hide a key from the rules.
func TestEachWordOfTheRulesIsASecret(t *testing.T) {
	words := `password passwd pwd passphrase passcode contrase secret token auth credential cookie session sessid
		csrf xsrf jwt bearer signature dsn cvv ssn api_key access_key private_key encryption_key license_key
		access_code security_code verification_code recovery_code otpcode creditcard card_number cc_number pass_word`
	for _, word := range strings.Fields(words) {
		for _, key := range []string{word, strings.ToUpper(word)} {
			if defaultRule(key, "") == no {
				t.Error(key)
			}
		}
	}
}

func TestTheKeyWordsOfTheSDKs(t *testing.T) {
	input := rulesOf(serverMode).ofInput()
	for _, key := range []string{
		"x_signature", "jwt", "Bearer-Token", "PHPSESSID", "SENTRY_DSN",
		// The words of a full part.
		"sig", "otp_code", "user.pin", "user[sid]", "X-Sig",
		// The full key, or its last part.
		"code", "Key", "user[code]", "redis.key", "params[key]",
	} {
		if !input.isSecretPair(key, "x") {
			t.Errorf("%s is a secret", key)
		}
	}
	for _, key := range []string{
		"design", "footprint", "spinner", "inside", "signal", "opinion", "status_code", "exit_code", "postcode",
		"keyboard", "monkey", "code.function", "key_count",
	} {
		if input.isSecretPair(key, "x") {
			t.Errorf("%s is not a secret", key)
		}
	}
}

// kept returns the names of the keys whose value stays.
func kept(names []string) []string {
	extra := map[string]any{}
	for _, name := range names {
		extra[name] = "x"
	}
	extra = through(New(Options{}), "extra", extra, nil).(map[string]any)
	return slices.DeleteFunc(slices.Clone(names), func(name string) bool { return extra[name] != "x" })
}

func TestTheKeyTablesOfTheSDKs(t *testing.T) {
	var keys, short map[string][]string
	readJSON(t, "keys.json", &keys)
	readJSON(t, "short-words.json", &short)
	for _, names := range [][]string{keys["filtered"], short["filtered"]} {
		if len(names) == 0 {
			t.Fatal("the table has no names")
		}
		if found := kept(names); len(found) > 0 {
			t.Errorf("secrets stay: %q", found)
		}
	}
	for name, names := range map[string][]string{
		"sent": keys["sent"], "user_stays": keys["user_stays"], "short words": short["stays"],
		// The app decides to send the fields of the user.
		"user_name_option": keys["user_name_option"], "user_email_option": keys["user_email_option"],
		"user_ip_option": keys["user_ip_option"], "user_contact_filtered": keys["user_contact_filtered"],
	} {
		if len(names) == 0 {
			t.Fatalf("%s has no names", name)
		}
		if found := kept(names); !reflect.DeepEqual(found, names) {
			t.Errorf("%s: only %q stays", name, found)
		}
	}
}

func TestALongKeyIsNotReadManyTimes(t *testing.T) {
	const size = 1 << 18
	for _, unit := range []string{
		"authors",
		"authoring",
		"author",
		"authentic",
		"tokens_count",
		"session",
		"secretar",
		"possession",
		"assessid",
		"password",
		"pass_code",
		"sIDx",
		"aB",
		"dssn",
		"key.",
		"[code]",
	} {
		key := strings.Repeat(unit, size/len(unit))
		start := time.Now()
		defaultRule(key, "")
		// A rule that reads the key again for each unit needs minutes.
		if spent := time.Since(start); spent > 20*time.Second {
			t.Errorf("%s: %s", unit, spent)
		}
	}
}
