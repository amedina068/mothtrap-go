package scrub

import (
	"strings"
	"testing"
)

func TestTheValueOfAKeyInAText(t *testing.T) {
	checkPairs(t, server, []pair{
		// A quoted key.
		{`body {"password":"hunter2","a":1}`, `body {"password":"[Filtered]","a":1}`},
		{`body {"password": 12345678, "a":1}`, `body {"password": "[Filtered]", "a":1}`},
		{`body {"tokens":["a1","b2"],"a":1}`, `body {"tokens":"[Filtered]","a":1}`},
		{"{'Client Secret': 'x y'}", "{'Client Secret': '[Filtered]'}"},
		{"['password' => 'hunter2', 'a' => 'b']", "['password' => '[Filtered]', 'a' => 'b']"},
		{`{:password=>"hunter2", :a=>"b"}`, `{:password=>"[Filtered]", :a=>"b"}`},
		{"SET `password` = 'hunter2' WHERE", "SET `password` = '[Filtered]' WHERE"},
		// The value has no end, because the SDK cut the text.
		{`body {"a":1,"password":"hunt`, `body {"a":1,"password":"[Filtered]`},
		// A key with no quotes and a quoted value.
		{"{ password: 'hunter2', a: 'b' }", "{ password: '[Filtered]', a: 'b' }"},
		{`token: { value: "abc" } end`, "token: [Filtered] end"},
		// key=value.
		{"password = hunter2", "password = [Filtered]"},
		{"password := hunter2", "password := [Filtered]"},
		{"2fa_token=abc", "2fa_token=[Filtered]"},
		{"DB_PASS=hunter2 php run", "DB_PASS=[Filtered] php run"},
		{"user=ana,password=a,b!c, next", "user=ana,password=[Filtered], next"},
		{"a=1,password=x,user=ana", "a=1,password=[Filtered],user=ana"},
		{"url=https://a.test/?token=abc&page=2", "url=https://a.test/?token=[Filtered]&page=2"},
		{"(password=x).", "(password=[Filtered])."},
		{"user%5Bpassword%5D=x", "user%5Bpassword%5D=[Filtered]"},
		{"authorization=Basic YW5hOmh1bnRlcjI= end", "authorization=[Filtered] end"},
		{"Key (user_id, token)=(5, abc) exists", "Key (user_id, token)=([Filtered]) exists"},
		{"a=1&password=ab#c d", "a=1&password=[Filtered] d"},
		{"Unexpected token: '}' at 5", "Unexpected token: '}' at 5"},
		// key: value, only for a strong word and a value that is not a word.
		{"password: hunter2 bad", "password: [Filtered] bad"},
		{"Access key: abc12345", "Access key: [Filtered]"},
		{"token: abcdef0123456789", "token: [Filtered]"},
		{"Unexpected token: name42", "Unexpected token: name42"},
		// XML and the options of a command.
		{"<a><password>hunter2</password></a>", "<a><password>[Filtered]</password></a>"},
		{"run --password hunter2 --user ana", "run --password [Filtered] --user ana"},
		{"run '--password' 'a b' x", "run '--password' '[Filtered]' x"},
		{"run --password='a b' x", "run --password='[Filtered]' x"},
		{"The --token option is required", "The --token option is required"},
	})
}

// The value of a key that has no secret can have a key that has one.
func TestASecretInTheValueOfAUsualKey(t *testing.T) {
	checkPairs(t, server, []pair{
		{"message='Unauthorized', url='https://x.test/?api_key=Xa1&password=Yb2'", "message='Unauthorized', url='https://x.test/?api_key=[Filtered]&password=[Filtered]'"},
		{`{"url":"https://x.test/?token=Xa1&b=2"}`, `{"url":"https://x.test/?token=[Filtered]&b=2"}`},
		{"{'url': 'https://x.test/?token=Xa1&b=2'}", "{'url': 'https://x.test/?token=[Filtered]&b=2'}"},
		{"url=https://x.test/?token=Xa1&b=2", "url=https://x.test/?token=[Filtered]&b=2"},
		{`call(url="https://x.test/?a=1&password=Yb2")`, `call(url="https://x.test/?a=1&password=[Filtered]")`},
		{"URL('https://x.test/?token=Xa1&b=2')", "URL('https://x.test/?token=[Filtered]&b=2')"},
		{`{"url":"https:\/\/x.test\/?token=Xa1&b=2"}`, `{"url":"https:\/\/x.test\/?token=[Filtered]&b=2"}`},
		{`{"a":"{\"url\":\"https:\\/\\/x.test\\/?token=Xa1&b=2\"}"}`, `{"a":"{\"url\":\"https:\\/\\/x.test\\/?token=[Filtered]&b=2\"}"}`},
		{`data="password=x"`, `data="password=[Filtered]"`},
		{`a="b="c=password=x"`, `a="b="c=password=[Filtered]"`},
	})
}

// The quote after an empty value can be the end of the value around it.
func TestAnEmptyValueDoesNotHideTheNextSecret(t *testing.T) {
	checkPairs(t, server, []pair{
		{`GET failed url="https://h.test/reset?token=" password="hunter2"`, `GET failed url="https://h.test/reset?token=" password="[Filtered]"`},
		{`{"url":"https://h.test/?token=","password":"hunter2"}`, `{"url":"https://h.test/?token=","password":"[Filtered]"}`},
		{"call(url='https://h.test/?token=', secret='SECRET99')", "call(url='https://h.test/?token=', secret='[Filtered]')"},
		{`got "{\"url\":\"https://h.test/?token=\",\"password\":\"hunter2\"}" now`, `got "{\"url\":\"https://h.test/?token=\",\"password\":\"[Filtered]\"}" now`},
		{`a "password=" and secret="x"`, `a "password=" and secret="[Filtered]"`},
		{"don't use password='a b' or secret='c'", "don't use password='[Filtered]' or secret='[Filtered]'"},
		{`error "login password="hunter2" failed"`, `error "login password="[Filtered]" failed"`},
	})
}

func TestAValueWithAnEscapedQuoteAndAnotherEnd(t *testing.T) {
	checkPairs(t, server, []pair{
		{`Login failed: password=\"hunter2"`, `Login failed: password=\"[Filtered]"`},
		{`Order 512 failed, the API got "{\"user\":\"ana\",\"password\":\"hunt"`, `Order 512 failed, the API got "{\"user\":\"ana\",\"password\":\"[Filtered]"`},
	})
	const text = `log=login password=\"hunter2`
	event := map[string]any{"request": map[string]any{
		"url": "https://h.test/?" + text, "query": text, "body": text,
		"headers": map[string]any{"Content-Type": "application/x-www-form-urlencoded"},
	}}
	New(Options{}).Event(event)
	if out := asJSON(event); strings.Contains(out, "hunter2") {
		t.Error(out)
	}
}

func TestAHeaderInAText(t *testing.T) {
	checkPairs(t, server, []pair{
		{"Authorization: Basic c2VjcmV0", "Authorization: Basic [Filtered]"},
		{"Authorization: abc123 sent", "Authorization: [Filtered] sent"},
		{"Authorization: Digest username=\"ana\", response=\"66ff\"\nHost: a.test", "Authorization: Digest [Filtered]\nHost: a.test"},
		{"Cookie: a=b; c=d\nHost: a.test", "Cookie: [Filtered]\nHost: a.test"},
		{"Set-Cookie: id=1; Path=/", "Set-Cookie: [Filtered]"},
		{"X-Api-Key: 12345", "X-Api-Key: [Filtered]"},
		{"Authorization: missing", "Authorization: missing"},
		{"Cookie: blocked by the browser", "Cookie: blocked by the browser"},
		// net/http prints a header as a map.
	})
	checkPairs(t, sdk, []pair{
		{"map[Accept:[a/b] Authorization:[abc123]]", "map[Accept:[a/b] Authorization:[[Filtered]]]"},
		{"map[Cookie:[a=b; c=d] Host:[a.test]]", "map[Cookie:[[Filtered]] Host:[a.test]]"},
	})
}

func TestAValueThatTellsNothingStays(t *testing.T) {
	checkPairs(t, server, same(
		"where token=? and password=:password",
		"where token = $1 and secret=%s",
		"token=null session=undefined secret=None",
		`{"token":null,"authenticated":false}`,
		"max_tokens=4096 prompt_tokens=5",
		"max_tokens: 4096",
		"http://my-secret:8200/v1 is down",
		"if (password == other) return",
	))
}

func TestAJSONTextWithAValueThatIsNotJSON(t *testing.T) {
	checkPairs(t, server, []pair{
		{`{"password": 'correct horse X'}`, `{"password": "[Filtered]"}`},
		{`{"password": 'a, b} c', "n": 1}`, `{"password": "[Filtered]", "n": 1}`},
		{`{"password": correct horse X, "n": 1}`, `{"password": "[Filtered]", "n": 1}`},
		{`{"Authorization": Basic dXNlcjpwYXNz}`, `{"Authorization": "[Filtered]"}`},
		{`{"token": null, "n": 1}`, `{"token": null, "n": 1}`},
		{"{'grant_type': 'authorization_code', 'code': 'X'}", "{'grant_type': 'authorization_code', 'code': '[Filtered]'}"},
		{"password='it's x' now", "password='[Filtered]' now"},
		{"['key': 'X']", "['key': 'X']"},
		{"['token': 'X']", "['token': '[Filtered]']"},
		{`["a"] don\"t use password="x y"`, `["a"] don\"t use password="[Filtered]"`},
		{`"token": user[password]=X`, `"token": "[Filtered]"`},
		{`"token": a {"pin":"X"}`, `"token": "[Filtered]"}`},
		{`"token": \"\ "user[pin]":"X"`, `"token": "[Filtered]"`},
		{`"token": pin=" X"(a`, `"token": "[Filtered]"`},
		{`{"n":1} "code": "X"`, `{"n":1} "code": "X"`},
		{`{"n":1} "pin": "X"`, `{"n":1} "pin": "[Filtered]"`},
		{`{"token": \"{"a":"X"}\"}`, `{"token": "[Filtered]"}`},
		{"{\"country\":{\"code\":\"MX\"}}\n{\"country\":{\"code\":\"US\"}}", "{\"country\":{\"code\":\"MX\"}}\n{\"country\":{\"code\":\"US\"}}"},
	})
}

func TestAMarkBeforeAKeyDoesNotHideIt(t *testing.T) {
	checkPairs(t, server, []pair{
		{"$pin = '4821'", "$pin = '[Filtered]'"},
		{"$otp='X'", "$otp='[Filtered]'"},
		{"$code = 'X'", "$code = 'X'"},
		{"“pin=X”", "“pin=[Filtered]"},
		{"%token=X", "%token=[Filtered]"},
		{"-pin=4821", "-pin=[Filtered]"},
	})
}

func TestAPasswordWithMarksIsNotAPlaceholder(t *testing.T) {
	checkPairs(t, server, []pair{
		{`password=Pa55\!rest`, "password=[Filtered]"},
		{"password=:s3cretPass", "password=[Filtered]"},
		{"password=$123456789012", "password=[Filtered]"},
		{"pin=$4821", "pin=[Filtered]"},
		{"password={Hunter22}", "password=[Filtered]"},
		{"password=:password", "password=:password"},
		{"password=:new_password", "password=:new_password"},
		{"password=$1 and token=$12", "password=$1 and token=$12"},
		{"password={password}", "password={password}"},
		{"password=%s", "password=%s"},
	})
}

// A shell writes a quote in a string as '\” or as '"'"'.
func TestAQuoteOfAShell(t *testing.T) {
	checkPairs(t, sdk, []pair{
		{`run --password 'ab'\''cd1 x' --user ana`, `run --password '[Filtered]' --user ana`},
		{`run --password 'ab'"'"'cd1 x' --user ana`, `run --password '[Filtered]' --user ana`},
	})
}

func line(text string) string {
	frame := map[string]any{"context": map[string]any{"line": text, "pre": []any{text}, "post": []any{text}}}
	event := map[string]any{"exceptions": []any{map[string]any{"frames": []any{frame}}}}
	New(Options{}).Event(event)
	context := frame["context"].(map[string]any)
	if context["pre"].([]any)[0] != context["line"] || context["post"].([]any)[0] != context["line"] {
		return "the lines are not equal: " + asJSON(context)
	}
	return context["line"].(string)
}

// In source code, the value of a key is most times code, so only a text in quotes goes away.
func TestASourceLine(t *testing.T) {
	checkPairs(t, line, same(
		`token := r.Header.Get("Authorization")`,
		`password, err := readPassword(os.Stdin)`,
		`if token == "" {`,
		`func login(user, password string) error {`,
		`	Password: os.Getenv("DB_PASSWORD"),`,
		`return errors.New("token is not valid")`,
		`	Token string `+"`json:\"token\"`",
		`cookie, err := r.Cookie("session")`,
		`case "password":`,
		`log.Printf("token=%s", token)`,
		`key := strings.ToLower(name)`,
		`for key, value := range session {`,
		`secret = config.Secret`,
		`	APIKey: apiKey,`,
	))
	secret := long[:20]
	checkPairs(t, line, []pair{
		{`password := "` + secret + `"`, `password := "[Filtered]"`},
		{`	Password: "` + secret + `",`, `	Password: "[Filtered]",`},
		{`const apiKey = "` + secret + `"`, `const apiKey = "[Filtered]"`},
		{"token := `" + secret + "`", "token := `[Filtered]`"},
		{`db.Open("postgres://app:` + secret + `@db/app")`, `db.Open("postgres://app:[Filtered]@db/app")`},
		{`req.Header.Set("Authorization", "Bearer ` + secret + `")`, `req.Header.Set("Authorization", "Bearer [Filtered]")`},
		{`client := New("gh` + `p_` + long[:36] + `")`, `client := New("[Filtered]")`},
		{`get("https://a.test/?token=` + secret + `&a=1")`, `get("https://a.test/?token=[Filtered]&a=1")`},
		{`send("ana@example.com")`, `send("[Filtered]")`},
		{`{"password": "` + secret + `"}`, `{"password": "[Filtered]"}`},
	})
}
