package mothtrap

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestTheOptionsHideTheKey(t *testing.T) {
	options := Options{URL: "https://user:hunter2@errors.example.com/?token=hunter2", Key: testKey, Environment: "staging"}
	nested := struct{ Options *Options }{&options}
	var logged strings.Builder
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("start", "options", options, "nested", nested)
	slog.New(slog.NewTextHandler(&logged, nil)).Info("start", "options", options, "pointer", &options)
	encoded, err := json.Marshal([]any{options, &options, nested})
	if err != nil {
		t.Fatal(err)
	}
	texts := map[string]string{
		"String": options.String(), "GoString": options.GoString(), "JSON": string(encoded), "slog": logged.String(),
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		texts[verb] = fmt.Sprintf(verb, options) + fmt.Sprintf(verb, &options) + fmt.Sprintf(verb, nested)
	}
	for name, text := range texts {
		if strings.Contains(text, testKey[4:]) || strings.Contains(text, "hunter2") {
			t.Errorf("%s has a secret: %s", name, text)
		}
		if name != "%x" && !strings.Contains(text, "staging") {
			t.Errorf("%s has no environment: %s", name, text)
		}
	}
	if options.Key != testKey {
		t.Error("a print changed the options")
	}
}

func TestTheClientDoesNotShowTheKey(t *testing.T) {
	log := &lines{}
	launch(t, Options{URL: "http://localhost:1", Key: testKey, Logger: log.add, Debug: true, MaxRetries: -1})
	c := current.Load()
	c.log.write("a line with " + testKey)
	c.log.write("the key of another project: rbp_ABCDEF0123456789")
	CaptureMessage(background, "x", LevelInfo)
	Flush(5 * time.Second)
	for _, text := range []string{
		log.text(), fmt.Sprintf("%+v %#v", c, c), fmt.Sprintf("%+v %#v", *c.http, c.http), fmt.Sprintf("%+v", c.options),
	} {
		if strings.Contains(text, testKey[4:]) || strings.Contains(text, "ABCDEF0123456789") {
			t.Errorf("the text has the key: %s", text)
		}
	}
	if log.count(filtered) != 2 {
		t.Errorf("the log is %q", log.text())
	}
}

func TestAWrongConfiguration(t *testing.T) {
	const address = "https://errors.example.com"
	cases := map[string]struct {
		options Options
		want    string
	}{
		"no URL":          {Options{Key: testKey}, "Set MOTHTRAP_URL and MOTHTRAP_KEY"},
		"no key":          {Options{URL: address}, "Set MOTHTRAP_URL and MOTHTRAP_KEY"},
		"bad URL":         {Options{URL: "errors.example.com", Key: testKey}, "the URL is not valid"},
		"URL with a user": {Options{URL: "https://ana:hunter2@errors.example.com", Key: testKey}, "the URL has user info"},
		"public http":     {Options{URL: "http://errors.example.com", Key: testKey}, "must start with https://"},
		"key with a line": {Options{URL: address, Key: testKey + "\nX-Other: 1"}, "the key has a space"},
		"browser key":     {Options{URL: address, Key: "mtp_0123456789abcdef0123456789abcdef"}, "a browser key"},
		"short key":       {Options{URL: address, Key: "mts_0123456789"}, "does not have the form"},
		"sample rate":     {Options{URL: address, Key: testKey, SampleRate: 1.5}, "SampleRate"},
		"no number":       {Options{URL: address, Key: testKey, SampleRate: math.NaN()}, "SampleRate"},
		"level":           {Options{URL: address, Key: testKey, MinLevel: "loud"}, "MinLevel"},
		"body policy":     {Options{URL: address, Key: testKey, RequestBody: "some"}, "RequestBody"},
		"empty message":   {Options{URL: address, Key: testKey, IgnoreMessages: []string{" "}}, "IgnoreMessages"},
		"nil pattern":     {Options{URL: address, Key: testKey, IgnoreMessagePatterns: []*regexp.Regexp{nil}}, "nil pattern"},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			for _, variable := range []string{"URL", "KEY", "ENABLED"} {
				t.Setenv("MOTHTRAP_"+variable, "")
			}
			err := Init(test.options)
			if err == nil || !strings.Contains(err.Error(), test.want) || !strings.HasPrefix(err.Error(), "mothtrap: ") {
				t.Fatalf("got the error %v", err)
			}
			for _, secret := range []string{"0123456789", "hunter2"} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("the error has a secret: %v", err)
				}
			}
			if active() != nil || CaptureError(background, io.EOF) != "" {
				t.Error("the SDK is on")
			}
		})
	}
}

func TestTheDefaultValues(t *testing.T) {
	for _, name := range []string{"ENVIRONMENT", "ENABLED", "DEBUG"} {
		t.Setenv("MOTHTRAP_"+name, "")
	}
	t.Setenv("MOTHTRAP_URL", " https://errors.example.com/ ")
	t.Setenv("MOTHTRAP_KEY", testKey)
	got, key, err := resolve(Options{})
	if err != nil {
		t.Fatal(err)
	}
	host, _ := os.Hostname()
	want := Options{
		URL: "https://errors.example.com/", Environment: "production", ServerName: host, SampleRate: 1,
		MaxBreadcrumbs: 50, RequestBody: RequestBodyNever, ContextLines: 5, ShutdownTimeout: 2 * time.Second,
		Timeout: 5 * time.Second, MaxRetries: 3, MaxRetryWait: 10 * time.Second, OutagePause: time.Minute,
		MaxQueueSize: 500, MaxQueueBytes: 10 << 20,
	}
	if got.GoString() != want.GoString() || key != testKey {
		t.Errorf("got  %#v\nwant %#v", got, want)
	}

	got, _, err = resolve(Options{
		MaxBreadcrumbs: 500, ContextLines: 50, Timeout: time.Hour, MaxRetries: -1, MaxRetryWait: -1, ShutdownTimeout: -1,
		OutagePause: time.Millisecond, MaxQueueSize: -5, MinLevel: "WARN",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.MaxBreadcrumbs != 100 || got.ContextLines != 5 || got.Timeout != 10*time.Second || got.MaxRetries != 0 ||
		got.MaxRetryWait != 0 || got.ShutdownTimeout != 0 || got.OutagePause != time.Second || got.MaxQueueSize != 1 ||
		got.MinLevel != LevelWarning {
		t.Errorf("got %#v", got)
	}
}

func TestTheEnvironmentVariables(t *testing.T) {
	t.Setenv("MOTHTRAP_ENVIRONMENT", "staging")
	t.Setenv("MOTHTRAP_RELEASE", "v7")
	t.Setenv("MOTHTRAP_DEBUG", "true")
	t.Setenv("RUSTYBAR_URL", "https://old.example.com")
	t.Setenv("MOTHTRAP_URL", "")
	memory := &MemoryTransport{}
	if err := Init(Options{Transport: memory, Logger: func(string) {}}); err != nil {
		t.Fatal(err)
	}
	defer Close()
	if options := current.Load().options; !options.Debug || options.URL != "" {
		t.Errorf("got %#v", options)
	}
	CaptureMessage(background, "x", LevelInfo)
	expect(t, onlyEvent(t, memory), map[string]any{"environment": "staging", "release": "v7"})
	for value, want := range map[string]bool{"": true, "1": true, "yes": true, "0": false, "False": false, "no": false, "off": false} {
		t.Setenv("MOTHTRAP_ENABLED", value)
		if got := envSwitch("MOTHTRAP_ENABLED", true); got != want {
			t.Errorf("%q gives %v", value, got)
		}
	}
}

func TestInternalHosts(t *testing.T) {
	hosts := map[string]bool{
		"localhost": true, "mothtrap": true, "mothtrap:8080": true, "errors.test": true, "errors.internal": true,
		"errors.local": true, "app.localhost": true, "127.0.0.1": true, "127.9.9.9:80": true, "10.1.2.3": true,
		"172.16.0.1": true, "172.31.255.255": true, "192.168.1.1": true, "[::1]:8080": true, "[fd00::1]": true,
		"[::ffff:10.0.0.1]": true, "localhost.": true, "errors.internal.": true, "LOCALHOST": true,
		"errors.example.com": false, "172.32.0.1": false, "8.8.8.8": false, "169.254.169.254": false,
		"[fe80::1]": false, "[2001:db8::1]": false, "[::ffff:8.8.8.8]": false, "2130706433": false, "0x7f000001": false,
		"127.1": false, "10.0.0.1.": false, "ai.": false, "010.0.0.1": false, "test.example": false, "a..local": false,
		"notlocal": true, "x.notlocal": false,
	}
	for host, want := range hosts {
		err := checkURL("http://" + host)
		if (err == nil) != want {
			t.Errorf("%s gives the error %v", host, err)
		}
		if want && err != nil && !errors.Is(err, errURLScheme) {
			t.Errorf("%s gives the error %v", host, err)
		}
	}
	for _, bad := range []string{"", "https://", "ftp://localhost", "//localhost", "https://a.example/?key=1", "http://[::1", "https://a b/"} {
		if checkURL(bad) == nil {
			t.Errorf("%q gives no error", bad)
		}
	}
	if err := checkURL("https://errors.example.com/base"); err != nil {
		t.Error(err)
	}
}

func TestHostOf(t *testing.T) {
	for given, want := range map[string]string{
		"https://ana:hunter2@errors.example.com:8443/x": "errors.example.com", "/login": "the same host",
		"//other.example/x": "other.example", "::": "an unknown host", "": "an unknown host", "https://[::1]:1/": "::1",
	} {
		if got := hostOf(given); got != want {
			t.Errorf("%q gives %q, want %q", given, got, want)
		}
	}
}

const testCommit = "0123456789abcdef0123456789abcdef01234567"

func TestRelease(t *testing.T) {
	t.Setenv("MOTHTRAP_RELEASE", "")
	write := func(t *testing.T, files map[string]string) string {
		t.Helper()
		root := t.TempDir()
		for name, text := range files {
			path := filepath.Join(root, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return root
	}
	cases := map[string]struct {
		files map[string]string
		root  string
		want  string
	}{
		"branch":     {map[string]string{".git/HEAD": "ref: refs/heads/main\n", ".git/refs/heads/main": testCommit + "\n"}, "", testCommit},
		"detached":   {map[string]string{".git/HEAD": testCommit}, "", testCommit},
		"packed":     {map[string]string{".git/HEAD": "ref: refs/heads/main", ".git/packed-refs": "# pack\n" + testCommit + " refs/heads/main\n"}, "", testCommit},
		"no git":     {nil, "", ""},
		"other path": {map[string]string{".git/HEAD": "ref: ../../secret", "secret": testCommit}, "", ""},
		"worktree": {map[string]string{
			"tree/.git": "gitdir: ../repo/.git/worktrees/tree", "repo/.git/worktrees/tree/HEAD": "ref: refs/heads/new",
			"repo/.git/worktrees/tree/commondir": "../..", "repo/.git/refs/heads/new": testCommit,
		}, "tree", testCommit},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			if got := gitCommit(filepath.Join(write(t, test.files), test.root)); got != test.want {
				t.Errorf("got %q, want %q", got, test.want)
			}
		})
	}

	root := write(t, map[string]string{".git/HEAD": testCommit})
	stamped := &buildInfo{revision: strings.Repeat("a", 40)}
	if got := findRelease("", stamped, root); got != "aaaaaaa" {
		t.Errorf("the build information gives %q", got)
	}
	if got := findRelease("", &buildInfo{}, root); got != testCommit[:7] {
		t.Errorf("the files of git give %q", got)
	}
	t.Setenv("MOTHTRAP_RELEASE", "v2")
	if got := findRelease("", stamped, root); got != "v2" {
		t.Errorf("the environment gives %q", got)
	}
	if got := findRelease(" v1 ", stamped, root); got != "v1" {
		t.Errorf("the option gives %q", got)
	}
}
