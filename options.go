package mothtrap

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"regexp"
	"strings"
	"time"
)

// RequestBodyPolicy tells which request bodies go into an event.
type RequestBodyPolicy string

// The policies for a request body. The SDK sends only JSON and forms, and never a file.
const (
	// RequestBodyNever sends no body. It is the default.
	RequestBodyNever RequestBodyPolicy = "never"
	// RequestBodySmall sends a body of 10 KiB or less.
	RequestBodySmall RequestBodyPolicy = "small"
	// RequestBodyAlways sends a body of 64 KiB or less.
	RequestBodyAlways RequestBodyPolicy = "always"
)

// Options are the options of [Init]. The zero value of each option means its default value. In an
// option with a number, a negative number turns the part off, for example MaxRetries: -1.
//
// The options hide the key in each text form of fmt, encoding/json and log/slog.
type Options struct {
	// URL is the base URL of the Mothtrap server. The default is MOTHTRAP_URL.
	URL string
	// Key is the server key of the project. The default is MOTHTRAP_KEY.
	Key string
	// Disabled turns off all sends. MOTHTRAP_ENABLED=false does the same.
	Disabled bool
	// Environment is the environment of the events. The default is MOTHTRAP_ENVIRONMENT, else
	// "production".
	Environment string
	// Release is the release of the events. The default is MOTHTRAP_RELEASE, else the commit in
	// the build information, else the commit of .git/HEAD.
	Release string
	// Dist is the build of the release.
	Dist string
	// ServerName is the server name in the events. The default is the host name.
	ServerName string
	// Tags are tags for all events.
	Tags map[string]string
	// Debug logs the cause for each event that does not go out. MOTHTRAP_DEBUG=true does the same.
	Debug bool
	// Logger gets the log lines of the SDK. The default writes to the standard error.
	Logger func(line string)

	// MinLevel is the lowest level that goes out.
	MinLevel Level
	// IgnoreErrors has errors that the SDK does not send. The SDK compares with errors.Is.
	IgnoreErrors []error
	// IgnoreErrorTypes has names of error types, for example "NotFoundError" or
	// "example.com/shop/orders.NotFoundError".
	IgnoreErrorTypes []string
	// IgnoreMessages has parts of messages.
	IgnoreMessages []string
	// IgnoreMessagePatterns has patterns for messages.
	IgnoreMessagePatterns []*regexp.Regexp
	// IgnoreTransactions has names of transactions, for example "GET /health". A "*" matches each
	// text.
	IgnoreTransactions []string
	// SampleRate is the share of the events that go out, more than 0 and at most 1. The default
	// is 1. To send nothing, use Disabled.
	SampleRate float64
	// BeforeSend can change an event. It runs after the scrubber. Return nil to drop the event.
	// If it panics, the SDK drops the event.
	BeforeSend func(event Event, hint *Hint) Event
	// BeforeBreadcrumb can change a breadcrumb. Return nil to drop it. If it panics, the SDK drops
	// the breadcrumb.
	BeforeBreadcrumb func(breadcrumb *Breadcrumb, hint *Hint) *Breadcrumb
	// MaxBreadcrumbs is the number of breadcrumbs that an event keeps. The default is 50, and the
	// maximum is 100.
	MaxBreadcrumbs int

	// SendUserEmail adds the email of the user that HandlerOptions.User finds.
	SendUserEmail bool
	// SendUserName adds the username and the name of the user that HandlerOptions.User finds.
	SendUserName bool
	// DisableUserIP removes the address of the client from the events.
	DisableUserIP bool
	// SendErrorFields sends all the exported fields of an error. By default, the SDK sends only
	// known fields such as Code and StatusCode.
	SendErrorFields bool
	// RequestBody tells which request bodies go into an event. The default is RequestBodyNever.
	RequestBody RequestBodyPolicy
	// RequestHeaders has the names of more request headers to send.
	RequestHeaders []string
	// DisableScrub sends the events with no filter for secrets.
	DisableScrub bool
	// ScrubFields has more key names to filter.
	ScrubFields []string
	// ScrubAllow has exact key names that the scrubber keeps.
	ScrubAllow []string

	// AttachStacktrace adds the call stack to a message.
	AttachStacktrace bool
	// ContextLines is the number of source lines before and after the line of a frame. The default
	// and the maximum are 5.
	ContextLines int
	// InAppInclude has prefixes of packages or of paths. Their frames are in your app.
	InAppInclude []string
	// InAppExclude has prefixes of packages or of paths. Their frames are not in your app.
	InAppExclude []string
	// ProjectRoot is the folder that the frame paths start from. The default is the folder of the
	// Go module.
	ProjectRoot string

	// ShutdownTimeout is the longest wait of Close and of Recover. The default is 2 seconds.
	ShutdownTimeout time.Duration
	// Timeout is the time limit of one request. The default is 5 seconds, and the maximum is 10.
	Timeout time.Duration
	// MaxRetries is the number of retries of one batch. The default is 3.
	MaxRetries int
	// MaxRetryWait is the longest Retry-After before a retry. The default is 10 seconds. For a
	// longer time, the SDK drops the batch.
	MaxRetryWait time.Duration
	// OutagePause is the length of the outage pause. The default is 60 seconds, and the minimum
	// is 1.
	OutagePause time.Duration
	// MaxQueueSize is the number of events that the queue keeps. The default is 500.
	MaxQueueSize int
	// MaxQueueBytes is the number of bytes of JSON that the queue keeps. The default is 10 MiB.
	MaxQueueBytes int
	// DisableCompression sends each body with no gzip.
	DisableCompression bool
	// Transport replaces the HTTP transport, for example with a MemoryTransport in a test.
	Transport Transport
}

// safeOptions has the fields of Options and none of its methods.
type safeOptions Options

func (o Options) safe() safeOptions {
	if o.Key != "" {
		o.Key = filtered
	}
	o.URL = safeURL(o.URL)
	return safeOptions(o)
}

// Format implements [fmt.Formatter]. It hides the key for each verb.
func (o Options) Format(state fmt.State, verb rune) {
	switch {
	case verb == 'v' && state.Flag('#'):
		fmt.Fprint(state, o.GoString())
	case verb == 'v' && state.Flag('+'):
		fmt.Fprintf(state, "%+v", o.safe())
	default:
		fmt.Fprint(state, o.String())
	}
}

// String gives the options with the key hidden.
func (o Options) String() string {
	return fmt.Sprintf("mothtrap.Options{URL:%q, Key:%q, Environment:%q, Release:%q}",
		safeURL(o.URL), o.safe().Key, o.Environment, o.Release)
}

// GoString gives the options with the key hidden.
func (o Options) GoString() string {
	return strings.Replace(fmt.Sprintf("%#v", o.safe()), "safeOptions", "Options", 1)
}

// MarshalJSON gives the main options with the key hidden.
func (o Options) MarshalJSON() ([]byte, error) {
	return json.Marshal(o.summary())
}

// LogValue gives the main options with the key hidden.
func (o Options) LogValue() slog.Value {
	return slog.AnyValue(o.summary())
}

func (o Options) summary() map[string]any {
	return map[string]any{
		"url": safeURL(o.URL), "key": o.safe().Key, "disabled": o.Disabled,
		"environment": o.Environment, "release": o.Release, "server_name": o.ServerName,
	}
}

const (
	defaultQueueSize  = 500
	defaultQueueBytes = 10 << 20
	maxBreadcrumbs    = 100
	maxContextLines   = 5
	maxRequestTime    = 10 * time.Second
)

var keyForm = regexp.MustCompile(`^(?:mt|rb)s_[0-9a-f]{32}$`)

var (
	errNoURL = errors.New("mothtrap: the SDK has no URL or no key, so it sends nothing. " +
		"Set MOTHTRAP_URL and MOTHTRAP_KEY")
	errUnsafeKey = errors.New("mothtrap: the key has a space, a control character or a non-ASCII character. " +
		"Copy the server key again and set MOTHTRAP_KEY")
	errBrowserKey = errors.New("mothtrap: the key is a browser key. " +
		"Set MOTHTRAP_KEY to the server key of the project. It starts with mts_")
	errKeyForm = errors.New("mothtrap: the key does not have the form mts_ plus 32 hex characters. " +
		"Copy the server key again and set MOTHTRAP_KEY")
)

// resolve reads the environment, sets the default values and makes sure that the options are
// valid. It returns the key apart, so that no copy of the options has it.
func resolve(o Options) (Options, string, error) {
	o.Disabled = o.Disabled || !envSwitch("MOTHTRAP_ENABLED", true)
	o.Debug = o.Debug || envSwitch("MOTHTRAP_DEBUG", false)
	o.URL = firstText(o.URL, os.Getenv("MOTHTRAP_URL"))
	key := firstText(o.Key, os.Getenv("MOTHTRAP_KEY"))
	o.Key = ""
	o.Environment = firstText(o.Environment, os.Getenv("MOTHTRAP_ENVIRONMENT"), "production")
	if o.ServerName == "" {
		o.ServerName, _ = os.Hostname()
	}
	if o.Disabled {
		return o, "", nil
	}

	if o.SampleRate == 0 {
		o.SampleRate = 1
	}
	if math.IsNaN(o.SampleRate) || o.SampleRate < 0 || o.SampleRate > 1 {
		return o, "", errors.New("mothtrap: the option SampleRate must be more than 0 and at most 1")
	}
	if o.MinLevel != "" {
		level := normalizeLevel(o.MinLevel, "")
		if level == "" {
			return o, "", errors.New("mothtrap: the option MinLevel is not valid. " +
				"Use debug, info, warning, error, critical or fatal")
		}
		o.MinLevel = level
	}
	switch o.RequestBody {
	case "":
		o.RequestBody = RequestBodyNever
	case RequestBodyNever, RequestBodySmall, RequestBodyAlways:
	default:
		return o, "", errors.New("mothtrap: the option RequestBody must be never, small or always")
	}
	if err := checkPatterns(&o); err != nil {
		return o, "", err
	}
	o.MaxBreadcrumbs = min(orDefault(o.MaxBreadcrumbs, 50), maxBreadcrumbs)
	o.ContextLines = min(orDefault(o.ContextLines, maxContextLines), maxContextLines)
	o.MaxRetries = orDefault(o.MaxRetries, 3)
	o.MaxRetryWait = orDefault(o.MaxRetryWait, 10*time.Second)
	o.ShutdownTimeout = orDefault(o.ShutdownTimeout, 2*time.Second)
	o.MaxQueueSize = max(1, orDefault(o.MaxQueueSize, defaultQueueSize))
	o.MaxQueueBytes = max(1, orDefault(o.MaxQueueBytes, defaultQueueBytes))
	o.OutagePause = max(time.Second, orDefault(o.OutagePause, time.Minute))
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Second
	}
	o.Timeout = min(o.Timeout, maxRequestTime)

	if o.Transport != nil {
		return o, "", nil
	}
	if o.URL == "" || key == "" {
		return o, "", errNoURL
	}
	if err := checkURL(o.URL); err != nil {
		return o, "", err
	}
	return o, key, checkKey(key)
}

func checkKey(key string) error {
	for index := range len(key) {
		if key[index] <= ' ' || key[index] > '~' {
			return errUnsafeKey
		}
	}
	if strings.HasPrefix(key, "mtp_") || strings.HasPrefix(key, "rbp_") {
		return errBrowserKey
	}
	if !keyForm.MatchString(key) {
		return errKeyForm
	}
	return nil
}

func checkPatterns(o *Options) error {
	for name, values := range map[string][]string{
		"IgnoreErrorTypes": o.IgnoreErrorTypes, "IgnoreMessages": o.IgnoreMessages,
		"IgnoreTransactions": o.IgnoreTransactions,
	} {
		for _, value := range values {
			if strings.TrimSpace(value) == "" {
				return fmt.Errorf("mothtrap: the option %s has an empty text. It matches each event", name)
			}
		}
	}
	for _, pattern := range o.IgnoreMessagePatterns {
		if pattern == nil {
			return errors.New("mothtrap: the option IgnoreMessagePatterns has a nil pattern")
		}
	}
	return nil
}

// orDefault gives the default for zero, and zero for a negative number.
func orDefault[T int | time.Duration](value, fallback T) T {
	if value == 0 {
		return fallback
	}
	return max(value, 0)
}

func firstText(values ...string) string {
	for _, value := range values {
		if text := strings.TrimSpace(value); text != "" {
			return text
		}
	}
	return ""
}

func envSwitch(name string, fallback bool) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "":
		return fallback
	case "0", "false", "no", "off":
		return false
	default:
		return true
	}
}
