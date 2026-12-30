package mothtrap

import (
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

var (
	errURL = errors.New("mothtrap: the URL is not valid. Set MOTHTRAP_URL to the base URL of the server, " +
		"for example https://errors.example.com")
	errURLUser = errors.New("mothtrap: the URL has user info. " +
		"Remove the user name and the password from MOTHTRAP_URL")
	errURLScheme = errors.New("mothtrap: the URL must start with https://. The SDK accepts http:// only for an " +
		"internal host: localhost, a name with no dot, *.test, *.internal, *.local, *.localhost, " +
		"or a loopback or private IP address")
)

// checkURL makes sure that the SDK can send the key to the URL (PROTOCOL.md, section 2, "The
// scheme"). The error never has the URL, because a URL can have a password.
func checkURL(raw string) error {
	parsed, err := url.Parse(raw)
	switch {
	case err != nil || parsed.Scheme == "" || parsed.Hostname() == "":
		return errURL
	case parsed.User != nil:
		return errURLUser
	case parsed.RawQuery != "" || parsed.Fragment != "":
		return errURL
	case parsed.Scheme == "https":
		return nil
	case parsed.Scheme == "http" && isInternalHost(parsed.Hostname(), strings.HasPrefix(parsed.Host, "[")):
		return nil
	default:
		return errURLScheme
	}
}

var (
	numberLabel = regexp.MustCompile(`^(0x[0-9a-f]*|[0-9]+)$`)
	hostName    = regexp.MustCompile(`^[a-z0-9_-]+(\.[a-z0-9_-]+)*$`)
	internalV4  = []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
	}
	uniqueLocalV6 = netip.MustParsePrefix("fc00::/7")
)

// isInternalHost tells if http:// is safe for the host. It reads only the text of the host, and it
// does no DNS lookup. A link-local address is not internal, because the metadata services of the
// clouds use it.
func isInternalHost(host string, isV6 bool) bool {
	host = strings.ToLower(host)
	if isV6 {
		address, err := netip.ParseAddr(host)
		if err != nil || address.Zone() != "" {
			return false
		}
		if address.Is4In6() {
			return isInternalV4(address.Unmap())
		}
		return address == netip.IPv6Loopback() || uniqueLocalV6.Contains(address)
	}
	name, isAbsolute := strings.CutSuffix(host, ".")
	labels := strings.Split(name, ".")
	last := labels[len(labels)-1]
	// Some HTTP clients read 0x7f000001, 2130706433 and 127.1 as IPv4 addresses. So a host with a
	// number as its last label must be an address with four decimal numbers.
	if numberLabel.MatchString(last) {
		address, err := netip.ParseAddr(name)
		return !isAbsolute && err == nil && address.Is4() && isInternalV4(address)
	}
	if !hostName.MatchString(name) {
		return false
	}
	if len(labels) == 1 {
		// "ai." is a public top-level domain, so a single label with a dot is not internal.
		return name == "localhost" || !isAbsolute
	}
	return slices.Contains([]string{"localhost", "test", "internal", "local"}, last)
}

func isInternalV4(address netip.Addr) bool {
	return slices.ContainsFunc(internalV4, func(prefix netip.Prefix) bool { return prefix.Contains(address) })
}

// hostOf gives the host of a URL for a log line, with no user info and no control characters.
func hostOf(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Hostname() == "" {
		if strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, "//") {
			return "the same host"
		}
		return "an unknown host"
	}
	host := strings.Map(func(letter rune) rune {
		if unicode.IsPrint(letter) {
			return letter
		}
		return -1
	}, parsed.Hostname())
	return cut(host, 255)
}

// safeURL removes the user info, the query and the fragment of a URL.
func safeURL(raw string) string {
	if raw == "" {
		return ""
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return filtered
	}
	parsed.User, parsed.RawQuery, parsed.Fragment = nil, "", ""
	return parsed.String()
}
