// Package redirect holds the one rule go-authn clients apply before a token, a
// key set or a signed assertion crosses a link: the URL is https, or it names
// this machine by an IP literal.
//
// It is the rule go-authn/oidc wrote first (jwks.go) and rp, awscred, saml and
// wireguard each copied; the copies differed in small ways, and this is the
// strictest of them.
package redirect

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

// MaxRedirects is how many redirects [CheckRedirect] lets a request follow.
const MaxRedirects = 10

// CheckRedirect is an [http.Client] CheckRedirect policy: it stops after
// [MaxRedirects] redirects and refuses one whose target is not https and not
// loopback, so an https endpoint cannot hand a token to somebody on the way by
// redirecting to cleartext http.
//
// It also refuses a hop from https to http even when the target is loopback:
// the request leaves a protected channel for a cleartext one, and a loopback
// address is only this machine's own when the client's machine is the one that
// dials it (a proxy, or a name the caller resolved, may not be).
//
// A client that already has its own policy calls CheckRedirect first and its
// own after.
func CheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= MaxRedirects {
		return fmt.Errorf("redirect: stopped after %d redirects", MaxRedirects)
	}
	if req == nil || req.URL == nil {
		return errors.New("redirect: a redirect with no URL")
	}
	if err := roundTrips(req.URL); err != nil {
		return err
	}
	if err := allowed(strings.ToLower(req.URL.Scheme), req.URL.Hostname()); err != nil {
		return fmt.Errorf("a redirect leaves https: %w", err)
	}
	if n := len(via); n > 0 && via[n-1] != nil && via[n-1].URL != nil &&
		strings.EqualFold(via[n-1].URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
		return fmt.Errorf("redirect: a redirect from https to %s://%s downgrades the connection", req.URL.Scheme, req.URL.Hostname())
	}
	return nil
}

// HTTPSOrLoopback returns nil when rawURL is an https URL with a host, or an
// http URL whose host is [Loopback]. Anything else is an error: cleartext http
// to another host, another scheme, no host, or a string that is not a URL.
//
// The error names the scheme and host only: a URL may carry a password or a
// token in its query, and an error is logged.
func HTTPSOrLoopback(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return errors.New("redirect: not a URL")
	}
	return allowed(u.Scheme, u.Hostname())
}

// allowed is the rule on the fields: scheme is lower case, host has no port.
func allowed(scheme, host string) error {
	switch {
	case host == "":
		return fmt.Errorf("redirect: %q URL without a host", scheme)
	case scheme == "https":
		return nil
	case scheme == "http" && Loopback(host):
		return nil
	}
	return fmt.Errorf("redirect: %s://%s is neither https nor loopback", scheme, host)
}

// roundTrips refuses a URL whose string form does not read back as the same
// scheme and host: the rule is applied to the fields a transport dials, and a
// value that String and Parse disagree on has no single meaning to judge.
func roundTrips(u *url.URL) error {
	if u.Opaque != "" {
		return errors.New("redirect: a redirect URL with an opaque part")
	}
	back, err := url.Parse(u.String())
	if err != nil {
		return errors.New("redirect: a redirect URL that does not read back")
	}
	if !strings.EqualFold(back.Scheme, u.Scheme) || back.Host != u.Host || back.Opaque != "" {
		return errors.New("redirect: a redirect URL whose string form differs from its fields")
	}
	return nil
}

// Loopback reports whether host, as [url.URL.Hostname] returns it (no port, no
// brackets), is an IP literal that is loopback: 127.0.0.0/8, ::1, or an
// IPv4-mapped loopback such as ::ffff:127.0.0.1 (a zone is refused).
//
// A name is never loopback here, "localhost" and names under ".localhost"
// included. RFC 6761 section 6.3 item 2 only says an application MAY
// recognize localhost names as special or MAY pass them to name resolution
// APIs; it sets no condition. The refusal is a stricter choice, made on RFC
// 8252 section 8.3: it asks for the IP literal and calls the name "localhost"
// NOT RECOMMENDED, because a name read from the network can resolve anywhere.
//
// It never matches a string prefix: 127.evil.example is somebody's DNS name.
// A form no resolver reads as an address, 0x7f.1 or 127.1 or a decimal
// integer, is not an IP literal here and is refused.
func Loopback(host string) bool {
	a, err := netip.ParseAddr(host)
	return err == nil && a.Zone() == "" && a.Unmap().IsLoopback()
}
