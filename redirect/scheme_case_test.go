package redirect

import (
	"net/http"
	"net/url"
	"testing"
)

// url.Parse lower-cases a scheme, but a caller can build a url.URL by hand. A
// scheme compare that is case-sensitive then misses the downgrade rule: a
// previous hop written "HTTPS" is still https (RFC 3986 section 3.1: schemes are
// case-insensitive).
func TestCheckRedirectDowngradeIgnoresSchemeCase(t *testing.T) {
	for _, prev := range []string{"https", "HTTPS", "Https"} {
		for _, next := range []string{"http", "HTTP"} {
			via := []*http.Request{{URL: &url.URL{Scheme: prev, Host: "idp.example"}}}
			req := &http.Request{URL: &url.URL{Scheme: next, Host: "127.0.0.1:8080"}}
			if err := CheckRedirect(req, via); err == nil {
				t.Errorf("a hop from %s to %s loopback was accepted", prev, next)
			}
		}
	}
}

// An https target in any letter case is not a downgrade from https.
func TestCheckRedirectHTTPSToHTTPSIgnoresSchemeCase(t *testing.T) {
	via := []*http.Request{{URL: &url.URL{Scheme: "HTTPS", Host: "idp.example"}}}
	req := &http.Request{URL: &url.URL{Scheme: "https", Host: "keys.example"}}
	if err := CheckRedirect(req, via); err != nil {
		t.Errorf("an https to https hop was refused: %v", err)
	}
}
