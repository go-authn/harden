package redirect

import (
	"net/http"
	"net/url"
	"testing"
)

func hop(prev, next *url.URL) error {
	return CheckRedirect(&http.Request{URL: next}, []*http.Request{{URL: prev}})
}

// A URL whose string form reads back as another scheme or host is refused: the
// rule judges the fields a transport dials, and the two readings must agree.
func TestCheckRedirectRefusesURLThatDoesNotRoundTrip(t *testing.T) {
	prev := &url.URL{Scheme: "http", Host: "127.0.0.1:1"}
	for name, next := range map[string]*url.URL{
		"opaque":        {Scheme: "http", Host: "idp.example", Opaque: "//127.0.0.1:9/x"},
		"opaque only":   {Scheme: "http", Opaque: "//127.0.0.1:9/x"},
		"host with a /": {Scheme: "http", Host: "idp.example/@127.0.0.1"},
	} {
		if err := hop(prev, next); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Plain well-formed URLs are still judged on their fields.
func TestCheckRedirectFieldsStillFollowed(t *testing.T) {
	for _, c := range []struct {
		prev, next *url.URL
		ok         bool
	}{
		{&url.URL{Scheme: "http", Host: "127.0.0.1:1"}, &url.URL{Scheme: "http", Host: "[::1]:2", Path: "/x", RawQuery: "a=b"}, true},
		{&url.URL{Scheme: "https", Host: "a.example"}, &url.URL{Scheme: "https", Host: "b.example:8443", Path: "/k"}, true},
		{&url.URL{Scheme: "http", Host: "127.0.0.1:1"}, &url.URL{Scheme: "http", Host: "b.example"}, false},
		{&url.URL{Scheme: "https", Host: "a.example"}, &url.URL{Scheme: "http", Host: "127.0.0.1:2"}, false},
	} {
		if err := hop(c.prev, c.next); (err == nil) != c.ok {
			t.Errorf("%v -> %v: err=%v, want ok=%v", c.prev, c.next, err, c.ok)
		}
	}
}

// FuzzCheckRedirectDowngrade: whatever the two URLs are, a hop whose previous
// scheme is https (any letter case) and whose target is not https is refused,
// and a hop CheckRedirect accepts has a string form that reads back as the same
// host.
func FuzzCheckRedirectDowngrade(f *testing.F) {
	f.Add("https", "idp.example", "http", "127.0.0.1:8080", "")
	f.Add("HTTPS", "idp.example", "HTTP", "[::1]", "")
	f.Add("https", "a.example", "https", "b.example", "")
	f.Add("http", "127.0.0.1", "http", "idp.example", "//127.0.0.1:9/x")
	f.Fuzz(func(t *testing.T, ps, ph, ns, nh, opaque string) {
		prev := &url.URL{Scheme: ps, Host: ph}
		next := &url.URL{Scheme: ns, Host: nh, Opaque: opaque}
		err := hop(prev, next)
		if err != nil {
			return
		}
		if equalFoldASCII(ps, "https") && !equalFoldASCII(ns, "https") {
			t.Fatalf("a downgrade %q -> %q was accepted", ps, ns)
		}
		back, perr := url.Parse(next.String())
		if perr != nil || back.Host != next.Host || next.Opaque != "" {
			t.Fatalf("accepted %q whose string form does not read back", next.String())
		}
	})
}

func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}
