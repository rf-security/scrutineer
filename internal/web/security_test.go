package web

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

const testHost = "127.0.0.1:8080"

func TestSecurityHeadersRejectsBadHost(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := (&Server{}).securityHeaders(inner)

	r := httptest.NewRequest("GET", "/", nil)
	r.Host = "evil.example:8080"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Errorf("bad host: got %d, want 403", w.Code)
	}
}

func TestSecurityHeadersAllowsLocalhost(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := (&Server{}).securityHeaders(inner)

	for _, host := range []string{
		"127.0.0.1:8080", "localhost:8080", "[::1]:8080",
		"127.0.0.1", "localhost", "[::1]",
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Host = host
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Errorf("host %q: got %d, want 200", host, w.Code)
		}
	}
}

// allowed_hosts entries match the port-stripped Host exactly, whatever its
// case or IPv6 notation, and leave every other non-loopback Host refused.
func TestSecurityHeadersAllowedHosts(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := (&Server{AllowedHosts: []string{"scrutineer.internal", "10.0.0.5", "fd00:0:0::5"}}).securityHeaders(inner)

	for host, want := range map[string]int{
		"scrutineer.internal":              http.StatusOK,
		"Scrutineer.Internal:443":          http.StatusOK,
		"10.0.0.5:8080":                    http.StatusOK,
		"[fd00::5]:8080":                   http.StatusOK,
		"127.0.0.1:8080":                   http.StatusOK,
		"evil.example":                     http.StatusForbidden,
		"scrutineer.internal.evil.example": http.StatusForbidden,
		"internal":                         http.StatusForbidden,
		"10.0.0.6:8080":                    http.StatusForbidden,
		"[fd00::6]:8080":                   http.StatusForbidden,
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Host = host
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("host %q: got %d, want %d", host, w.Code, want)
		}
	}
}

func TestSecurityHeadersRejectsCrossSiteAndSameSitePost(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := (&Server{}).securityHeaders(inner)

	for _, site := range []string{"cross-site", "same-site"} {
		r := httptest.NewRequest("POST", "/repositories", nil)
		r.Host = testHost
		r.Header.Set("Sec-Fetch-Site", site)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s POST: got %d, want 403", site, w.Code)
		}
	}
}

// TestSecurityHeadersChecksOriginWithoutSecFetchSite pins the Origin check a
// browser POST to a plain-HTTP allowed_hosts name goes through.
func TestSecurityHeadersChecksOriginWithoutSecFetchSite(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := (&Server{AllowedHosts: []string{"10.0.0.5"}}).securityHeaders(inner)

	for origin, want := range map[string]int{
		"":                      http.StatusOK,
		"http://10.0.0.5:8080":  http.StatusOK,
		"http://10.0.0.5:3000":  http.StatusForbidden,
		"http://evil.example":   http.StatusForbidden,
		"null":                  http.StatusForbidden,
		"http://10.0.0.5:8080%": http.StatusForbidden,
	} {
		r := httptest.NewRequest("POST", "/repositories", nil)
		r.Host = "10.0.0.5:8080"
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("Origin %q: got %d, want %d", origin, w.Code, want)
		}
	}
}

// AllowRemote skips only the Host allow-list: any Host is served, while the
// same-site/cross-site rejection and the Origin check still guard POSTs. A
// plain-HTTP remote UI sends no Sec-Fetch-Site, so its POSTs (forms and JSON
// fetches alike) pass on an Origin that matches the request Host.
func TestSecurityHeadersAllowRemoteSkipsOnlyHostCheck(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := (&Server{AllowRemote: true}).securityHeaders(inner)

	cases := []struct {
		name, method, host, fetchSite, origin string
		want                                  int
	}{
		{"GET by IP", http.MethodGet, "203.0.113.7:8080", "", "", http.StatusOK},
		{"GET by any name", http.MethodGet, "scrutineer.example", "", "", http.StatusOK},
		{"plain-HTTP same-origin POST", http.MethodPost, "203.0.113.7:8080", "", "http://203.0.113.7:8080", http.StatusOK},
		{"HTTPS same-origin POST", http.MethodPost, "scrutineer.example", "same-origin", "https://scrutineer.example", http.StatusOK},
		{"bearer client POST", http.MethodPost, "203.0.113.7:8080", "", "", http.StatusOK},
		{"cross-origin POST", http.MethodPost, "203.0.113.7:8080", "", "http://evil.example", http.StatusForbidden},
		{"other-port POST", http.MethodPost, "203.0.113.7:8080", "", "http://203.0.113.7:3000", http.StatusForbidden},
		{"cross-site POST", http.MethodPost, "scrutineer.example", "cross-site", "https://evil.example", http.StatusForbidden},
		{"same-site POST", http.MethodPost, "scrutineer.example", "same-site", "https://sibling.example", http.StatusForbidden},
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, "/repositories", nil)
		r.Host = c.host
		if c.fetchSite != "" {
			r.Header.Set("Sec-Fetch-Site", c.fetchSite)
		}
		if c.origin != "" {
			r.Header.Set("Origin", c.origin)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%s: got %d, want %d", c.name, w.Code, c.want)
		}
	}
}

func TestSecurityHeadersAllowsSameOriginPost(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := (&Server{}).securityHeaders(inner)

	r := httptest.NewRequest("POST", "/repositories", nil)
	r.Host = testHost
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Errorf("same-origin POST: got %d, want 200", w.Code)
	}
}
