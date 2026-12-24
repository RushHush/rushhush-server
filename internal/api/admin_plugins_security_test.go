package api

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestResolvePluginDownloadURLSecurity(t *testing.T) {
	httpsIndex, _ := url.Parse("https://rushhush.github.io/rushhush-plugins/index.json")

	// Valid relative URL stays HTTPS.
	got, err := resolvePluginDownloadURL(httpsIndex, "packages/squad-0.1.0.rhplugin")
	if err != nil || got != "https://rushhush.github.io/rushhush-plugins/packages/squad-0.1.0.rhplugin" {
		t.Fatalf("unexpected relative resolve: got=%q err=%v", got, err)
	}

	// Valid absolute HTTPS URL passes.
	got, err = resolvePluginDownloadURL(httpsIndex, "https://cdn.example.com/plugins/squad.rhplugin")
	if err != nil || got != "https://cdn.example.com/plugins/squad.rhplugin" {
		t.Fatalf("unexpected https resolve: got=%q err=%v", got, err)
	}

	// Disallowed URLs.
	for _, raw := range []string{
		"http://cdn.example.com/squad.rhplugin",
		"http://127.0.0.1:8080/squad.rhplugin",
		"https://169.254.169.254/latest/meta-data",
		"file:///etc/passwd",
		"packages/a\\b.rhplugin",
		"packages/a.rhplugin#frag",
		"https://user:pass@example.com/a.rhplugin",
		"",
	} {
		if _, err := resolvePluginDownloadURL(httpsIndex, raw); err == nil {
			t.Fatalf("expected error for downloadUrl %q, got nil", raw)
		}
	}
}

func TestRegistryCheckRedirectSecurity(t *testing.T) {
	client := newRegistryHTTPClient()

	makeReq := func(raw string) *http.Request {
		r, err := http.NewRequest(http.MethodGet, raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer secret")
		r.Header.Set("Cookie", "sid=123")
		return r
	}

	// Allowed HTTPS -> HTTPS redirect strips sensitive headers.
	next := makeReq("https://cdn.example.com/index.json")
	if err := client.CheckRedirect(next, []*http.Request{makeReq("https://rushhush.github.io/index.json")}); err != nil {
		t.Fatalf("expected valid https redirect, got %v", err)
	}
	if next.Header.Get("Authorization") != "" || next.Header.Get("Cookie") != "" {
		t.Fatalf("expected Authorization/Cookie stripped on redirect")
	}

	// HTTPS -> HTTP downgrade rejected.
	if err := client.CheckRedirect(makeReq("http://127.0.0.1:8080/index.json"), []*http.Request{makeReq("https://rushhush.github.io/index.json")}); err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Fatalf("expected downgrade error, got %v", err)
	}

	// Too many redirects (>= 3) rejected.
	via3 := []*http.Request{
		makeReq("https://a.example.com/1"),
		makeReq("https://a.example.com/2"),
		makeReq("https://a.example.com/3"),
	}
	if err := client.CheckRedirect(makeReq("https://a.example.com/4"), via3); err == nil || !strings.Contains(err.Error(), "too many redirects") {
		t.Fatalf("expected too many redirects error, got %v", err)
	}

	// Redirect to link-local metadata IP rejected.
	if err := client.CheckRedirect(makeReq("https://169.254.169.254/latest/meta-data"), []*http.Request{makeReq("https://a.example.com/1")}); err == nil {
		t.Fatalf("expected metadata redirect rejection")
	}
}

func TestCompareAdminSemver(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0.0", "1.0.0", 0},
		{"0.2.0", "0.1.9", 1},
		{"1.0.0", "1.0.0-alpha.1", 1},
		{"1.0.0-alpha.1", "1.0.0-alpha.2", -1},
		{"1.0.0-alpha.2", "1.0.0-beta.1", -1},
		{"1.0.0-1", "1.0.0-alpha", -1},
		{"2.0.0+build.1", "2.0.0+build.2", 0},
	}
	for _, tc := range cases {
		if got := compareAdminSemver(tc.a, tc.b); got != tc.want {
			t.Fatalf("compareAdminSemver(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}
