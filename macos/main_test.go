package main

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestServiceClassification(t *testing.T) {
	for _, tc := range []struct {
		name, id               string
		code                   int
		body, headers, verdict string
		ws                     bool
	}{
		{"API missing bearer means auth entry", "api", 401, `{"error":{"message":"Missing bearer authentication in header"}}`, "", "auth", false},
		{"Codex unauthenticated backend", "codex-backend", 401, `{"detail":"Unauthorized"}`, "", "auth", false},
		{"IP allowlist 401 stays restricted", "api", 401, `{"error":{"code":"ip_not_authorized","message":"authentication"}}`, "", "limited", false},
		{"Region block stays restricted", "api", 403, `{"error":"unsupported_country_region_territory"}`, "", "limited", false},
		{"Cloudflare challenge stays restricted", "chatgpt", 403, `<title>Just a moment</title>cf-chl-test`, "", "limited", false},
		{"200 challenge is not success", "chatgpt", 200, `ChatGPT`, "cf-mitigated: challenge", "limited", false},
		{"Portal 200 is unconfirmed", "chatgpt", 200, `<html>Sign in to WiFi</html>`, "", "unknown", false},
		{"Expected ChatGPT page is reachable", "chatgpt", 200, `<html>ChatGPT</html>`, "", "ready", false},
		{"HTML 401 is not API proof", "api", 401, `<html>Login</html>`, "", "unknown", false},
		{"429 never green", "api", 429, `{}`, "", "limited", false},
		{"404 never green", "api", 404, `{}`, "", "unknown", false},
		{"503 never green", "api", 503, `{}`, "", "limited", false},
		{"WebSocket auth not upgrade", "api-ws", 401, `{"error":"Missing bearer authentication"}`, "", "auth", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Result{HTTP: tc.code}
			classify(&r, Target{ID: tc.id, WebSocket: tc.ws}, tc.body, tc.headers)
			if r.Verdict != tc.verdict {
				t.Fatalf("expected %s; got %+v", tc.verdict, r)
			}
			if tc.ws && !strings.Contains(r.Detail, "未完成") {
				t.Fatal("authentication must not claim upgraded streaming")
			}
		})
	}
}
func TestMacProxySettings(t *testing.T) {
	t.Run("HTTPS proxy with bypass", func(t *testing.T) {
		r, _ := parseSystemProxy("<dictionary> {\n HTTPSEnable : 1\n HTTPSProxy : 127.0.0.1\n HTTPSPort : 7890\n ExceptionsList : <array> {\n 0 : *.local\n 1 : localhost\n }\n}")
		if r.Proxy != "http://127.0.0.1:7890" || !strings.Contains(r.NoProxy, "localhost") {
			t.Fatalf("wrong proxy %+v", r)
		}
	})
	t.Run("SOCKS remote DNS", func(t *testing.T) {
		r, _ := parseSystemProxy(" SOCKSEnable : 1\n SOCKSProxy : 127.0.0.1\n SOCKSPort : 1080")
		if r.Proxy != "socks5h://127.0.0.1:1080" {
			t.Fatal(r)
		}
	})
	t.Run("PAC never silently direct", func(t *testing.T) {
		r, _ := parseSystemProxy(" ProxyAutoConfigEnable : 1\n ProxyAutoConfigURLString : https://example.test/proxy.pac")
		if !r.Unresolved {
			t.Fatal("PAC must be unconfirmed")
		}
		row := probe(context.Background(), r, targets(false)[0], 5)
		if row.Verdict != "unknown" {
			t.Fatal(row)
		}
	})
	t.Run("HTTP-only setting not used for HTTPS", func(t *testing.T) {
		r, _ := parseSystemProxy(" HTTPEnable : 1\n HTTPProxy : 127.0.0.1\n HTTPPort : 7890\n HTTPSEnable : 0")
		if r.Proxy != "" {
			t.Fatal("HTTP setting does not represent HTTPS system routing")
		}
	})
}
func TestProxyPrivacyAndEnv(t *testing.T) {
	t.Run("Proxy password redacted", func(t *testing.T) {
		s := safeProxy("http://user:secret@127.0.0.1:7890")
		if strings.Contains(s, "secret") || strings.Contains(s, "user") {
			t.Fatal(s)
		}
	})
	t.Run("Only proxy fields and comments parsed", func(t *testing.T) {
		v := parseEnv("export https_proxy='http://127.0.0.1:7890' # comment\nHTTP_PROXY=http://localhost:7891 # comment\nOPENAI_API_KEY=not-read\nNO_PROXY=localhost,127.0.0.1")
		if v["HTTPS_PROXY"] != "http://127.0.0.1:7890" || v["HTTP_PROXY"] != "http://localhost:7891" || len(v) != 3 {
			t.Fatal(v)
		}
	})
	t.Run("Invalid proxy never becomes direct", func(t *testing.T) {
		for _, p := range []string{"ftp://host:80", "http://host:99999", "http://host:8080/path", "http://host:80\noutput=x"} {
			if _, err := proxyValue(p); err == nil {
				t.Fatalf("accepted %q", p)
			}
		}
	})
	t.Run("Manual proxy explains unsupported protocol", func(t *testing.T) {
		_, _, err := selectedRoutes(Options{Mode: "manual", Proxy: "ftp://localhost:7890"})
		if err == nil || !strings.Contains(err.Error(), "HTTP 或 SOCKS") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
	t.Run("Proxy credentials excluded from UI JSON", func(t *testing.T) {
		b, _ := json.Marshal(Route{Proxy: "http://u:secret@host:80", Display: safeProxy("http://u:secret@host:80")})
		if strings.Contains(string(b), "secret") {
			t.Fatal(string(b))
		}
	})
}
func TestSummaryAndCancellation(t *testing.T) {
	t.Run("Proxy success cannot hide system failure", func(t *testing.T) {
		r := Report{Routes: []Route{{ID: "system"}, {ID: "env"}}, Results: []Result{{RouteID: "system", TargetID: "api", Verdict: "failed"}, {RouteID: "env", TargetID: "api", Verdict: "auth"}}}
		s := summarize(r, []string{"api"})
		if s.Title != "部分路径可达" || s.Verdict != "limited" {
			t.Fatal(s)
		}
	})
	t.Run("Missing route cannot be green", func(t *testing.T) {
		r := Report{Routes: []Route{{ID: "system"}, {ID: "env"}}, Results: []Result{{RouteID: "system", TargetID: "api", Verdict: "auth"}}}
		if summarize(r, []string{"api"}).Verdict == "ready" {
			t.Fatal("incomplete test incorrectly green")
		}
	})
	t.Run("Cancellation does not claim completed checks", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		r := run(ctx, []Route{{ID: "direct"}}, "test", Options{Timeout: 5}, nil)
		if !r.Cancelled || r.Running || r.Done != 0 {
			t.Fatal(r)
		}
	})
	t.Run("Closed socket real failure", func(t *testing.T) {
		r := probe(context.Background(), Route{ID: "local-test"}, Target{ID: "loopback", URL: "https://127.0.0.1:1/"}, 5)
		if r.Verdict != "failed" || r.HTTP != 0 {
			t.Fatal(r)
		}
	})
}
func TestLocalAccess(t *testing.T) {
	app := &App{token: "testsecret", origin: "http://127.0.0.1:1234"}
	handler := app.handler()
	for _, tc := range []struct {
		name, path, origin, host string
		code                     int
	}{
		{"Missing token denied", "/api/state", "", "127.0.0.1:1234", 403},
		{"Wrong token denied", "/api/state?token=bad", "", "127.0.0.1:1234", 403},
		{"Unexpected origin denied", "/api/state?token=testsecret", "https://example.test", "127.0.0.1:1234", 403},
		{"Unexpected host denied", "/api/state?token=testsecret", "", "example.test", 403},
		{"Valid local state", "/api/state?token=testsecret", "", "127.0.0.1:1234", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", tc.path, nil)
			req.Host = tc.host
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.code {
				t.Fatalf("got %d", rec.Code)
			}
		})
	}
}
