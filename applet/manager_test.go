package applet

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// makeTestCert creates a self-signed certificate usable as both leaf and trust root.
func makeTestCert(t *testing.T, domains []string, notBefore, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: domains[0]},
		DNSNames:              domains,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})
	return certPEM, keyPEM
}

func newTestManager(t *testing.T) (*Manager, *Store) {
	t.Helper()
	store, err := newStore(t.TempDir())
	if err != nil {
		t.Fatalf("newStore: %v", err)
	}
	logger := newRingLogger(40)
	m, err := newManager(store, logger)
	if err != nil {
		t.Fatalf("newManager: %v", err)
	}
	m.listenHost = "127.0.0.1"
	m.notify = &hostNotifier{}
	m.summary = nil
	t.Cleanup(m.Stop)
	return m, store
}

// upstreamPanel mimics the parts of the ZTEPlus panel relevant to proxying.
func upstreamPanel(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "zteplus_session=abc123; Path=/; HttpOnly; SameSite=Strict")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"host":   r.Host,
			"origin": r.Header.Get("Origin"),
			"xfp":    r.Header.Get("X-Forwarded-Proto"),
			"xfh":    r.Header.Get("X-Forwarded-Host"),
			"xff":    r.Header.Get("X-Forwarded-For"),
			"auth":   r.Header.Get("Authorization"),
			"path":   r.URL.RequestURI(),
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestImportCertProxyAndAccessControl(t *testing.T) {
	m, store := newTestManager(t)
	upstream := upstreamPanel(t)
	port := freeTCPPort(t)
	redirectPort := freeTCPPort(t)

	cfg := DefaultConfig()
	cfg.CertMode = CertModeACME // import should switch this to manual
	cfg.AutoRenew = true        // no DNS credentials yet, so no automatic issuance can start
	cfg.Domains = []string{"router.example.com"}
	cfg.HTTPSPort = port
	cfg.HTTPRedirectPort = redirectPort
	cfg.Upstream = upstream.URL
	cfg.HSTS = true
	cfg.SecureCookie = true
	if _, err := m.UpdateConfig(cfg); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}
	if st := m.Status(); st.Listen.HTTPSActive || st.Listen.HTTPActive {
		t.Fatal("listeners must stay off until a certificate exists")
	}

	certPEM, keyPEM := makeTestCert(t, []string{"router.example.com"}, time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour))
	info, msg, err := m.ImportCert(string(certPEM), string(keyPEM))
	if err != nil {
		t.Fatalf("ImportCert: %v", err)
	}
	if !strings.Contains(msg, "手动证书") {
		t.Fatalf("unexpected import message: %q", msg)
	}
	if !info.Present || !info.Valid || !info.CoversDomains {
		t.Fatalf("unexpected cert info: %+v", info)
	}
	if m.Config().CertMode != CertModeManual {
		t.Fatal("import must switch cert_mode to manual")
	}

	st := m.Status()
	if !st.Listen.HTTPSActive || st.Listen.HTTPSPort != port {
		t.Fatalf("expected HTTPS active on %d, got %+v", port, st.Listen)
	}
	if !st.Listen.HTTPActive || st.Listen.HTTPPort != redirectPort {
		t.Fatalf("expected HTTP redirect active on %d, got %+v", redirectPort, st.Listen)
	}
	if st.Cert.Source != CertModeManual {
		t.Fatalf("unexpected cert source %q", st.Cert.Source)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("append root cert")
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:           nil,
			TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "router.example.com"},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", fmt.Sprint(port)))
			},
		},
	}
	origin := fmt.Sprintf("https://router.example.com:%d", port)

	doReq := func(method, path string, hdr map[string]string) (*http.Response, map[string]string, error) {
		req, err := http.NewRequest(method, origin+path, nil)
		if err != nil {
			return nil, nil, err
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, nil, err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		var out map[string]string
		if strings.Contains(resp.Header.Get("Content-Type"), "json") {
			_ = json.Unmarshal(body, &out)
		}
		return resp, out, nil
	}

	// 1. Plain GET through the proxy.
	resp, out, err := doReq(http.MethodGet, "/hello?x=1", nil)
	if err != nil {
		t.Fatalf("HTTPS request failed: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body=%v", resp.StatusCode, out)
	}
	if out["host"] != fmt.Sprintf("router.example.com:%d", port) {
		t.Fatalf("upstream Host = %q, want public host preserved", out["host"])
	}
	if out["xfp"] != "https" || out["xfh"] != out["host"] {
		t.Fatalf("forwarded headers wrong: %v", out)
	}
	if out["path"] != "/hello?x=1" {
		t.Fatalf("upstream path = %q", out["path"])
	}
	if got := resp.Header.Get("Strict-Transport-Security"); got == "" {
		t.Fatal("missing HSTS header")
	}
	cookies := resp.Header.Values("Set-Cookie")
	if len(cookies) == 0 || !strings.Contains(cookies[0], "Secure") {
		t.Fatalf("panel cookie must be upgraded with Secure: %v", cookies)
	}

	// 2. POST with matching Origin (panel same-origin check relies on Host preservation).
	resp, out, err = doReq(http.MethodPost, "/api/login", map[string]string{"Origin": origin})
	if err != nil {
		t.Fatalf("POST failed: %v", err)
	}
	if resp.StatusCode != http.StatusOK || out["origin"] != origin || out["origin"] != "https://"+out["host"] {
		t.Fatalf("origin check would fail: status=%d out=%v", resp.StatusCode, out)
	}

	// 3. Basic Auth layer.
	c := m.Config()
	c.BasicAuthUser = "admin"
	c.BasicAuthPass = "password123"
	if _, err := m.UpdateConfig(c); err != nil {
		t.Fatalf("enable basic auth: %v", err)
	}
	resp, _, err = doReq(http.MethodGet, "/hello", nil)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") == "" {
		t.Fatalf("expected 401 with WWW-Authenticate, got %d", resp.StatusCode)
	}
	wrong := "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:wrong-password"))
	resp, _, _ = doReq(http.MethodGet, "/hello", map[string]string{"Authorization": wrong})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong password, got %d", resp.StatusCode)
	}
	good := "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:password123"))
	resp, out, err = doReq(http.MethodGet, "/hello", map[string]string{"Authorization": good})
	if err != nil {
		t.Fatalf("request with basic auth failed: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with basic auth, got %d", resp.StatusCode)
	}
	if out["auth"] != "" {
		t.Fatalf("basic auth credential leaked to upstream: %q", out["auth"])
	}

	// 4. CIDR allow list.
	c = m.Config()
	c.AllowedCIDRs = []string{"10.0.0.0/8"}
	if _, err := m.UpdateConfig(c); err != nil {
		t.Fatalf("set cidr: %v", err)
	}
	resp, _, err = doReq(http.MethodGet, "/hello", map[string]string{"Authorization": good})
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed source IP, got %d", resp.StatusCode)
	}
	c.AllowedCIDRs = []string{"127.0.0.0/8"}
	if _, err := m.UpdateConfig(c); err != nil {
		t.Fatalf("set allowed cidr: %v", err)
	}
	resp, _, err = doReq(http.MethodGet, "/hello", map[string]string{"Authorization": good})
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for allowed source IP, got %d", resp.StatusCode)
	}

	// 5. Adding a domain makes coverage incomplete.
	c = m.Config()
	c.Domains = []string{"router.example.com", "nas.example.com"}
	if _, err := m.UpdateConfig(c); err != nil {
		t.Fatalf("update domains: %v", err)
	}
	st = m.Status()
	if st.Cert.CoversDomains || len(st.Cert.MissingDomains) != 1 || st.Cert.MissingDomains[0] != "nas.example.com" {
		t.Fatalf("expected missing domain report, got %+v", st.Cert)
	}

	// 6. Certificate persists across manager restarts.
	m2, err := newManager(store, newRingLogger(10))
	if err != nil {
		t.Fatalf("reload manager: %v", err)
	}
	if st2 := m2.Status(); !st2.Cert.Present || st2.Cert.Serial != st.Cert.Serial {
		t.Fatalf("certificate not restored from disk: %+v", st2.Cert)
	}

	// 7. Clear certificate stops the listener and removes files.
	if err := m.ClearCert(); err != nil {
		t.Fatalf("ClearCert: %v", err)
	}
	st = m.Status()
	if st.Cert.Present || st.Listen.HTTPSActive || st.Listen.HTTPActive {
		t.Fatalf("certificate/listeners should be cleared: %+v", st)
	}
	if _, err := os.Stat(store.chainPath()); !os.IsNotExist(err) {
		t.Fatalf("fullchain.pem should be removed, stat err=%v", err)
	}
	if _, err := client.Get(origin + "/hello"); err == nil {
		t.Fatal("HTTPS endpoint should be unreachable after clearing the certificate")
	}
	// Clearing must also switch auto-renew off (in memory and on disk) so the
	// scheduler does not silently issue a new certificate right away.
	if m.Config().AutoRenew {
		t.Fatal("ClearCert must disable auto_renew")
	}
	if saved, err := store.LoadConfig(); err != nil || saved.AutoRenew {
		t.Fatalf("auto_renew should be persisted as false, got %+v err=%v", saved.AutoRenew, err)
	}
}

func TestImportCertValidation(t *testing.T) {
	m, _ := newTestManager(t)

	certPEM, keyPEM := makeTestCert(t, []string{"router.example.com"}, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	otherCert, otherKey := makeTestCert(t, []string{"router.example.com"}, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	_ = otherCert
	_ = otherKey
	expiredCert, expiredKey := makeTestCert(t, []string{"router.example.com"}, time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))
	futureCert, futureKey := makeTestCert(t, []string{"router.example.com"}, time.Now().Add(48*time.Hour), time.Now().Add(96*time.Hour))

	cases := []struct {
		name     string
		cert     string
		key      string
		wantText string
	}{
		{"empty", "", "", "请同时粘贴"},
		{"garbage", "not a pem", string(keyPEM), "PEM"},
		{"mismatched key", string(certPEM), string(otherKey), "不匹配"},
		{"expired", string(expiredCert), string(expiredKey), "过期"},
		{"not yet valid", string(futureCert), string(futureKey), "尚未生效"},
	}
	for _, tc := range cases {
		_, _, err := m.ImportCert(tc.cert, tc.key)
		if err == nil {
			t.Errorf("%s: expected error", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.wantText) {
			t.Errorf("%s: error %q does not contain %q", tc.name, err.Error(), tc.wantText)
		}
	}
	if st := m.Status(); st.Cert.Present {
		t.Fatal("failed imports must not install a certificate")
	}
}

func TestRedirectHandler(t *testing.T) {
	store, _ := newStore(t.TempDir())
	m, _ := newManager(store, newRingLogger(10))
	m.listenHost = "127.0.0.1"
	m.notify = &hostNotifier{}
	m.summary = nil
	t.Cleanup(m.Stop)

	cfg := DefaultConfig()
	cfg.CertMode = CertModeManual
	cfg.AutoRenew = false
	cfg.HTTPSPort = 8443
	if _, err := m.UpdateConfig(cfg); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}
	h := m.redirectHandler()

	req := httptest.NewRequest(http.MethodGet, "http://router.example.com/panel?tab=1", nil)
	req.Host = "Router.Example.COM:80"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusPermanentRedirect {
		t.Fatalf("status = %d", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "https://router.example.com:8443/panel?tab=1" {
		t.Fatalf("Location = %q", loc)
	}

	// Port 443 is omitted from the redirect target.
	cfg.HTTPSPort = 443
	if _, err := m.UpdateConfig(cfg); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}
	req = httptest.NewRequest(http.MethodGet, "http://router.example.com/", nil)
	req.Host = "router.example.com"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if loc := rec.Header().Get("Location"); loc != "https://router.example.com/" {
		t.Fatalf("Location = %q", loc)
	}

	// IPv6 literal host.
	req = httptest.NewRequest(http.MethodGet, "http://[2001:db8::1]/x", nil)
	req.Host = "[2001:db8::1]:80"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if loc := rec.Header().Get("Location"); loc != "https://[2001:db8::1]/x" {
		t.Fatalf("IPv6 Location = %q", loc)
	}

	// Header injection attempt in Host.
	req = httptest.NewRequest(http.MethodGet, "http://router.example.com/", nil)
	req.Host = "evil.example.com\r\nX-Injected: 1"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed Host, got %d", rec.Code)
	}
}

func TestAdminAPIConfigSecretsAndStatus(t *testing.T) {
	m, _ := newTestManager(t)
	webFS, err := fs.Sub(embeddedWeb, "web")
	if err != nil {
		t.Fatal(err)
	}
	app := newAppServer(m, webFS)
	srv := httptest.NewServer(app)
	t.Cleanup(srv.Close)

	do := func(method, path string, body any) (int, map[string]any) {
		var rdr io.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			rdr = strings.NewReader(string(raw))
		}
		req, err := http.NewRequest(method, srv.URL+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	// Status is healthy even without a certificate.
	code, out := do(http.MethodGet, "/api/status", nil)
	if code != http.StatusOK {
		t.Fatalf("status code = %d", code)
	}
	if out["version"] != PluginVersion {
		t.Fatalf("version = %v", out["version"])
	}

	cfg := DefaultConfig()
	cfg.CertMode = CertModeManual
	cfg.AutoRenew = false
	cfg.Domains = []string{"router.example.com"}
	cfg.HTTPSPort = 443
	cfg.DNSProvider = ProviderCloudflare
	cfg.CloudflareToken = "cf-secret-token-value-123"
	cfg.BasicAuthUser = "admin"
	cfg.BasicAuthPass = "password123"

	code, out = do(http.MethodPut, "/api/config", cfg)
	if code != http.StatusOK {
		t.Fatalf("PUT config = %d %v", code, out)
	}
	view := out["config"].(map[string]any)
	if view["cloudflare_token_set"] != true {
		t.Fatalf("cloudflare_token_set = %v", view["cloudflare_token_set"])
	}
	if _, leaked := view["cloudflare_token"]; leaked {
		t.Fatal("secret must not be returned")
	}
	if hint, _ := view["cloudflare_token_hint"].(string); !strings.Contains(hint, "•") {
		t.Fatalf("unexpected hint %q", hint)
	}

	// Saving again with empty secrets keeps the stored values.
	cfg2 := m.Config()
	cfg2.CloudflareToken = ""
	cfg2.BasicAuthPass = ""
	cfg2.HTTPSPort = 8443
	if code, out = do(http.MethodPut, "/api/config", cfg2); code != http.StatusOK {
		t.Fatalf("second PUT = %d %v", code, out)
	}
	if got := m.Config(); got.CloudflareToken != "cf-secret-token-value-123" || got.BasicAuthPass != "password123" {
		t.Fatalf("secrets should be preserved, got token=%q pass=%q", got.CloudflareToken, got.BasicAuthPass)
	}

	// Explicit clear marker erases the stored secret.
	cfg3 := m.Config()
	cfg3.CloudflareToken = secretClearValue
	if code, out = do(http.MethodPut, "/api/config", cfg3); code != http.StatusOK {
		t.Fatalf("third PUT = %d %v", code, out)
	}
	if got := m.Config(); got.CloudflareToken != "" {
		t.Fatalf("token should be cleared, got %q", got.CloudflareToken)
	}

	// Clearing the Basic Auth username drops the stored password.
	cfg4 := m.Config()
	cfg4.BasicAuthUser = ""
	cfg4.BasicAuthPass = ""
	if code, out = do(http.MethodPut, "/api/config", cfg4); code != http.StatusOK {
		t.Fatalf("fourth PUT = %d %v", code, out)
	}
	if got := m.Config(); got.BasicAuthPass != "" {
		t.Fatalf("basic auth password should be dropped with username, got %q", got.BasicAuthPass)
	}

	// Validation errors are reported as 400 with a readable message.
	cfg5 := m.Config()
	cfg5.HTTPSPort = panelPort
	code, out = do(http.MethodPut, "/api/config", cfg5)
	if code != http.StatusBadRequest || !strings.Contains(fmt.Sprint(out["error"]), "面板端口") {
		t.Fatalf("expected panel port rejection, got %d %v", code, out)
	}

	// Issuing without ACME config fails with the list of missing items.
	code, out = do(http.MethodPost, "/api/cert/issue", nil)
	if code != http.StatusBadRequest || !strings.Contains(fmt.Sprint(out["error"]), "手动证书") {
		t.Fatalf("expected manual-mode rejection, got %d %v", code, out)
	}

	// Logs endpoint works.
	if code, out = do(http.MethodGet, "/api/logs", nil); code != http.StatusOK {
		t.Fatalf("logs = %d", code)
	}
	if _, ok := out["logs"].([]any); !ok {
		t.Fatalf("logs payload unexpected: %v", out)
	}
}

func TestRenewNeeded(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RenewDays = 30
	now := time.Now()
	valid := CertInfo{Valid: true, CoversDomains: true, DaysLeft: 60}
	if renewNeeded(valid, true, cfg, now) {
		t.Error("fresh valid cert should not renew")
	}
	soon := CertInfo{Valid: true, CoversDomains: true, DaysLeft: 10}
	if !renewNeeded(soon, true, cfg, now) {
		t.Error("cert inside renewal window should renew")
	}
	incomplete := CertInfo{Valid: true, CoversDomains: false, DaysLeft: 60}
	if !renewNeeded(incomplete, true, cfg, now) {
		t.Error("cert missing domains should renew")
	}
	if !renewNeeded(CertInfo{}, false, cfg, now) {
		t.Error("missing cert should trigger issuance")
	}
	if !renewNeeded(CertInfo{Valid: false, DaysLeft: -1}, true, cfg, now) {
		t.Error("expired cert should renew")
	}
}

func TestScrubSecrets(t *testing.T) {
	cfg := DefaultConfig()
	cfg.CloudflareToken = "cf-super-secret-token"
	cfg.BasicAuthPass = "hunter2pass"
	msg := scrubSecrets("failed with Bearer abc.def-ghi and token cf-super-secret-token pass hunter2pass", cfg)
	if strings.Contains(msg, "cf-super-secret-token") || strings.Contains(msg, "hunter2pass") || strings.Contains(msg, "abc.def-ghi") {
		t.Fatalf("secrets not scrubbed: %q", msg)
	}
}
