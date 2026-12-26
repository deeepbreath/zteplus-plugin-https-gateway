package applet

// Minimal ACME (RFC 8555) client with DNS-01 validation, built on the Go standard library.
// Supports Let's Encrypt production/staging and custom ACME directories.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	acmeUserAgent       = "zteplus-https-gateway/1.0"
	acmeMaxResponseBody = 2 << 20

	defaultPropagationTimeout = 120 * time.Second
	defaultPropagationPoll    = 3 * time.Second
	defaultAuthzPollTimeout   = 120 * time.Second
	defaultOrderPollTimeout   = 90 * time.Second
	defaultPollInterval       = 2 * time.Second
)

// defaultDNSResolvers are queried to confirm the challenge TXT record is visible.
var defaultDNSResolvers = []string{
	"223.5.5.5:53",
	"119.29.29.29:53",
	"8.8.8.8:53",
	"1.1.1.1:53",
}

type acmeProblem struct {
	Type        string        `json:"type"`
	Detail      string        `json:"detail"`
	Status      int           `json:"status"`
	Subproblems []acmeProblem `json:"subproblems"`
}

// acmeError wraps an RFC 7807 problem document returned by the ACME server.
type acmeError struct {
	Problem acmeProblem
	Status  int
}

func (e *acmeError) Error() string {
	return friendlyACMEProblem(&e.Problem, e.Status)
}

func friendlyACMEProblem(p *acmeProblem, status int) string {
	if p == nil {
		return fmt.Sprintf("ACME 服务返回错误（HTTP %d）", status)
	}
	short := p.Type
	if i := strings.LastIndex(short, ":"); i >= 0 {
		short = short[i+1:]
	}
	var prefix string
	switch short {
	case "rateLimited":
		prefix = "CA 频率限制，请稍后再试"
	case "dns":
		prefix = "DNS 验证失败：CA 无法查询到验证记录，请检查 DNS 服务商与根域名配置"
	case "unauthorized":
		prefix = "域名验证未通过：TXT 记录内容不正确或尚未生效"
	case "connection":
		prefix = "CA 无法连接验证服务器"
	case "rejectedIdentifier":
		prefix = "CA 拒绝为该域名签发证书"
	case "invalidContact":
		prefix = "联系邮箱地址无效"
	case "unsupportedContact":
		prefix = "CA 不支持该联系邮箱"
	case "malformed":
		prefix = "ACME 请求格式错误"
	case "accountDoesNotExist":
		prefix = "ACME 账户不存在"
	case "externalAccountRequired":
		prefix = "该 ACME 服务要求外部账户绑定（EAB）"
	case "caa":
		prefix = "域名的 CAA 记录禁止该 CA 签发证书"
	case "userActionRequired":
		prefix = "需要先完成 CA 要求的用户操作（如确认服务条款）"
	case "badNonce":
		prefix = "ACME 随机数校验失败"
	case "badPublicKey":
		prefix = "证书公钥不被 CA 接受"
	case "badCSR":
		prefix = "证书签名请求（CSR）无效"
	case "orderNotReady":
		prefix = "订单尚未就绪"
	default:
		if p.Type != "" {
			prefix = "ACME 错误（" + short + "）"
		} else {
			prefix = fmt.Sprintf("ACME 服务返回错误（HTTP %d）", status)
		}
	}
	detail := strings.TrimSpace(p.Detail)
	if detail == "" {
		return prefix
	}
	// Sub-problems carry per-identifier details; surface the first one if present.
	if len(p.Subproblems) > 0 {
		sp := p.Subproblems[0]
		ident := ""
		if sp.Detail != "" {
			ident = sp.Detail
		}
		if ident != "" && !strings.Contains(detail, ident) {
			detail = detail + "（" + ident + "）"
		}
	}
	return prefix + "：" + detail
}

func acmeProblemFromBody(body []byte, status int) error {
	var p acmeProblem
	if err := json.Unmarshal(body, &p); err == nil && p.Type != "" {
		return &acmeError{Problem: p, Status: status}
	}
	return fmt.Errorf("ACME 服务返回异常（HTTP %d）", status)
}

type acmeDirectory struct {
	NewNonce   string `json:"newNonce"`
	NewAccount string `json:"newAccount"`
	NewOrder   string `json:"newOrder"`
	RevokeCert string `json:"revokeCert"`
	KeyChange  string `json:"keyChange"`
	Meta       struct {
		TermsOfService string `json:"termsOfService"`
	} `json:"meta"`
}

type acmeIdentifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type acmeOrder struct {
	Status         string           `json:"status"`
	Expires        string           `json:"expires"`
	Identifiers    []acmeIdentifier `json:"identifiers"`
	Error          *acmeProblem     `json:"error"`
	Authorizations []string         `json:"authorizations"`
	Finalize       string           `json:"finalize"`
	Certificate    string           `json:"certificate"`
}

type acmeChallenge struct {
	Type   string       `json:"type"`
	URL    string       `json:"url"`
	Status string       `json:"status"`
	Token  string       `json:"token"`
	Error  *acmeProblem `json:"error"`
}

type acmeAuthorization struct {
	Identifier acmeIdentifier  `json:"identifier"`
	Status     string          `json:"status"`
	Expires    string          `json:"expires"`
	Wildcard   bool            `json:"wildcard"`
	Challenges []acmeChallenge `json:"challenges"`
}

type acmeResponse struct {
	Status   int
	Header   http.Header
	Body     []byte
	Location string
}

type acmeClient struct {
	directoryURL string
	http         *http.Client
	key          *ecdsa.PrivateKey
	accountURL   string

	mu        sync.Mutex
	nonce     string
	dir       acmeDirectory
	dirLoaded bool
}

func newACMEClient(directoryURL string, httpClient *http.Client, key *ecdsa.PrivateKey, accountURL string) *acmeClient {
	if httpClient == nil {
		httpClient = defaultOutboundHTTPClient()
	}
	return &acmeClient{
		directoryURL: strings.TrimSpace(directoryURL),
		http:         httpClient,
		key:          key,
		accountURL:   strings.TrimSpace(accountURL),
	}
}

func b64u(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func (c *acmeClient) jwk() map[string]string {
	x := make([]byte, 32)
	y := make([]byte, 32)
	c.key.PublicKey.X.FillBytes(x)
	c.key.PublicKey.Y.FillBytes(y)
	return map[string]string{
		"crv": "P-256",
		"kty": "EC",
		"x":   b64u(x),
		"y":   b64u(y),
	}
}

// thumbprint returns the RFC 7638 JWK thumbprint (SHA-256, base64url).
func (c *acmeClient) thumbprint() string {
	jwk := c.jwk()
	canonical := fmt.Sprintf(`{"crv":%q,"kty":%q,"x":%q,"y":%q}`, jwk["crv"], jwk["kty"], jwk["x"], jwk["y"])
	sum := sha256.Sum256([]byte(canonical))
	return b64u(sum[:])
}

func (c *acmeClient) loadDirectory(ctx context.Context) error {
	c.mu.Lock()
	if c.dirLoaded {
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()
	if c.directoryURL == "" {
		return errors.New("未配置 ACME 目录地址")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.directoryURL, nil)
	if err != nil {
		return fmt.Errorf("ACME 目录地址无效")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", acmeUserAgent)
	resp, err := c.http.Do(req)
	if err != nil {
		return formatNetErr("连接 ACME 服务失败", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, acmeMaxResponseBody))
	if err != nil {
		return errors.New("读取 ACME 目录响应失败")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("获取 ACME 目录失败（HTTP %d）", resp.StatusCode)
	}
	var dir acmeDirectory
	if err := json.Unmarshal(body, &dir); err != nil {
		return errors.New("解析 ACME 目录失败")
	}
	if dir.NewNonce == "" || dir.NewAccount == "" || dir.NewOrder == "" {
		return errors.New("ACME 目录缺少必要接口（newNonce / newAccount / newOrder）")
	}
	c.mu.Lock()
	c.dir = dir
	c.dirLoaded = true
	c.mu.Unlock()
	return nil
}

func (c *acmeClient) storeNonce(n string) {
	n = strings.TrimSpace(n)
	if n == "" {
		return
	}
	c.mu.Lock()
	c.nonce = n
	c.mu.Unlock()
}

func (c *acmeClient) fetchNonce(ctx context.Context) (string, error) {
	if err := c.loadDirectory(ctx); err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, c.dir.NewNonce, nil)
	if err != nil {
		return "", errors.New("ACME 随机数地址无效")
	}
	req.Header.Set("User-Agent", acmeUserAgent)
	resp, err := c.http.Do(req)
	if err != nil {
		return "", formatNetErr("连接 ACME 服务失败", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	nonce := strings.TrimSpace(resp.Header.Get("Replay-Nonce"))
	if resp.StatusCode >= 400 || nonce == "" {
		return "", fmt.Errorf("获取 ACME 随机数失败（HTTP %d）", resp.StatusCode)
	}
	return nonce, nil
}

func (c *acmeClient) takeNonce(ctx context.Context) (string, error) {
	c.mu.Lock()
	n := c.nonce
	c.nonce = ""
	c.mu.Unlock()
	if n != "" {
		return n, nil
	}
	return c.fetchNonce(ctx)
}

// signJWS builds a flattened JWS (application/jose+json) for the given endpoint.
// A nil payload produces a POST-as-GET request.
func (c *acmeClient) signJWS(endpoint string, payload []byte, useJWK bool, nonce string) ([]byte, error) {
	header := map[string]any{
		"alg":   "ES256",
		"nonce": nonce,
		"url":   endpoint,
	}
	if useJWK {
		header["jwk"] = c.jwk()
	} else {
		if c.accountURL == "" {
			return nil, errors.New("ACME 账户尚未注册")
		}
		header["kid"] = c.accountURL
	}
	hjson, err := json.Marshal(header)
	if err != nil {
		return nil, err
	}
	protected := b64u(hjson)
	bodyPayload := ""
	if payload != nil {
		bodyPayload = b64u(payload)
	}
	signingInput := protected + "." + bodyPayload
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, c.key, digest[:])
	if err != nil {
		return nil, fmt.Errorf("签名 ACME 请求失败：%w", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return json.Marshal(map[string]string{
		"protected": protected,
		"payload":   bodyPayload,
		"signature": b64u(sig),
	})
}

// post sends a signed request. payload nil means POST-as-GET. It retries once on badNonce.
func (c *acmeClient) post(ctx context.Context, endpoint string, payload any, useJWK bool) (*acmeResponse, error) {
	var rawPayload []byte
	if payload != nil {
		var err error
		rawPayload, err = json.Marshal(payload)
		if err != nil {
			return nil, err
		}
	}
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		nonce, err := c.takeNonce(ctx)
		if err != nil {
			return nil, err
		}
		body, err := c.signJWS(endpoint, rawPayload, useJWK, nonce)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return nil, errors.New("ACME 接口地址无效")
		}
		req.Header.Set("Content-Type", "application/jose+json")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", acmeUserAgent)
		resp, err := c.http.Do(req)
		if err != nil {
			return nil, formatNetErr("连接 ACME 服务失败", err)
		}
		data, rerr := io.ReadAll(io.LimitReader(resp.Body, acmeMaxResponseBody))
		_ = resp.Body.Close()
		if rerr != nil {
			return nil, errors.New("读取 ACME 服务响应失败")
		}
		c.storeNonce(resp.Header.Get("Replay-Nonce"))
		ar := &acmeResponse{
			Status:   resp.StatusCode,
			Header:   resp.Header,
			Body:     data,
			Location: strings.TrimSpace(resp.Header.Get("Location")),
		}
		if resp.StatusCode == http.StatusBadRequest {
			var p acmeProblem
			if json.Unmarshal(data, &p) == nil && strings.HasSuffix(p.Type, ":badNonce") {
				lastErr = &acmeError{Problem: p, Status: resp.StatusCode}
				continue
			}
		}
		return ar, nil
	}
	if lastErr == nil {
		lastErr = errors.New("ACME 请求失败")
	}
	return nil, lastErr
}

// ensureAccount registers (or reuses) an ACME account bound to the client key.
func (c *acmeClient) ensureAccount(ctx context.Context, email string) error {
	if err := c.loadDirectory(ctx); err != nil {
		return err
	}
	if c.accountURL != "" {
		ar, err := c.post(ctx, c.accountURL, nil, false)
		if err != nil {
			return err
		}
		if ar.Status == http.StatusOK {
			return nil
		}
		var p acmeProblem
		if json.Unmarshal(ar.Body, &p) == nil && (strings.HasSuffix(p.Type, ":accountDoesNotExist") || ar.Status == http.StatusNotFound || ar.Status == http.StatusBadRequest) {
			// Stored account URL is no longer valid (e.g. directory reset); register again.
			c.accountURL = ""
		} else {
			return acmeProblemFromBody(ar.Body, ar.Status)
		}
	}
	payload := map[string]any{"termsOfServiceAgreed": true}
	if email = strings.TrimSpace(email); email != "" {
		payload["contact"] = []string{"mailto:" + email}
	}
	ar, err := c.post(ctx, c.dir.NewAccount, payload, true)
	if err != nil {
		return err
	}
	if ar.Status != http.StatusCreated && ar.Status != http.StatusOK {
		return acmeProblemFromBody(ar.Body, ar.Status)
	}
	if ar.Location == "" {
		return errors.New("ACME 服务未返回账户地址")
	}
	c.accountURL = ar.Location
	return nil
}

func (c *acmeClient) newOrder(ctx context.Context, domains []string) (*acmeOrder, string, error) {
	ids := make([]acmeIdentifier, 0, len(domains))
	for _, d := range domains {
		ids = append(ids, acmeIdentifier{Type: "dns", Value: d})
	}
	ar, err := c.post(ctx, c.dir.NewOrder, map[string]any{"identifiers": ids}, false)
	if err != nil {
		return nil, "", err
	}
	if ar.Status != http.StatusCreated && ar.Status != http.StatusOK {
		return nil, "", acmeProblemFromBody(ar.Body, ar.Status)
	}
	var ord acmeOrder
	if err := json.Unmarshal(ar.Body, &ord); err != nil {
		return nil, "", errors.New("解析 ACME 订单失败")
	}
	if ord.Finalize == "" || len(ord.Authorizations) == 0 {
		return nil, "", errors.New("ACME 订单信息不完整")
	}
	return &ord, ar.Location, nil
}

func (c *acmeClient) getAuthorization(ctx context.Context, authzURL string) (*acmeAuthorization, error) {
	ar, err := c.post(ctx, authzURL, nil, false)
	if err != nil {
		return nil, err
	}
	if ar.Status != http.StatusOK {
		return nil, acmeProblemFromBody(ar.Body, ar.Status)
	}
	var a acmeAuthorization
	if err := json.Unmarshal(ar.Body, &a); err != nil {
		return nil, errors.New("解析 ACME 授权信息失败")
	}
	return &a, nil
}

func (c *acmeClient) respondChallenge(ctx context.Context, chalURL string) error {
	ar, err := c.post(ctx, chalURL, struct{}{}, false)
	if err != nil {
		return err
	}
	if ar.Status != http.StatusOK && ar.Status != http.StatusCreated {
		return acmeProblemFromBody(ar.Body, ar.Status)
	}
	return nil
}

func (c *acmeClient) pollAuthorization(ctx context.Context, authzURL string, timeout, interval time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		a, err := c.getAuthorization(ctx, authzURL)
		if err != nil {
			return err
		}
		switch a.Status {
		case "valid":
			return nil
		case "invalid", "revoked", "deactivated", "expired":
			for i := range a.Challenges {
				if a.Challenges[i].Error != nil && a.Challenges[i].Error.Type != "" {
					return &acmeError{Problem: *a.Challenges[i].Error}
				}
			}
			return fmt.Errorf("域名 %s 验证失败（状态：%s）", a.Identifier.Value, a.Status)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("等待域名 %s 验证结果超时（当前状态：%s）", a.Identifier.Value, a.Status)
		}
		if err := sleepCtx(ctx, interval); err != nil {
			return err
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func buildCSR(key *ecdsa.PrivateKey, domains []string) ([]byte, error) {
	tmpl := &x509.CertificateRequest{DNSNames: append([]string(nil), domains...)}
	if len(domains) > 0 {
		cn := strings.TrimPrefix(domains[0], "*.")
		if len(cn) <= 64 {
			tmpl.Subject = pkix.Name{CommonName: cn}
		}
	}
	return x509.CreateCertificateRequest(rand.Reader, tmpl, key)
}

func (c *acmeClient) finalizeOrder(ctx context.Context, orderURL, finalizeURL string, domains []string, timeout, interval time.Duration) (chainPEM, keyPEM []byte, err error) {
	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, errors.New("生成证书私钥失败")
	}
	csrDER, err := buildCSR(certKey, domains)
	if err != nil {
		return nil, nil, errors.New("生成证书签名请求失败")
	}
	ar, err := c.post(ctx, finalizeURL, map[string]any{"csr": b64u(csrDER)}, false)
	if err != nil {
		return nil, nil, err
	}
	if ar.Status != http.StatusOK && ar.Status != http.StatusCreated {
		return nil, nil, acmeProblemFromBody(ar.Body, ar.Status)
	}
	var ord acmeOrder
	if err := json.Unmarshal(ar.Body, &ord); err != nil {
		return nil, nil, errors.New("解析 ACME 订单结果失败")
	}
	pollURL := orderURL
	if pollURL == "" {
		pollURL = finalizeURL
	}
	deadline := time.Now().Add(timeout)
	for {
		switch ord.Status {
		case "valid":
			if ord.Certificate == "" {
				return nil, nil, errors.New("ACME 订单已完成但未返回证书地址")
			}
			goto download
		case "invalid":
			if ord.Error != nil && ord.Error.Type != "" {
				return nil, nil, &acmeError{Problem: *ord.Error}
			}
			return nil, nil, errors.New("证书签发失败：订单状态为 invalid")
		}
		if time.Now().After(deadline) {
			return nil, nil, fmt.Errorf("等待证书签发超时（订单状态：%s）", ord.Status)
		}
		if err := sleepCtx(ctx, interval); err != nil {
			return nil, nil, err
		}
		res, err := c.post(ctx, pollURL, nil, false)
		if err != nil {
			return nil, nil, err
		}
		if res.Status != http.StatusOK {
			return nil, nil, acmeProblemFromBody(res.Body, res.Status)
		}
		ord = acmeOrder{}
		if err := json.Unmarshal(res.Body, &ord); err != nil {
			return nil, nil, errors.New("解析 ACME 订单状态失败")
		}
	}

download:
	res, err := c.postAccept(ctx, ord.Certificate, "application/pem-certificate-chain")
	if err != nil {
		return nil, nil, err
	}
	if res.Status != http.StatusOK {
		return nil, nil, acmeProblemFromBody(res.Body, res.Status)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(certKey)
	if err != nil {
		return nil, nil, errors.New("导出证书私钥失败")
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	chainPEM = bytes.TrimSpace(res.Body)
	chainPEM = append(chainPEM, '\n')
	if _, _, err := parseAndCheckKeyPair(chainPEM, keyPEM); err != nil {
		return nil, nil, fmt.Errorf("CA 返回的证书校验失败：%w", err)
	}
	return chainPEM, keyPEM, nil
}

// postAccept is like post but with a custom Accept header (used for certificate download).
func (c *acmeClient) postAccept(ctx context.Context, endpoint, accept string) (*acmeResponse, error) {
	nonce, err := c.takeNonce(ctx)
	if err != nil {
		return nil, err
	}
	body, err := c.signJWS(endpoint, nil, false, nonce)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("证书下载地址无效")
	}
	req.Header.Set("Content-Type", "application/jose+json")
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", acmeUserAgent)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, formatNetErr("下载证书失败", err)
	}
	data, rerr := io.ReadAll(io.LimitReader(resp.Body, acmeMaxResponseBody))
	_ = resp.Body.Close()
	if rerr != nil {
		return nil, errors.New("读取证书响应失败")
	}
	c.storeNonce(resp.Header.Get("Replay-Nonce"))
	return &acmeResponse{Status: resp.StatusCode, Header: resp.Header, Body: data, Location: resp.Header.Get("Location")}, nil
}

// ---- DNS-01 helpers ----

// dns01TXTValue computes the TXT record value for an ACME DNS-01 challenge.
func dns01TXTValue(token, thumbprint string) string {
	sum := sha256.Sum256([]byte(token + "." + thumbprint))
	return b64u(sum[:])
}

// challengeFQDN returns the _acme-challenge host for an authorization identifier.
func challengeFQDN(identifier string) string {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(identifier), "."))
	host = strings.TrimPrefix(host, "*.")
	return "_acme-challenge." + host
}

// singleResolverLookup queries one DNS server for TXT records.
func singleResolverLookup(addr string) func(ctx context.Context, fqdn string) ([]string, error) {
	return func(ctx context.Context, fqdn string) ([]string, error) {
		r := &net.Resolver{
			PreferGo: true,
			Dial: func(dctx context.Context, network, _ string) (net.Conn, error) {
				d := net.Dialer{Timeout: 4 * time.Second}
				switch network {
				case "tcp", "tcp4", "tcp6":
					network = "tcp4"
				default:
					network = "udp4"
				}
				return d.DialContext(dctx, network, addr)
			},
		}
		return r.LookupTXT(ctx, fqdn)
	}
}

// multiResolverLookup returns TXT records confirmed by every resolver that answered.
// It is used to wait until the challenge record is visible on public resolvers.
func multiResolverLookup(addrs []string) func(ctx context.Context, fqdn string) ([]string, error) {
	if len(addrs) == 0 {
		addrs = defaultDNSResolvers
	}
	lookups := make([]func(context.Context, string) ([]string, error), 0, len(addrs))
	for _, a := range addrs {
		lookups = append(lookups, singleResolverLookup(a))
	}
	return func(ctx context.Context, fqdn string) ([]string, error) {
		type result struct {
			txts []string
			err  error
		}
		ch := make(chan result, len(lookups))
		for _, fn := range lookups {
			go func(lookup func(context.Context, string) ([]string, error)) {
				lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
				defer cancel()
				txts, err := lookup(lctx, fqdn)
				ch <- result{txts: txts, err: err}
			}(fn)
		}
		var sets [][]string
		var lastErr error
		for range lookups {
			r := <-ch
			if r.err != nil {
				lastErr = r.err
				continue
			}
			sets = append(sets, normalizeTXTs(r.txts))
		}
		if len(sets) == 0 {
			if lastErr == nil {
				lastErr = errors.New("没有可用的 DNS 解析结果")
			}
			return nil, lastErr
		}
		// Intersection across responding resolvers.
		common := sets[0]
		for _, s := range sets[1:] {
			in := make(map[string]bool, len(s))
			for _, v := range s {
				in[v] = true
			}
			var next []string
			for _, v := range common {
				if in[v] {
					next = append(next, v)
				}
			}
			common = next
		}
		return common, nil
	}
}

func normalizeTXTs(txts []string) []string {
	out := make([]string, 0, len(txts))
	for _, t := range txts {
		t = strings.TrimSpace(t)
		// Resolver may return quoted chunks ("abc" "def").
		t = strings.ReplaceAll(t, "\" \"", "")
		t = strings.Trim(t, "\"")
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

func containsString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func waitForTXT(ctx context.Context, lookup func(context.Context, string) ([]string, error), fqdn, value string, timeout, poll time.Duration, logf func(string, ...any)) error {
	if lookup == nil {
		lookup = multiResolverLookup(nil)
	}
	if timeout <= 0 {
		timeout = defaultPropagationTimeout
	}
	if poll <= 0 {
		poll = defaultPropagationPoll
	}
	deadline := time.Now().Add(timeout)
	start := time.Now()
	lastLog := time.Time{}
	for {
		txts, err := lookup(ctx, fqdn)
		if err == nil && containsString(txts, value) {
			return nil
		}
		now := time.Now()
		if now.After(deadline) {
			if err != nil {
				return fmt.Errorf("等待 DNS 记录 %s 生效超时（查询失败：%v）", fqdn, err)
			}
			return fmt.Errorf("等待 DNS 记录 %s 生效超时，请检查 DNS 服务商凭据权限与根域名配置", fqdn)
		}
		if logf != nil && (lastLog.IsZero() || now.Sub(lastLog) >= 15*time.Second) {
			lastLog = now
			logf("等待 DNS 记录 %s 生效（已等待 %d 秒）…", fqdn, int(now.Sub(start).Seconds()))
		}
		if err := sleepCtx(ctx, poll); err != nil {
			return err
		}
	}
}

// acmeOptions configures one issuance run.
type acmeOptions struct {
	DirectoryURL string
	Email        string
	Domains      []string
	Presenter    dnsPresenter
	Client       *http.Client
	AccountKey   *ecdsa.PrivateKey
	AccountURL   string
	Logf         func(format string, args ...any)
	LookupTXT    func(ctx context.Context, fqdn string) ([]string, error)

	PropagationTimeout time.Duration
	PropagationPoll    time.Duration
	AuthzTimeout       time.Duration
	OrderTimeout       time.Duration
	PollInterval       time.Duration
}

// acmeIssue runs the full order flow: account -> order -> DNS-01 -> finalize -> download.
// It returns the certificate chain PEM, private key PEM and the (possibly new) account URL.
func acmeIssue(ctx context.Context, opt acmeOptions) (chainPEM, keyPEM []byte, accountURL string, err error) {
	if opt.Presenter == nil {
		return nil, nil, opt.AccountURL, errors.New("缺少 DNS 服务商配置")
	}
	if len(opt.Domains) == 0 {
		return nil, nil, opt.AccountURL, errors.New("尚未填写域名")
	}
	if opt.AccountKey == nil {
		return nil, nil, opt.AccountURL, errors.New("缺少 ACME 账户密钥")
	}
	if opt.Logf == nil {
		opt.Logf = func(string, ...any) {}
	}
	if opt.LookupTXT == nil {
		opt.LookupTXT = multiResolverLookup(nil)
	}
	if opt.PropagationTimeout <= 0 {
		opt.PropagationTimeout = defaultPropagationTimeout
	}
	if opt.PropagationPoll <= 0 {
		opt.PropagationPoll = defaultPropagationPoll
	}
	if opt.AuthzTimeout <= 0 {
		opt.AuthzTimeout = defaultAuthzPollTimeout
	}
	if opt.OrderTimeout <= 0 {
		opt.OrderTimeout = defaultOrderPollTimeout
	}
	if opt.PollInterval <= 0 {
		opt.PollInterval = defaultPollInterval
	}

	client := newACMEClient(opt.DirectoryURL, opt.Client, opt.AccountKey, opt.AccountURL)
	defer func() { accountURL = client.accountURL }()

	if err := client.ensureAccount(ctx, opt.Email); err != nil {
		return nil, nil, client.accountURL, err
	}
	opt.Logf("ACME 账户就绪，正在创建订单…")

	order, orderURL, err := client.newOrder(ctx, opt.Domains)
	if err != nil {
		return nil, nil, client.accountURL, err
	}

	for _, authzURL := range order.Authorizations {
		authz, err := client.getAuthorization(ctx, authzURL)
		if err != nil {
			return nil, nil, client.accountURL, err
		}
		if authz.Status == "valid" {
			opt.Logf("%s 已完成验证，跳过", authz.Identifier.Value)
			continue
		}
		if authz.Status != "pending" {
			return nil, nil, client.accountURL, fmt.Errorf("域名 %s 的授权状态异常：%s", authz.Identifier.Value, authz.Status)
		}
		var chal *acmeChallenge
		for i := range authz.Challenges {
			if authz.Challenges[i].Type == "dns-01" {
				chal = &authz.Challenges[i]
				break
			}
		}
		if chal == nil {
			return nil, nil, client.accountURL, fmt.Errorf("CA 未为 %s 提供 dns-01 验证方式", authz.Identifier.Value)
		}
		if chal.Token == "" {
			return nil, nil, client.accountURL, errors.New("ACME 验证令牌为空")
		}

		host := strings.TrimPrefix(challengeFQDN(authz.Identifier.Value), "_acme-challenge.")
		fqdn := challengeFQDN(authz.Identifier.Value)
		value := dns01TXTValue(chal.Token, client.thumbprint())

		opt.Logf("为 %s 添加 DNS 验证记录：%s", host, fqdn)
		recordID, err := opt.Presenter.Present(ctx, fqdn, value)
		if err != nil {
			return nil, nil, client.accountURL, fmt.Errorf("添加 DNS 验证记录失败：%w", err)
		}

		verifyErr := func() error {
			defer func() {
				cctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				if cerr := opt.Presenter.Cleanup(cctx, fqdn, recordID, value); cerr != nil {
					opt.Logf("清理 DNS 验证记录失败（%s）：%v", fqdn, cerr)
				}
			}()
			if err := waitForTXT(ctx, opt.LookupTXT, fqdn, value, opt.PropagationTimeout, opt.PropagationPoll, opt.Logf); err != nil {
				return err
			}
			if err := client.respondChallenge(ctx, chal.URL); err != nil {
				return err
			}
			opt.Logf("已通知 CA 验证 %s，等待验证结果…", host)
			return client.pollAuthorization(ctx, authzURL, opt.AuthzTimeout, opt.PollInterval)
		}()
		if verifyErr != nil {
			return nil, nil, client.accountURL, verifyErr
		}
		opt.Logf("%s 域名验证通过", host)
	}

	opt.Logf("域名验证全部通过，正在签发证书…")
	chainPEM, keyPEM, err = client.finalizeOrder(ctx, orderURL, order.Finalize, opt.Domains, opt.OrderTimeout, opt.PollInterval)
	if err != nil {
		return nil, nil, client.accountURL, err
	}
	return chainPEM, keyPEM, client.accountURL, nil
}

// ---- account key / account URL persistence ----

func loadOrCreateAccountKey(path string) (*ecdsa.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err == nil {
		block, _ := pem.Decode(raw)
		if block == nil {
			return nil, errors.New("ACME 账户密钥文件损坏")
		}
		if k, perr := x509.ParseECPrivateKey(block.Bytes); perr == nil {
			return k, nil
		}
		if k, perr := x509.ParsePKCS8PrivateKey(block.Bytes); perr == nil {
			if ek, ok := k.(*ecdsa.PrivateKey); ok {
				return ek, nil
			}
		}
		return nil, errors.New("ACME 账户密钥格式无法识别")
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := atomicWriteFile(path, pemBytes, 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

type acmeAccountsFile struct {
	Accounts map[string]string `json:"accounts"`
}

func loadACMEAccounts(path string) map[string]string {
	out := map[string]string{}
	raw, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	var f acmeAccountsFile
	if json.Unmarshal(raw, &f) == nil && f.Accounts != nil {
		return f.Accounts
	}
	return out
}

func saveACMEAccounts(path string, accounts map[string]string) error {
	raw, err := json.MarshalIndent(acmeAccountsFile{Accounts: accounts}, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(path, append(raw, '\n'), 0o600)
}
