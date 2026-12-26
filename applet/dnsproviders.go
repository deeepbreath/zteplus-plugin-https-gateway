package applet

// DNS-01 TXT record providers for Cloudflare, Alibaba Cloud DNS and Tencent DNSPod.
// Signing helpers adapted from ZTEPlus official ddns plugin (MIT).

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultCloudflareBaseURL = "https://api.cloudflare.com"
	defaultAliDNSBaseURL     = "https://alidns.aliyuncs.com/"
	defaultDNSPodBaseURL     = "https://dnspod.tencentcloudapi.com/"
)

// providerEndpoints holds injectable endpoints and clock for tests.
type providerEndpoints struct {
	CloudflareBaseURL string
	AliDNSBaseURL     string
	DNSPodBaseURL     string
	Client            *http.Client
	Now               func() time.Time
}

func (e *providerEndpoints) client() *http.Client {
	if e != nil && e.Client != nil {
		return e.Client
	}
	return defaultOutboundHTTPClient()
}

func (e *providerEndpoints) now() time.Time {
	if e != nil && e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *providerEndpoints) cfBase() string {
	if e != nil && strings.TrimSpace(e.CloudflareBaseURL) != "" {
		return strings.TrimRight(e.CloudflareBaseURL, "/")
	}
	return defaultCloudflareBaseURL
}

func (e *providerEndpoints) aliBase() string {
	if e != nil && strings.TrimSpace(e.AliDNSBaseURL) != "" {
		return e.AliDNSBaseURL
	}
	return defaultAliDNSBaseURL
}

func (e *providerEndpoints) dnspodBase() string {
	if e != nil && strings.TrimSpace(e.DNSPodBaseURL) != "" {
		return e.DNSPodBaseURL
	}
	return defaultDNSPodBaseURL
}

// dnsPresenter creates and removes one TXT record for an ACME DNS-01 challenge.
type dnsPresenter interface {
	Present(ctx context.Context, fqdn, value string) (recordID string, err error)
	Cleanup(ctx context.Context, fqdn, recordID, value string) error
}

func newDNSPresenter(cfg Config, ep *providerEndpoints) (dnsPresenter, error) {
	if ep == nil {
		ep = &providerEndpoints{}
	}
	switch cfg.DNSProvider {
	case ProviderCloudflare:
		if strings.TrimSpace(cfg.CloudflareToken) == "" {
			return nil, errors.New("缺少 Cloudflare API Token")
		}
		return &cfPresenter{
			ep:     ep,
			token:  strings.TrimSpace(cfg.CloudflareToken),
			zoneID: strings.TrimSpace(cfg.CloudflareZoneID),
			zone:   strings.TrimSpace(cfg.CloudflareZone),
			zones:  map[string]string{},
		}, nil
	case ProviderAliDNS:
		if strings.TrimSpace(cfg.AliAccessKey) == "" || strings.TrimSpace(cfg.AliAccessSecret) == "" {
			return nil, errors.New("缺少阿里云 AccessKey ID 或 AccessKey Secret")
		}
		return &aliPresenter{
			ep:   ep,
			ak:   strings.TrimSpace(cfg.AliAccessKey),
			sk:   strings.TrimSpace(cfg.AliAccessSecret),
			zone: strings.TrimSpace(cfg.AliZone),
		}, nil
	case ProviderDNSPod:
		if strings.TrimSpace(cfg.DNSPodSecretID) == "" || strings.TrimSpace(cfg.DNSPodSecretKey) == "" {
			return nil, errors.New("缺少腾讯云 SecretId 或 SecretKey")
		}
		return &dnspodPresenter{
			ep:   ep,
			id:   strings.TrimSpace(cfg.DNSPodSecretID),
			key:  strings.TrimSpace(cfg.DNSPodSecretKey),
			zone: strings.TrimSpace(cfg.DNSPodZone),
		}, nil
	default:
		return nil, fmt.Errorf("不支持的 DNS 服务商：%s", cfg.DNSProvider)
	}
}

// ---- Cloudflare API v4 ----

type cfAPIError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func cfErrorText(errs []cfAPIError, status int) string {
	if len(errs) > 0 && errs[0].Message != "" {
		return fmt.Sprintf("Cloudflare 接口错误（%d）：%s", errs[0].Code, errs[0].Message)
	}
	return fmt.Sprintf("Cloudflare 请求失败（HTTP %d）", status)
}

func cfDoJSON(ctx context.Context, client *http.Client, method, endpoint, token string, body any, out any) (int, error) {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, rdr)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, formatNetErr("连接 Cloudflare 接口失败", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, fmt.Errorf("读取 Cloudflare 响应失败")
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.StatusCode, fmt.Errorf("解析 Cloudflare 响应失败（HTTP %d）", resp.StatusCode)
		}
	}
	return resp.StatusCode, nil
}

type cfPresenter struct {
	ep     *providerEndpoints
	token  string
	zoneID string
	zone   string

	mu    sync.Mutex
	zones map[string]string // fqdn -> zoneID cache
}

func (p *cfPresenter) zoneFor(ctx context.Context, fqdn string) (string, error) {
	if p.zoneID != "" {
		return p.zoneID, nil
	}
	p.mu.Lock()
	if id, ok := p.zones[fqdn]; ok {
		p.mu.Unlock()
		return id, nil
	}
	p.mu.Unlock()

	host := strings.TrimPrefix(strings.ToLower(fqdn), "_acme-challenge.")
	base := p.ep.cfBase()
	for _, cand := range candidateZones(host, p.zone) {
		var zr struct {
			Success bool         `json:"success"`
			Errors  []cfAPIError `json:"errors"`
			Result  []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"result"`
		}
		u := base + "/client/v4/zones?name=" + url.QueryEscape(cand)
		status, err := cfDoJSON(ctx, p.ep.client(), http.MethodGet, u, p.token, nil, &zr)
		if err != nil {
			return "", err
		}
		if status >= 400 || !zr.Success {
			return "", fmt.Errorf("%s", cfErrorText(zr.Errors, status))
		}
		if len(zr.Result) > 0 && zr.Result[0].ID != "" {
			p.mu.Lock()
			p.zones[fqdn] = zr.Result[0].ID
			p.mu.Unlock()
			return zr.Result[0].ID, nil
		}
	}
	return "", fmt.Errorf("未找到 %s 对应的 Cloudflare Zone，请检查 Token 权限或填写根域名覆盖", host)
}

func (p *cfPresenter) Present(ctx context.Context, fqdn, value string) (string, error) {
	zoneID, err := p.zoneFor(ctx, fqdn)
	if err != nil {
		return "", err
	}
	payload := map[string]any{
		"type":    "TXT",
		"name":    fqdn,
		"content": value,
		"ttl":     120,
	}
	var out struct {
		Success bool         `json:"success"`
		Errors  []cfAPIError `json:"errors"`
		Result  struct {
			ID string `json:"id"`
		} `json:"result"`
	}
	u := fmt.Sprintf("%s/client/v4/zones/%s/dns_records", p.ep.cfBase(), url.PathEscape(zoneID))
	status, err := cfDoJSON(ctx, p.ep.client(), http.MethodPost, u, p.token, payload, &out)
	if err != nil {
		return "", err
	}
	if status >= 400 || !out.Success {
		return "", fmt.Errorf("%s", cfErrorText(out.Errors, status))
	}
	if out.Result.ID == "" {
		return "", errors.New("Cloudflare 未返回记录 ID")
	}
	return out.Result.ID, nil
}

func (p *cfPresenter) Cleanup(ctx context.Context, fqdn, recordID, _ string) error {
	if recordID == "" {
		return nil
	}
	zoneID, err := p.zoneFor(ctx, fqdn)
	if err != nil {
		return err
	}
	var out struct {
		Success bool         `json:"success"`
		Errors  []cfAPIError `json:"errors"`
	}
	u := fmt.Sprintf("%s/client/v4/zones/%s/dns_records/%s", p.ep.cfBase(), url.PathEscape(zoneID), url.PathEscape(recordID))
	status, err := cfDoJSON(ctx, p.ep.client(), http.MethodDelete, u, p.token, nil, &out)
	if err != nil {
		return err
	}
	if status == http.StatusNotFound {
		return nil
	}
	if status >= 400 || !out.Success {
		return fmt.Errorf("%s", cfErrorText(out.Errors, status))
	}
	return nil
}

// ---- AliDNS RPC API v2015-01-09 (HMAC-SHA1) ----

func alidnsEncode(s string) string {
	esc := url.QueryEscape(s)
	esc = strings.ReplaceAll(esc, "+", "%20")
	esc = strings.ReplaceAll(esc, "*", "%2A")
	esc = strings.ReplaceAll(esc, "%7E", "~")
	return esc
}

func alidnsSign(method string, params map[string]string, accessSecret string) (canonicalQuery, signature string) {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, alidnsEncode(k)+"="+alidnsEncode(params[k]))
	}
	canonicalQuery = strings.Join(parts, "&")
	stringToSign := strings.ToUpper(method) + "&" + alidnsEncode("/") + "&" + alidnsEncode(canonicalQuery)
	mac := hmac.New(sha1.New, []byte(accessSecret+"&"))
	_, _ = mac.Write([]byte(stringToSign))
	signature = base64.StdEncoding.EncodeToString(mac.Sum(nil))
	return canonicalQuery, signature
}

func randomNonce() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func alidnsCall(ctx context.Context, ep *providerEndpoints, accessKey, accessSecret, action string, extra map[string]string, out any) error {
	params := map[string]string{
		"Action":           action,
		"Format":           "JSON",
		"Version":          "2015-01-09",
		"AccessKeyId":      strings.TrimSpace(accessKey),
		"SignatureMethod":  "HMAC-SHA1",
		"Timestamp":        ep.now().UTC().Format("2006-01-02T15:04:05Z"),
		"SignatureVersion": "1.0",
		"SignatureNonce":   randomNonce(),
	}
	for k, v := range extra {
		params[k] = v
	}
	canonical, sig := alidnsSign(http.MethodGet, params, strings.TrimSpace(accessSecret))
	sep := "?"
	base := ep.aliBase()
	if strings.Contains(base, "?") {
		sep = "&"
	}
	fullURL := base + sep + canonical + "&Signature=" + alidnsEncode(sig)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return err
	}
	resp, err := ep.client().Do(req)
	if err != nil {
		return formatNetErr("连接阿里云 DNS 接口失败", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("读取阿里云 DNS 响应失败")
	}
	var errResp struct {
		Code    string `json:"Code"`
		Message string `json:"Message"`
	}
	_ = json.Unmarshal(data, &errResp)
	if resp.StatusCode >= 400 || errResp.Code != "" {
		if errResp.Code != "" {
			return fmt.Errorf("阿里云 DNS 错误（%s）：%s", errResp.Code, errResp.Message)
		}
		return fmt.Errorf("阿里云 DNS 请求失败（HTTP %d）", resp.StatusCode)
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("解析阿里云 DNS 响应失败")
		}
	}
	return nil
}

type aliPresenter struct {
	ep   *providerEndpoints
	ak   string
	sk   string
	zone string
}

func (p *aliPresenter) Present(ctx context.Context, fqdn, value string) (string, error) {
	zone, rr, err := splitACMEZone(fqdn, p.zone)
	if err != nil {
		return "", err
	}
	var out struct {
		RecordId string `json:"RecordId"`
	}
	err = alidnsCall(ctx, p.ep, p.ak, p.sk, "AddDomainRecord", map[string]string{
		"DomainName": zone,
		"RR":         rr,
		"Type":       "TXT",
		"Value":      value,
		"TTL":        "600",
	}, &out)
	if err != nil {
		return "", err
	}
	if out.RecordId == "" {
		return "", errors.New("阿里云 DNS 未返回记录 ID")
	}
	return out.RecordId, nil
}

func (p *aliPresenter) Cleanup(ctx context.Context, _ string, recordID, _ string) error {
	if recordID == "" {
		return nil
	}
	return alidnsCall(ctx, p.ep, p.ak, p.sk, "DeleteDomainRecord", map[string]string{
		"RecordId": recordID,
	}, nil)
}

// ---- DNSPod Tencent Cloud API v3 (TC3-HMAC-SHA256) ----

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

func tc3Sign(secretID, secretKey, service, host, action string, payload []byte, now time.Time) (authorization, timestamp string) {
	ts := now.UTC().Unix()
	timestamp = strconv.FormatInt(ts, 10)
	date := now.UTC().Format("2006-01-02")

	contentType := "application/json; charset=utf-8"
	canonicalHeaders := fmt.Sprintf("content-type:%s\nhost:%s\nx-tc-action:%s\n",
		contentType, strings.ToLower(host), strings.ToLower(action))
	signedHeaders := "content-type;host;x-tc-action"
	canonicalRequest := "POST\n/\n\n" + canonicalHeaders + "\n" + signedHeaders + "\n" + sha256Hex(payload)

	credentialScope := fmt.Sprintf("%s/%s/tc3_request", date, service)
	stringToSign := "TC3-HMAC-SHA256\n" + timestamp + "\n" + credentialScope + "\n" + sha256Hex([]byte(canonicalRequest))

	secretDate := hmacSHA256([]byte("TC3"+secretKey), []byte(date))
	secretService := hmacSHA256(secretDate, []byte(service))
	secretSigning := hmacSHA256(secretService, []byte("tc3_request"))
	signature := hex.EncodeToString(hmacSHA256(secretSigning, []byte(stringToSign)))

	authorization = fmt.Sprintf("TC3-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		secretID, credentialScope, signedHeaders, signature)
	return authorization, timestamp
}

type dnspodErrPayload struct {
	Code    string `json:"Code"`
	Message string `json:"Message"`
}

func dnspodCall(ctx context.Context, ep *providerEndpoints, secretID, secretKey, action string, body any, out any) (*dnspodErrPayload, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	endpoint := ep.dnspodBase()
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("DNSPod 接口地址无效")
	}
	auth, ts := tc3Sign(strings.TrimSpace(secretID), strings.TrimSpace(secretKey), "dnspod", u.Host, action, payload, ep.now())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Authorization", auth)
	req.Header.Set("X-TC-Action", action)
	req.Header.Set("X-TC-Version", "2021-03-23")
	req.Header.Set("X-TC-Timestamp", ts)
	req.Host = u.Host

	resp, err := ep.client().Do(req)
	if err != nil {
		return nil, formatNetErr("连接腾讯云 DNSPod 接口失败", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("读取腾讯云 DNSPod 响应失败")
	}
	var env struct {
		Response struct {
			Error *dnspodErrPayload `json:"Error"`
		} `json:"Response"`
	}
	if len(data) > 0 {
		_ = json.Unmarshal(data, &env)
	}
	if env.Response.Error != nil {
		return env.Response.Error, nil
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("腾讯云 DNSPod 请求失败（HTTP %d）", resp.StatusCode)
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return nil, fmt.Errorf("解析腾讯云 DNSPod 响应失败")
		}
	}
	return nil, nil
}

type dnspodPresenter struct {
	ep   *providerEndpoints
	id   string
	key  string
	zone string
}

func (p *dnspodPresenter) Present(ctx context.Context, fqdn, value string) (string, error) {
	zone, rr, err := splitACMEZone(fqdn, p.zone)
	if err != nil {
		return "", err
	}
	var out struct {
		Response struct {
			RecordId uint64 `json:"RecordId"`
		} `json:"Response"`
	}
	apiErr, err := dnspodCall(ctx, p.ep, p.id, p.key, "CreateRecord", map[string]any{
		"Domain":     zone,
		"SubDomain":  rr,
		"RecordType": "TXT",
		"RecordLine": "默认",
		"Value":      value,
		"TTL":        600,
	}, &out)
	if err != nil {
		return "", err
	}
	if apiErr != nil {
		return "", fmt.Errorf("腾讯云 DNSPod 错误（%s）：%s", apiErr.Code, apiErr.Message)
	}
	if out.Response.RecordId == 0 {
		return "", errors.New("腾讯云 DNSPod 未返回记录 ID")
	}
	return strconv.FormatUint(out.Response.RecordId, 10), nil
}

func (p *dnspodPresenter) Cleanup(ctx context.Context, fqdn, recordID, _ string) error {
	if recordID == "" {
		return nil
	}
	zone, _, err := splitACMEZone(fqdn, p.zone)
	if err != nil {
		return err
	}
	id, err := strconv.ParseUint(recordID, 10, 64)
	if err != nil {
		return fmt.Errorf("DNSPod 记录 ID 无效")
	}
	apiErr, err := dnspodCall(ctx, p.ep, p.id, p.key, "DeleteRecord", map[string]any{
		"Domain":   zone,
		"RecordId": id,
	}, nil)
	if err != nil {
		return err
	}
	if apiErr != nil && apiErr.Code != "ResourceNotFound.NoDataOfRecord" {
		return fmt.Errorf("腾讯云 DNSPod 错误（%s）：%s", apiErr.Code, apiErr.Message)
	}
	return nil
}
