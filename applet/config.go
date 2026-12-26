package applet

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
)

const (
	// CertModeACME issues and renews certificates automatically through ACME DNS-01.
	CertModeACME = "acme"
	// CertModeManual uses a certificate chain and private key pasted by the owner.
	CertModeManual = "manual"

	ACMEEnvProduction = "production"
	ACMEEnvStaging    = "staging"
	ACMEEnvCustom     = "custom"

	ProviderCloudflare = "cloudflare"
	ProviderAliDNS     = "alidns"
	ProviderDNSPod     = "dnspod"

	// secretClearValue tells the config API to erase a stored secret explicitly.
	secretClearValue = "__clear__"

	defaultHTTPSPort = 443
	defaultUpstream  = "http://127.0.0.1:9099"
	defaultRenewDays = 30
	defaultAdminPort = 9113

	panelPort = 9099

	maxDomains      = 20
	maxAllowedCIDRs = 32
	minRenewDays    = 7
	maxRenewDays    = 60
	minBasicPassLen = 8
)

const (
	letsEncryptDirectory        = "https://acme-v02.api.letsencrypt.org/directory"
	letsEncryptStagingDirectory = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// Config is the persistent plugin configuration stored in state.json (0600).
type Config struct {
	CertMode      string   `json:"cert_mode"`
	Domains       []string `json:"domains"`
	ACMEEnv       string   `json:"acme_env"`
	ACMEDirectory string   `json:"acme_directory"`
	ACMEEmail     string   `json:"acme_email"`
	RenewDays     int      `json:"renew_days"`
	AutoRenew     bool     `json:"auto_renew"`

	DNSProvider string `json:"dns_provider"`

	CloudflareToken  string `json:"cloudflare_token,omitempty"`
	CloudflareZoneID string `json:"cloudflare_zone_id"`
	CloudflareZone   string `json:"cloudflare_zone"`

	AliAccessKey    string `json:"ali_access_key"`
	AliAccessSecret string `json:"ali_access_secret,omitempty"`
	AliZone         string `json:"ali_zone"`

	DNSPodSecretID  string `json:"dnspod_secret_id"`
	DNSPodSecretKey string `json:"dnspod_secret_key,omitempty"`
	DNSPodZone      string `json:"dnspod_zone"`

	HTTPSPort        int    `json:"https_port"`
	HTTPRedirectPort int    `json:"http_redirect_port"`
	Upstream         string `json:"upstream"`

	AllowedCIDRs  []string `json:"allowed_cidrs"`
	BasicAuthUser string   `json:"basic_auth_user"`
	BasicAuthPass string   `json:"basic_auth_pass,omitempty"`
	HSTS          bool     `json:"hsts"`
	SecureCookie  bool     `json:"secure_cookie"`
}

// ConfigView is the redacted configuration returned by the admin API.
type ConfigView struct {
	CertMode      string   `json:"cert_mode"`
	Domains       []string `json:"domains"`
	ACMEEnv       string   `json:"acme_env"`
	ACMEDirectory string   `json:"acme_directory"`
	ACMEEmail     string   `json:"acme_email"`
	RenewDays     int      `json:"renew_days"`
	AutoRenew     bool     `json:"auto_renew"`

	DNSProvider string `json:"dns_provider"`

	CloudflareTokenSet  bool   `json:"cloudflare_token_set"`
	CloudflareTokenHint string `json:"cloudflare_token_hint"`
	CloudflareZoneID    string `json:"cloudflare_zone_id"`
	CloudflareZone      string `json:"cloudflare_zone"`

	AliAccessKey        string `json:"ali_access_key"`
	AliAccessSecretSet  bool   `json:"ali_access_secret_set"`
	AliAccessSecretHint string `json:"ali_access_secret_hint"`
	AliZone             string `json:"ali_zone"`

	DNSPodSecretID      string `json:"dnspod_secret_id"`
	DNSPodSecretKeySet  bool   `json:"dnspod_secret_key_set"`
	DNSPodSecretKeyHint string `json:"dnspod_secret_key_hint"`
	DNSPodZone          string `json:"dnspod_zone"`

	HTTPSPort        int    `json:"https_port"`
	HTTPRedirectPort int    `json:"http_redirect_port"`
	Upstream         string `json:"upstream"`

	AllowedCIDRs      []string `json:"allowed_cidrs"`
	BasicAuthUser     string   `json:"basic_auth_user"`
	BasicAuthPassSet  bool     `json:"basic_auth_pass_set"`
	BasicAuthPassHint string   `json:"basic_auth_pass_hint"`
	HSTS              bool     `json:"hsts"`
	SecureCookie      bool     `json:"secure_cookie"`
}

// DefaultConfig returns a safe starting point: HTTPS on 443 proxying to the panel.
func DefaultConfig() Config {
	return Config{
		CertMode:         CertModeACME,
		Domains:          []string{},
		ACMEEnv:          ACMEEnvProduction,
		RenewDays:        defaultRenewDays,
		AutoRenew:        true,
		DNSProvider:      ProviderCloudflare,
		HTTPSPort:        defaultHTTPSPort,
		HTTPRedirectPort: 0,
		Upstream:         defaultUpstream,
		AllowedCIDRs:     []string{},
		HSTS:             true,
		SecureCookie:     true,
	}
}

var (
	bearerTokenRE = regexp.MustCompile(`(?i)Bearer\s+[A-Za-z0-9._\-+/=]+`)
	acmeEmailRE   = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)
	hostHeaderRE  = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]{0,253}[a-z0-9])?$`)
	domainLabelRE = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	multiTLDs     = map[string]bool{
		"com.cn": true, "net.cn": true, "org.cn": true, "gov.cn": true, "edu.cn": true, "ac.cn": true,
		"co.uk": true, "org.uk": true, "gov.uk": true, "ac.uk": true,
		"co.jp": true, "ne.jp": true, "or.jp": true,
		"com.hk": true, "edu.hk": true, "org.hk": true,
		"com.tw": true, "org.tw": true, "net.tw": true,
		"com.au": true, "net.au": true, "org.au": true,
		"com.br": true, "com.sg": true, "co.kr": true,
	}
)

// AdminPortFromEnv returns the plugin admin UI port injected by the host.
func AdminPortFromEnv() int {
	v := strings.TrimSpace(os.Getenv("RPKG_ADMIN_PORT"))
	if p, err := strconv.Atoi(v); err == nil && p >= 1 && p <= 65535 {
		return p
	}
	return defaultAdminPort
}

// Normalize trims, canonicalizes and validates the configuration in place.
func (c *Config) Normalize() error {
	c.CertMode = strings.ToLower(strings.TrimSpace(c.CertMode))
	if c.CertMode == "" {
		c.CertMode = CertModeACME
	}
	switch c.CertMode {
	case CertModeACME, CertModeManual:
	default:
		return fmt.Errorf("不支持的证书来源：%s", c.CertMode)
	}

	c.ACMEEnv = strings.ToLower(strings.TrimSpace(c.ACMEEnv))
	if c.ACMEEnv == "" {
		c.ACMEEnv = ACMEEnvProduction
	}
	switch c.ACMEEnv {
	case ACMEEnvProduction, ACMEEnvStaging, ACMEEnvCustom:
	default:
		return fmt.Errorf("不支持的 ACME 环境：%s", c.ACMEEnv)
	}
	c.ACMEDirectory = strings.TrimSpace(c.ACMEDirectory)
	if c.ACMEEnv == ACMEEnvCustom {
		if c.ACMEDirectory == "" {
			return fmt.Errorf("选择自定义 ACME 目录时必须填写目录地址")
		}
		if err := validateACMEDirectoryURL(c.ACMEDirectory); err != nil {
			return err
		}
	}
	c.ACMEEmail = strings.TrimSpace(c.ACMEEmail)
	if c.ACMEEmail != "" {
		if len(c.ACMEEmail) > 254 || !acmeEmailRE.MatchString(c.ACMEEmail) {
			return fmt.Errorf("邮箱格式无效：%s", c.ACMEEmail)
		}
	}

	if c.RenewDays == 0 {
		c.RenewDays = defaultRenewDays
	}
	if c.RenewDays < minRenewDays || c.RenewDays > maxRenewDays {
		return fmt.Errorf("续期提前天数需在 %d–%d 之间", minRenewDays, maxRenewDays)
	}

	c.DNSProvider = strings.ToLower(strings.TrimSpace(c.DNSProvider))
	if c.DNSProvider == "" {
		c.DNSProvider = ProviderCloudflare
	}
	switch c.DNSProvider {
	case ProviderCloudflare, ProviderAliDNS, ProviderDNSPod:
	default:
		return fmt.Errorf("不支持的 DNS 服务商：%s", c.DNSProvider)
	}

	// Domains: dedupe, lowercase, validate (wildcard only as the first label).
	domains := make([]string, 0, len(c.Domains))
	seen := map[string]bool{}
	for _, raw := range c.Domains {
		d, err := normalizeDomain(raw)
		if err != nil {
			return err
		}
		if seen[d] {
			continue
		}
		seen[d] = true
		domains = append(domains, d)
	}
	if len(domains) > maxDomains {
		return fmt.Errorf("域名数量不能超过 %d 个", maxDomains)
	}
	c.Domains = domains

	// DNS provider credentials.
	c.CloudflareToken = strings.TrimSpace(c.CloudflareToken)
	c.CloudflareZoneID = strings.TrimSpace(c.CloudflareZoneID)
	if c.CloudflareZone = strings.TrimSpace(c.CloudflareZone); c.CloudflareZone != "" {
		z, err := normalizeDomain(c.CloudflareZone)
		if err != nil {
			return fmt.Errorf("Cloudflare 根域名无效：%w", err)
		}
		c.CloudflareZone = z
	}
	c.AliAccessKey = strings.TrimSpace(c.AliAccessKey)
	c.AliAccessSecret = strings.TrimSpace(c.AliAccessSecret)
	if c.AliZone = strings.TrimSpace(c.AliZone); c.AliZone != "" {
		z, err := normalizeDomain(c.AliZone)
		if err != nil {
			return fmt.Errorf("阿里云根域名无效：%w", err)
		}
		c.AliZone = z
	}
	c.DNSPodSecretID = strings.TrimSpace(c.DNSPodSecretID)
	c.DNSPodSecretKey = strings.TrimSpace(c.DNSPodSecretKey)
	if c.DNSPodZone = strings.TrimSpace(c.DNSPodZone); c.DNSPodZone != "" {
		z, err := normalizeDomain(c.DNSPodZone)
		if err != nil {
			return fmt.Errorf("DNSPod 根域名无效：%w", err)
		}
		c.DNSPodZone = z
	}

	// Listeners.
	if c.HTTPSPort == 0 {
		c.HTTPSPort = defaultHTTPSPort
	}
	if c.HTTPSPort < 1 || c.HTTPSPort > 65535 {
		return fmt.Errorf("HTTPS 端口需在 1–65535 之间")
	}
	if c.HTTPRedirectPort < 0 || c.HTTPRedirectPort > 65535 {
		return fmt.Errorf("HTTP 跳转端口需在 0–65535 之间（0 表示关闭）")
	}
	if c.HTTPRedirectPort > 0 && c.HTTPRedirectPort == c.HTTPSPort {
		return fmt.Errorf("HTTP 跳转端口不能与 HTTPS 端口相同")
	}
	adminPort := AdminPortFromEnv()
	for _, p := range []int{c.HTTPSPort, c.HTTPRedirectPort} {
		if p == 0 {
			continue
		}
		if p == panelPort {
			return fmt.Errorf("%d 为 ZTEPlus 面板端口，请使用其他端口", p)
		}
		if p == adminPort {
			return fmt.Errorf("%d 为本插件管理界面端口，请使用其他端口", p)
		}
	}

	// Reverse proxy upstream.
	c.Upstream = strings.TrimSpace(c.Upstream)
	if c.Upstream == "" {
		c.Upstream = defaultUpstream
	}
	u, err := url.Parse(c.Upstream)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("反向代理目标必须是有效的 http/https 地址，例如 http://127.0.0.1:9099")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("反向代理目标不能包含账号、查询参数或锚点")
	}
	if u.Path == "/" {
		u.Path = ""
	}
	c.Upstream = strings.TrimRight(u.String(), "/")

	// Access control.
	cidrs := make([]string, 0, len(c.AllowedCIDRs))
	seenCIDR := map[string]bool{}
	for _, raw := range c.AllowedCIDRs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		norm, err := normalizeCIDR(s)
		if err != nil {
			return err
		}
		if seenCIDR[norm] {
			continue
		}
		seenCIDR[norm] = true
		cidrs = append(cidrs, norm)
	}
	if len(cidrs) > maxAllowedCIDRs {
		return fmt.Errorf("允许访问的网段不能超过 %d 条", maxAllowedCIDRs)
	}
	c.AllowedCIDRs = cidrs

	// Optional extra Basic Auth layer.
	c.BasicAuthUser = strings.TrimSpace(c.BasicAuthUser)
	if c.BasicAuthPass == secretClearValue {
		c.BasicAuthPass = ""
	}
	if c.BasicAuthUser == "" {
		if c.BasicAuthPass != "" {
			return fmt.Errorf("填写 Basic Auth 密码前请先填写用户名")
		}
	} else {
		if len(c.BasicAuthUser) > 64 || strings.ContainsAny(c.BasicAuthUser, ": \t\r\n") {
			return fmt.Errorf("Basic Auth 用户名不能包含冒号或空白字符")
		}
		if c.BasicAuthPass == "" {
			return fmt.Errorf("已填写 Basic Auth 用户名，请同时填写密码（至少 %d 位）", minBasicPassLen)
		}
		if len(c.BasicAuthPass) < minBasicPassLen || len(c.BasicAuthPass) > 128 {
			return fmt.Errorf("Basic Auth 密码长度需在 %d–128 位之间", minBasicPassLen)
		}
	}

	return nil
}

func validateACMEDirectoryURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("ACME 目录地址格式无效")
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" {
		host := strings.ToLower(u.Hostname())
		if host == "127.0.0.1" || host == "localhost" || host == "::1" {
			return nil
		}
	}
	return fmt.Errorf("ACME 目录地址必须使用 https")
}

// ACMEDirectoryURL resolves the effective ACME directory URL.
func (c Config) ACMEDirectoryURL() string {
	switch c.ACMEEnv {
	case ACMEEnvStaging:
		return letsEncryptStagingDirectory
	case ACMEEnvCustom:
		return strings.TrimSpace(c.ACMEDirectory)
	default:
		return letsEncryptDirectory
	}
}

// IsStaging reports whether the configured ACME directory is a test directory.
func (c Config) IsStaging() bool {
	if c.ACMEEnv == ACMEEnvStaging {
		return true
	}
	if c.ACMEEnv == ACMEEnvCustom {
		return strings.Contains(strings.ToLower(c.ACMEDirectory), "staging")
	}
	return false
}

// normalizeDomain lowercases and validates a DNS name; a leading "*." label is allowed.
func normalizeDomain(raw string) (string, error) {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if d == "" {
		return "", fmt.Errorf("域名不能为空")
	}
	if strings.ContainsAny(d, " \t\r\n/:?#@") {
		return "", fmt.Errorf("域名格式无效：%s", d)
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("请输入完整域名（如 router.example.com）")
	}
	for i, lbl := range labels {
		if i == 0 && lbl == "*" {
			if len(labels) < 3 {
				return "", fmt.Errorf("泛域名格式无效：%s", d)
			}
			continue
		}
		if !domainLabelRE.MatchString(lbl) {
			return "", fmt.Errorf("域名标签无效：%s", lbl)
		}
	}
	return d, nil
}

func normalizeCIDR(s string) (string, error) {
	if strings.Contains(s, "/") {
		_, nw, err := net.ParseCIDR(s)
		if err != nil {
			return "", fmt.Errorf("网段格式无效：%s", s)
		}
		return nw.String(), nil
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return "", fmt.Errorf("IP 或网段格式无效：%s", s)
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String() + "/32", nil
	}
	return ip.String() + "/128", nil
}

// splitDomain splits a normal host name into (zone, rr). It understands a small
// list of common multi-label public suffixes such as .com.cn.
func splitDomain(domain, zoneOverride string) (zone, rr string, err error) {
	d, err := normalizeDomain(domain)
	if err != nil {
		return "", "", err
	}
	if strings.TrimSpace(zoneOverride) != "" {
		z, zerr := normalizeDomain(zoneOverride)
		if zerr != nil {
			return "", "", fmt.Errorf("根域名格式无效：%w", zerr)
		}
		if d == z {
			return z, "@", nil
		}
		suffix := "." + z
		if !strings.HasSuffix(d, suffix) {
			return "", "", fmt.Errorf("域名 %s 不属于根域名 %s", d, z)
		}
		return z, strings.TrimSuffix(d, suffix), nil
	}
	labels := strings.Split(d, ".")
	keep := 2
	if len(labels) >= 3 {
		tail2 := labels[len(labels)-2] + "." + labels[len(labels)-1]
		if multiTLDs[tail2] {
			keep = 3
		}
	}
	if len(labels) <= keep {
		return d, "@", nil
	}
	return strings.Join(labels[len(labels)-keep:], "."), strings.Join(labels[:len(labels)-keep], "."), nil
}

// splitACMEZone splits _acme-challenge.<host> into (zone, rr) for DNS APIs.
func splitACMEZone(fqdn, zoneOverride string) (zone, rr string, err error) {
	fqdn = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fqdn), "."))
	host := strings.TrimPrefix(fqdn, "_acme-challenge.")
	if host == fqdn || host == "" {
		return "", "", fmt.Errorf("ACME 记录名格式无效：%s", fqdn)
	}
	zone, hostRR, err := splitDomain(host, zoneOverride)
	if err != nil {
		return "", "", err
	}
	if hostRR == "@" {
		return zone, "_acme-challenge", nil
	}
	return zone, "_acme-challenge." + hostRR, nil
}

// candidateZones yields parent domains from most specific to least specific for Cloudflare lookup.
func candidateZones(domain, zoneOverride string) []string {
	if z := strings.TrimSpace(zoneOverride); z != "" {
		if nz, err := normalizeDomain(z); err == nil {
			return []string{nz}
		}
	}
	d, err := normalizeDomain(domain)
	if err != nil {
		return nil
	}
	labels := strings.Split(d, ".")
	var out []string
	for i := 0; i <= len(labels)-2; i++ {
		if labels[i] == "*" {
			continue
		}
		out = append(out, strings.Join(labels[i:], "."))
	}
	return out
}

// acmeConfigIssues lists what is missing before an ACME certificate can be requested.
func acmeConfigIssues(c Config) []string {
	var issues []string
	if len(c.Domains) == 0 {
		issues = append(issues, "尚未填写域名")
	}
	if c.ACMEEnv == ACMEEnvCustom && strings.TrimSpace(c.ACMEDirectory) == "" {
		issues = append(issues, "尚未填写自定义 ACME 目录地址")
	}
	switch c.DNSProvider {
	case ProviderCloudflare:
		if strings.TrimSpace(c.CloudflareToken) == "" {
			issues = append(issues, "尚未填写 Cloudflare API Token")
		}
	case ProviderAliDNS:
		if strings.TrimSpace(c.AliAccessKey) == "" || strings.TrimSpace(c.AliAccessSecret) == "" {
			issues = append(issues, "尚未填写阿里云 AccessKey ID / AccessKey Secret")
		}
	case ProviderDNSPod:
		if strings.TrimSpace(c.DNSPodSecretID) == "" || strings.TrimSpace(c.DNSPodSecretKey) == "" {
			issues = append(issues, "尚未填写腾讯云 SecretId / SecretKey")
		}
	default:
		issues = append(issues, "尚未选择 DNS 服务商")
	}
	return issues
}

func configReadyForACME(c Config) bool {
	return len(acmeConfigIssues(c)) == 0
}

// mergeSecrets fills empty secret fields from the existing configuration.
func mergeSecrets(old, in Config) Config {
	out := in
	out.CloudflareToken = mergeSecret(old.CloudflareToken, in.CloudflareToken, true)
	out.AliAccessSecret = mergeSecret(old.AliAccessSecret, in.AliAccessSecret, true)
	out.DNSPodSecretKey = mergeSecret(old.DNSPodSecretKey, in.DNSPodSecretKey, true)
	out.BasicAuthPass = mergeSecret(old.BasicAuthPass, in.BasicAuthPass, false)
	// Clearing the username disables Basic Auth; drop any stored password along with it.
	if strings.TrimSpace(out.BasicAuthUser) == "" {
		out.BasicAuthPass = ""
	}
	return out
}

func mergeSecret(oldVal, newVal string, trim bool) string {
	if trim {
		newVal = strings.TrimSpace(newVal)
	}
	switch newVal {
	case "":
		return oldVal
	case secretClearValue:
		return ""
	default:
		return newVal
	}
}

// redactConfig produces the secret-free view returned to the browser.
func redactConfig(c Config) ConfigView {
	domains := c.Domains
	if domains == nil {
		domains = []string{}
	}
	cidrs := c.AllowedCIDRs
	if cidrs == nil {
		cidrs = []string{}
	}
	return ConfigView{
		CertMode:            c.CertMode,
		Domains:             domains,
		ACMEEnv:             c.ACMEEnv,
		ACMEDirectory:       c.ACMEDirectory,
		ACMEEmail:           c.ACMEEmail,
		RenewDays:           c.RenewDays,
		AutoRenew:           c.AutoRenew,
		DNSProvider:         c.DNSProvider,
		CloudflareTokenSet:  c.CloudflareToken != "",
		CloudflareTokenHint: maskSecret(c.CloudflareToken),
		CloudflareZoneID:    c.CloudflareZoneID,
		CloudflareZone:      c.CloudflareZone,
		AliAccessKey:        c.AliAccessKey,
		AliAccessSecretSet:  c.AliAccessSecret != "",
		AliAccessSecretHint: maskSecret(c.AliAccessSecret),
		AliZone:             c.AliZone,
		DNSPodSecretID:      c.DNSPodSecretID,
		DNSPodSecretKeySet:  c.DNSPodSecretKey != "",
		DNSPodSecretKeyHint: maskSecret(c.DNSPodSecretKey),
		DNSPodZone:          c.DNSPodZone,
		HTTPSPort:           c.HTTPSPort,
		HTTPRedirectPort:    c.HTTPRedirectPort,
		Upstream:            c.Upstream,
		AllowedCIDRs:        cidrs,
		BasicAuthUser:       c.BasicAuthUser,
		BasicAuthPassSet:    c.BasicAuthPass != "",
		BasicAuthPassHint:   maskSecret(c.BasicAuthPass),
		HSTS:                c.HSTS,
		SecureCookie:        c.SecureCookie,
	}
}

// maskSecret hides most of a credential while keeping minimal visual cues.
func maskSecret(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	r := []rune(s)
	switch {
	case len(r) <= 4:
		return "••••"
	case len(r) <= 8:
		return string(r[:1]) + "•••" + string(r[len(r)-1:])
	default:
		return string(r[:2]) + "•••" + string(r[len(r)-2:])
	}
}

// scrubSecrets removes configured secrets from log/error text.
func scrubSecrets(msg string, c Config) string {
	if msg == "" {
		return ""
	}
	out := bearerTokenRE.ReplaceAllString(msg, "Bearer ***")
	for _, secret := range []string{c.CloudflareToken, c.AliAccessSecret, c.DNSPodSecretKey, c.BasicAuthPass} {
		secret = strings.TrimSpace(secret)
		if len(secret) >= 4 {
			out = strings.ReplaceAll(out, secret, "***")
		}
	}
	return out
}
