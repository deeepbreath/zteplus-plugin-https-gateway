package applet

// Manager owns the runtime state of the plugin: configuration, the active TLS
// certificate, the HTTPS reverse proxy / HTTP redirect listeners, certificate
// issuance and the auto-renewal scheduler.

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// PluginVersion is reported in the status API and ACME User-Agent.
	PluginVersion = "1.0.0"

	issueTimeout     = 6 * time.Minute
	autoRetryGap     = 30 * time.Minute
	listenerRetryGap = 30 * time.Second
	maxCertPEMBytes  = 256 << 10
)

// ListenStatus describes the state of the public listeners.
type ListenStatus struct {
	HTTPSActive    bool   `json:"https_active"`
	HTTPSPort      int    `json:"https_port"`
	HTTPSListenErr string `json:"https_listen_error"`
	HTTPActive     bool   `json:"http_active"`
	HTTPPort       int    `json:"http_port"`
	HTTPListenErr  string `json:"http_listen_error"`
}

// Status is the JSON payload returned by GET /api/status.
type Status struct {
	Version     string       `json:"version"`
	Time        string       `json:"time"`
	Config      ConfigView   `json:"config"`
	Cert        CertInfo     `json:"cert"`
	Listen      ListenStatus `json:"listen"`
	Issuing     bool         `json:"issuing"`
	LastError   string       `json:"last_error"`
	LastAttempt string       `json:"last_attempt"`
	LastSuccess string       `json:"last_success"`
	RenewDue    bool         `json:"renew_due"`
	ACMEIssues  []string     `json:"acme_issues"`
}

// Manager is the central runtime object.
type Manager struct {
	store   *Store
	log     *ringLogger
	notify  *hostNotifier
	summary *summaryReporter
	proxy   *proxyHandler

	mu        sync.RWMutex
	cfg       Config
	cert      *tls.Certificate
	certMeta  CertMeta
	certInfo  CertInfo
	allowNets []*net.IPNet

	issuing     bool
	lastError   string
	lastAttempt time.Time
	lastSuccess time.Time

	rootCtx    context.Context
	rootCancel context.CancelFunc
	wg         sync.WaitGroup
	wake       chan struct{}

	srvMu           sync.Mutex
	listenHost      string
	httpsSrv        *http.Server
	httpSrv         *http.Server
	httpsPortActive int
	httpPortActive  int
	httpsErr        string
	httpErr         string
	httpsTriedPort  int
	httpTriedPort   int
	httpsLastTry    time.Time
	httpLastTry     time.Time
	shuttingDown    bool
}

func newManager(store *Store, logger *ringLogger) (*Manager, error) {
	cfg, err := store.LoadConfig()
	if err != nil {
		logger.warnf("%v，已回退为默认配置", err)
		cfg = DefaultConfig()
	}
	nets, err := parseAllowedCIDRs(cfg.AllowedCIDRs)
	if err != nil {
		logger.warnf("允许访问网段解析失败：%v", err)
		nets = nil
	}
	m := &Manager{
		store:     store,
		log:       logger,
		notify:    newHostNotifierFromEnv(),
		cfg:       cfg,
		allowNets: nets,
		wake:      make(chan struct{}, 1),
	}
	m.summary = newSummaryReporterFromEnv(m.buildSummary)
	m.proxy = &proxyHandler{m: m}

	// Load an existing certificate if present.
	chainPEM, keyPEM, meta, lerr := store.LoadCert()
	if lerr == nil {
		if tc, leaf, perr := parseAndCheckKeyPair(chainPEM, keyPEM); perr == nil {
			m.cert = &tc
			m.certMeta = meta
			m.certInfo = certInfo(leaf, meta, cfg.Domains, time.Now())
		} else {
			logger.errorf("已保存的证书无法加载：%v", perr)
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		logger.warnf("读取已保存证书失败：%v", lerr)
	}
	return m, nil
}

// Start launches the listeners, the renewal scheduler and the host summary reporter.
func (m *Manager) Start(ctx context.Context) {
	root, cancel := context.WithCancel(ctx)
	m.mu.Lock()
	m.rootCtx = root
	m.rootCancel = cancel
	m.mu.Unlock()

	m.refreshListeners()
	m.summary.start(root)
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		m.scheduler(root)
	}()
}

// Stop shuts down listeners and background workers.
func (m *Manager) Stop() {
	m.srvMu.Lock()
	if m.shuttingDown {
		m.srvMu.Unlock()
		return
	}
	m.shuttingDown = true
	m.srvMu.Unlock()

	m.mu.RLock()
	cancel := m.rootCancel
	m.mu.RUnlock()
	if cancel != nil {
		cancel()
	}

	m.srvMu.Lock()
	m.stopHTTPSLocked()
	m.stopHTTPLocked()
	m.srvMu.Unlock()

	m.summary.stop()
	m.wg.Wait()
}

func (m *Manager) baseContext() context.Context {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.rootCtx != nil {
		return m.rootCtx
	}
	return context.Background()
}

func (m *Manager) wakeScheduler() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Config returns a copy of the current configuration.
func (m *Manager) Config() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cfg := m.cfg
	cfg.Domains = append([]string(nil), m.cfg.Domains...)
	cfg.AllowedCIDRs = append([]string(nil), m.cfg.AllowedCIDRs...)
	return cfg
}

// Status builds the status snapshot.
func (m *Manager) Status() Status {
	m.mu.RLock()
	cfg := m.cfg
	info := m.certInfo
	issuing := m.issuing
	lastErr := m.lastError
	lastAttempt := m.lastAttempt
	lastSuccess := m.lastSuccess
	hasCert := m.cert != nil
	m.mu.RUnlock()

	m.srvMu.Lock()
	ls := ListenStatus{
		HTTPSActive:    m.httpsSrv != nil && m.httpsPortActive > 0,
		HTTPSPort:      m.httpsPortActive,
		HTTPSListenErr: m.httpsErr,
		HTTPActive:     m.httpSrv != nil && m.httpPortActive > 0,
		HTTPPort:       m.httpPortActive,
		HTTPListenErr:  m.httpErr,
	}
	m.srvMu.Unlock()
	if ls.HTTPSActive {
		ls.HTTPSPort = cfg.HTTPSPort
	}
	if ls.HTTPActive {
		ls.HTTPPort = cfg.HTTPRedirectPort
	}

	issues := acmeConfigIssues(cfg)
	if issues == nil {
		issues = []string{}
	}
	return Status{
		Version:     PluginVersion,
		Time:        time.Now().Format(time.RFC3339),
		Config:      redactConfig(cfg),
		Cert:        info,
		Listen:      ls,
		Issuing:     issuing,
		LastError:   lastErr,
		LastAttempt: timeStr(lastAttempt),
		LastSuccess: timeStr(lastSuccess),
		RenewDue:    cfg.CertMode == CertModeACME && len(issues) == 0 && renewNeeded(info, hasCert, cfg, time.Now()),
		ACMEIssues:  issues,
	}
}

// UpdateConfig validates, persists and applies a new configuration.
func (m *Manager) UpdateConfig(in Config) (ConfigView, error) {
	old := m.Config()
	merged := mergeSecrets(old, in)
	if err := merged.Normalize(); err != nil {
		return ConfigView{}, err
	}
	nets, err := parseAllowedCIDRs(merged.AllowedCIDRs)
	if err != nil {
		return ConfigView{}, err
	}
	if err := m.store.SaveConfig(merged); err != nil {
		return ConfigView{}, fmt.Errorf("保存配置失败：%w", err)
	}
	m.mu.Lock()
	m.cfg = merged
	m.allowNets = nets
	if m.cert != nil && m.cert.Leaf != nil {
		m.certInfo = certInfo(m.cert.Leaf, m.certMeta, merged.Domains, time.Now())
	}
	m.mu.Unlock()

	m.log.infof("配置已保存")
	m.refreshListeners()
	m.summary.trigger()
	m.wakeScheduler()
	return redactConfig(merged), nil
}

// StartIssue begins an asynchronous certificate issuance/renewal run.
func (m *Manager) StartIssue() error {
	m.mu.RLock()
	cfg := m.cfg
	issuing := m.issuing
	m.mu.RUnlock()
	if issuing {
		return errors.New("证书申请正在进行中，请稍候")
	}
	if cfg.CertMode != CertModeACME {
		return errors.New("当前证书来源为手动证书，请先在「自动申请」中切换为 ACME 自动申请")
	}
	if issues := acmeConfigIssues(cfg); len(issues) > 0 {
		return errors.New(strings.Join(issues, "；"))
	}

	m.mu.Lock()
	if m.issuing {
		m.mu.Unlock()
		return errors.New("证书申请正在进行中，请稍候")
	}
	m.issuing = true
	m.lastAttempt = time.Now()
	m.mu.Unlock()

	base := m.baseContext()
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		ctx, cancel := context.WithTimeout(base, issueTimeout)
		defer cancel()
		m.runIssue(ctx)
	}()
	m.summary.trigger()
	return nil
}

func (m *Manager) runIssue(ctx context.Context) {
	cfg := m.Config()
	m.log.infof("开始申请证书：%s（DNS 服务商：%s）", strings.Join(cfg.Domains, ", "), providerLabel(cfg.DNSProvider))

	chainPEM, keyPEM, err := m.issueWithACME(ctx, cfg)
	if err != nil {
		m.failIssue(cfg, "证书申请失败", err)
		return
	}
	meta := CertMeta{
		Source:        CertModeACME,
		ACMEDirectory: cfg.ACMEDirectoryURL(),
		IsStaging:     cfg.IsStaging(),
		UpdatedAt:     time.Now().Format(time.RFC3339),
	}
	if err := m.applyCert(chainPEM, keyPEM, meta); err != nil {
		m.failIssue(cfg, "证书保存失败", err)
		return
	}

	m.mu.Lock()
	m.issuing = false
	m.lastError = ""
	m.lastSuccess = time.Now()
	info := m.certInfo
	m.mu.Unlock()

	msg := fmt.Sprintf("%s，有效期至 %s（剩余 %d 天）", strings.Join(info.DNSNames, ", "), formatCertDay(info.NotAfter), info.DaysLeft)
	if info.IsStaging {
		msg += "；当前为测试证书（浏览器不受信任），正式使用请切换为生产环境后重新申请"
	}
	m.log.infof("证书签发成功：%s", msg)
	m.notify.Send(context.Background(), "HTTPS 证书已签发", msg, "info", "https-gateway-issue-ok")
	m.summary.trigger()
}

func (m *Manager) failIssue(cfg Config, title string, err error) {
	msg := scrubSecrets(err.Error(), cfg)
	m.mu.Lock()
	m.issuing = false
	m.lastError = msg
	m.mu.Unlock()
	m.log.errorf("%s：%s", title, msg)
	m.notify.Send(context.Background(), "HTTPS "+title, msg, "warn", "https-gateway-issue-error")
	m.summary.trigger()
}

func (m *Manager) issueWithACME(ctx context.Context, cfg Config) ([]byte, []byte, error) {
	presenter, err := newDNSPresenter(cfg, nil)
	if err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(m.store.acmeDir(), 0o700); err != nil {
		return nil, nil, fmt.Errorf("创建 ACME 数据目录失败：%w", err)
	}
	keyPath := filepath.Join(m.store.acmeDir(), "account.key")
	key, err := loadOrCreateAccountKey(keyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("加载 ACME 账户密钥失败：%w", err)
	}
	accountsPath := filepath.Join(m.store.acmeDir(), "accounts.json")
	accounts := loadACMEAccounts(accountsPath)
	dirURL := cfg.ACMEDirectoryURL()

	chainPEM, keyPEM, accountURL, err := acmeIssue(ctx, acmeOptions{
		DirectoryURL: dirURL,
		Email:        cfg.ACMEEmail,
		Domains:      cfg.Domains,
		Presenter:    presenter,
		AccountKey:   key,
		AccountURL:   accounts[dirURL],
		Logf: func(format string, args ...any) {
			m.log.infof("%s", scrubSecrets(fmt.Sprintf(format, args...), cfg))
		},
	})
	if accountURL != "" && accountURL != accounts[dirURL] {
		accounts[dirURL] = accountURL
		if serr := saveACMEAccounts(accountsPath, accounts); serr != nil {
			m.log.warnf("保存 ACME 账户信息失败：%v", serr)
		}
	}
	return chainPEM, keyPEM, err
}

// applyCert validates, persists and activates a certificate/key pair.
func (m *Manager) applyCert(chainPEM, keyPEM []byte, meta CertMeta) error {
	tc, leaf, err := parseAndCheckKeyPair(chainPEM, keyPEM)
	if err != nil {
		return err
	}
	if err := m.store.SaveCert(chainPEM, keyPEM, meta); err != nil {
		return fmt.Errorf("保存证书文件失败：%w", err)
	}
	m.mu.Lock()
	m.cert = &tc
	m.certMeta = meta
	m.certInfo = certInfo(leaf, meta, m.cfg.Domains, time.Now())
	m.mu.Unlock()
	m.refreshListeners()
	m.summary.trigger()
	return nil
}

// ImportCert validates and installs a manually supplied certificate chain and key.
func (m *Manager) ImportCert(certPEM, keyPEM string) (CertInfo, string, error) {
	certPEM = strings.TrimSpace(certPEM)
	keyPEM = strings.TrimSpace(keyPEM)
	if certPEM == "" || keyPEM == "" {
		return CertInfo{}, "", errors.New("请同时粘贴证书（链）与私钥的 PEM 内容")
	}
	if len(certPEM) > maxCertPEMBytes || len(keyPEM) > maxCertPEMBytes {
		return CertInfo{}, "", errors.New("证书或私钥内容过长")
	}
	chain := []byte(certPEM + "\n")
	key := []byte(keyPEM + "\n")
	_, leaf, err := parseAndCheckKeyPair(chain, key)
	if err != nil {
		return CertInfo{}, "", err
	}
	now := time.Now()
	if now.After(leaf.NotAfter) {
		return CertInfo{}, "", fmt.Errorf("证书已于 %s 过期，无法导入", leaf.NotAfter.Format("2006-01-02"))
	}
	if now.Add(5 * time.Minute).Before(leaf.NotBefore) {
		return CertInfo{}, "", fmt.Errorf("证书尚未生效（生效时间 %s）", leaf.NotBefore.Format("2006-01-02 15:04"))
	}
	if err := checkKeyStrength(leaf); err != nil {
		return CertInfo{}, "", err
	}

	meta := CertMeta{Source: CertModeManual, UpdatedAt: now.Format(time.RFC3339)}
	if err := m.applyCert(chain, key, meta); err != nil {
		return CertInfo{}, "", err
	}

	msg := "手动证书已导入并启用"
	cfg := m.Config()
	if cfg.CertMode != CertModeManual {
		cfg.CertMode = CertModeManual
		if err := m.store.SaveConfig(cfg); err != nil {
			m.log.warnf("保存证书来源配置失败：%v", err)
		} else {
			m.mu.Lock()
			m.cfg.CertMode = CertModeManual
			m.mu.Unlock()
			msg = "手动证书已导入并启用，证书来源已切换为「手动证书」"
		}
	}
	m.mu.RLock()
	info := m.certInfo
	m.mu.RUnlock()
	m.log.infof("%s：%s，有效期至 %s", msg, strings.Join(info.DNSNames, ", "), formatCertDay(info.NotAfter))
	m.summary.trigger()
	return info, msg, nil
}

// ClearCert removes the stored certificate, stops the HTTPS listener and turns
// off auto-renewal so the certificate is not silently re-issued right away.
func (m *Manager) ClearCert() error {
	m.mu.Lock()
	had := m.cert != nil
	wasAutoRenew := m.cfg.AutoRenew
	m.cert = nil
	m.certMeta = CertMeta{}
	m.certInfo = certInfo(nil, CertMeta{}, m.cfg.Domains, time.Now())
	if wasAutoRenew {
		m.cfg.AutoRenew = false
	}
	cfgToSave := m.cfg
	m.mu.Unlock()

	if err := m.store.RemoveCert(); err != nil {
		m.log.warnf("删除证书文件失败：%v", err)
	}
	if wasAutoRenew {
		// Persist the disabled auto-renew flag (best effort; runtime state already updated).
		if serr := m.store.SaveConfig(cfgToSave); serr != nil {
			m.log.warnf("保存自动续期开关失败：%v", serr)
		}
	}
	m.refreshListeners()
	if had {
		msg := "证书已从插件中移除，HTTPS 反向代理已停止"
		if wasAutoRenew {
			msg += "，自动续期已关闭"
		}
		m.log.warnf("已清除证书，HTTPS 反向代理已停止")
		m.notify.Send(context.Background(), "HTTPS 证书已清除", msg+"。", "warn", "https-gateway-cert-cleared")
	}
	m.summary.trigger()
	return nil
}

// TestDNS creates and removes a temporary TXT record to verify DNS credentials.
func (m *Manager) TestDNS(ctx context.Context, domain string) (string, error) {
	cfg := m.Config()
	d := strings.TrimSpace(domain)
	if d == "" {
		if len(cfg.Domains) == 0 {
			return "", errors.New("请先填写并保存域名")
		}
		d = cfg.Domains[0]
	}
	d = strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(d, ".")), "*.")
	nd, err := normalizeDomain(d)
	if err != nil {
		return "", err
	}
	presenter, err := newDNSPresenter(cfg, nil)
	if err != nil {
		return "", err
	}
	fqdn := "_acme-challenge.acme-test-" + randomHex(4) + "." + nd
	value := "zteplus-https-gateway-test-" + randomHex(6)
	recordID, err := presenter.Present(ctx, fqdn, value)
	if err != nil {
		return "", fmt.Errorf("创建测试记录失败：%w", err)
	}
	cleanupCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if cerr := presenter.Cleanup(cleanupCtx, fqdn, recordID, value); cerr != nil {
		m.log.warnf("测试记录清理失败（%s）：%v", fqdn, cerr)
		return fqdn, fmt.Errorf("测试记录已创建，但清理失败：%w", cerr)
	}
	m.log.infof("DNS 凭据测试成功：已创建并清理 %s", fqdn)
	return fqdn, nil
}

// ---- scheduler ----

func (m *Manager) scheduler(ctx context.Context) {
	m.maybeAutoIssue()
	m.refreshListeners()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.wake:
			m.maybeAutoIssue()
			m.refreshListeners()
		case <-ticker.C:
			m.maybeAutoIssue()
			m.refreshListeners()
		}
	}
}

func (m *Manager) maybeAutoIssue() {
	m.mu.RLock()
	cfg := m.cfg
	hasCert := m.cert != nil
	info := m.certInfo
	issuing := m.issuing
	lastAttempt := m.lastAttempt
	m.mu.RUnlock()

	if issuing || cfg.CertMode != CertModeACME || !cfg.AutoRenew {
		return
	}
	if !configReadyForACME(cfg) {
		return
	}
	if !renewNeeded(info, hasCert, cfg, time.Now()) {
		return
	}
	if !lastAttempt.IsZero() && time.Since(lastAttempt) < autoRetryGap {
		return
	}
	if err := m.StartIssue(); err != nil {
		m.log.warnf("自动申请未能开始：%v", err)
	}
}

func renewNeeded(info CertInfo, hasCert bool, cfg Config, now time.Time) bool {
	if !hasCert {
		return true
	}
	if !info.Valid {
		return true
	}
	if !info.CoversDomains {
		return true
	}
	return info.DaysLeft <= cfg.RenewDays
}

// ---- listeners ----

func (m *Manager) refreshListeners() {
	m.srvMu.Lock()
	defer m.srvMu.Unlock()
	if m.shuttingDown {
		return
	}

	m.mu.RLock()
	cfg := m.cfg
	hasCert := m.cert != nil
	m.mu.RUnlock()

	wantHTTPS := 0
	if hasCert {
		wantHTTPS = cfg.HTTPSPort
	}
	if m.httpsSrv != nil && m.httpsPortActive != wantHTTPS {
		m.stopHTTPSLocked()
	}
	if wantHTTPS == 0 {
		m.httpsErr = ""
		m.httpsTriedPort = 0
	} else if m.httpsSrv == nil && (m.httpsTriedPort != wantHTTPS || time.Since(m.httpsLastTry) >= listenerRetryGap) {
		m.startHTTPSLocked(wantHTTPS)
	}

	// The redirect listener only makes sense while HTTPS is actually serving.
	wantHTTP := 0
	if hasCert && m.httpsSrv != nil {
		wantHTTP = cfg.HTTPRedirectPort
	}
	if m.httpSrv != nil && m.httpPortActive != wantHTTP {
		m.stopHTTPLocked()
	}
	if wantHTTP == 0 {
		m.httpErr = ""
		m.httpTriedPort = 0
	} else if m.httpSrv == nil && (m.httpTriedPort != wantHTTP || time.Since(m.httpLastTry) >= listenerRetryGap) {
		m.startHTTPLocked(wantHTTP)
	}
}

func (m *Manager) startHTTPSLocked(port int) {
	m.httpsLastTry = time.Now()
	m.httpsTriedPort = port
	ln, err := net.Listen("tcp", net.JoinHostPort(m.listenHost, strconv.Itoa(port)))
	if err != nil {
		msg := listenErrorText("HTTPS", port, err)
		changed := msg != m.httpsErr
		m.httpsErr = msg
		m.httpsPortActive = 0
		if changed {
			m.log.errorf("%s", msg)
			m.notify.Send(context.Background(), "HTTPS 端口监听失败", msg, "warn", "https-gateway-listen-error")
			m.summary.trigger()
		}
		return
	}
	m.httpsErr = ""
	m.httpsPortActive = port
	srv := &http.Server{
		Handler: m.proxy,
		TLSConfig: &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: m.getCertificate,
		},
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          newServerErrorLog(m.log),
	}
	m.httpsSrv = srv
	m.mu.RLock()
	upstream := m.cfg.Upstream
	m.mu.RUnlock()
	m.log.infof("HTTPS 反向代理已启动：监听 :%d → %s", port, upstream)
	go func() {
		serr := srv.ServeTLS(ln, "", "")
		if serr == nil || errors.Is(serr, http.ErrServerClosed) || errors.Is(serr, net.ErrClosed) {
			return
		}
		m.srvMu.Lock()
		if m.httpsSrv == srv {
			m.httpsSrv = nil
			m.httpsPortActive = 0
			m.httpsTriedPort = 0
			m.httpsErr = "HTTPS 服务异常退出：" + serr.Error()
			m.srvMu.Unlock()
			m.log.errorf("%s", m.httpsErr)
			m.notify.Send(context.Background(), "HTTPS 服务异常退出", m.httpsErr, "warn", "https-gateway-listen-error")
			m.summary.trigger()
			return
		}
		m.srvMu.Unlock()
	}()
	m.summary.trigger()
}

func (m *Manager) stopHTTPSLocked() {
	srv := m.httpsSrv
	m.httpsSrv = nil
	m.httpsPortActive = 0
	m.httpsTriedPort = 0
	if srv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	m.log.infof("HTTPS 反向代理已停止")
	m.summary.trigger()
}

func (m *Manager) startHTTPLocked(port int) {
	m.httpLastTry = time.Now()
	m.httpTriedPort = port
	ln, err := net.Listen("tcp", net.JoinHostPort(m.listenHost, strconv.Itoa(port)))
	if err != nil {
		msg := listenErrorText("HTTP 跳转", port, err)
		changed := msg != m.httpErr
		m.httpErr = msg
		m.httpPortActive = 0
		if changed {
			m.log.warnf("%s", msg)
			m.summary.trigger()
		}
		return
	}
	m.httpErr = ""
	m.httpPortActive = port
	srv := &http.Server{
		Handler:           m.redirectHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          newServerErrorLog(m.log),
	}
	m.httpSrv = srv
	m.log.infof("HTTP 自动跳转 HTTPS 已启动：监听 :%d", port)
	go func() {
		serr := srv.Serve(ln)
		if serr == nil || errors.Is(serr, http.ErrServerClosed) || errors.Is(serr, net.ErrClosed) {
			return
		}
		m.srvMu.Lock()
		if m.httpSrv == srv {
			m.httpSrv = nil
			m.httpPortActive = 0
			m.httpTriedPort = 0
			m.httpErr = "HTTP 跳转服务异常退出：" + serr.Error()
			m.srvMu.Unlock()
			m.log.warnf("%s", m.httpErr)
			m.summary.trigger()
			return
		}
		m.srvMu.Unlock()
	}()
	m.summary.trigger()
}

func (m *Manager) stopHTTPLocked() {
	srv := m.httpSrv
	m.httpSrv = nil
	m.httpPortActive = 0
	m.httpTriedPort = 0
	if srv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	m.log.infof("HTTP 自动跳转已停止")
	m.summary.trigger()
}

func (m *Manager) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.cert == nil {
		return nil, errors.New("尚未配置证书")
	}
	return m.cert, nil
}

func listenErrorText(kind string, port int, err error) string {
	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "address already in use"),
		strings.Contains(lower, "only one usage of each socket address"),
		strings.Contains(lower, "address in use"):
		return fmt.Sprintf("%s 端口 %d 监听失败：端口已被占用，请更换端口或停止占用该端口的程序", kind, port)
	case strings.Contains(lower, "permission denied"), strings.Contains(lower, "access is denied"), errors.Is(err, os.ErrPermission):
		return fmt.Sprintf("%s 端口 %d 监听失败：权限不足（1024 以下端口通常需要 root 权限）", kind, port)
	case strings.Contains(lower, "cannot assign requested address"):
		return fmt.Sprintf("%s 端口 %d 监听失败：监听地址不可用", kind, port)
	default:
		return fmt.Sprintf("%s 端口 %d 监听失败：%v", kind, port, err)
	}
}

type serverLogWriter struct{ log *ringLogger }

func (w serverLogWriter) Write(p []byte) (int, error) {
	msg := strings.TrimSpace(string(p))
	if msg != "" && !strings.Contains(msg, "TLS handshake error") && !strings.Contains(msg, "http: TLS handshake") {
		w.log.warnf("HTTP 服务：%s", msg)
	}
	return len(p), nil
}

func newServerErrorLog(l *ringLogger) *log.Logger {
	return log.New(serverLogWriter{log: l}, "", 0)
}

// ---- summary ----

func (m *Manager) buildSummary() summaryPayload {
	m.mu.RLock()
	cfg := m.cfg
	info := m.certInfo
	hasCert := m.cert != nil
	lastErr := m.lastError
	issuing := m.issuing
	m.mu.RUnlock()

	m.srvMu.Lock()
	httpsActive := m.httpsSrv != nil && m.httpsPortActive > 0
	httpsErr := m.httpsErr
	httpsPort := m.httpsPortActive
	m.srvMu.Unlock()

	metrics := map[string]string{}
	var text string
	switch {
	case issuing:
		text = "正在申请/续期证书…"
	case !hasCert:
		if lastErr != "" {
			text = "证书申请失败，尚未配置证书"
		} else {
			text = "尚未配置证书"
		}
	case !info.Valid:
		text = fmt.Sprintf("证书已过期（%s）", formatCertDay(info.NotAfter))
	case !httpsActive && httpsErr != "":
		text = fmt.Sprintf("证书有效 %d 天，但 HTTPS 端口监听失败", info.DaysLeft)
	case !httpsActive:
		text = fmt.Sprintf("证书有效 %d 天，HTTPS 未启动", info.DaysLeft)
	case info.DaysLeft <= cfg.RenewDays:
		text = fmt.Sprintf("证书有效 %d 天，即将自动续期", info.DaysLeft)
	default:
		text = fmt.Sprintf("证书有效 %d 天 · HTTPS 监听 :%d", info.DaysLeft, httpsPort)
	}

	if hasCert {
		src := "手动证书"
		if info.Source == CertModeACME {
			src = "Let's Encrypt"
			if info.IsStaging {
				src = "Let's Encrypt 测试"
			}
		}
		metrics["证书"] = fmt.Sprintf("有效 %d 天", info.DaysLeft)
		metrics["来源"] = src
		metrics["到期"] = formatCertDay(info.NotAfter)
		if len(info.DNSNames) > 0 {
			metrics["域名"] = strings.Join(info.DNSNames, ", ")
		}
	} else {
		metrics["证书"] = "未配置"
	}
	switch {
	case httpsActive:
		metrics["HTTPS"] = fmt.Sprintf("监听 :%d", httpsPort)
	case httpsErr != "":
		metrics["HTTPS"] = "监听失败"
	default:
		metrics["HTTPS"] = "未启动"
	}
	if lastErr != "" && !issuing {
		metrics["最近错误"] = lastErr
	}
	return summaryPayload{Text: text, Metrics: metrics}
}

// ---- helpers ----

func providerLabel(p string) string {
	switch p {
	case ProviderCloudflare:
		return "Cloudflare"
	case ProviderAliDNS:
		return "阿里云 DNS"
	case ProviderDNSPod:
		return "腾讯云 DNSPod"
	default:
		return p
	}
}

func parseAllowedCIDRs(list []string) ([]*net.IPNet, error) {
	if len(list) == 0 {
		return nil, nil
	}
	out := make([]*net.IPNet, 0, len(list))
	for _, raw := range list {
		norm, err := normalizeCIDR(strings.TrimSpace(raw))
		if err != nil {
			return nil, err
		}
		_, nw, err := net.ParseCIDR(norm)
		if err != nil {
			return nil, fmt.Errorf("网段格式无效：%s", raw)
		}
		out = append(out, nw)
	}
	return out, nil
}

func checkKeyStrength(leaf *x509.Certificate) error {
	switch k := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return fmt.Errorf("RSA 私钥长度不足 2048 位（当前 %d 位）", k.N.BitLen())
		}
	case *ecdsa.PublicKey:
		if k.Curve.Params().BitSize < 256 {
			return errors.New("ECDSA 私钥长度不足 256 位")
		}
	case ed25519.PublicKey:
	default:
		return errors.New("不支持的证书公钥类型")
	}
	return nil
}

func randomHex(n int) string {
	if n <= 0 {
		n = 8
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b)
}

func timeStr(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}

// formatCertDay renders an RFC3339 timestamp as a local calendar date.
func formatCertDay(rfc3339 string) string {
	t, err := time.Parse(time.RFC3339, rfc3339)
	if err != nil {
		return rfc3339
	}
	return t.Local().Format("2006-01-02")
}
