package applet

// HTTPS reverse proxy in front of the ZTEPlus panel and the HTTP->HTTPS redirect listener.

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

type secureCookieKey struct{}

type proxyHandler struct {
	m *Manager

	mu       sync.Mutex
	upstream string
	rp       *httputil.ReverseProxy
}

// ServeHTTP enforces access control, optional Basic Auth and HSTS, then proxies to the panel.
func (p *proxyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m := p.m
	m.mu.RLock()
	cfg := m.cfg
	nets := m.allowNets
	m.mu.RUnlock()

	if len(nets) > 0 && !ipAllowed(clientIP(r), nets) {
		http.Error(w, "403 Forbidden：当前来源 IP 不在允许访问的网段内", http.StatusForbidden)
		return
	}
	if cfg.BasicAuthUser != "" {
		if !checkBasicAuth(r, cfg.BasicAuthUser, cfg.BasicAuthPass) {
			w.Header().Set("WWW-Authenticate", `Basic realm="ZTEPlus", charset="UTF-8"`)
			http.Error(w, "401 Unauthorized：需要输入访问账号", http.StatusUnauthorized)
			return
		}
	}
	if cfg.HSTS {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	}
	rp, err := p.forUpstream(cfg.Upstream)
	if err != nil {
		http.Error(w, "502 Bad Gateway：反向代理目标配置无效", http.StatusBadGateway)
		return
	}
	ctx := context.WithValue(r.Context(), secureCookieKey{}, cfg.SecureCookie)
	rp.ServeHTTP(w, r.WithContext(ctx))
}

func (p *proxyHandler) forUpstream(upstream string) (*httputil.ReverseProxy, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.rp != nil && p.upstream == upstream {
		return p.rp, nil
	}
	target, err := url.Parse(upstream)
	if err != nil || target.Host == "" {
		return nil, errors.New("invalid upstream")
	}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       60 * time.Second,
		DisableCompression:    true,
		ForceAttemptHTTP2:     false,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 0,
	}
	log := p.m.log
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			// Preserve the public Host header: the panel validates Origin against r.Host,
			// so the browser's Origin (https://domain[:port]) must match it.
			pr.Out.Host = pr.In.Host
			pr.SetXForwarded()
			pr.Out.Header.Set("X-Forwarded-Proto", "https")
			pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
			// Our own Basic Auth credential must not leak to the panel.
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(pr.In.Header.Get("Authorization"))), "basic ") {
				pr.Out.Header.Del("Authorization")
			}
			pr.Out.Header.Del("Proxy-Authorization")
		},
		Transport:     tr,
		FlushInterval: -1, // stream SSE / WebSocket immediately
		ModifyResponse: func(res *http.Response) error {
			secure := false
			if res.Request != nil {
				if v, ok := res.Request.Context().Value(secureCookieKey{}).(bool); ok {
					secure = v
				}
			}
			if secure {
				if cookies := res.Header.Values("Set-Cookie"); len(cookies) > 0 {
					res.Header.Del("Set-Cookie")
					for _, c := range cookies {
						res.Header.Add("Set-Cookie", addSecureFlag(c))
					}
				}
			}
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, err error) {
			log.warnf("反向代理请求失败：%s %s：%v", req.Method, req.URL.Path, err)
			http.Error(rw, "502 Bad Gateway：无法连接 ZTEPlus 面板，请确认面板服务运行正常", http.StatusBadGateway)
		},
	}
	p.upstream = upstream
	p.rp = rp
	return rp, nil
}

// redirectHandler redirects plain HTTP requests to the HTTPS endpoint on the configured port.
func (m *Manager) redirectHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.RLock()
		httpsPort := m.cfg.HTTPSPort
		m.mu.RUnlock()

		host, ok := cleanRequestHost(r.Host)
		if !ok {
			http.Error(w, "400 Bad Request", http.StatusBadRequest)
			return
		}
		authority := host
		if strings.Contains(host, ":") {
			authority = "[" + host + "]"
		}
		if httpsPort != 443 {
			authority = net.JoinHostPort(host, strconv.Itoa(httpsPort))
		}
		target := "https://" + authority + r.URL.RequestURI()
		http.Redirect(w, r, target, http.StatusPermanentRedirect)
	})
}

// cleanRequestHost validates the Host header before using it in a redirect target.
func cleanRequestHost(raw string) (string, bool) {
	h := strings.TrimSpace(raw)
	if h == "" {
		return "", false
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	} else if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	}
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if ip := net.ParseIP(h); ip != nil {
		return ip.String(), true
	}
	if len(h) > 253 || !hostHeaderRE.MatchString(h) || strings.Contains(h, "..") {
		return "", false
	}
	return h, true
}

func checkBasicAuth(r *http.Request, user, pass string) bool {
	h := r.Header.Get("Authorization")
	const prefix = "Basic "
	if len(h) <= len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(h[len(prefix):]))
	if err != nil {
		return false
	}
	i := bytes.IndexByte(raw, ':')
	if i < 0 {
		return false
	}
	gotUser, gotPass := raw[:i], raw[i+1:]
	return subtle.ConstantTimeCompare(gotUser, []byte(user)) == 1 &&
		subtle.ConstantTimeCompare(gotPass, []byte(pass)) == 1
}

func ipAllowed(ipStr string, nets []*net.IPNet) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	for _, nw := range nets {
		if nw.Contains(ip) {
			return true
		}
	}
	return false
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// addSecureFlag appends "; Secure" to a Set-Cookie value unless already present.
func addSecureFlag(v string) string {
	parts := strings.Split(v, ";")
	for i := 1; i < len(parts); i++ {
		if strings.EqualFold(strings.TrimSpace(parts[i]), "secure") {
			return v
		}
	}
	return strings.TrimRight(v, " ") + "; Secure"
}
