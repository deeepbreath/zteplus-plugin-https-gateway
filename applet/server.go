package applet

// Admin HTTP API and embedded Web UI server (loopback only; exposed through the
// ZTEPlus panel's plugin UI reverse proxy).

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"strings"
	"time"
)

const maxRequestBody = 1 << 20

type appServer struct {
	m   *Manager
	web fs.FS
	mux *http.ServeMux
}

func newAppServer(m *Manager, webFS fs.FS) *appServer {
	s := &appServer{m: m, web: webFS, mux: http.NewServeMux()}
	s.routes()
	return s
}

func (s *appServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "SAMEORIGIN")
	s.mux.ServeHTTP(w, r)
}

func (s *appServer) routes() {
	s.mux.HandleFunc("GET /api/status", s.handleStatus)
	s.mux.HandleFunc("GET /api/config", s.handleConfigGet)
	s.mux.HandleFunc("PUT /api/config", s.handleConfigPut)
	s.mux.HandleFunc("POST /api/cert/issue", s.handleCertIssue)
	s.mux.HandleFunc("POST /api/cert/import", s.handleCertImport)
	s.mux.HandleFunc("DELETE /api/cert", s.handleCertDelete)
	s.mux.HandleFunc("POST /api/dns/test", s.handleDNSTest)
	s.mux.HandleFunc("GET /api/logs", s.handleLogs)

	s.mux.HandleFunc("GET /", s.handleStatic("index.html", "text/html; charset=utf-8"))
	s.mux.HandleFunc("GET /index.html", s.handleStatic("index.html", "text/html; charset=utf-8"))
	s.mux.HandleFunc("GET /app.js", s.handleStatic("app.js", "application/javascript; charset=utf-8"))
	s.mux.HandleFunc("GET /style.css", s.handleStatic("style.css", "text/css; charset=utf-8"))
}

func (s *appServer) handleStatic(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if name == "index.html" && r.URL.Path != "/" && r.URL.Path != "/index.html" {
			http.NotFound(w, r)
			return
		}
		data, err := fs.ReadFile(s.web, name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(data)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func readJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return errors.New("请求 JSON 格式无效")
	}
	return nil
}

func (s *appServer) handleStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.m.Status())
}

func (s *appServer) handleConfigGet(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"config": redactConfig(s.m.Config())})
}

func (s *appServer) handleConfigPut(w http.ResponseWriter, r *http.Request) {
	var in Config
	if err := readJSONBody(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	view, err := s.m.UpdateConfig(in)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config":  view,
		"message": "配置已保存并生效",
	})
}

func (s *appServer) handleCertIssue(w http.ResponseWriter, _ *http.Request) {
	if err := s.m.StartIssue(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"started": true,
		"message": "已开始申请/续期证书，请在页面查看进度",
	})
}

func (s *appServer) handleCertImport(w http.ResponseWriter, r *http.Request) {
	var body struct {
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
	}
	if err := readJSONBody(w, r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	info, msg, err := s.m.ImportCert(body.CertPEM, body.KeyPEM)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"cert":    info,
		"message": msg,
	})
}

func (s *appServer) handleCertDelete(w http.ResponseWriter, _ *http.Request) {
	if err := s.m.ClearCert(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"cleared": true,
		"message": "证书已清除，HTTPS 反向代理已停止",
	})
}

func (s *appServer) handleDNSTest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Domain string `json:"domain"`
	}
	if err := readJSONBody(w, r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	fqdn, err := s.m.TestDNS(ctx, strings.TrimSpace(body.Domain))
	if err != nil {
		writeErr(w, http.StatusBadRequest, scrubSecrets(err.Error(), s.m.Config()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"fqdn":    fqdn,
		"message": "DNS 凭据有效：已成功创建并清理测试记录 " + fqdn,
	})
}

func (s *appServer) handleLogs(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"logs": s.m.log.list()})
}
