package applet

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type stateFile struct {
	Version int    `json:"version"`
	Config  Config `json:"config"`
}

// CertMeta records where the active certificate came from.
type CertMeta struct {
	Source        string `json:"source"`
	ACMEDirectory string `json:"acme_directory,omitempty"`
	IsStaging     bool   `json:"is_staging,omitempty"`
	UpdatedAt     string `json:"updated_at"`
}

// Store owns all persistent files under RPKG_DATA_DIR.
type Store struct {
	dir string
	mu  sync.Mutex
}

func newStore(dataDir string) (*Store, error) {
	if dataDir == "" {
		dataDir = "."
	}
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return nil, err
	}
	return &Store{dir: abs}, nil
}

func (s *Store) configPath() string { return filepath.Join(s.dir, "state.json") }
func (s *Store) certDir() string    { return filepath.Join(s.dir, "certs") }
func (s *Store) acmeDir() string    { return filepath.Join(s.dir, "acme") }
func (s *Store) chainPath() string  { return filepath.Join(s.certDir(), "fullchain.pem") }
func (s *Store) keyPath() string    { return filepath.Join(s.certDir(), "privkey.pem") }
func (s *Store) metaPath() string   { return filepath.Join(s.certDir(), "meta.json") }

// LoadConfig reads state.json; a missing file yields the default configuration.
func (s *Store) LoadConfig() (Config, error) {
	s.mu.Lock()
	raw, err := os.ReadFile(s.configPath())
	s.mu.Unlock()
	if errors.Is(err, os.ErrNotExist) {
		return DefaultConfig(), nil
	}
	if err != nil {
		return DefaultConfig(), fmt.Errorf("读取配置失败：%w", err)
	}
	var st stateFile
	if err := json.Unmarshal(raw, &st); err != nil {
		return DefaultConfig(), fmt.Errorf("配置文件格式损坏：%w", err)
	}
	cfg := st.Config
	if cfg.CertMode == "" {
		// Tolerate a partially written/older file by filling defaults for empty fields.
		def := DefaultConfig()
		if cfg.HTTPSPort == 0 {
			cfg.HTTPSPort = def.HTTPSPort
		}
		if cfg.Upstream == "" {
			cfg.Upstream = def.Upstream
		}
		if cfg.RenewDays == 0 {
			cfg.RenewDays = def.RenewDays
		}
		if cfg.ACMEEnv == "" {
			cfg.ACMEEnv = def.ACMEEnv
		}
		if cfg.DNSProvider == "" {
			cfg.DNSProvider = def.DNSProvider
		}
	}
	if err := cfg.Normalize(); err != nil {
		return DefaultConfig(), fmt.Errorf("配置校验失败：%w", err)
	}
	return cfg, nil
}

// SaveConfig persists the configuration atomically with 0600 permissions.
func (s *Store) SaveConfig(cfg Config) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := json.MarshalIndent(stateFile{Version: 1, Config: cfg}, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return atomicWriteFile(s.configPath(), raw, 0o600)
}

// SaveCert writes the certificate chain, private key and metadata atomically.
func (s *Store) SaveCert(chainPEM, keyPEM []byte, meta CertMeta) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(s.certDir(), 0o700); err != nil {
		return err
	}
	if err := atomicWriteFile(s.chainPath(), chainPEM, 0o644); err != nil {
		return err
	}
	if err := atomicWriteFile(s.keyPath(), keyPEM, 0o600); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(s.metaPath(), append(raw, '\n'), 0o600)
}

// LoadCert loads the stored certificate material. A missing certificate returns os.ErrNotExist.
func (s *Store) LoadCert() (chainPEM, keyPEM []byte, meta CertMeta, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	chainPEM, err = os.ReadFile(s.chainPath())
	if err != nil {
		return nil, nil, CertMeta{}, err
	}
	keyPEM, err = os.ReadFile(s.keyPath())
	if err != nil {
		return nil, nil, CertMeta{}, err
	}
	if raw, merr := os.ReadFile(s.metaPath()); merr == nil {
		_ = json.Unmarshal(raw, &meta)
	}
	return chainPEM, keyPEM, meta, nil
}

// RemoveCert deletes the stored certificate chain, private key and metadata.
func (s *Store) RemoveCert() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var firstErr error
	for _, p := range []string{s.chainPath(), s.keyPath(), s.metaPath()} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	tmp := fmt.Sprintf("%s.tmp.%d.%s", path, os.Getpid(), hex.EncodeToString(rnd[:]))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = os.Chmod(tmp, mode)
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// logEntry is one line in the in-memory plugin log ring shown in the UI.
type logEntry struct {
	Time    string `json:"time"`
	Level   string `json:"level"`
	Message string `json:"message"`
}

type ringLogger struct {
	mu      sync.Mutex
	entries []logEntry
	max     int
}

func newRingLogger(max int) *ringLogger {
	if max <= 0 {
		max = 60
	}
	return &ringLogger{max: max}
}

func (l *ringLogger) add(level, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if r := []rune(msg); len(r) > 500 {
		msg = string(r[:500]) + "…"
	}
	now := time.Now()
	entry := logEntry{Time: now.Format(time.RFC3339), Level: level, Message: msg}
	l.mu.Lock()
	l.entries = append(l.entries, entry)
	if len(l.entries) > l.max {
		l.entries = l.entries[len(l.entries)-l.max:]
	}
	l.mu.Unlock()
	log.Printf("https-gateway [%s] %s", level, msg)
}

func (l *ringLogger) infof(format string, args ...any)  { l.add("info", format, args...) }
func (l *ringLogger) warnf(format string, args ...any)  { l.add("warn", format, args...) }
func (l *ringLogger) errorf(format string, args ...any) { l.add("error", format, args...) }

// list returns log entries newest first.
func (l *ringLogger) list() []logEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]logEntry, 0, len(l.entries))
	for i := len(l.entries) - 1; i >= 0; i-- {
		out = append(out, l.entries[i])
	}
	return out
}
