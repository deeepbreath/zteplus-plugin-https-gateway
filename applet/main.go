package applet

// Command https-gateway implements the ZTEPlus HTTPS certificate gateway plugin.

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

//go:embed web/*
var embeddedWeb embed.FS

func envPort(key, fallback string) string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	p, err := strconv.Atoi(v)
	if err != nil || p < 1 || p > 65535 {
		return fallback
	}
	return strconv.Itoa(p)
}

// runIssueCLI asks the running daemon to start issuance and prints its answer.
func runIssueCLI(listen string) error {
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{Proxy: nil},
	}
	req, err := http.NewRequest(http.MethodPost, "http://"+listen+"/api/cert/issue", strings.NewReader("{}"))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("无法连接插件服务（%s）", listen)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return err
	}
	var res struct {
		Message string `json:"message"`
		Error   string `json:"error"`
	}
	_ = json.Unmarshal(body, &res)
	if resp.StatusCode >= 400 {
		if res.Error != "" {
			return errors.New(res.Error)
		}
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if res.Message != "" {
		fmt.Println(res.Message)
	} else {
		fmt.Println("已开始申请/续期证书")
	}
	return nil
}

func Main() {
	defaultDir := os.Getenv("RPKG_DATA_DIR")
	if defaultDir == "" {
		defaultDir = "."
	}
	defaultListen := net.JoinHostPort("127.0.0.1", envPort("RPKG_ADMIN_PORT", strconv.Itoa(defaultAdminPort)))

	fsFlags := flag.NewFlagSet("https-gateway", flag.ContinueOnError)
	listen := fsFlags.String("listen", defaultListen, "admin HTTP listen address (loopback)")
	dataDir := fsFlags.String("data-dir", defaultDir, "persistent data directory")
	issueNow := fsFlags.Bool("issue-now", false, "trigger an immediate certificate issuance on the running daemon and exit")
	if err := fsFlags.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		os.Exit(2)
	}

	if *issueNow {
		if err := runIssueCLI(*listen); err != nil {
			fmt.Fprintf(os.Stderr, "https-gateway: 立即申请失败: %v\n", err)
			os.Exit(1)
		}
		return
	}

	log.SetFlags(log.LstdFlags)
	logger := newRingLogger(80)

	store, err := newStore(*dataDir)
	if err != nil {
		log.Fatalf("https-gateway: init store failed: %v", err)
	}
	mgr, err := newManager(store, logger)
	if err != nil {
		log.Fatalf("https-gateway: init manager failed: %v", err)
	}
	webSub, err := fs.Sub(embeddedWeb, "web")
	if err != nil {
		log.Fatalf("https-gateway: embedded web failed: %v", err)
	}
	app := newAppServer(mgr, webSub)

	srv := &http.Server{
		Addr:              *listen,
		Handler:           app,
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          newServerErrorLog(logger),
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	mgr.Start(ctx)

	errCh := make(chan error, 1)
	go func() {
		log.Printf("https-gateway: admin listening on %s (data-dir=%s)", *listen, *dataDir)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		stop()
		mgr.Stop()
		log.Fatalf("https-gateway: server error: %v", err)
	case <-ctx.Done():
		log.Printf("https-gateway: shutting down")
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		mgr.Stop()
	}
}
