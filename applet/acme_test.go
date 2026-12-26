package applet

import (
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
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakePresenter stores TXT records in memory and serves as the fake DNS lookup.
type fakePresenter struct {
	mu      sync.Mutex
	records map[string][]string
	seq     int
	corrupt bool // store a wrong value to simulate failed validation
}

func newFakePresenter() *fakePresenter {
	return &fakePresenter{records: map[string][]string{}}
}

func (p *fakePresenter) Present(_ context.Context, fqdn, value string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.corrupt {
		value = "wrong-" + value
	}
	p.seq++
	id := fmt.Sprintf("rec-%d", p.seq)
	p.records[strings.ToLower(fqdn)] = append(p.records[strings.ToLower(fqdn)], value)
	return id, nil
}

func (p *fakePresenter) Cleanup(_ context.Context, fqdn, recordID, value string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := strings.ToLower(fqdn)
	vals := p.records[key]
	out := vals[:0]
	for _, v := range vals {
		if v != value && v != "wrong-"+value {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		delete(p.records, key)
	} else {
		p.records[key] = out
	}
	return nil
}

func (p *fakePresenter) lookup(_ context.Context, fqdn string) ([]string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	vals := p.records[strings.ToLower(fqdn)]
	if len(vals) == 0 {
		return nil, fmt.Errorf("no TXT record for %s", fqdn)
	}
	return append([]string(nil), vals...), nil
}

func (p *fakePresenter) pending() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, v := range p.records {
		n += len(v)
	}
	return n
}

type fakeAuthz struct {
	id         string
	identifier acmeIdentifier
	wildcard   bool
	token      string
	status     string
	challenge  string
	errDetail  string
}

type fakeOrder struct {
	id          string
	identifiers []acmeIdentifier
	authzIDs    []string
	status      string
	certID      string
	csrDNS      []string
}

type fakeACME struct {
	t   *testing.T
	srv *httptest.Server
	dns *fakePresenter

	mu               sync.Mutex
	nonces           map[string]bool
	accountKey       *ecdsa.PublicKey
	accountURL       string
	orders           map[string]*fakeOrder
	authzs           map[string]*fakeAuthz
	certs            map[string][]byte
	caCert           *x509.Certificate
	caKey            *ecdsa.PrivateKey
	seq              int
	rejectNonceOnce  bool
	rejectValidation bool // simulate CA-side validation failure
	orderFinalize    string
	failFinalize     bool
}

func newFakeACME(t *testing.T, dns *fakePresenter) *fakeACME {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Fake ACME Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	f := &fakeACME{
		t:      t,
		dns:    dns,
		nonces: map[string]bool{},
		orders: map[string]*fakeOrder{},
		authzs: map[string]*fakeAuthz{},
		certs:  map[string][]byte{},
		caCert: caCert,
		caKey:  caKey,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /dir", f.handleDir)
	mux.HandleFunc("HEAD /new-nonce", f.handleNonce)
	mux.HandleFunc("GET /new-nonce", f.handleNonce)
	mux.HandleFunc("POST /new-account", f.handleNewAccount)
	mux.HandleFunc("POST /acct/{id}", f.handleAccount)
	mux.HandleFunc("POST /new-order", f.handleNewOrder)
	mux.HandleFunc("POST /authz/{id}", f.handleAuthz)
	mux.HandleFunc("POST /chal/{id}", f.handleChallenge)
	mux.HandleFunc("POST /order/{id}", f.handleOrder)
	mux.HandleFunc("POST /finalize/{id}", f.handleFinalize)
	mux.HandleFunc("POST /cert/{id}", f.handleCert)
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeACME) url(path string) string { return f.srv.URL + path }

func (f *fakeACME) nextNonce() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	n := b64u(b)
	f.mu.Lock()
	f.nonces[n] = true
	f.mu.Unlock()
	return n
}

func (f *fakeACME) writeProblem(w http.ResponseWriter, status int, typ, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Replay-Nonce", f.nextNonce())
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(acmeProblem{Type: "urn:ietf:params:acme:error:" + typ, Detail: detail, Status: status})
}

func (f *fakeACME) handleDir(w http.ResponseWriter, _ *http.Request) {
	_ = json.NewEncoder(w).Encode(map[string]any{
		"newNonce":   f.url("/new-nonce"),
		"newAccount": f.url("/new-account"),
		"newOrder":   f.url("/new-order"),
		"revokeCert": f.url("/revoke-cert"),
		"meta":       map[string]string{"termsOfService": f.url("/tos")},
	})
}

func (f *fakeACME) handleNonce(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Replay-Nonce", f.nextNonce())
	w.WriteHeader(http.StatusOK)
}

type jwsEnvelope struct {
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

func (f *fakeACME) parseECKey(jwk map[string]any) (*ecdsa.PublicKey, error) {
	xb, err := b64uDecode(jwk["x"].(string))
	if err != nil {
		return nil, err
	}
	yb, err := b64uDecode(jwk["y"].(string))
	if err != nil {
		return nil, err
	}
	return &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(xb),
		Y:     new(big.Int).SetBytes(yb),
	}, nil
}

func b64uDecode(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}

// verifyRequest checks the JWS envelope, nonce and URL; returns protected header and payload.
func (f *fakeACME) verifyRequest(w http.ResponseWriter, r *http.Request, allowJWK bool) (map[string]any, []byte, bool) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		f.writeProblem(w, 400, "malformed", "read body")
		return nil, nil, false
	}
	var env jwsEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		f.writeProblem(w, 400, "malformed", "bad JWS")
		return nil, nil, false
	}
	protRaw, err := b64uDecode(env.Protected)
	if err != nil {
		f.writeProblem(w, 400, "malformed", "bad protected header")
		return nil, nil, false
	}
	var prot map[string]any
	if err := json.Unmarshal(protRaw, &prot); err != nil {
		f.writeProblem(w, 400, "malformed", "bad protected JSON")
		return nil, nil, false
	}
	if prot["alg"] != "ES256" {
		f.writeProblem(w, 400, "badSignatureAlgorithm", "alg must be ES256")
		return nil, nil, false
	}
	if prot["url"] != "http://"+r.Host+r.URL.Path {
		f.writeProblem(w, 400, "malformed", "url mismatch: "+fmt.Sprint(prot["url"]))
		return nil, nil, false
	}
	f.mu.Lock()
	if f.rejectNonceOnce {
		f.rejectNonceOnce = false
		f.mu.Unlock()
		f.writeProblem(w, 400, "badNonce", "nonce rejected once")
		return nil, nil, false
	}
	nonce, _ := prot["nonce"].(string)
	if nonce == "" || !f.nonces[nonce] {
		f.mu.Unlock()
		f.writeProblem(w, 400, "badNonce", "unknown nonce")
		return nil, nil, false
	}
	delete(f.nonces, nonce)
	var pub *ecdsa.PublicKey
	if jwkRaw, ok := prot["jwk"]; ok {
		if !allowJWK {
			f.mu.Unlock()
			f.writeProblem(w, 400, "malformed", "jwk not allowed here")
			return nil, nil, false
		}
		jwk, _ := jwkRaw.(map[string]any)
		pub, err = f.parseECKey(jwk)
		if err != nil {
			f.mu.Unlock()
			f.writeProblem(w, 400, "malformed", "bad jwk")
			return nil, nil, false
		}
		f.accountKey = pub
	} else {
		kid, _ := prot["kid"].(string)
		if kid == "" || kid != f.accountURL || f.accountKey == nil {
			f.mu.Unlock()
			f.writeProblem(w, 400, "accountDoesNotExist", "unknown kid")
			return nil, nil, false
		}
		pub = f.accountKey
	}
	f.mu.Unlock()

	sig, err := b64uDecode(env.Signature)
	if err != nil || len(sig) != 64 {
		f.writeProblem(w, 400, "malformed", "bad signature encoding")
		return nil, nil, false
	}
	digest := sha256.Sum256([]byte(env.Protected + "." + env.Payload))
	rInt := new(big.Int).SetBytes(sig[:32])
	sInt := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pub, digest[:], rInt, sInt) {
		f.writeProblem(w, 400, "malformed", "signature verification failed")
		return nil, nil, false
	}
	var payload []byte
	if env.Payload != "" {
		payload, err = b64uDecode(env.Payload)
		if err != nil {
			f.writeProblem(w, 400, "malformed", "bad payload")
			return nil, nil, false
		}
	}
	return prot, payload, true
}

func (f *fakeACME) handleNewAccount(w http.ResponseWriter, r *http.Request) {
	_, payload, ok := f.verifyRequest(w, r, true)
	if !ok {
		return
	}
	var body struct {
		TermsOfServiceAgreed bool     `json:"termsOfServiceAgreed"`
		Contact              []string `json:"contact"`
	}
	_ = json.Unmarshal(payload, &body)
	if !body.TermsOfServiceAgreed {
		f.writeProblem(w, 400, "malformed", "terms not agreed")
		return
	}
	f.mu.Lock()
	f.seq++
	f.accountURL = f.url(fmt.Sprintf("/acct/%d", f.seq))
	acct := f.accountURL
	f.mu.Unlock()
	w.Header().Set("Replay-Nonce", f.nextNonce())
	w.Header().Set("Location", acct)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "valid", "contact": body.Contact})
}

func (f *fakeACME) handleAccount(w http.ResponseWriter, r *http.Request) {
	_, _, ok := f.verifyRequest(w, r, false)
	if !ok {
		return
	}
	w.Header().Set("Replay-Nonce", f.nextNonce())
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "valid"})
}

func (f *fakeACME) handleNewOrder(w http.ResponseWriter, r *http.Request) {
	_, payload, ok := f.verifyRequest(w, r, false)
	if !ok {
		return
	}
	var body struct {
		Identifiers []acmeIdentifier `json:"identifiers"`
	}
	if err := json.Unmarshal(payload, &body); err != nil || len(body.Identifiers) == 0 {
		f.writeProblem(w, 400, "malformed", "missing identifiers")
		return
	}
	f.mu.Lock()
	f.seq++
	ord := &fakeOrder{id: fmt.Sprintf("ord-%d", f.seq), identifiers: body.Identifiers, status: "pending"}
	for _, ident := range body.Identifiers {
		if ident.Type != "dns" {
			f.mu.Unlock()
			f.writeProblem(w, 400, "unsupportedIdentifier", "only dns supported")
			return
		}
		f.seq++
		az := &fakeAuthz{
			id:    fmt.Sprintf("az-%d", f.seq),
			token: b64u([]byte(fmt.Sprintf("token-%d-%d", f.seq, time.Now().UnixNano()))),
		}
		if strings.HasPrefix(ident.Value, "*.") {
			az.wildcard = true
			az.identifier = acmeIdentifier{Type: "dns", Value: strings.TrimPrefix(ident.Value, "*.")}
		} else {
			az.identifier = ident
		}
		az.status = "pending"
		az.challenge = f.url("/chal/" + az.id)
		ord.authzIDs = append(ord.authzIDs, az.id)
		f.authzs[az.id] = az
	}
	f.orders[ord.id] = ord
	orderURL := f.url("/order/" + ord.id)
	resp := f.orderJSONLocked(ord)
	f.mu.Unlock()

	resp["authorizations"] = f.authzURLs(ord)
	resp["finalize"] = f.url("/finalize/" + ord.id)
	w.Header().Set("Replay-Nonce", f.nextNonce())
	w.Header().Set("Location", orderURL)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(resp)
}

func (f *fakeACME) authzURLs(ord *fakeOrder) []string {
	out := make([]string, 0, len(ord.authzIDs))
	for _, id := range ord.authzIDs {
		out = append(out, f.url("/authz/"+id))
	}
	return out
}

func (f *fakeACME) orderJSONLocked(ord *fakeOrder) map[string]any {
	out := map[string]any{
		"status":      ord.status,
		"identifiers": ord.identifiers,
		"finalize":    f.url("/finalize/" + ord.id),
	}
	if ord.status == "valid" && ord.certID != "" {
		out["certificate"] = f.url("/cert/" + ord.certID)
	}
	return out
}

func (f *fakeACME) handleAuthz(w http.ResponseWriter, r *http.Request) {
	_, _, ok := f.verifyRequest(w, r, false)
	if !ok {
		return
	}
	id := r.PathValue("id")
	f.mu.Lock()
	az := f.authzs[id]
	if az == nil {
		f.mu.Unlock()
		f.writeProblem(w, 404, "malformed", "authz not found")
		return
	}
	resp := map[string]any{
		"identifier": az.identifier,
		"status":     az.status,
		"wildcard":   az.wildcard,
		"challenges": []map[string]any{{
			"type":   "dns-01",
			"url":    az.challenge,
			"status": az.status,
			"token":  az.token,
		}},
	}
	if az.errDetail != "" {
		resp["challenges"] = []map[string]any{{
			"type":   "dns-01",
			"url":    az.challenge,
			"status": "invalid",
			"token":  az.token,
			"error":  acmeProblem{Type: "urn:ietf:params:acme:error:unauthorized", Detail: az.errDetail},
		}}
	}
	f.mu.Unlock()
	w.Header().Set("Replay-Nonce", f.nextNonce())
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (f *fakeACME) handleChallenge(w http.ResponseWriter, r *http.Request) {
	_, _, ok := f.verifyRequest(w, r, false)
	if !ok {
		return
	}
	id := r.PathValue("id")
	f.mu.Lock()
	az := f.authzs[id]
	if az == nil {
		f.mu.Unlock()
		f.writeProblem(w, 404, "malformed", "challenge not found")
		return
	}
	token := az.token
	ident := az.identifier.Value
	f.mu.Unlock()

	fqdn := "_acme-challenge." + ident
	// Compute expected TXT value using the account key thumbprint.
	f.mu.Lock()
	pub := f.accountKey
	f.mu.Unlock()
	client := &acmeClient{key: &ecdsa.PrivateKey{PublicKey: *pub}}
	want := dns01TXTValue(token, client.thumbprint())
	got, _ := f.dns.lookup(context.Background(), fqdn)

	f.mu.Lock()
	reject := f.rejectValidation
	if containsString(got, want) && !reject {
		az.status = "valid"
	} else {
		az.status = "invalid"
		az.errDetail = fmt.Sprintf("incorrect TXT record for %s", fqdn)
	}
	status := az.status
	f.mu.Unlock()
	if status == "valid" {
		f.markOrderReady(id)
	}

	w.Header().Set("Replay-Nonce", f.nextNonce())
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"type": "dns-01", "status": status, "token": token})
}

// markOrderReady sets an order to "ready" once all its authorizations are valid.
func (f *fakeACME) markOrderReady(authzID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, ord := range f.orders {
		allValid := true
		for _, id := range ord.authzIDs {
			if f.authzs[id].status != "valid" {
				allValid = false
				break
			}
		}
		if allValid && ord.status == "pending" {
			ord.status = "ready"
		}
		_ = authzID
	}
}

func (f *fakeACME) handleOrder(w http.ResponseWriter, r *http.Request) {
	_, _, ok := f.verifyRequest(w, r, false)
	if !ok {
		return
	}
	id := r.PathValue("id")
	f.mu.Lock()
	ord := f.orders[id]
	if ord == nil {
		f.mu.Unlock()
		f.writeProblem(w, 404, "malformed", "order not found")
		return
	}
	resp := f.orderJSONLocked(ord)
	f.mu.Unlock()
	resp["authorizations"] = f.authzURLs(ord)
	w.Header().Set("Replay-Nonce", f.nextNonce())
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (f *fakeACME) handleFinalize(w http.ResponseWriter, r *http.Request) {
	_, payload, ok := f.verifyRequest(w, r, false)
	if !ok {
		return
	}
	id := r.PathValue("id")
	var body struct {
		CSR string `json:"csr"`
	}
	if err := json.Unmarshal(payload, &body); err != nil || body.CSR == "" {
		f.writeProblem(w, 400, "badCSR", "missing csr")
		return
	}
	der, err := b64uDecode(body.CSR)
	if err != nil {
		f.writeProblem(w, 400, "badCSR", "bad csr encoding")
		return
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		f.writeProblem(w, 400, "badCSR", "unparseable csr")
		return
	}
	if err := csr.CheckSignature(); err != nil {
		f.writeProblem(w, 400, "badCSR", "bad csr signature")
		return
	}

	f.mu.Lock()
	ord := f.orders[id]
	if ord == nil {
		f.mu.Unlock()
		f.writeProblem(w, 404, "malformed", "order not found")
		return
	}
	if ord.status != "ready" {
		st := ord.status
		f.mu.Unlock()
		f.writeProblem(w, 403, "orderNotReady", "order status "+st)
		return
	}
	ord.csrDNS = csr.DNSNames
	if f.failFinalize {
		ord.status = "invalid"
		f.mu.Unlock()
		f.writeProblem(w, 400, "rejectedIdentifier", "policy forbids issuing")
		return
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      csr.Subject,
		DNSNames:     csr.DNSNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, tmpl, f.caCert, csr.PublicKey, f.caKey)
	if err != nil {
		f.mu.Unlock()
		f.writeProblem(w, 500, "serverInternal", "sign cert failed")
		return
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.caCert.Raw})
	f.seq++
	certID := fmt.Sprintf("cert-%d", f.seq)
	f.certs[certID] = append(leafPEM, caPEM...)
	ord.certID = certID
	ord.status = "valid"
	resp := f.orderJSONLocked(ord)
	f.mu.Unlock()

	w.Header().Set("Replay-Nonce", f.nextNonce())
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (f *fakeACME) handleCert(w http.ResponseWriter, r *http.Request) {
	_, _, ok := f.verifyRequest(w, r, false)
	if !ok {
		return
	}
	if !strings.Contains(r.Header.Get("Accept"), "application/pem-certificate-chain") {
		f.writeProblem(w, 406, "malformed", "accept header required")
		return
	}
	id := r.PathValue("id")
	f.mu.Lock()
	chain, exists := f.certs[id]
	f.mu.Unlock()
	if !exists {
		f.writeProblem(w, 404, "malformed", "cert not found")
		return
	}
	w.Header().Set("Replay-Nonce", f.nextNonce())
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	_, _ = w.Write(chain)
}

func TestACMEIssueSuccessWithWildcardAndBadNonceRetry(t *testing.T) {
	dns := newFakePresenter()
	f := newFakeACME(t, dns)
	f.rejectNonceOnce = true // exercise the badNonce retry path

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var logs []string
	chainPEM, keyPEM, accountURL, err := acmeIssue(context.Background(), acmeOptions{
		DirectoryURL:       f.url("/dir"),
		Email:              "owner@example.com",
		Domains:            []string{"router.example.com", "*.example.com"},
		Presenter:          dns,
		Client:             f.srv.Client(),
		AccountKey:         key,
		AccountURL:         "",
		LookupTXT:          dns.lookup,
		PropagationTimeout: 5 * time.Second,
		PropagationPoll:    20 * time.Millisecond,
		AuthzTimeout:       5 * time.Second,
		OrderTimeout:       5 * time.Second,
		PollInterval:       20 * time.Millisecond,
		Logf:               func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) },
	})
	if err != nil {
		t.Fatalf("acmeIssue failed: %v (logs: %v)", err, logs)
	}
	if accountURL == "" {
		t.Fatal("expected non-empty account URL")
	}
	if dns.pending() != 0 {
		t.Fatalf("expected all TXT records to be cleaned up, %d left", dns.pending())
	}

	tc, leaf, err := parseAndCheckKeyPair(chainPEM, keyPEM)
	if err != nil {
		t.Fatalf("issued cert/key invalid: %v", err)
	}
	if tc.Leaf == nil || leaf == nil {
		t.Fatal("missing leaf")
	}
	if leaf.Issuer.CommonName != "Fake ACME Root" {
		t.Fatalf("unexpected issuer: %s", leaf.Issuer.CommonName)
	}
	for _, want := range []string{"router.example.com", "*.example.com"} {
		found := false
		for _, n := range leaf.DNSNames {
			if n == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("leaf SANs %v missing %s", leaf.DNSNames, want)
		}
	}
	// Second call must reuse the stored account URL (kid flow) and not re-register.
	accounts := len(logs)
	if accounts == 0 {
		t.Fatal("expected logs")
	}
	if _, _, acct2, err := acmeIssue(context.Background(), acmeOptions{
		DirectoryURL:       f.url("/dir"),
		Domains:            []string{"router.example.com"},
		Presenter:          dns,
		Client:             f.srv.Client(),
		AccountKey:         key,
		AccountURL:         accountURL,
		LookupTXT:          dns.lookup,
		PropagationTimeout: 5 * time.Second,
		PropagationPoll:    20 * time.Millisecond,
		AuthzTimeout:       5 * time.Second,
		OrderTimeout:       5 * time.Second,
		PollInterval:       20 * time.Millisecond,
	}); err != nil {
		t.Fatalf("second issuance failed: %v", err)
	} else if acct2 != accountURL {
		t.Fatalf("account URL changed: %q -> %q", accountURL, acct2)
	}
}

func TestACMEIssueValidationFailure(t *testing.T) {
	dns := newFakePresenter()
	f := newFakeACME(t, dns)
	f.rejectValidation = true
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, _, _, err := acmeIssue(context.Background(), acmeOptions{
		DirectoryURL:       f.url("/dir"),
		Domains:            []string{"router.example.com"},
		Presenter:          dns,
		Client:             f.srv.Client(),
		AccountKey:         key,
		LookupTXT:          dns.lookup,
		PropagationTimeout: 2 * time.Second,
		PropagationPoll:    20 * time.Millisecond,
		AuthzTimeout:       5 * time.Second,
		OrderTimeout:       5 * time.Second,
		PollInterval:       20 * time.Millisecond,
	})
	if err == nil {
		t.Fatal("expected validation failure")
	}
	if !strings.Contains(err.Error(), "域名验证未通过") {
		t.Fatalf("unexpected error: %v", err)
	}
	if dns.pending() != 0 {
		t.Fatalf("TXT records should be cleaned up after failure, %d left", dns.pending())
	}
}

func TestACMEIssuePropagationTimeout(t *testing.T) {
	dns := newFakePresenter()
	f := newFakeACME(t, dns)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, _, _, err := acmeIssue(context.Background(), acmeOptions{
		DirectoryURL:       f.url("/dir"),
		Domains:            []string{"router.example.com"},
		Presenter:          dns,
		Client:             f.srv.Client(),
		AccountKey:         key,
		LookupTXT:          func(context.Context, string) ([]string, error) { return nil, fmt.Errorf("not yet") },
		PropagationTimeout: 150 * time.Millisecond,
		PropagationPoll:    20 * time.Millisecond,
		AuthzTimeout:       2 * time.Second,
		OrderTimeout:       2 * time.Second,
		PollInterval:       20 * time.Millisecond,
	})
	if err == nil || !strings.Contains(err.Error(), "等待 DNS 记录") {
		t.Fatalf("expected propagation timeout, got %v", err)
	}
	if dns.pending() != 0 {
		t.Fatalf("TXT records should be cleaned up after timeout, %d left", dns.pending())
	}
}

func TestACMEProblemFriendlyText(t *testing.T) {
	cases := []struct {
		typ  string
		want string
	}{
		{"urn:ietf:params:acme:error:rateLimited", "频率限制"},
		{"urn:ietf:params:acme:error:dns", "DNS 验证失败"},
		{"urn:ietf:params:acme:error:unauthorized", "域名验证未通过"},
		{"urn:ietf:params:acme:error:caa", "CAA"},
	}
	for _, c := range cases {
		got := friendlyACMEProblem(&acmeProblem{Type: c.typ, Detail: "detail"}, 400)
		if !strings.Contains(got, c.want) {
			t.Errorf("type %s -> %q, want contains %q", c.typ, got, c.want)
		}
	}
}

func TestChallengeFQDN(t *testing.T) {
	if got := challengeFQDN("example.com"); got != "_acme-challenge.example.com" {
		t.Fatalf("got %q", got)
	}
	if got := challengeFQDN("*.example.com"); got != "_acme-challenge.example.com" {
		t.Fatalf("got %q", got)
	}
	if got := challengeFQDN("router.example.com."); got != "_acme-challenge.router.example.com" {
		t.Fatalf("got %q", got)
	}
}
