package applet

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

// CertInfo is the certificate summary shown in the UI and MCP summary.
type CertInfo struct {
	Present        bool     `json:"present"`
	Source         string   `json:"source"`
	Subject        string   `json:"subject"`
	Issuer         string   `json:"issuer"`
	IssuerOrg      string   `json:"issuer_org"`
	DNSNames       []string `json:"dns_names"`
	NotBefore      string   `json:"not_before"`
	NotAfter       string   `json:"not_after"`
	DaysLeft       int      `json:"days_left"`
	Valid          bool     `json:"valid"`
	CoversDomains  bool     `json:"covers_domains"`
	MissingDomains []string `json:"missing_domains"`
	KeyType        string   `json:"key_type"`
	Serial         string   `json:"serial"`
	UpdatedAt      string   `json:"updated_at"`
	IsStaging      bool     `json:"is_staging"`
	ACMEDirectory  string   `json:"acme_directory"`
}

func parseLeaf(certPEM []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("证书 PEM 格式无效（缺少 CERTIFICATE 块）")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, errors.New("证书解析失败")
	}
	return leaf, nil
}

// parseAndCheckKeyPair validates a certificate chain and matching private key.
func parseAndCheckKeyPair(certPEM, keyPEM []byte) (tls.Certificate, *x509.Certificate, error) {
	tc, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		msg := strings.ToLower(err.Error())
		switch {
		case strings.Contains(msg, "private key does not match"):
			return tls.Certificate{}, nil, errors.New("证书与私钥不匹配")
		case strings.Contains(msg, "failed to find any pem data"):
			return tls.Certificate{}, nil, errors.New("证书或私钥不是有效的 PEM 文本")
		default:
			return tls.Certificate{}, nil, errors.New("证书或私钥格式无效")
		}
	}
	if len(tc.Certificate) == 0 {
		return tls.Certificate{}, nil, errors.New("证书链为空")
	}
	leaf, err := x509.ParseCertificate(tc.Certificate[0])
	if err != nil {
		return tls.Certificate{}, nil, errors.New("证书解析失败")
	}
	tc.Leaf = leaf
	return tc, leaf, nil
}

// missingDomains returns configured names not covered by the certificate.
func missingDomains(leaf *x509.Certificate, domains []string) []string {
	if leaf == nil {
		return append([]string(nil), domains...)
	}
	sanSet := make(map[string]bool, len(leaf.DNSNames))
	for _, n := range leaf.DNSNames {
		sanSet[strings.ToLower(n)] = true
	}
	var missing []string
	for _, raw := range domains {
		d := strings.ToLower(strings.TrimSpace(raw))
		if d == "" {
			continue
		}
		if strings.HasPrefix(d, "*.") {
			// A wildcard request is only covered by an identical wildcard SAN.
			if !sanSet[d] {
				missing = append(missing, d)
			}
			continue
		}
		if err := leaf.VerifyHostname(d); err != nil {
			missing = append(missing, d)
		}
	}
	return missing
}

func keyTypeName(pub crypto.PublicKey) string {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		bits := k.Curve.Params().BitSize
		name := k.Curve.Params().Name
		if bits == 256 {
			name = "P-256"
		} else if bits == 384 {
			name = "P-384"
		}
		return fmt.Sprintf("ECDSA %s", name)
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case ed25519.PublicKey:
		return "Ed25519"
	default:
		return "未知"
	}
}

func certInfo(leaf *x509.Certificate, meta CertMeta, domains []string, now time.Time) CertInfo {
	info := CertInfo{
		Source:         meta.Source,
		UpdatedAt:      meta.UpdatedAt,
		IsStaging:      meta.IsStaging,
		ACMEDirectory:  meta.ACMEDirectory,
		DNSNames:       []string{},
		MissingDomains: []string{},
		CoversDomains:  true,
	}
	if leaf == nil {
		return info
	}
	info.Present = true
	if info.Source == "" {
		info.Source = CertModeManual
	}
	info.Subject = leaf.Subject.String()
	info.Issuer = leaf.Issuer.CommonName
	info.IssuerOrg = strings.Join(leaf.Issuer.Organization, " ")
	if len(leaf.DNSNames) > 0 {
		info.DNSNames = append([]string(nil), leaf.DNSNames...)
	}
	info.NotBefore = leaf.NotBefore.Format(time.RFC3339)
	info.NotAfter = leaf.NotAfter.Format(time.RFC3339)
	info.DaysLeft = int(leaf.NotAfter.Sub(now).Hours() / 24)
	info.Valid = !now.Before(leaf.NotBefore) && !now.After(leaf.NotAfter)
	missing := missingDomains(leaf, domains)
	if missing != nil {
		info.MissingDomains = missing
	}
	info.CoversDomains = len(missing) == 0
	info.KeyType = keyTypeName(leaf.PublicKey)
	if leaf.SerialNumber != nil {
		info.Serial = strings.ToUpper(hex.EncodeToString(leaf.SerialNumber.Bytes()))
	}
	return info
}
