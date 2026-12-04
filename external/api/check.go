// Package handler exposes the public, single-host HTTPS check.
package handler

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	siteOrigin   = "https://mahdihedhli.github.io"
	proofPath    = "/.well-known/pqc-scanner.txt"
	challengeTTL = 20 * time.Minute
	clockSkew    = 90 * time.Second
	probeTimeout = 8 * time.Second
)

var (
	label        = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	tld          = regexp.MustCompile(`^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	projectLabel = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)
	reserved     = prefixes(
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3",
		"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20",
	)
	globalIPv6 = netip.MustParsePrefix("2000::/3")
)

type apiInput struct {
	Hostname  string `json:"hostname"`
	Project   string `json:"project,omitempty"`
	PublicKey string `json:"public_key"`
	Expires   int64  `json:"expires"`
	Signature string `json:"signature"`
}

type target struct {
	Host string
	Path string
}

type result struct {
	Hostname                   string `json:"hostname"`
	TLSVersion                 string `json:"tls_version"`
	KeyExchange                string `json:"key_exchange"`
	KeyExchangeKind            string `json:"key_exchange_kind"`
	CipherSuite                string `json:"cipher_suite"`
	CertificateKey             string `json:"certificate_key"`
	CertificateIssuerSignature string `json:"certificate_issuer_signature"`
	CertificateExpires         string `json:"certificate_expires"`
	ObservedAt                 string `json:"observed_at"`
}

type service struct {
	now     func() time.Time
	resolve func(context.Context, string) ([]netip.Addr, error)
	probe   func(context.Context, target, netip.Addr, string) (tls.ConnectionState, error)
	gate    *scanGate
}

type scanGate struct {
	mu      sync.Mutex
	minute  int64
	total   int
	peers   map[string]int
	hosts   map[string]int
	running int
}

var processGate scanGate

func (g *scanGate) try(now time.Time, peer, host string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	minute := now.Unix() / 60
	if minute != g.minute || g.peers == nil {
		g.minute, g.total = minute, 0
		g.peers, g.hosts = make(map[string]int), make(map[string]int)
	}
	if g.running >= 3 || g.total >= 24 || g.peers[peer] >= 6 || g.hosts[host] >= 4 {
		return false
	}
	g.total++
	g.peers[peer]++
	g.hosts[host]++
	g.running++
	return true
}

func (g *scanGate) done() {
	g.mu.Lock()
	g.running--
	g.mu.Unlock()
}

func Handler(w http.ResponseWriter, r *http.Request) {
	handler := service{now: time.Now,
		resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host+".")
		}, probe: verifyEndpoint, gate: &processGate}
	handler.serve(w, r)
}

func (s service) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Vary", "Origin")
	if r.Header.Get("Origin") == siteOrigin {
		w.Header().Set("Access-Control-Allow-Origin", siteOrigin)
	}
	if r.Method == http.MethodGet {
		write(w, http.StatusOK, map[string]any{"ready": true, "version": 1})
		return
	}
	if r.Header.Get("Origin") != siteOrigin {
		failure(w, http.StatusForbidden, "Open the scanner on its GitHub Pages site.")
		return
	}
	if r.Method == http.MethodOptions {
		w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		w.Header().Set("Access-Control-Max-Age", "300")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST, OPTIONS")
		failure(w, http.StatusMethodNotAllowed, "Use POST to check an endpoint.")
		return
	}
	var input apiInput
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	body := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	body.DisallowUnknownFields()
	if media != "application/json" || body.Decode(&input) != nil || body.Decode(new(any)) != io.EOF {
		failure(w, http.StatusBadRequest, "Send one valid JSON request.")
		return
	}
	t, err := parseTarget(input.Hostname, input.Project)
	if err != nil {
		failure(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.valid(input, t) {
		failure(w, http.StatusBadRequest, "Generate a fresh verification file for this hostname and folder.")
		return
	}
	if s.gate != nil {
		peer, _, _ := net.SplitHostPort(r.RemoteAddr)
		if forwarded, err := netip.ParseAddr(r.Header.Get("X-Vercel-Forwarded-For")); err == nil {
			peer = forwarded.Unmap().String()
		}
		if !s.gate.try(s.now(), peer, t.Host) {
			w.Header().Set("Retry-After", "60")
			failure(w, http.StatusTooManyRequests, "The check is rate limited. Try again in a minute.")
			return
		}
		defer s.gate.done()
	}
	s.scan(w, r.Context(), t, "pqc-scanner-v1="+input.PublicKey)
}

func parseTarget(host, project string) (target, error) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	labels := strings.Split(host, ".")
	if len(host) > 253 || len(labels) < 2 || !tld.MatchString(labels[len(labels)-1]) {
		return target{}, errors.New("Enter one public HTTPS hostname without a URL, path, or port.")
	}
	for _, part := range labels {
		if !label.MatchString(part) {
			return target{}, errors.New("Enter one public DNS hostname using ASCII letters, numbers, and hyphens.")
		}
	}
	for _, suffix := range []string{"localhost", "local", "internal", "test", "invalid", "onion", "home.arpa"} {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return target{}, errors.New("Enter a public DNS hostname.")
		}
	}
	path := proofPath
	if project != "" {
		if len(labels) != 3 || !strings.HasSuffix(host, ".github.io") || !projectLabel.MatchString(project) {
			return target{}, errors.New("A project folder is available only for a GitHub Pages hostname.")
		}
		path = "/" + project + proofPath
	}
	return target{Host: host, Path: path}, nil
}

func (s service) valid(input apiInput, t target) bool {
	now := s.now()
	if input.Expires <= now.Unix() || input.Expires > now.Add(challengeTTL+clockSkew).Unix() {
		return false
	}
	curve := elliptic.P256()
	key, err := base64.RawURLEncoding.Strict().DecodeString(input.PublicKey)
	if err != nil || len(key) != 65 {
		return false
	}
	point, err := ecdsa.ParseUncompressedPublicKey(curve, key)
	if err != nil {
		return false
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(input.Signature)
	if err != nil || len(signature) != 64 {
		return false
	}
	message := strings.Join([]string{"pqc-scanner-v1", siteOrigin, t.Host, t.Path, strconv.FormatInt(input.Expires, 10)}, "\n")
	hash := sha256.Sum256([]byte(message))
	return ecdsa.Verify(point, hash[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:]))
}

func (s service) scan(w http.ResponseWriter, ctx context.Context, t target, proof string) {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	addresses, err := s.resolve(ctx, t.Host)
	if err != nil || len(addresses) == 0 || len(addresses) > 32 {
		failure(w, http.StatusUnprocessableEntity, "Could not resolve a usable public address for this hostname.")
		return
	}
	var address netip.Addr
	for _, candidate := range addresses {
		candidate = candidate.Unmap()
		if !public(candidate) {
			failure(w, http.StatusUnprocessableEntity, "Every DNS answer must point to a public address.")
			return
		}
		if !address.IsValid() || (!address.Is4() && candidate.Is4()) {
			address = candidate
		}
	}
	state, err := s.probe(ctx, t, address, proof)
	if err != nil {
		if errors.Is(err, errProof) {
			failure(w, http.StatusUnprocessableEntity, "The proof file did not match. Check the URL, file contents, and publication. The proof URL must return HTTP 200 directly.")
		} else {
			failure(w, http.StatusUnprocessableEntity, "Could not complete a verified HTTPS connection on port 443.")
		}
		return
	}
	leaf := state.PeerCertificates[0]
	group, kind := state.CurveID.String(), "unknown"
	switch state.CurveID {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		kind = "hybrid"
	case tls.CurveID(514):
		group, kind = "MLKEM1024", "post_quantum"
	case tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521:
		kind = "classical"
	case 0:
		if state.Version == tls.VersionTLS12 {
			group, kind = "Not reported", "unknown"
		}
	}
	write(w, http.StatusOK, result{Hostname: t.Host, TLSVersion: tls.VersionName(state.Version),
		KeyExchange: group, KeyExchangeKind: kind, CipherSuite: tls.CipherSuiteName(state.CipherSuite),
		CertificateKey: certificateKey(leaf), CertificateIssuerSignature: leaf.SignatureAlgorithm.String(),
		CertificateExpires: leaf.NotAfter.UTC().Format(time.RFC3339), ObservedAt: s.now().UTC().Format(time.RFC3339)})
}

func prefixes(values ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		out = append(out, netip.MustParsePrefix(value))
	}
	return out
}

func public(addr netip.Addr) bool {
	if !addr.IsGlobalUnicast() || addr.Zone() != "" || (addr.Is6() && !globalIPv6.Contains(addr)) {
		return false
	}
	for _, prefix := range reserved {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

var errProof = errors.New("proof mismatch")

func verifyEndpoint(ctx context.Context, t target, address netip.Addr, proof string) (tls.ConnectionState, error) {
	var unknown tls.ConnectionState
	dialer := net.Dialer{Timeout: probeTimeout}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: t.Host},
		DialContext: func(ctx context.Context, _, requested string) (net.Conn, error) {
			if requested != net.JoinHostPort(t.Host, "443") {
				return nil, errors.New("invalid scope")
			}
			return dialer.DialContext(ctx, "tcp", net.JoinHostPort(address.String(), "443"))
		},
		DisableKeepAlives: true, DisableCompression: true,
		MaxResponseHeaderBytes: 16384, TLSHandshakeTimeout: probeTimeout,
	}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+t.Host+t.Path, nil)
	if err != nil {
		return unknown, err
	}
	req.Header.Set("User-Agent", "Dont-Panic-PQC-Scanner/1.0")
	req.Header.Set("Accept", "text/plain")
	req.Header.Set("Cache-Control", "no-cache")
	res, err := client.Do(req)
	if err != nil {
		return unknown, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return unknown, errProof
	}
	content, err := io.ReadAll(io.LimitReader(res.Body, 513))
	if err != nil || len(content) > 512 || !hmac.Equal([]byte(strings.TrimSpace(string(content))), []byte(proof)) {
		return unknown, errProof
	}
	if res.TLS == nil || len(res.TLS.PeerCertificates) == 0 || len(res.TLS.VerifiedChains) == 0 {
		return unknown, errors.New("unverified peer")
	}
	return *res.TLS, nil
}

func certificateKey(leaf *x509.Certificate) string {
	switch key := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", key.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA-" + key.Curve.Params().Name
	default:
		return leaf.PublicKeyAlgorithm.String()
	}
}

func failure(w http.ResponseWriter, status int, message string) {
	write(w, status, map[string]string{"error": message})
}

func write(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}
