package handler

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

var fixed = time.Unix(1800000000, 0)

func signed(t *testing.T, scope target) apiInput {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	expires := fixed.Add(10 * time.Minute).Unix()
	message := strings.Join([]string{"pqc-scanner-v1", siteOrigin, scope.Host, scope.Path, strconv.FormatInt(expires, 10)}, "\n")
	digest := sha256.Sum256([]byte(message))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return apiInput{Hostname: scope.Host, Expires: expires, PublicKey: base64.RawURLEncoding.EncodeToString(point),
		Signature: base64.RawURLEncoding.EncodeToString(signature)}
}

func request(t *testing.T, service service, input apiInput, origin string) *httptest.ResponseRecorder {
	t.Helper()
	data, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/api/check", strings.NewReader(string(data)))
	r.Header.Set("Origin", origin)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	service.serve(w, r)
	return w
}

func TestScopeAcceptsOnlyPublicHostnames(t *testing.T) {
	for _, bad := range []string{"127.0.0.1", "https://example.com", "example.com:8443", "example.com/file", "x.home.arpa", "ipmi.local"} {
		if _, err := parseTarget(bad, ""); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, bad := range []string{"../Other", "sub/folder", "."} {
		if _, err := parseTarget("owner.github.io", bad); err == nil {
			t.Errorf("accepted project %q", bad)
		}
	}
	scope, err := parseTarget("Owner.GitHub.IO.", "My-Repo")
	if err != nil || scope != (target{"owner.github.io", "/My-Repo/.well-known/pqc-scanner.txt"}) {
		t.Fatalf("unexpected scope: %#v, %v", scope, err)
	}
}

func TestInvalidOriginOrScopeDoesNotResolve(t *testing.T) {
	scope := target{"example.com", proofPath}
	input := signed(t, scope)
	svc := service{now: func() time.Time { return fixed }, resolve: func(context.Context, string) ([]netip.Addr, error) {
		t.Fatal("invalid request resolved a hostname")
		return nil, nil
	}}
	if w := request(t, svc, input, "https://other.example"); w.Code != 403 || w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("origin check: %d", w.Code)
	}
	input.Hostname = "other.example"
	if w := request(t, svc, input, siteOrigin); w.Code != 400 {
		t.Fatalf("signature scope check: %d", w.Code)
	}
	input = signed(t, scope)
	svc.now = func() time.Time { return fixed.Add(21 * time.Minute) }
	if w := request(t, svc, input, siteOrigin); w.Code != 400 {
		t.Fatalf("expired signature was not rejected: %d", w.Code)
	}
}

func TestMixedDNSAnswersNeverConnect(t *testing.T) {
	for _, address := range []string{"10.0.0.7", "127.0.0.1", "::ffff:169.254.169.254", "fe80::7", "100.100.0.5", "2001:db8::2"} {
		svc := service{
			now: func() time.Time { return fixed },
			resolve: func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr(address)}, nil
			},
			probe: func(context.Context, target, netip.Addr, string) (tls.ConnectionState, error) {
				t.Fatal("unsafe answer reached the probe")
				return tls.ConnectionState{}, nil
			},
		}
		if w := request(t, svc, signed(t, target{"example.com", proofPath}), siteOrigin); w.Code != 422 {
			t.Errorf("mixed DNS answers yielded %d for %s", w.Code, address)
		}
	}
}

func TestProofFailureAndSuccessfulEvidence(t *testing.T) {
	scope := target{"example.com", proofPath}
	input := signed(t, scope)
	address := netip.MustParseAddr("1.1.1.1")
	calls := 0
	fail := true
	svc := service{
		now:     func() time.Time { return fixed },
		resolve: func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{address}, nil },
		probe: func(_ context.Context, requested target, pinned netip.Addr, proof string) (tls.ConnectionState, error) {
			calls++
			if requested != scope || pinned != address || proof != "pqc-scanner-v1="+input.PublicKey {
				t.Fatal("target, proof, or address was not pinned")
			}
			if fail {
				return tls.ConnectionState{}, errProof
			}
			return tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768,
				CipherSuite: tls.TLS_AES_256_GCM_SHA384, PeerCertificates: []*x509.Certificate{
					{PublicKeyAlgorithm: x509.Ed25519, SignatureAlgorithm: x509.SHA256WithRSA},
				}}, nil
		},
	}
	w := request(t, svc, input, siteOrigin)
	if w.Code != 422 || strings.Contains(w.Body.String(), "key_exchange") || calls != 1 {
		t.Fatalf("proof failure disclosed evidence: %d %s", w.Code, w.Body)
	}
	fail = false
	w = request(t, svc, input, siteOrigin)
	var got result
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if w.Code != 200 || calls != 2 || got.KeyExchangeKind != "hybrid" ||
		got.CertificateKey != "Ed25519" || got.TLSVersion != "TLS 1.3" {
		t.Fatalf("unexpected probe result: %d %#v", w.Code, got)
	}
}

func TestScanGateBoundsPerEndpointAndConcurrentScans(t *testing.T) {
	gate := &scanGate{}
	for i := 0; i < 3; i++ {
		if !gate.try(fixed, "peer", "host") {
			t.Fatal("unexpected throttle")
		}
	}
	if gate.try(fixed, "other", "other") {
		t.Fatal("concurrent scan accepted")
	}
	gate.done()
	if !gate.try(fixed, "other", "host") {
		t.Fatal("unexpected throttle")
	}
	gate.done()
	if gate.try(fixed, "other", "host") {
		t.Fatal("per-host rate exceeded")
	}
}

func TestTransportNetworkErrorStaysGeneric(t *testing.T) {
	svc := service{now: func() time.Time { return fixed },
		resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
		},
		probe: func(context.Context, target, netip.Addr, string) (tls.ConnectionState, error) {
			return tls.ConnectionState{}, errors.New("remote error detail")
		}}
	w := request(t, svc, signed(t, target{"example.com", proofPath}), siteOrigin)
	if w.Code != 422 || strings.Contains(w.Body.String(), "remote error detail") {
		t.Fatalf("unexpected transport response: %d %s", w.Code, w.Body)
	}
}
