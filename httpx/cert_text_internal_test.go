package httpx

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// certRefused sends a request to a server whose certificate nobody trusts and
// has the one DNS name dnsName, and returns the error of Do.
func certRefused(t *testing.T, dnsName string) error {
	t.Helper()
	cert, _ := selfSigned(t, dnsName)
	s := httptest.NewUnstartedServer(http.NotFoundHandler())
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	s.StartTLS()
	t.Cleanup(s.Close)
	_, port, err := net.SplitHostPort(s.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	address := "idp.example.test:" + port
	c := mustPinned(t, testConfig(), address, seams{resolver: resolvesTo("127.0.0.1")})
	_, err = fetch(c.Do, get(t, "https://"+address+"/"))
	var refused *tls.CertificateVerificationError
	if !errors.As(err, &refused) {
		t.Fatalf("error %v, want a certificate refusal in the chain", err)
	}
	return err
}

// CWE-117: the names in a certificate are chosen by the server, and the name
// check runs before the chain is built, so no trusted issuer is needed to put
// them into an error. The text of Do's error is the one that goes to a log.
func TestDo_ErrorTextCarriesNoCertificateNames(t *testing.T) {
	t.Parallel()
	const forged = "forged-by-the-server"
	if text := certRefused(t, "a.test\nlevel=info msg="+forged).Error(); strings.Contains(text, forged) || strings.ContainsAny(text, "\r\n") {
		t.Errorf("the text repeats the certificate: %q", text)
	}
}

// CWE-117: a long name with control bytes neither fills a log nor drives a terminal.
func TestDo_ErrorTextRepeatsNoCertificateName(t *testing.T) {
	t.Parallel()
	text := certRefused(t, strings.Repeat("a", 4096)+"\nforged log line\x1b[2J.test").Error()
	if strings.ContainsAny(text, "\n\x1b") || strings.Contains(text, "forged") || len(text) > 300 {
		t.Errorf("the text repeats the certificate (%d bytes)", len(text))
	}
}
