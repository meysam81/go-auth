package oauthrs_test

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/oauthrs"
)

func BenchmarkBearerToken(b *testing.B) {
	r := httptest.NewRequest(http.MethodPost, "/mcp", http.NoBody)
	r.Header.Set("Authorization", "Bearer ory_at_"+strings.Repeat("a", 80))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := oauthrs.BearerToken(r); err != nil {
			b.Fatal(err)
		}
	}
}

// benchVerify verifies one token b.N times against body; accepted says which
// answer each call must give.
func benchVerify(b *testing.B, body string, accepted bool, edit func(*oauthrs.IntrospectorConfig)) {
	b.Helper()
	cfg := validConfig(plainEndpoint)
	cfg.HTTPClient = always(body)
	edit(&cfg)
	in, err := oauthrs.NewIntrospector(cfg)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := in.Verify(b.Context(), "ory_at_tok"); (err == nil) != accepted {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerify_CacheHit(b *testing.B) {
	benchVerify(b, answer(nil), true, func(c *oauthrs.IntrospectorConfig) { c.CacheTTL = time.Minute })
}

func BenchmarkVerify_RefusalHit(b *testing.B) {
	benchVerify(b, `{"active":false}`, false, func(c *oauthrs.IntrospectorConfig) { c.RefusalCacheTTL = time.Minute })
}

func BenchmarkVerify_Miss(b *testing.B) {
	benchVerify(b, answer(nil), true, func(*oauthrs.IntrospectorConfig) {})
}

// BenchmarkVerify_SlotsFull is what a flood costs while every slot is taken.
func BenchmarkVerify_SlotsFull(b *testing.B) {
	entered, release := make(chan struct{}, 1), make(chan struct{})
	cfg := validConfig(plainEndpoint)
	cfg.HTTPClient, cfg.MaxConcurrent = stalled(entered, release, answer(nil)), 1
	in, err := oauthrs.NewIntrospector(cfg)
	if err != nil {
		b.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := in.Verify(b.Context(), "holder")
		done <- err
	}()
	<-entered
	tokens := make([]string, 1024)
	for i := range tokens {
		tokens[i] = "flood" + strconv.Itoa(i)
	}
	i := 0
	b.ReportAllocs()
	for b.Loop() {
		if _, err := in.Verify(b.Context(), tokens[i%len(tokens)]); err == nil {
			b.Fatal("verified with every slot taken")
		}
		i++
	}
	close(release)
	if err := <-done; err != nil {
		b.Fatal(err)
	}
}
