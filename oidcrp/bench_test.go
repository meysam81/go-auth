package oidcrp_test

import (
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/oidcrp"
)

func BenchmarkBegin(b *testing.B) {
	w := newWire(b, oidcrp.OIDC)
	w.begin()
	b.ReportAllocs()
	for b.Loop() {
		w.begin()
	}
}

// benchComplete measures Complete alone, over loopback TLS.
func benchComplete(b *testing.B, protocol oidcrp.Protocol) {
	b.Helper()
	w := newWire(b, protocol)
	w.prepare(w.honest(nil), "", nil)
	if _, err := w.whole(); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		b.StopTimer()
		request := w.back(w.begin())
		b.StartTimer()
		if _, err := w.finish(request); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkComplete_OIDC(b *testing.B)   { benchComplete(b, oidcrp.OIDC) }
func BenchmarkComplete_OAuth2(b *testing.B) { benchComplete(b, oidcrp.OAuth2) }

// What a stranger with a made-up cookie costs.
func BenchmarkComplete_Unbound(b *testing.B) {
	w := newWire(b, oidcrp.OIDC)
	begun := w.begin()
	request := back(b, url.Values{"state": {asked(b, begun).Get("state")}, "code": {"c"}}.Encode(), &http.Cookie{Name: begun.Binding.Name, Value: random(b)}) //nolint:gosec // G124: a cookie of a client
	b.ReportAllocs()
	for b.Loop() {
		if _, err := w.finish(request); err == nil {
			b.Fatal("accepted")
		}
		w.log.take()
	}
}

func BenchmarkHandoffRedeem(b *testing.B) {
	w := newWire(b, oidcrp.OAuth2)
	w.prepare(w.honest(nil), "", nil)
	request := w.back(w.begin())
	res, err := w.finish(request)
	if err != nil {
		b.Fatal(err)
	}
	payload := make([]byte, 1<<10)
	b.ReportAllocs()
	for b.Loop() {
		code, err := w.client.Handoff(b.Context(), w.flows, res, payload, start)
		if err != nil {
			b.Fatal(err)
		}
		if _, _, err = w.client.Redeem(b.Context(), w.flows, code, request, start); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSafeReturnPath(b *testing.B) {
	path := "/inbox/2041/03?sort=date&page=" + strconv.Itoa(int(time.March)) + "#top"
	b.ReportAllocs()
	for b.Loop() {
		if !oidcrp.SafeReturnPath(path) {
			b.Fatal("refused")
		}
	}
}
