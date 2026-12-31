package httpmw_test

import (
	"net/http"
	"runtime"
	"strings"
	"testing"
)

// What an unauthenticated request may carry costs a bounded amount: a 1 MiB token in
// the header or the cookie, and a megabyte of headers, reach no store and copy nothing
// of their size.
func TestMiddleware_OversizeTokenCostsLittle(t *testing.T) { //nolint:paralleltest // it measures what the whole process allocates
	const huge = 1 << 20
	long := strings.Repeat("a", huge/3)
	for _, kind := range kinds() {
		w := newWorldFor(t, kind)
		p := &probe{TB: t}
		m := w.middleware(kind, p)
		for why, r := range map[string]*http.Request{
			"a 1 MiB bearer token":  authorized("Bearer " + long + "." + long + "." + long),
			"a 1 MiB cookie":        withCookie(long + "." + long + "." + long),
			"blanks around a token": authorized(strings.Repeat(" ", huge) + "Bearer " + strings.Repeat(" ", huge) + "a a"),
			"a megabyte of pairs":   request(http.MethodGet, apiHost, "Cookie", strings.Repeat(";", huge)),
			"many headers":          request(http.MethodGet, apiHost, repeated("Authorization", "Bearer a", 2000)...),
		} {
			w.forget()
			handler := m(p.next())
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			const rounds = 20
			for range rounds {
				handler.ServeHTTP(discardAll{}, r)
			}
			runtime.ReadMemStats(&after)
			per := (after.TotalAlloc - before.TotalAlloc) / rounds
			t.Logf("%s, %s: %d B per request", kind, why, per)
			if per > 64<<10 {
				t.Errorf("%s, %s: %d B per request", kind, why, per)
			}
			if o := p.send(m, r); o.how != refused {
				t.Errorf("%s, %s: %s", kind, why, o.how)
			}
			if n := w.opened.Load(); n != 0 {
				t.Errorf("%s, %s: the stores were asked for %d times", kind, why, n)
			}
		}
	}
}

func repeated(name, value string, n int) []string {
	out := make([]string, 0, 2*n)
	for range n {
		out = append(out, name, value)
	}
	return out
}

type discardAll struct{}

func (discardAll) Header() http.Header         { return http.Header{} }
func (discardAll) Write(b []byte) (int, error) { return len(b), nil }
func (discardAll) WriteHeader(int)             {}
