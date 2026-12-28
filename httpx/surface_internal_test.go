package httpx

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// writableBody is the body of a 101: the transport hands the connection over.
type writableBody struct{ io.ReadCloser }

func (writableBody) Write(p []byte) (int, error) { return len(p), nil }

func TestCappedBody_CloseEndsTheWatchOnTheContext(t *testing.T) {
	t.Parallel()
	body := newBody("")
	b := newCappedBody(context.Background(), writableBody{body}, 1)
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if b.stop() {
		t.Error("the context was still watched after Close")
	}
	if n := body.closes.Load(); n != 1 {
		t.Errorf("the body was closed %d times", n)
	}
}

func TestRoundTrip_ResponseNamesTheRequestOfTheCaller(t *testing.T) {
	t.Parallel()
	eachClient(t, testConfig(), serve(http.NotFoundHandler()), func(t *testing.T, c *Client, s *server) {
		req := get(t, s.url)
		resp, err := c.HTTP().Transport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		if err := resp.Body.Close(); err != nil {
			t.Error(err)
		}
		if resp.Request != req {
			t.Error("the response names the copy that was sent")
		}
	})
}

// A host in brackets that need none is dialed without them, as the transport
// writes it.
func TestPinned_AddressInTheFormOfTheTransport(t *testing.T) {
	t.Parallel()
	s := serve(http.NotFoundHandler())(t, false)
	host, port, err := net.SplitHostPort(s.addr)
	if err != nil {
		t.Fatal(err)
	}
	c := mustPinned(t, testConfig(), "["+host+"]:"+port, seams{})
	if _, err := fetch(c.Do, get(t, s.url)); err != nil {
		t.Error(err)
	}
}

// The doc comments say these of net/http; a change there must show here.
func TestHTTP_DocumentedLimits(t *testing.T) {
	t.Parallel()
	const plain = 100_000
	start := serve(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		z := gzip.NewWriter(w)
		if _, err := io.WriteString(z, strings.Repeat("a", plain)); err != nil {
			t.Error(err)
		}
		if err := z.Close(); err != nil {
			t.Error(err)
		}
	}))
	eachClient(t, testConfig(), start, func(t *testing.T, c *Client, s *server) {
		h := c.HTTP()
		for _, r := range []struct {
			header string
			whole  bool // decompressed
		}{{"", true}, {"bytes=0-", false}} {
			req := get(t, s.url)
			if r.header != "" {
				req.Header.Set("Range", r.header)
			}
			got, err := fetch(h.Do, req)
			if err != nil {
				t.Fatal(err)
			}
			if (len(got.body) == plain) != r.whole {
				t.Errorf("Range %q: %d bytes, want decompressed %t", r.header, len(got.body), r.whole)
			}
			h.CloseIdleConnections()
		}
		if n := s.accepted.Load(); n != 1 {
			t.Errorf("%d connections, want 1 that CloseIdleConnections left open", n)
		}
	})
}

// net/http asks for the body again when it sends a request a second time, and tells
// an absent body by the identity of http.NoBody.
func TestWithOwnBody(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]io.ReadCloser{"no body": nil, "http.NoBody": http.NoBody} {
		again := func() (io.ReadCloser, error) { return body, nil }
		out := &http.Request{Body: body, GetBody: again}
		withOwnBody(out)
		if out.Body != body {
			t.Errorf("%s became %T", name, out.Body)
		}
	}
	once := &http.Request{Body: newBody("x")}
	withOwnBody(once)
	if once.GetBody != nil {
		t.Error("a body that cannot be sent again got a GetBody")
	}
	first, second := newBody("first"), newBody("second")
	var failed error
	out := &http.Request{Body: first, GetBody: func() (io.ReadCloser, error) {
		if failed != nil {
			return nil, failed
		}
		return second, nil
	}}
	withOwnBody(out)
	again, err := out.GetBody()
	if err != nil {
		t.Fatal(err)
	}
	for want, body := range map[string]io.ReadCloser{"first": out.Body, "second": again} {
		if _, ok := body.(requestBody); !ok {
			t.Errorf("the %s body is a %T, whose errors reach the caller as they are", want, body)
		}
		got, err := io.ReadAll(body)
		if err = errors.Join(err, body.Close()); err != nil || string(got) != want {
			t.Errorf("the %s body reads %q, %v", want, got, err)
		}
	}
	if first.closes.Load() != 1 || second.closes.Load() != 1 {
		t.Errorf("the bodies were closed %d and %d times", first.closes.Load(), second.closes.Load())
	}
	failed = fmt.Errorf("a reader: %w", ErrBlockedAddress)
	if body, err := out.GetBody(); body != nil || err == nil || err.Error() != failed.Error() || errors.Is(err, ErrBlockedAddress) {
		t.Errorf("GetBody = %v, %v; want no body and the text of %q alone", body, err, failed)
	}
}

// Every field of Config bounds a request and none of them lifts a rule, so a field
// that is added has to be looked at here.
func TestConfig_HasNoSwitchForARule(t *testing.T) {
	t.Parallel()
	for typ, want := range map[reflect.Type][]string{
		reflect.TypeFor[Config]():       {"Timeout", "MaxResponseBytes", "RootCAs"},
		reflect.TypeFor[PinnedConfig](): {"Config", "Address"},
	} {
		got := make([]string, 0, typ.NumField())
		for i := range typ.NumField() {
			got = append(got, typ.Field(i).Name)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s has the fields %q, want %q", typ, got, want)
		}
	}
	if n := reflect.TypeFor[Client]().NumField(); n != 2 || reflect.TypeFor[Client]().Field(0).IsExported() || reflect.TypeFor[Client]().Field(1).IsExported() {
		t.Error("a caller can reach into a Client")
	}
}
