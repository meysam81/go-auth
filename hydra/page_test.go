package hydra_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/hydra"
)

const pageLimit = 16 << 20

// store answers both lists from records, honoring page_size and page_token as
// Hydra does, and keeps the page sizes it was asked for.
type store struct {
	records []string
	status  int
	asked   []string
}

func (s *store) client(t *testing.T) *hydra.Client {
	t.Helper()
	return over(t, func(r *http.Request) (*http.Response, error) {
		q := r.URL.Query()
		s.asked = append(s.asked, q.Get("page_size"))
		size, err := strconv.Atoi(q.Get("page_size"))
		if err != nil {
			return nil, err
		}
		from := 0
		if token := q.Get("page_token"); token != "" {
			if from, err = strconv.Atoi(token); err != nil {
				return nil, err
			}
		}
		to, h := min(from+size, len(s.records)), http.Header{}
		if to < len(s.records) {
			h.Set("Link", nextLink(strconv.Itoa(to)))
		}
		return reply(r, max(s.status, http.StatusOK), h, "["+strings.Join(s.records[from:to], ",")+"]"), nil
	})
}

// record is one of either list, of n bytes, with its id first as Hydra writes it.
func record(id string, n int) string {
	s := fmt.Sprintf(`{"client_id":%q,"consent_request_id":%q,"client_name":"`, id, id)
	return s + strings.Repeat("a", n-len(s)-2) + `"}`
}

// CWE-400: a client chooses how long its registration and its request URL are,
// so a page of long records is read in smaller ones, and every record once.
func TestList_ShrinksAPageOverTheCap(t *testing.T) {
	t.Parallel()
	s := &store{}
	want := make([]string, 0, 17)
	for i := range cap(want) {
		want = append(want, "r"+strconv.Itoa(i))
		s.records = append(s.records, record(want[i], 1<<20))
	}
	c := s.client(t)
	got, err := c.ListConsentSessions(t.Context(), "u1")
	if err != nil {
		t.Fatalf("ListConsentSessions: %v", err)
	}
	ids := make([]string, 0, len(got))
	for _, g := range got {
		ids = append(ids, g.ConsentRequestID)
	}
	if !slices.Equal(ids, want) {
		t.Errorf("consents %q, want %q", ids, want)
	}
	if sizes := []string{"50", "10", "50"}; !slices.Equal(s.asked, sizes) {
		t.Errorf("asked for pages of %q, want %q", s.asked, sizes)
	}

	page, err := c.ListClients(t.Context(), "")
	if err != nil || len(page.Clients) != 10 || page.Clients[9].ClientID != "r9" || page.NextPageToken != "10" {
		t.Errorf("ListClients: %d clients, next %q, %v; want the first 10", len(page.Clients), page.NextPageToken, err)
	}
}

// CWE-400: one record over the cap costs itself alone. The error names it and
// the page after it, so the rest is still listed and the record can be removed.
func TestListClients_OversizedRecordNamesItAndTheNextPage(t *testing.T) {
	t.Parallel()
	s := &store{records: []string{record("a", 200), record("big", pageLimit), record("b", 200)}}
	c := s.client(t)
	page, err := c.ListClients(t.Context(), "")
	if err != nil || len(page.Clients) != 1 || page.Clients[0].ClientID != "a" || page.NextPageToken != "1" {
		t.Fatalf("the page before it: %+v, %v", page, err)
	}
	page, err = c.ListClients(t.Context(), page.NextPageToken)
	plainFailure(t, "the record", err)
	var tooLarge *hydra.OversizedRecordError
	if !errors.As(err, &tooLarge) || tooLarge.ID != "big" || tooLarge.NextPageToken != "2" || page.Clients != nil {
		t.Fatalf("the record: %d clients, %v (%+v); want an error that names big and page 2", len(page.Clients), err, tooLarge)
	}
	if text := err.Error(); !strings.Contains(text, `"big"`) || len(text) > 200 {
		t.Errorf("the error reads %.300q", text)
	}
	if sizes := []string{"50", "10", "1", "50", "10", "1"}; !slices.Equal(s.asked, sizes) {
		t.Errorf("asked for pages of %q, want %q", s.asked, sizes)
	}
	page, err = c.ListClients(t.Context(), tooLarge.NextPageToken)
	if err != nil || len(page.Clients) != 1 || page.Clients[0].ClientID != "b" {
		t.Errorf("the page after it: %+v, %v", page, err)
	}

}

// The cap is 16 MiB of a page to the byte: the brackets are two of them.
func TestList_CapBoundary(t *testing.T) {
	t.Parallel()
	fits := (&store{records: []string{record("fits", pageLimit-2)}}).client(t)
	if page, err := fits.ListClients(t.Context(), ""); err != nil || len(page.Clients) != 1 {
		t.Errorf("a page of 16 MiB: %d clients, %v", len(page.Clients), err)
	}
	// The record ends at the cap or a byte before it: only the end of the page is cut.
	for n := pageLimit - 1; n <= pageLimit; n++ {
		var tooLarge *hydra.OversizedRecordError
		_, err := (&store{records: []string{record("over", n)}}).client(t).ListClients(t.Context(), "")
		if !errors.As(err, &tooLarge) || *tooLarge != (hydra.OversizedRecordError{ID: "over"}) {
			t.Errorf("a record of %d bytes: %v, want an error that names it and no next page", n, err)
		}
	}
}

// CWE-613: a list with a hole in it is an error, never the rest of the list.
func TestListConsentSessions_OversizedRecordIsAnError(t *testing.T) {
	t.Parallel()
	c := (&store{records: []string{record("a", 200), record("big", pageLimit), record("b", 200)}}).client(t)
	got, err := c.ListConsentSessions(t.Context(), "u1")
	plainFailure(t, "a grant over the cap", err)
	var tooLarge *hydra.OversizedRecordError
	if !errors.As(err, &tooLarge) || tooLarge.ID != "big" || tooLarge.NextPageToken != "2" || got != nil {
		t.Errorf("%d consents, %v; want no list and an error that names big and page 2", len(got), err)
	}
}

// CWE-706: a server that ignores page_size sends every record each time. Which
// one is too large is then unknown, and no id is given: it would have the
// application delete a sound client.
func TestListClients_OversizedRecordIDIsOnlyThatRecord(t *testing.T) {
	t.Parallel()
	c := answering(t, http.StatusOK, "["+record("small", 200)+","+record("big", pageLimit)+"]")
	_, err := c.ListClients(t.Context(), "")
	var tooLarge *hydra.OversizedRecordError
	if !errors.As(err, &tooLarge) || tooLarge.ID != "" {
		t.Errorf("err = %v, want one that names no record", err)
	}
	for name, tt := range map[string]struct{ cut, want string }{
		"cut in a later member":            {`[{"client_id":"c1","client_name":"aaa`, "c1"},
		"cut between members":              {`[{"client_id":"c1",`, "c1"},
		"cut in the name of a member":      {`[{"client_id":"c1","client_na`, "c1"},
		"cut at the end of the page":       {`[{"client_id":"c1"}`, "c1"},
		"the id is not first":              {`[{"client_name":"a","client_id":"c1","x":"`, "c1"},
		"cut in the id":                    {`[{"client_id":"c1`, ""},
		"cut ahead of the id":              {`[{"client_name":"aaa`, ""},
		"an id inside another member":      {`[{"x":{"client_id":"c2"},"client_name":"a`, ""},
		"an id in the text of a member":    {`[{"client_name":"\",\"client_id\":\"c2\"","x":"`, ""},
		"an id in another case":            {`[{"Client_ID":"c2","client_name":"a`, ""},
		"an id that is no string":          {`[{"client_id":7,"client_name":"a`, ""},
		"no string after one that was":     {`[{"client_id":"c1","client_id":7,"client_name":"a`, ""},
		"a second record":                  {`[{"client_id":"c1"},{"client_id":"c2","client_name":"a`, ""},
		"a second record that is cut away": {`[{"client_id":"c1"},`, ""},
		"an object":                        {`{"client_id":"c1","client_name":"a`, ""},
		"an array in the array":            {`[["client_id","c1","client_name","a`, ""},
		"nothing":                          {``, ""},
		"a bracket":                        {`[`, ""},
	} {
		if got := hydra.RecordID([]byte(tt.cut), "client_id"); got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
}

// CWE-835: the page after an oversized record is refused like any other when it
// is the page that was asked for, or when its link cannot be followed.
func TestListClients_OversizedRecordRepeatedTokenRefused(t *testing.T) {
	t.Parallel()
	for name, link := range map[string]string{"the same page": nextLink("t2"), "a link to no page": `</admin/clients?page_size=1>; rel="next"`} {
		_, err := over(t, func(r *http.Request) (*http.Response, error) {
			return reply(r, http.StatusOK, http.Header{"Link": {link}}, "["+record("big", pageLimit)+"]"), nil
		}).ListClients(t.Context(), "t2")
		plainFailure(t, name, err)
		var tooLarge *hydra.OversizedRecordError
		if errors.As(err, &tooLarge) {
			t.Errorf("%s: %v, want an error that offers no next page", name, err)
		}
	}
}

// CWE-754: only a list has records. A long page of an error, of a proxy or of
// Hydra, is a failure, and is not asked for in smaller parts for ever.
func TestList_OverTheCapWithAnotherStatus(t *testing.T) {
	t.Parallel()
	for _, status := range []int{http.StatusNotFound, http.StatusInternalServerError} {
		s := &store{records: []string{record("big", pageLimit)}, status: status}
		c := s.client(t)
		_, err := c.ListClients(t.Context(), "")
		plainFailure(t, strconv.Itoa(status), err)
		var tooLarge *hydra.OversizedRecordError
		if errors.As(err, &tooLarge) || len(s.asked) > 3 {
			t.Errorf("status %d: %v after %d requests", status, err, len(s.asked))
		}
	}
}

// Every other answer keeps the smaller bound.
func TestClient_OtherAnswersStopAtOneMiB(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	for n, want := range map[int]bool{1 << 20: true, 1<<20 + 1: false} {
		body := `{"challenge":"ch1","request_url":"` + strings.Repeat("a", n-len(`{"challenge":"ch1","request_url":""}`)) + `"}`
		for name, err := range map[string]error{
			"login":   second(answering(t, http.StatusOK, body).LoginRequest(ctx, "ch1")),
			"consent": second(answering(t, http.StatusOK, body).ConsentRequest(ctx, "ch1")),
			"removal": func(ctx context.Context) error {
				return answering(t, http.StatusNoContent, body).RevokeLoginSessions(ctx, hydra.RevokeLogin{Subject: "u1"})
			}(ctx),
		} {
			if (err == nil) != want {
				t.Errorf("%s of %d bytes: %v, want success %v", name, n, err, want)
			}
		}
	}
}

// Whatever a client registered and wherever its record is cut, the id read from
// it is the record's own or none.
func FuzzRecordID(f *testing.F) {
	for _, name := range []string{"", "a", `","client_id":"c2`, `"},{"client_id":"c2"`, "\\", "\x00\xff", "é"} {
		for _, cut := range []uint{0, 1, 14, 20, 30, 45, 1000} {
			f.Add("c1", name, cut, []byte(`[{"client_id":"c1"}`))
		}
	}
	f.Fuzz(func(t *testing.T, id, name string, cut uint, body []byte) {
		hydra.RecordID(body, "client_id") // any bytes: no panic

		type client struct {
			ID   string `json:"client_id"`
			Name string `json:"client_name"`
		}
		page, err := json.Marshal([]client{{id, name}})
		if err != nil {
			t.Fatal(err)
		}
		var whole []client // the id as a caller of the list reads it
		if err := json.Unmarshal(page, &whole); err != nil {
			t.Fatal(err)
		}
		at := min(int(cut%4096), len(page))
		got := hydra.RecordID(page[:at], "client_id")
		if after := bytes.Index(page, []byte(`","client_name"`)); got != whole[0].ID && (got != "" || at > after) {
			t.Fatalf("%s: %q, want %q", page[:at], got, whole[0].ID)
		}
		if two := append(bytes.TrimSuffix(page, []byte("]")), ","+string(page[1:])...); hydra.RecordID(two, "client_id") != "" {
			t.Fatalf("%s: an id of one of two records", two)
		}
	})
}
