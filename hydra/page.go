package hydra

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/meysam81/go-auth/v2/internal/outbound"
)

// A record of a list holds what a client chose: its registration and, in a
// consent, the URL it sent the browser to. So a page has a bound of its own,
// larger than that of any other answer, and few records.
const maxPageBytes = 16 << 20

// pageSizes are how many records a page is asked for, the next one when a page
// is over maxPageBytes. The last is one record, so that an error can name it.
var pageSizes = [...]int{50, 10, 1}

// OversizedRecordError is the error of [Client.ListClients] and
// [Client.ListConsentSessions] for one record that alone is over the 16 MiB
// read of a page. Remove it and list again: ID is what [Client.DeleteClient]
// takes, or RevokeConsent.ConsentRequestID.
//
// It is an infrastructure failure: it matches no sentinel.
type OversizedRecordError struct {
	// ID is the client id from ListClients and the consent request id from
	// ListConsentSessions. It is "" when the part that was read does not show
	// it, never the id of another record.
	ID string
	// NextPageToken names the page after the record, "" when there is none. Pass
	// it to ListClients to read on. ListConsentSessions takes no page token, so
	// there it is for diagnosis only: revoke the grant that ID names and list again.
	NextPageToken string
}

func (e *OversizedRecordError) Error() string {
	return fmt.Sprintf("hydra: the record %q alone is over %d bytes", e.ID, maxPageBytes)
}

// page reads into out the page of a list that token names, "" for the first,
// and returns the token of the next one. A page over maxPageBytes is asked for
// again with fewer records, for a token is good for any page size, down to a
// single one: that is an *OversizedRecordError. id is the member that names a
// record.
func (c *Client) page(ctx context.Context, path string, q url.Values, token, id string, out any) (next string, err error) {
	if token != "" {
		q.Set("page_token", token)
	}
	var resp outbound.Response
	for _, size := range pageSizes {
		q.Set("page_size", strconv.Itoa(size))
		resp, err = c.send(ctx, http.MethodGet, path, q, nil, maxPageBytes)
		if !errors.Is(err, outbound.ErrOverLimit) {
			break
		}
	}
	oversized := errors.Is(err, outbound.ErrOverLimit) && resp.Status == http.StatusOK
	if err != nil && !oversized {
		return "", err
	}
	if next, err = nextLinkToken(resp.Header); err != nil {
		return "", err
	}
	if next != "" && next == token {
		return "", errRepeatedPage
	}
	if oversized {
		return "", &OversizedRecordError{ID: recordID(resp.Body, id), NextPageToken: next}
	}
	if err := json.Unmarshal(resp.Body, out); err != nil {
		return "", fmt.Errorf("hydra: GET %s: answer: %w", path, err)
	}
	return next, nil
}

// recordID returns the string member name of the only record of a page that was
// cut short, "" when the cut does not show it. Hydra v26.2.0 writes the id first,
// ahead of everything a client chooses. A page with a second record comes from a
// server that ignores page_size: which one is too large is then unknown, and the
// id of the wrong one would have a sound client deleted.
func recordID(cut []byte, name string) (id string) {
	d := json.NewDecoder(bytes.NewReader(cut))
	for _, open := range []json.Delim{'[', '{'} {
		if t, err := d.Token(); err != nil || t != open {
			return ""
		}
	}
	for {
		member, err := d.Token()
		if err != nil {
			return id
		}
		if member == json.Delim('}') {
			break
		}
		var value json.RawMessage
		if err := d.Decode(&value); err != nil {
			return id
		}
		if member == name && json.Unmarshal(value, &id) != nil {
			return ""
		}
	}
	if bytes.HasPrefix(bytes.TrimSpace(cut[d.InputOffset():]), []byte(",")) {
		return ""
	}
	return id
}
