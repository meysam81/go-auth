package hydra_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/meysam81/go-auth/v2/hydra"
)

// The application answers a consent request: it compares the subject with the
// account that is signed in, and chooses the scope and the audience itself.
func ExampleClient_AcceptConsent() {
	// A stand-in for Hydra's admin API; an application uses &http.Transport{}.
	admin := roundTrip(func(r *http.Request) (*http.Response, error) {
		body := `{"challenge":"c1","subject":"user-1","requested_scope":["read","write"],"client":{"client_id":"app"}}`
		if r.Method == http.MethodPut {
			body = `{"redirect_to":"https://auth.example.com/oauth2/auth?consent_verifier=v1"}`
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})
	client, err := hydra.New(hydra.Config{
		AdminURL:   "http://hydra-admin:4445",
		HTTPClient: &http.Client{Timeout: 5 * time.Second, Transport: admin},
	})
	if err != nil {
		log.Fatal(err)
	}

	ctx := context.Background()
	const signedIn = "user-1" // from the application's own session
	req, err := client.ConsentRequest(ctx, "c1")
	if errors.Is(err, hydra.ErrInvalidChallenge) {
		fmt.Println("this sign-in has expired: start again")
		return
	}
	if err != nil {
		log.Fatal(err) // Hydra did not answer: a server error, nothing about the challenge
	}
	if req.Subject != signedIn {
		fmt.Println("this request belongs to another account")
		return
	}
	redirect, err := client.AcceptConsent(ctx, req.Challenge, hydra.AcceptConsent{
		GrantScope:    []string{"read"},
		GrantAudience: []string{"https://api.example.com/mcp"}, // chosen here, never copied from req.RequestedAudience
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(redirect)
	// Output: https://auth.example.com/oauth2/auth?consent_verifier=v1
}
