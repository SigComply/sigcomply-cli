package cloudidentity

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	ciapi "google.golang.org/api/cloudidentity/v1"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
)

// realpolicies_test.go drives the production adapter against a local server.

func newRealPolicies(t *testing.T, interval time.Duration, h http.HandlerFunc) *realPolicies {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	svc, err := ciapi.NewService(context.Background(),
		option.WithoutAuthentication(), option.WithEndpoint(srv.URL), option.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	return &realPolicies{svc: svc, pageInterval: interval}
}

func TestListPolicies_FollowsEveryPageAtThePacedRate(t *testing.T) {
	const interval = 50 * time.Millisecond
	pages := map[string]string{
		"":   `{"policies":[{"name":"policies/a"},{"name":"policies/b"}],"nextPageToken":"t2"}`,
		"t2": `{"policies":[{"name":"policies/c"}],"nextPageToken":"t3"}`,
		"t3": `{"policies":[{"name":"policies/d"}]}`,
	}
	var at []time.Time
	r := newRealPolicies(t, interval, func(w http.ResponseWriter, req *http.Request) {
		at = append(at, time.Now())
		q := req.URL.Query()
		body, ok := pages[q.Get("pageToken")]
		if !ok || req.URL.Path != "/v1/policies" {
			t.Errorf("unexpected request %s", req.URL)
		}
		if got := q.Get("pageSize"); got != "100" {
			t.Errorf("pageSize = %q, want the API maximum 100", got)
		}
		// A filter would hide the other settings, which rootUnit reads; a
		// partial listing (returnAccessibleResources) would look complete.
		for _, k := range []string{"filter", "returnAccessibleResources"} {
			if q.Has(k) {
				t.Errorf("request sets %s", k)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte(body)); err != nil {
			t.Error(err)
		}
	})
	got, err := r.ListPolicies(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	names := ""
	for _, p := range got {
		names += p.Name + " "
	}
	if names != "policies/a policies/b policies/c policies/d " {
		t.Errorf("policies = %q, want all four in page order", names)
	}
	if len(at) != 3 {
		t.Fatalf("requests = %d, want 3", len(at))
	}
	// Measured across both gaps: the server sees a request a little after the
	// client sent it, so one gap can look short.
	if gap := at[2].Sub(at[0]); gap < 2*interval-interval/2 {
		t.Errorf("three pages took %v, want about %v between each", gap, interval)
	}
}

// A page that fails must fail the listing: the pages read so far would look
// like the whole customer.
func TestListPolicies_AFailedPageIsAnErrorNotAShortListing(t *testing.T) {
	r := newRealPolicies(t, 0, func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		body := `{"policies":[{"name":"policies/a"}],"nextPageToken":"t2"}`
		if req.URL.Query().Get("pageToken") != "" {
			w.WriteHeader(http.StatusForbidden)
			body = `{"error":{"code":403,"status":"PERMISSION_DENIED","message":"denied"}}`
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Error(err)
		}
	})
	got, err := r.ListPolicies(context.Background())
	var apiErr *googleapi.Error
	if !errors.As(err, &apiErr) || apiErr.Code != http.StatusForbidden {
		t.Fatalf("err = %v, want the 403", err)
	}
	if got != nil {
		t.Errorf("policies = %v, want none with an error", got)
	}
}
