package main

import (
	"encoding/json"
	"strings"
	"testing"

	acme "github.com/cert-manager/cert-manager/pkg/acme/webhook/apis/acme/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	extapi "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/NameOcean/cert-manager-webhook-nameocean/internal/fakeapi"
	"github.com/NameOcean/cert-manager-webhook-nameocean/nameocean"
)

const testKey = "no_test_key"

func setup(t *testing.T, secretData map[string][]byte) (*solver, *fakeapi.API) {
	t.Helper()
	api, err := fakeapi.New(testKey, "example.com", "sub.example.com")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(api.Close)
	kube := fake.NewClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "nameocean", Namespace: "apps"},
		Data:       secretData,
	})
	return &solver{kube: kube}, api
}

func challenge(t *testing.T, api *fakeapi.API, fqdn, zone, key string, extra map[string]any) *acme.ChallengeRequest {
	t.Helper()
	cfg := map[string]any{
		"apiKeySecretRef": map[string]string{"name": "nameocean", "key": "api-key"},
		"apiURL":          api.URL(),
	}
	for k, v := range extra {
		cfg[k] = v
	}
	raw, _ := json.Marshal(cfg)
	return &acme.ChallengeRequest{
		ResolvedFQDN:      fqdn,
		ResolvedZone:      zone,
		ResourceNamespace: "apps",
		Key:               key,
		Config:            &extapi.JSON{Raw: raw},
	}
}

var goodSecret = map[string][]byte{"api-key": []byte(testKey + "\n")}

func TestPresentAddsATXTRecord(t *testing.T) {
	s, api := setup(t, goodSecret)
	if err := s.Present(challenge(t, api, "_acme-challenge.www.example.com.", "example.com.", "v1", nil)); err != nil {
		t.Fatal(err)
	}
	recs := api.Records("example.com")
	if len(recs) != 1 {
		t.Fatalf("want 1 record, got %+v", recs)
	}
	r := recs[0]
	if r.Type != "TXT" || r.Hostname != "_acme-challenge.www" || r.Text != "v1" || r.TTL != "5m" {
		t.Fatalf("unexpected record %+v", r)
	}
}

func TestPresentTwiceAddsOneRecord(t *testing.T) {
	s, api := setup(t, goodSecret)
	ch := challenge(t, api, "_acme-challenge.example.com.", "example.com.", "v1", nil)
	for i := 0; i < 2; i++ {
		if err := s.Present(ch); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(api.Records("example.com")); n != 1 {
		t.Fatalf("want 1 record, got %d", n)
	}
}

func TestTTLFromConfig(t *testing.T) {
	s, api := setup(t, goodSecret)
	if err := s.Present(challenge(t, api, "_acme-challenge.example.com.", "example.com.", "v1", map[string]any{"ttl": "1m"})); err != nil {
		t.Fatal(err)
	}
	if ttl := api.Records("example.com")[0].TTL; ttl != "1m" {
		t.Fatalf("ttl %q", ttl)
	}
}

func TestCleanUpRemovesOnlyItsOwnValue(t *testing.T) {
	s, api := setup(t, goodSecret)
	// example.com and *.example.com: two values on the same name at the same time
	a := challenge(t, api, "_acme-challenge.example.com.", "example.com.", "apex", nil)
	b := challenge(t, api, "_acme-challenge.example.com.", "example.com.", "wildcard", nil)
	api.Add("example.com", nameocean.Record{Type: "TXT", Hostname: "@", Text: "apex"}) // same value, other name
	for _, ch := range []*acme.ChallengeRequest{a, b} {
		if err := s.Present(ch); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.CleanUp(a); err != nil {
		t.Fatal(err)
	}
	recs := api.Records("example.com")
	if len(recs) != 2 {
		t.Fatalf("want 2 records left, got %+v", recs)
	}
	for _, r := range recs {
		if r.Hostname == "_acme-challenge" && r.Text == "apex" {
			t.Fatalf("apex value not removed: %+v", recs)
		}
	}
	// a second CleanUp (cert-manager retries) is fine
	if err := s.CleanUp(a); err != nil {
		t.Fatal(err)
	}
}

func TestDelegatedSubzone(t *testing.T) {
	s, api := setup(t, goodSecret)
	if err := s.Present(challenge(t, api, "_acme-challenge.SUB.example.com.", "sub.example.com.", "v", nil)); err != nil {
		t.Fatal(err)
	}
	if recs := api.Records("sub.example.com"); len(recs) != 1 || recs[0].Hostname != "_acme-challenge" {
		t.Fatalf("got %+v", recs)
	}
	if recs := api.Records("example.com"); len(recs) != 0 {
		t.Fatalf("parent zone touched: %+v", recs)
	}
}

func TestErrors(t *testing.T) {
	cases := []struct {
		name   string
		secret map[string][]byte
		fqdn   string
		zone   string
		cfg    map[string]any
		want   string
	}{
		{"wrong key", map[string][]byte{"api-key": []byte("no_other")}, "_acme-challenge.example.com.", "example.com.", nil, "HTTP 401"},
		{"missing key in secret", map[string][]byte{"token": []byte("x")}, "_acme-challenge.example.com.", "example.com.", nil, `no key "api-key"`},
		{"unknown zone", goodSecret, "_acme-challenge.other.org.", "other.org.", nil, "no DNS zone named other.org"},
		{"fqdn outside zone", goodSecret, "_acme-challenge.other.org.", "example.com.", nil, "not in the zone"},
		{"no secret name", goodSecret, "_acme-challenge.example.com.", "example.com.", map[string]any{"apiKeySecretRef": map[string]string{}}, "needs a name and a key"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, api := setup(t, c.secret)
			err := s.Present(challenge(t, api, c.fqdn, c.zone, "v", c.cfg))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want error containing %q, got %v", c.want, err)
			}
		})
	}
}

func TestNoConfig(t *testing.T) {
	s, _ := setup(t, goodSecret)
	err := s.Present(&acme.ChallengeRequest{ResolvedFQDN: "_acme-challenge.example.com.", ResolvedZone: "example.com."})
	if err == nil || !strings.Contains(err.Error(), "config block") {
		t.Fatalf("got %v", err)
	}
}

func TestMissingSecret(t *testing.T) {
	s, api := setup(t, goodSecret)
	ch := challenge(t, api, "_acme-challenge.example.com.", "example.com.", "v", nil)
	ch.ResourceNamespace = "elsewhere"
	if err := s.Present(ch); err == nil || !strings.Contains(err.Error(), "elsewhere/nameocean") {
		t.Fatalf("got %v", err)
	}
}
