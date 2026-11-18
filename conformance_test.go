//go:build conformance

// cert-manager's DNS-01 conformance suite (make conformance). It starts a real kube-apiserver and
// etcd (envtest) and runs the solver as cert-manager would.
//
// Without NAMEOCEAN_API_KEY it runs against the in-memory fake API and its DNS server. With
//
//	NAMEOCEAN_API_KEY=no_live_... TEST_ZONE_NAME=example.com. make conformance
//
// it adds and removes real TXT records in that zone (the key needs dns:read and dns:write) and
// checks them on the zone's own nameservers.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	acmetest "github.com/cert-manager/cert-manager/test/acme"

	"github.com/NameOcean/cert-manager-webhook-nameocean/internal/fakeapi"
)

func manifests(t *testing.T, key string) string {
	dir := t.TempDir()
	secret := fmt.Sprintf("apiVersion: v1\nkind: Secret\nmetadata:\n  name: nameocean\ntype: Opaque\nstringData:\n  api-key: %q\n", key)
	if err := os.WriteFile(filepath.Join(dir, "secret.yaml"), []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestConformance(t *testing.T) {
	ref := map[string]string{"name": "nameocean", "key": "api-key"}
	opts := []acmetest.Option{
		acmetest.SetAllowAmbientCredentials(false),
		acmetest.SetPollInterval(2 * time.Second),
		acmetest.SetPropagationLimit(3 * time.Minute),
	}
	if key := os.Getenv("NAMEOCEAN_API_KEY"); key != "" {
		zone := os.Getenv("TEST_ZONE_NAME")
		if zone == "" {
			t.Fatal("set TEST_ZONE_NAME too, e.g. example.com.")
		}
		opts = append(opts,
			acmetest.SetResolvedZone(zone),
			acmetest.SetManifestPath(manifests(t, key)),
			acmetest.SetConfig(map[string]any{"apiKeySecretRef": ref}),
			acmetest.SetUseAuthoritative(true),
		)
	} else {
		api, err := fakeapi.New("no_fake_key", "example.com")
		if err != nil {
			t.Fatal(err)
		}
		defer api.Close()
		opts = append(opts,
			acmetest.SetResolvedZone("example.com."),
			acmetest.SetManifestPath(manifests(t, "no_fake_key")),
			acmetest.SetConfig(map[string]any{"apiKeySecretRef": ref, "apiURL": api.URL()}),
			acmetest.SetDNSServer(api.DNSAddr),
			acmetest.SetUseAuthoritative(false),
		)
	}
	fixture := acmetest.NewFixture(&solver{}, opts...)
	fixture.RunConformance(t)
}
