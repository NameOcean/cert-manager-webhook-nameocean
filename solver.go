package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/cert-manager/cert-manager/pkg/acme/webhook"
	acme "github.com/cert-manager/cert-manager/pkg/acme/webhook/apis/acme/v1alpha1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	extapi "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/NameOcean/cert-manager-webhook-nameocean/nameocean"
)

// config is the `webhook.config` block of an Issuer or ClusterIssuer:
//
//	config:
//	  apiKeySecretRef:
//	    name: nameocean-api-key
//	    key: api-key
//	  ttl: 5m          # optional
type config struct {
	// a Secret in the Issuer's namespace (for a ClusterIssuer: cert-manager's cluster resource
	// namespace) holding an API key with the dns:read and dns:write scopes
	APIKeySecretRef cmmeta.SecretKeySelector `json:"apiKeySecretRef"`
	// TTL of the TXT record, as the API takes it ("5m", "1h", "300"); default 5m
	TTL string `json:"ttl,omitempty"`
	// API base URL, for testing; default https://nameocean.net/api/v1
	APIURL string `json:"apiURL,omitempty"`
}

const defaultTTL = "5m"

type solver struct {
	kube kubernetes.Interface
	// newClient builds the API client; tests replace it
	newClient func(baseURL, apiKey string) *nameocean.Client
}

var _ webhook.Solver = (*solver)(nil)

// Name is the solverName an Issuer refers to.
func (s *solver) Name() string { return "nameocean" }

func (s *solver) Initialize(kubeClientConfig *rest.Config, stopCh <-chan struct{}) error {
	cl, err := kubernetes.NewForConfig(kubeClientConfig)
	if err != nil {
		return err
	}
	s.kube = cl
	return nil
}

// Present adds the TXT record. cert-manager may call it more than once for the same challenge, so
// an identical record already in the zone is left as it is.
func (s *solver) Present(ch *acme.ChallengeRequest) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cl, cfg, err := s.client(ctx, ch)
	if err != nil {
		return err
	}
	zone, host, err := split(ch)
	if err != nil {
		return err
	}
	records, err := cl.Records(ctx, zone)
	if err != nil {
		return err
	}
	for _, r := range records {
		if matches(r, host, ch.Key) {
			return nil
		}
	}
	ttl := cfg.TTL
	if ttl == "" {
		ttl = defaultTTL
	}
	_, err = cl.AddRecord(ctx, zone, nameocean.Record{Type: "TXT", Hostname: host, Text: ch.Key, TTL: ttl})
	return err
}

// CleanUp removes the TXT record with this challenge's value only: other challenges for the same
// name (a certificate for example.com and *.example.com) can be in progress at the same time.
func (s *solver) CleanUp(ch *acme.ChallengeRequest) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cl, _, err := s.client(ctx, ch)
	if err != nil {
		return err
	}
	zone, host, err := split(ch)
	if err != nil {
		return err
	}
	records, err := cl.Records(ctx, zone)
	if err != nil {
		return err
	}
	for _, r := range records {
		if matches(r, host, ch.Key) {
			if err := cl.DeleteRecord(ctx, zone, "TXT", r.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

func matches(r nameocean.Record, host, key string) bool {
	return strings.EqualFold(r.Type, "TXT") && strings.EqualFold(r.Hostname, host) && r.Text == key
}

// split turns the challenge's FQDN into the NameOcean zone and the record's hostname in it:
// _acme-challenge.www.example.com. in example.com. -> "example.com", "_acme-challenge.www".
func split(ch *acme.ChallengeRequest) (zone, host string, err error) {
	zone = strings.ToLower(strings.TrimSuffix(ch.ResolvedZone, "."))
	fqdn := strings.ToLower(strings.TrimSuffix(ch.ResolvedFQDN, "."))
	if zone == "" {
		return "", "", fmt.Errorf("no zone in the challenge for %s", ch.ResolvedFQDN)
	}
	switch {
	case fqdn == zone:
		return zone, "@", nil
	case strings.HasSuffix(fqdn, "."+zone):
		return zone, strings.TrimSuffix(fqdn, "."+zone), nil
	}
	return "", "", fmt.Errorf("%s is not in the zone %s", ch.ResolvedFQDN, ch.ResolvedZone)
}

func (s *solver) client(ctx context.Context, ch *acme.ChallengeRequest) (*nameocean.Client, config, error) {
	cfg, err := loadConfig(ch.Config)
	if err != nil {
		return nil, cfg, err
	}
	ref := cfg.APIKeySecretRef
	if ref.Name == "" || ref.Key == "" {
		return nil, cfg, fmt.Errorf("webhook config: apiKeySecretRef needs a name and a key")
	}
	if s.kube == nil {
		return nil, cfg, fmt.Errorf("no Kubernetes client")
	}
	sec, err := s.kube.CoreV1().Secrets(ch.ResourceNamespace).Get(ctx, ref.Name, metav1.GetOptions{})
	if err != nil {
		return nil, cfg, fmt.Errorf("reading the API key from secret %s/%s: %w", ch.ResourceNamespace, ref.Name, err)
	}
	key := strings.TrimSpace(string(sec.Data[ref.Key]))
	if key == "" {
		return nil, cfg, fmt.Errorf("secret %s/%s has no key %q", ch.ResourceNamespace, ref.Name, ref.Key)
	}
	newClient := s.newClient
	if newClient == nil {
		newClient = nameocean.NewClient
	}
	return newClient(cfg.APIURL, key), cfg, nil
}

func loadConfig(raw *extapi.JSON) (config, error) {
	cfg := config{}
	if raw == nil {
		return cfg, fmt.Errorf("the webhook needs a config block with apiKeySecretRef")
	}
	if err := json.Unmarshal(raw.Raw, &cfg); err != nil {
		return cfg, fmt.Errorf("decoding the webhook config: %w", err)
	}
	return cfg, nil
}
