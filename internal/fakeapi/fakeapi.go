// Package fakeapi is an in-memory stand-in for the NameOcean DNS API and its nameservers, for tests.
package fakeapi

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"

	"github.com/miekg/dns"

	"github.com/NameOcean/cert-manager-webhook-nameocean/nameocean"
)

// API serves /dns/{zone}/records (GET, POST) and /dns/{zone}/records/{type}/{id} (DELETE) for
// the zones it was created with, and answers TXT queries for them over DNS.
type API struct {
	Key   string
	HTTP  *httptest.Server
	DNS   *dns.Server
	Calls []string

	mu      sync.Mutex
	nextID  int64
	zones   map[string][]nameocean.Record
	DNSAddr string
}

// New starts the API (and a DNS server on 127.0.0.1) for the given zones.
func New(key string, zones ...string) (*API, error) {
	a := &API{Key: key, nextID: 100, zones: map[string][]nameocean.Record{}}
	for _, z := range zones {
		a.zones[z] = nil
	}
	a.HTTP = httptest.NewServer(http.HandlerFunc(a.serveHTTP))

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	a.DNSAddr = pc.LocalAddr().String()
	a.DNS = &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(a.serveDNS)}
	go func() { _ = a.DNS.ActivateAndServe() }()
	return a, nil
}

// Close stops both servers.
func (a *API) Close() {
	a.HTTP.Close()
	_ = a.DNS.Shutdown()
}

// URL is the base URL to give the client.
func (a *API) URL() string { return a.HTTP.URL + "/api/v1" }

// Records returns a copy of a zone's records.
func (a *API) Records(zone string) []nameocean.Record {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]nameocean.Record(nil), a.zones[zone]...)
}

// Add puts a record in a zone directly.
func (a *API) Add(zone string, r nameocean.Record) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.nextID++
	r.ID = a.nextID
	a.zones[zone] = append(a.zones[zone], r)
}

func apiError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": code, "error": msg})
}

func (a *API) serveHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.Calls = append(a.Calls, r.Method+" "+r.URL.Path)
	if r.Header.Get("Authorization") != "Bearer "+a.Key {
		apiError(w, http.StatusUnauthorized, "unauthorized", "Invalid API key.")
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/"), "/")
	if len(parts) < 3 || parts[0] != "dns" || parts[2] != "records" {
		apiError(w, http.StatusNotFound, "not_found", "Not found.")
		return
	}
	zone := parts[1]
	records, ok := a.zones[zone]
	if !ok {
		apiError(w, http.StatusNotFound, "not_found", "You have no DNS zone named "+zone+".")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch {
	case len(parts) == 3 && r.Method == http.MethodGet:
		_ = json.NewEncoder(w).Encode(map[string]any{"zone": zone, "records": records})
	case len(parts) == 3 && r.Method == http.MethodPost:
		var rec nameocean.Record
		if err := json.NewDecoder(r.Body).Decode(&rec); err != nil || rec.Type == "" || rec.Hostname == "" {
			apiError(w, http.StatusBadRequest, "invalid", "type and hostname are required.")
			return
		}
		a.nextID++
		rec.ID = a.nextID
		a.zones[zone] = append(records, rec)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(rec)
	case len(parts) == 5 && r.Method == http.MethodDelete:
		id, _ := strconv.ParseInt(parts[4], 10, 64)
		for i, rec := range records {
			if rec.ID == id && strings.EqualFold(rec.Type, parts[3]) {
				a.zones[zone] = append(records[:i:i], records[i+1:]...)
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		apiError(w, http.StatusNotFound, "not_found", fmt.Sprintf("No %s record with id %d in %s.", parts[3], id, zone))
	default:
		apiError(w, http.StatusMethodNotAllowed, "method", "Method not allowed.")
	}
}

func (a *API) serveDNS(w dns.ResponseWriter, req *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(req)
	m.Authoritative = true
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, q := range req.Question {
		name := strings.ToLower(strings.TrimSuffix(q.Name, "."))
		for zone, records := range a.zones {
			if name != zone && !strings.HasSuffix(name, "."+zone) {
				continue
			}
			switch q.Qtype {
			case dns.TypeSOA:
				rr, _ := dns.NewRR(zone + ". 60 IN SOA ns1.fake. hostmaster.fake. 1 3600 600 86400 60")
				m.Answer = append(m.Answer, rr)
			case dns.TypeNS:
				rr, _ := dns.NewRR(zone + ". 60 IN NS ns1.fake.")
				m.Answer = append(m.Answer, rr)
			case dns.TypeTXT:
				for _, r := range records {
					host := zone
					if r.Hostname != "@" {
						host = r.Hostname + "." + zone
					}
					if strings.EqualFold(r.Type, "TXT") && strings.EqualFold(host, name) {
						m.Answer = append(m.Answer, &dns.TXT{
							Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 5},
							Txt: []string{r.Text},
						})
					}
				}
			}
		}
	}
	_ = w.WriteMsg(m)
}
