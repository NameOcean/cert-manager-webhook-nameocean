// Package nameocean is a small client for the NameOcean DNS API (https://nameocean.net/developers/api/):
// only the calls a DNS-01 solver needs.
package nameocean

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// DefaultBaseURL is the production API.
const DefaultBaseURL = "https://nameocean.net/api/v1"

// UserAgent is sent with every request.
var UserAgent = "cert-manager-webhook-nameocean"

// Record is a DNS record as the API returns it. Only the fields a TXT record uses.
type Record struct {
	ID       int64  `json:"id,omitempty"`
	Type     string `json:"type"`
	Hostname string `json:"hostname"`
	Text     string `json:"text,omitempty"`
	TTL      string `json:"ttl,omitempty"`
}

// APIError is the API's error body.
type APIError struct {
	Status         int      `json:"-"`
	Code           string   `json:"code"`
	Message        string   `json:"error"`
	Field          string   `json:"field"`
	RequiredScopes []string `json:"required_scopes"`
}

func (e *APIError) Error() string {
	msg := fmt.Sprintf("nameocean API: HTTP %d", e.Status)
	if e.Code != "" {
		msg += " " + e.Code
	}
	if e.Message != "" {
		msg += ": " + e.Message
	}
	if e.Field != "" {
		msg += " (field " + e.Field + ")"
	}
	if len(e.RequiredScopes) > 0 {
		msg += " (needs scope " + strings.Join(e.RequiredScopes, ", ") + ")"
	}
	return msg
}

// Client talks to the API with one API key.
type Client struct {
	BaseURL    string
	APIKey     string
	HTTPClient *http.Client
}

// NewClient returns a client for baseURL ("" for the production API).
func NewClient(baseURL, apiKey string) *Client {
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	return &Client{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		APIKey:     apiKey,
		HTTPClient: &http.Client{Timeout: 30 * time.Second},
	}
}

// Records lists the records of a zone.
func (c *Client) Records(ctx context.Context, zone string) ([]Record, error) {
	var out struct {
		Records []Record `json:"records"`
	}
	err := c.do(ctx, http.MethodGet, "/dns/"+url.PathEscape(zone)+"/records", nil, &out)
	return out.Records, err
}

// AddRecord adds a record to a zone and returns it with its id.
func (c *Client) AddRecord(ctx context.Context, zone string, r Record) (*Record, error) {
	out := new(Record)
	err := c.do(ctx, http.MethodPost, "/dns/"+url.PathEscape(zone)+"/records", r, out)
	return out, err
}

// DeleteRecord deletes one record. Deleting a record that is already gone is not an error.
func (c *Client) DeleteRecord(ctx context.Context, zone, rtype string, id int64) error {
	err := c.do(ctx, http.MethodDelete,
		"/dns/"+url.PathEscape(zone)+"/records/"+url.PathEscape(rtype)+"/"+strconv.FormatInt(id, 10), nil, nil)
	if e, ok := err.(*APIError); ok && e.Status == http.StatusNotFound {
		return nil
	}
	return err
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, r)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.APIKey)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", UserAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("nameocean API: %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("nameocean API: %s %s: %w", method, path, err)
	}
	if resp.StatusCode/100 != 2 {
		e := &APIError{Status: resp.StatusCode}
		if json.Unmarshal(raw, e) != nil || (e.Message == "" && e.Code == "") {
			e.Message = strings.TrimSpace(string(raw))
			if len(e.Message) > 200 {
				e.Message = e.Message[:200]
			}
		}
		return e
	}
	if out == nil || len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("nameocean API: %s %s: bad response: %w", method, path, err)
	}
	return nil
}
