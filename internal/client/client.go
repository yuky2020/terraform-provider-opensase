// Package client calls the OpenSASE Admin API with a tenant admin token.
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maxBody = 32 << 20

var (
	// ErrNotFound is a 404 from the Control Plane.
	ErrNotFound = errors.New("not found")
	// ErrChanged means that somebody changed the object since it was read (412).
	ErrChanged = errors.New("changed since it was read")
)

// Client is bound to the tenant of its token.
type Client struct {
	base   string
	token  string
	tenant string
	http   *http.Client
}

// New checks the token and returns a client for its tenant. caPEM may be empty: then the
// system roots verify the Control Plane.
func New(ctx context.Context, baseURL, token string, caPEM []byte) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, errors.New("the Control Plane URL must be https://host[:port]")
	}
	u.Fragment = "" // an enrolment URL carries a #sha256= pin
	conf := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
	if len(caPEM) > 0 {
		conf.RootCAs = x509.NewCertPool()
		if !conf.RootCAs.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("the root CA holds no PEM certificate")
		}
	}
	c := &Client{base: u.String(), token: token, http: &http.Client{
		Timeout:   60 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: conf, ForceAttemptHTTP2: true},
		// The token must never follow a redirect to another place.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	var who struct {
		Role     string `json:"role"`
		TenantID string `json:"tenantId"`
	}
	if _, err := c.do(ctx, http.MethodGet, "/v1/admin/whoami", "", "", nil, &who); err != nil {
		return nil, fmt.Errorf("check the token: %w", err)
	}
	if who.Role != "tenant" || who.TenantID == "" {
		return nil, errors.New("use a tenant admin token: the super-admin token is not accepted here")
	}
	c.tenant = who.TenantID
	return c, nil
}

// Tenant is the tenant of the token.
func (c *Client) Tenant() string { return c.tenant }

// Do calls a path below the tenant. ifMatch may be empty. It returns the ETag of the reply.
func (c *Client) Do(ctx context.Context, method, path, ifMatch string, in, out any) (string, error) {
	return c.do(ctx, method, c.path(path), "If-Match", ifMatch, in, out)
}

// Create is a PUT that fails with ErrChanged if the object exists already. A Control Plane
// before 1.3 replaces it.
func (c *Client) Create(ctx context.Context, path string, in, out any) (string, error) {
	return c.do(ctx, http.MethodPut, c.path(path), "If-None-Match", "*", in, out)
}

func (c *Client) path(p string) string { return "/v1/admin/tenants/" + url.PathEscape(c.tenant) + p }

// do sends the condition header when its value is not empty.
func (c *Client) do(ctx context.Context, method, path, condition, value string, in, out any) (string, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return "", err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if value != "" {
		req.Header.Set(condition, value)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return "", err
	}
	if len(raw) > maxBody {
		return "", errors.New("the reply is too large")
	}
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return "", ErrNotFound
	case resp.StatusCode == http.StatusPreconditionFailed:
		return "", ErrChanged
	case resp.StatusCode/100 != 2:
		var e struct {
			Error string `json:"error"`
			Field string `json:"field"`
		}
		_ = json.Unmarshal(raw, &e)
		if e.Error == "" {
			e.Error = http.StatusText(resp.StatusCode)
		}
		if e.Field != "" && !strings.Contains(e.Error, e.Field) {
			e.Error = e.Field + ": " + e.Error
		}
		return "", fmt.Errorf("%s (HTTP %d)", e.Error, resp.StatusCode)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return "", fmt.Errorf("read the reply: %w", err)
		}
	}
	return resp.Header.Get("ETag"), nil
}
