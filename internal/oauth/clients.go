package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

type clientMetadata struct {
	ClientID                string   `json:"client_id,omitempty"`
	ClientName              string   `json:"client_name,omitempty"`
	RedirectURIs            []string `json:"redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
}

// handleRegister implements RFC 7591 dynamic client registration.
func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var md clientMetadata
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&md); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", "malformed JSON")
		return
	}
	if err := validateRedirectURIs(md.RedirectURIs); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_redirect_uri", err.Error())
		return
	}
	method := md.TokenEndpointAuthMethod
	if method == "" {
		method = "client_secret_basic"
	}
	if !slices.Contains(authMethods, method) {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", "unsupported token_endpoint_auth_method")
		return
	}

	c := &Client{
		ID:           randomToken(),
		Name:         md.ClientName,
		RedirectURIs: md.RedirectURIs,
		CreatedAt:    time.Now(),
	}
	var secret string
	if method != "none" {
		secret = randomToken()
		c.SecretHash = hash(secret)
	}
	if err := s.store.addClient(c); err != nil {
		s.log.Error("saving client", "err", err)
		oauthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	s.log.Info("registered client", "client_id", c.ID, "name", c.Name, "redirect_uris", c.RedirectURIs)

	resp := map[string]any{
		"client_id":                  c.ID,
		"client_id_issued_at":        c.CreatedAt.Unix(),
		"client_name":                c.Name,
		"redirect_uris":              c.RedirectURIs,
		"token_endpoint_auth_method": method,
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
	}
	if secret != "" {
		resp["client_secret"] = secret
		resp["client_secret_expires_at"] = 0
	}
	writeJSON(w, http.StatusCreated, resp)
}

// lookupClient resolves a registered client, or fetches a client ID metadata document when
// the client_id is an https URL.
func (s *Server) lookupClient(ctx context.Context, id string) (*Client, error) {
	if c := s.store.client(id); c != nil {
		return c, nil
	}
	if !strings.HasPrefix(id, "https://") {
		return nil, errors.New("unknown client_id")
	}
	return fetchClientMetadata(ctx, id)
}

func fetchClientMetadata(ctx context.Context, id string) (*Client, error) {
	u, err := url.Parse(id)
	if err != nil || u.Path == "" || u.Path == "/" || u.Fragment != "" {
		return nil, errors.New("client_id is not a valid metadata document URL")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, id, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching client metadata: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetching client metadata: %s", resp.Status)
	}
	var md clientMetadata
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&md); err != nil {
		return nil, fmt.Errorf("decoding client metadata: %w", err)
	}
	if md.ClientID != id {
		return nil, errors.New("client metadata client_id does not match its URL")
	}
	if md.TokenEndpointAuthMethod != "" && md.TokenEndpointAuthMethod != "none" {
		return nil, errors.New("metadata document clients must use token_endpoint_auth_method none")
	}
	if err := validateRedirectURIs(md.RedirectURIs); err != nil {
		return nil, err
	}
	return &Client{ID: id, Name: md.ClientName, RedirectURIs: md.RedirectURIs}, nil
}

func validateRedirectURIs(uris []string) error {
	if len(uris) == 0 {
		return errors.New("redirect_uris is required")
	}
	for _, raw := range uris {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme == "" || u.Fragment != "" {
			return fmt.Errorf("invalid redirect_uri %q", raw)
		}
		switch u.Scheme {
		case "https":
		case "http":
			if !isLoopback(u.Hostname()) {
				return fmt.Errorf("http redirect_uri must be loopback: %q", raw)
			}
		case "javascript", "data", "file", "vbscript":
			return fmt.Errorf("redirect_uri scheme not allowed: %q", raw)
		}
	}
	return nil
}

// redirectAllowed matches exactly, except that loopback URIs may use any port (RFC 8252 §7.3).
func (c *Client) redirectAllowed(raw string) bool {
	if slices.Contains(c.RedirectURIs, raw) {
		return true
	}
	got, err := url.Parse(raw)
	if err != nil || got.Scheme != "http" || !isLoopback(got.Hostname()) {
		return false
	}
	for _, reg := range c.RedirectURIs {
		want, err := url.Parse(reg)
		if err != nil {
			continue
		}
		if want.Scheme == got.Scheme && want.Hostname() == got.Hostname() && want.Path == got.Path && want.RawQuery == got.RawQuery {
			return true
		}
	}
	return false
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
