package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/github"
)

// upstream is the identity provider users sign in with. identify returns the
// name that is checked against the allowlist.
type upstream struct {
	cfg      *oauth2.Config
	identify func(ctx context.Context, tok *oauth2.Token) (string, error)
}

func newGitHub(clientID, clientSecret, callback string) *upstream {
	cfg := &oauth2.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Endpoint:     github.Endpoint,
		RedirectURL:  callback,
		Scopes:       []string{"read:user"},
	}
	identify := func(ctx context.Context, tok *oauth2.Token) (string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/user", nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		resp, err := cfg.Client(ctx, tok).Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("github /user: %s", resp.Status)
		}
		var u struct {
			Login string `json:"login"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&u); err != nil {
			return "", err
		}
		if u.Login == "" {
			return "", errors.New("github /user: empty login")
		}
		return strings.ToLower(u.Login), nil
	}
	return &upstream{cfg: cfg, identify: identify}
}

// newOIDC identifies users by verified email address.
func newOIDC(ctx context.Context, issuer, clientID, clientSecret, callback string) (*upstream, error) {
	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery for %s: %w", issuer, err)
	}
	verifier := provider.Verifier(&oidc.Config{ClientID: clientID})
	cfg := &oauth2.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  callback,
		Scopes:       []string{oidc.ScopeOpenID, "email"},
	}
	identify := func(ctx context.Context, tok *oauth2.Token) (string, error) {
		raw, ok := tok.Extra("id_token").(string)
		if !ok {
			return "", errors.New("no id_token in token response")
		}
		idt, err := verifier.Verify(ctx, raw)
		if err != nil {
			return "", err
		}
		var claims struct {
			Email         string `json:"email"`
			EmailVerified *bool  `json:"email_verified"`
		}
		if err := idt.Claims(&claims); err != nil {
			return "", err
		}
		if claims.Email == "" || (claims.EmailVerified != nil && !*claims.EmailVerified) {
			return "", errors.New("id_token has no verified email")
		}
		return strings.ToLower(claims.Email), nil
	}
	return &upstream{cfg: cfg, identify: identify}, nil
}
