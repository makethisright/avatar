// Package config reads avatar's settings from the environment.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const boxFile = "/run/cyac/box.json"

type Config struct {
	Listen    string
	PublicURL string
	WorkDir   string
	StateFile string

	// Provider is "github" or "oidc".
	Provider     string
	ClientID     string
	ClientSecret string
	OIDCIssuer   string
	AllowedUsers []string
}

func Load() (*Config, error) {
	home, _ := os.UserHomeDir()
	c := &Config{
		Listen:       env("AVATAR_LISTEN", "0.0.0.0:8788"),
		PublicURL:    strings.TrimRight(os.Getenv("AVATAR_PUBLIC_URL"), "/"),
		WorkDir:      env("AVATAR_WORKDIR", home),
		StateFile:    env("AVATAR_STATE_FILE", filepath.Join(home, ".local/state/avatar/state.json")),
		Provider:     env("AVATAR_PROVIDER", "github"),
		ClientID:     os.Getenv("AVATAR_CLIENT_ID"),
		ClientSecret: os.Getenv("AVATAR_CLIENT_SECRET"),
		OIDCIssuer:   os.Getenv("AVATAR_OIDC_ISSUER"),
	}
	for _, u := range strings.Split(os.Getenv("AVATAR_ALLOWED_USERS"), ",") {
		if u = strings.TrimSpace(u); u != "" {
			c.AllowedUsers = append(c.AllowedUsers, u)
		}
	}

	if c.PublicURL == "" {
		u, err := publicURLFromBox(c.Listen)
		if err != nil {
			return nil, fmt.Errorf("AVATAR_PUBLIC_URL unset and %s lookup failed: %w", boxFile, err)
		}
		c.PublicURL = u
	}
	if len(c.AllowedUsers) == 0 {
		return nil, errors.New("AVATAR_ALLOWED_USERS must list at least one user")
	}
	if c.ClientID == "" || c.ClientSecret == "" {
		return nil, errors.New("AVATAR_CLIENT_ID and AVATAR_CLIENT_SECRET are required")
	}
	switch c.Provider {
	case "github":
	case "oidc":
		if c.OIDCIssuer == "" {
			return nil, errors.New("AVATAR_OIDC_ISSUER is required for the oidc provider")
		}
	default:
		return nil, fmt.Errorf("unknown AVATAR_PROVIDER %q", c.Provider)
	}
	return c, nil
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// publicURLFromBox finds the routed URL for the listen port in the cyac box description.
func publicURLFromBox(listen string) (string, error) {
	_, portStr, err := net.SplitHostPort(listen)
	if err != nil {
		return "", err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return "", err
	}
	raw, err := os.ReadFile(boxFile)
	if err != nil {
		return "", err
	}
	var box struct {
		Ports map[string]struct {
			Port int    `json:"port"`
			URL  string `json:"url"`
		} `json:"ports"`
	}
	if err := json.Unmarshal(raw, &box); err != nil {
		return "", err
	}
	for _, p := range box.Ports {
		if p.Port == port {
			return strings.TrimRight(p.URL, "/"), nil
		}
	}
	return "", fmt.Errorf("no routed port %d", port)
}
