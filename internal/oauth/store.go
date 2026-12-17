package oauth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Client struct {
	ID           string    `json:"id"`
	SecretHash   string    `json:"secret_hash,omitempty"`
	Name         string    `json:"name"`
	RedirectURIs []string  `json:"redirect_uris"`
	CreatedAt    time.Time `json:"created_at"`
}

// Grant is what an access or refresh token stands for.
type Grant struct {
	User     string    `json:"user"`
	ClientID string    `json:"client_id"`
	Scope    string    `json:"scope,omitempty"`
	Resource string    `json:"resource,omitempty"`
	Expires  time.Time `json:"expires"`
}

// pending tracks an authorization request while the user is at the upstream provider and the consent page.
type pending struct {
	Client        *Client
	RedirectURI   string
	State         string
	CodeChallenge string
	Scope         string
	Resource      string
	Verifier      string
	User          string
	Expires       time.Time
}

type code struct {
	Grant
	RedirectURI   string
	CodeChallenge string
}

// store keeps clients and tokens on disk; tokens are stored as SHA-256 hashes.
// Pending requests and authorization codes are short-lived and stay in memory.
type store struct {
	path string

	mu      sync.Mutex
	data    persisted
	pending map[string]*pending
	codes   map[string]*code
}

type persisted struct {
	Clients map[string]*Client `json:"clients"`
	Access  map[string]*Grant  `json:"access"`
	Refresh map[string]*Grant  `json:"refresh"`
}

func openStore(path string) (*store, error) {
	s := &store{
		path:    path,
		pending: map[string]*pending{},
		codes:   map[string]*code{},
		data: persisted{
			Clients: map[string]*Client{},
			Access:  map[string]*Grant{},
			Refresh: map[string]*Grant{},
		},
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &s.data); err != nil {
		return nil, err
	}
	return s, nil
}

// saveLocked prunes expired tokens and writes the persisted state. Caller holds mu.
func (s *store) saveLocked() error {
	now := time.Now()
	for k, g := range s.data.Access {
		if now.After(g.Expires) {
			delete(s.data.Access, k)
		}
	}
	for k, g := range s.data.Refresh {
		if now.After(g.Expires) {
			delete(s.data.Refresh, k)
		}
	}
	raw, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *store) addClient(c *Client) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.Clients[c.ID] = c
	return s.saveLocked()
}

func (s *store) client(id string) *Client {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data.Clients[id]
}

func (s *store) putPending(id string, p *pending) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, v := range s.pending {
		if now.After(v.Expires) {
			delete(s.pending, k)
		}
	}
	s.pending[id] = p
}

func (s *store) getPending(id string) *pending {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.pending[id]
	if p == nil || time.Now().After(p.Expires) {
		return nil
	}
	return p
}

func (s *store) setPendingUser(id, user string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p := s.pending[id]; p != nil {
		p.User = user
	}
}

func (s *store) takePending(id string) *pending {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.pending[id]
	delete(s.pending, id)
	if p == nil || time.Now().After(p.Expires) {
		return nil
	}
	return p
}

func (s *store) putCode(c *code) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, v := range s.codes {
		if now.After(v.Expires) {
			delete(s.codes, k)
		}
	}
	raw := randomToken()
	s.codes[hash(raw)] = c
	return raw
}

func (s *store) takeCode(raw string) *code {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.codes[hash(raw)]
	delete(s.codes, hash(raw))
	if c == nil || time.Now().After(c.Expires) {
		return nil
	}
	return c
}

// issue creates an access and refresh token pair for g.
func (s *store) issue(g Grant) (access, refresh string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	access, refresh = randomToken(), randomToken()
	a, r := g, g
	a.Expires = time.Now().Add(accessTTL)
	r.Expires = time.Now().Add(refreshTTL)
	s.data.Access[hash(access)] = &a
	s.data.Refresh[hash(refresh)] = &r
	return access, refresh, s.saveLocked()
}

func (s *store) access(raw string) *Grant {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.data.Access[hash(raw)]
	if g == nil || time.Now().After(g.Expires) {
		return nil
	}
	return g
}

// takeRefresh consumes a refresh token; refresh tokens are rotated on every use.
func (s *store) takeRefresh(raw string) (*Grant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.data.Refresh[hash(raw)]
	if g == nil {
		return nil, nil
	}
	delete(s.data.Refresh, hash(raw))
	if time.Now().After(g.Expires) {
		return nil, s.saveLocked()
	}
	return g, s.saveLocked()
}

func randomToken() string {
	return rand.Text() + rand.Text()
}

func hash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
