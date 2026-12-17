// Package oauth is a small OAuth 2.1 authorization server for a single MCP resource.
// Users sign in through an upstream provider (GitHub or OIDC) and only names on the
// allowlist are issued tokens.
package oauth

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"golang.org/x/oauth2"
)

const (
	accessTTL  = time.Hour
	refreshTTL = 30 * 24 * time.Hour
	codeTTL    = time.Minute
	pendingTTL = 10 * time.Minute

	cookieName = "avatar_auth"
)

var authMethods = []string{"none", "client_secret_basic", "client_secret_post"}

type Options struct {
	// Issuer is the public base URL, e.g. https://avatar.example.com.
	Issuer string
	// Resource is the protected MCP endpoint URL.
	Resource     string
	Provider     string
	ClientID     string
	ClientSecret string
	OIDCIssuer   string
	AllowedUsers []string
	StateFile    string
}

type Server struct {
	issuer   string
	resource string
	allowed  []string
	upstream *upstream
	store    *store
	log      *slog.Logger
}

func New(ctx context.Context, opts Options, log *slog.Logger) (*Server, error) {
	st, err := openStore(opts.StateFile)
	if err != nil {
		return nil, fmt.Errorf("opening state %s: %w", opts.StateFile, err)
	}
	callback := opts.Issuer + "/callback"
	var up *upstream
	switch opts.Provider {
	case "github":
		up = newGitHub(opts.ClientID, opts.ClientSecret, callback)
	case "oidc":
		if up, err = newOIDC(ctx, opts.OIDCIssuer, opts.ClientID, opts.ClientSecret, callback); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unknown provider %q", opts.Provider)
	}
	allowed := make([]string, len(opts.AllowedUsers))
	for i, u := range opts.AllowedUsers {
		allowed[i] = strings.ToLower(u)
	}
	return &Server{
		issuer:   opts.Issuer,
		resource: opts.Resource,
		allowed:  allowed,
		upstream: up,
		store:    st,
		log:      log,
	}, nil
}

// Register adds the authorization server endpoints and metadata documents to mux.
func (s *Server) Register(mux *http.ServeMux) {
	prm := cors(http.HandlerFunc(s.handleResourceMetadata))
	mux.Handle("/.well-known/oauth-protected-resource", prm)
	mux.Handle("/.well-known/oauth-protected-resource/{path...}", prm)
	asm := cors(http.HandlerFunc(s.handleServerMetadata))
	mux.Handle("/.well-known/oauth-authorization-server", asm)
	mux.Handle("/.well-known/openid-configuration", asm)
	mux.Handle("/register", cors(http.HandlerFunc(s.handleRegister)))
	mux.Handle("/token", cors(http.HandlerFunc(s.handleToken)))
	mux.HandleFunc("GET /authorize", s.handleAuthorize)
	mux.HandleFunc("GET /callback", s.handleCallback)
	mux.HandleFunc("POST /consent", s.handleConsent)
}

// Middleware rejects requests without a valid access token issued by this server.
func (s *Server) Middleware() func(http.Handler) http.Handler {
	return auth.RequireBearerToken(s.verify, &auth.RequireBearerTokenOptions{
		ResourceMetadataURL: s.resourceMetadataURL(),
	})
}

func (s *Server) verify(_ context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
	g := s.store.access(token)
	if g == nil || !s.isAllowed(g.User) {
		return nil, auth.ErrInvalidToken
	}
	return &auth.TokenInfo{UserID: g.User, Expiration: g.Expires}, nil
}

func (s *Server) isAllowed(user string) bool {
	return slices.Contains(s.allowed, strings.ToLower(user))
}

func (s *Server) resourceMetadataURL() string {
	u, _ := url.Parse(s.resource)
	return s.issuer + "/.well-known/oauth-protected-resource" + u.Path
}

func (s *Server) handleResourceMetadata(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 s.resource,
		"authorization_servers":    []string{s.issuer},
		"bearer_methods_supported": []string{"header"},
		"resource_name":            "avatar",
	})
}

func (s *Server) handleServerMetadata(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                         s.issuer,
		"authorization_endpoint":                         s.issuer + "/authorize",
		"token_endpoint":                                 s.issuer + "/token",
		"registration_endpoint":                          s.issuer + "/register",
		"response_types_supported":                       []string{"code"},
		"response_modes_supported":                       []string{"query"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":               []string{"S256"},
		"token_endpoint_auth_methods_supported":          authMethods,
		"client_id_metadata_document_supported":          true,
		"authorization_response_iss_parameter_supported": true,
	})
}

func (s *Server) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	client, err := s.lookupClient(r.Context(), q.Get("client_id"))
	if err != nil {
		http.Error(w, "invalid client_id: "+err.Error(), http.StatusBadRequest)
		return
	}
	redirectURI := q.Get("redirect_uri")
	if redirectURI == "" && len(client.RedirectURIs) == 1 {
		redirectURI = client.RedirectURIs[0]
	}
	if !client.redirectAllowed(redirectURI) {
		http.Error(w, "redirect_uri is not registered for this client", http.StatusBadRequest)
		return
	}
	// From here on errors go back to the client.
	fail := func(code, desc string) {
		s.redirectError(w, r, redirectURI, q.Get("state"), code, desc)
	}
	if q.Get("response_type") != "code" {
		fail("unsupported_response_type", "only response_type=code is supported")
		return
	}
	if q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" {
		fail("invalid_request", "PKCE with code_challenge_method=S256 is required")
		return
	}

	id := randomToken()
	p := &pending{
		Client:        client,
		RedirectURI:   redirectURI,
		State:         q.Get("state"),
		CodeChallenge: q.Get("code_challenge"),
		Scope:         q.Get("scope"),
		Resource:      q.Get("resource"),
		Verifier:      oauth2.GenerateVerifier(),
		Expires:       time.Now().Add(pendingTTL),
	}
	s.store.putPending(id, p)
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    id,
		Path:     "/",
		MaxAge:   int(pendingTTL.Seconds()),
		HttpOnly: true,
		Secure:   strings.HasPrefix(s.issuer, "https://"),
		SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, s.upstream.cfg.AuthCodeURL(id, oauth2.S256ChallengeOption(p.Verifier)), http.StatusFound)
}

func (s *Server) handleCallback(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("state")
	cookie, err := r.Cookie(cookieName)
	if err != nil || id == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(id)) != 1 {
		http.Error(w, "authorization request not found in this browser; start again from your client", http.StatusBadRequest)
		return
	}
	p := s.store.getPending(id)
	if p == nil {
		http.Error(w, "authorization request expired; start again from your client", http.StatusBadRequest)
		return
	}
	if e := r.URL.Query().Get("error"); e != "" {
		s.store.takePending(id)
		s.redirectError(w, r, p.RedirectURI, p.State, "access_denied", "upstream: "+e)
		return
	}
	tok, err := s.upstream.cfg.Exchange(r.Context(), r.URL.Query().Get("code"), oauth2.VerifierOption(p.Verifier))
	if err != nil {
		s.log.Warn("upstream exchange failed", "err", err)
		http.Error(w, "upstream sign-in failed", http.StatusBadGateway)
		return
	}
	user, err := s.upstream.identify(r.Context(), tok)
	if err != nil {
		s.log.Warn("upstream identity lookup failed", "err", err)
		http.Error(w, "could not determine upstream identity", http.StatusBadGateway)
		return
	}
	if !s.isAllowed(user) {
		s.store.takePending(id)
		s.log.Warn("denied user", "user", user, "client_id", p.Client.ID)
		w.WriteHeader(http.StatusForbidden)
		_ = deniedPage.Execute(w, user)
		return
	}
	s.store.setPendingUser(id, user)
	redirect, _ := url.Parse(p.RedirectURI)
	_ = consentPage.Execute(w, map[string]string{
		"ID":       id,
		"User":     user,
		"Client":   cmp.Or(p.Client.Name, p.Client.ID),
		"Redirect": redirect.Scheme + "://" + redirect.Host,
	})
}

func (s *Server) handleConsent(w http.ResponseWriter, r *http.Request) {
	id := r.PostFormValue("id")
	cookie, err := r.Cookie(cookieName)
	if err != nil || id == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(id)) != 1 {
		http.Error(w, "authorization request not found in this browser", http.StatusBadRequest)
		return
	}
	p := s.store.takePending(id)
	if p == nil || p.User == "" {
		http.Error(w, "authorization request expired; start again from your client", http.StatusBadRequest)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Path: "/", MaxAge: -1})
	if r.PostFormValue("action") != "approve" {
		s.redirectError(w, r, p.RedirectURI, p.State, "access_denied", "user declined")
		return
	}
	c := s.store.putCode(&code{
		Grant: Grant{
			User:     p.User,
			ClientID: p.Client.ID,
			Scope:    p.Scope,
			Resource: p.Resource,
			Expires:  time.Now().Add(codeTTL),
		},
		RedirectURI:   p.RedirectURI,
		CodeChallenge: p.CodeChallenge,
	})
	s.log.Info("authorized", "user", p.User, "client_id", p.Client.ID)
	s.redirect(w, r, p.RedirectURI, url.Values{"code": {c}, "state": {p.State}, "iss": {s.issuer}})
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		oauthError(w, http.StatusMethodNotAllowed, "invalid_request", "POST required")
		return
	}
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "malformed form body")
		return
	}
	clientID, ok := s.authenticateClient(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="avatar"`)
		oauthError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
		return
	}

	var g Grant
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		c := s.store.takeCode(r.PostForm.Get("code"))
		if c == nil || c.ClientID != clientID {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "unknown or expired code")
			return
		}
		if ru := r.PostForm.Get("redirect_uri"); ru != "" && ru != c.RedirectURI {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "redirect_uri mismatch")
			return
		}
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != c.CodeChallenge {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
			return
		}
		g = c.Grant
	case "refresh_token":
		rg, err := s.store.takeRefresh(r.PostForm.Get("refresh_token"))
		if err != nil {
			s.log.Error("saving state", "err", err)
		}
		if rg == nil || rg.ClientID != clientID {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "unknown or expired refresh token")
			return
		}
		g = *rg
	default:
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type", "")
		return
	}
	if !s.isAllowed(g.User) {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "user is no longer allowed")
		return
	}

	access, refresh, err := s.store.issue(g)
	if err != nil {
		s.log.Error("saving state", "err", err)
		oauthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	resp := map[string]any{
		"access_token":  access,
		"token_type":    "Bearer",
		"expires_in":    int(accessTTL.Seconds()),
		"refresh_token": refresh,
	}
	if g.Scope != "" {
		resp["scope"] = g.Scope
	}
	writeJSON(w, http.StatusOK, resp)
}

// authenticateClient checks client credentials and returns the client_id.
// Public clients (registered with method none, or metadata document clients) send no secret.
func (s *Server) authenticateClient(r *http.Request) (string, bool) {
	id, secret, basic := r.BasicAuth()
	if basic {
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	} else {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if id == "" {
		return "", false
	}
	c := s.store.client(id)
	if c == nil {
		// Metadata document clients are public and were validated at /authorize.
		return id, strings.HasPrefix(id, "https://") && secret == ""
	}
	if c.SecretHash == "" {
		return id, true
	}
	return id, subtle.ConstantTimeCompare([]byte(hash(secret)), []byte(c.SecretHash)) == 1
}

func (s *Server) redirectError(w http.ResponseWriter, r *http.Request, redirectURI, state, code, desc string) {
	v := url.Values{"error": {code}, "iss": {s.issuer}}
	if desc != "" {
		v.Set("error_description", desc)
	}
	if state != "" {
		v.Set("state", state)
	}
	s.redirect(w, r, redirectURI, v)
}

func (s *Server) redirect(w http.ResponseWriter, r *http.Request, redirectURI string, params url.Values) {
	u, _ := url.Parse(redirectURI)
	q := u.Query()
	for k, vs := range params {
		if len(vs) > 0 && vs[0] != "" {
			q.Set(k, vs[0])
		}
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func cors(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, MCP-Protocol-Version")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func oauthError(w http.ResponseWriter, status int, code, desc string) {
	body := map[string]string{"error": code}
	if desc != "" {
		body["error_description"] = desc
	}
	writeJSON(w, status, body)
}

var consentPage = template.Must(template.New("consent").Parse(`<!doctype html>
<meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Authorize avatar</title>
<body style="font-family:system-ui;max-width:32rem;margin:3rem auto;padding:0 1rem">
<h1>Authorize access</h1>
<p>Signed in as <b>{{.User}}</b>.</p>
<p><b>{{.Client}}</b> wants full shell access to this machine.
It will be redirected to <code>{{.Redirect}}</code>.</p>
<form method="post" action="/consent">
<input type="hidden" name="id" value="{{.ID}}">
<button name="action" value="approve">Approve</button>
<button name="action" value="deny">Deny</button>
</form>
</body>`))

var deniedPage = template.Must(template.New("denied").Parse(`<!doctype html>
<meta charset="utf-8"><title>Access denied</title>
<body style="font-family:system-ui;max-width:32rem;margin:3rem auto;padding:0 1rem">
<h1>Access denied</h1>
<p><b>{{.}}</b> is not on this server's allowlist.</p>
</body>`))
