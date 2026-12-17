package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"avatar/internal/tools"
)

const (
	clientRedirect = "http://127.0.0.1:9999/callback"
	// authRedirect differs from clientRedirect only in port, which loopback redirects may do.
	authRedirect = "http://127.0.0.1:4242/callback"
)

// fakeUpstream signs in whoever is named in the user query parameter of the test.
func fakeUpstream(t *testing.T) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		u, _ := url.Parse(r.URL.Query().Get("redirect_uri"))
		u.RawQuery = url.Values{"code": {"upstream-code"}, "state": {r.URL.Query().Get("state")}}.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"upstream-token","token_type":"bearer"}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func newTestServer(t *testing.T, upstreamUser string) (*httptest.Server, *Server) {
	up := fakeUpstream(t)
	mux := http.NewServeMux()
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)

	s, err := New(context.Background(), Options{
		Issuer:       ts.URL,
		Resource:     ts.URL + "/mcp",
		Provider:     "github",
		ClientID:     "id",
		ClientSecret: "secret",
		AllowedUsers: []string{"Alice"},
		StateFile:    filepath.Join(t.TempDir(), "state.json"),
	}, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	s.upstream.cfg.Endpoint = oauth2.Endpoint{AuthURL: up.URL + "/authorize", TokenURL: up.URL + "/token"}
	s.upstream.identify = func(context.Context, *oauth2.Token) (string, error) { return upstreamUser, nil }

	m := mcp.NewServer(&mcp.Implementation{Name: "avatar"}, nil)
	tools.Register(m, t.TempDir())
	s.Register(mux)
	mux.Handle("/mcp", s.Middleware()(mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return m }, &mcp.StreamableHTTPOptions{Stateless: true})))
	return ts, s
}

// browser follows redirects until it reaches the client's redirect URI.
func browser(t *testing.T) *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(req *http.Request, _ []*http.Request) error {
		if strings.HasPrefix(req.URL.String(), authRedirect) {
			return http.ErrUseLastResponse
		}
		return nil
	}}
}

func register(t *testing.T, base string) (id, secret string) {
	resp, err := http.Post(base+"/register", "application/json",
		strings.NewReader(`{"client_name":"test","redirect_uris":["`+clientRedirect+`"]}`))
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	var reg struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&reg))
	return reg.ClientID, reg.ClientSecret
}

func authorizeURL(base, clientID, verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base + "/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {authRedirect},
		"state":                 {"xyz"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
		"resource":              {base + "/mcp"},
	}.Encode()
}

func TestFullFlow(t *testing.T) {
	ts, _ := newTestServer(t, "alice")
	ctx := context.Background()

	resp, err := http.Post(ts.URL+"/mcp", "application/json", strings.NewReader(`{}`))
	require.NoError(t, err)
	resp.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	assert.Contains(t, resp.Header.Get("WWW-Authenticate"), `resource_metadata="`+ts.URL+`/.well-known/oauth-protected-resource/mcp"`)

	clientID, secret := register(t, ts.URL)
	b := browser(t)
	verifier := oauth2.GenerateVerifier()

	// Loopback redirect with a different port than registered must be accepted.
	resp, err = b.Get(authorizeURL(ts.URL, clientID, verifier))
	require.NoError(t, err)
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode, string(page))
	assert.Contains(t, string(page), "Signed in as <b>alice</b>")
	reqID := strings.SplitN(strings.SplitN(string(page), `name="id" value="`, 2)[1], `"`, 2)[0]

	resp, err = b.PostForm(ts.URL+"/consent", url.Values{"id": {reqID}, "action": {"approve"}})
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusFound, resp.StatusCode)
	loc, _ := url.Parse(resp.Header.Get("Location"))
	assert.Equal(t, "xyz", loc.Query().Get("state"))
	assert.Equal(t, ts.URL, loc.Query().Get("iss"))

	cfg := &oauth2.Config{ClientID: clientID, ClientSecret: secret, Endpoint: oauth2.Endpoint{TokenURL: ts.URL + "/token"},
		RedirectURL: authRedirect}
	tok, err := cfg.Exchange(ctx, loc.Query().Get("code"), oauth2.VerifierOption(verifier))
	require.NoError(t, err)
	require.NotEmpty(t, tok.RefreshToken)

	_, err = cfg.Exchange(ctx, loc.Query().Get("code"), oauth2.VerifierOption(verifier))
	assert.Error(t, err, "codes are single use")

	tok.Expiry = tok.Expiry.Add(-2 * accessTTL)
	refreshed, err := cfg.TokenSource(ctx, tok).Token()
	require.NoError(t, err)
	assert.NotEqual(t, tok.AccessToken, refreshed.AccessToken)

	client := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil)
	sess, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:   ts.URL + "/mcp",
		HTTPClient: oauth2.NewClient(ctx, oauth2.StaticTokenSource(refreshed)),
	}, nil)
	require.NoError(t, err)
	defer sess.Close()

	res, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "bash", Arguments: map[string]any{"command": "echo hello; exit 3"}})
	require.NoError(t, err)
	assert.True(t, res.IsError)
	assert.Equal(t, "hello\n\n[exit code 3]", res.Content[0].(*mcp.TextContent).Text)
}

func TestDeniedUser(t *testing.T) {
	ts, _ := newTestServer(t, "mallory")
	clientID, _ := register(t, ts.URL)
	resp, err := browser(t).Get(authorizeURL(ts.URL, clientID, oauth2.GenerateVerifier()))
	require.NoError(t, err)
	resp.Body.Close()
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
}

func TestUnregisteredRedirect(t *testing.T) {
	ts, _ := newTestServer(t, "alice")
	clientID, _ := register(t, ts.URL)
	u := strings.Replace(authorizeURL(ts.URL, clientID, "v"), url.QueryEscape("http://127.0.0.1:4242"), url.QueryEscape("https://evil.example"), 1)
	resp, err := browser(t).Get(u)
	require.NoError(t, err)
	resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}
