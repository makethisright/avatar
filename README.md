# avatar

An MCP server that gives an authorized client a shell on the machine it runs on. It is meant for a single-tenant, network-isolated microVM: whoever holds a token can do anything the `ubuntu` user can, including `sudo`.

## Tools

| Tool | Arguments | Notes |
| --- | --- | --- |
| `bash` | `command`, `cwd?`, `timeout?` | Runs `bash -lc`. Combined stdout/stderr, tail-truncated at 50 KiB. Default timeout 120 s, max 3600 s; the whole process group is killed on timeout. Non-zero exit sets `isError`. |
| `read` | `path`, `offset?`, `limit?` | Text by line range (default 2000 lines / 50 KiB). Images come back as image content. |
| `write` | `path`, `content` | Creates parent directories, replaces the file. |
| `edit` | `path`, `old_text`, `new_text`, `replace_all?` | Exact match; must be unique unless `replace_all`. |

Relative paths resolve against `AVATAR_WORKDIR` (default `$HOME`).

## Auth

avatar is its own OAuth 2.1 authorization server, following the MCP authorization spec:

- Protected resource metadata (RFC 9728) at `/.well-known/oauth-protected-resource[/mcp]`, advertised in the `WWW-Authenticate` challenge on `/mcp`.
- Authorization server metadata (RFC 8414) at `/.well-known/oauth-authorization-server` and `/.well-known/openid-configuration`.
- Dynamic client registration (RFC 7591) at `/register`, and client ID metadata documents (an `https://` `client_id`).
- Authorization code with mandatory PKCE S256, rotating refresh tokens, `iss` in the authorization response. Loopback redirect URIs may use any port.

Sign-in is delegated to GitHub or an OIDC provider. After sign-in, the identity is checked against `AVATAR_ALLOWED_USERS`, and the user then sees a consent page naming the client and its redirect host. The allowlist is checked again on every request and refresh, so removing a user and restarting revokes their access.

Tokens are opaque and stored as SHA-256 hashes in `AVATAR_STATE_FILE`, so sessions survive restarts. Access tokens last 1 hour and refresh tokens 30 days.

## Configuration

| Variable | Default | |
| --- | --- | --- |
| `AVATAR_ALLOWED_USERS` | required | Comma-separated. GitHub logins for `github`, verified email addresses for `oidc`. Case-insensitive. |
| `AVATAR_CLIENT_ID`, `AVATAR_CLIENT_SECRET` | required | The upstream OAuth app. Its callback URL is `<public URL>/callback`. |
| `AVATAR_PROVIDER` | `github` | `github` or `oidc`. |
| `AVATAR_OIDC_ISSUER` | | For `oidc`, e.g. `https://accounts.google.com`. |
| `AVATAR_PUBLIC_URL` | from `/run/cyac/box.json` | The routed URL whose port matches `AVATAR_LISTEN`. |
| `AVATAR_LISTEN` | `0.0.0.0:8788` | |
| `AVATAR_WORKDIR` | `$HOME` | |
| `AVATAR_STATE_FILE` | `~/.local/state/avatar/state.json` | |

## Running

```bash
go build -o avatar ./cmd/avatar
AVATAR_CLIENT_ID=... AVATAR_CLIENT_SECRET=... AVATAR_ALLOWED_USERS=octocat ./avatar
```

The [Dockerfile](Dockerfile) builds a `cybuntu-minimal` image with `avatar.service` enabled, listening on 8788. It declares the `cyac.nullvoid.space/credential.avatar-env` credential: `KEY=value` lines with the settings above. systemd reads it as root and starts avatar as `ubuntu`. Restart the service after changing it.

The image does not expose the port itself. MCP clients cannot pass the cyac proxy's box-token check, so the port has to be published with `--public` through an edge node.

## Connecting clients

The MCP endpoint is `<public URL>/mcp` (streamable HTTP, stateless).

- **Claude** (claude.ai connectors, Claude Code): add it as a remote MCP server; Claude registers itself and opens the sign-in page. `claude mcp add --transport http avatar <public URL>/mcp`.
- **Gemini CLI**: `"mcpServers": {"avatar": {"httpUrl": "<public URL>/mcp"}}` in `settings.json`, then `/mcp auth avatar`.
- **pi**: pi has no built-in MCP client; load an MCP adapter extension and point it at the URL. The four tools match pi's own `bash`/`read`/`write`/`edit`.

## Tests

```bash
go test -race ./...
```

`internal/oauth/server_test.go` runs the whole flow against a fake upstream provider: registration, sign-in, consent, code exchange, refresh, and a `bash` call over MCP.
