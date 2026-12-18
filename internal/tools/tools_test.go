package tools_test

import (
	"context"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"avatar/internal/tools"
)

func TestBashStripsAvatarEnv(t *testing.T) {
	t.Setenv("AVATAR_CLIENT_SECRET", "super-secret")
	t.Setenv("AVATAR_CLIENT_ID", "client-id")
	t.Setenv("AVATAR_ALLOWED_USERS", "alice")
	t.Setenv("OTHER_VAR", "keep-me")

	srv := mcp.NewServer(&mcp.Implementation{Name: "test"}, nil)
	tools.Register(srv, t.TempDir())

	t1, t2 := mcp.NewInMemoryTransports()
	ctx := context.Background()

	ss, err := srv.Connect(ctx, t1, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ss.Close() })

	client := mcp.NewClient(&mcp.Implementation{Name: "test-client"}, nil)
	cs, err := client.Connect(ctx, t2, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = cs.Close() })

	res, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "bash",
		Arguments: map[string]any{"command": "env"},
	})
	require.NoError(t, err)
	require.False(t, res.IsError)
	require.Len(t, res.Content, 1)

	tc, ok := res.Content[0].(*mcp.TextContent)
	require.True(t, ok)

	assert.NotContains(t, tc.Text, "AVATAR_CLIENT_SECRET")
	assert.NotContains(t, tc.Text, "super-secret")
	assert.NotContains(t, tc.Text, "AVATAR_CLIENT_ID")
	assert.NotContains(t, tc.Text, "AVATAR_ALLOWED_USERS")
	assert.Contains(t, tc.Text, "OTHER_VAR=keep-me")
}
