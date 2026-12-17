package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"avatar/internal/config"
	"avatar/internal/oauth"
	"avatar/internal/tools"
)

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	resource := cfg.PublicURL + "/mcp"

	authServer, err := oauth.New(context.Background(), oauth.Options{
		Issuer:       cfg.PublicURL,
		Resource:     resource,
		Provider:     cfg.Provider,
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		OIDCIssuer:   cfg.OIDCIssuer,
		AllowedUsers: cfg.AllowedUsers,
		StateFile:    cfg.StateFile,
	}, log)
	if err != nil {
		return err
	}

	mcpServer := mcp.NewServer(&mcp.Implementation{Name: "avatar", Version: "0.1.0"}, nil)
	tools.Register(mcpServer, cfg.WorkDir)
	mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return mcpServer },
		&mcp.StreamableHTTPOptions{Stateless: true, Logger: log})

	mux := http.NewServeMux()
	authServer.Register(mux)
	mux.Handle("/mcp", authServer.Middleware()(mcpHandler))

	log.Info("listening", "addr", cfg.Listen, "resource", resource, "provider", cfg.Provider, "allowed", cfg.AllowedUsers)
	return http.ListenAndServe(cfg.Listen, mux)
}
