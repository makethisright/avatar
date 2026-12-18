// Package tools exposes the machine to MCP clients: a shell plus read, write and edit
// helpers modelled on the core tools of coding agents such as pi.
package tools

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	maxOutputBytes = 50 << 10
	maxReadLines   = 2000
	defaultTimeout = 120
	maxTimeout     = 3600
)

type Tools struct {
	workDir string
}

func Register(s *mcp.Server, workDir string) {
	t := &Tools{workDir: workDir}
	mcp.AddTool(s, &mcp.Tool{
		Name: "bash",
		Description: fmt.Sprintf("Run a command with bash in %s (or cwd). Returns combined stdout and stderr; "+
			"output beyond %d KiB is truncated to its tail. Default timeout %ds.", workDir, maxOutputBytes>>10, defaultTimeout),
	}, t.bash)
	mcp.AddTool(s, &mcp.Tool{
		Name: "read",
		Description: fmt.Sprintf("Read a file. Text is returned from line offset (1-based), at most limit lines "+
			"(default %d) and %d KiB. Images are returned as image content.", maxReadLines, maxOutputBytes>>10),
	}, t.read)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "write",
		Description: "Write content to a file, creating parent directories and replacing any existing file.",
	}, t.write)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "edit",
		Description: "Replace old_text with new_text in a file. old_text must match exactly and be unique unless replace_all is set.",
	}, t.edit)
}

type bashArgs struct {
	Command string `json:"command" jsonschema:"the bash command to run"`
	Cwd     string `json:"cwd,omitempty" jsonschema:"working directory"`
	Timeout int    `json:"timeout,omitempty" jsonschema:"timeout in seconds"`
}

func (t *Tools) bash(ctx context.Context, _ *mcp.CallToolRequest, in bashArgs) (*mcp.CallToolResult, any, error) {
	timeout := in.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	timeout = min(timeout, maxTimeout)
	ctx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "bash", "-lc", in.Command)
	cmd.Dir = t.path(in.Cwd)
	cmd.Env = filteredEnv(os.Environ())
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	// Run in its own process group so a timeout kills everything the command started.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second

	err := cmd.Run()
	text := tail(out.Bytes(), maxOutputBytes)
	var exitErr *exec.ExitError
	switch {
	case ctx.Err() == context.DeadlineExceeded:
		return errorResult(fmt.Sprintf("%s\n[timed out after %ds]", text, timeout)), nil, nil
	case errors.As(err, &exitErr):
		return errorResult(fmt.Sprintf("%s\n[exit code %d]", text, exitErr.ExitCode())), nil, nil
	case err != nil:
		return errorResult(fmt.Sprintf("%s\n[%v]", text, err)), nil, nil
	}
	if text == "" {
		text = "(no output)"
	}
	return textResult(text), nil, nil
}

type readArgs struct {
	Path   string `json:"path" jsonschema:"file path, absolute or relative to the working directory"`
	Offset int    `json:"offset,omitempty" jsonschema:"first line to return, 1-based"`
	Limit  int    `json:"limit,omitempty" jsonschema:"maximum number of lines"`
}

func (t *Tools) read(_ context.Context, _ *mcp.CallToolRequest, in readArgs) (*mcp.CallToolResult, any, error) {
	data, err := os.ReadFile(t.path(in.Path))
	if err != nil {
		return errorResult(err.Error()), nil, nil
	}
	if mime := http.DetectContentType(data); strings.HasPrefix(mime, "image/") {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.ImageContent{Data: data, MIMEType: mime}}}, nil, nil
	}

	lines := strings.SplitAfter(string(data), "\n")
	start := max(in.Offset, 1) - 1
	if start >= len(lines) {
		return errorResult(fmt.Sprintf("offset %d is past the end of the file (%d lines)", in.Offset, len(lines))), nil, nil
	}
	limit := in.Limit
	if limit <= 0 {
		limit = maxReadLines
	}
	var b strings.Builder
	end := start
	for end < len(lines) && end-start < limit && b.Len()+len(lines[end]) <= maxOutputBytes {
		b.WriteString(lines[end])
		end++
	}
	if end < len(lines) {
		fmt.Fprintf(&b, "\n[showing lines %d-%d of %d; use offset=%d to continue]", start+1, end, len(lines), end+1)
	}
	return textResult(b.String()), nil, nil
}

type writeArgs struct {
	Path    string `json:"path" jsonschema:"file path, absolute or relative to the working directory"`
	Content string `json:"content" jsonschema:"full file content"`
}

func (t *Tools) write(_ context.Context, _ *mcp.CallToolRequest, in writeArgs) (*mcp.CallToolResult, any, error) {
	p := t.path(in.Path)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return errorResult(err.Error()), nil, nil
	}
	if err := os.WriteFile(p, []byte(in.Content), 0o644); err != nil {
		return errorResult(err.Error()), nil, nil
	}
	return textResult(fmt.Sprintf("wrote %d bytes to %s", len(in.Content), p)), nil, nil
}

type editArgs struct {
	Path       string `json:"path" jsonschema:"file path, absolute or relative to the working directory"`
	OldText    string `json:"old_text" jsonschema:"exact text to replace"`
	NewText    string `json:"new_text" jsonschema:"replacement text"`
	ReplaceAll bool   `json:"replace_all,omitempty" jsonschema:"replace every occurrence"`
}

func (t *Tools) edit(_ context.Context, _ *mcp.CallToolRequest, in editArgs) (*mcp.CallToolResult, any, error) {
	p := t.path(in.Path)
	info, err := os.Stat(p)
	if err != nil {
		return errorResult(err.Error()), nil, nil
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return errorResult(err.Error()), nil, nil
	}
	if in.OldText == "" {
		return errorResult("old_text must not be empty"), nil, nil
	}
	n := strings.Count(string(data), in.OldText)
	switch {
	case n == 0:
		return errorResult("old_text not found in " + p), nil, nil
	case n > 1 && !in.ReplaceAll:
		return errorResult(fmt.Sprintf("old_text occurs %d times in %s; add context or set replace_all", n, p)), nil, nil
	}
	updated := strings.ReplaceAll(string(data), in.OldText, in.NewText)
	if err := os.WriteFile(p, []byte(updated), info.Mode().Perm()); err != nil {
		return errorResult(err.Error()), nil, nil
	}
	return textResult(fmt.Sprintf("replaced %d occurrence(s) in %s", n, p)), nil, nil
}

func (t *Tools) path(p string) string {
	switch {
	case p == "":
		return t.workDir
	case p == "~" || strings.HasPrefix(p, "~/"):
		home, _ := os.UserHomeDir()
		return filepath.Join(home, p[1:])
	case filepath.IsAbs(p):
		return p
	}
	return filepath.Join(t.workDir, p)
}

func filteredEnv(environ []string) []string {
	env := make([]string, 0, len(environ))
	for _, kv := range environ {
		if !strings.HasPrefix(kv, "AVATAR_") {
			env = append(env, kv)
		}
	}
	return env
}

func tail(b []byte, n int) string {
	if len(b) <= n {
		return string(b)
	}
	return fmt.Sprintf("[output truncated; showing last %d of %d bytes]\n%s", n, len(b), b[len(b)-n:])
}

func textResult(s string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: s}}}
}

func errorResult(s string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: s}}, IsError: true}
}
