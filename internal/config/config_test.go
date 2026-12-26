package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mm-camelcase/agentgate/internal/config"
)

func TestLoadStrictUnknownKeys(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "awsgw.yaml")
	if err := os.WriteFile(path, []byte("data_dir: data\nlog_level: info\nsurprise: nope\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	if _, err := config.Load(path); err == nil {
		t.Fatal("Load() error = nil, want unknown-key error")
	}
}

func TestLoadValidConfig(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "awsgw.yaml")
	if err := os.WriteFile(path, []byte("data_dir: data\nlog_level: debug\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.DataDir != "data" || cfg.LogLevel != "debug" {
		t.Fatalf("Load() = %#v", cfg)
	}
}

func TestLoadHTTPConfig(t *testing.T) {
	t.Parallel()

	hashA := strings.Repeat("a", 64)
	hashB := strings.Repeat("b", 64)
	agent := func(id, user, hash string) string {
		return "  - {id: " + id + ", user_id: " + user + ", token_sha256: " + hash + "}\n"
	}
	tests := []struct {
		name string
		yaml string
		want string // empty means valid
	}{
		{"valid", "listen: {addr: \":8080\"}\nsession_idle_timeout: 5m\nagents:\n" + agent("one", "mark", hashA) + agent("two", "mark", hashB), ""},
		{"listen without a port", "listen: {addr: localhost}\n", "host:port"},
		{"empty listen", "listen: {}\n", "host:port"},
		{"negative idle timeout", "session_idle_timeout: -1s\n", "must not be negative"},
		{"agent without id", "agents:\n" + agent("\"\"", "mark", hashA), "id is required"},
		{"agent without user", "agents:\n" + agent("one", "\"\"", hashA), "user_id is required"},
		{"token in place of its hash", "agents:\n" + agent("one", "mark", "pasted-token"), "64 lowercase hex"},
		{"two agents, one id", "agents:\n" + agent("one", "mark", hashA) + agent("one", "mark", hashB), "used twice"},
		{"two agents, one token", "agents:\n" + agent("one", "mark", hashA) + agent("two", "mark", hashA), "same token"},
		{"unknown agent key", "agents:\n  - {id: one, user_id: mark, token: pasted-token}\n", "field token not found"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "awsgw.yaml")
			if err := os.WriteFile(path, []byte(tt.yaml), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			cfg, err := config.Load(path)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("Load() error = %v", err)
				}
				if len(cfg.Agents) != 2 || cfg.Listen == nil || cfg.SessionIdleTimeout != 5*time.Minute {
					t.Fatalf("Load() = %#v", cfg)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Load() error = %v, want it to contain %q", err, tt.want)
			}
			if strings.Contains(err.Error(), "pasted-token") {
				t.Fatalf("Load() error repeats the token: %v", err)
			}
		})
	}
}
