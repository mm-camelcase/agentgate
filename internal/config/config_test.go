package config_test

import (
	"os"
	"path/filepath"
	"testing"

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
