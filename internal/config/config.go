package config

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

type Config struct {
	DataDir     string   `yaml:"data_dir"`
	LogLevel    string   `yaml:"log_level"`
	AgentID     string   `yaml:"agent_id"`
	UserID      string   `yaml:"user_id"`
	ToolsDir    string   `yaml:"tools_dir"`
	M2Allowlist []string `yaml:"m2_allowlist"`
}

func Load(path string) (Config, error) {
	if path == "" {
		path = "awsgw.yaml"
	}

	file, err := os.Open(path)
	if err != nil {
		return Config{}, fmt.Errorf("open config: %w", err)
	}
	defer file.Close()

	cfg := Config{
		DataDir:     ".agentgate",
		LogLevel:    "info",
		AgentID:     "codex",
		UserID:      "local-user",
		ToolsDir:    "tools",
		M2Allowlist: []string{},
	}

	decoder := yaml.NewDecoder(file)
	decoder.KnownFields(true)
	if err := decoder.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("decode config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c Config) Validate() error {
	if strings.TrimSpace(c.DataDir) == "" {
		return errors.New("validate config: data_dir is required")
	}
	if strings.TrimSpace(c.AgentID) == "" {
		return errors.New("validate config: agent_id is required")
	}
	if strings.TrimSpace(c.UserID) == "" {
		return errors.New("validate config: user_id is required")
	}
	if strings.TrimSpace(c.ToolsDir) == "" {
		return errors.New("validate config: tools_dir is required")
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
		return nil
	default:
		return fmt.Errorf("validate config: unsupported log_level %q", c.LogLevel)
	}
}
