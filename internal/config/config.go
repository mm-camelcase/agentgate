package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

var (
	accountIDPattern   = regexp.MustCompile(`^[0-9]{12}$`)
	roleARNPattern     = regexp.MustCompile(`^arn:aws:iam::[0-9]{12}:role/.+$`)
	tokenSHA256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type Config struct {
	DataDir                string                   `yaml:"data_dir"`
	LogLevel               string                   `yaml:"log_level"`
	AgentID                string                   `yaml:"agent_id"`
	UserID                 string                   `yaml:"user_id"`
	ToolsDir               string                   `yaml:"tools_dir"`
	PoliciesDir            string                   `yaml:"policies_dir"`
	GatewayAccount         string                   `yaml:"gateway_account"`
	Accounts               map[string]AccountConfig `yaml:"accounts"`
	DefaultAccount         string                   `yaml:"default_account"`
	DefaultRegion          string                   `yaml:"default_region"`
	ApprovalTTLSeconds     int                      `yaml:"approval_ttl_seconds"`
	ApprovalPollIntervalMS int                      `yaml:"approval_poll_interval_ms"`
	AWS                    AWSConfig                `yaml:"aws"`

	// Listen, Agents and SessionIdleTimeout apply to `serve --http` only.
	Listen             *ListenConfig `yaml:"listen"`
	Agents             []AgentConfig `yaml:"agents"`
	SessionIdleTimeout time.Duration `yaml:"session_idle_timeout"`
}

type ListenConfig struct {
	Addr string `yaml:"addr"`
}

// AgentConfig is one agent that may connect over HTTP. The config holds only
// the SHA-256 of its bearer token, never the token.
type AgentConfig struct {
	ID          string `yaml:"id"`
	UserID      string `yaml:"user_id"`
	TokenSHA256 string `yaml:"token_sha256"`
}

type AWSConfig struct {
	ReadonlyRoleARN string `yaml:"readonly_role_arn"`
	MutateRoleARN   string `yaml:"mutate_role_arn"`
	STSRegion       string `yaml:"sts_region"`
	ExternalID      string `yaml:"external_id"`
}

type AccountConfig struct {
	Env string `yaml:"env"`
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
		DataDir:                ".agentgate",
		LogLevel:               "info",
		AgentID:                "codex",
		UserID:                 "local-user",
		ToolsDir:               "tools",
		PoliciesDir:            "policies",
		ApprovalTTLSeconds:     900,
		ApprovalPollIntervalMS: 1000,
		SessionIdleTimeout:     30 * time.Minute,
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
	if strings.TrimSpace(c.PoliciesDir) == "" {
		return errors.New("validate config: policies_dir is required")
	}
	if c.GatewayAccount != "" && !accountIDPattern.MatchString(c.GatewayAccount) {
		return fmt.Errorf("validate config: gateway_account %q is not a 12-digit account ID", c.GatewayAccount)
	}
	if c.DefaultAccount != "" && !accountIDPattern.MatchString(c.DefaultAccount) {
		return fmt.Errorf("validate config: default_account %q is not a 12-digit account ID", c.DefaultAccount)
	}
	for account, entry := range c.Accounts {
		if !accountIDPattern.MatchString(account) {
			return fmt.Errorf("validate config: accounts key %q is not a 12-digit account ID", account)
		}
		switch entry.Env {
		case "dev", "staging", "prod":
		default:
			return fmt.Errorf("validate config: accounts[%s].env %q must be dev, staging, or prod", account, entry.Env)
		}
	}
	if c.AWS.ReadonlyRoleARN != "" && !roleARNPattern.MatchString(c.AWS.ReadonlyRoleARN) {
		return fmt.Errorf("validate config: aws.readonly_role_arn %q is not an IAM role ARN", c.AWS.ReadonlyRoleARN)
	}
	if c.AWS.MutateRoleARN != "" && !roleARNPattern.MatchString(c.AWS.MutateRoleARN) {
		return fmt.Errorf("validate config: aws.mutate_role_arn %q is not an IAM role ARN", c.AWS.MutateRoleARN)
	}
	if c.ApprovalTTLSeconds <= 0 {
		return fmt.Errorf("validate config: approval_ttl_seconds must be positive")
	}
	if c.ApprovalPollIntervalMS <= 0 {
		return fmt.Errorf("validate config: approval_poll_interval_ms must be positive")
	}
	if err := c.validateHTTP(); err != nil {
		return err
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
		return nil
	default:
		return fmt.Errorf("validate config: unsupported log_level %q", c.LogLevel)
	}
}

func (c Config) validateHTTP() error {
	if c.Listen != nil {
		if _, _, err := net.SplitHostPort(c.Listen.Addr); err != nil {
			return fmt.Errorf("validate config: listen.addr %q must be host:port: %w", c.Listen.Addr, err)
		}
	}
	if c.SessionIdleTimeout < 0 {
		return errors.New("validate config: session_idle_timeout must not be negative")
	}
	ids := make(map[string]struct{}, len(c.Agents))
	tokens := make(map[string]struct{}, len(c.Agents))
	for i, agent := range c.Agents {
		if strings.TrimSpace(agent.ID) == "" {
			return fmt.Errorf("validate config: agents[%d].id is required", i)
		}
		if strings.TrimSpace(agent.UserID) == "" {
			return fmt.Errorf("validate config: agents[%d].user_id is required", i)
		}
		// The value is not echoed: someone may have pasted the token itself.
		if !tokenSHA256Pattern.MatchString(agent.TokenSHA256) {
			return fmt.Errorf("validate config: agents[%d].token_sha256 must be 64 lowercase hex characters", i)
		}
		if _, ok := ids[agent.ID]; ok {
			return fmt.Errorf("validate config: agents[%d].id %q is used twice", i, agent.ID)
		}
		if _, ok := tokens[agent.TokenSHA256]; ok {
			return fmt.Errorf("validate config: agents[%d] has the same token as another agent", i)
		}
		ids[agent.ID] = struct{}{}
		tokens[agent.TokenSHA256] = struct{}{}
	}
	return nil
}

// EnvForAccount maps a target account to its environment tag; unmapped
// accounts are "unknown", which baseline policy treats as prod-equivalent.
func (c Config) EnvForAccount(account string) string {
	if entry, ok := c.Accounts[account]; ok {
		return entry.Env
	}
	return "unknown"
}
