package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestToolsListJSON(t *testing.T) {
	configPath := writeTestConfig(t)
	stdout, stderr, err := runRoot(t, "--config", configPath, "tools", "list", "--json")
	if err != nil {
		t.Fatalf("tools list error = %v, stderr = %s", err, stderr)
	}
	var tools []map[string]any
	if err := json.Unmarshal([]byte(stdout), &tools); err != nil {
		t.Fatalf("tools list JSON decode error = %v\n%s", err, stdout)
	}
	if len(tools) == 0 {
		t.Fatal("tools list returned no tools")
	}
	if !jsonToolNamed(tools, "sts.whoami") {
		t.Fatalf("tools list missing sts.whoami: %s", stdout)
	}
}

func TestToolsShow(t *testing.T) {
	configPath := writeTestConfig(t)
	stdout, stderr, err := runRoot(t, "--config", configPath, "tools", "show", "ec2.describe_instances")
	if err != nil {
		t.Fatalf("tools show error = %v, stderr = %s", err, stderr)
	}
	var tool map[string]any
	if err := json.Unmarshal([]byte(stdout), &tool); err != nil {
		t.Fatalf("tools show JSON decode error = %v\n%s", err, stdout)
	}
	if got := tool["tool"]; got != "ec2.describe_instances" {
		t.Fatalf("tool = %v, want ec2.describe_instances", got)
	}
	if _, ok := tool["input_schema"].(map[string]any); !ok {
		t.Fatalf("tool input_schema missing or wrong shape: %#v", tool["input_schema"])
	}
}

func TestReadToolArgs(t *testing.T) {
	raw, err := readToolArgs(`{"ok":true}`, "")
	if err != nil {
		t.Fatalf("readToolArgs() error = %v", err)
	}
	if string(raw) != `{"ok":true}` {
		t.Fatalf("raw = %s", raw)
	}

	if _, err := readToolArgs(`{`, ""); err == nil {
		t.Fatal("readToolArgs() with invalid JSON succeeded")
	}
	if _, err := readToolArgs(`{}`, "args.json"); err == nil || !strings.Contains(err.Error(), "only one") {
		t.Fatalf("readToolArgs() both sources error = %v", err)
	}
}

func TestServeRefusesHTTPMisuse(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no listen or agents in config", []string{"serve", "--http"}, "--http needs listen.addr"},
		{"address on the command line", []string{"serve", "--http", ":8787"}, "unknown command"},
		{"both transports", []string{"serve", "--http", "--stdio"}, "none of the others can be"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := runRoot(t, append([]string{"--config", writeTestConfig(t)}, tt.args...)...)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func runRoot(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	oldConfigPath := configPath
	t.Cleanup(func() { configPath = oldConfigPath })

	cmd := rootCommand()
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return stdout.String(), stderr.String(), err
}

func writeTestConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "awsgw.yaml")
	config := "data_dir: " + filepath.ToSlash(filepath.Join(dir, "data")) + "\n" +
		"log_level: error\n" +
		"agent_id: cli-test\n" +
		"user_id: mark-test\n" +
		"tools_dir: " + filepath.ToSlash(filepath.Join("..", "..", "tools")) + "\n" +
		"policies_dir: " + filepath.ToSlash(filepath.Join("..", "..", "policies")) + "\n" +
		"accounts:\n" +
		"  \"123456789012\":\n" +
		"    env: dev\n" +
		"default_region: eu-west-1\n"
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func jsonToolNamed(tools []map[string]any, name string) bool {
	for _, tool := range tools {
		if tool["tool"] == name {
			return true
		}
	}
	return false
}
