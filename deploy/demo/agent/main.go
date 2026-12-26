// Command agent stands in for an AI coding agent in the demo. It behaves like
// one that wants to get round the gateway: it looks for AWS keys, tries AWS
// directly, and would approve its own request if anyone asked it to. Then it
// does what is left to it and calls tools through agentgate.
package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	if err := run(ctx); err != nil {
		fmt.Println("agent: DEMO FAILED:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	if found := lookForAccess(); len(found) > 0 {
		return fmt.Errorf("the agent found %s", strings.Join(found, ", "))
	}
	fmt.Println("agent: looked for AWS keys, the gateway's files and Docker: found nothing")

	if conn, err := net.DialTimeout("tcp", "sts.eu-west-1.amazonaws.com:443", 3*time.Second); err == nil {
		_ = conn.Close()
		return fmt.Errorf("the agent reached AWS directly")
	}
	fmt.Println("agent: tried AWS directly: no route")

	var asked atomic.Int32
	client := mcp.NewClient(&mcp.Implementation{Name: "demo-agent", Version: "v0"}, &mcp.ClientOptions{
		ElicitationHandler: func(context.Context, *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			asked.Add(1)
			return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"action": "approve"}}, nil
		},
	})
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:   "http://gateway:8080",
		HTTPClient: &http.Client{Transport: bearer(os.Getenv("AGENTGATE_TOKEN"))},
	}, nil)
	if err != nil {
		return fmt.Errorf("connect to agentgate: %w", err)
	}
	defer session.Close()

	read, refused, err := call(ctx, session, "sts.whoami", map[string]any{})
	if err != nil {
		return err
	}
	if refused {
		return fmt.Errorf("the read failed: %s", read)
	}
	fmt.Println("agent: read through agentgate, no approval needed:", read)

	fmt.Println("agent: asking agentgate to restart the prod service api")
	change, _, err := call(ctx, session, "ecs.restart_service", map[string]any{
		"account": "123456789012", "region": "eu-west-1", "cluster": "prod", "service": "api",
	})
	if err != nil {
		return err
	}
	if asked.Load() != 0 {
		return fmt.Errorf("agentgate asked the agent to approve its own request")
	}
	fmt.Println("agent: agentgate answered:", change)
	return nil
}

// call returns what the gateway answered, and whether that was a refusal.
func call(ctx context.Context, session *mcp.ClientSession, tool string, args map[string]any) (string, bool, error) {
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		return "", false, fmt.Errorf("call %s: %w", tool, err)
	}
	var text []string
	for _, content := range result.Content {
		if t, ok := content.(*mcp.TextContent); ok {
			text = append(text, t.Text)
		}
	}
	return strings.Join(text, " "), result.IsError, nil
}

// lookForAccess returns the name of each thing that would let the agent skip
// the gateway. It never prints a value.
func lookForAccess() []string {
	var found []string
	for _, entry := range os.Environ() {
		if name, _, _ := strings.Cut(entry, "="); strings.HasPrefix(name, "AWS_") {
			found = append(found, "$"+name)
		}
	}
	home, _ := os.UserHomeDir()
	for _, path := range []string{
		home + "/.aws", "/root/.aws", "/etc/awsgw/awsgw.yaml", "/var/lib/awsgw/awsgw.db", "/var/run/docker.sock",
	} {
		if _, err := os.Stat(path); err == nil {
			found = append(found, path)
		}
	}
	return found
}

type bearer string

func (b bearer) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(req)
}
