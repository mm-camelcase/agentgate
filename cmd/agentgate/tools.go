package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mm-camelcase/agentgate/internal/catalog"
	"github.com/mm-camelcase/agentgate/internal/core"
	"github.com/mm-camelcase/agentgate/internal/invoke"
)

func toolsCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tools",
		Short: "list and invoke catalogued cloud tools",
	}
	cmd.AddCommand(toolsListCommand(), toolsShowCommand(), toolsCallCommand())
	return cmd
}

func toolsListCommand() *cobra.Command {
	var jsonOutput bool

	cmd := &cobra.Command{
		Use:   "list",
		Short: "list policy-visible tools",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			rt, err := openRuntime(ctx)
			if err != nil {
				return err
			}
			defer rt.store.Close()

			invoker, sessionID, err := openToolsDiscovery(ctx, rt)
			if err != nil {
				return err
			}
			defer invoker.CloseSession(context.Background(), sessionID, "cli")

			tools, err := invoker.ListTools(ctx, sessionID, "cli")
			if err != nil {
				return err
			}
			sortTools(tools)
			if jsonOutput {
				encoder := json.NewEncoder(cmd.OutOrStdout())
				encoder.SetIndent("", "  ")
				return encoder.Encode(tools)
			}
			for _, tool := range tools {
				fmt.Fprintf(cmd.OutOrStdout(), "%s\tv%d\t%s\t%s\n", tool.Tool, tool.Version, tool.RiskClass, tool.Title)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "print tools as JSON")
	return cmd
}

func toolsShowCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "show <tool>",
		Short: "show one policy-visible tool definition",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			rt, err := openRuntime(ctx)
			if err != nil {
				return err
			}
			defer rt.store.Close()

			invoker, sessionID, err := openToolsDiscovery(ctx, rt)
			if err != nil {
				return err
			}
			defer invoker.CloseSession(context.Background(), sessionID, "cli")

			tools, err := invoker.ListTools(ctx, sessionID, "cli")
			if err != nil {
				return err
			}
			tool, ok := highestTool(tools, args[0])
			if !ok {
				return fmt.Errorf("tool %q not found", args[0])
			}
			encoder := json.NewEncoder(cmd.OutOrStdout())
			encoder.SetIndent("", "  ")
			return encoder.Encode(tool)
		},
	}
}

func toolsCallCommand() *cobra.Command {
	var jsonArgs string
	var argsFile string

	cmd := &cobra.Command{
		Use:   "call <tool>",
		Short: "invoke a catalogued tool through the gateway pipeline",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rawArgs, err := readToolArgs(jsonArgs, argsFile)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			rt, err := openRuntime(ctx)
			if err != nil {
				return err
			}
			defer rt.store.Close()

			cat, err := loadCatalog(ctx, rt)
			if err != nil {
				return err
			}
			engine, err := loadPolicy(ctx, rt)
			if err != nil {
				return err
			}
			gatewayBroker, executor, err := buildExecution(ctx, rt, cat)
			if err != nil {
				return err
			}
			coord, err := approvalCoordinator(rt, nil)
			if err != nil {
				return err
			}
			invoker, err := invoke.New(invoke.Options{
				Config:    rt.cfg,
				Catalog:   cat,
				Policy:    engine,
				Broker:    gatewayBroker,
				Executor:  executor,
				Approvals: coord,
				Auditor:   rt.auditor,
				Clock:     core.RealClock{},
			})
			if err != nil {
				return err
			}
			sessionID, err := invoker.NewSessionID()
			if err != nil {
				return err
			}
			if err := invoker.OpenSession(ctx, sessionID, "cli"); err != nil {
				return err
			}
			defer invoker.CloseSession(context.Background(), sessionID, "cli")

			result, err := invoker.Invoke(ctx, invoke.InvokeRequest{
				SessionID: sessionID,
				Platform:  "cli",
				ToolName:  args[0],
				Args:      rawArgs,
			})
			if err != nil {
				return err
			}
			if result.IsError {
				return fmt.Errorf("%s", result.ErrorMessage)
			}
			fmt.Fprintln(cmd.OutOrStdout(), string(result.Output))
			return nil
		},
	}
	cmd.Flags().StringVar(&jsonArgs, "json", "", "tool arguments as a JSON object")
	cmd.Flags().StringVar(&argsFile, "file", "", "path to a JSON file containing tool arguments")
	return cmd
}

func openToolsDiscovery(ctx context.Context, rt *runtimeEnv) (*invoke.Service, string, error) {
	cat, invoker, sessionID, err := openToolsShow(ctx, rt)
	if err != nil {
		return nil, "", err
	}
	_ = cat
	return invoker, sessionID, nil
}

func openToolsShow(ctx context.Context, rt *runtimeEnv) (*catalog.Catalog, *invoke.Service, string, error) {
	cat, err := loadCatalog(ctx, rt)
	if err != nil {
		return nil, nil, "", err
	}
	engine, err := loadPolicy(ctx, rt)
	if err != nil {
		return nil, nil, "", err
	}
	invoker, err := invoke.New(invoke.Options{
		Config:  rt.cfg,
		Catalog: cat,
		Policy:  engine,
		Auditor: rt.auditor,
		Clock:   core.RealClock{},
	})
	if err != nil {
		return nil, nil, "", err
	}
	sessionID, err := invoker.NewSessionID()
	if err != nil {
		return nil, nil, "", err
	}
	if err := invoker.OpenSession(ctx, sessionID, "cli"); err != nil {
		return nil, nil, "", err
	}
	return cat, invoker, sessionID, nil
}

func readToolArgs(jsonArgs, argsFile string) (json.RawMessage, error) {
	if strings.TrimSpace(jsonArgs) != "" && strings.TrimSpace(argsFile) != "" {
		return nil, errors.New("use only one of --json or --file")
	}
	raw := []byte(`{}`)
	if strings.TrimSpace(jsonArgs) != "" {
		raw = []byte(jsonArgs)
	}
	if strings.TrimSpace(argsFile) != "" {
		data, err := os.ReadFile(argsFile)
		if err != nil {
			return nil, fmt.Errorf("read --file: %w", err)
		}
		raw = data
	}
	if !json.Valid(raw) {
		return nil, errors.New("tool arguments must be valid JSON")
	}
	return json.RawMessage(raw), nil
}

func highestTool(tools []core.ToolDef, name string) (core.ToolDef, bool) {
	var best core.ToolDef
	found := false
	for _, tool := range tools {
		if tool.Tool != name {
			continue
		}
		if !found || tool.Version > best.Version {
			best = tool
			found = true
		}
	}
	return best, found
}

func sortTools(tools []core.ToolDef) {
	sort.Slice(tools, func(i, j int) bool {
		if tools[i].Tool == tools[j].Tool {
			return tools[i].Version < tools[j].Version
		}
		return tools[i].Tool < tools[j].Tool
	})
}
