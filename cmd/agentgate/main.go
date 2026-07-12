package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/open-policy-agent/opa/v1/tester"
	"github.com/spf13/cobra"

	"github.com/mm-camelcase/agentgate/internal/audit"
	"github.com/mm-camelcase/agentgate/internal/broker"
	"github.com/mm-camelcase/agentgate/internal/catalog"
	"github.com/mm-camelcase/agentgate/internal/config"
	"github.com/mm-camelcase/agentgate/internal/core"
	gatewayexec "github.com/mm-camelcase/agentgate/internal/exec"
	gatewaymcp "github.com/mm-camelcase/agentgate/internal/mcp"
	"github.com/mm-camelcase/agentgate/internal/policy"
	"github.com/mm-camelcase/agentgate/internal/store/sqlite"
)

var (
	version    = "dev"
	configPath string
)

type exitError struct {
	code int
}

func (e exitError) Error() string {
	return ""
}

func main() {
	cmd := rootCommand()
	if err := cmd.Execute(); err != nil {
		var ee exitError
		if errors.As(err, &ee) {
			os.Exit(ee.code)
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func rootCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:           "agentgate",
		Aliases:       []string{"awsgw"},
		Short:         "AI cloud governance gateway",
		SilenceErrors: true,
		SilenceUsage:  true,
	}
	cmd.PersistentFlags().StringVar(&configPath, "config", "awsgw.yaml", "path to awsgw.yaml")
	cmd.AddCommand(serveCommand(), auditCommand(), policyCommand(), versionCommand())
	return cmd
}

func serveCommand() *cobra.Command {
	var stdio bool
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "start the gateway server",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			rt, err := openRuntime(ctx)
			if err != nil {
				return err
			}
			defer rt.store.Close()

			rt.logger.Info("gateway starting")
			if _, err := rt.auditor.Record(ctx, systemEvent("SYSTEM_START", map[string]any{
				"version": version,
				"pid":     os.Getpid(),
			})); err != nil {
				return err
			}

			waitCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
			defer stop()

			if stdio {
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
				server, err := gatewaymcp.NewServer(rt.cfg, cat, engine, gatewayBroker, executor, rt.auditor, core.RealClock{})
				if err != nil {
					return err
				}
				if err := server.Run(waitCtx, &sdkmcp.StdioTransport{}); err != nil && !errors.Is(err, context.Canceled) {
					return err
				}
			} else {
				<-waitCtx.Done()
			}

			stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := rt.auditor.Record(stopCtx, systemEvent("SYSTEM_STOP", map[string]any{
				"version": version,
				"pid":     os.Getpid(),
			})); err != nil {
				return err
			}
			rt.logger.Info("gateway stopped")
			return nil
		},
	}
	cmd.Flags().BoolVar(&stdio, "stdio", false, "serve MCP over stdio")
	return cmd
}

func auditCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "query and verify the audit log",
	}
	cmd.AddCommand(auditListCommand(), auditVerifyCommand())
	return cmd
}

func auditListCommand() *cobra.Command {
	var eventType string
	var correlationID string
	var sinceRaw string
	var limit int
	var jsonOutput bool

	cmd := &cobra.Command{
		Use:   "list",
		Short: "list audit events",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			rt, err := openRuntime(ctx)
			if err != nil {
				return err
			}
			defer rt.store.Close()

			var since time.Time
			if sinceRaw != "" {
				since, err = time.Parse(time.RFC3339, sinceRaw)
				if err != nil {
					return fmt.Errorf("parse --since: %w", err)
				}
			}
			events, err := rt.store.QueryAudit(ctx, core.AuditQuery{
				EventType:     eventType,
				CorrelationID: correlationID,
				Since:         since,
				Limit:         limit,
			})
			if err != nil {
				return err
			}

			if jsonOutput {
				encoder := json.NewEncoder(cmd.OutOrStdout())
				encoder.SetIndent("", "  ")
				return encoder.Encode(events)
			}
			for _, event := range events {
				fmt.Fprintf(cmd.OutOrStdout(), "%d\t%s\t%s\t%s\t%s\n",
					event.Seq,
					event.OccurredAt.UTC().Format(time.RFC3339Nano),
					event.EventType,
					event.ActorID,
					event.CorrelationID,
				)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&eventType, "type", "", "filter by event type")
	cmd.Flags().StringVar(&correlationID, "correlation", "", "filter by correlation ID")
	cmd.Flags().StringVar(&sinceRaw, "since", "", "filter by occurred_at lower bound, RFC3339")
	cmd.Flags().IntVar(&limit, "limit", 0, "maximum events to return")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "print full events as JSON")
	return cmd
}

func auditVerifyCommand() *cobra.Command {
	var fromSeq int64

	cmd := &cobra.Command{
		Use:   "verify",
		Short: "verify the audit hash chain",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			rt, err := openRuntime(ctx)
			if err != nil {
				return err
			}
			defer rt.store.Close()

			result, err := rt.store.Verify(ctx, fromSeq)
			if err != nil {
				return err
			}
			if !result.OK {
				fmt.Fprintf(cmd.OutOrStdout(), "chain BROKEN at seq %d: %s\n", result.BrokenSeq, result.Reason)
				return exitError{code: 2}
			}
			fmt.Fprintf(cmd.OutOrStdout(), "chain OK: %d events, head %s\n", result.Count, result.Head)
			return nil
		},
	}
	cmd.Flags().Int64Var(&fromSeq, "from-seq", 1, "first sequence number to verify")
	return cmd
}

func versionCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "print version",
		Run: func(cmd *cobra.Command, _ []string) {
			fmt.Fprintln(cmd.OutOrStdout(), version)
		},
	}
}

type runtimeEnv struct {
	cfg     config.Config
	store   *sqlite.Store
	auditor *audit.Auditor
	logger  *slog.Logger
}

func openRuntime(ctx context.Context) (*runtimeEnv, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, err
	}

	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: parseLogLevel(cfg.LogLevel)}))
	store, err := sqlite.Open(ctx, filepath.Join(cfg.DataDir, "awsgw.db"))
	if err != nil {
		return nil, err
	}

	return &runtimeEnv{
		cfg:     cfg,
		store:   store,
		auditor: audit.NewAuditor(store, core.RealClock{}),
		logger:  logger,
	}, nil
}

func loadCatalog(ctx context.Context, rt *runtimeEnv) (*catalog.Catalog, error) {
	cat, err := catalog.New()
	if err != nil {
		return nil, err
	}
	if err := cat.Load(rt.cfg.ToolsDir); err != nil {
		return nil, err
	}
	if _, err := rt.auditor.Record(ctx, core.AuditEvent{
		EventType: "CATALOG_LOADED",
		ActorKind: core.ActorKindSystem,
		ActorID:   "awsgw",
		Subject:   map[string]any{},
		Payload: map[string]any{
			"tool_count":     len(cat.Tools()),
			"catalog_digest": cat.Digest(),
		},
	}); err != nil {
		return nil, err
	}
	return cat, nil
}

func loadPolicy(ctx context.Context, rt *runtimeEnv) (*policy.Engine, error) {
	engine, err := policy.New(rt.cfg.PoliciesDir, policy.Data{GatewayAccount: rt.cfg.GatewayAccount})
	if err != nil {
		return nil, err
	}
	if _, err := rt.auditor.Record(ctx, core.AuditEvent{
		EventType: "POLICY_LOADED",
		ActorKind: core.ActorKindSystem,
		ActorID:   "awsgw",
		Subject:   map[string]any{},
		Payload: map[string]any{
			"policy_bundle_hash": engine.BundleHash(),
			"policies_dir":       rt.cfg.PoliciesDir,
		},
	}); err != nil {
		return nil, err
	}
	return engine, nil
}

// buildExecution wires the real STS broker and AWS executor for serve. The
// gateway's own AWS identity comes from the default credential chain (env,
// profile, or instance role) — agents never see any of it.
func buildExecution(ctx context.Context, rt *runtimeEnv, cat core.Catalog) (core.Broker, core.Executor, error) {
	if rt.cfg.AWS.ReadonlyRoleARN == "" {
		return nil, nil, errors.New("serve: aws.readonly_role_arn is required")
	}
	if rt.cfg.AWS.STSRegion == "" {
		return nil, nil, errors.New("serve: aws.sts_region is required")
	}

	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(rt.cfg.AWS.STSRegion))
	if err != nil {
		return nil, nil, fmt.Errorf("serve: load AWS config: %w", err)
	}
	stsClient := sts.NewFromConfig(awsCfg)

	gatewayBroker, err := broker.New(stsClient, cat, rt.auditor, rt.cfg.AWS.ReadonlyRoleARN, rt.cfg.AWS.ExternalID)
	if err != nil {
		return nil, nil, err
	}
	executor := gatewayexec.New(gatewayexec.SDKClients(), rt.cfg.AWS.STSRegion, core.RealClock{})
	return gatewayBroker, executor, nil
}

func policyCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "policy",
		Short: "work with the policy bundle",
	}
	cmd.AddCommand(policyTestCommand())
	return cmd
}

func policyTestCommand() *cobra.Command {
	var dir string
	var verbose bool

	cmd := &cobra.Command{
		Use:   "test",
		Short: "run the policy bundle's Rego tests",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if dir == "" {
				cfg, err := config.Load(configPath)
				if err != nil {
					return err
				}
				dir = cfg.PoliciesDir
			}

			modules, store, err := tester.Load([]string{dir}, nil)
			if err != nil {
				fmt.Fprintf(cmd.ErrOrStderr(), "load policy tests: %v\n", err)
				return exitError{code: 2}
			}
			txn, err := store.NewTransaction(ctx)
			if err != nil {
				fmt.Fprintf(cmd.ErrOrStderr(), "open policy test transaction: %v\n", err)
				return exitError{code: 2}
			}
			defer store.Abort(ctx, txn)

			runner := tester.NewRunner().SetStore(store).SetModules(modules)
			results, err := runner.RunTests(ctx, txn)
			if err != nil {
				fmt.Fprintf(cmd.ErrOrStderr(), "run policy tests: %v\n", err)
				return exitError{code: 2}
			}

			failed := false
			ran := 0
			for result := range results {
				ran++
				status := "PASS"
				if !result.Pass() {
					status = "FAIL"
					failed = true
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%s %s.%s\n", status, result.Package, result.Name)
				if verbose && result.Error != nil {
					fmt.Fprintf(cmd.OutOrStdout(), "  error: %v\n", result.Error)
				}
			}
			if ran == 0 {
				fmt.Fprintln(cmd.ErrOrStderr(), "no policy tests found")
				return exitError{code: 2}
			}
			if failed {
				return exitError{code: 1}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&dir, "dir", "", "policies directory (default: policies_dir from config)")
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "print test error details")
	return cmd
}

func parseLogLevel(level string) slog.Leveler {
	switch strings.ToLower(level) {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func systemEvent(eventType string, payload map[string]any) core.AuditEvent {
	return core.AuditEvent{
		EventType:  eventType,
		ActorKind:  core.ActorKindSystem,
		ActorID:    "awsgw",
		Subject:    map[string]any{},
		Payload:    payload,
		SessionID:  "",
		Seq:        0,
		PrevHash:   "",
		EventHash:  "",
		OccurredAt: time.Time{},
	}
}

func parsePositiveInt(value string) (int, error) {
	n, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("parse positive int: %w", err)
	}
	if n < 1 {
		return 0, fmt.Errorf("parse positive int: %d is less than 1", n)
	}
	return n, nil
}
