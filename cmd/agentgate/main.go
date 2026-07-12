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

	gatewayapproval "github.com/mm-camelcase/agentgate/internal/approval"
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
	cmd.AddCommand(serveCommand(), approvalsCommand(), auditCommand(), policyCommand(), versionCommand())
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
				approvals, err := approvalCoordinator(rt, nil)
				if err != nil {
					return err
				}
				server, err := gatewaymcp.NewServerWithApprovals(rt.cfg, cat, engine, gatewayBroker, executor, approvals, rt.auditor, core.RealClock{})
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

func approvalsCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "approvals",
		Short: "list and resolve pending approvals",
	}
	cmd.AddCommand(approvalsListCommand(), approvalsShowCommand(), approvalsApproveCommand(), approvalsDenyCommand())
	return cmd
}

func approvalsListCommand() *cobra.Command {
	var jsonOutput bool

	cmd := &cobra.Command{
		Use:   "list",
		Short: "list pending approvals",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			rt, err := openRuntime(ctx)
			if err != nil {
				return err
			}
			defer rt.store.Close()
			coord, err := approvalCoordinator(rt, nil)
			if err != nil {
				return err
			}
			if err := settleExpiredApprovals(ctx, coord, rt.store); err != nil {
				return err
			}

			approvals, err := rt.store.ListApprovals(ctx, string(core.ApprovalStatusPending), 0)
			if err != nil {
				return err
			}
			summaries := make([]approvalSummary, 0, len(approvals))
			for _, approval := range approvals {
				summaries = append(summaries, summarizeApproval(approval))
			}
			if jsonOutput {
				encoder := json.NewEncoder(cmd.OutOrStdout())
				encoder.SetIndent("", "  ")
				return encoder.Encode(summaries)
			}
			for _, summary := range summaries {
				fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\t%s/%s\t%s\t%s\n",
					summary.ApprovalID,
					summary.Tool,
					summary.TargetEnv,
					summary.TargetAccount,
					summary.ArgsDigest,
					summary.ExpiresAt,
				)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "print pending approvals as JSON")
	return cmd
}

func approvalsShowCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "show <id>",
		Short: "show a frozen approval request",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			rt, err := openRuntime(ctx)
			if err != nil {
				return err
			}
			defer rt.store.Close()
			coord, err := approvalCoordinator(rt, nil)
			if err != nil {
				return err
			}
			approval, err := getApprovalSettlingExpiry(ctx, coord, rt.store, args[0])
			if err != nil {
				return approvalCLIError(err)
			}

			fmt.Fprintf(cmd.OutOrStdout(), "approval_id: %s\n", approval.ApprovalID)
			fmt.Fprintf(cmd.OutOrStdout(), "status: %s\n", approval.Status)
			fmt.Fprintf(cmd.OutOrStdout(), "tool: %s v%d\n", approval.Tool, approval.ToolVersion)
			fmt.Fprintf(cmd.OutOrStdout(), "target: %s/%s/%s\n", approval.Target.Env, approval.Target.Account, approval.Target.Region)
			fmt.Fprintf(cmd.OutOrStdout(), "args_digest: %s\n", approval.ArgsDigest)
			fmt.Fprintf(cmd.OutOrStdout(), "expires_at: %s\n", approval.ExpiresAt.UTC().Format(time.RFC3339Nano))
			fmt.Fprintln(cmd.OutOrStdout(), "args:")
			fmt.Fprintln(cmd.OutOrStdout(), string(approval.ArgsCanonical))
			return nil
		},
	}
}

func approvalsApproveCommand() *cobra.Command {
	var reason string

	cmd := &cobra.Command{
		Use:   "approve <id>",
		Short: "approve a pending invocation",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			rt, err := openRuntime(ctx)
			if err != nil {
				return err
			}
			defer rt.store.Close()
			coord, err := approvalCoordinator(rt, nil)
			if err != nil {
				return err
			}
			approval, err := coord.Resolve(ctx, args[0], core.ApprovalStatusApproved, reason, "")
			if err != nil {
				return approvalCLIError(err)
			}
			if approval.Status != core.ApprovalStatusApproved {
				return fmt.Errorf("approval %s is %s", approval.ApprovalID, approval.Status)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "approved %s\n", approval.ApprovalID)
			return nil
		},
	}
	cmd.Flags().StringVar(&reason, "reason", "", "approval reason")
	return cmd
}

func approvalsDenyCommand() *cobra.Command {
	var reason string

	cmd := &cobra.Command{
		Use:   "deny <id>",
		Short: "deny a pending invocation",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(reason) == "" {
				return errors.New("deny requires --reason")
			}
			ctx := cmd.Context()
			rt, err := openRuntime(ctx)
			if err != nil {
				return err
			}
			defer rt.store.Close()
			coord, err := approvalCoordinator(rt, nil)
			if err != nil {
				return err
			}
			approval, err := coord.Resolve(ctx, args[0], core.ApprovalStatusDenied, reason, "")
			if err != nil {
				return approvalCLIError(err)
			}
			if approval.Status != core.ApprovalStatusDenied {
				return fmt.Errorf("approval %s is %s", approval.ApprovalID, approval.Status)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "denied %s\n", approval.ApprovalID)
			return nil
		},
	}
	cmd.Flags().StringVar(&reason, "reason", "", "denial reason (required)")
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

type approvalSummary struct {
	ApprovalID    string `json:"approval_id"`
	Tool          string `json:"tool"`
	TargetEnv     string `json:"target_env"`
	TargetAccount string `json:"target_account"`
	TargetRegion  string `json:"target_region"`
	ArgsDigest    string `json:"args_digest"`
	ExpiresAt     string `json:"expires_at"`
}

func approvalCoordinator(rt *runtimeEnv, ticks <-chan time.Time) (*gatewayapproval.Coordinator, error) {
	return gatewayapproval.New(rt.store, core.RealClock{}, gatewayapproval.Options{
		UserID:       rt.cfg.UserID,
		TTL:          time.Duration(rt.cfg.ApprovalTTLSeconds) * time.Second,
		PollInterval: time.Duration(rt.cfg.ApprovalPollIntervalMS) * time.Millisecond,
		Ticks:        ticks,
	})
}

func summarizeApproval(approval core.Approval) approvalSummary {
	digest := approval.ArgsDigest
	if len(digest) > 12 {
		digest = digest[:12]
	}
	return approvalSummary{
		ApprovalID:    approval.ApprovalID,
		Tool:          approval.Tool,
		TargetEnv:     approval.Target.Env,
		TargetAccount: approval.Target.Account,
		TargetRegion:  approval.Target.Region,
		ArgsDigest:    digest,
		ExpiresAt:     approval.ExpiresAt.UTC().Format(time.RFC3339Nano),
	}
}

func settleExpiredApprovals(ctx context.Context, coord *gatewayapproval.Coordinator, store core.Store) error {
	approvals, err := store.ListApprovals(ctx, string(core.ApprovalStatusPending), 0)
	if err != nil {
		return err
	}
	now := (core.RealClock{}).Now()
	for _, approval := range approvals {
		if now.Before(approval.ExpiresAt) {
			continue
		}
		if _, err := coord.Expire(ctx, approval); err != nil {
			return err
		}
	}
	return nil
}

func getApprovalSettlingExpiry(ctx context.Context, coord *gatewayapproval.Coordinator, store core.Store, id string) (core.Approval, error) {
	approval, ok, err := store.GetApproval(ctx, id)
	if err != nil {
		return core.Approval{}, err
	}
	if !ok {
		return core.Approval{}, core.ErrApprovalNotFound
	}
	if approval.Status == core.ApprovalStatusPending && !(core.RealClock{}).Now().Before(approval.ExpiresAt) {
		return coord.Expire(ctx, approval)
	}
	return approval, nil
}

func approvalCLIError(err error) error {
	switch {
	case errors.Is(err, core.ErrApprovalNotFound):
		return fmt.Errorf("approval not found")
	case errors.Is(err, core.ErrApprovalConflict):
		return fmt.Errorf("approval is already resolved")
	default:
		return err
	}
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

	var gatewayBroker core.Broker
	if hasMutatingTools(cat.Tools()) {
		if rt.cfg.AWS.MutateRoleARN == "" {
			return nil, nil, errors.New("serve: aws.mutate_role_arn is required when mutating tools are enabled")
		}
		gatewayBroker, err = broker.NewWithRoles(stsClient, cat, rt.auditor, rt.cfg.AWS.ReadonlyRoleARN, rt.cfg.AWS.MutateRoleARN, rt.cfg.AWS.ExternalID)
	} else {
		gatewayBroker, err = broker.New(stsClient, cat, rt.auditor, rt.cfg.AWS.ReadonlyRoleARN, rt.cfg.AWS.ExternalID)
	}
	if err != nil {
		return nil, nil, err
	}
	executor := gatewayexec.New(gatewayexec.SDKClients(), rt.cfg.AWS.STSRegion, core.RealClock{})
	return gatewayBroker, executor, nil
}

func hasMutatingTools(tools []core.ToolDef) bool {
	for _, tool := range tools {
		if tool.RiskClass != core.RiskClassReadOnly {
			return true
		}
	}
	return false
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
