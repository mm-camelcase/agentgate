package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	gatewayapproval "github.com/mm-camelcase/agentgate/internal/approval"
	"github.com/mm-camelcase/agentgate/internal/audit"
	"github.com/mm-camelcase/agentgate/internal/broker"
	"github.com/mm-camelcase/agentgate/internal/catalog"
	"github.com/mm-camelcase/agentgate/internal/config"
	"github.com/mm-camelcase/agentgate/internal/core"
	gatewayexec "github.com/mm-camelcase/agentgate/internal/exec"
	"github.com/mm-camelcase/agentgate/internal/policy"
	"github.com/mm-camelcase/agentgate/internal/store/sqlite"
)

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

func approvalCoordinator(rt *runtimeEnv, ticks <-chan time.Time) (*gatewayapproval.Coordinator, error) {
	return gatewayapproval.New(rt.store, core.RealClock{}, gatewayapproval.Options{
		UserID:       rt.cfg.UserID,
		TTL:          time.Duration(rt.cfg.ApprovalTTLSeconds) * time.Second,
		PollInterval: time.Duration(rt.cfg.ApprovalPollIntervalMS) * time.Millisecond,
		Ticks:        ticks,
	})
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
