package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/spf13/cobra"

	"github.com/mm-camelcase/agentgate/internal/core"
	gatewaymcp "github.com/mm-camelcase/agentgate/internal/mcp"
)

func serveCommand() *cobra.Command {
	var stdio, overHTTP bool
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "start the gateway server",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			rt, err := openRuntime(ctx)
			if err != nil {
				return err
			}
			defer rt.store.Close()
			if overHTTP && (rt.cfg.Listen == nil || len(rt.cfg.Agents) == 0) {
				return errors.New("serve: --http needs listen.addr and at least one entry under agents in the config")
			}

			rt.logger.Info("gateway starting")
			if _, err := rt.auditor.Record(ctx, systemEvent("SYSTEM_START", map[string]any{
				"version": version,
				"pid":     os.Getpid(),
			})); err != nil {
				return err
			}

			waitCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
			defer stop()

			if stdio || overHTTP {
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
				if overHTTP {
					server, err := gatewaymcp.NewHTTPServer(rt.cfg, cat, engine, gatewayBroker, executor, approvals, rt.auditor, core.RealClock{})
					if err != nil {
						return err
					}
					if err := serveHTTP(waitCtx, rt.logger, rt.cfg.Listen.Addr, server); err != nil {
						return err
					}
					return stopGateway(rt)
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

			return stopGateway(rt)
		},
	}
	cmd.Flags().BoolVar(&stdio, "stdio", false, "serve MCP over stdio")
	cmd.Flags().BoolVar(&overHTTP, "http", false, "serve MCP over HTTP at listen.addr, to the agents listed in the config")
	cmd.MarkFlagsMutuallyExclusive("stdio", "http")
	return cmd
}

func stopGateway(rt *runtimeEnv) error {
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
}

// serveHTTP runs until ctx is done, then ends the MCP sessions before the
// listener: a client's open event stream would otherwise hold Shutdown up.
func serveHTTP(ctx context.Context, logger *slog.Logger, addr string, handler *gatewaymcp.HTTPServer) error {
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	logger.Info("mcp http server listening", "addr", listener.Addr().String())

	server := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()

	select {
	case err := <-served:
		return fmt.Errorf("serve: %w", err)
	case <-ctx.Done():
	}
	stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := handler.Close(stopCtx); err != nil {
		logger.Warn("some sessions were still busy at shutdown", "error", err.Error())
	}
	if err := server.Shutdown(stopCtx); err != nil {
		_ = server.Close()
	}
	return nil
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
