package main

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/mm-camelcase/agentgate/internal/core"
)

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
