package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	gatewayapproval "github.com/mm-camelcase/agentgate/internal/approval"
	"github.com/mm-camelcase/agentgate/internal/core"
)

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

type approvalSummary struct {
	ApprovalID    string `json:"approval_id"`
	Tool          string `json:"tool"`
	TargetEnv     string `json:"target_env"`
	TargetAccount string `json:"target_account"`
	TargetRegion  string `json:"target_region"`
	ArgsDigest    string `json:"args_digest"`
	ExpiresAt     string `json:"expires_at"`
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
