package main

import (
	"fmt"

	"github.com/open-policy-agent/opa/v1/tester"
	"github.com/spf13/cobra"

	"github.com/mm-camelcase/agentgate/internal/config"
)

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
