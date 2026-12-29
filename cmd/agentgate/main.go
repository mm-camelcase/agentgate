package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"

	"github.com/spf13/cobra"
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
	cmd.AddCommand(serveCommand(), toolsCommand(), approvalsCommand(), auditCommand(), policyCommand(), versionCommand())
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
