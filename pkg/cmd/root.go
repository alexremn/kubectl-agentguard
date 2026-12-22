package cmd

import (
	"github.com/spf13/cobra"
	"k8s.io/cli-runtime/pkg/genericclioptions"
	"k8s.io/cli-runtime/pkg/genericiooptions"

	"github.com/alexremn/kubectl-agentguard/internal/buildinfo"
)

// globalOptions are flags shared by all subcommands (bound to root persistent flags).
// The output format is not one of them: each command accepts a different set.
type globalOptions struct {
	noColor bool
}

// NewRootCmd builds the `kubectl agentguard` command tree. The returned command
// owns one shared *ConfigFlags and one *globalOptions exposed as persistent flags.
func NewRootCmd(streams genericiooptions.IOStreams) *cobra.Command {
	configFlags := genericclioptions.NewConfigFlags(true)
	g := &globalOptions{}

	root := &cobra.Command{
		Use:   "kubectl-agentguard",
		Short: "Audit the RBAC and EKS IAM blast radius of AI agents",
		Long: "kubectl-agentguard audits Kubernetes RBAC, ServiceAccounts and EKS IAM bindings for what a\n" +
			"prompt-injected or buggy agent could do with them. It only reads: from a cluster, or from local manifests.",
		Version:       buildinfo.Version,
		SilenceUsage:  true,
		SilenceErrors: true,
		// The error line is sanitized, and the line breaks of a suggestion would come out as question marks.
		DisableSuggestions: true,
	}
	// Route cobra's own output (version, help) through the injected streams so
	// every command honors the same IOStreams the subcommands write to.
	root.SetOut(streams.Out)
	root.SetErr(streams.ErrOut)
	pf := root.PersistentFlags()
	configFlags.AddFlags(pf)
	pf.BoolVar(&g.noColor, "no-color", false, "Disable colored table output")

	root.AddCommand(newVersionCmd())
	root.AddCommand(newAuditCmd(configFlags, g, streams))
	root.AddCommand(newExplainCmd(configFlags, g, streams))
	root.AddCommand(newSuggestCmd(configFlags, streams))
	root.AddCommand(newPathsCmd(configFlags, streams))
	root.AddCommand(newWhoCanCmd(configFlags, streams))
	// cobra auto-adds `completion` via ExecuteC(); do NOT add it here.
	return root
}
