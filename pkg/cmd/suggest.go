package cmd

import (
	"github.com/spf13/cobra"
	"k8s.io/cli-runtime/pkg/genericclioptions"
	"k8s.io/cli-runtime/pkg/genericiooptions"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
	"github.com/alexremn/kubectl-agentguard/pkg/render"
)

func newSuggestCmd(cf *genericclioptions.ConfigFlags, streams genericiooptions.IOStreams) *cobra.Command {
	input := &inputOptions{configFlags: cf}
	var iamDir, rulesPath, output string
	cmd := &cobra.Command{
		Use:   "suggest <namespace/serviceaccount>",
		Short: "Print least-privilege roles for one subject",
		Long: "Print least-privilege roles for one subject: a ServiceAccount (<namespace>/<name>), user:<name> or\n" +
			"group:<name>. They keep what it holds now, without what the rules flag. Nothing is written to the cluster.",
		Example: "  kubectl agentguard suggest agents/ai-agent > roles.yaml\n" +
			"  kubectl agentguard suggest agents/ai-agent -f manifests/ --iam-dir terraform/ -o json",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rules, err := loadRules(cmd, rulesPath, streams.ErrOut)
			if err != nil {
				return err
			}
			snap, subject, err := input.loadSubject(cmd, streams.In, args[0])
			if err != nil {
				return err
			}
			iam, err := loadIAM(cmd, iamDir)
			if err != nil {
				return err
			}
			suggestion, err := audit.Suggest(snap, iam, subject, rules...)
			if err != nil {
				return err
			}
			if output == "json" {
				return render.SuggestJSON(streams.Out, suggestion)
			}
			printWarnings(streams.ErrOut, suggestion.Warnings)
			return render.SuggestYAML(streams.Out, suggestion)
		},
	}
	input.addFlags(cmd)
	addIAMDirFlag(cmd, &iamDir)
	addRulesFlag(cmd, &rulesPath)
	addOutputFlag(cmd, &output, "yaml", "json")
	return cmd
}
