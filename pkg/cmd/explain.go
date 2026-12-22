package cmd

import (
	"github.com/spf13/cobra"
	"k8s.io/cli-runtime/pkg/genericclioptions"
	"k8s.io/cli-runtime/pkg/genericiooptions"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
	"github.com/alexremn/kubectl-agentguard/pkg/render"
)

func newExplainCmd(cf *genericclioptions.ConfigFlags, g *globalOptions, streams genericiooptions.IOStreams) *cobra.Command {
	input := &inputOptions{configFlags: cf}
	var iamDir, rulesPath, output string
	cmd := &cobra.Command{
		Use:   "explain <namespace/serviceaccount>",
		Short: "Show the effective permissions, escalation paths and blast radius of one subject",
		Long: "Show the effective permissions, escalation paths and blast radius of one subject: a ServiceAccount\n" +
			"(<namespace>/<name>), user:<name> or group:<name>. It informs: findings do not change the exit code.",
		Example: "  kubectl agentguard explain agents/ai-agent\n" +
			"  kubectl agentguard explain agents/ai-agent -f manifests/ --iam-dir terraform/ -o json",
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
			explanation, err := audit.Explain(snap, iam, subject, rules...)
			if err != nil {
				return err
			}
			switch output {
			case "json":
				return render.ExplainJSON(streams.Out, explanation)
			case "yaml":
				return render.ExplainYAML(streams.Out, explanation)
			default:
				printWarnings(streams.ErrOut, explanation.Warnings)
				return render.ExplainTable(streams.Out, explanation, render.UseColor(g.noColor, streams.Out))
			}
		},
	}
	input.addFlags(cmd)
	addIAMDirFlag(cmd, &iamDir)
	addRulesFlag(cmd, &rulesPath)
	addOutputFlag(cmd, &output, "table", "json", "yaml")
	return cmd
}
