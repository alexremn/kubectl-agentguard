package cmd

import (
	"errors"

	"github.com/spf13/cobra"
	"k8s.io/cli-runtime/pkg/genericclioptions"
	"k8s.io/cli-runtime/pkg/genericiooptions"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
	"github.com/alexremn/kubectl-agentguard/pkg/render"
)

// pathFlags are what paths and who-can have in common.
type pathFlags struct {
	input          *inputOptions
	streams        genericiooptions.IOStreams
	iamDir, output string
}

func (p *pathFlags) add(cmd *cobra.Command) {
	p.input.addFlags(cmd)
	addOutputFlag(cmd, &p.output, "table", "json", "yaml")
}

func (p *pathFlags) run(cmd *cobra.Command, opts audit.PathOptions, warnings ...string) error {
	// Every namespace: a way may lead through any of them.
	snap, err := p.input.load(cmd.Context(), p.streams.In, *p.input.configFlags.Namespace, kube.LiveOptions{PodSecurity: true})
	if err != nil {
		return err
	}
	iam, err := loadIAM(cmd, p.iamDir)
	if err != nil {
		return err
	}
	report, err := audit.Paths(snap, iam, opts)
	if err != nil {
		return err
	}
	report.Warnings = append(report.Warnings, warnings...)
	switch p.output {
	case "json":
		return render.PathsJSON(p.streams.Out, cmd.Name(), report)
	case "yaml":
		return render.PathsYAML(p.streams.Out, cmd.Name(), report)
	default:
		printWarnings(p.streams.ErrOut, report.Warnings)
		return render.PathsTable(p.streams.Out, report)
	}
}

func newPathsCmd(cf *genericclioptions.ConfigFlags, streams genericiooptions.IOStreams) *cobra.Command {
	p := &pathFlags{input: &inputOptions{configFlags: cf}, streams: streams}
	var goal string
	cmd := &cobra.Command{
		Use:   "paths [<namespace/serviceaccount>] [--to <goal>]",
		Short: "Show how an identity gets to more power, over any number of steps",
		Long: "Show how an identity gets to more power, over any number of steps: through pods and their nodes, tokens,\n" +
			"impersonation and RBAC, and with --iam-dir on through IAM roles to AWS. With a subject it shows what that one reaches, with --to\n" +
			"who reaches a goal: cluster-admin, secrets, aws-admin (needs --iam-dir), or a subject. It informs: paths do not\n" +
			"change the exit code.",
		Example: "  kubectl agentguard paths agents/ai-agent\n" +
			"  kubectl agentguard paths --to cluster-admin\n" +
			"  kubectl agentguard paths agents/ai-agent --to aws-admin -f manifests/ --iam-dir terraform/",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts := audit.PathOptions{Goal: goal}
			if len(args) == 0 && goal == "" {
				return errors.New("name a subject, a goal with --to, or both")
			}
			if len(args) == 1 {
				subject, err := audit.ParseSubject(args[0])
				if err != nil {
					return err
				}
				opts.From = &subject
			}
			return p.run(cmd, opts)
		},
	}
	p.add(cmd)
	addIAMDirFlag(cmd, &p.iamDir)
	cmd.Flags().StringVar(&goal, "to", "", "Where the paths end: cluster-admin, secrets, aws-admin, or a subject (default: every goal)")
	return cmd
}

func newWhoCanCmd(cf *genericclioptions.ConfigFlags, streams genericiooptions.IOStreams) *cobra.Command {
	p := &pathFlags{input: &inputOptions{configFlags: cf}, streams: streams}
	var subresource string
	cmd := &cobra.Command{
		Use:   "who-can <verb> <type[.group][/name]>",
		Short: "Show who has a permission, and who can get to it",
		Long: "Show who has a permission, and who can get to it over other identities. -n limits the question to one\n" +
			"namespace. It informs: the answer does not change the exit code.",
		Example: "  kubectl agentguard who-can get secrets -n payments\n" +
			"  kubectl agentguard who-can delete persistentvolumeclaims/orders-db -n shop\n" +
			"  kubectl agentguard who-can create pods --subresource exec -f manifests/ -o json",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			access, warning, err := audit.ParseAccess(args[0], args[1], subresource, *cf.Namespace)
			if err != nil {
				return err
			}
			if warning != "" {
				return p.run(cmd, audit.PathOptions{Access: access}, warning)
			}
			return p.run(cmd, audit.PathOptions{Access: access})
		},
	}
	p.add(cmd)
	cmd.Flags().StringVar(&subresource, "subresource", "", "Subresource to ask about, such as exec or token")
	return cmd
}
