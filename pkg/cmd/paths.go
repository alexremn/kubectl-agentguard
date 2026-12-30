package cmd

import (
	"errors"
	"fmt"
	"slices"

	"github.com/spf13/cobra"
	"k8s.io/cli-runtime/pkg/genericclioptions"
	"k8s.io/cli-runtime/pkg/genericiooptions"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
	"github.com/alexremn/kubectl-agentguard/pkg/eks"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
	"github.com/alexremn/kubectl-agentguard/pkg/render"
)

// pathFlags are what paths and who-can have in common.
type pathFlags struct {
	input          *inputOptions
	streams        genericiooptions.IOStreams
	iamDir, output string
	with           []string // manifests of a change; only paths has the flag
	eksCluster     string   // only paths has the flag
	veleroIn       string   // the namespace of Velero; only paths has the flag
}

func (p *pathFlags) add(cmd *cobra.Command) {
	p.input.addFlags(cmd)
	addOutputFlag(cmd, &p.output, "table", "json", "yaml")
}

const (
	withFlag       = "with"
	eksClusterFlag = "eks-cluster"
	veleroFlag     = "velero-namespace"
)

func (p *pathFlags) run(cmd *cobra.Command, opts audit.PathOptions, warnings ...string) error {
	if slices.Contains(p.input.filenames, "-") && slices.Contains(p.with, "-") {
		return errors.New(`stdin ("-") can be read only once: -f and --` + withFlag + " both name it")
	}
	p.input.readsVolumes = audit.IsAboutData(opts.Goal)
	// Every namespace: a way may lead through any of them.
	snap, err := p.input.load(cmd.Context(), p.streams.In, *p.input.configFlags.Namespace, kube.LiveOptions{PodSecurity: true, VeleroNamespace: p.veleroIn})
	if err != nil {
		return err
	}
	if !p.input.readsVolumes {
		snap.Volumes = nil // so that a change of volumes alone is an error, as it says nothing about the goal
	}
	iam, err := loadIAM(cmd, p.iamDir)
	if err != nil {
		return err
	}
	if iam != nil {
		if err := iam.SelectCluster(p.eksCluster); err != nil {
			return fmt.Errorf("%w (--%s names one)", err, eksClusterFlag)
		}
	} else if p.eksCluster != "" {
		return fmt.Errorf("--%s needs --%s", eksClusterFlag, iamDirFlag)
	}
	if len(p.with) > 0 {
		return p.compare(cmd.Name(), snap, iam, opts)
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

// compare prints which paths come and go when the manifests of --with are applied to before.
func (p *pathFlags) compare(command string, before *kube.Snapshot, iam *eks.Inventory, opts audit.PathOptions) error {
	namespace, err := p.input.currentNamespace() // as kubectl apply would take it
	if err != nil {
		return err
	}
	after, both, err := before.With(p.with, p.streams.In, namespace)
	if err != nil {
		return fmt.Errorf("--%s: %w", withFlag, err)
	}
	changes, err := audit.ComparePaths(before, after, both, iam, opts)
	if err != nil {
		return err
	}
	switch p.output {
	case "json":
		err = render.PathChangesJSON(p.streams.Out, command, changes)
	case "yaml":
		err = render.PathChangesYAML(p.streams.Out, command, changes)
	default:
		printWarnings(p.streams.ErrOut, changes.Warnings)
		err = render.PathChangesTable(p.streams.Out, changes)
	}
	if err != nil {
		return err
	}
	if len(changes.Added)+len(changes.AddedForPods) > 0 {
		return &ExitError{Code: 2}
	}
	return nil
}

func newPathsCmd(cf *genericclioptions.ConfigFlags, streams genericiooptions.IOStreams) *cobra.Command {
	p := &pathFlags{input: &inputOptions{configFlags: cf}, streams: streams}
	var goal string
	cmd := &cobra.Command{
		Use:   "paths [<namespace/serviceaccount>] [--to <goal>] [--with <change>]",
		Short: "Show how an identity gets to more power, over any number of steps",
		Long: "Show how an identity gets to more power, over any number of steps: through pods and their nodes, tokens,\n" +
			"impersonation and RBAC, and with --iam-dir on through IAM roles to AWS. With a subject it shows what that one reaches, with --to\n" +
			"who reaches a goal: cluster-admin, secrets, aws-admin (needs --iam-dir), or a subject. It informs: paths do not\n" +
			"change the exit code.\n\n" +
			"--to data-loss shows who can destroy the data of each PersistentVolumeClaim so that nothing in the cluster brings it\n" +
			"back, and --to pvc:NAMESPACE/NAME asks about one. A snapshot counts as a backup only against those who cannot destroy\n" +
			"it too. Against a cluster, a volume that was retained when its claim was deleted counts as well: --to pv:NAME.\n\n" +
			"On EKS it also follows IAM roles and users into the cluster: by the access entries in --iam-dir, and by the ConfigMap\n" +
			"aws-auth in -f or --iam-dir. iamrole:NAME and iamuser:NAME are one of them.\n\n" +
			"With --with it shows which paths a change would add and remove, without applying it. Then the exit code is 2 if\n" +
			"the change adds one, also if only for the pods of a workload.",
		Example: "  kubectl agentguard paths agents/ai-agent\n" +
			"  kubectl agentguard paths --to cluster-admin\n" +
			"  kubectl agentguard paths agents/ai-agent --to aws-admin -f manifests/ --iam-dir terraform/\n" +
			"  kubectl agentguard paths agents/ai-agent --to data-loss\n" +
			"  kubectl agentguard paths --with change.yaml",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts := audit.PathOptions{Goal: goal}
			if len(args) == 0 && goal == "" && len(p.with) == 0 {
				return errors.New("name a subject, a goal with --to, or both, or a change with --" + withFlag)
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
	cmd.Flags().StringVar(&goal, "to", "", "Where the paths end: cluster-admin, secrets, aws-admin, data-loss, pvc:NAMESPACE/NAME, pv:NAME, or a subject (default: the first three)")
	cmd.Flags().StringVar(&p.eksCluster, eksClusterFlag, "", "Name of the EKS cluster, if the access entries in --"+iamDirFlag+" are for several")
	cmd.Flags().StringVar(&p.veleroIn, veleroFlag, kube.DefaultVeleroNamespace, "Namespace of Velero: only the backups there count for --to data-loss")
	cmd.Flags().StringArrayVar(&p.with, withFlag, nil,
		"Manifest file or directory of a change: show only the paths that it would add or remove (repeatable; - for stdin)")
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
