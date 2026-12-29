package cmd

import (
	"context"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/cli-runtime/pkg/genericclioptions"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"

	"github.com/alexremn/kubectl-agentguard/internal/buildinfo"
	"github.com/alexremn/kubectl-agentguard/pkg/audit"
	"github.com/alexremn/kubectl-agentguard/pkg/eks"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
	"github.com/alexremn/kubectl-agentguard/pkg/render"
)

const (
	iamDirFlag = "iam-dir"
	rulesFlag  = "rules"
)

// inputOptions say where the audited objects come from: files when there are any, else the cluster.
type inputOptions struct {
	configFlags *genericclioptions.ConfigFlags
	filenames   []string

	readsVolumes bool // of a cluster too, for paths --to data-loss
}

func (o *inputOptions) addFlags(cmd *cobra.Command) {
	// Not a StringSlice: a comma is a legal character in a path.
	cmd.Flags().StringArrayVarP(&o.filenames, "filename", "f", nil,
		"Manifest file or directory to read instead of a cluster (repeatable; - for stdin)")
}

func (o *inputOptions) offline() bool { return len(o.filenames) > 0 }

// load reads the snapshot. defaultNamespace is for manifests without a namespace, live for a cluster.
func (o *inputOptions) load(ctx context.Context, stdin io.Reader, defaultNamespace string, live kube.LiveOptions) (*kube.Snapshot, error) {
	if o.offline() {
		return kube.LoadFiles(o.filenames, stdin, defaultNamespace)
	}
	config, err := o.configFlags.ToRESTConfig()
	if err != nil {
		return nil, err
	}
	config.UserAgent = "kubectl-agentguard/" + buildinfo.Version
	client, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, err
	}
	if live.PodSecurity { // for paths and who-can
		if live.AppProjects, err = dynamic.NewForConfig(config); err != nil {
			return nil, err
		}
		live.ProviderConfigs = live.AppProjects
		if o.readsVolumes {
			live.Volumes = live.AppProjects
		}
	}
	return kube.LoadLive(ctx, client, live)
}

// currentNamespace returns the namespace of the flag, or for a cluster also that of the kubeconfig.
func (o *inputOptions) currentNamespace() (string, error) {
	if o.offline() {
		return *o.configFlags.Namespace, nil // files are audited without a look at the kubeconfig
	}
	namespace, _, err := o.configFlags.ToRawKubeConfigLoader().Namespace()
	return namespace, err
}

// loadSubject parses name and reads the snapshot that shows everything about it.
func (o *inputOptions) loadSubject(cmd *cobra.Command, stdin io.Reader, name string) (*kube.Snapshot, audit.Subject, error) {
	subject, err := audit.ParseSubject(name)
	if err != nil {
		return nil, audit.Subject{}, err
	}
	snap, err := o.load(cmd.Context(), stdin, *o.configFlags.Namespace, liveOptionsFor(subject))
	return snap, subject, err
}

// liveOptionsFor limits what is listed to what the named subjects need. Only ServiceAccounts run workloads, in their
// own namespace.
func liveOptionsFor(subjects ...audit.Subject) kube.LiveOptions {
	var namespaces []string
	for _, s := range subjects {
		if s.Kind == audit.KindServiceAccount && !slices.Contains(namespaces, s.Namespace) {
			namespaces = append(namespaces, s.Namespace)
		}
	}
	if len(namespaces) == 1 {
		return kube.LiveOptions{Namespace: namespaces[0]}
	}
	return kube.LiveOptions{Namespace: metav1.NamespaceAll, SkipWorkloads: len(namespaces) == 0}
}

func addOutputFlag(cmd *cobra.Command, output *string, formats ...string) {
	cmd.Flags().StringVarP(output, "output", "o", formats[0], "Output format: "+strings.Join(formats, "|"))
	cmd.PreRunE = func(*cobra.Command, []string) error {
		if !slices.Contains(formats, *output) {
			return fmt.Errorf("unsupported output format %q: want %s", *output, strings.Join(formats, "|"))
		}
		return nil
	}
}

func addIAMDirFlag(cmd *cobra.Command, dir *string) {
	cmd.Flags().StringVar(dir, iamDirFlag, "", "Directory with Terraform or JSON IAM policies, to check for AG007 and AG009")
}

// loadIAM returns nil when the flag is not given. An empty value is an error, not a check that is silently left out.
func loadIAM(cmd *cobra.Command, dir string) (*eks.Inventory, error) {
	if !cmd.Flags().Changed(iamDirFlag) {
		return nil, nil
	}
	return eks.Load(dir)
}

func addRulesFlag(cmd *cobra.Command, path *string) {
	cmd.Flags().StringVar(path, rulesFlag, "", "YAML file with rules of your own, to check besides the built-in ones")
}

// loadRules returns nil when the flag is not given.
func loadRules(cmd *cobra.Command, path string, errOut io.Writer) ([]audit.CustomRule, error) {
	if !cmd.Flags().Changed(rulesFlag) {
		return nil, nil
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("--%s: %w", rulesFlag, err)
	}
	rules, notes, err := audit.ParseRules(content)
	if err != nil {
		return nil, fmt.Errorf("--%s: %s: %w", rulesFlag, path, err)
	}
	for _, note := range notes {
		fmt.Fprintf(errOut, "note: --%s: %s\n", rulesFlag, render.Sanitize(note))
	}
	return rules, nil
}

func printWarnings(errOut io.Writer, warnings []string) {
	for _, w := range warnings {
		fmt.Fprintf(errOut, "warning: %s\n", render.Sanitize(w))
	}
}
