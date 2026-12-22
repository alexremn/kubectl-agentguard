package cmd

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/spf13/cobra"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/cli-runtime/pkg/genericclioptions"
	"k8s.io/cli-runtime/pkg/genericiooptions"

	"github.com/alexremn/kubectl-agentguard/internal/buildinfo"
	"github.com/alexremn/kubectl-agentguard/pkg/audit"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
	"github.com/alexremn/kubectl-agentguard/pkg/render"
)

// nodeNote is what a reader of a clean audit would otherwise not think of. It is no warning: --strict does not count it.
const nodeNote = "note: audit does not follow a privileged pod to its node and the other pods there; kubectl agentguard paths does"

const (
	agentLabelFlag = "agent-label"
	baselineFlag   = "baseline"
	exceptionsFlag = "exceptions"
)

type auditOptions struct {
	inputOptions
	global  *globalOptions
	streams genericiooptions.IOStreams

	allNamespaces bool
	subjects      []string
	agentLabel    string
	allSubjects   bool
	iamDir        string
	rules         string
	failOn        string
	baseline      string
	exceptions    string
	strict        bool
	output        string
}

func newAuditCmd(cf *genericclioptions.ConfigFlags, g *globalOptions, streams genericiooptions.IOStreams) *cobra.Command {
	o := &auditOptions{inputOptions: inputOptions{configFlags: cf}, global: g, streams: streams}
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Report over-scoped permissions of AI agents and other non-human identities",
		Long: "Report over-scoped permissions of AI agents and other non-human identities.\n\n" +
			"Exit code: 0 without findings at or above --fail-on, 2 with such findings, 1 on an error, and 1 with --strict\n" +
			"when there are no such findings but warnings.",
		Example: "  kubectl agentguard audit -A\n" +
			"  kubectl agentguard audit -n agents --all-subjects -o json\n" +
			"  kubectl agentguard audit -f manifests/ --iam-dir terraform/ --all-subjects --fail-on high",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return o.run(cmd) },
	}
	o.addFlags(cmd)
	flags := cmd.Flags()
	flags.BoolVarP(&o.allNamespaces, "all-namespaces", "A", false, "Audit the ServiceAccounts of every namespace (wins over -n; the default with -f)")
	flags.StringArrayVar(&o.subjects, "subject", nil, "Audit only this subject: <namespace>/<serviceaccount>, user:<name> or group:<name> (repeatable)")
	flags.StringVar(&o.agentLabel, agentLabelFlag, "", "Audit the ServiceAccounts that match this label selector, or whose workloads do, instead of those with an AI or automation name")
	flags.BoolVar(&o.allSubjects, "all-subjects", false, "Audit every subject, not only those with an AI or automation name")
	cmd.MarkFlagsMutuallyExclusive("subject", agentLabelFlag, "all-subjects")
	addIAMDirFlag(cmd, &o.iamDir)
	addRulesFlag(cmd, &o.rules)
	flags.StringVar(&o.failOn, "fail-on", "low", "Lowest severity that makes the exit code 2: low|medium|high|critical")
	flags.StringVar(&o.baseline, baselineFlag, "", "Output of an earlier audit -o json: leave its findings out, and report only those that are new or more severe now")
	flags.StringVar(&o.exceptions, exceptionsFlag, "", "YAML file with findings that are accepted, each with a reason: leave them out as long as their grants stay the same")
	flags.BoolVar(&o.strict, "strict", false, "Exit with 1 when there is a warning: something in the input could not be audited, or an exception does not hold")
	addOutputFlag(cmd, &o.output, "table", "json", "yaml", "sarif")
	return cmd
}

func (o *auditOptions) run(cmd *cobra.Command) error {
	failOn, err := audit.ParseSeverity(o.failOn)
	if err != nil {
		return fmt.Errorf("--fail-on: %w", err)
	}
	opts, err := o.selection(cmd)
	if err != nil {
		return err
	}
	rules, err := loadRules(cmd, o.rules, o.streams.ErrOut)
	if err != nil {
		return err
	}
	var baseline render.Baseline
	if cmd.Flags().Changed(baselineFlag) {
		if baseline, err = readBaseline(o.baseline); err != nil {
			return fmt.Errorf("--%s: %w", baselineFlag, err)
		}
	}
	var exceptions []render.Exception
	if cmd.Flags().Changed(exceptionsFlag) {
		if exceptions, err = readExceptions(o.exceptions, rules); err != nil {
			return fmt.Errorf("--%s: %w", exceptionsFlag, err)
		}
	}
	live := kube.LiveOptions{Namespace: opts.Namespace}
	if len(opts.Subjects) > 0 {
		live = liveOptionsFor(opts.Subjects...)
	}
	snap, err := o.load(cmd.Context(), o.streams.In, opts.Namespace, live)
	if err != nil {
		return err
	}
	iam, err := loadIAM(cmd, o.iamDir)
	if err != nil {
		return err
	}
	report, err := audit.Audit(snap, iam, opts, rules...)
	if err != nil {
		return err
	}
	accepted := render.ApplyExceptions(report, exceptions, time.Now(), func(rule string, s audit.Subject) bool {
		return isAudited(report, opts, iam != nil, rule, s)
	})
	for i := range accepted {
		fmt.Fprintf(o.streams.ErrOut, "accepted: %s\n", render.Sanitize(accepted[i].String()))
	}
	if known := baseline.RemoveFrom(report); known > 0 {
		fmt.Fprintf(o.streams.ErrOut, "findings of the baseline left out: %d\n", known)
	}
	failed := slices.ContainsFunc(report.Findings, func(f audit.Finding) bool { return f.Severity.AtLeast(failOn) })
	if err := o.print(report, render.AuditMeta{FailOn: failOn, Failed: failed, Accepted: accepted}); err != nil {
		return err
	}
	return o.verdict(failed, len(report.Warnings))
}

// isAudited reports whether the report would have a finding of the rule for the subject if there was one. The subject can
// be gone from the input: then only what was selected can tell.
func isAudited(report *audit.Report, opts audit.Options, hasIAM bool, rule string, s audit.Subject) bool {
	switch {
	case !hasIAM && (rule == "AG007" || rule == "AG009"):
		return false
	case slices.ContainsFunc(report.Subjects, func(r audit.SubjectResult) bool { return r.Subject == s }):
		return true
	case len(opts.Subjects) > 0:
		return false
	case s.Kind == audit.KindIAMRole || s.Kind == audit.KindIAMPolicy:
		return true // audited whatever is selected
	default:
		return opts.AllSubjects && (opts.Namespace == "" || s.Kind == audit.KindServiceAccount && s.Namespace == opts.Namespace)
	}
}

func readExceptions(path string, rules []audit.CustomRule) ([]render.Exception, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	exceptions, err := render.ParseExceptions(content, rules...)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return exceptions, nil
}

func readBaseline(path string) (render.Baseline, error) {
	document, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	baseline, err := render.ParseBaseline(document)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return baseline, nil
}

// verdict decides the exit code. Findings win over --strict: exit code 2 says more than 1.
func (o *auditOptions) verdict(failed bool, warnings int) error {
	reason := "the input was not fully audited"
	if o.exceptions != "" {
		reason += " or an exception does not hold"
	}
	switch {
	case failed:
		return &ExitError{Code: 2}
	case !o.strict || warnings == 0:
		return nil
	case warnings == 1:
		return errors.New("--strict: 1 warning: " + reason)
	default:
		return fmt.Errorf("--strict: %d warnings: %s", warnings, reason)
	}
}

// selection turns the flags into the subjects to audit.
func (o *auditOptions) selection(cmd *cobra.Command) (audit.Options, error) {
	opts := audit.Options{AllSubjects: o.allSubjects}
	for _, text := range o.subjects {
		subject, err := audit.ParseSubject(text)
		if err != nil {
			return opts, fmt.Errorf("--subject: %w", err)
		}
		opts.Subjects = append(opts.Subjects, subject)
	}
	var err error
	if cmd.Flags().Changed(agentLabelFlag) {
		if opts.AgentSelector, err = labels.Parse(o.agentLabel); err != nil {
			return opts, fmt.Errorf("--%s: %w", agentLabelFlag, err)
		}
	}
	opts.Namespace, err = o.namespace()
	return opts, err
}

// namespace returns the namespace to audit; "" means all of them.
func (o *auditOptions) namespace() (string, error) {
	switch {
	case o.allNamespaces:
		return "", nil
	case o.offline():
		return *o.configFlags.Namespace, nil // only the flag: files are audited without a look at the kubeconfig
	default:
		namespace, _, err := o.configFlags.ToRawKubeConfigLoader().Namespace()
		return namespace, err
	}
}

func (o *auditOptions) print(report *audit.Report, meta render.AuditMeta) error {
	meta.Mode = "live"
	if o.offline() {
		meta.Mode = "offline"
	}
	out := o.streams.Out
	switch o.output {
	case "json":
		return render.AuditJSON(out, report, meta)
	case "yaml":
		return render.AuditYAML(out, report, meta)
	}
	printWarnings(o.streams.ErrOut, report.Warnings)
	if o.output == "sarif" {
		return render.SARIF(out, report, buildinfo.Version)
	}
	fmt.Fprintln(o.streams.ErrOut, nodeNote)
	return render.AuditTable(out, report, render.UseColor(o.global.noColor, out))
}
