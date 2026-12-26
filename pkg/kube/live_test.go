package kube

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func objectMeta(namespace, name string) metav1.ObjectMeta {
	return metav1.ObjectMeta{Namespace: namespace, Name: name}
}

// cluster returns a fake API server with one object of every kind in namespace agents, and some in namespace other.
func cluster() *fake.Clientset {
	controller := true
	ownedPod := &corev1.Pod{ObjectMeta: objectMeta("agents", "owned")}
	ownedPod.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "rs", Controller: &controller}}
	cronJob := &batchv1.CronJob{ObjectMeta: objectMeta("agents", "cron")}
	cronJob.Spec.JobTemplate.Spec.Template.Spec.ServiceAccountName = "agent"
	return fake.NewClientset(
		&corev1.ServiceAccount{ObjectMeta: objectMeta("other", "z")},
		&corev1.ServiceAccount{ObjectMeta: objectMeta("agents", "agent")},
		&rbacv1.Role{ObjectMeta: objectMeta("agents", "role")},
		&rbacv1.Role{ObjectMeta: objectMeta("other", "role")},
		&rbacv1.RoleBinding{ObjectMeta: objectMeta("agents", "binding")},
		&rbacv1.RoleBinding{ObjectMeta: objectMeta("other", "binding")},
		&rbacv1.ClusterRole{ObjectMeta: objectMeta("", "cluster-role")},
		&rbacv1.ClusterRoleBinding{ObjectMeta: objectMeta("", "cluster-binding")},
		ownedPod,
		&corev1.Pod{ObjectMeta: objectMeta("agents", "pod")},
		&corev1.Pod{ObjectMeta: objectMeta("other", "pod")},
		&appsv1.Deployment{ObjectMeta: objectMeta("agents", "deploy")},
		&appsv1.StatefulSet{ObjectMeta: objectMeta("agents", "sts")},
		&appsv1.DaemonSet{ObjectMeta: objectMeta("agents", "ds")},
		&appsv1.ReplicaSet{ObjectMeta: objectMeta("agents", "rs")},
		&batchv1.Job{ObjectMeta: objectMeta("agents", "job")},
		cronJob,
	)
}

// fail makes the fake API server answer lists of resource with err.
func fail(client *fake.Clientset, resource string, err error) {
	client.PrependReactor("list", resource, func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, err })
}

func status(reason metav1.StatusReason) error {
	return &apierrors.StatusError{ErrStatus: metav1.Status{Reason: reason, Message: "the server said no"}}
}

var agentWorkloads = []string{
	"CronJob/agents/cron", "Deployment/agents/deploy", "DaemonSet/agents/ds", "Job/agents/job",
	"Pod/agents/pod", "ReplicaSet/agents/rs", "StatefulSet/agents/sts",
}

func TestLoadLive_ListsEveryKindAndIssuesNoOtherVerb(t *testing.T) {
	client := cluster()

	snap, err := LoadLive(context.Background(), client, LiveOptions{})
	if err != nil {
		t.Fatal(err)
	}

	want := []string{
		"ServiceAccount/agents/agent", "ServiceAccount/other/z", "Role/agents/role", "Role/other/role", "ClusterRole/cluster-role",
		"RoleBinding/agents/binding", "RoleBinding/other/binding", "ClusterRoleBinding/cluster-binding",
	}
	wantRefs(t, snap, slices.Concat(want, agentWorkloads, []string{"Pod/other/pod"})...)
	if got := snap.Workloads[0].ServiceAccount; got != "agent" {
		t.Errorf("the CronJob runs as %q, want agent", got)
	}
	if snap.Offline || snap.Sources != nil || len(snap.Warnings) != 0 {
		t.Errorf("Offline = %v, Sources = %v, Warnings = %q; want false, nil, none", snap.Offline, snap.Sources, snap.Warnings)
	}
	if len(client.Actions()) == 0 {
		t.Fatal("no API call was recorded")
	}
	for _, action := range client.Actions() {
		if action.GetVerb() != "list" {
			t.Errorf("issued %s on %s, want only list", action.GetVerb(), action.GetResource().Resource)
		}
		if action.GetResource().Resource == "secrets" {
			t.Error("secrets were listed")
		}
	}
}

func TestLoadLive_NamespaceLimitsServiceAccountsAndWorkloadsButNotRBAC(t *testing.T) {
	snap, err := LoadLive(context.Background(), cluster(), LiveOptions{Namespace: "agents"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"ServiceAccount/agents/agent", "Role/agents/role", "Role/other/role", "ClusterRole/cluster-role",
		"RoleBinding/agents/binding", "RoleBinding/other/binding", "ClusterRoleBinding/cluster-binding",
	}
	wantRefs(t, snap, slices.Concat(want, agentWorkloads)...)
}

func TestLoadLive_SkipWorkloadsListsNone(t *testing.T) {
	client := cluster()
	fail(client, "pods", errors.New("pods must not be listed"))

	snap, err := LoadLive(context.Background(), client, LiveOptions{Namespace: "agents", SkipWorkloads: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Workloads) != 0 || len(snap.ServiceAccounts) != 1 || len(snap.Roles) != 2 {
		t.Errorf("objects = %q, want RBAC and ServiceAccounts only", refs(snap))
	}
}

func TestLoadLive_FailsWhenRBACOrServiceAccountsCannotBeListed(t *testing.T) {
	for _, resource := range []string{"roles", "rolebindings", "clusterroles", "clusterrolebindings", "serviceaccounts"} {
		t.Run(resource, func(t *testing.T) {
			client := cluster()
			forbidden := status(metav1.StatusReasonForbidden)
			fail(client, resource, forbidden)

			_, err := LoadLive(context.Background(), client, LiveOptions{})

			wantError(t, err, "cannot list "+resource, `needs "list"`, "the server said no")
			if !errors.Is(err, forbidden) {
				t.Errorf("error %v does not wrap the API error", err)
			}
		})
	}
}

func TestLoadLive_WarnsWhenAWorkloadKindIsForbiddenOrMissing(t *testing.T) {
	client := cluster()
	fail(client, "cronjobs", status(metav1.StatusReasonNotFound))
	fail(client, "pods", status(metav1.StatusReasonForbidden))

	snap, err := LoadLive(context.Background(), client, LiveOptions{Namespace: "agents"})
	if err != nil {
		t.Fatal(err)
	}

	want := []string{
		"cannot list cronjobs.batch: AG008 and workload-based detection are incomplete",
		"cannot list pods: AG008 and workload-based detection are incomplete",
	}
	if !slices.Equal(snap.Warnings, want) {
		t.Errorf("Warnings = %q\nwant       %q", snap.Warnings, want)
	}
	if len(snap.Workloads) != len(agentWorkloads)-2 {
		t.Errorf("objects = %q, want the other workload kinds", refs(snap))
	}
}

func TestLoadLive_KeepsWorkloadsWhoseOwnerCouldNotBeListed(t *testing.T) {
	client := cluster()
	fail(client, "replicasets", status(metav1.StatusReasonForbidden))

	snap, err := LoadLive(context.Background(), client, LiveOptions{Namespace: "agents"})
	if err != nil {
		t.Fatal(err)
	}

	// Pod "owned" is controlled by ReplicaSet "rs", which is now invisible.
	if got := refs(snap); !slices.Contains(got, "Pod/agents/owned") {
		t.Errorf("objects = %q, want Pod/agents/owned among them", got)
	}
}

func TestLoadLive_DropsAPodOnlyWhenItRunsLikeItsOwner(t *testing.T) {
	yes, alsoYes, no := true, true, false
	const pod, replicaSet = "Pod/agents/owned", "ReplicaSet/agents/rs"
	tests := []struct {
		name       string
		pod, owner corev1.PodSpec
		want       []string
	}{
		{"nothing set", corev1.PodSpec{}, corev1.PodSpec{}, []string{replicaSet}},
		{
			"same automount",
			corev1.PodSpec{AutomountServiceAccountToken: &yes}, corev1.PodSpec{AutomountServiceAccountToken: &alsoYes},
			[]string{replicaSet},
		},
		{
			"another automount",
			corev1.PodSpec{AutomountServiceAccountToken: &yes}, corev1.PodSpec{AutomountServiceAccountToken: &no},
			[]string{pod, replicaSet},
		},
		{"automount set only on the pod", corev1.PodSpec{AutomountServiceAccountToken: &yes}, corev1.PodSpec{}, []string{pod, replicaSet}},
		{"another ServiceAccount", corev1.PodSpec{ServiceAccountName: "admin"}, corev1.PodSpec{}, []string{pod, replicaSet}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			owned := &corev1.Pod{ObjectMeta: objectMeta("agents", "owned"), Spec: tt.pod}
			owned.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "rs", Controller: &yes}}
			rs := &appsv1.ReplicaSet{ObjectMeta: objectMeta("agents", "rs")}
			rs.Spec.Template.Spec = tt.owner

			snap, err := LoadLive(context.Background(), fake.NewClientset(owned, rs), LiveOptions{})
			if err != nil {
				t.Fatal(err)
			}
			wantRefs(t, snap, tt.want...)
		})
	}
}

// The kubelet removes the volumes of a pod that has ended, also the one with the token.
func TestLoadLive_KnowsWhichPodsHaveFinished(t *testing.T) {
	controller := true
	pod := func(name, job string, phase corev1.PodPhase) *corev1.Pod {
		p := &corev1.Pod{ObjectMeta: objectMeta("ci", name), Status: corev1.PodStatus{Phase: phase}}
		if job != "" {
			p.OwnerReferences = []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "Job", Name: job, Controller: &controller}}
		}
		return p
	}
	job := func(name string, conditions ...batchv1.JobCondition) *batchv1.Job {
		return &batchv1.Job{ObjectMeta: objectMeta("ci", name), Status: batchv1.JobStatus{Conditions: conditions}}
	}
	is := func(kind batchv1.JobConditionType, status corev1.ConditionStatus) batchv1.JobCondition {
		return batchv1.JobCondition{Type: kind, Status: status}
	}
	nightly := job("nightly-1", is(batchv1.JobComplete, corev1.ConditionTrue))
	nightly.OwnerReferences = []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "CronJob", Name: "nightly", Controller: &controller}}

	snap, err := LoadLive(context.Background(), fake.NewClientset(
		pod("succeeded", "", corev1.PodSucceeded), pod("failed", "", corev1.PodFailed), pod("running", "", corev1.PodRunning), pod("pending", "", corev1.PodPending),
		job("complete", is(batchv1.JobComplete, corev1.ConditionTrue)), pod("complete-x", "complete", corev1.PodSucceeded),
		job("gave-up", is(batchv1.JobFailed, corev1.ConditionTrue)),
		job("active"), pod("active-x", "active", corev1.PodFailed),
		job("not-yet", is(batchv1.JobComplete, corev1.ConditionFalse), is(batchv1.JobSuspended, corev1.ConditionTrue)),
		job("ending", is(batchv1.JobFailed, corev1.ConditionTrue)), pod("ending-x", "ending", corev1.PodRunning),
		&batchv1.CronJob{ObjectMeta: objectMeta("ci", "nightly")}, nightly,
	), LiveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, w := range snap.Workloads {
		if w.Finished {
			got = append(got, w.Ref.String())
		}
	}
	if want := []string{"Job/ci/complete", "Pod/ci/failed", "Job/ci/gave-up", "Pod/ci/succeeded"}; !slices.Equal(got, want) {
		t.Errorf("finished = %v, want %v", got, want)
	}
}

func TestLoadLive_ReturnsOtherWorkloadErrors(t *testing.T) {
	client := cluster()
	fail(client, "deployments", status(metav1.StatusReasonInternalError))

	_, err := LoadLive(context.Background(), client, LiveOptions{})

	wantError(t, err, "cannot list deployments.apps", "the server said no")
}

func TestLoadLive_ReadsEveryPage(t *testing.T) {
	client := cluster()
	var asked []metav1.ListOptions
	client.PrependReactor("list", "roles", func(action k8stesting.Action) (bool, runtime.Object, error) {
		opts := action.(k8stesting.ListActionImpl).ListOptions
		asked = append(asked, opts)
		if opts.Continue == "" {
			return true, &rbacv1.RoleList{
				ListMeta: metav1.ListMeta{Continue: "page-2"},
				Items:    []rbacv1.Role{{ObjectMeta: objectMeta("b", "one")}},
			}, nil
		}
		return true, &rbacv1.RoleList{Items: []rbacv1.Role{{ObjectMeta: objectMeta("a", "two")}}}, nil
	})

	snap, err := LoadLive(context.Background(), client, LiveOptions{SkipWorkloads: true})
	if err != nil {
		t.Fatal(err)
	}

	if got, want := refsOf("Role", snap.Roles), []string{"Role/a/two", "Role/b/one"}; !slices.Equal(got, want) {
		t.Errorf("roles = %q, want %q", got, want)
	}
	if len(asked) != 2 || asked[0].Limit != 500 || asked[1].Limit != 500 || asked[1].Continue != "page-2" {
		t.Errorf("list options = %+v, want two pages with limit 500", asked)
	}
}

func TestLoadLive_StopsWhenTheContextIsCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := LoadLive(ctx, cluster(), LiveOptions{})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
	if err != nil && !strings.Contains(err.Error(), "cannot list") {
		t.Errorf("error %q does not name what was listed", err)
	}
}
