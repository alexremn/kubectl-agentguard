package audit

import (
	"fmt"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// login is what the ProviderConfigs give an object of a provider that a grant lets write, the most first.
type login int

const (
	loginOwn     login = iota // one that the object can name gives the provider its own login
	loginWritten              // the subject can write one that the object can name, or the Secret with its kubeconfig
	loginUnsure               // they are not known
	listsOwn                  // the first two for an object that only makes the provider list, which is less than to make
	listsWritten
	loginOther  // those that the object can name give another login: the provider reads what the object refers to
	listsUnsure // they are not known, for a list
	loginNone   // there is none that the object can name, so the provider does nothing with it
)

// lists are the logins of an object that only makes the provider list. With another login it lists nothing of this cluster.
var lists = [...]login{loginOwn: listsOwn, loginWritten: listsWritten, loginUnsure: listsUnsure}

// The notes of the step: what the provider does, with which login, and for a list where the result is.
const (
	makesNote      = "the provider makes what %s describes, with its own permissions"
	listsNote      = "the provider lists what %s names, with its own permissions"
	keepsNote      = ", and keeps what it finds in Objects, for whoever may read those"
	unsureNote     = " if the ProviderConfig says so"
	ownNote        = ", as the %s says"
	writtenNote    = unsureNote + ", which the subject can write too"
	kubeconfigNote = " if the kubeconfig of the %s says so, which is in a Secret that the subject can write"
	// The provider reads what an object refers to with its own login, whatever the ProviderConfig says.
	otherNote = "the provider reads what %s refers to with its own permissions; what it describes is made with the login of the %s, which is another one"
)

// kubeconfigSecrets is the type of the Secrets that a ProviderConfig can take its kubeconfig from.
var kubeconfigSecrets = storeType{"", "secrets", "Secret", false}

// nameable are the ProviderConfigs that the objects of one scope can name.
type nameable struct {
	best     *kube.ProviderConfig   // an own login of the provider before another one
	secrets  []*kube.ProviderConfig // those with a kubeconfig in a Secret, the first for each namespace of a Secret
	isListed map[string]bool        // the namespaces of those Secrets
}

func (n *nameable) add(c *kube.ProviderConfig) {
	if n.best == nil || c.IsOwn && !n.best.IsOwn {
		n.best = c
	}
	if c.SecretNamespace != "" && !c.IsOwn && !n.isListed[c.SecretNamespace] {
		if n.isListed == nil {
			n.isListed = map[string]bool{}
		}
		n.secrets, n.isListed[c.SecretNamespace] = append(n.secrets, c), true
	}
}

// providerConfigs are those of one API group: all, those that every namespace can name, and those of each namespace.
type providerConfigs struct {
	any, everywhere nameable
	in              map[string]*nameable
}

func indexProviderConfigs(byGroup map[string][]kube.ProviderConfig) map[string]*providerConfigs {
	found := map[string]*providerConfigs{}
	for group, configs := range byGroup {
		index := &providerConfigs{in: map[string]*nameable{}}
		for i := range configs {
			c := &configs[i]
			index.any.add(c)
			if c.Namespace == "" {
				index.everywhere.add(c)
				continue
			}
			if index.in[c.Namespace] == nil {
				index.in[c.Namespace] = &nameable{}
			}
			index.in[c.Namespace].add(c)
		}
		found[group] = index
	}
	return found
}

// written is where one subject can make objects of a type, and where it can change them: the scopes. The names of a rule are not
// looked at, so a rule for one name counts for all of its scope.
type written struct{ made, changed map[string]bool }

func (w *written) in(namespace string) bool {
	return w.made[clusterScope] || w.changed[clusterScope] || w.made[namespace] || w.changed[namespace]
}

// configWriters is what one subject can write of ProviderConfigs and of Secrets, and what follows from it for the objects of each
// scope: once each, so that the work does not grow with the grants times the ProviderConfigs.
type configWriters struct {
	grants []grant
	found  map[storeType]*written
	logins map[loginKey]loginResult
	secret map[*nameable]*kube.ProviderConfig
}

// bySecret returns the first of n with a kubeconfig in a Secret that the subject can write: looked for once for each n.
func (m *configWriters) bySecret(n *nameable) *kube.ProviderConfig {
	if c, ok := m.secret[n]; ok {
		return c
	}
	var found *kube.ProviderConfig
	if secrets := m.of(kubeconfigSecrets); len(secrets.made)+len(secrets.changed) > 0 {
		for _, c := range n.secrets {
			if secrets.in(c.SecretNamespace) {
				found = c
				break
			}
		}
	}
	if m.secret == nil {
		m.secret = map[*nameable]*kube.ProviderConfig{}
	}
	m.secret[n] = found
	return found
}

type loginKey struct {
	t     *providedType
	scope string
}

type loginResult struct {
	is   login
	note string
}

func (m *configWriters) of(t storeType) *written {
	if w, ok := m.found[t]; ok {
		return w
	}
	w := &written{made: map[string]bool{}, changed: map[string]bool{}}
	mark := func(scopes map[string]bool, hits []hit) {
		for i := range hits {
			scopes[m.grants[hits[i].grant].scope()] = true
		}
	}
	mark(w.made, t.made(m.grants))
	mark(w.changed, t.changed(m.grants))
	// The probes leave out a rule for everything, which has its own step. Here it counts, in its scope.
	for i := range m.grants {
		if scope := m.grants[i].scope(); m.grants[i].isFullWildcard() && (!t.isCluster || scope == clusterScope) {
			w.made[scope] = true
		}
	}
	if m.found == nil {
		m.found = map[storeType]*written{}
	}
	m.found[t] = w
	return w
}

// configTypes are the kinds of ProviderConfig that an object of a group can name. One with a namespace names those of its own
// namespace, and those for every namespace.
func configTypes(group string, isCluster bool) []storeType {
	if isCluster {
		return []storeType{{group, "providerconfigs", kube.ProviderConfigKind, true}}
	}
	return []storeType{
		{group, "clusterproviderconfigs", kube.ClusterProviderConfigKind, true},
		{group, "providerconfigs", kube.ProviderConfigKind, false},
	}
}

// loginFor says what the ProviderConfigs give an object of t that a grant of this scope lets write, and the note of its step.
func (x *crossplane) loginFor(t *providedType, writers *configWriters, scope string) (is login, note string) {
	key := loginKey{t, scope}
	if found, ok := writers.logins[key]; ok {
		return found.is, found.note
	}
	is, note = x.login(t, writers, scope)
	if writers.logins == nil {
		writers.logins = map[loginKey]loginResult{}
	}
	writers.logins[key] = loginResult{is, note}
	return is, note
}

func (x *crossplane) login(t *providedType, writers *configWriters, scope string) (is login, note string) {
	object := withArticle(t.kind)
	// said is the note of a login with which the provider acts in this cluster as itself.
	said := func(l login, with string) (login, string) {
		if t.lists {
			return lists[l], fmt.Sprintf(listsNote, object) + with + keepsNote
		}
		return l, fmt.Sprintf(makesNote, object) + with
	}
	nameOf := func(c *kube.ProviderConfig) string {
		if c.Namespace != "" {
			return c.Kind + " " + c.Namespace + "/" + c.Name
		}
		return c.Kind + " " + c.Name
	}
	configs, isKnown := x.configs[t.group]
	if !isKnown {
		return said(loginUnsure, unsureNote)
	}
	// An object without a namespace is only written with a cluster-wide grant.
	named, others := configs.any.best, []*nameable{&configs.any}
	if scope != clusterScope {
		named, others = configs.everywhere.best, []*nameable{&configs.everywhere}
		if there := configs.in[scope]; there != nil {
			if others = append(others, there); named == nil || there.best.IsOwn && !named.IsOwn {
				named = there.best
			}
		}
	}
	if named != nil && named.IsOwn {
		return said(loginOwn, fmt.Sprintf(ownNote, nameOf(named)))
	}
	for _, ct := range configTypes(t.group, t.isCluster) {
		w := writers.of(ct)
		if w.made[clusterScope] || w.made[scope] || scope == clusterScope && len(w.made) > 0 || x.changes(configs, &ct, w, scope) {
			return said(loginWritten, writtenNote)
		}
	}
	for _, n := range others {
		if c := writers.bySecret(n); c != nil {
			return said(loginWritten, fmt.Sprintf(kubeconfigNote, nameOf(c)))
		}
	}
	if named != nil && !t.lists { // a list has nothing that it refers to
		return loginOther, fmt.Sprintf(otherNote, object, nameOf(named))
	}
	return loginNone, ""
}

// changes says whether w lets change a ProviderConfig of this kind that there is and that an object of this scope can name.
func (*crossplane) changes(configs *providerConfigs, kind *storeType, w *written, scope string) bool {
	switch {
	case kind.isCluster:
		return w.changed[clusterScope] && configs.everywhere.best != nil
	case scope != clusterScope:
		return (w.changed[clusterScope] || w.changed[scope]) && configs.in[scope] != nil
	case w.changed[clusterScope]:
		return len(configs.in) > 0
	}
	for namespace := range w.changed {
		if configs.in[namespace] != nil {
			return true
		}
	}
	return false
}
