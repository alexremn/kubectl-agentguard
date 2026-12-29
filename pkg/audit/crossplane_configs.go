package audit

import (
	"fmt"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// login is what the ProviderConfigs give an object of a provider that a grant lets write, the most first.
type login int

const (
	loginOwn     login = iota // one that the object can name gives the provider its own login
	loginWritten              // the subject can make one that the object can name
	loginUnsure               // they are not known
	loginOther                // those that the object can name give another login
	loginNone                 // there is none that the object can name, so the provider does nothing with it
)

// The notes of the step for each: the object, then the ProviderConfig.
const (
	unsureNote  = "the provider makes what %s describes, with its own permissions if the ProviderConfig says so"
	ownNote     = "the provider makes what %s describes, with its own permissions, as the %s says"
	writtenNote = unsureNote + ", which the subject can write too"
	// The provider reads what an object refers to with its own login, whatever the ProviderConfig says.
	otherNote = "the provider reads what %s refers to with its own permissions; what it describes is made with the login of the %s, which is another one"
)

// providerConfigs are those of one API group that an object can name: an own login of the provider before another one.
type providerConfigs struct {
	any, everywhere *kube.ProviderConfig            // of all, and of those that every namespace can name
	in              map[string]*kube.ProviderConfig // of those of one namespace
}

func indexProviderConfigs(byGroup map[string][]kube.ProviderConfig) map[string]providerConfigs {
	better := func(old, c *kube.ProviderConfig) *kube.ProviderConfig {
		if old == nil || c.IsOwn && !old.IsOwn {
			return c
		}
		return old
	}
	found := map[string]providerConfigs{}
	for group, configs := range byGroup {
		index := providerConfigs{in: map[string]*kube.ProviderConfig{}}
		for i := range configs {
			c := &configs[i]
			index.any = better(index.any, c)
			if c.Namespace == "" {
				index.everywhere = better(index.everywhere, c)
			} else {
				index.in[c.Namespace] = better(index.in[c.Namespace], c)
			}
		}
		found[group] = index
	}
	return found
}

// configMakers is where one subject can make a ProviderConfig, by kind: the scopes, once for all its grants.
type configMakers struct {
	grants []grant
	found  map[storeType]map[string]bool
}

func (m *configMakers) of(t storeType) map[string]bool {
	if scopes, ok := m.found[t]; ok {
		return scopes
	}
	scopes := map[string]bool{}
	hits := t.made(m.grants)
	for i := range hits {
		scopes[m.grants[hits[i].grant].scope()] = true
	}
	// The probes leave out a rule for everything, which has its own step. Here it counts, in its scope.
	for i := range m.grants {
		if scope := m.grants[i].scope(); m.grants[i].isFullWildcard() && (!t.isCluster || scope == clusterScope) {
			scopes[scope] = true
		}
	}
	if m.found == nil {
		m.found = map[storeType]map[string]bool{}
	}
	m.found[t] = scopes
	return scopes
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
func (x *crossplane) loginFor(t *storeType, makers *configMakers, scope string) (is login, note string) {
	object := withArticle(t.kind)
	configs, isKnown := x.configs[t.group]
	if !isKnown {
		return loginUnsure, fmt.Sprintf(unsureNote, object)
	}
	named := configs.any // an object without a namespace is only written with a cluster-wide grant
	if scope != clusterScope {
		named = configs.everywhere
		if c := configs.in[scope]; c != nil && (named == nil || c.IsOwn && !named.IsOwn) {
			named = c
		}
	}
	name := ""
	if named != nil {
		name = named.Kind + " " + named.Name
		if named.Namespace != "" {
			name = named.Kind + " " + named.Namespace + "/" + named.Name
		}
		if named.IsOwn {
			return loginOwn, fmt.Sprintf(ownNote, object, name)
		}
	}
	for _, ct := range configTypes(t.group, t.isCluster) {
		if scopes := makers.of(ct); scopes[clusterScope] || scopes[scope] || scope == clusterScope && len(scopes) > 0 {
			return loginWritten, fmt.Sprintf(writtenNote, object)
		}
	}
	if named != nil {
		return loginOther, fmt.Sprintf(otherNote, object, name)
	}
	return loginNone, ""
}
