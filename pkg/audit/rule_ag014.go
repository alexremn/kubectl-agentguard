package audit

import "slices"

// veleroOrders are the objects that Velero acts on with its own permissions, see velero_hooks.go.
var veleroOrders = slices.Concat(backupProbes, restoreProbes, scheduleProbes)

// checkVeleroOrders does not ask where Velero runs, which the roles do not say: the namespace of the grant can be any.
func checkVeleroOrders(grants []grant) (string, []item) {
	items := itemsOf(grants, namingVelero(scan(grants, veleroOrders)))
	if len(items) == 0 {
		return "", nil
	}
	return message("can make Velero act for it with a Backup, a Restore or a Schedule", items), items
}

// namingVelero keeps the hits of the rules that name Velero, see namesGroup.
func namingVelero(hits []hit) []hit {
	return slices.DeleteFunc(hits, func(h hit) bool { return !namesGroup(&h, veleroGroup) })
}
