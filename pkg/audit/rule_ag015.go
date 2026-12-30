package audit

var (
	downloadMaker = probe{group: veleroGroup, resource: "downloadrequests", verbs: createVerb}
	// The answer to a patch or to a delete is the request too. It has its status in the object, so the answer to an update is
	// what was sent.
	downloadReads = []probe{{group: veleroGroup, resource: "downloadrequests", verbs: []string{"delete", "get", "list", "patch", "watch"}}}
)

// checkDownloads takes both permissions: Velero writes the URL of a download into the request, so whoever makes one has to
// read it too. Both have to hold in one place: in the same namespace, or one of them in all. One of the two has to name
// Velero, see namesGroup: the other can come from a role that reads or creates everything.
func checkDownloads(grants []grant) (string, []item) {
	makes, reads := makeHits(grants, downloadMaker), scan(grants, downloadReads)
	var hits []hit
	for i := range makes {
		for j := range reads {
			made, read := grants[makes[i].grant].scope(), grants[reads[j].grant].scope()
			isOnePlace := made == read || made == clusterScope || read == clusterScope
			if isOnePlace && (namesGroup(&makes[i], veleroGroup) || namesGroup(&reads[j], veleroGroup)) {
				hits = append(hits, makes[i], reads[j])
			}
		}
	}
	items := itemsOf(grants, mergeVerbs(hits))
	if len(items) == 0 {
		return "", nil
	}
	return message("can download the backups of Velero", items), items
}
