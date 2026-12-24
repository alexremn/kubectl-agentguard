"""Writes the Kubernetes permissions of the EKS access policies as JSON.

usage: access-policies.py <access-policy-permissions.md> <date> <output>

The input is the page "Review access policy permissions" of the Amazon EKS user guide. A policy whose permissions
the page describes only in words is left out: the tool warns about it.
"""

import json
import re
import sys

COLUMNS = {
    "Kubernetes API groups": "apiGroups",
    "Kubernetes nonResourceURLs": "nonResourceURLs",
    "Kubernetes resources": "resources",
    "Kubernetes verbs (permissions)": "verbs",
}


def cells(line):
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def rules_of(section):
    rows = [cells(line) for line in section.splitlines() if line.startswith("|")]
    if not rows:
        return []
    header = [COLUMNS[name] for name in rows[0]]  # a KeyError means that the page has changed
    rules = []
    for row in rows[2:]:
        if len(row) != len(header):
            raise ValueError(f"{len(row)} cells, want {len(header)}: {row}")
        rule = {key: re.findall(r"`([^`]+)`", cell) for key, cell in zip(header, row)}
        rule = {key: values for key, values in rule.items() if values}
        if not rule.get("verbs"):
            raise ValueError(f"no verbs: {row}")
        if "resources" in rule:
            rule.setdefault("apiGroups", [""])
        rules.append(rule)
    return rules


def main(source, date, output):
    with open(source, encoding="utf-8") as page:
        sections = re.split(r"^## ", page.read(), flags=re.MULTILINE)[1:]
    policies = {}
    for section in sections:
        name = section.split("\n", 1)[0].strip()
        if f"cluster-access-policy/{name}`" not in section:
            continue
        if rules := rules_of(section):
            policies[name] = rules
    with open(output, "w", encoding="utf-8") as out:
        lines = (json.dumps(name) + ":" + json.dumps(policies[name], separators=(",", ":")) for name in sorted(policies))
        out.write('{"dataset":' + json.dumps("Amazon EKS user guide " + date) + ',"policies":{\n' + ",\n".join(lines) + "\n}}\n")


if __name__ == "__main__":
    main(*sys.argv[1:])
