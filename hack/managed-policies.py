"""Writes pkg/eks/managed_policies.json from a checkout of github.com/iann0036/iam-dataset.

Usage: managed-policies.py DATASET_DIR REVISION OUTPUT

Of every AWS managed policy it keeps the statements that can be about iam, sts or eks actions, and of their Action
lists only those actions: the rules look at nothing else. A policy without such a statement stays, with an empty list,
because that is what tells it from an unknown one. Policies that AWS has retired have no ARN in the dataset and are
left out.
"""

import fnmatch
import glob
import json
import sys

SERVICES = ("iam", "sts", "eks")
ELEMENTS = {"Sid", "Effect", "Action", "NotAction", "Resource", "NotResource", "Condition"}
PREFIX = "arn:aws:iam::aws:policy/"


def as_list(value):
    return value if isinstance(value, list) else [value]


def is_relevant(action):
    service = action.split(":")[0].lower()
    return any(fnmatch.fnmatchcase(name, service) for name in SERVICES)


def reduce(statement):
    if unknown := set(statement) - ELEMENTS:
        sys.exit(f"unexpected elements {unknown} in {statement}")
    if "Action" not in statement:
        return statement
    actions = [action for action in as_list(statement["Action"]) if is_relevant(action)]
    return {**statement, "Action": actions} if actions else None


def main(dataset, revision, output):
    policies = {}
    for path in sorted(glob.glob(dataset + "/aws/managedpolicies/*.json")):
        with open(path, encoding="utf-8") as file:
            policy = json.load(file)
        arn = policy.get("arn")
        if not arn:
            continue
        if not arn.startswith(PREFIX):
            sys.exit(f"{path}: unexpected ARN {arn}")
        reduced = (reduce(statement) for statement in as_list(policy["document"]["Statement"]))
        policies[arn.removeprefix(PREFIX)] = [statement for statement in reduced if statement]
    if len(policies) < 1000:
        sys.exit(f"only {len(policies)} policies in {dataset}")
    # One policy per line, so that an update is readable as a diff.
    lines = ",\n".join(
        f"{json.dumps(name)}:{json.dumps(policies[name], sort_keys=True, separators=(',', ':'))}" for name in sorted(policies)
    )
    with open(output, "w", encoding="utf-8") as file:
        file.write(f'{{"dataset":{json.dumps(revision)},"policies":{{\n{lines}\n}}}}\n')
    print(f"{len(policies)} policies")


main(*sys.argv[1:])
