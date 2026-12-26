# Examples

Offline input for trying the tool, and its exact output. Run the commands from the root of the repository.

| File | What it shows |
|---|---|
| `vulnerable-agent.yaml` | An agent and its neighbours in the namespace `agents`. Each role or workload that breaks a rule has the ID of the rule in its name and a comment that says why. Do not apply it to a cluster that matters. |
| `fixed-agent.yaml` | The same `ai-agent` with the rules that `suggest` proposes, under a shorter role name. No finding. |
| `iam/main.tf` | Terraform for AG007: one Pod Identity role that is reported, and one with the same policy that is not, because its trust policy names the cluster and the namespace. And for AG009: a role with that same trust policy that is reported all the same, because it is an AWS administrator. |
| `iam/irsa-role.json` | An IRSA role in the JSON that `aws iam get-account-authorization-details` prints, with a trust policy that accepts every namespace. Reported by AG007. |
| `exceptions.yaml` | An accepted finding of `vulnerable-agent.yaml`, for `audit --exceptions`. |
| `rules.yaml` | Two rules of your own for `--rules`. One of them reports the `ai-agent`. |
| `change.yaml` | A change to `vulnerable-agent.yaml` for `paths --with`: with it, one more ServiceAccount gets to cluster-admin. |
| `data-loss.yaml` | Two volumes, and who can destroy their data, for `paths --to data-loss`. |
| `eks/` | An access entry and an `aws-auth` that let two IAM roles into the cluster, for `paths`. |
| `expected/` | The output of the commands below. |

## Reproduce expected/

```sh
kubectl agentguard audit -f examples/vulnerable-agent.yaml --iam-dir examples/iam --all-subjects            # audit.txt, exit code 2
kubectl agentguard audit -f examples/vulnerable-agent.yaml --iam-dir examples/iam --all-subjects -o json    # audit.json, exit code 2
kubectl agentguard audit -f examples/vulnerable-agent.yaml --iam-dir examples/iam --all-subjects -o yaml    # audit.yaml, exit code 2
kubectl agentguard audit -f examples/vulnerable-agent.yaml --iam-dir examples/iam --all-subjects -o sarif   # audit.sarif, exit code 2
kubectl agentguard explain agents/ai-agent -f examples/vulnerable-agent.yaml                                # explain.txt, exit code 0
kubectl agentguard paths agents/ai-agent -f examples/vulnerable-agent.yaml --iam-dir examples/iam            # paths.txt, exit code 0
kubectl agentguard paths --to cluster-admin -f examples/eks/aws-auth.yaml -f examples/vulnerable-agent.yaml --iam-dir examples/eks   # paths-eks.txt, exit code 0
kubectl agentguard paths --to cluster-admin -f examples/vulnerable-agent.yaml --with examples/change.yaml   # paths-with.txt, exit code 2
kubectl agentguard paths --to data-loss -f examples/data-loss.yaml                                          # paths-data-loss.txt, exit code 0
kubectl agentguard who-can delete pvc -n agents -f examples/vulnerable-agent.yaml                           # who-can.txt, exit code 0
kubectl agentguard suggest agents/ai-agent -f examples/vulnerable-agent.yaml                                # suggest.yaml, exit code 0
```

`audit.sarif` has the version `dev`; a binary from `make build` writes its own version there. Everything else is the same byte for byte.

A test compares these files with the output of the tool. After a change that is meant to change the output, write them again and review the diff:

```sh
make test PKG='./pkg/cmd/ -update' RUN=TestExamples
```

## The fixed agent

```sh
kubectl agentguard audit -f examples/fixed-agent.yaml --all-subjects
```

It prints `No findings in 1 audited subject; 0 subjects skipped` and exits with 0.
