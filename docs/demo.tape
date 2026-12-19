# A demo, for https://github.com/charmbracelet/vhs. It runs offline on
# examples/ and needs no cluster. To render it to docs/demo.gif, from the root
# of the repository:
#   make build-linux
#   docker run --rm -v "$PWD":/vhs \
#     -v "$PWD/bin/kubectl-agentguard-linux":/usr/local/bin/kubectl-agentguard:ro \
#     ghcr.io/charmbracelet/vhs docs/demo.tape
Output docs/demo.gif
Set Shell "bash"
Set FontSize 14
Set Width 1600
Set Height 900
Set Theme "GitHub Dark"
Set TypingSpeed 35ms
Set Padding 20

Hide
Type "export PS1='$ ' && clear" Enter
Show

Type "kubectl-agentguard audit -f examples/vulnerable-agent.yaml --iam-dir examples/iam --all-subjects" Sleep 400ms Enter
Wait+Screen@30s /10 findings/
Sleep 8s
Type "clear" Enter

Type "kubectl-agentguard explain agents/ai-agent -f examples/vulnerable-agent.yaml" Sleep 400ms Enter
Wait+Screen@30s /Findings:/
Sleep 8s
Type "clear" Enter

Type "kubectl-agentguard suggest agents/ai-agent -f examples/vulnerable-agent.yaml | head -n 35" Sleep 400ms Enter
Wait+Screen@30s /kind: Role/
Sleep 8s
Type "clear" Enter

Type "kubectl-agentguard audit -f examples/fixed-agent.yaml --all-subjects" Sleep 400ms Enter
Wait+Screen@30s /No findings/
Sleep 4s
