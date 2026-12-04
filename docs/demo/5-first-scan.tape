# A new app's first scan waits for security's approval.
Output docs/assets/demo-5-first-scan.gif
Set Shell bash
Set FontSize 19
Set Width 1400
Set Height 630
Set Padding 28
Set TypingSpeed 30ms
Set WaitTimeout 180s

Hide
Type "source docs/demo/setup.sh first-scan" Enter
Wait@180s /^\$$/
Show

Type "# A new app's first scan. Nobody has approved who may call what." Enter
Sleep 1s
Type "seamline run -registry registry.json -key ticket.key -app orders-api \" Enter
Type `  -version 1.0.0 -commit $COMMIT -env local -openapi openapi.json > run.json; echo "exit code $?"` Enter
Wait+Screen@120s /exit code \d/
Sleep 2.5s
Type "# Exit code 4: held for review. Nothing was found; nothing was approved either." Enter
Sleep 1s
Type "jq '{gate: .gate.decision, findings, document: .gate.intent.document_sha256}' run.json" Enter
Sleep 5s
Type "# Security reads the declarations, then approves that exact document in the registry." Enter
Sleep 1s
Type `jq --arg sha $(jq -r .gate.intent.document_sha256 run.json) '.apps["orders-api"].gate.intent_approvals` Space
Type `+= [{document_sha256: $sha, approved_by: "security-lead", reason: "first document"}]' \` Enter
Type "  registry.json > approved.json" Enter
Sleep 2s
Type "# The same run is judged again. Nothing is rescanned." Enter
Sleep 1s
Type `seamline gate -registry approved.json -run seamline-runs/* > gate.json; echo "exit code $?"` Enter
Wait+Screen@60s /exit code 0|exit code [1-9]\n.*\n.*exit code \d/
Sleep 2s
Type "jq '{decision, approved_by: .intent.approved_by}' gate.json" Enter
Sleep 6s
