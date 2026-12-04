# A team cannot declare its way past the harness's own rules.
Output docs/assets/demo-4-floor-rule.gif
Set Shell bash
Set FontSize 19
Set Width 1400
Set Height 520
Set Padding 28
Set TypingSpeed 30ms
Set WaitTimeout 180s

Hide
Type "source docs/demo/setup.sh floor" Enter
Wait@180s /^\$$/
Show

Type "# The user list is admin only. A team edits its own declaration to let customers in." Enter
Sleep 1s
Type `jq '.paths["/admin/users"].get["x-seamline-allowed-personas"] += ["customer_basic"]' \` Enter
Type "  openapi.json > next.json" Enter
Sleep 1.5s
Type "seamline run -registry registry.json -key ticket.key -app orders-api \" Enter
Type `  -version 1.5.0 -commit $COMMIT -env local -openapi next.json > run.json; echo "exit code $?"` Enter
Wait+Screen@120s /exit code \d/
Sleep 2.5s
Type "# Blocked, with no flaw found. Why?" Enter
Sleep 1s
Type "jq '.gate.decision, .gate.intent.floor_violations' run.json" Enter
Sleep 6s
Type "# A floor rule belongs to the harness: /admin is for admin, whatever the app declares." Enter
Type "# No approval or suppression clears it. The declaration has to change." Enter
Sleep 6s
