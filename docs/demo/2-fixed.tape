# The fix ships and the same scan passes.
Output docs/assets/demo-2-fixed.gif
Set Shell bash
Set FontSize 19
Set Width 1400
Set Height 560
Set Padding 28
Set TypingSpeed 30ms
Set WaitTimeout 180s

Hide
Type "source docs/demo/setup.sh fixed" Enter
Wait@180s /^\$$/
Show

Type "# 1.4.0 was blocked on four findings. The team fixes them and ships 1.4.1." Enter
Sleep 1s
Type "seamline run -registry registry.json -key ticket.key -app orders-api \" Enter
Type `  -version 1.4.1 -commit $COMMIT -env local -openapi openapi.json > run.json; echo "exit code $?"` Enter
Wait+Screen@120s /exit code \d/
Sleep 2.5s
Type "# Exit code 0: the release may ship." Enter
Sleep 1s
Type "jq '{sign_in: .canary.status, scan: .status, findings, gate: .gate.decision}' run.json" Enter
Sleep 4s
Type "# A pass only counts if the plugins tested something. They did." Enter
Sleep 1s
Type `jq -r '.plugins[] | "\(.plugin): \(.status), \(.findings) findings"' run.json` Enter
Sleep 3s
Type "jq -c '.plugins[0].summary.operations_tested, .gate.untested_plugins' run.json" Enter
Sleep 6s
