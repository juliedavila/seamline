# A release with flaws is blocked.
Output docs/assets/demo-1-blocked.gif
Set Shell bash
Set FontSize 19
Set Width 1400
Set Height 820
Set Padding 28
Set TypingSpeed 30ms
Set WaitTimeout 120s

Hide
Type "source docs/demo/setup.sh blocked" Enter
Wait@120s /^\$/
Show

Type "# Release 1.4.0 of orders-api is ready. Scan it before it ships." Enter
Sleep 1s
Type "seamline run -registry registry.json -key ticket.key -app orders-api \" Enter
Type `  -version 1.4.0 -commit $COMMIT -env local -openapi openapi.json > run.json; echo "exit code $?"` Enter
Wait+Screen@120s /exit code \d/
Sleep 2.5s
Type "# Exit code 3: the gate blocked the release. What did the scan see?" Enter
Sleep 1s
Type "jq '{sign_in: .canary.status, scan: .status, findings, gate: .gate.decision}' run.json" Enter
Sleep 4s
Type `jq -r '.gate.blocking[] | "\(.plugins[0]): \(.title)"' run.json` Enter
Sleep 4s
Type "# Each finding comes with the requests that prove it." Enter
Sleep 1s
Type "cat seamline-runs/*/persona-swap/work/out/evidence/*/exchange.txt" Enter
Sleep 7s
