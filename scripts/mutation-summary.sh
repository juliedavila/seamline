#!/bin/sh
# Turns the mutation tool's JSON result into a short Markdown report:
# totals, each package's numbers, and every change no test noticed.
set -eu
result="$1"
if [ ! -s "$result" ] || [ "$(jq '[.files[]?.mutations[]?] | length' "$result")" = 0 ]; then
  echo "No line that the mutation tool can change was touched."
  exit 0
fi
jq -r '
  def n(s): map(select(.status == s)) | length;
  [.files[] | .file_name as $f | .mutations[] | . + {file: $f, pkg: ($f | split("/") | .[:-1] | join("/"))}] as $m
  | "**\($m | n("KILLED")) caught, \($m | n("LIVED")) not noticed, \($m | n("NOT COVERED")) in lines this package'"'"'s own tests do not run.**",
    "",
    "| Package | Caught | Not noticed | Not run |",
    "| --- | --- | --- | --- |",
    ($m | group_by(.pkg)[] | "| `\(.[0].pkg)` | \(n("KILLED")) | \(n("LIVED")) | \(n("NOT COVERED")) |"),
    "",
    (if ($m | n("LIVED")) > 0 then
      "Changes no test noticed (the first 100):", "",
      ($m | map(select(.status == "LIVED")) | .[:100][] | "- `\(.file):\(.line)` \(.type)")
    else "Every change the tool made in tested lines was caught." end)
' "$result"
