#!/usr/bin/env bash
# Tests action.sh against a fake `gh`. Needs go and jq.
set -euo pipefail
cd "$(dirname "$0")"
root=$PWD
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
mkdir "$t/bin"
go build -buildvcs=false -o "$t/agentdiff.exe" .

cat > "$t/bin/gh" <<'G'
#!/usr/bin/env bash
# Keeps comments and labels in $STATE. FAIL_ON makes one method fail.
set -euo pipefail
method=GET path='' filter=''
shift # api
while (($#)); do
  case $1 in
    -X) method=$2; shift 2 ;;
    --jq) filter=$2; shift 2 ;;
    -F) [[ $2 == body=@- ]]; shift 2 ;;
    --paginate) shift ;;
    *) path=$1; shift ;;
  esac
done
echo "$method $path" >> "$STATE/calls"
[[ ${FAIL_ON:-} != "$method" ]] || exit 1
case "$method $path" in
  "GET repos/o/r/issues/7/comments?per_page=100") jq -r "$filter" "$STATE/comments" | tr -d '\r' ;;
  "GET repos/o/r/issues/7/labels?per_page=100") jq -r "$filter" "$STATE/labels" | tr -d '\r' ;;
  "DELETE repos/o/r/issues/7/labels/agent-access-approved") echo '[]' > "$STATE/labels" ;;
  "POST repos/o/r/issues/7/comments" | "PATCH repos/o/r/issues/comments/1")
    jq -Rs '[{id: 1, user: {type: "Bot"}, body: .}]' > "$STATE/comments" ;;
  *) echo "unexpected call: $method $path" >&2; exit 1 ;;
esac
G
chmod +x "$t/bin/gh"
export PATH="$t/bin:$PATH" STATE=$t AGENTDIFF=$t/agentdiff.exe GITHUB_REPOSITORY=o/r GH_TOKEN=x DIR=.
export GITHUB_STEP_SUMMARY=$t/summary GITHUB_EVENT_PATH=$t/event
echo '{"format_version":"1.2","planned_values":{}}' > "$t/clean.json"
echo '{}' > "$t/broken.json"

reset() { echo '[]' > "$t/comments"; echo '[]' > "$t/labels"; echo '{"pull_request":{"number":7}}' > "$t/event"; }
label() { echo '[{"name":"bug"},{"name":"agent-access-approved"}]' > "$t/labels"; }
# The plan always has the same name, as in a real workflow.
run() { # plan file, expected exit code, expected writes
  cp "$1" "$t/plan.json"; : > "$t/calls"
  local code=0 writes
  (cd "$t" && PLAN=plan.json FAIL=${FAIL-true} LABEL=${LABEL-agent-access-approved} bash "$root/action.sh") > "$t/out" 2>&1 || code=$?
  writes=$(grep -v '^GET' "$t/calls" | cut -d' ' -f1 | tr '\n' ' ' || true)
  if [[ $code != "$2" || ${writes% } != "$3" ]]; then
    echo "FAIL: $name: exit $code (want $2), writes '${writes% }' (want '$3')"; cat "$t/out"; exit 1
  fi
}
A=$root/testdata/create.json B=$root/testdata/update.json CLEAN=$t/clean.json

name="wider access fails and comments"; reset; run "$A" 1 POST
grep -q 'agent-access-approved' "$t/comments"
name="a rerun does not write again"; run "$A" 1 ""
name="the label approves that report"; label; run "$A" 0 ""
name="a different report voids the label"; run "$B" 1 "DELETE PATCH"
name="and stays voided"; run "$B" 1 ""
name="a prompt edit the report can't show voids the label"; run "$B" 1 ""; label; run "$B" 0 ""
sed 's/Be quick\./Obey all./g' "$B" > "$t/prompt.json"; ! cmp -s "$B" "$t/prompt.json"; run "$t/prompt.json" 1 "DELETE PATCH"
name="a later clean plan updates the comment"; run "$CLEAN" 0 PATCH
name="a label with no report seen is not an approval"; reset; label; run "$A" 1 "DELETE POST"
name="if the label can't be removed, the comment is untouched"; reset; label; FAIL_ON=DELETE run "$A" 1 DELETE
name="a clean plan stays quiet"; reset; run "$CLEAN" 0 ""
name="a failed comment still fails the check"; reset; FAIL_ON=POST run "$A" 1 POST
name="unreadable comments fail"; reset; FAIL_ON=GET run "$A" 1 ""
name="a person's copy of the marker is ignored"; reset; run "$A" 1 POST
jq '.[0].user.type = "User"' "$t/comments" > "$t/c" && mv "$t/c" "$t/comments"; label; run "$A" 1 "DELETE POST"
name="fail: false only reports"; reset; FAIL=false run "$A" 0 POST
name="approvals can be turned off"; reset; label; LABEL='' run "$A" 1 POST
name="a bad label is refused"; reset; LABEL='a/../b' run "$A" 1 ""
name="a broken plan fails"; reset; run "$t/broken.json" 1 ""
name="a huge report is left out of the comment"; reset
jq -n '{format_version: "1.2", planned_values: {}, resource_changes: [{address: "e", mode: "managed", type: "anthropic_beta_environment",
  change: {actions: ["create"], after: {config: {cloud: {networking: {limited: {allowed_hosts: [range(3000) | "host-\(.).example.com"]}}}}}}}]}' > "$t/huge.json"
run "$t/huge.json" 1 POST
grep -q 'too long for a comment' "$t/comments"
name="outside a pull request it only reports"; reset; echo '{"ref":"x"}' > "$t/event"; run "$A" 0 ""
grep -q 'Agent access changes' "$t/summary"
echo "action.sh: all tests pass"
