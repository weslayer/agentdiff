#!/usr/bin/env bash
# Runs agentdiff on a plan, keeps one pull request comment up to date, and
# decides whether the check passes. Called by action.yml.
set -euo pipefail

die() { echo "::error::agentdiff: $*"; exit 1; }

[[ $FAIL == true || $FAIL == false ]] || die "fail must be true or false"
# The label goes into an API path, so keep it to characters that need no escaping.
[[ $LABEL =~ ^[A-Za-z0-9._-]*$ ]] || die "approval-label may only use letters, digits, '.', '_' and '-'"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

plan_json() {
  if [[ $PLAN == *.json ]]; then
    cat -- "$PLAN"
    return
  fi
  # setup-terraform's wrapper can add to stdout; terraform-bin is the real binary.
  local tf
  tf=$(command -v terraform-bin || command -v terraform || command -v tofu) || {
    echo "terraform or tofu not found" >&2
    return 1
  }
  "$tf" show -json "$PLAN"
}

# The JSON holds secrets in plain text, so it is piped and never written to disk.
status=0
plan_json | "$AGENTDIFF" -fail > "$tmp/report" || status=$?
[[ $status == 0 || $status == 2 ]] || die "could not read the plan"
# With pipefail, 2 could also come from plan_json. Only trust it with a report.
[[ -s $tmp/report ]] || die "could not read the plan"

cat "$tmp/report" >> "$GITHUB_STEP_SUMMARY"

pr=$("$AGENTDIFF" -pr-number < "$GITHUB_EVENT_PATH")
if [[ -z $pr ]]; then
  echo "Not a pull request: the report is in the job summary, and the check is not enforced."
  exit 0
fi

# An approval covers one exact report, identified by its hash.
hash=$(git hash-object --stdin < "$tmp/report")
# One comment per plan, for repositories with several Terraform directories.
key=$(printf '%s/%s' "$DIR" "$PLAN" | tr -c 'A-Za-z0-9._/' '_')
marker="<!-- agentdiff:$key "
issue="repos/$GITHUB_REPOSITORY/issues/$pr"

# Only trust comments by bots: anyone can write a comment with the marker.
old_id='' old_hash=''
comments=$(gh api --paginate "$issue/comments?per_page=100" --jq \
  ".[] | select(.user.type == \"Bot\" and (.body | startswith(\"$marker\"))) | \"\(.id) \(.body | split(\" \")[2])\"") ||
  die "could not read the pull request's comments. Does the job have 'pull-requests: write'?"
read -r old_id old_hash <<< "$comments" || true

approved=false
if [[ $status == 2 && -n $LABEL ]]; then
  # Not "$issue" itself: in private repositories that also needs `issues: read`.
  labels=$(gh api "$issue/labels?per_page=100" --jq '.[].name') || die "could not read the pull request's labels"
  if grep -Fxq -- "$LABEL" <<< "$labels"; then
    if [[ $old_hash == "$hash" ]]; then
      approved=true
    else
      # Remove the label before updating the comment. The other order would let
      # a failure here approve a report that nobody has seen.
      gh api -X DELETE "$issue/labels/$LABEL" > /dev/null || die "could not remove the outdated label $LABEL"
      echo "::warning::agentdiff: the report changed, so the earlier approval was removed"
    fi
  fi
fi

if [[ $old_hash != "$hash" && ( -n $old_id || $status == 2 ) ]]; then
  {
    echo "$marker$hash -->"
    # GitHub refuses comments over 65,536 characters.
    if [[ $(wc -c < "$tmp/report") -gt 60000 ]]; then
      echo "The report is too long for a comment. Read all of it in the job summary."
    else
      cat "$tmp/report"
    fi
    if [[ $status == 2 && $FAIL == true && -n $LABEL ]]; then
      printf '\n---\nTo approve exactly this report, add the label `%s`. If the report changes, the label is removed.\n' "$LABEL"
    fi
  } > "$tmp/comment"
  if [[ -n $old_id ]]; then
    gh api -X PATCH "repos/$GITHUB_REPOSITORY/issues/comments/$old_id" -F body=@- < "$tmp/comment" > /dev/null
  else
    gh api -X POST "$issue/comments" -F body=@- < "$tmp/comment" > /dev/null
  fi || echo "::warning::agentdiff: could not write the comment. The report is in the job summary."
fi

if [[ $status == 0 ]]; then
  echo "No wider access found."
elif [[ $approved == true ]]; then
  echo "Access gets wider, and the label $LABEL approves it."
elif [[ $FAIL == false ]]; then
  echo "::warning::agentdiff: agent access gets wider or can't be determined"
else
  die "agent access gets wider or can't be determined. See the pull request comment or the job summary."
fi
