#!/usr/bin/env bash
# =============================================================================
# verify.sh -- pre-commit verification for this repository.
#
#   verify.sh                 check the staged change, then run the host tests
#   verify.sh --msg "<text>"  check a commit message
#
# Exit code: 0 = pass (warnings possible), 1 = blocked.
#
# What it checks:
#   - something is staged
#   - no key material, no file over 1 MB, no conflict markers in the change
#   - staged shell scripts parse (sh -n / bash -n)
#   - tests/run-host-tests.sh and tests/installer/run-installer-tests.sh pass
#
# The tests run against the working tree, not the index. A file that is
# modified but not staged is therefore tested as modified; the script warns
# when the two differ.
#
# .verify-allowlist (optional): exact paths exempt from the key-material and
# size checks, one per line.
#
# There is deliberately no option to skip a check.
# =============================================================================
set -u

if locale -a 2>/dev/null | grep -qiE '^c\.utf-?8$'; then
  export LC_ALL=C.UTF-8
else
  export LC_ALL=en_US.UTF-8
fi

WARN=0
pass() { echo "ok    [$1] ${2:-passed}"; }
warn() { echo "warn  [$1] $2"; WARN=$((WARN + 1)); }
fail() { echo "FAIL  [$1] $2"; echo; echo "-> blocked: fix the above and run again."; exit 1; }

TYPES='feat|fix|refactor|chore|style|docs|test|perf|ci|build|revert'
SUBJECT_MAX=72

if [ "${1:-}" = "--msg" ]; then
  MSG="${2:-}"
  [ -n "$MSG" ] || fail "message" "empty"
  subject=$(printf '%s\n' "$MSG" | head -n 1)
  printf '%s' "$subject" | grep -Eq "^(${TYPES})(\([a-z0-9._/-]+\))?!?: [^ ].*$" \
    || fail "message" "not '<type>(<scope>): <subject>' -- \"$subject\""
  len=$(printf '%s' "$subject" | wc -m | tr -d ' ')
  [ "$len" -le "$SUBJECT_MAX" ] || fail "message" "subject is $len characters (max $SUBJECT_MAX)"
  printf '%s' "$subject" | grep -Eq '[.。]$' && fail "message" "subject ends with a full stop"
  [ -z "$(printf '%s\n' "$MSG" | sed -n '2p')" ] || fail "message" "no blank line after the subject"
  pass "message" "\"$subject\""
  exit 0
fi
[ -z "${1:-}" ] || { echo "unknown option: $1"; exit 1; }

ROOT=$(git rev-parse --show-toplevel 2>/dev/null) || fail "env" "not a git repository"
cd "$ROOT" || exit 1

# --- 1. scope ----------------------------------------------------------------
git diff --cached --quiet && fail "scope" "nothing is staged"
CHANGED=$(git diff --cached --name-only --diff-filter=ACMR)
pass "scope" "$(git diff --cached --name-only | wc -l | tr -d ' ') staged file(s)"

# --- 2. safety ---------------------------------------------------------------
SENSITIVE_RE='(^|/)(\.env(\.[^/]+)?|[^/]+\.(jks|keystore|p12|pk8|pem|key|p8)|key\.properties|service[-_]account[^/]*\.json)$'
SENSITIVE_OK_RE='(^|/)\.env\.(example|sample|template)$'
MAX_FILE_BYTES=1048576
ALLOWLIST=""
[ -f .verify-allowlist ] && ALLOWLIST=$(grep -Ev '^[[:space:]]*(#|$)' .verify-allowlist)
is_allowed() { [ -n "$ALLOWLIST" ] && printf '%s\n' "$ALLOWLIST" | grep -Fxq "$1"; }

problems=""
while IFS= read -r f; do
  [ -n "$f" ] || continue
  is_allowed "$f" && continue
  if printf '%s' "$f" | grep -Eq "$SENSITIVE_RE" \
      && ! printf '%s' "$f" | grep -Eq "$SENSITIVE_OK_RE"; then
    problems="${problems}key material: $f"$'\n'
  fi
  sz=$(git cat-file -s ":$f" 2>/dev/null || echo 0)
  if [ "$sz" -gt "$MAX_FILE_BYTES" ]; then
    problems="${problems}large file ($((sz / 1024)) KB): $f"$'\n'
  fi
done <<< "$CHANGED"
markers=$(git diff --cached --check 2>/dev/null | grep -i 'conflict marker' || true)
[ -n "$markers" ] && problems="${problems}conflict markers:"$'\n'"${markers}"$'\n'
if [ -n "$problems" ]; then
  printf '%s' "$problems" | sed 's/^/      /'
  fail "safety" "the staged change contains something that must not be committed"
fi
pass "safety"

# --- 3. shell syntax ---------------------------------------------------------
bad=""
while IFS= read -r f; do
  [ -n "$f" ] && [ -f "$f" ] || continue
  case "$f" in
    scripts/update-binary|scripts/update-binary-cleanup) sh -n "$f" 2>&1 || bad="$bad $f" ;;
    *.sh) bash -n "$f" 2>&1 || bad="$bad $f" ;;
  esac
done <<< "$CHANGED"
[ -z "$bad" ] || fail "shell" "does not parse:$bad"
pass "shell"

# --- 4. tests ----------------------------------------------------------------
unstaged=$(git diff --name-only -- $CHANGED 2>/dev/null)
[ -z "$unstaged" ] || warn "tests" "tested as on disk, which differs from what is staged: $(echo $unstaged)"

if [ -z "${ANDROID_SDK:-}" ] && [ -d "$HOME/Library/Android/sdk" ]; then
  export ANDROID_SDK="$HOME/Library/Android/sdk"
fi
LOG=$(mktemp "${TMPDIR:-/tmp}/joan-verify.XXXXXX")
run() {  # run <label> <command...>
  local label="$1"; shift
  if ! "$@" > "$LOG" 2>&1; then
    grep -nE 'FAIL|error:|Exception' "$LOG" | head -30 | sed 's/^/      /'
    echo "      (full output: $LOG)"
    fail "$label" "failed"
  fi
  if grep -qE '(^|[^_A-Z])FAIL( |:)' "$LOG"; then
    grep -nE '(^|[^_A-Z])FAIL( |:)' "$LOG" | head -30 | sed 's/^/      /'
    echo "      (full output: $LOG)"
    fail "$label" "exit 0 but a check reported FAIL"
  fi
  pass "$label"
}
run "installer tests" bash tests/installer/run-installer-tests.sh
run "host tests" bash tests/run-host-tests.sh
rm -f "$LOG"

echo
if [ "$WARN" -gt 0 ]; then echo "-> passed ($WARN warning(s))"; else echo "-> passed"; fi
exit 0
