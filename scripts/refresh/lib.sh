# shellcheck shell=bash
# Variables set here are read by the scripts that source this file.
# shellcheck disable=SC2034
#
# Shared by the cassette-refresh provision and sweep scripts
# (docs/claude/cassette-refresh.md). Sourced, never run.
#
# Every resource the refresh creates carries four tags (GCP: labels):
#   sigcomply-e2e=cassette-refresh   the only thing the sweepers select on
#   sigcomply-e2e-run=<run id>       the GitHub run that created it
#   sigcomply-e2e-created=<unix>     when
#   sigcomply-e2e-expires=<unix>     created + REFRESH_TTL
# The sweepers delete only resources with the first tag, and only once they
# are past their expiry or older than --age, or when a teardown names their
# run with --run-id and --age 0.

REFRESH_TAG_NAME="sigcomply-e2e"
REFRESH_TAG_VALUE="cassette-refresh"
REFRESH_RUN_TAG="sigcomply-e2e-run"
REFRESH_CREATED_TAG="sigcomply-e2e-created"
REFRESH_EXPIRES_TAG="sigcomply-e2e-expires"
# Three hours: the provision, record and teardown jobs time out well inside it.
REFRESH_TTL="${REFRESH_TTL:-10800}"

die() {
  echo "::error::$*" >&2
  exit 1
}

is_uint() {
  case "${1:-}" in
    '' | *[!0-9]*) return 1 ;;
  esac
  return 0
}

# now: the clock, overridable so the tests are deterministic.
now() {
  if [ -n "${SWEEP_NOW:-}" ]; then
    echo "$SWEEP_NOW"
  else
    date -u +%s
  fi
}

# refresh_init: checks REFRESH_RUN_ID and sets the tag values and the name
# suffix for globally unique names (Azure SQL, Cosmos, Cloud SQL, whose
# names also stay reserved for a while after deletion). The suffix is
# derived from the run ID, so every job of a run computes the same one, and
# scripts/cassettescrub removes it from the recorded cassettes.
refresh_init() {
  is_uint "${REFRESH_RUN_ID:-}" || die "REFRESH_RUN_ID must be the numeric GitHub run ID"
  REFRESH_CREATED="$(now)"
  REFRESH_EXPIRES=$((REFRESH_CREATED + REFRESH_TTL))
  REFRESH_SUFFIX="$(refresh_suffix "$REFRESH_RUN_ID")"
}

refresh_suffix() {
  local sum
  if command -v sha256sum >/dev/null 2>&1; then
    sum="$(printf '%s' "$1" | sha256sum)"
  else
    sum="$(printf '%s' "$1" | shasum -a 256)"
  fi
  printf '%s' "${sum:0:8}"
}

# random_password: for database admin users nobody ever logs in as. Never
# printed. The fixed tail satisfies every provider's complexity rule.
random_password() {
  printf '%sAa1-' "$(openssl rand -hex 16)"
}

# error_codes: the vendor error codes in a CLI's error text on stdin, comma
# separated. The log is public and the full text can name an account, a
# subscription or an identity, so only these fixed shapes are printed.
error_codes() {
  { grep -oE '\([A-Za-z_]+\)|Code: [A-Za-z_]+|AADSTS[0-9]+' || true; } |
    sed -E 's/^\(|\)$|^Code: //g' | sort -u | paste -sd, -
}

# wait_for <description> <timeout seconds> <wanted state> <command...>:
# runs the command (which prints a state) until it prints the wanted state.
# A state in WAIT_FAIL_STATES (space separated) fails at once. A timeout
# names the last error code, so a denied call does not look like a slow one.
wait_for() {
  local desc="$1" timeout="$2" want="$3" state deadline err codes
  shift 3
  err="$(mktemp)"
  deadline=$(($(now) + timeout))
  while :; do
    state="$("$@" 2>"$err" || true)"
    if [ "$state" = "$want" ]; then
      rm -f "$err"
      echo "$desc: $state"
      return 0
    fi
    case " ${WAIT_FAIL_STATES:-} " in
      *" $state "*) die "$desc: $state" ;;
    esac
    if [ "$(now)" -ge "$deadline" ]; then
      codes="$(error_codes <"$err")"
      die "$desc: still '${state:-unknown}' after ${timeout}s${codes:+ (last error: $codes)}"
    fi
    sleep "${WAIT_POLL:-20}"
  done
}

# ---------------------------------------------------------------------------
# Sweeper core. A provider script defines:
#   sweep_list    prints one line per resource that carries
#                 sigcomply-e2e=cassette-refresh and still exists, fields
#                 separated by the unit separator (\x1f; a tab would merge
#                 empty fields when read):
#                 kind  id  run  created  expires  extra  label
#                 (label is what the log shows: never an ARN or a resource
#                 ID that holds an account, project or subscription ID)
#   sweep_delete  <kind> <id> <extra>: deletes one resource. Returns
#                 SWEEP_LATER when it must wait for another one to go first
#                 (sweep_pass clears SWEEP_BLOCKED before each pass, for the
#                 script to note that)
#   SWEEP_GONE    an ERE matching the CLI's "already gone" errors
# and then calls sweep_main "$@".

SWEEP_USAGE="usage: $(basename "$0") [--force] [--run-id ID] [--age SECONDS] [--wait-gone SECONDS]

Deletes resources tagged ${REFRESH_TAG_NAME}=${REFRESH_TAG_VALUE} that are past
their ${REFRESH_EXPIRES_TAG} time or older than --age (default ${REFRESH_TTL}).
Without --force it only prints what it would delete.
  --run-id ID       only resources of that run
  --age 0           every resource of that run, whatever its age (needs --run-id)
  --wait-gone SECS  then wait until none of the run's resources is left;
                    exit 1 if some are still there after SECS (needs --run-id)"

sweep_main() {
  SWEEP_FORCE=0
  SWEEP_RUN_ID=""
  SWEEP_AGE="$REFRESH_TTL"
  SWEEP_WAIT=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --force) SWEEP_FORCE=1 ;;
      --run-id)
        [ "$#" -ge 2 ] || die "--run-id needs a value"
        SWEEP_RUN_ID="$2"
        shift
        ;;
      --age)
        [ "$#" -ge 2 ] || die "--age needs a value"
        SWEEP_AGE="$2"
        shift
        ;;
      --wait-gone)
        [ "$#" -ge 2 ] || die "--wait-gone needs a value"
        SWEEP_WAIT="$2"
        shift
        ;;
      -h | --help)
        echo "$SWEEP_USAGE"
        return 0
        ;;
      *) die "unknown argument: $1 ($SWEEP_USAGE)" ;;
    esac
    shift
  done
  if [ -n "$SWEEP_RUN_ID" ] && ! is_uint "$SWEEP_RUN_ID"; then
    die "--run-id must be a numeric GitHub run ID"
  fi
  is_uint "$SWEEP_AGE" || die "--age must be a whole number of seconds"
  # --age 0 without a run would delete a refresh that is still recording.
  if [ "$SWEEP_AGE" = 0 ] && [ -z "$SWEEP_RUN_ID" ]; then
    die "--age 0 needs --run-id"
  fi
  if [ -n "$SWEEP_WAIT" ]; then
    is_uint "$SWEEP_WAIT" || die "--wait-gone must be a whole number of seconds"
    [ -n "$SWEEP_RUN_ID" ] || die "--wait-gone needs --run-id"
  fi

  local mode="dry run" rc=0
  # With --wait-gone the wait retries what the first pass could not delete,
  # so its verdict is the one that counts.
  [ "$SWEEP_FORCE" = 1 ] && mode="deleting"
  echo "== cassette-refresh sweep: ${mode}, run ${SWEEP_RUN_ID:-any}, age >= ${SWEEP_AGE}s =="
  sweep_pass || rc=1
  if [ -n "$SWEEP_WAIT" ]; then
    rc=0
    sweep_wait_gone "$SWEEP_WAIT" || rc=1
  fi
  return "$rc"
}

# sweep_decide <run> <created> <expires>: exit 0 when the resource may be
# deleted; otherwise prints why not.
sweep_decide() {
  local run="$1" created="$2" expires="$3" t
  if [ -n "$SWEEP_RUN_ID" ] && [ "$run" != "$SWEEP_RUN_ID" ]; then
    echo "another run"
    return 1
  fi
  [ "$SWEEP_AGE" = 0 ] && return 0
  t="$(now)"
  if is_uint "$expires" && [ "$t" -ge "$expires" ]; then
    return 0
  fi
  if is_uint "$created" && [ $((t - created)) -ge "$SWEEP_AGE" ]; then
    return 0
  fi
  if ! is_uint "$created" && ! is_uint "$expires"; then
    echo "no created or expires tag, age unknown"
    return 1
  fi
  echo "too young"
  return 1
}

sweep_listing() {
  local out
  out="$(mktemp)"
  if ! sweep_list >"$out"; then
    rm -f "$out"
    die "listing the tagged resources failed; nothing was deleted"
  fi
  cat "$out"
  rm -f "$out"
}

SWEEP_LATER=75

sweep_pass() {
  local listing kind id run created expires extra label why err code codes failed=0 later=0 n=0
  SWEEP_BLOCKED=""
  listing="$(sweep_listing)" || return 1
  err="$(mktemp)"
  while IFS=$'\x1f' read -r kind id run created expires extra label; do
    [ -n "$kind" ] || continue
    label="${label:-$id}"
    if ! why="$(sweep_decide "$run" "$created" "$expires")"; then
      echo "  keep    $kind $label ($why)"
      continue
    fi
    n=$((n + 1))
    if [ "$SWEEP_FORCE" != 1 ]; then
      echo "  [dry run] would delete $kind $label"
      continue
    fi
    echo "  delete  $kind $label"
    code=0
    sweep_delete "$kind" "$id" "$extra" >/dev/null 2>"$err" || code=$?
    if [ "$code" = "$SWEEP_LATER" ]; then
      echo "    later: something that uses it is still being deleted"
      n=$((n - 1))
      later=$((later + 1))
    elif [ "$code" != 0 ]; then
      if grep -Eq "$SWEEP_GONE" "$err"; then
        echo "    already gone"
      else
        codes="$(error_codes <"$err")"
        echo "::warning::deleting $kind $label failed${codes:+ ($codes)}"
        failed=$((failed + 1))
      fi
    fi
  done <<<"$listing"
  rm -f "$err"
  if [ "$SWEEP_FORCE" = 1 ]; then
    echo "== ${n} resource(s) deleted, ${failed} failed, ${later} left for later =="
  else
    echo "== ${n} resource(s) would be deleted (dry run; pass --force) =="
  fi
  [ "$failed" = 0 ]
}

# sweep_wait_gone <timeout>: waits until nothing of the run is listed. With
# --force it deletes again every SWEEP_RETRY seconds: a resource can refuse
# deletion while it is still being created, and some wait for another to go.
sweep_wait_gone() {
  local timeout="$1" deadline left retry_at
  deadline=$(($(now) + timeout))
  retry_at=$(($(now) + ${SWEEP_RETRY:-120}))
  while :; do
    left="$(sweep_listing | awk -F '\037' -v run="$SWEEP_RUN_ID" '$3 == run { print $1 " " ($7 != "" ? $7 : $2) }')" || return 1
    if [ -z "$left" ]; then
      echo "== nothing of run ${SWEEP_RUN_ID} is left =="
      return 0
    fi
    if [ "$(now)" -ge "$deadline" ]; then
      echo "::error::run ${SWEEP_RUN_ID} still has resources after ${timeout}s:"
      printf '  %s\n' "$left"
      return 1
    fi
    sleep "${SWEEP_POLL:-30}"
    if [ "$SWEEP_FORCE" = 1 ] && [ "$(now)" -ge "$retry_at" ]; then
      sweep_pass || true
      retry_at=$(($(now) + ${SWEEP_RETRY:-120}))
    fi
  done
}
