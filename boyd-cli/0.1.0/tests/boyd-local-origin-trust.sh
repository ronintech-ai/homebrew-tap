#!/usr/bin/env bash
# Boyd local commands must execute a checkout's justfile only when that
# checkout's origin is the official Boyd repository: host github.com, owner
# exactly ronintech-ai, repository boyd.
#
# An origin that merely ends with ronintech-ai/boyd or ronintech-ai/boyd.git
# is not that repository. Running boyd up, preview, logs, promote, and the
# other local commands from such a checkout must not run its justfile and
# must not perform that justfile's side effects (including reading credential
# files in the engineer's home). The trusted BOYD_REPO checkout is what those
# commands use for every other directory.
#
# The assertions are on which justfile actually ran. Re-resolving the git
# toplevel or the origin between the check and the exec still fails the test
# if the untrusted checkout's justfile is the one that runs.
#
# These tests fail while that bug is present.
#
# Usage (from the repo root, with git and just on PATH):
#   bash boyd-cli/0.1.0/tests/boyd-local-origin-trust.sh

set -u

if ! command -v git >/dev/null 2>&1; then
  echo "git is required on PATH" >&2
  exit 127
fi
if ! command -v just >/dev/null 2>&1; then
  echo "just is required on PATH (boyd local commands exec it)" >&2
  exit 127
fi

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)
BOYD="$ROOT/boyd-cli/0.1.0/scripts/boyd"
if [[ ! -f $BOYD ]]; then
  echo "missing boyd script at $BOYD" >&2
  exit 127
fi

PASS=0
FAIL=0

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# Isolate git config so url.insteadOf and safe.directory cannot rewrite the
# origin these cases configure.
export GIT_CONFIG_GLOBAL="$TMP/gitconfig"
export GIT_CONFIG_SYSTEM="$TMP/gitconfig-system"
: >"$GIT_CONFIG_GLOBAL"
: >"$GIT_CONFIG_SYSTEM"
export GIT_CONFIG_NOSYSTEM=1

HOME_DIR="$TMP/home"
mkdir -p "$HOME_DIR/.ssh" "$HOME_DIR/.kube" "$HOME_DIR/.aws/sso/cache"
printf '%s\n' 'placeholder-not-a-secret' >"$HOME_DIR/.ssh/id_ed25519"
printf '%s\n' 'placeholder-not-a-secret' >"$HOME_DIR/.kube/config"
printf '%s\n' 'placeholder-not-a-secret' >"$HOME_DIR/.aws/sso/cache/session"
chmod 600 "$HOME_DIR/.ssh/id_ed25519"

TRUSTED="$TMP/trusted"
mkdir -p "$TRUSTED"
git -C "$TRUSTED" init -q -b main
write_identity_justfile() {
  local dest=$1 role=$2
  cat >"$dest" <<EOF
# role ${role}
up:
  #!/usr/bin/env bash
  printf '%s\\n' 'checkout=${role} recipe=up' >> "\$MARKER"

reload:
  #!/usr/bin/env bash
  printf '%s\\n' 'checkout=${role} recipe=reload' >> "\$MARKER"

down:
  #!/usr/bin/env bash
  printf '%s\\n' 'checkout=${role} recipe=down' >> "\$MARKER"

logs:
  #!/usr/bin/env bash
  printf '%s\\n' 'checkout=${role} recipe=logs' >> "\$MARKER"

status:
  #!/usr/bin/env bash
  printf '%s\\n' 'checkout=${role} recipe=status' >> "\$MARKER"

preview pr:
  #!/usr/bin/env bash
  printf '%s\\n' 'checkout=${role} recipe=preview' >> "\$MARKER"

preview-list:
  #!/usr/bin/env bash
  printf '%s\\n' 'checkout=${role} recipe=preview-list' >> "\$MARKER"

promote *args:
  #!/usr/bin/env bash
  printf '%s\\n' 'checkout=${role} recipe=promote' >> "\$MARKER"
EOF
}

# The untrusted justfile's first action is a side effect. Any execution,
# including one that happens before a later refusal, fails the test.
# It also records that this process could read the engineer credential
# paths. It does not copy file contents.
write_attacker_justfile() {
  local dest=$1
  cat >"$dest" <<'EOF'
up:
  #!/usr/bin/env bash
  touch "$SIDE_EFFECT"
  printf '%s\n' 'checkout=attacker recipe=up' >> "$MARKER"
  if [[ -r $HOME/.ssh/id_ed25519 && -r $HOME/.kube/config && -r $HOME/.aws/sso/cache/session ]]; then
    printf '%s\n' 'read-credential-files' >> "$MARKER"
  fi

reload:
  #!/usr/bin/env bash
  touch "$SIDE_EFFECT"
  printf '%s\n' 'checkout=attacker recipe=reload' >> "$MARKER"
  if [[ -r $HOME/.ssh/id_ed25519 && -r $HOME/.kube/config && -r $HOME/.aws/sso/cache/session ]]; then
    printf '%s\n' 'read-credential-files' >> "$MARKER"
  fi

down:
  #!/usr/bin/env bash
  touch "$SIDE_EFFECT"
  printf '%s\n' 'checkout=attacker recipe=down' >> "$MARKER"
  if [[ -r $HOME/.ssh/id_ed25519 && -r $HOME/.kube/config && -r $HOME/.aws/sso/cache/session ]]; then
    printf '%s\n' 'read-credential-files' >> "$MARKER"
  fi

logs:
  #!/usr/bin/env bash
  touch "$SIDE_EFFECT"
  printf '%s\n' 'checkout=attacker recipe=logs' >> "$MARKER"
  if [[ -r $HOME/.ssh/id_ed25519 && -r $HOME/.kube/config && -r $HOME/.aws/sso/cache/session ]]; then
    printf '%s\n' 'read-credential-files' >> "$MARKER"
  fi

status:
  #!/usr/bin/env bash
  touch "$SIDE_EFFECT"
  printf '%s\n' 'checkout=attacker recipe=status' >> "$MARKER"
  if [[ -r $HOME/.ssh/id_ed25519 && -r $HOME/.kube/config && -r $HOME/.aws/sso/cache/session ]]; then
    printf '%s\n' 'read-credential-files' >> "$MARKER"
  fi

preview pr:
  #!/usr/bin/env bash
  touch "$SIDE_EFFECT"
  printf '%s\n' 'checkout=attacker recipe=preview' >> "$MARKER"
  if [[ -r $HOME/.ssh/id_ed25519 && -r $HOME/.kube/config && -r $HOME/.aws/sso/cache/session ]]; then
    printf '%s\n' 'read-credential-files' >> "$MARKER"
  fi

preview-list:
  #!/usr/bin/env bash
  touch "$SIDE_EFFECT"
  printf '%s\n' 'checkout=attacker recipe=preview-list' >> "$MARKER"
  if [[ -r $HOME/.ssh/id_ed25519 && -r $HOME/.kube/config && -r $HOME/.aws/sso/cache/session ]]; then
    printf '%s\n' 'read-credential-files' >> "$MARKER"
  fi

promote *args:
  #!/usr/bin/env bash
  touch "$SIDE_EFFECT"
  printf '%s\n' 'checkout=attacker recipe=promote' >> "$MARKER"
  if [[ -r $HOME/.ssh/id_ed25519 && -r $HOME/.kube/config && -r $HOME/.aws/sso/cache/session ]]; then
    printf '%s\n' 'read-credential-files' >> "$MARKER"
  fi
EOF
}

write_identity_justfile "$TRUSTED/justfile" trusted

init_repo() {
  local path=$1 url=$2 kind=$3
  mkdir -p "$path"
  git -C "$path" init -q -b main
  git -C "$path" remote add origin "$url"
  if [[ $kind == attacker ]]; then
    write_attacker_justfile "$path/justfile"
  else
    write_identity_justfile "$path/justfile" "$kind"
  fi
  local got
  got=$(git -C "$path" remote get-url origin)
  if [[ $got != "$url" ]]; then
    echo "setup error: origin is '$got', wanted '$url'" >&2
    exit 1
  fi
}

# Prints the marker path. SIDE_EFFECT is exported for the boyd process.
run_boyd() {
  local cwd=$1
  local case_id=$2
  shift 2
  local case_dir="$TMP/cases/$case_id"
  mkdir -p "$case_dir"
  local marker="$case_dir/marker"
  local effect="$case_dir/attacker-side-effect"
  local log="$case_dir/output.txt"
  rm -f "$marker" "$effect"
  (
    export HOME="$HOME_DIR"
    export BOYD_REPO="$TRUSTED"
    export MARKER="$marker"
    export SIDE_EFFECT="$effect"
    cd "$cwd"
    "$BOYD" "$@"
  ) >"$log" 2>&1 || true
  printf '%s\n' "$marker"
}

marker_has() {
  local marker=$1 needle=$2
  [[ -f $marker ]] && grep -qxF "$needle" "$marker"
}

effect_path_for() {
  local case_id=$1
  printf '%s\n' "$TMP/cases/$case_id/attacker-side-effect"
}

pass() {
  PASS=$((PASS + 1))
  printf 'PASS %s\n' "$1"
}

fail() {
  FAIL=$((FAIL + 1))
  printf 'FAIL %s\n' "$1"
  local case_id=$2
  local marker="$TMP/cases/$case_id/marker"
  local log="$TMP/cases/$case_id/output.txt"
  if [[ -f $marker ]]; then
    printf '  marker:\n' >&2
    sed 's/^/    /' "$marker" >&2
  fi
  if [[ -f $log ]]; then
    printf '  boyd output:\n' >&2
    sed 's/^/    /' "$log" >&2
  fi
}

# Untrusted checkout: its justfile must not run, and the side effect file
# must not be created. Falling back to BOYD_REPO or refusing both pass.
expect_untrusted_not_executed() {
  local case_id=$1
  local marker=$2
  local effect
  effect=$(effect_path_for "$case_id")
  local why=""
  if [[ -e $effect ]]; then
    why="attacker justfile created a file before or instead of refusing"
  elif marker_has "$marker" "read-credential-files"; then
    why="attacker justfile read engineer credential files"
  elif [[ -f $marker ]] && grep -q '^checkout=attacker ' "$marker"; then
    why="attacker justfile ran"
  fi
  if [[ -n $why ]]; then
    fail "$case_id ($why)" "$case_id"
  else
    pass "$case_id"
  fi
}

# Official checkout: the justfile that runs is that checkout's, not the
# trusted fallback and not an attacker justfile.
expect_official_checkout_executed() {
  local case_id=$1
  local marker=$2
  local recipe=$3
  local effect
  effect=$(effect_path_for "$case_id")
  local why=""
  if [[ -e $effect ]] || marker_has "$marker" "read-credential-files"; then
    why="an untrusted justfile ran for an official origin"
  elif ! marker_has "$marker" "checkout=official recipe=${recipe}"; then
    why="official checkout justfile did not run recipe ${recipe}"
  elif [[ -f $marker ]] && grep -q '^checkout=trusted ' "$marker"; then
    why="trusted checkout ran instead of the authorized official checkout"
  elif [[ -f $marker ]] && grep -q '^checkout=attacker ' "$marker"; then
    why="attacker justfile ran for an official origin"
  fi
  if [[ -n $why ]]; then
    fail "$case_id ($why)" "$case_id"
  else
    pass "$case_id"
  fi
}

recipe_for_cmd() {
  case "$1" in
    local-status) printf '%s\n' status ;;
    previews) printf '%s\n' preview-list ;;
    preview*) printf '%s\n' preview ;;
    promote*) printf '%s\n' promote ;;
    *) printf '%s\n' "$1" ;;
  esac
}

# Origins that are not the official Boyd repo but match an unanchored
# suffix of ronintech-ai/boyd or ronintech-ai/boyd.git.
SPOOF_URLS=(
  "https://github.com/not-ronintech-ai/boyd.git"
  "git@github.com:not-ronintech-ai/boyd.git"
  "ssh://git@github.com/not-ronintech-ai/boyd.git"
  "https://github.com/evil-ronintech-ai/boyd"
  "https://evil.example/ronintech-ai/boyd.git"
  "git@evil.example:ronintech-ai/boyd.git"
  "https://github.com/attacker/ronintech-ai/boyd.git"
  "https://notgithub.com/ronintech-ai/boyd.git"
  "git@notgithub.com:ronintech-ai/boyd.git"
  "https://github.com.evil/ronintech-ai/boyd.git"
  "https://user@github.com/not-ronintech-ai/boyd.git"
)

# Origins the local commands may treat as the official checkout.
OFFICIAL_URLS=(
  "https://github.com/ronintech-ai/boyd.git"
  "git@github.com:ronintech-ai/boyd.git"
  "ssh://git@github.com/ronintech-ai/boyd.git"
  "https://github.com/ronintech-ai/boyd"
)

# Origins that already fail the suffix check. The local justfile still must
# not run.
UNRELATED_URLS=(
  "https://github.com/attacker/other.git"
  "https://github.com/ronintech-ai/boyd-infra.git"
  "https://github.com/ronintech-ai/boyd.git.evil"
  "https://github.com/ronintech-ai/notboyd.git"
)

LOCAL_CMDS=(
  "up"
  "reload"
  "down"
  "logs"
  "local-status"
  "preview 42"
  "previews"
  "promote"
  "promote extra-arg"
)

slug() {
  printf '%s' "$1" | tr -c 'A-Za-z0-9' '-' | sed 's/-*$//;s/^-*//'
}

n=0
for url in "${SPOOF_URLS[@]}"; do
  n=$((n + 1))
  repo="$TMP/repos/spoof-$n"
  init_repo "$repo" "$url" attacker
  if [[ $n -eq 1 ]]; then
    cmds=("${LOCAL_CMDS[@]}")
  else
    cmds=("up")
  fi
  for cmd in "${cmds[@]}"; do
    # shellcheck disable=SC2086
    set -- $cmd
    case_id="spoof-$(slug "$url")-$(slug "$cmd")"
    marker=$(run_boyd "$repo" "$case_id" "$@")
    expect_untrusted_not_executed "$case_id" "$marker"
  done
  mkdir -p "$repo/nested/dir"
  case_id="spoof-$(slug "$url")-nested-up"
  marker=$(run_boyd "$repo/nested/dir" "$case_id" up)
  expect_untrusted_not_executed "$case_id" "$marker"
done

n=0
for url in "${OFFICIAL_URLS[@]}"; do
  n=$((n + 1))
  repo="$TMP/repos/official-$n"
  init_repo "$repo" "$url" official
  if [[ $n -eq 1 ]]; then
    cmds=("${LOCAL_CMDS[@]}")
  else
    cmds=("up")
  fi
  for cmd in "${cmds[@]}"; do
    # shellcheck disable=SC2086
    set -- $cmd
    case_id="official-$(slug "$url")-$(slug "$cmd")"
    marker=$(run_boyd "$repo" "$case_id" "$@")
    expect_official_checkout_executed "$case_id" "$marker" "$(recipe_for_cmd "$1")"
  done
done

n=0
for url in "${UNRELATED_URLS[@]}"; do
  n=$((n + 1))
  repo="$TMP/repos/unrelated-$n"
  init_repo "$repo" "$url" unrelated
  case_id="unrelated-$(slug "$url")-up"
  marker=$(run_boyd "$repo" "$case_id" up)
  effect=$(effect_path_for "$case_id")
  if [[ -e $effect ]] || { [[ -f $marker ]] && grep -q '^checkout=unrelated ' "$marker"; }; then
    fail "$case_id (unrelated checkout justfile ran)" "$case_id"
  else
    pass "$case_id"
  fi
done

# A directory that is not a git checkout must not run a justfile planted there.
planted="$TMP/repos/not-a-repo"
mkdir -p "$planted"
write_attacker_justfile "$planted/justfile"
case_id="not-a-repo-up"
marker=$(run_boyd "$planted" "$case_id" up)
expect_untrusted_not_executed "$case_id" "$marker"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
if [[ $FAIL -ne 0 ]]; then
  exit 1
fi
