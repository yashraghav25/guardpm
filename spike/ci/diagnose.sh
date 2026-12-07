#!/usr/bin/env bash
# M3 spike: print the facts that decide whether nested bubblewrap can work on
# this machine (namespace sysctls, AppArmor state, bwrap's own profile,
# seccomp of this shell), then try the smallest nesting steps one by one.
#
# Never fails: each check reports its own result, so the output is evidence
# even when nesting is impossible. Needs no privileges.
set -u

section() { printf '\n== %s\n' "$1"; }

TRY_OUT="$(mktemp)"
trap 'rm -f "$TRY_OUT"' EXIT

try() { # try <label> <command...>
  local label=$1 out status
  shift
  "$@" > "$TRY_OUT" 2>&1
  status=$?                              # the command's own exit status
  out=$(tr -d '\0' < "$TRY_OUT")         # /proc attr files end in a NUL byte
  out=${out//$'\n'/ | }
  if [ "$status" -eq 0 ]; then
    echo "$label: ok${out:+ ($out)}"
  else
    echo "$label: FAILED (exit $status): $out"
  fi
}

section "system"
uname -srm
(. /etc/os-release && echo "$PRETTY_NAME")
echo "user: $(id -un) (uid $(id -u))"

section "namespace sysctls"
for f in /proc/sys/kernel/apparmor_restrict_unprivileged_userns \
         /proc/sys/kernel/apparmor_restrict_unprivileged_unconfined \
         /proc/sys/kernel/unprivileged_userns_clone \
         /proc/sys/user/max_user_namespaces; do
  printf '%s = %s\n' "$f" "$(cat "$f" 2>/dev/null || echo n/a)"
done

section "apparmor"
echo "module enabled: $(cat /sys/module/apparmor/parameters/enabled 2>/dev/null || echo n/a)"
echo "this shell's profile: $(tr -d '\0' < /proc/self/attr/current 2>/dev/null || echo n/a)"
echo "profiles mentioning bwrap/userns/unpriv:"
ls /etc/apparmor.d 2>/dev/null | grep -iE 'bwrap|userns|unpriv' | sed 's/^/  /' || echo "  (none)"
for p in /etc/apparmor.d/bwrap-userns-restrict /etc/apparmor.d/bwrap /etc/apparmor.d/guardpm-bwrap; do
  if [ -f "$p" ]; then
    echo "--- $p (non-comment lines)"
    grep -vE '^\s*(#|$)' "$p" | sed 's/^/  /'
  fi
done

section "bwrap"
if command -v bwrap >/dev/null; then
  ls -l "$(command -v bwrap)"
  bwrap --version
else
  echo "bwrap not installed"
fi

section "this shell"
grep -E '^(Seccomp|Seccomp_filters|NoNewPrivs)' /proc/self/status

section "nesting steps"
B=(bwrap --unshare-all --die-with-parent
   --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64
   --proc /proc --dev /dev --tmpfs /tmp)
try "unshare -U, no bwrap"            unshare -U true
try "bwrap, one level"                "${B[@]}" -- /usr/bin/true
try "unshare -U inside bwrap"         "${B[@]}" -- unshare -U true
try "bwrap nested in bwrap"           "${B[@]}" -- "${B[@]}" -- /usr/bin/true
try "bwrap nested, inner --disable-userns" \
                                      "${B[@]}" -- "${B[@]}" --unshare-user --disable-userns -- /usr/bin/true
try "profile seen inside nested bwrap" "${B[@]}" -- "${B[@]}" -- /bin/sh -c 'cat /proc/self/attr/current 2>/dev/null || echo n/a'
