package sshkeys

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// remoteScript runs on the host, under sh. It reads, on stdin:
//
//	mode          drop | keep
//	path          the authorized_keys file
//	owner         the account (owner of files created as root)
//	n             number of id lines that follow
//	id ... (n lines)
//	lines to append (the rest)
//
// It filters the file like filter() does, appends the new lines, and
// replaces the file by atomic rename, all under flock on <path>.lock when
// flock is available. It prints the ids of removed lines, one per line.
// It is a constant: no request-derived data is ever part of the command.
const remoteScript = `set -eu
umask 077
if [ -n "${AP_ASUSER:-}" ]; then
  mode=$AP_MODE; path=$AP_PATH; owner=$AP_OWNER; n=$AP_N
else
  IFS= read -r mode
  IFS= read -r path
  IFS= read -r owner
  IFS= read -r n
fi
case "$mode" in drop|keep) ;; *) echo "bad mode" >&2; exit 2 ;; esac
case "$n" in ''|*[!0-9]*) echo "bad count" >&2; exit 2 ;; esac
case "$path" in /*) ;; *) echo "path must be absolute" >&2; exit 2 ;; esac
case "$owner" in ''|-*|*[!A-Za-z0-9_.-]*) echo "bad account" >&2; exit 2 ;; esac
dir=$(dirname -- "$path")
base=$(basename -- "$path")
case "$base" in ''|.|..) echo "bad path" >&2; exit 2 ;; esac
uidof() { stat -c %u -- "$1" 2>/dev/null || stat -f %u -- "$1"; }
# safe_for_root: d is a root-owned directory no one else may write, so
# no one but root can swap anything inside it.
safe_for_root() {
  [ -d "$1" ] && [ ! -L "$1" ] && [ "$(uidof "$1")" = 0 ] &&
    [ "$(find "$1" -maxdepth 0 ! -perm -0002 ! -perm -0020 -print 2>/dev/null)" = "$1" ]
}
# safe_tree: d and every directory above it are root's alone, so no one
# else can have swapped any part of the path. Both paths are walked: the
# logical one (a symlink on it must be root's, in a directory that is
# root's alone, so the account can't have planted it) and the physical one
# it leads to (macOS: /var -> /private/var).
safe_tree() {
  t=$1
  while :; do
    if [ -L "$t" ]; then
      [ "$(uidof "$t")" = 0 ] || return 1
    else
      safe_for_root "$t" || return 1
    fi
    u=$(dirname -- "$t"); [ "$u" = "$t" ] && break; t=$u
  done
  t=$(cd -P -- "$1" 2>/dev/null && pwd -P) || return 1
  while :; do
    safe_for_root "$t" || return 1
    u=$(dirname -- "$t"); [ "$u" = "$t" ] && return 0; t=$u
  done
}
# As root for another account, a key file in a directory that account
# controls is edited as the account: no symlink it plants can then reach
# anything it couldn't already. Root edits in place only inside a
# root-owned directory (AuthorizedKeysFile /etc/ssh/keys/%u, say).
if [ "$(id -u)" = 0 ] && [ "$owner" != root ] && [ -z "${AP_ASUSER:-}" ]; then
  d=$dir
  if [ ! -e "$d" ]; then d=$(dirname -- "$d"); fi
  if ! safe_tree "$d"; then
    # Only what the script needs crosses to the account: not the
    # executor's ssh environment (agent sockets and the like).
    set -- PATH="$PATH" AP_ASUSER=1 AP_MODE="$mode" AP_PATH="$path" AP_OWNER="$owner" AP_N="$n" AP_SCRIPT="$0"
    cd /
    if command -v runuser >/dev/null 2>&1; then
      exec runuser -u "$owner" -- env -i "$@" sh -c "$0" "$0"
    elif command -v setpriv >/dev/null 2>&1; then
      exec setpriv --reuid="$(id -u -- "$owner")" --regid="$(id -g -- "$owner")" --init-groups -- env -i "$@" sh -c "$0" "$0"
    else
      # util-linux su; BSD/macOS su lacks -s and -c (use runuser or sudo there).
      exec env -i "$@" su -s /bin/sh -c 'exec sh -c "$AP_SCRIPT" "$AP_SCRIPT"' -- "$owner"
    fi
  fi
fi
tmp=
work=$(mktemp -d)
trap 'rm -rf "$work"; if [ -n "$tmp" ]; then rm -f -- "$tmp"; fi' EXIT
trap 'exit 129' HUP INT TERM
: > "$work/ids"
: > "$work/removed"
i=0
while [ "$i" -lt "$n" ]; do
  IFS= read -r id
  printf '%s\n' "$id" >> "$work/ids"
  i=$((i + 1))
done
cat > "$work/new"
# Work from inside the directory: once there, a symlink swapped onto the
# path can't redirect anything.
if [ ! -d "$dir" ]; then
  if [ ! -s "$work/new" ]; then exit 0; fi
  mkdir -p -- "$(dirname -- "$dir")"
  cd -P -- "$(dirname -- "$dir")"
  # As root for another account the parent is root's alone; the new
  # directory stays root's too (0755: sshd accepts it, the account can read
  # its keys), so nothing below is the account's.
  dmode=700
  if [ "$(id -u)" = 0 ] && [ "$owner" != root ]; then dmode=755; fi
  mkdir -m "$dmode" -- "$(basename -- "$dir")"
  cd -P -- "$(basename -- "$dir")"
else
  if [ -L "$dir" ]; then echo "refusing to follow a symlink: $dir" >&2; exit 4; fi
  cd -P -- "$dir"
fi
# The working directory is now pinned: check where it really is, not the
# path, which could have been swapped since. Root carries on only where
# neither the directory nor any above it is writable by anyone else.
if [ "$(id -u)" = 0 ] && [ "$owner" != root ] && ! { safe_for_root . && safe_tree "$(pwd -P)"; }; then
  echo "refusing: $dir is not root's alone (changed underfoot?)" >&2; exit 4
fi
for f in "$base" "$base.lock"; do
  if [ -L "$f" ]; then echo "refusing to follow a symlink: $dir/$f" >&2; exit 4; fi
done
if command -v flock >/dev/null 2>&1; then
  exec 9>>"$base.lock"
  flock -w 20 9
fi
if [ -L "$base" ]; then echo "refusing to follow a symlink: $path" >&2; exit 4; fi
path=$base
if [ ! -e "$path" ] && [ ! -s "$work/new" ]; then exit 0; fi
if [ -e "$path" ] && [ ! -f "$path" ]; then echo "$path is not a regular file" >&2; exit 4; fi
src=./$path
if [ ! -e "$path" ]; then src=/dev/null; fi
tmp=$(mktemp "./$path.XXXXXX")
# Names go through the environment: awk -v would mangle backslashes.
IDF=$work/ids MODE=$mode OUT=$tmp REM=$work/removed awk '
BEGIN { idf = ENVIRON["IDF"]; mode = ENVIRON["MODE"]; out = ENVIRON["OUT"]; rem = ENVIRON["REM"] }
FILENAME == idf { ids["approval:" $0] = 1; next }
{
  if (NF > 0) {
    t = $NF
    if (substr(t, 1, 9) == "approval:") {
      hit = (t in ids)
      if ((mode == "drop" && hit) || (mode == "keep" && !hit)) { print substr(t, 10) > rem; next }
    }
  }
  print > out
}' "$work/ids" "$src"
if [ ! -s "$work/removed" ] && [ ! -s "$work/new" ]; then exit 0; fi
cat "$work/new" >> "$tmp"
# A new file is 0600; an existing one keeps its mode and, as root, its
# owner: sshd reads the file as the account, so root's 0644 file rewritten
# 0600 would lock the account out.
perm=600
if [ -e "$path" ]; then
  perm=$(stat -c %a -- "$path" 2>/dev/null || stat -f %Lp -- "$path")
fi
chmod "$perm" "$tmp" # ./name: no leading dash (BSD chmod takes no --)
if [ "$(id -u)" = 0 ]; then
  if [ -e "$path" ]; then
    own=$(stat -c %u:%g -- "$path" 2>/dev/null || stat -f %u:%g -- "$path")
  else
    own=$owner:$(id -g -- "$owner")
  fi
  chown -- "$own" "$tmp"
fi
sync "$tmp" 2>/dev/null || sync
mv -f -- "$tmp" "$path"
tmp=
cat "$work/removed"
`

// shellQuote quotes s for a POSIX shell.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// remoteCommand is the single command string ssh runs on the host.
// The script is also its own $0, so it can re-run itself as the account.
var remoteCommand = "sh -c " + shellQuote(remoteScript) + " " + shellQuote(remoteScript)

// remoteEditor edits a file on a host with one ssh invocation.
type remoteEditor struct {
	argv    []string
	dest    string
	timeout time.Duration
}

func (e *remoteEditor) edit(ctx context.Context, r editReq) ([]string, error) {
	var in bytes.Buffer
	in.WriteString(r.mode + "\n" + r.path + "\n" + r.owner + "\n" + strconv.Itoa(len(r.ids)) + "\n")
	for _, id := range r.ids {
		if strings.ContainsAny(id, "\r\n") {
			return nil, errors.New("bad id")
		}
		in.WriteString(id + "\n")
	}
	for _, l := range r.add {
		if strings.ContainsAny(l, "\r\n") {
			return nil, errors.New("bad line")
		}
		in.WriteString(l + "\n")
	}
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	args := append(append([]string{}, e.argv[1:]...), e.dest, remoteCommand)
	cmd := exec.CommandContext(ctx, e.argv[0], args...)
	cmd.Stdin = &in
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("ssh %s: timed out", e.dest)
		}
		if ctx.Err() != nil {
			return nil, fmt.Errorf("ssh %s: %w", e.dest, ctx.Err())
		}
		return nil, fmt.Errorf("ssh %s: %v: %s", e.dest, err, tail(errb.Bytes(), 1024))
	}
	var removed []string
	for _, l := range strings.Split(out.String(), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			removed = append(removed, l)
		}
	}
	return removed, nil
}

// tail returns the last n bytes of b as printable text.
func tail(b []byte, n int) string {
	if len(b) > n {
		b = b[len(b)-n:]
	}
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, string(b)))
}
