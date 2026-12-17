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
IFS= read -r mode
IFS= read -r path
IFS= read -r owner
IFS= read -r n
case "$mode" in drop|keep) ;; *) echo "bad mode" >&2; exit 2 ;; esac
case "$n" in ''|*[!0-9]*) echo "bad count" >&2; exit 2 ;; esac
case "$path" in /*) ;; *) echo "path must be absolute" >&2; exit 2 ;; esac
tmp=
work=$(mktemp -d)
trap 'rm -rf "$work"; if [ -n "$tmp" ]; then rm -f -- "$tmp"; fi' EXIT
: > "$work/ids"
: > "$work/removed"
i=0
while [ "$i" -lt "$n" ]; do
  IFS= read -r id
  printf '%s\n' "$id" >> "$work/ids"
  i=$((i + 1))
done
cat > "$work/new"
dir=$(dirname -- "$path")
base=$(basename -- "$path")
case "$base" in ''|.|..) echo "bad path" >&2; exit 2 ;; esac
asroot=0
if [ "$(id -u)" = 0 ] && [ "$owner" != root ]; then asroot=1; fi
uidof() { stat -c %u -- "$1" 2>/dev/null || stat -f %u -- "$1"; }
# Work from inside the directory: once there, a symlink swapped onto the
# path can't redirect anything. As root, the directory reached must be the
# account's own, so a swap before the cd is refused too.
if [ ! -d "$dir" ]; then
  if [ ! -s "$work/new" ]; then exit 0; fi
  parent=$(dirname -- "$dir")
  name=$(basename -- "$dir")
  if [ ! -d "$parent" ]; then
    # As the account itself nothing crosses a privilege boundary; as root
    # only the last level (e.g. ~/.ssh) is ever created.
    if [ "$asroot" = 1 ]; then echo "refusing: $parent does not exist" >&2; exit 4; fi
    mkdir -p -- "$parent"
  fi
  cd -P -- "$parent"
  if [ "$asroot" = 1 ]; then
    pu=$(uidof .)
    if [ "$pu" != 0 ] && [ "$pu" != "$(id -u -- "$owner")" ]; then
      echo "refusing: $parent is not owned by $owner or root" >&2; exit 4
    fi
  fi
  mkdir -m 700 -- "$name"
  if [ "$asroot" = 1 ]; then chown -h -- "$owner" "$name"; fi
  cd -P -- "$name"
else
  if [ -L "$dir" ]; then echo "refusing to follow a symlink: $dir" >&2; exit 4; fi
  cd -P -- "$dir"
fi
if [ "$asroot" = 1 ] && [ "$(uidof .)" != "$(id -u -- "$owner")" ]; then
  echo "refusing: $dir is not owned by $owner" >&2; exit 4
fi
for f in "$base" "$base.lock"; do
  if [ -L "$f" ]; then echo "refusing to follow a symlink: $dir/$f" >&2; exit 4; fi
done
if command -v flock >/dev/null 2>&1; then
  exec 9>>"$base.lock"
  flock -w 60 9
fi
if [ -L "$base" ]; then echo "refusing to follow a symlink: $path" >&2; exit 4; fi
path=$base
if [ ! -e "$path" ] && [ ! -s "$work/new" ]; then exit 0; fi
src=$path
if [ ! -e "$path" ]; then src=/dev/null; fi
tmp=$(mktemp "./$path.XXXXXX")
awk -v idf="$work/ids" -v mode="$mode" -v out="$tmp" -v rem="$work/removed" '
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
chmod 600 -- "$tmp"
if [ "$(id -u)" = 0 ]; then
  if [ -e "$path" ]; then
    own=$(stat -c %u:%g -- "$path" 2>/dev/null || stat -f %u:%g -- "$path" 2>/dev/null || true)
    if [ -n "$own" ]; then chown -- "$own" "$tmp" 2>/dev/null || true; fi
  else
    chown -- "$owner" "$tmp" 2>/dev/null || true
  fi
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
var remoteCommand = "sh -c " + shellQuote(remoteScript)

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
		if ctx.Err() != nil {
			return nil, fmt.Errorf("ssh %s: timed out", e.dest)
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
