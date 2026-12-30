#!/bin/sh
# Run as root with a trusted CubeX Linux binary and its independently verified SHA-256.
set -eu
[ "$#" -eq 2 ] || { echo "Usage: $0 <cubexd> <expected-sha256>" >&2; exit 2; }
[ "$(id -u)" = 0 ]
[ -f "$1" ] && [ -s "$1" ] || exit 2
[ "${#2}" -eq 64 ]
case $2 in *[!a-f0-9]*) exit 2;; esac
unit=cubex.service
old=$(systemctl show "$unit" -p MainPID --value)
[ "$old" -gt 1 ] && [ -S "/run/$unit.handoff/$old.sock" ] || exit 1
current=$(readlink "/proc/$old/exe")
[ "${current##*/}" = cubexd ]
next=$current.next
bindir=${current%/*}
workdir=${bindir%/*}
umask 077
mkdir -p /run/lock
exec 8>"/run/$unit.handoff/stage.lock"
flock -n 8
staged=0
cleanup_staged() {
    if [ "$staged" -eq 1 ]; then
        rm -f "$next" "$next.sha256"
    fi
}
(
    flock -n 9
    for d in "$workdir" "$bindir"; do
        [ -d "$d" ] && [ ! -L "$d" ] || { echo "Unsafe handoff dir: $d" >&2; exit 1; }
        [ "$(stat -c '%u' "$d")" = 0 ] || { echo "Handoff dir must be owned by root: $d" >&2; exit 1; }
        perm=$(stat -c '%a' "$d")
        [ "$((0$perm & 022))" -eq 0 ] || { echo "Handoff dir is group/other writable: $d ($perm)" >&2; exit 1; }
    done
    [ ! -e "$next.sha256" ] || { echo "Pending candidate, inspect $next before replacing it" >&2; exit 1; }
    tmp=$(mktemp "$next.XXXXXX")
    trap 'rm -f "$tmp" "$tmp.sha256"' EXIT
    install -m 755 "$1" "$tmp"
    [ "$(sha256sum "$tmp" | cut -d' ' -f1)" = "$2" ]
    printf '%s\n' "$2" >"$tmp.sha256"
    mv -fT "$tmp" "$next"
    mv -fT "$tmp.sha256" "$next.sha256"
) 9>>/run/lock/mihomo-maintenance.lock
staged=1
trap cleanup_staged EXIT
systemctl reload "$unit"
new=$(systemctl show "$unit" -p MainPID --value)
[ "$new" -gt 1 ] && [ "$new" != "$old" ] || exit 1
[ "$(sha256sum "/proc/$new/exe" | cut -d' ' -f1)" = "$2" ]
staged=0
echo "CubeX controller $old -> $new"
