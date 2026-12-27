#!/bin/sh
set -eu
umask 022
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C

usage() {
    echo 'Usage: ./install-broker.sh --destdir /absolute/staging/directory'
    echo '       sudo ./install-broker.sh --user LOGIN'
    echo 'First build both programs with make as an ordinary user in a trusted checkout.'
    echo 'Install or upgrade the service for one local login. Restart locked.'
}
die() { echo "$1" >&2; exit 1; }
exists() { [ -e "$1" ] || [ -L "$1" ]; }

name=clustergeist-broker
group=clustergeist-clients
broker=/usr/local/bin/$name
ctl=${broker}ctl
unit=/etc/systemd/system/$name.service
base=/etc/$name
operation=install
if [ "${1-}" = --remove ]; then operation=remove; shift; fi
case $operation:${1-}:$# in
    install:--help:1) usage; exit 0 ;;
    install:--user:2|remove:--system:1) dest= ;;
    *:--destdir:2)
        [ "$(id -u)" != 0 ] || die 'Stage as an ordinary user.'
        case $2 in /*) ;; *) die 'Use an absolute staging directory.' ;; esac
        dest=$(realpath -m -- "$2")
        [ -n "$dest" ] && [ "$dest" != / ] || die 'Choose a separate staging directory.'
        for file in "$broker" "$ctl" "$unit"; do
            [ "$(realpath -m -- "$dest$file")" = "$dest$file" ] || die 'Unsafe staging path.'
            [ ! "$dest${file%/*}" -ef "${file%/*}" ] || die 'Staging points to a system directory.'
        done ;;
    *) usage >&2; exit 2 ;;
esac
CDPATH= cd -- "$(dirname -- "$0")"
if [ "$operation" = install ]; then
    for file in "build/$name" "build/${name}ctl" "broker/$name.service"; do
        [ -f "$file" ] && [ ! -L "$file" ] || die "Missing or unsafe $file. Run make first."
    done
fi
if [ -n "$dest" ]; then
    if [ "$operation" = remove ]; then
        exec rm -f -- "$dest$broker" "$dest$ctl" "$dest$unit"
    fi
    install -DT -m 0755 "build/$name" "$dest$broker"
    install -DT -m 0755 "build/${name}ctl" "$dest$ctl"
    install -DT -m 0644 "broker/$name.service" "$dest$unit"
    exit 0
fi

# Privileged phase. Accept only root-controlled paths and managed artifacts.
[ "$(id -u)" = 0 ] || die 'System deployment requires root.'
systemctl show --property=Version >/dev/null
check_file() {
    [ -f "$1" ] && [ ! -L "$1" ] && [ "$(stat -c %u:%g:%a:%h "$1")" = "0:0:$2:1" ] ||
        die "Unsafe file: $1"
}
directory() {
    if ! exists "$1"; then mkdir -m "$2" "$1"; fi
    [ -d "$1" ] && [ ! -L "$1" ] && [ "$(stat -c %u:%g:%a "$1")" = "0:0:$2" ] ||
        die "Unsafe directory: $1"
}
for dir in /etc /etc/systemd /etc/systemd/system /usr /usr/local /usr/local/bin; do
    directory "$dir" 755
done
[ "$operation" = install ] || [ -d "$base" ] || die 'No installation found.'
directory "$base" 755
exec 9<"$base"
flock -n 9 || die 'Another package operation is in progress.'
receipt=$base/installed.sha256
if exists "$receipt"; then
    check_file "$receipt" 600
    check_file "$broker" 755
    check_file "$ctl" 755
    check_file "$unit" 644
    sha256sum "$broker" "$ctl" "$unit" | cmp -s - "$receipt" || die 'Installed files have changed.'
    if [ "$operation" = remove ]; then
        systemctl disable --now "$name.service"
        rm -- "$broker" "$ctl" "$unit" "$receipt"
        systemctl daemon-reload
        exit 0
    fi
else
    [ "$operation" = install ] || die 'No installation receipt.'
    for file in "$broker" "$ctl" "$unit"; do
        if exists "$file"; then die "Refusing to overwrite unmanaged $file"; fi
    done
fi

client=$2
case $client in
    ''|[!a-zA-Z_]*|*[!a-zA-Z0-9_.-]*|"$name") die 'Expected a separate local login name.' ;;
esac
uid=$(id -u "$client")
[ "$uid" != 0 ] && [ "$(getent -s files passwd "$client" | cut -d: -f3)" = "$uid" ] ||
    die 'Expected a local non-root login.'
directory "$base/credentials" 700
if exists "$base/client-uid"; then
    check_file "$base/client-uid" 644
    printf '%s\n' "$uid" | cmp -s - "$base/client-uid" || die 'Client UID mismatch.'
else
    if getent group "$group" >/dev/null || getent passwd "$name" >/dev/null; then
        die 'Service account or group already in use.'
    fi
    groupadd --system "$group"
    useradd --system --no-create-home --home-dir /nonexistent --gid "$group" --shell /usr/sbin/nologin "$name"
    printf '%s\n' "$uid" >"$base/client-uid"
fi
service_uid=$(id -u "$name")
[ "$service_uid" != 0 ] && [ "$service_uid" != "$uid" ] && [ "$(id -gn "$name")" = "$group" ] &&
    [ "$(getent -s files passwd "$name" | cut -d: -f7)" = /usr/sbin/nologin ] || die 'Unsafe service account.'
usermod --append --groups "$group" "$client"

# Stage on each destination filesystem before stopping the current service.
# Publish each artifact by rename so a reader never executes a partial copy.
bin_stage=$(mktemp -d /usr/local/bin/.broker.XXXXXXXX)
unit_stage=
cleanup() {
    rm -f -- "$bin_stage/$name" "$bin_stage/${name}ctl"
    rmdir -- "$bin_stage"
    if [ -n "$unit_stage" ]; then rm -f -- "$unit_stage"; fi
}
trap cleanup EXIT
unit_stage=$(mktemp /etc/systemd/system/.broker.XXXXXXXX)
install -T -m 0755 "build/$name" "$bin_stage/$name"
install -T -m 0755 "build/${name}ctl" "$bin_stage/${name}ctl"
install -T -m 0644 "broker/$name.service" "$unit_stage"
if exists "$receipt"; then systemctl stop "$name.service"; fi
mv -T "$bin_stage/$name" "$broker"
mv -T "$bin_stage/${name}ctl" "$ctl"
mv -T "$unit_stage" "$unit"
unit_stage=
umask 077
sha256sum "$broker" "$ctl" "$unit" >"$receipt"
systemctl daemon-reload
systemctl enable --now "$name.service"
tries=0
until [ -S "/run/$name/broker.sock" ] && [ -S "/run/$name/control.sock" ]; do
    [ "$tries" -lt 10 ] || die 'Broker sockets unavailable after startup.'
    tries=$((tries + 1))
    sleep 1
done
systemctl is-active "$name.service" >/dev/null
echo "Log in again as $client to pick up membership in $group."
