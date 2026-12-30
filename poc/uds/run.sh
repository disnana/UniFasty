#!/usr/bin/env bash
set -Eeuo pipefail
export LC_ALL=C

fail() {
    printf 'FAIL P0 B: %s\n' "$*" >&2
    exit 1
}

ctl() {
    timeout -k 2s 12s systemctl --system --no-pager --no-ask-password "$@"
}

property() {
    ctl show --property="$1" --value "$unit"
}

unit_quiescent() {
    local main_pid cgroup_events="/sys/fs/cgroup/system.slice/$unit/cgroup.events"
    main_pid=$(property MainPID) || return 1
    [[ "$main_pid" == 0 ]] || return 1
    [[ ! -e "$cgroup_events" ]] || grep -Fxq 'populated 0' "$cgroup_events" 2>/dev/null \
        || [[ ! -e "$cgroup_events" ]]
}

cleanup() {
    local status=$?
    trap - EXIT ERR
    trap '' HUP INT TERM
    set +e
    if [[ "$unit_owned" == 1 ]]; then
        local state
        if (( status != 0 )); then
            timeout -k 1s 5s journalctl -b -u "$unit" -n 25 --no-pager >&2
        fi
        if ! ctl stop "$unit" || ! state=$(property ActiveState) \
            || [[ "$state" != inactive && "$state" != failed ]] || ! unit_quiescent; then
            printf 'FAIL P0 B: stop could not be verified; preserved %s and %s\n' "$area" "$unit_file" >&2
            exit 1
        fi
        if [[ "$state" == failed ]]; then
            ctl reset-failed "$unit" || status=1
        fi
        rm -- "$unit_file" || status=1
        ctl daemon-reload || status=1
    fi
    rm -rf -- "$area" || status=1
    if (( status == 0 )); then
        printf 'PASS P0 B: fixed nonprivileged unit, inherited UDS, ACL, SIGKILL cleanup and explicit restart\n'
    fi
    exit "$status"
}

probe_as() {
    local role=$1
    shift
    timeout -k 1s 2s setpriv --reuid="$role" --regid="$(id -g "$role")" \
        --clear-groups --no-new-privs /usr/bin/python3 -I "$area/fixtures/probe.py" "$@"
}

start_worker() {
    start_id=$(cat /proc/sys/kernel/random/uuid)
    generation="$area/$start_id"
    socket="$generation/worker.sock"
    install -d -m 0700 "$generation"
    "$setfacl" -m "u:$worker_uid:rwx,u:$ingress_uid:--x,u:$monitor_uid:--x,m::rwx" "$generation"
    printf 'POC_START_ID=%s\nPOC_SOCKET=%s\n' "$start_id" "$socket" > "$area/start.env"
    ctl start "$unit"
    invocation=$(property InvocationID)
    pid=$(property MainPID)
    [[ "$invocation" =~ ^[0-9a-f]{32}$ && "$pid" =~ ^[1-9][0-9]*$ ]] || fail 'missing unit invocation or pid'

    local attempt
    for ((attempt=1; attempt<=20; attempt++)); do
        if listener=$(probe_as daemon "$socket" ready "$pid" "$worker_uid" "$worker_gid" \
            "$boot_id" "$start_id" "$invocation" 2> "$area/readiness-error"); then
            break
        fi
        sleep 0.1
    done
    if (( attempt > 20 )); then
        cat "$area/readiness-error" >&2
        fail "readiness deadline, start=$start_id"
    fi
    local monitor_listener
    monitor_listener=$(probe_as bin "$socket" ready "$pid" "$worker_uid" "$worker_gid" \
        "$boot_id" "$start_id" "$invocation")
    [[ "$listener" == "$monitor_listener" ]] || fail 'probe roles observed different listeners'
    [[ "$(stat -c %u "$generation")" == 0 && "$(stat -c %u "$socket")" == "$worker_uid" ]] \
        || fail 'unexpected directory or socket owner'
    local acl
    acl=$("$getfacl" -cpn "$socket")
    for entry in "user:$ingress_uid:rw-" "user:$monitor_uid:rw-" 'group::---' 'other::---'; do
        grep -Fxq "$entry" <<< "$acl" || fail "socket ACL is missing $entry"
    done
    grep -Eq '^NoNewPrivs:[[:space:]]+1$' "/proc/$pid/status" || fail 'worker can gain privileges'
    grep -Eq '^CapEff:[[:space:]]+0+$' "/proc/$pid/status" || fail 'worker has effective capabilities'
    probe_as sys "$socket" path-hidden
    probe_as sys "$socket" denied
    # Grant search for this synthetic identity briefly to isolate socket ACL enforcement.
    "$setfacl" -m "u:$denied_uid:--x" "$generation"
    probe_as sys "$socket" path-visible
    probe_as sys "$socket" denied
    "$setfacl" -x "u:$denied_uid" "$generation"
    probe_as sys "$socket" path-hidden
    printf 'PASS ready boot=%s start=%s invocation=%s pid=%s listener=%s\n' \
        "$boot_id" "$start_id" "$invocation" "$pid" "$listener"
}

reclaim_socket() {
    unit_quiescent || fail 'refusing to reclaim a live or unknown unit'
    rm -- "$socket"
    rmdir -- "$generation"
    probe_as daemon "$socket" absent
}

[[ $# == 1 && "$1" == /* ]] || fail 'usage: bash poc/uds/run.sh /absolute/path/to/venv/bin/python'
[[ $EUID == 0 && "$(cat /proc/1/comm)" == systemd ]] || fail 'requires root on isolated Linux/systemd'
[[ -r /sys/fs/cgroup/cgroup.controllers ]] || fail 'requires cgroup v2'
python=$1
if [[ -d "$python" ]]; then
    python="${python%/}/bin/python"
fi
setfacl=$(command -v setfacl) || fail 'setfacl is required'
getfacl=$(command -v getfacl) || fail 'getfacl is required'
for executable in "$python" "$setfacl" "$getfacl"; do
    [[ "$executable" =~ ^/[A-Za-z0-9/._+-]+$ && -x "$executable" ]] || fail 'invalid test executable path'
done
for executable in setpriv timeout systemctl journalctl; do
    command -v "$executable" >/dev/null || fail "$executable is required"
done

worker_uid=$(id -u nobody)
worker_gid=$(id -g nobody)
ingress_uid=$(id -u daemon)
monitor_uid=$(id -u bin)
denied_uid=$(id -u sys)
[[ $(printf '%s\n' 0 "$worker_uid" "$ingress_uid" "$monitor_uid" "$denied_uid" | sort -u | wc -l) == 5 ]] \
    || fail 'test roles must use distinct nonzero UIDs'
case "$(timeout -k 1s 5s setpriv --reuid=nobody --regid="$worker_gid" --clear-groups --no-new-privs \
    "$python" -I -c 'import sys, uvicorn; assert sys.prefix != sys.base_prefix; print(uvicorn.__version__)')" in
    0.47.0) ;;
    *) fail 'the worker must be able to run the supplied venv with Uvicorn 0.47.0' ;;
esac

source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
boot_id=$(cat /proc/sys/kernel/random/boot_id)
[[ "$boot_id" =~ ^[a-f0-9-]{36}$ ]] || fail 'invalid kernel boot ID'
area=$(mktemp -d /run/unifasty-uds.XXXXXXXX)
unit_owned=0
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'printf "FAIL P0 B at line %s\n" "$LINENO" >&2' ERR
unit="${area##*/}.service"
unit_file="/run/systemd/system/$unit"
"$setfacl" -m "u:$worker_uid:--x,u:$ingress_uid:--x,u:$monitor_uid:--x,u:$denied_uid:--x,m::--x" "$area"
install -d -m 0755 "$area/fixtures"
install -m 0644 "$source_dir/"{launch,fixture,probe}.py "$area/fixtures/"
umask 077
(
    set -o noclobber
    cat > "$unit_file" <<EOF
[Unit]
Description=UniFasty P0 B isolated worker fixture

[Service]
Type=exec
User=nobody
Group=$worker_gid
WorkingDirectory=$area/fixtures
EnvironmentFile=$area/start.env
Environment=PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1
ExecStart=$python $area/fixtures/launch.py $setfacl $ingress_uid $monitor_uid
Restart=no
KillMode=control-group
TimeoutStartSec=5s
TimeoutStopSec=5s
RuntimeMaxSec=60s
NoNewPrivileges=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=$area
UMask=0077
LimitNOFILE=64
TasksMax=16
MemoryMax=128M
CPUQuota=100%
EOF
)
unit_owned=1
ctl daemon-reload
printf 'P0 B: %s; %s\n' "$(systemctl --version | sed -n '1p')" "$unit"
start_worker
old_socket=$socket
old_invocation=$invocation
old_start=$start_id
[[ "$(property ControlGroup)" == "/system.slice/$unit" ]] || fail 'unexpected worker cgroup'
ctl kill --kill-whom=all --signal=SIGKILL "$unit"
for ((attempt=1; attempt<=30; attempt++)); do
    state=$(property ActiveState)
    if [[ "$state" == failed ]]; then
        break
    fi
    sleep 0.1
done
[[ "$(property ActiveState)" == failed && "$(property Result)" == signal \
    && "$(property ExecMainStatus)" == 9 && -S "$old_socket" ]] || fail 'missing SIGKILL or stale socket evidence'
probe_as daemon "$old_socket" refused
reclaim_socket
[[ "$(property ActiveState)" == failed && "$(property NRestarts)" == 0 ]] || fail 'probe unexpectedly activated worker'
printf 'PASS SIGKILL: stale listener refused, path reclaimed and unit stayed stopped\n'

start_worker
[[ "$start_id" != "$old_start" && "$invocation" != "$old_invocation" && "$socket" != "$old_socket" ]] \
    || fail 'reused start identity after explicit restart'
probe_as daemon "$old_socket" absent
ctl stop "$unit"
reclaim_socket
