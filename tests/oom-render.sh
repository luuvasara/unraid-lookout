#!/bin/bash
# shellcheck disable=SC2016  # the PHP code in single quotes is PHP's, not the shell's
# oom-render.sh FIXTURE [STALL_SECONDS]: the real daemon against a scratch tree reads the lines of FIXTURE as new syslog
# lines and prints the notification it sends (subject, description, the mail body line by line), as Unraid's notify
# would mail it. Stand-ins: notify (records its arguments), docker (answers `docker inspect` from
# tests/fixtures/docker-inspect.json), /proc/meminfo (32 GB, no swap, as in oom-global-sysrq.log).
# STALL_SECONDS > 0: the daemon is stopped (SIGSTOP) that long before the lines come, as a server that hangs stops it,
# with LK_STALL_SECONDS=2 so that a short stop counts as a stall.
set -uo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd) || exit 2
FIX=$(cd "$(dirname "$1")" && pwd)/$(basename "$1"); STALL=${2:-0}
W=$HERE/tests/.work/oom-render-$$; rm -rf "${W:?}"
mkdir -p "$W/usr/local/share/unraid-lookout" "$W/boot/config/plugins/unraid-lookout" "$W/var/log/libvirt/qemu" "$W/var/run/unraid-lookout" "$W/var/local/emhttp/plugins/unraid-lookout" "$W/boot/logs" "$W/proc"
cp "$HERE/src/usr/local/share/unraid-lookout/rules.json" "$W/usr/local/share/unraid-lookout/"
printf 'MemTotal:       32626440 kB\nMemFree:          412000 kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\n' >"$W/proc/meminfo"
cat >"$W/notify" <<'N'
#!/bin/bash
for a in "$@"; do printf '%s\0' "$a"; done >>"$NOTIFY_LOG"; printf '\1\n' >>"$NOTIFY_LOG"
N
cat >"$W/docker" <<'D'
#!/bin/bash
# docker inspect --type container ID: the record of tests/fixtures/docker-inspect.json whose Id starts with ID
[ "${1:-}" = inspect ] || exit 1
php -r '$d = json_decode(file_get_contents($argv[1]), true); $id = end($argv);
  foreach ($d as $c) if (strncmp($c["Id"], $id, strlen($id)) === 0) { echo json_encode([$c]), "\n"; exit(0); }
  fwrite(STDERR, "Error: No such container: $id\n"); echo "[]\n"; exit(1);' "$DOCKER_FIXTURE" "$@"
D
chmod 755 "$W/notify" "$W/docker"
export LK_ROOT=$W LK_PLUGIN_DIR=$HERE/src/usr/local/emhttp/plugins/unraid-lookout LK_POLL_US=50000 LK_NOTIFY=$W/notify NOTIFY_LOG=$W/notify.log \
       LK_DOCKER=$W/docker DOCKER_FIXTURE=$HERE/tests/fixtures/docker-inspect.json
[ "$STALL" -gt 0 ] && export LK_STALL_SECONDS=2
BIN="php -q $HERE/src/usr/local/bin/lookout"
: >"$W/var/log/syslog"; : >"$W/var/log/docker.log"
# a stall counts only for a kill logged during it or just after it: stamp the lines with the time they are appended
# (by PHP's clock and zone, which the daemon reads the stamps with; date(1) follows TZ, PHP does not)
if [ "$STALL" -gt 0 ]; then
  NOW=$(php -r 'echo date("M "), str_pad(date("j"), 2, " ", STR_PAD_LEFT), date(" H:i:s");')
  sed "s/^[A-Z][a-z][a-z] [ 0-9][0-9] [0-9:]\{8\} /$NOW /" "$FIX" >"$W/fix.log"; FIX=$W/fix.log
fi
# OOM_PRELOAD=1: the lines are in the log before the first start of the boot (history: listed, never notified)
[ "${OOM_PRELOAD:-0}" = 1 ] && cat "$FIX" >"$W/var/log/syslog"
$BIN start >"$W/out.log" 2>&1 & DPID=$!
for _ in $(seq 1 40); do $BIN status >/dev/null 2>&1 && break; sleep 0.1; done
sleep 0.3
if [ "${OOM_PRELOAD:-0}" = 1 ]; then sleep 1   # the history is read and stored; LK_OOM_WAIT (5 s) more below
elif [ "$STALL" -gt 0 ]; then kill -STOP "$DPID"; sleep "$STALL"; cat "$FIX" >>"$W/var/log/syslog"; kill -CONT "$DPID"; else cat "$FIX" >>"$W/var/log/syslog"; fi
for _ in $(seq 1 100); do [ -s "$W/notify.log" ] && break; sleep 0.1; done
sleep 0.5
$BIN stop >/dev/null; wait "$DPID"
php -r '
  $calls = array_filter(explode("\1\n", (string)@file_get_contents($argv[1])), "strlen");
  echo count($calls), " notification(s)\n";
  foreach ($calls as $c) { $a = explode("\0", substr($c, 0, -1)); $o = [];
    for ($i = 0; $i < count($a) - 1; $i++) if ($a[$i][0] === "-") $o[$a[$i]] = $a[++$i];
    echo "Subject:     ", $o["-s"] ?? "", "\nDescription: ", $o["-d"] ?? "", "\nImportance:  ", $o["-i"] ?? "", "\n\n";
    foreach (explode(chr(92) . "n", $o["-m"] ?? "") as $l) echo "$l\n";
    echo "\n"; }' "$W/notify.log"
grep -E 'could not run|docker' "$W/var/log/lookout.log" 2>/dev/null | sed 's/^/lookout.log: /'
[ "${OOM_PRELOAD:-0}" = 1 ] && php -r '$f = json_decode((string)@file_get_contents($argv[1]), true); echo "findings: ", is_array($f) ? count($f["findings"] ?? $f) : 0, "\n";' "$W/var/local/emhttp/plugins/unraid-lookout/findings.json"
rm -rf "${W:?}"
