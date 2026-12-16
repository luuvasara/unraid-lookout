#!/bin/bash
# shellcheck disable=SC2015,SC2016
# The real daemon script against a scratch tree, with a stand-in for Unraid's notify.
set -uo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
W=$HERE/tests/.work/daemon; rm -rf "$W"
mkdir -p "$W/usr/local/share/unraid-lookout" "$W/boot/config/plugins/unraid-lookout" "$W/var/log/libvirt/qemu" "$W/var/run/unraid-lookout" "$W/var/local/emhttp/plugins/unraid-lookout" "$W/boot/logs"
cp "$HERE/src/usr/local/share/unraid-lookout/rules.json" "$W/usr/local/share/unraid-lookout/"
# one call per record: the arguments NUL-separated, then \001 and a line end (so `wc -l` counts calls when no argument
# holds a line break, and notify_check below finds one when it does)
cat >"$W/notify" <<'N'
#!/bin/bash
for a in "$@"; do printf '%s\0' "$a"; done >>"$NOTIFY_LOG"; printf '\1\n' >>"$NOTIFY_LOG"
N
chmod 755 "$W/notify"
export LK_ROOT=$W LK_PLUGIN_DIR=$HERE/src/usr/local/emhttp/plugins/unraid-lookout LK_POLL_US=50000 LK_NOTIFY=$W/notify NOTIFY_LOG=$W/notify.log
BIN="php -q $HERE/src/usr/local/bin/lookout"
fail=0; ok() { echo "ok   $*"; }; bad() { echo "FAIL $*"; fail=1; }
hit='Nov  5 10:00:00 srv kernel: BTRFS warning (device sdb1): devid 2 uuid 12 is missing'
echo "$hit" >"$W/var/log/syslog"; : >"$W/var/log/docker.log"
$BIN start >"$W/out.log" 2>&1 & DPID=$!
for _ in $(seq 1 40); do $BIN status >/dev/null 2>&1 && break; sleep 0.1; done
$BIN status >/dev/null 2>&1 && ok "daemon runs" || bad "daemon did not start: $(cat "$W/out.log")"
evil='Nov  5 10:00:05 srv kernel: BTRFS warning (device <img src=x onerror=alert(1)>): devid 2 uuid `id` is missing'
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -f "$W/var/local/emhttp/plugins/unraid-lookout/findings.json" ] && break; sleep 0.1; done
[ -f "$W/var/local/emhttp/plugins/unraid-lookout/findings.json" ] && ok "what was already in the log is listed at once" || bad "backlog not listed"
[ ! -s "$W/notify.log" ] && ok "what was already in the log sends no notification" || bad "notified on the backlog"
echo "$evil" >>"$W/var/log/syslog"
# hostile text for a second rule (its own notification): shell syntax, quote breaking, markup, an OSC escape
E=$'\033'; B=$'\007'
printf '%s\n' "Nov  5 10:00:06 srv kernel: BTRFS: error (device sdc1 ;\$(touch $W/pwned1) \`touch $W/pwned2\` \"'><script>x(1)</script> ${E}]0;t${B} ${E}[31m) in cleanup_transaction:1999: errno=-5 IO failure" >>"$W/var/log/syslog"
sleep 0.5
[ -n "$($BIN reload)" ] && sleep 0.3
$BIN stop >/dev/null; wait "$DPID"
n=$($BIN findings json | php -r '$d=json_decode(stream_get_contents(STDIN),true); $c=0; foreach($d["findings"] as $f) if($f["rule_id"]==="btrfs-dev-missing") $c+=$f["repeat_count"]; echo $c;')
[ "$n" = 2 ] && ok "lines from before the start and after it count: $n" || bad "count $n"
[ "$(wc -l <"$W/notify.log")" = 2 ] && ok "one notification per rule, for the new lines only" || bad "notifications: $(cat "$W/notify.log" 2>&1)"
# the mail body (-m, lines joined by the two characters \n) quotes the matched lines (2026.12.10c), made safe: no control
# character or backslash inside a line, no < or >, in any argument
notify_check() { php -r '
  $calls = array_filter(explode("\1\n", file_get_contents($argv[1])), "strlen"); $q = 0; $bad = [];
  foreach ($calls as $c) { $a = explode("\0", substr($c, 0, -1)); $i = array_search("-m", $a, true);
    foreach ($a as $v) if (preg_match("/[\\x00-\\x1f\\x7f<>]/", $v)) $bad[] = $v;
    if ($i !== false) foreach (explode(chr(92) . "n", $a[$i + 1]) as $l) { if (strpos($l, chr(92)) !== false) $bad[] = $l; if (preg_match("/^  Nov  ?5 10:00:0[56] kernel: BTRFS/", $l)) $q++; } }
  echo count($calls), " ", $q, " ", json_encode($bad, JSON_UNESCAPED_UNICODE);' "$W/notify.log"; }
read -r ncalls nquoted nbad <<<"$(notify_check)"
[ "$nquoted" -ge 2 ] && ok "the mail body quotes the log lines, one per line ($nquoted)" || bad "no quoted line: $ncalls $nquoted $(tr '\0\1' ' |' <"$W/notify.log")"
[ "$nbad" = "[]" ] && ok "no markup, control character or stray backslash in any argument" || bad "markup or a control character in the notification: $nbad"
[ ! -e "$W/pwned1" ] && [ ! -e "$W/pwned2" ] && ok "shell syntax in a log line ran nothing" || bad "a log line ran a command"
F=$W/var/local/emhttp/plugins/unraid-lookout/findings.json
grep -q 'pwned1' "$F" && ok "the hostile line is a finding" || bad "hostile line not listed"
grep -qiE '\\u001b|\\u0007' "$F" && bad "an escape sequence is stored in findings.json" || ok "no escape sequence stored in findings.json"
grep -qF 'alert' "$W/notify.log" && ok "critical goes out as alert" || bad "importance: $(cat "$W/notify.log")"
before=$($BIN findings json | md5sum)
# second start of this boot: from the end, and the cooldown holds
: >"$W/notify.log"
$BIN start >"$W/out.log" 2>&1 & DPID=$!
for _ in $(seq 1 40); do $BIN status >/dev/null 2>&1 && break; sleep 0.1; done
[ "$($BIN findings json | md5sum)" = "$before" ] && ok "a restart keeps the findings" || bad "findings changed by a restart"
$BIN clear >/dev/null
sleep 0.3
$BIN stop >/dev/null; wait "$DPID"
c=$($BIN findings json | php -r 'echo count(json_decode(stream_get_contents(STDIN),true)["findings"]);')
[ "$c" = 0 ] && ok "a restart does not read the log again, a clear stays cleared" || bad "findings after clear: $c"
[ ! -s "$W/notify.log" ] && ok "no notification from a restart" || bad "notified again"
# 2026.12.11d: a drive that goes away notifies at the default level, once per drive and drop, also across a restart.
# No drive map here, so the drive is told by its port (example data).
: >"$W/notify.log"
$BIN start >"$W/out.log" 2>&1 & DPID=$!
for _ in $(seq 1 40); do $BIN status >/dev/null 2>&1 && break; sleep 0.1; done
printf '%s\n' 'Nov  5 10:10:00 srv kernel: ata12.00: disable device' 'Nov  5 10:10:01 srv kernel: ata12.00: detaching (SCSI 11:0:0:0)' >>"$W/var/log/syslog"
sleep 0.3
$BIN stop >/dev/null; wait "$DPID"
[ "$(wc -l <"$W/notify.log")" = 1 ] && grep -qa 'drive went away' "$W/notify.log" && ok "a drive that goes away: one notification at the default level" || bad "drop notifications: $(tr '\0\1' ' |' <"$W/notify.log")"
grep -q '"p:ata12"' "$W/boot/config/plugins/unraid-lookout/drops.json" && ok "the drop is kept on the flash drive" || bad "drops.json: $(cat "$W/boot/config/plugins/unraid-lookout/drops.json" 2>&1)"
: >"$W/notify.log"
$BIN start >"$W/out.log" 2>&1 & DPID=$!
for _ in $(seq 1 40); do $BIN status >/dev/null 2>&1 && break; sleep 0.1; done
echo 'Nov  5 10:10:40 srv kernel: ata12.00: disable device' >>"$W/var/log/syslog"
sleep 0.3
$BIN stop >/dev/null; wait "$DPID"
[ ! -s "$W/notify.log" ] && ok "after a restart, a later line of the same drop: none" || bad "the drop notified again: $(tr '\0\1' ' |' <"$W/notify.log")"
# two starts in the same instant make ONE daemon (CodeRabbit U3): the second says so and ends. Ten rounds, because the
# window between the check and the pid file is short.
two=0; said=0
for _ in $(seq 1 10); do
  rm -f "$W/var/run/unraid-lookout/"*
  $BIN start >"$W/s1.log" 2>&1 & P1=$!
  $BIN start >"$W/s2.log" 2>&1 & P2=$!
  sleep 0.6
  c=0; for cl in /proc/[0-9]*/cmdline; do tr '\0' ' ' <"$cl" 2>/dev/null | grep -q "^php -q .*bin/lookout start" && c=$((c+1)); done
  [ "$c" -gt 1 ] && two=$((two+1))
  cat "$W/s1.log" "$W/s2.log" | grep -q '^Already running' && said=$((said+1))
  $BIN stop >/dev/null 2>&1; kill "$P1" "$P2" 2>/dev/null; wait "$P1" "$P2" 2>/dev/null
done
[ "$two" = 0 ] && ok "two concurrent starts: never two daemons (10 rounds)" || bad "two daemons in $two of 10 rounds"
[ "$said" = 10 ] && ok "the second start says Already running (10 rounds)" || bad "Already running said in $said of 10 rounds"
# a daemon that is ending still holds the lock for a moment after its pid file is gone (a restart starts in that
# moment): the new start waits for the lock instead of saying "Already running" with nothing running. A stand-in holds
# the lock for 1.5 s with no pid file.
rm -f "$W/var/run/unraid-lookout/"*
flock "$W/var/run/unraid-lookout/daemon.lock" sleep 1.5 & HOLD=$!
sleep 0.2
$BIN start >"$W/s3.log" 2>&1 & DPID=$!
for _ in $(seq 1 40); do $BIN status >/dev/null 2>&1 && break; sleep 0.1; done
$BIN status >/dev/null 2>&1 && ok "a start waits for a lock that is being let go, then runs" || bad "the lock of an ending daemon stopped the start: $(cat "$W/s3.log")"
$BIN stop >/dev/null 2>&1; wait "$DPID" "$HOLD" 2>/dev/null
# the lock is not handed to the programs the daemon starts: a notification still running (a slow mail or push agent)
# when the daemon is ended by a signal must not keep the next start out. The stand-in notify takes 8 s.
rm -f "$W/var/run/unraid-lookout/"* "$W/slow-started"
cat >"$W/slow-notify" <<'N'
#!/bin/bash
echo $$ >"$SLOW_MARK"; exec sleep 8
N
chmod 755 "$W/slow-notify"
LK_NOTIFY=$W/slow-notify SLOW_MARK=$W/slow-started $BIN start >"$W/s4.log" 2>&1 & DPID=$!
for _ in $(seq 1 40); do $BIN status >/dev/null 2>&1 && break; sleep 0.1; done
echo "Nov  5 10:00:09 srv kernel: XFS (md1p1): Corruption of in-memory data detected. Shutting down filesystem" >>"$W/var/log/syslog"
for _ in $(seq 1 150); do [ -e "$W/slow-started" ] && break; sleep 0.1; done
[ -e "$W/slow-started" ] && ok "control: the daemon is inside a notification" || bad "no notification started: $(cat "$W/s4.log")"
kill -TERM "$DPID"; wait "$DPID" 2>/dev/null; rm -f "$W/var/run/lookout.pid"
$BIN start >"$W/s5.log" 2>&1 & DPID=$!
for _ in $(seq 1 20); do $BIN status >/dev/null 2>&1 && break; sleep 0.1; done
$BIN status >/dev/null 2>&1 && ok "a notification left running by a killed daemon does not hold the lock" || bad "the next start was kept out: $(cat "$W/s5.log")"
$BIN stop >/dev/null 2>&1; wait "$DPID" 2>/dev/null
# end the stand-in notify (its pid, checked by name), so no idle process is left behind
SP=$(cat "$W/slow-started" 2>/dev/null); [ -n "$SP" ] && [ "$(cat "/proc/$SP/comm" 2>/dev/null)" = sleep ] && kill "$SP"
# 2026.12.13a: an out-of-memory kill, through the real daemon (tests/oom-render.sh): one notification that names the
# container. A daemon stopped 4 s (SIGSTOP, as a hung server stops it) with LK_STALL_SECONDS=2 says the server hung before
# the kill; control: the same lines without the stop say nothing of a hang.
R0=$(bash "$HERE/tests/oom-render.sh" "$HERE/tests/fixtures/oom-global-sysrq.log")
R1=$(bash "$HERE/tests/oom-render.sh" "$HERE/tests/fixtures/oom-global-sysrq.log" 4)
grep -q '^1 notification(s)$' <<<"$R0" && grep -q '^Subject:     Lookout: out-of-memory kill forced by hand, frigate.capture killed in container frigate$' <<<"$R0" && ok "daemon: one notification for the kill, naming the container" || bad "daemon OOM mail: $R0"
grep -q '^Before: the server was likely unresponsive' <<<"$R1" && grep -q 'lookout.log: .*could not run for [4-9] s' <<<"$R1" && ok "daemon: a 4 s stop before the kill is reported as a hang (Before line, lookout.log)" || bad "no stall: $R1"
! grep -q 'Before:\|could not run' <<<"$R0" && ok "control: no stop, no hang reported" || bad "a hang reported without a stop: $R0"
# a kill without its "Killed process" line in the logs of before the first start (history): stored, never notified,
# also after the 5 s wait for the missing line; control: the same two lines as new lines notify after that wait
grep -E 'invoked oom-killer|oom-kill:' "$HERE/tests/fixtures/oom-global-sysrq.log" >"$W/oom-cut.log"
R2=$(OOM_PRELOAD=1 bash "$HERE/tests/oom-render.sh" "$W/oom-cut.log")
R3=$(bash "$HERE/tests/oom-render.sh" "$W/oom-cut.log")
grep -q '^0 notification(s)$' <<<"$R2" && grep -q '^findings: [1-9]' <<<"$R2" && ok "daemon: an unfinished kill in the history is listed, not notified" || bad "history kill: $R2"
grep -q '^1 notification(s)$' <<<"$R3" && ok "control: the same unfinished kill as new lines is notified after the wait" || bad "live unfinished kill: $R3"
# the page's save keeps what the Mute button stored
A=$HERE/src/usr/local/emhttp/plugins/unraid-lookout/include/ajax.php
req() { LK_BIN=/bin/true php -r '$_SERVER["REQUEST_METHOD"]="POST"; parse_str($argv[1], $_POST); include $argv[2];' "$1" "$A" >/dev/null; }
req 'action=mute&rule=rule-a'
req 'action=saveConfig&config={"notify":"warning"}'
grep -q '"rule-a"' "$W/boot/config/plugins/unraid-lookout/config.json" && ok "saving the settings keeps muted rules" || bad "mute lost: $(cat "$W/boot/config/plugins/unraid-lookout/config.json")"
grep -q '"notify": "warning"' "$W/boot/config/plugins/unraid-lookout/config.json" && ok "the save itself worked" || bad "save lost"
# acknowledge / clear / mute that cannot write answer ok:false (CodeRabbit U2). A directory where the file belongs makes the
# write fail also for root; control: the same request with a writable file answers ok:true.
reqo() { LK_BIN=/bin/true php -r '$_SERVER["REQUEST_METHOD"]="POST"; parse_str($argv[1], $_POST); include $argv[2];' "$1" "$A" 2>/dev/null; }
S=$W/var/local/emhttp/plugins/unraid-lookout; C=$W/boot/config/plugins/unraid-lookout/config.json
rm -rf "$S/findings.json"; echo '{"findings":[{"id":"abc123","acknowledged":false}]}' >"$S/findings.json"
for a in 'action=acknowledge&id=abc123' 'action=acknowledgeAll' 'action=clearFindings'; do
  [ "$(reqo "$a" | grep -c '"ok":true')" = 1 ] && ok "control, writable: $a answers ok:true" || bad "control $a: $(reqo "$a")"
done
rm -f "$S/findings.json"; mkdir "$S/findings.json"
for a in 'action=acknowledge&id=abc123' 'action=acknowledgeAll' 'action=clearFindings'; do
  reqo "$a" | grep -q '"ok":false.*Cannot write the findings file' && ok "unwritable: $a answers ok:false" || bad "unwritable $a: $(reqo "$a")"
done
ls "$S"/findings.json.tmp.* >/dev/null 2>&1 && bad "a tmp file was left behind" || ok "no tmp file left behind"
rmdir "$S/findings.json"
rm -f "$C"; mkdir "$C"
reqo 'action=mute&rule=rule-b' | grep -q '"ok":false.*Cannot write the settings file' && ok "unwritable: mute answers ok:false" || bad "mute: $(reqo 'action=mute&rule=rule-b')"
exit $fail
