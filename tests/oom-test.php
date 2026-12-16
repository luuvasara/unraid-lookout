<?php
/* Out-of-memory kills (2026.12.13a). Fixtures in tests/fixtures: oom-global-sysrq.log is a kill forced with SysRq f
 * on a server with no swap: the whole server ran out, the container had no limit, the kill was forced with Alt+SysRq+F.
 * oom-memcg.log, oom-host.log, oom-hostile.log (task name $(id)), oom-vm.log, oom-plex.log and oom-memcg-dump{,-5x}.log (with the kernel's task dump) are example data in the kernel's format. A stand-in for
 * docker answers `docker inspect` from tests/fixtures/docker-inspect.json and logs every call. */
/* a PHP notice or warning is a failure too: an "Undefined array key" once hid behind a passing check */
error_reporting(-1);
set_error_handler(function (int $no, string $msg, string $file, int $line): bool { global $fail; if (!(error_reporting() & $no)) return false;   // @ silenced on purpose
  echo "FAIL php: $msg (" . basename($file) . ":$line)\n"; $fail = 1; return true; });
date_default_timezone_set('Etc/GMT-2');   // UTC+2 all year: the fixtures' syslog times are local times at UTC+2
$here = dirname(__DIR__);
$root = "$here/tests/.work/oom";
exec('rm -rf ' . escapeshellarg($root));
foreach (['usr/local/share/unraid-lookout', 'boot/config/plugins/unraid-lookout', 'var/run/unraid-lookout', 'var/local/emhttp/plugins/unraid-lookout', 'proc'] as $d) mkdir("$root/$d", 0755, true);
copy("$here/src/usr/local/share/unraid-lookout/rules.json", "$root/usr/local/share/unraid-lookout/rules.json");
file_put_contents("$root/proc/meminfo", "MemTotal:       32626440 kB\nMemFree:          412000 kB\nSwapTotal:             0 kB\n");
file_put_contents("$root/docker", <<<'D'
#!/bin/bash
echo "$*" >>"$DOCKER_CALLS"
[ -n "${DOCKER_SLEEP:-}" ] && sleep "$DOCKER_SLEEP"
[ "${1:-}" = inspect ] || exit 1
php -r '$d = json_decode(file_get_contents($argv[1]), true); $id = end($argv);
  foreach ($d as $c) if (strncmp($c["Id"], $id, strlen($id)) === 0) { echo json_encode([$c]), "\n"; exit(0); }
  echo "[]\n"; exit(1);' "$DOCKER_FIXTURE" "$@"
D);
chmod("$root/docker", 0755);
file_put_contents("$root/notify", "#!/bin/bash\nfor a in \"\$@\"; do printf '%s\\0' \"\$a\"; done >>\"\$NOTIFY_LOG\"; printf '\\1\\n' >>\"\$NOTIFY_LOG\"\n");
chmod("$root/notify", 0755);
$calls = "$root/docker.calls";
putenv("LK_ROOT=$root"); putenv("LK_DOCKER=$root/docker"); putenv("DOCKER_CALLS=$calls"); putenv("DOCKER_FIXTURE=$here/tests/fixtures/docker-inspect.json");
putenv("LK_NOTIFY=$root/notify"); putenv("NOTIFY_LOG=$root/notify.log");
require "$here/src/usr/local/emhttp/plugins/unraid-lookout/include/lookout.php";
$fail = 0;
function t(string $name, bool $ok, string $why = ''): void { global $fail; echo $ok ? "ok   $name\n" : "FAIL $name $why\n"; if (!$ok) $fail = 1; }
[$compiled] = lk_compile(lk_load_rules());
function fx(string $name): array { return file(dirname(__DIR__) . "/tests/fixtures/$name.log", FILE_IGNORE_NEW_LINES); }
/* the daemon's loop for these lines: each matching line fed once, hits keyed by rule, signature and kill */
function feed(array $compiled, array $lines, int $now = 1797174318): array {
  $p = [];
  foreach ($lines as $l) {
    $oom = null;
    // as the daemon reads a line (2026.12.16b: lk_line_hits, which also notes the kernel's task dump); lk_match before
    foreach ((function_exists('lk_line_hits') ? lk_line_hits($compiled, $l, 'syslog', $now) : lk_match($compiled, $l, 'syslog')) as $r) {
      if (($r['context'] ?? '') === 'oom' && $oom === null) $oom = lk_oom_feed($l, $now);
      $k = $r['id'] . ':' . lk_signature($l) . ($oom ? ":$oom" : '');
      if (isset($p[$k])) $p[$k][4]++; else $p[$k] = [$r, $l, 'syslog', $now, 1, $l, $now] + ($oom ? [7 => $oom] : []);
    }
  }
  return array_values($p);
}
function body(array $m): array { return explode('\n', $m['message']); }
/* the advice as one line: the mail wraps it at spaces, two spaces in */
function advice(array $m): string { $L = body($m); $i = array_search('What to do:', $L, true); return $i === false ? '' : implode(' ', array_map('trim', array_slice($L, $i + 1))); }
function has(array $lines, string $prefix): string { foreach ($lines as $l) if (str_starts_with($l, $prefix)) return $l; return ''; }
function report_of(array $compiled, string $fixture): array {
  lk_oom_events([]);
  $hits = feed($compiled, fx($fixture));
  $groups = lk_notify_groups($hits, array_column(array_map(fn($h) => [$h[0]['id'], $h[0]], $hits), 1, 0));
  $g = reset($groups);
  return [$hits, $groups, lk_notify_message($g['hits'], $g['drive'], $g['oom'] ?? null)];
}

// ---- the lines themselves ----
$real = fx('oom-global-sysrq');
t('the rule matches the three kill lines of the forced kill, not the sysrq lines', count(array_filter($real, fn($l) => lk_match($compiled, $l, 'syslog'))) === 3);
$f = lk_oom_parse($real[4]);
t('invoked line: invoker and order -1', $f === ['invoker' => 'kworker/7:1', 'order' => -1], json_encode($f));
$f = lk_oom_parse($real[5]);
t('oom-kill line: constraint, global, cgroup, task, pid', ($f['constraint'] ?? '') === 'CONSTRAINT_NONE' && $f['global'] === true && $f['task'] === 'frigate.capture' && $f['pid'] === 3970475
  && $f['memcg'] === '/docker/7a505c7e4e4807f94efc3f0f8286c51b2fabff69875a89a3c3e14804fb51034d', json_encode($f));
$f = lk_oom_parse($real[6]);
t('Killed process line: pid, task, anon-rss in kB, not a cgroup kill', $f['killed_pid'] === 3970475 && $f['anon_kb'] === 23355940 && $f['shmem_kb'] === 60328 && $f['memcg_kill'] === false, json_encode($f));
$f = lk_oom_parse(fx('oom-memcg')[3]);
t('memcg oom-kill line: CONSTRAINT_MEMCG, not global, oom_memcg', $f['constraint'] === 'CONSTRAINT_MEMCG' && $f['global'] === false && str_starts_with($f['oom_memcg'], '/docker/0b1c'), json_encode($f));
t('control: a line of another program saying "Out of memory" is no kill line', lk_oom_parse('Dec 13 17:05:17 srv php-fpm[12]: Out of memory (allocated 2097152)') === []);
t('a task name with a comma is read whole', (lk_oom_parse('Dec 13 1:00:00 srv kernel: oom-kill:constraint=CONSTRAINT_NONE,nodemask=(null),cpuset=/,mems_allowed=0,global_oom,task_memcg=/,task=a,b,pid=7,uid=0')['task'] ?? '') === 'a,b');

// ---- the forced kill: one kill, the container named at detection ----
@unlink($calls);
[$hits, $groups, $m] = report_of($compiled, 'oom-global-sysrq');
$L = body($m);
echo "  subject:     {$m['subject']}\n  description: {$m['description']}\n  message:\n    " . implode("\n    ", $L) . "\n";
t('the three lines are one kill: one group, one notification', count($groups) === 1 && count(reset($groups)['hits']) === 3, json_encode(array_keys($groups)));
t('subject: a forced kill (order=-1), what was killed and in which container', $m['subject'] === 'Lookout: out-of-memory kill forced by hand, frigate.capture killed in container frigate', $m['subject']);
t('What: forced by SysRq f (keyboard or /proc/sysrq-trigger), not "the whole server ran out"', str_starts_with(has($L, 'What:   '), 'What:   An out-of-memory kill was forced by hand (SysRq f: Alt+SysRq+F on a keyboard, or \'f\' written to /proc/sysrq-trigger); the kernel killed frigate.capture (pid 3970475) in container frigate') && !str_contains(has($L, 'What:'), 'whole server'), has($L, 'What:'));
t('In: container name, image and short id', has($L, 'In:     ') === 'In:     container frigate, image ghcr.io/blakeblackshear/frigate:0.18.3, id 7a505c7e4e48', has($L, 'In:'));
t('Limit: none, read from docker when the line was read', preg_match('/^Limit:  none: frigate may use all of the server\'s memory \(checked at \d\d:\d\d:\d\d\)$/', has($L, 'Limit:')) === 1, has($L, 'Limit:'));
t('Memory: plain units, of the RAM, swap', has($L, 'Memory: ') === 'Memory: frigate.capture used 22.3 GiB (anon-rss) of 31.1 GiB RAM; no swap', has($L, 'Memory:'));
t('no separate How line: the forced kill is said in What', has($L, 'How:') === '');
t('control: no stall recorded, so no Before line', has($L, 'Before:') === '');
$adv = advice($m);
t('advice: a limit in its compose file, with an example value and the reason', str_contains($adv, 'Set a memory limit on frigate: in its compose file (project frigate, service frigate): mem_limit: 6g') && str_contains($adv, 'Why: with a limit'), $adv);
t('advice: a forced kill says who starts one before the limit advice', str_starts_with($adv, 'A forced kill is started by a person (Alt+SysRq+F)'), $adv);
t('advice: no Plex or unraid-api lines for frigate', !preg_match('/plex|unraid-api|connect/i', $adv), $adv);
t('docker was asked once, by the full id, as an argument list', trim((string)@file_get_contents($calls)) === 'inspect --type container 7a505c7e4e4807f94efc3f0f8286c51b2fabff69875a89a3c3e14804fb51034d', (string)@file_get_contents($calls));
t('the mail stays within the notify limits', strlen($m['message']) <= LK_NOTIFY_MSG && strlen($m['subject']) <= LK_NOTIFY_SUBJECT && strlen($m['description']) <= LK_NOTIFY_DESC);
// the container is recreated after the kill: what was looked up at detection stays
putenv("DOCKER_FIXTURE=$root/none.json"); file_put_contents("$root/none.json", '[]');
$g = reset($groups);
$m2 = lk_notify_message($g['hits'], null, lk_oom_event($g['oom']['id']));
t('the container recreated (its id gone) after detection: the mail still names it', str_contains($m2['subject'], 'container frigate'), $m2['subject']);
// the finding keeps the facts and the specific text
[$d] = lk_merge_hits(['findings' => []], $hits, 300, 500);
$fd = $d['findings'][0];
t('the finding names the container and keeps its facts', ($fd['oom']['name'] ?? '') === 'frigate' && ($fd['oom']['limit'] ?? -1) === 0 && str_contains($fd['description'], 'container frigate') && str_contains($fd['recommendation'], 'mem_limit'), json_encode($fd['oom'] ?? null));
// detection after the container is gone already: said so, nothing made up
lk_oom_events([]);
$hits = feed($compiled, array_map(fn($l) => str_replace('7a505c7e4e48', 'deadbeef0000', $l), $real));
$gs = lk_notify_groups($hits, ['docker-oom-killed' => $hits[0][0]]); $g = reset($gs);
$m3 = lk_notify_message($g['hits'], null, $g['oom']);
t('a container already gone at detection: its short id and why there is no name', str_contains(has(body($m3), 'In:'), 'container deadbeef0000 (docker had no container with this id any more') && has(body($m3), 'Limit:') === '', has(body($m3), 'In:'));
putenv("DOCKER_FIXTURE=$here/tests/fixtures/docker-inspect.json");

// ---- a container that hit its own limit ----
[, , $m] = report_of($compiled, 'oom-memcg');
$L = body($m);
t('memcg: subject says the container hit its limit, with the limit', $m['subject'] === 'Lookout: container example-app hit its memory limit of 6.0 GiB, python3 killed', $m['subject']);
t('memcg: the rest of the server was fine', str_contains(has($L, 'What:'), 'The rest of the server was not short of memory') && !str_contains(has($L, 'What:'), 'whole server'));
t('memcg: Limit 6.0 GiB, all in use; Memory against the limit', str_starts_with(has($L, 'Limit:'), 'Limit:  6.0 GiB, all of it in use') && str_contains(has($L, 'Memory:'), 'of its 6.0 GiB limit'), has($L, 'Memory:'));
t('memcg: advice to raise the 6 GiB limit gives a larger value (9g), with the literal labels', str_contains(advice($m), 'raise the limit: Docker tab, click its icon, Edit, switch Basic View to Advanced View (top right), add --memory=9g to Extra Parameters, Apply (ex. 9g, half as much again as the 6.0 GiB it has now)'), advice($m));
t('control: the raise advice does not give the present value as the new one', !str_contains(advice($m), '--memory=6g'), advice($m));
t('control: memcg kill is not "forced by hand"', !str_contains($m['message'], 'forced'));
// its own limit, and gone before the lookup (ex. a docker run --rm --memory 1g job): it had a limit, so
// the advice must not tell the reader to set one
lk_oom_events([]);
$hits = feed($compiled, array_map(fn($l) => str_replace('0b1c2d3e4f5a', 'feedface0000', $l), fx('oom-memcg')));
$gs = lk_notify_groups($hits, ['docker-oom-killed' => $hits[0][0]]); $g = reset($gs);
$m4 = lk_notify_message($g['hits'], null, $g['oom']);
t('memcg, container gone: says it had its own limit and was a short job', str_contains(advice($m4), 'had a memory limit of its own and used all of it (about 5.9 GiB') && str_contains(advice($m4), "'docker run --rm'"), advice($m4));
t('control: memcg, container gone: no "set a memory limit" advice', !str_contains(advice($m4), 'set a memory limit'), advice($m4));
t('control: the gone-container test really had no name', str_contains(has(body($m4), 'In:'), 'container feedface0000 (docker had no container'), has(body($m4), 'In:'));

// ---- not a container ----
@unlink($calls);
[, , $m] = report_of($compiled, 'oom-host');
$L = body($m);
t('host: subject says not in a container', $m['subject'] === 'Lookout: server out of memory, python3 killed (not in a container)', $m['subject']);
t('host: In says the server itself', str_starts_with(has($L, 'In:'), 'In:     the server itself, not a container or VM'));
t('host: docker is not asked', !is_file($calls));
t('host: advice for a program of the server, no docker limit', str_contains(advice($m), "ps aux") && !str_contains(advice($m), 'Extra Parameters'));
[, , $m] = report_of($compiled, 'oom-vm');
t('VM: named from the libvirt cgroup, escapes decoded', $m['subject'] === 'Lookout: server out of memory, qemu-system-x86 killed in VM Windows 11' && str_contains(advice($m), 'VMs tab, click its icon, Edit, Memory'), $m['subject']);
lk_oom_events([]);
$id = lk_oom_feed('Dec 13 1:00:00 srv kernel: oom-kill:constraint=CONSTRAINT_NONE,nodemask=(null),cpuset=/,mems_allowed=0,global_oom,task_memcg=/,task=node,pid=7,uid=0', 1797174318);
t('unraid-api (node on the host): the Connect advice', str_contains(lk_oom_report(lk_oom_event($id))['advice'], 'unraid-api restart'));

// ---- Plex: its own advice, only for Plex ----
[, , $m] = report_of($compiled, 'oom-plex');
t('Plex: the transcoder directory advice and the shared memory it held', str_contains(advice($m), 'For Plex: set its transcoder temporary directory') && str_contains($m['message'], '18.1 GiB of shared memory'), advice($m));
$nomem = ['task' => 'worker', 'pid' => 1, 'constraint' => 'CONSTRAINT_NONE', 'global' => true, 'anon_kb' => 1048576, 'meminfo' => false, 'ram_kb' => 0,
          'where' => ['kind' => 'docker', 'name' => 'example-app', 'cgroup' => '/docker/x', 'id' => 'x', 'template' => true, 'limit' => 0]];
$r = lk_oom_report($nomem);
t('/proc/meminfo unread: no "0.0 GiB" anywhere, the advice says the server\'s RAM', !str_contains(json_encode($r), '0.0 GiB') && str_contains($r['advice'], "well below the server's RAM"), $r['advice']);
$r = lk_oom_report(['meminfo' => true, 'ram_kb' => 32626440] + $nomem);
t('control: with /proc/meminfo read, the advice gives the RAM in GiB', str_contains($r['advice'], 'well below the 31.1 GiB of RAM'), $r['advice']);
$r = lk_oom_report(['task' => 'Plex Media Scan', 'where' => ['kind' => 'host', 'name' => '', 'cgroup' => '/']]);
t('host: a task name with a space is not put in the command: NAME stands in', str_contains($r['advice'], "ps aux | grep -F -- 'NAME'") && !str_contains($r['advice'], 'Plex Media Scan'), $r['advice']);
$r = lk_oom_report(['task' => 'python3', 'where' => ['kind' => 'host', 'name' => '', 'cgroup' => '/']]);
t('control: a plain task name is in the command, in single quotes', str_contains($r['advice'], "ps aux | grep -F -- 'python3'."), $r['advice']);
/* names a process can give itself: each would run when the command is pasted */
foreach (['$(id)', '`id`', 'x;id', "a\nb", "it's", 'a"b', '-e', 'a b', 'x|sh', '${IFS}'] as $evil) {
  $r = lk_oom_report(['task' => $evil, 'where' => ['kind' => 'host', 'name' => '', 'cgroup' => '/']]);
  t('hostile task name ' . json_encode($evil) . ': the command shows NAME, the name is not in the advice', str_contains($r['advice'], "grep -F -- 'NAME'") && !str_contains($r['advice'], $evil), $r['advice']);
}
/* the same through the kernel's lines, as the daemon reads them */
@unlink($calls);
[, , $m] = report_of($compiled, 'oom-hostile');
t('hostile task name from the log: the mail\'s command shows NAME', str_contains(advice($m), "grep -F -- 'NAME'") && !str_contains(advice($m), '$(id)'), advice($m));
t('control: no Plex advice for the memcg and host kills', !str_contains(lk_oom_report(['task' => 'python3', 'where' => ['kind' => 'host', 'name' => '', 'cgroup' => '/']])['advice'], 'Plex'));

// ---- the hang before the kill ----
lk_oom_events([]);
$now = 1797174318;   // Dec 13 17:05:18 EET
foreach (['Dec 13 16:29:06 srv a: x', 'Dec 13 16:59:13 srv a: y', 'Dec 13 17:03:40 srv a: z'] as $l) lk_syslog_times($l, $now);
lk_stalls([$now - 1440, $now - 1, 1439]);
$hits = feed($compiled, $real, $now);
$gs = lk_notify_groups($hits, ['docker-oom-killed' => $hits[0][0]]); $g = reset($gs);
$before = has(body(lk_notify_message($g['hits'], null, $g['oom'])), 'Before:');
echo "  $before\n";
t('a stall that ended just before the kill: Before line with minutes, times and the syslog lines in it', preg_match('/^Before: the server was likely unresponsive for about 24 minutes before the kill: Lookout, which checks the logs every second, could not run from \d\d:\d\d to \d\d:\d\d; syslog has 2 lines in that time$/', $before) === 1, $before);
lk_oom_events([]);
$hits = feed($compiled, $real, $now + 660);   // 11 minutes: a literal, so that a wrong LK_STALL_NEAR shows
$gs = lk_notify_groups($hits, ['docker-oom-killed' => $hits[0][0]]); $g = reset($gs);
t('control: a stall that ended 11 minutes before the kill is not "before the kill"', has(body(lk_notify_message($g['hits'], null, $g['oom'])), 'Before:') === '');

// ---- CodeRabbit 2026-12-13 on 9f499ce ----
// a cpuset or memory-policy kill: the kernel prints global_oom for it too, but only some memory nodes ran out
$cp = lk_oom_report(['task' => 'worker', 'pid' => 5, 'constraint' => 'CONSTRAINT_CPUSET', 'global' => true, 'where' => ['kind' => 'host', 'name' => '', 'cgroup' => '/']]);
t('CONSTRAINT_CPUSET with global_oom is not "the whole server"', !str_contains($cp['subject'] . implode(' ', array_column($cp['lines'], 1)), 'whole server ran out') && str_contains($cp['subject'], 'CONSTRAINT_CPUSET'), $cp['subject']);
$cp = lk_oom_report(['task' => 'worker', 'pid' => 5, 'constraint' => 'CONSTRAINT_NONE', 'global' => true, 'where' => ['kind' => 'host', 'name' => '', 'cgroup' => '/']]);
t('control: CONSTRAINT_NONE with global_oom is the whole server', str_contains($cp['subject'], 'server out of memory'), $cp['subject']);
// a memory-cgroup kill whose limit is on a parent cgroup (oom_memcg) and not on the container's own
lk_oom_events([]);
$mc = array_map(fn($l) => preg_replace('#,oom_memcg=/docker/[0-9a-f]{64},#', ',oom_memcg=/docker,', $l), fx('oom-memcg'));
t('fixture: the parent-limit variant really changed oom_memcg', count(array_filter($mc, fn($l) => str_contains($l, 'oom_memcg=/docker,'))) === 1, implode("\n", fx('oom-memcg')));
$hits = feed($compiled, $mc); $gs = lk_notify_groups($hits, ['docker-oom-killed' => $hits[0][0]]); $g = reset($gs);
$mp = lk_notify_message($g['hits'], null, $g['oom']);
t('memcg with a parent limit: the cgroup whose limit fired is named, not "container X hit its own limit"', str_starts_with($mp['subject'], 'Lookout: cgroup /docker hit its memory limit, python3 killed in container example-app') && !str_contains($mp['message'], 'all of it in use') && !str_contains(advice($mp), 'raise the limit'), $mp['subject'] . ' | ' . advice($mp));
lk_oom_events([]);
$hits = feed($compiled, fx('oom-memcg')); $gs = lk_notify_groups($hits, ['docker-oom-killed' => $hits[0][0]]); $g = reset($gs);
t('control: oom_memcg = task_memcg is the container\'s own limit', str_starts_with(lk_notify_message($g['hits'], null, $g['oom'])['subject'], 'Lookout: container example-app hit its memory limit'));
// ---- local CodeRabbit 2026-12-13 on 4f96b45 ----
// the victim in a cgroup below the container's own: the container's limit is still its own
lk_oom_events([]);
$leaf = array_map(fn($l) => preg_replace('#,task_memcg=(/docker/[0-9a-f]{64}),#', ',task_memcg=$1/worker,', $l), fx('oom-memcg'));
t('fixture: the leaf variant really moved task_memcg below the container', count(array_filter($leaf, fn($l) => str_contains($l, '/worker,'))) === 1);
$hits = feed($compiled, $leaf); $gs = lk_notify_groups($hits, ['docker-oom-killed' => $hits[0][0]]); $g = reset($gs);
$ml = lk_notify_message($g['hits'], null, $g['oom']);
t('victim in /docker/ID/worker, limit on /docker/ID: the container hit its own limit', str_starts_with($ml['subject'], 'Lookout: container example-app hit its memory limit of 6.0 GiB') && str_contains($ml['message'], 'all of it in use'), $ml['subject']);
// raising a limit that is already large: no example value past half of the RAM
$base = ['task' => 'w', 'pid' => 5, 'anon_kb' => 1000, 'ram_kb' => 32626440, 'meminfo' => true, 'swap_kb' => 0,
         'where' => ['kind' => 'docker', 'name' => 'app', 'cgroup' => '/docker/x', 'root' => '/docker/x', 'id' => 'x', 'template' => true, 'limit' => 12 * 1073741824]];
$a = lk_oom_report($base + ['constraint' => 'CONSTRAINT_MEMCG', 'oom_memcg' => '/docker/x'])['advice'];
t('memcg with a 12 GiB limit on 31 GiB RAM: raise "above the 12.0 GiB", no 18g example', str_contains($a, 'with a value above the 12.0 GiB it has now') && !str_contains($a, '18g') && !str_contains($a, '--memory=6g'), $a);
// a container with a limit, killed by a cpuset or a forced kill: the advice does not say the server ran out
$a = lk_oom_report($base + ['constraint' => 'CONSTRAINT_CPUSET', 'global' => true])['advice'];
t('cpuset kill of a container with a limit: cpuset advice, not "the server ran out"', str_contains($a, 'cpuset') && !str_contains($a, 'server ran out'), $a);
$a = lk_oom_report($base + ['constraint' => 'CONSTRAINT_NONE', 'global' => true, 'order' => -1])['advice'];
t('forced kill of a container with a limit: not "the server ran out"', str_contains($a, 'A forced kill is started') && !str_contains($a, 'server ran out'), $a);
$a = lk_oom_report($base + ['constraint' => 'CONSTRAINT_NONE', 'global' => true, 'order' => 0])['advice'];
t('control: a real whole-server kill of a container with a limit says the server ran out', str_contains($a, 'The server ran out although app has a limit'), $a);
// a kill by a memory limit asks docker again (the limit can change without a new id); other kills use the minute's answer
@unlink($calls);
lk_docker_container('7a505c7e4e48'); lk_docker_container('7a505c7e4e48');
$n1 = count(file($calls));
lk_docker_container('7a505c7e4e48', true);
$n2 = count(file($calls));
t('fresh lookup asks docker again; control: the second plain lookup used the cache', $n1 === 1 && $n2 === 2, "$n1 $n2");
// the same task killed in two containers within the dedup window: two notifications (lk_signature makes ids alike)
lk_oom_events([]);
$cfg = lk_config();
@unlink("$root/notify.log"); @unlink("$root/var/run/unraid-lookout/notified.json");
exec('rm -f ' . escapeshellarg("$root/var/local/emhttp/plugins/unraid-lookout/findings.json"));
lk_flush(feed($compiled, $real, 1797174318), $cfg);
lk_oom_events([]);
$other = array_map(fn($l) => str_replace(['7a505c7e4e4807f94efc3f0f8286c51b2fabff69875a89a3c3e14804fb51034d', '3970475', '17:05:17'], ['c0ffee11c0ffee22c0ffee33c0ffee44c0ffee55c0ffee66c0ffee77c0ffee88', '3970999', '17:07:17'], $l), $real);
t('fixture: the second kill is in another container, same task, 2 minutes later', str_contains(implode("\n", $other), 'task_memcg=/docker/c0ffee11') && str_contains(implode("\n", $other), 'task=frigate.capture'));
lk_flush(feed($compiled, $other, 1797174438), $cfg);
$n = count(array_filter(explode("\1\n", (string)@file_get_contents("$root/notify.log")), 'strlen'));
t('the same task killed in a second container 2 minutes later: notified too', $n === 2, "$n");
// past LK_FLOOD_SIGNATURES different kills of the rule in the window the findings fold into one; each container is still news
@unlink("$root/notify.log"); @unlink("$root/var/run/unraid-lookout/notified.json");
exec('rm -f ' . escapeshellarg("$root/var/local/emhttp/plugins/unraid-lookout/findings.json"));
foreach (range(1, LK_FLOOD_SIGNATURES + 1) as $i) {
  lk_oom_events([]);
  $k = array_map(fn($l) => str_replace(['7a505c7e4e4807f94efc3f0f8286c51b2fabff69875a89a3c3e14804fb51034d', '3970475', '17:05:17'], [str_repeat(dechex(9 + $i), 64), (string)(5000 + $i), sprintf('17:05:%02d', 17 + 5 * $i)], $l), $real);
  lk_flush(feed($compiled, $k, 1797174318 + 5 * $i), $cfg);
}
$fd = json_decode((string)@file_get_contents("$root/var/local/emhttp/plugins/unraid-lookout/findings.json"), true);
$n = count(array_filter(explode("\1\n", (string)@file_get_contents("$root/notify.log")), 'strlen'));
t('six containers killed within the window: the findings fold (flood), six notifications', $n === LK_FLOOD_SIGNATURES + 1 && count($fd['findings'] ?? []) === LK_FLOOD_SIGNATURES, $n . ' notifications, ' . count($fd['findings'] ?? []) . ' findings');
// the summary line's pid and the Killed line's pid differ: two kills, not one with mixed facts
lk_oom_events([]);
$h = fx('oom-host');
$h2 = [$h[0], $h[1], str_replace('Killed process 2211 (python3)', 'Killed process 3333 (other)', $h[2])];
t('fixture: the Killed line names another pid', str_contains($h2[2], 'Killed process 3333') && str_contains($h2[1], 'pid=2211'));
foreach ($h2 as $l) lk_oom_feed($l, 1797174318);
t('summary pid 2211, Killed pid 3333: two kills', count(lk_oom_events()) === 2, json_encode(array_map(fn($e) => [$e['pid'] ?? null, $e['killed_pid'] ?? null], lk_oom_events())));
lk_oom_events([]);
foreach ($h as $l) lk_oom_feed($l, 1797174318);
t('control: the same pid on both lines is one kill', count(lk_oom_events()) === 1);
// lk_exec_timed: a program that closes its output and keeps running still ends at the deadline
$t0 = microtime(true); $r = lk_exec_timed(['/bin/sh', '-c', 'exec >&-; sleep 20'], 1); $dt = microtime(true) - $t0;
t('a program that closes stdout and keeps running: given up at the 1 s deadline', $r === null && $dt < 3, sprintf('%.1f s', $dt));
t('control: a program that ends: its output', lk_exec_timed(['/bin/sh', '-c', 'echo hi'], 2) === "hi\n");
t('control: a program that ends with status 3: null', lk_exec_timed(['/bin/sh', '-c', 'echo hi; exit 3'], 2) === null);
// a kill read right after a stall belongs to it only when it was logged then too
$keep = lk_stalls(); lk_stalls([]);
lk_stalls([1797174318 - 1500, 1797174318 - 5, 1495]);
t('a kill logged at the end of the stall: Before', lk_stall_before(1797174318, 1797174317) !== null);
t('control: a kill logged a day earlier but read now: no Before', lk_stall_before(1797174318, 1797174318 - 86400) === null);
lk_stalls([]); foreach ($keep as $k) lk_stalls($k);
// more kills in one flush than LK_NOTIFY_MAX: the merged fifth notification keeps a line per kill
lk_oom_events([]);
$six = [];
foreach (range(1, 6) as $i) foreach (fx('oom-host') as $l)
  $six[] = str_replace(['22:40:11', 'python3', '2211'], [sprintf('22:%02d:11', 40 + 2 * $i), "job$i", (string)(2211 + $i)], $l);
$hits = feed($compiled, $six);
@unlink("$root/notify.log"); @unlink("$root/var/run/unraid-lookout/notified.json");
lk_flush($hits, $cfg ?? lk_config());
$calls6 = array_values(array_filter(explode("\1\n", (string)@file_get_contents("$root/notify.log")), 'strlen'));
$lastMsg = (string)end($calls6);
t('six kills in one flush: five notifications, the fifth with an Also line for each of the last two', count($calls6) === 5 && substr_count($lastMsg, 'Also:   ') === 2 && str_contains($lastMsg, 'job5 killed') && str_contains($lastMsg, 'job6 killed'), count($calls6) . ' | ' . substr_count($lastMsg, 'Also:'));
t('control: the first four carry no Also line', !str_contains(implode('', array_slice($calls6, 0, 4)), 'Also:'));
// a first start reads the whole boot's log at once: 30 kills before one flush keep their details (LK_OOM_KEEP)
lk_oom_events([]);
$many = [];
foreach (range(1, 30) as $i) foreach (fx('oom-host') as $l)
  $many[] = str_replace(['22:40:11', 'python3', '2211'], [sprintf('%02d:%02d:11', 10 + intdiv(2 * $i, 60), (2 * $i) % 60), "job$i", (string)(4000 + $i)], $l);
$hits = feed($compiled, $many);
$lost = count(array_filter($hits, fn($h) => isset($h[7]) && lk_oom_event($h[7]) === null));
t('30 kills read before one flush: every hit still finds its kill', count(array_unique(array_column($hits, 7))) === 30 && $lost === 0, count(array_unique(array_column($hits, 7))) . " kills, $lost hits lost");

// ---- one notification per kill; a second container is news, the same one again within the cooldown is not ----
lk_oom_events([]);
$cfg = lk_config();
$two = array_merge(fx('oom-global-sysrq'), fx('oom-plex'));
$hits = feed($compiled, $two);
@unlink("$root/notify.log"); @unlink("$root/var/run/unraid-lookout/notified.json");
exec('rm -f ' . escapeshellarg("$root/var/local/emhttp/plugins/unraid-lookout/findings.json"));   // each case starts without findings
lk_flush($hits, $cfg);
$n = count(array_filter(explode("\1\n", (string)@file_get_contents("$root/notify.log")), 'strlen'));
t('two kills (frigate, plex) in one flush: two notifications', $n === 2, "$n");
lk_oom_events([]);
@unlink("$root/notify.log");
exec('rm -f ' . escapeshellarg("$root/var/local/emhttp/plugins/unraid-lookout/findings.json"));
lk_flush(feed($compiled, array_map(fn($l) => str_replace(['3970475', '17:05:17'], ['3970999', '17:15:17'], $l), $real), 1797174918), $cfg);
// 2026.12.16b (REGISTER F93): the second kill of a target within the cooldown is sent once, saying so; a third is not
$sentNow = array_values(array_filter(explode("\1\n", (string)@file_get_contents("$root/notify.log")), 'strlen'));
t('frigate killed again within the cooldown: one notification that says it is the second kill', count($sentNow) === 1 && str_contains($sentNow[0], 'Again:  the second kill of container frigate within 6 h'), count($sentNow) . ' ' . substr((string)($sentNow[0] ?? ''), 0, 200));
lk_oom_events([]);
@unlink("$root/notify.log");
lk_flush(feed($compiled, array_map(fn($l) => str_replace(['3970475', '17:05:17'], ['3971555', '17:25:17'], $l), $real), 1797175518), $cfg);
t('control: a third kill of frigate within the cooldown: no notification (Findings tab only)', !is_file("$root/notify.log"), (string)@file_get_contents("$root/notify.log"));
// the next cooldown: a new notification, and its second kill is sent once again (the marker of the first one is older)
$nf = "$root/var/run/unraid-lookout/notified.json";
$sj = json_decode((string)file_get_contents($nf), true);
// the first notification now lies a cooldown and a minute back, its 'again' ten minutes back (late in that cooldown)
foreach ($sj as $k => $v) $sj[$k] = str_ends_with($k, ':again') ? time() - 600 : time() - $cfg['notify_cooldown'] - 60;
file_put_contents($nf, json_encode($sj));
foreach ([['3973001', '17:45:17', 1797176718], ['3973002', '17:55:17', 1797177318]] as $i => [$pidN, $hm, $at]) {
  lk_oom_events([]);
  @unlink("$root/notify.log");
  lk_flush(feed($compiled, array_map(fn($l) => str_replace(['3970475', '17:05:17'], [$pidN, $hm], $l), $real), $at), $cfg);
  $sentNow = array_values(array_filter(explode("\1\n", (string)@file_get_contents("$root/notify.log")), 'strlen'));
  t($i === 0 ? 'the next cooldown: frigate killed again is a new notification' : 'its second kill in that cooldown: sent once more, saying so',
    count($sentNow) === 1 && ($i === 0) !== str_contains($sentNow[0], 'Again:  the second kill of container frigate'), count($sentNow) . ' ' . substr((string)($sentNow[0] ?? ''), 0, 200));
}
// a kill that ended a stall of the server is sent within the cooldown too: the time before it was the problem
lk_oom_events([]);
@unlink("$root/notify.log");
$keep = lk_stalls(); lk_stalls([]);
lk_stalls([1797176118 - 6900, 1797176118 - 2, 6898]);
lk_flush(feed($compiled, array_map(fn($l) => str_replace(['3970475', '17:05:17'], ['3972666', '17:35:17'], $l), $real), 1797176118), $cfg);
$sentNow = array_values(array_filter(explode("\1\n", (string)@file_get_contents("$root/notify.log")), 'strlen'));
t('a kill that ended a 115-minute stall, within the cooldown: sent, with the stall and why', count($sentNow) === 1 && str_contains($sentNow[0], 'Before: the server was likely unresponsive for about 115 minutes') && str_contains($sentNow[0], 'because this kill ended a stall of the server'), count($sentNow) . ' ' . substr((string)($sentNow[0] ?? ''), 0, 300));
lk_stalls([]); foreach ($keep as $k) lk_stalls($k);
lk_oom_events([]);
$id1 = lk_oom_feed($real[4], 1); lk_oom_feed($real[5], 1); lk_oom_feed($real[6], 1);
$id2 = lk_oom_feed($real[4], 2);
t('a new "invoked oom-killer" after a complete kill starts a new kill', $id1 !== '' && $id2 !== '' && $id1 !== $id2);
t('control: the lines of one kill share one id', lk_oom_feed($real[5], 2) === $id2);
t('the daemon waits for the rest of a kill a moment, not longer', lk_oom_waiting($id2, 3) && !lk_oom_waiting($id2, 2 + LK_OOM_WAIT));

// ---- 2026.12.16b (REGISTER F93): the example limit, and the other tasks of a cgroup from the kernel's task dump ----
/* a global kill of a Plex Transcoder that used 3.3 GiB on a 15.5 GiB server (example data in the size of a forum
 * report): a quarter of the RAM (3g) would kill it at its normal size; the example is half as much again, rounded up */
$px = ['task' => 'Plex Transcoder', 'pid' => 111, 'constraint' => 'CONSTRAINT_NONE', 'global' => true, 'order' => 0, 'anon_kb' => 3500000, 'meminfo' => true, 'ram_kb' => 16270456, 'swap_kb' => 0,
       'where' => ['kind' => 'docker', 'name' => 'plex', 'cgroup' => '/docker/x', 'root' => '/docker/x', 'id' => 'x', 'template' => true, 'limit' => 0]];
$a = lk_oom_report($px)['advice'];
t('example limit: 6g for a 3.3 GiB task (at least 1.5 x what it used), with the reason in one clause', str_contains($a, '--memory=6g') && str_contains($a, 'ex. 6g: half as much again as the 3.3 GiB Plex Transcoder used when it was killed, rounded up'), $a);
t('control: the example is not the quarter of the RAM (3g)', !str_contains($a, '--memory=3g') && !str_contains($a, 'ex. 3g'), $a);
$a = lk_oom_report(['anon_kb' => 800000] + $px)['advice'];
t('a small task (0.8 GiB): the quarter of the RAM (3g) is the larger and stays, said so', str_contains($a, '--memory=3g') && str_contains($a, 'a quarter of the RAM, at most 6g, more than half as much again as the 0.8 GiB'), $a);
$a = lk_oom_report(['anon_kb' => 9000000] + $px)['advice'];
t('a runaway (8.6 GiB of 15.5): no example above half the RAM, the reason says why', str_contains($a, '--memory=3g') && str_contains($a, 'too large a share of the 15.5 GiB of RAM to be its normal size'), $a);
// a memcg kill with the kernel's task dump (6.x columns): the other large tasks of that container are named
[, , $m] = report_of($compiled, 'oom-memcg-dump');
$o = has(body($m), 'Others: ');
echo "  $o\n";
t('memcg with the task dump: the Others line names the other large tasks, largest first, with sizes, and their sum', $o === "Others: in container example-app at the kill, from the kernel's list of its tasks (anon-rss): python3 (pid 48300) 2.6 GiB, gunicorn (pid 48100) 0.2 GiB; all others together 2.8 GiB", $o);
t('memcg with the task dump: two of the killed task at once is said, with what to do', str_contains(advice($m), '2 python3 processes ran at once and together filled the limit'), advice($m));
t('control: the tiny task (sh) and the victim itself are not in the Others line', !str_contains($o, ' sh ') && !str_contains($o, '48211'), $o);
// a process names itself: markup and an escape in a task name of the dump reach no notification field
lk_oom_events([]);
$hd = array_map(fn($l) => str_replace(' gunicorn', " <b>gun\x1b]0;t\x07</b>", $l), fx('oom-memcg-dump'));
t('fixture: the hostile name is in a dump row', count(array_filter($hd, fn($l) => str_contains($l, '<b>gun'))) === 1);
$hits = feed($compiled, $hd); $gs = lk_notify_groups($hits, ['docker-oom-killed' => $hits[0][0]]); $g = reset($gs);
$mh = lk_notify_message($g['hits'], null, $g['oom']);
t('a dump task name with markup and an escape: none of it in the notification, the row still counted', !preg_match('/[<>\x00-\x1f]/', $mh['subject'] . $mh['description'] . $mh['message']) && str_contains(has(body($mh), 'Others: '), '(pid 48100) 0.2 GiB'), has(body($mh), 'Others: '));
// the dump lists the tasks of the cgroup whose limit fired: under a parent's limit they are that cgroup's, not the container's
lk_oom_events([]);
$hp = array_map(fn($l) => preg_replace('#,oom_memcg=/docker/[0-9a-f]{64},#', ',oom_memcg=/docker,', $l), fx('oom-memcg-dump'));
t('fixture: the parent-limit variant of the dump really changed oom_memcg', count(array_filter($hp, fn($l) => str_contains($l, 'oom_memcg=/docker,'))) === 1);
$hits = feed($compiled, $hp); $gs = lk_notify_groups($hits, ['docker-oom-killed' => $hits[0][0]]); $g = reset($gs);
$op = has(body(lk_notify_message($g['hits'], null, $g['oom'])), 'Others: ');
t('memcg with a parent limit: the Others line names the cgroup whose limit fired, not the container', str_starts_with($op, 'Others: in cgroup /docker at the kill') && !str_contains($op, 'example-app'), $op);
[, , $m] = report_of($compiled, 'oom-memcg-dump-5x');
$o = has(body($m), 'Others: ');
t('the same on a kernel without rss_anon: rss, said so', str_contains($o, "tasks (rss): python3 (pid 48300) 2.6 GiB"), $o);
[, , $m] = report_of($compiled, 'oom-memcg');
t('control: no task dump in the log: no Others line', has(body($m), 'Others:') === '');
[, , $m] = report_of($compiled, 'oom-global-sysrq');
t('control: a whole-server kill gets no Others line (its dump lists every task of the server)', has(body($m), 'Others:') === '');

// ---- hostile text, and a cgroup that is not a container id ----
@unlink($calls);
lk_oom_events([]);
$id = lk_oom_feed("Dec 13 1:00:00 srv kernel: oom-kill:constraint=CONSTRAINT_NONE,nodemask=(null),cpuset=/,mems_allowed=0,global_oom,task_memcg=/docker/;touch $root/pwned,task=<b>x\x1b]0;t\x07</b>,pid=7,uid=0", 1);
$r = lk_oom_report(lk_oom_event($id));
t('a cgroup that is not a hex id is not given to docker', !is_file($calls) && !is_file("$root/pwned") && lk_oom_event($id)['where']['kind'] === 'cgroup');
$hits = [[['id' => 'docker-oom-killed', 'name' => 'n', 'severity' => 'critical'], "Dec 13 01:00:00 srv kernel: x", 'syslog', 1, 1, 'Dec 13 01:00:00 srv kernel: x', 1, $id]];
$m = lk_notify_message($hits, null, lk_oom_event($id));
t('a task name with markup and an escape: none of it in the notification', !preg_match('/[<>\x00-\x1f]/', $m['subject'] . $m['description'] . $m['message']), $m['subject']);
// docker that hangs is given up after LK_DOCKER_TIMEOUT seconds, and its time is the daemon's own
putenv('DOCKER_SLEEP=30'); lk_busy();
$t0 = microtime(true);
$w = lk_docker_lookup('aaaaaaaaaaaa');
$took = microtime(true) - $t0;
putenv('DOCKER_SLEEP');
t('docker that does not answer: given up after ' . LK_DOCKER_TIMEOUT . ' s, with the reason', $took < LK_DOCKER_TIMEOUT + 2 && isset($w['error']), sprintf('%.1f s %s', $took, json_encode($w)));
t('its time counts as the daemon\'s own, not as a stall', lk_busy() >= LK_DOCKER_TIMEOUT - 0.5);

// ---- the rule ----
$bad = lk_check_rule(['id' => 'c', 'pattern' => 'x', 'context' => 'disk'], 0);
t('a custom rule with an unknown context is refused, with the reason', ($bad['_invalid'] ?? '') === 'context must be "oom"');
t('control: context oom is accepted', !isset(lk_check_rule(['id' => 'c', 'pattern' => 'x', 'context' => 'oom'], 0)['_invalid']));
t('the shipped OOM rule has context oom and no Plex text', ($r0 = array_values(array_filter(lk_load_rules(), fn($r) => $r['id'] === 'docker-oom-killed'))[0]) && $r0['context'] === 'oom' && !preg_match('/plex/i', $r0['recommendation'] . $r0['description']));

exit($fail);
