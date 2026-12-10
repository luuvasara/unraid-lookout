<?php
/* The notification of a disk event: which drive (the kit's DriveMap, the Drives tab's wording, serial tail only), what
 * happened, when and how often, the log lines quoted, and what to do. Example data: the host 16bay-sata-jbod of
 * kit/render/hwfx, where sdj is the unassigned ST4000VN006 dev2 on ata31 and sdk the unassigned WDC dev1 on ata32.
 * Hostile lines prove that nothing in a quoted line can add a key to Unraid's notification file. */
$here = dirname(__DIR__);
$root = "$here/tests/.work/notify";
exec('rm -rf ' . escapeshellarg($root));
foreach (['usr/local/share/unraid-lookout', 'boot/config/plugins/unraid-lookout', 'var/run/unraid-lookout', 'var/local/emhttp/plugins/unraid-lookout'] as $d) mkdir("$root/$d", 0755, true);
copy("$here/src/usr/local/share/unraid-lookout/rules.json", "$root/usr/local/share/unraid-lookout/rules.json");
require "$here/kit/render/hwfx/lib/hwfx.php";
$fx = "$root/drivemap"; mkdir("$fx/cmd", 0755, true);
$host = "$here/kit/render/hwfx/hosts/16bay-sata-jbod";
hwfx_load($host, $fx);
hwfx_put("$fx/cmd/lsblk.json", json_encode(hwfx_json($host, 'lsblk'), JSON_UNESCAPED_SLASHES));
putenv("LK_ROOT=$root"); putenv("DRIVEMAP_ROOT=$fx"); putenv("LK_DRIVEMAP=$here/kit/runtime/drivemap/DriveMap.php");
require "$here/src/usr/local/emhttp/plugins/unraid-lookout/include/lookout.php";
$fail = 0;
function t(string $name, bool $ok, string $why = ''): void { global $fail; echo $ok ? "ok   $name\n" : "FAIL $name $why\n"; if (!$ok) $fail = 1; }
[$compiled] = lk_compile(lk_load_rules());
$full = 'EXJB02C84D27';   // sdj's whole serial: never in a notification

/* hits as the daemon collects them: one per rule and signature, [rule, first line, source, first read, count, last line, last read] */
function hits_of(array $compiled, array $lines, int $t0 = 1000): array {
  $p = [];
  foreach ($lines as $i => $l) foreach (lk_match($compiled, $l, 'syslog') as $r) {
    $k = $r['id'] . ':' . lk_signature($l);
    if (isset($p[$k])) { $p[$k][4]++; $p[$k][5] = $l; $p[$k][6] = $t0 + $i; } else $p[$k] = [$r, $l, 'syslog', $t0 + $i, 1, $l, $t0 + $i];
  }
  return array_values($p);
}
function new_rules(array $hits): array { $n = []; foreach ($hits as $h) $n[$h[0]['id']] = $h[0]; return $n; }

// ---- a real disk event of 2026-12-10, on the example host's unassigned sdj ----
$event = [
  'Dec 10 18:17:11 srv kernel: ata31.00: error: { UNC }',
  'Dec 10 18:17:12 srv kernel: critical medium error, dev sdj, sector 0 op 0x0:(READ) flags 0x80700 phys_seg 1 prio class 2',
  'Dec 10 18:17:12 srv kernel: Buffer I/O error on dev sdj, logical block 0, async page read',
  'Dec 10 18:17:14 srv kernel: critical medium error, dev sdj, sector 8 op 0x0:(READ) flags 0x80700 phys_seg 1 prio class 2',
];
$hits = hits_of($compiled, $event);
t('the event lines match io-error-generic and ata-uncorrectable', array_values(array_unique(array_map(fn($h) => $h[0]['id'], $hits))) === ['ata-uncorrectable', 'io-error-generic'], json_encode(array_map(fn($h) => $h[0]['id'], $hits)));
$groups = lk_notify_groups($hits, new_rules($hits));
t('one notification for the drive, not one per rule', count($groups) === 1 && reset($groups)['drive']['drive']['device'] === 'sdj', json_encode(array_keys($groups)));
$g = reset($groups);
$m = lk_notify_message($g['hits'], $g['drive']);
echo "  subject:     {$m['subject']}\n  description: {$m['description']}\n  link:        {$m['link']}\n";
$label = DriveMap::label($g['drive']['drive'], ['serial' => 'tail']);
t('subject: what happened and the drive in the Drives tab wording', $m['subject'] === "Lookout: unreadable sector (medium error) on $label" && $label === "dev2 (unassigned, sdj, ST4000VN006, serial \u{2026}4D27)", $m['subject']);
t('description: the drive', strpos($m['description'], "Drive: $label. The log calls it ata31.00.") === 0, $m['description']);
t('description: what, most telling kind first', strpos($m['description'], 'What: unreadable sector (medium error); read or write failed (I/O error).') !== false);
t('description: first and last time from the log lines, and the count', strpos($m['description'], 'When: Dec 10 18:17:11 to Dec 10 18:17:14, 4 lines.') !== false);
t('description: quotes the first line and the medium error, with their own time', strpos($m['description'], '"Dec 10 18:17:11 kernel: ata31.00: error: { UNC }"') !== false
  && strpos($m['description'], '"Dec 10 18:17:12 kernel: critical medium error, dev sdj, sector 0 op 0x0:(READ)') !== false);
t('description: at most 3 lines quoted, "+N more" for the rest', substr_count($m['description'], '"Dec 10') === 3 && strpos($m['description'], '+1 more.') !== false);
t('description: the third line is of a kind not quoted yet (the I/O error), not a repeat of the medium error', strpos($m['description'], '"Dec 10 18:17:12 kernel: Buffer I/O error on dev sdj') !== false && strpos($m['description'], 'sector 8') === false);
t('description: the advice for an unreadable sector, not the generic one', strpos($m['description'], 'Do: The drive could not read a sector.') !== false && strpos($m['description'], 'Match the device name') === false);
t('order: drive, what, when, log, advice', preg_match('/^Drive: .* What: .* When: .* Log: .* Do: /', $m['description']) === 1);
t('importance alert for a critical rule', $m['importance'] === 'alert');
t('link opens the Drives tab on the drive', $m['link'] === '/Settings/Lookout?drive=sdj');
t('the whole serial is nowhere in the notification', strpos(json_encode($m), $full) === false);
t('subject at most 120, description at most ' . LK_NOTIFY_DESC . ' bytes', strlen($m['subject']) <= 120 && strlen($m['description']) <= LK_NOTIFY_DESC);

// ---- quotes in the order they were logged: the VM run of 2026-12-10 gave med 19:58:59, med 19:59:01, buf 19:58:59 ----
$vm = ['Dec 10 19:58:59 srv kernel: critical medium error, dev sdj, sector 0 op 0x0:(READ) flags 0x80700 phys_seg 1 prio class 2',
       'Dec 10 19:58:59 srv kernel: Buffer I/O error on dev sdj, logical block 0, async page read',
       'Dec 10 19:59:01 srv kernel: critical medium error, dev sdj, sector 0 op 0x0:(READ) flags 0x80700 phys_seg 1 prio class 2',
       'Dec 10 19:59:01 srv kernel: Buffer I/O error on dev sdj, logical block 0, async page read'];
$hv = hits_of($compiled, $vm, (int)strtotime('2026-12-10 19:59:05'));
$gv = lk_notify_groups($hv, new_rules($hv));
$mv = lk_notify_message(reset($gv)['hits'], reset($gv)['drive']);
preg_match_all('/"(Dec 10 [\d:]+ kernel: \w+)/', $mv['description'], $qm);
t('quoted lines in the order they were logged', $qm[1] === ['Dec 10 19:58:59 kernel: critical', 'Dec 10 19:58:59 kernel: Buffer', 'Dec 10 19:59:01 kernel: critical'], json_encode($qm[1]));
t('a line from Dec 31 read on Jan 1 is from the year before', lk_line_epoch('Dec 31 23:59:59 srv kernel: x', (int)strtotime('2027-01-01 00:00:05')) === (int)strtotime('2026-12-31 23:59:59'));
t('a line without a time keeps the read time', lk_line_epoch('kernel: x', 12345) === 12345);

// ---- a line without a drive the map knows: the rule's own notification, still quoted ----
$h2 = hits_of($compiled, ['Dec 10 18:20:00 srv kernel: I/O error, dev sdzz, sector 5 op 0x1:(WRITE) flags 0x0 phys_seg 1 prio class 2']);
$g2 = lk_notify_groups($h2, new_rules($h2));
$m2 = lk_notify_message(reset($g2)['hits'], reset($g2)['drive']);
t('an unknown device: no drive line, no drive link, the line quoted', array_keys($g2) === ['rule:io-error-generic'] && strpos($m2['description'], 'Drive:') === false
  && $m2['link'] === '/Settings/Lookout' && strpos($m2['description'], 'dev sdzz') !== false, json_encode($m2));

// ---- two drives in one flush: one notification each; the cooldown is per rule and drive ----
$stub = "$root/notify"; $argvlog = "$root/notify.argv";
// like Unraid's notify: one file per event and epoch second, a second call in that second is dropped
file_put_contents($stub, "#!/bin/bash\nf=" . escapeshellarg("$root/notify-") . "\$(date +%s)\n[ -e \"\$f\" ] && exit 0\n: > \"\$f\"\n"
  . "for a in \"\$@\"; do printf '%s\\0' \"\$a\"; done >>" . escapeshellarg($argvlog) . "\nprintf '\\1' >>" . escapeshellarg($argvlog) . "\n");
chmod($stub, 0755); putenv("LK_NOTIFY=$stub");
$calls = function () use ($argvlog) {
  $out = [];
  foreach (array_filter(explode("\1", (string)@file_get_contents($argvlog)), fn($c) => $c !== '') as $c) $out[] = array_values(array_filter(explode("\0", $c), fn($a) => $a !== ''));
  return $out;
};
$cfg = lk_clean_config([]);
$two = hits_of($compiled, [$event[1], 'Dec 10 18:17:13 srv kernel: Buffer I/O error on dev sdk, logical block 0, async page read'], time());
lk_flush($two, $cfg);
$c = $calls();
t('two drives, two notifications', count($c) === 2, json_encode($c));
t('each names its own drive', count($c) === 2 && strpos($c[0][array_search('-s', $c[0]) + 1], 'sdj') !== false && strpos($c[1][array_search('-s', $c[1]) + 1], 'sdk') !== false);
@unlink($argvlog);
lk_flush(hits_of($compiled, ['Dec 10 18:30:00 srv kernel: Buffer I/O error on dev sdj, logical block 9, lost async page write'], time()), $cfg);
t('the same rule on the same drive inside the cooldown: none', count($calls()) === 0, json_encode($calls()));
lk_flush(hits_of($compiled, ['Dec 10 18:31:00 srv kernel: ata31.00: error: { UNC }'], time()), $cfg);
t('another rule on that drive: notified', count($calls()) === 1);
@unlink($argvlog);
lk_flush(hits_of($compiled, ['Dec 10 18:32:00 srv kernel: critical medium error, dev sdj, sector 99 op 0x0:(READ) flags 0x0 phys_seg 1 prio class 2'], time()), lk_clean_config(['muted' => ['io-error-generic']]));
t('a muted rule sends nothing', count($calls()) === 0);

// ---- many drives in one flush: at most LK_NOTIFY_MAX, the rest merged into the last; none lost to the same second ----
@unlink($argvlog);
$devs = ['sde', 'sdf', 'sdg', 'sdh', 'sdi', 'sdl', 'sdm'];
$many = [];
foreach ($devs as $i => $dv) $many[] = "Dec 10 18:33:0$i srv kernel: Buffer I/O error on dev $dv, logical block 0, async page read";
$hm = hits_of($compiled, $many, time());
t('control: the seven devices are seven drive groups', count(lk_notify_groups($hm, new_rules($hm))) === 7);
lk_flush($hm, $cfg);
$c = $calls();
t('seven drives: ' . LK_NOTIFY_MAX . ' notifications', count($c) === LK_NOTIFY_MAX, (string)count($c));
$all = implode("\n", array_map(fn($x) => $x[array_search('-d', $x) + 1] . $x[array_search('-s', $x) + 1], $c));
t('every drive is in one of them', count(array_filter($devs, fn($dv) => strpos($all, "dev $dv") !== false || strpos($all, " on $dv") !== false)) === 7, $all);
$lastD = $c ? end($c)[array_search('-d', end($c)) + 1] : '';
t('the last one carries the rest, without a drive line', strpos($lastD, 'Drive:') === false && strpos($lastD, 'dev sdm') !== false, $lastD);

// ---- hostile log lines: nothing outside the drive map's names reaches the drive part, nothing adds an ini key ----
$E = "\x1b"; $B = "\x07";
$hostile = [
  "Dec 10 18:40:00 srv kernel: Buffer I/O error on dev sdj, logical block 0\nlink=\"http://evil.example\"\n[section]\nimportance=normal",
  "Dec 10 18:40:01 srv kernel: Buffer I/O error on dev sdj\" description=\"x\\\" \\\\ a=b [x] \${HOME} {$E}]0;title{$B} {$E}[31mred <img src=x onerror=alert(1)>",
  "Dec 10 18:40:02 srv kernel: Buffer I/O error on dev sdc\n[link], logical block 0",
  "Dec 10 18:40:03 srv kernel: critical medium error, dev sdj\r\nsubject=pwned, sector 0",
];
$hh = [];
foreach ($hostile as $i => $l) foreach (lk_match($compiled, $l, 'syslog') as $r) $hh[] = [$r, $l, 'syslog', 2000 + $i, 1, $l, 2000 + $i];
t('the hostile lines match a rule (control: they reach the notification)', count($hh) >= 3, (string)count($hh));
$msgs = [];
foreach (lk_notify_groups($hh, new_rules($hh)) as $grp) $msgs[] = lk_notify_message($grp['hits'], $grp['drive']);
// a forged scan hit: a name with a newline and quotes must not reach the text or the link
$forged = lk_drive_scan('dev ata31.00')[0];   // a name other than the device, so it would be printed
$badName = $forged; $badName['name'] = "ata9\n[link]\"";
$badDev = $forged; $badDev['drive']['device'] = "sdj\nlink=x";
$msgs[] = $mBadName = lk_notify_message([$hh[0]], $badName);
$msgs[] = $mBadDev = lk_notify_message([$hh[0]], $badDev);
$all = json_encode($msgs);
$noCtl = true; $noAngle = true; $noExpand = true;
foreach ($msgs as $mm) foreach ($mm as $k => $v) {
  if (preg_match('/[\x00-\x1f\x7f]/', $v)) $noCtl = false;
  if (strpbrk($v, '<>') !== false) $noAngle = false;
  if (strpos($v, '${') !== false) $noExpand = false;
}
t('hostile: no newline, carriage return, escape or other control character in any field', $noCtl, $all);
t('hostile: no < or > in any field', $noAngle);
t('hostile: no ${ for an ini parser to expand', $noExpand);
t('control: a real name other than the device is printed', strpos(lk_notify_message([$hh[0]], $forged)['description'], 'The log calls it ata31.00.') !== false);
t('hostile: a forged drive name is left out', strpos($mBadName['description'], '[link]') === false && strpos($mBadName['description'], 'ata9') === false, $mBadName['description']);
t('control: a real device gets the Drives tab link', lk_notify_message([$hh[0]], $forged)['link'] === '/Settings/Lookout?drive=sdj');
t('hostile: a forged device gets no drive link', $mBadDev['link'] === '/Settings/Lookout', $mBadDev['link']);
t('hostile: each quoted line is at most ' . LK_QUOTE_BYTES . ' bytes', !array_filter($msgs, fn($mm) => preg_match_all('/"([^"]|\\\\")*"/', $mm['description'], $q) && max(array_map('strlen', $q[0])) > LK_QUOTE_BYTES + 2));
// Unraid's own writer and reader (webGui/scripts/notify on 7.x: ini_encode_value, then `notify get`'s explode + stripslashes),
// and PHP's ini parser as a stricter reader: the file has exactly its keys, and the values come back as sent
$enc = fn($v) => '"' . strtr(str_replace(["\r\n", "\r", "\n"], ' ', (string)$v), ['\\' => '\\\\', '"' => '\\"']) . '"';
$keysOk = true; $roundOk = true; $iniOk = true;
foreach ($msgs as $i => $mm) {
  $data = ['timestamp' => 1, 'event' => 'Lookout', 'subject' => $mm['subject'], 'description' => $mm['description'], 'importance' => $mm['importance'], 'link' => $mm['link']];
  $file = '';
  foreach ($data as $k => $v) $file .= "$k=" . (is_int($v) ? $v : $enc($v)) . "\n";
  $read = [];
  foreach (array_filter(explode("\n", $file)) as $field) { [$k, $v] = array_pad(explode('=', $field, 2), 2, ''); $v = trim($v); $read[trim($k)] = ($v[0] ?? '') === '"' ? stripslashes(substr($v, 1, -1)) : $v; }
  if (array_keys($read) !== array_keys($data)) $keysOk = false;
  if ($read['description'] !== $mm['description'] || $read['subject'] !== $mm['subject']) $roundOk = false;
  $ini = @parse_ini_string($file, false, INI_SCANNER_NORMAL);
  if (!is_array($ini) || array_keys($ini) !== array_keys($data)) { $iniOk = false; echo '  parse_ini_string: ' . json_encode($ini) . "\n"; }
}
t('hostile: Unraid\'s notification file has exactly timestamp, event, subject, description, importance, link', $keysOk);
t('hostile: notify get reads subject and description back as sent', $roundOk);
t('hostile: PHP\'s ini parser finds the same keys and nothing more', $iniOk);

// the real send path with the hostile messages: an argument list, nothing run
@unlink($argvlog);
$pwn = "$root/pwned";
foreach ($msgs as $mm) lk_notify($mm);
lk_notify(lk_notify_message(hits_of($compiled, ["Dec 10 18:41:00 srv kernel: Buffer I/O error on dev sdj \$(touch $pwn) `touch $pwn`; touch $pwn"]), lk_drive_scan('dev sdj')[0]));
t('hostile: shell syntax in a quoted line ran nothing', !file_exists($pwn));
t('hostile: every send went out with 10 arguments', count($calls()) === count($msgs) + 1 && !array_filter($calls(), fn($a) => count($a) !== 10), json_encode(array_map('count', $calls())));
exit($fail);
