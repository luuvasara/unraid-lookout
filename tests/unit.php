<?php
/* Runs without a server. LK_ROOT points every path into a scratch tree. */
$here = dirname(__DIR__);
$root = "$here/tests/.work/unit";
exec('rm -rf ' . escapeshellarg($root));
mkdir("$root/usr/local/share/unraid-lookout", 0755, true);
copy("$here/src/usr/local/share/unraid-lookout/rules.json", "$root/usr/local/share/unraid-lookout/rules.json");
foreach (['boot/config/plugins/unraid-lookout', 'var/log/libvirt/qemu', 'var/run/unraid-lookout', 'var/local/emhttp/plugins/unraid-lookout', 'boot/logs'] as $d) mkdir("$root/$d", 0755, true);
putenv("LK_ROOT=$root");
// a made-up server for the kit's drive map: one SATA SSD on ata7 in the slot "cache"
$dm = "$root/drivemap"; $real = '/sys/devices/pci0000:00/0000:00:17.0/ata7/host6/target6:0:0/6:0:0:0/block/sdk';
mkdir("$dm$real/sdk1", 0755, true); mkdir("$dm/sys/block", 0755, true); mkdir("$dm/cmd", 0755, true); mkdir("$dm/var/local/emhttp", 0755, true);
symlink('..' . substr($real, 4), "$dm/sys/block/sdk");
file_put_contents("$dm/sys/block/sdk/size", "1875385008\n"); mkdir("$dm/sys/block/sdk/device"); file_put_contents("$dm/sys/block/sdk/device/model", "SSD 870\n");
file_put_contents("$dm/var/local/emhttp/disks.ini", "[\"cache\"]\nname=\"cache\"\ndevice=\"sdk\"\nid=\"SSD_870_S1\"\ntype=\"Cache\"\n");
file_put_contents("$dm/cmd/lsblk.json", '{"blockdevices":[{"kname":"sdk","serial":"S1","children":[{"kname":"sdk1"}]}]}');
putenv("DRIVEMAP_ROOT=$dm");
putenv("LK_DRIVEMAP=$here/kit/runtime/drivemap/DriveMap.php");
require "$here/src/usr/local/emhttp/plugins/unraid-lookout/include/lookout.php";
$fail = 0;
function t(string $name, bool $ok, string $why = ''): void { global $fail; echo $ok ? "ok   $name\n" : "FAIL $name $why\n"; if (!$ok) $fail = 1; }

// rules
$rules = lk_load_rules();
[$ok, $bad] = lk_compile($rules);
t('rules load: ' . count($rules), count($rules) >= 100);
t('every rule compiles under PCRE', !$bad, implode(',', $bad));
t('rule ids are unique', count(array_unique(array_column($rules, 'id'))) === count($rules));
$need = true; foreach ($rules as $r) foreach (['name', 'description', 'recommendation', 'severity', 'category'] as $k) if (empty($r[$k])) { $need = false; echo "  no $k: {$r['id']}\n"; }
t('every rule has a name, a description, a recommendation, a severity and a category', $need);
$sampled = [];
foreach (file("$here/tests/samples.txt", FILE_IGNORE_NEW_LINES) as $l) {
  if ($l === '' || $l[0] === '#') continue;
  [$id, $src, $line] = explode("\t", $l, 3);
  $ids = array_map(fn($r) => $r['id'], lk_match($ok, $line, $src));
  if ($id === '!') t("no rule on: " . substr($line, 22), !$ids, implode(',', $ids));
  elseif ($id[0] === '-') t("not $id on: " . substr($line, 22), !in_array(substr($id, 1), $ids, true), implode(',', $ids));
  else { t("rule $id", in_array($id, $ids, true), implode(',', $ids) ?: 'nothing matched'); $sampled[$id] = true; }
}
$missing = array_values(array_diff(array_column($rules, 'id'), array_keys($sampled)));
t(sprintf('sample lines for %d of %d rules', count($rules) - count($missing), count($rules)), !$missing, implode(',', $missing));
$sev = array_column($rules, 'severity', 'id');
t('corrected machine checks and memory errors are info, uncorrected ones critical, an unclear one a warning',
  $sev['mce-corrected'] === 'info' && $sev['edac-memory-error'] === 'info' && $sev['mce-hardware-error'] === 'critical' && $sev['edac-uncorrected'] === 'critical' && $sev['mce-logged'] === 'warning');
$t0 = microtime(true);
foreach (['a', 'kernel: ', 'BTRFS ', "\xff", 'docker error '] as $seed) { $l = substr(str_repeat($seed, 1000), 0, 8000); lk_match($ok, $l, 'syslog'); t('no PCRE error on a long hostile line', preg_last_error() === PREG_NO_ERROR, preg_last_error_msg()); }
t('five long lines take under 0.5 s', microtime(true) - $t0 < 0.5, (string)(microtime(true) - $t0));
$vm = lk_compile([['id' => 'v', 'pattern' => 'boom', 'log_sources' => ['libvirt']]])[0];
t('a VM log counts as libvirt for rules', count(lk_match($vm, 'boom', 'vm:win11')) === 1);
t('a syslog line does not match a libvirt rule', count(lk_match($vm, 'boom', 'syslog')) === 0);
$ex = lk_compile([['id' => 'x', 'pattern' => 'err', 'exclude_pattern' => 'harmless']])[0];
t('exclude_pattern drops a line', !lk_match($ex, 'harmless err', 'syslog') && lk_match($ex, 'real err', 'syslog'));
t('a rule with a bad pattern is reported, not fatal', lk_compile([['id' => 'bad', 'pattern' => '(']])[1] === ['bad']);
file_put_contents(lk_flash('custom-rules.json'), json_encode(['rules' => [['id' => 'mine', 'pattern' => 'x'], ['id' => $rules[0]['id'], 'pattern' => 'y']]]));
$c = lk_load_rules();
t('custom rules add, a shipped id wins', count($c) === count($rules) + 1 && $c[0]['pattern'] === $rules[0]['pattern']);
unlink(lk_flash('custom-rules.json'));

// signature
$a = lk_signature('Nov  5 10:01:02 srv kernel: ata3.00: failed command at 0x1f00 sector 12345 from 10.0.0.1');
$b = lk_signature('Nov 15 22:11:09 srv kernel: ata4.00: failed command at 0x2a00 sector 99 from 10.0.0.77');
t('signature ignores time, host, numbers, addresses', $a === $b, "$a | $b");
t('signature keeps the message', lk_signature('kernel: out of memory') !== lk_signature('kernel: I/O error'));

// merge
$r = ['id' => 'r1', 'severity' => 'warning', 'name' => 'n'];
$d = ['findings' => []];
[$d, $n] = lk_merge_hits($d, [[$r, 'Nov  5 10:01:02 srv kernel: sector 1', 'syslog', 1000, 1]], 300, 500);
t('a new message is a new finding', count($d['findings']) === 1 && count($n) === 1);
[$d, $n] = lk_merge_hits($d, [[$r, 'Nov  5 10:01:09 srv kernel: sector 2', 'syslog', 1010, 2]], 300, 500);
t('the same message counts on the finding', count($d['findings']) === 1 && $d['findings'][0]['repeat_count'] === 3 && !$n);
[$d, $n] = lk_merge_hits($d, [[$r, 'Nov  5 10:01:02 srv kernel: sector 1', 'syslog', 2000, 1]], 300, 500);
t('after the window it is new again', count($d['findings']) === 2 && count($n) === 1);
$d = ['findings' => []];
$hits = []; foreach (range(1, 40) as $i) $hits[] = [$r, 'x ' . str_repeat(chr(96 + $i % 26 + 1), $i), 'syslog', 1000, 1];
[$d, $n] = lk_merge_hits($d, $hits, 300, 500);
t('a flood of different messages folds', count($d['findings']) === LK_FLOOD_SIGNATURES && !empty(end($d['findings'])['flood']) && array_sum(array_column($d['findings'], 'repeat_count')) === 40);
[$d] = lk_merge_hits(['findings' => []], array_map(fn($i) => [['id' => "r$i"], "l$i", 's', 1000, 1], range(1, 30)), 300, 10);
t('findings are capped', count($d['findings']) === 10);

// notifications
$cfg = lk_clean_config([]);
$crit = ['id' => 'c', 'severity' => 'critical']; $warn = ['id' => 'w', 'severity' => 'warning']; $sent = [];
t('critical notifies by default', lk_notify_due($crit, $cfg, $sent, 100000));
t('not again inside the cooldown', !lk_notify_due($crit, $cfg, $sent, 100000 + 21599));
t('again after the cooldown', lk_notify_due($crit, $cfg, $sent, 100000 + 21601));
t('warning does not at the default level', !lk_notify_due($warn, $cfg, $sent, 100000));
$sent = []; t('warning does at the warning level', lk_notify_due($warn, lk_clean_config(['notify' => 'warning']), $sent, 100000));
$sent = []; t('off is off', !lk_notify_due($crit, lk_clean_config(['notify' => 'off']), $sent, 100000));
t('a muted rule is silent', !lk_notify_due($crit, lk_clean_config(['muted' => ['c']]), $sent, 100000));

// config
$c = lk_clean_config(['max_findings' => 99999999, 'evil' => 'x', 'notify' => '`id`', 'severity_filter' => 'nope', 'muted' => ['ok-1', '../x', 7], 'rules_url_main' => 'http://x']);
t('config keeps known keys in range', $c['max_findings'] === 5000 && !isset($c['evil']) && $c['notify'] === 'critical' && $c['severity_filter'] === 'info' && $c['muted'] === ['ok-1'] && !isset($c['rules_url_main']));

// previous boot
[$compiled] = lk_compile($rules);
$prev = lk_path('/boot/logs/syslog-previous');
file_put_contents($prev, "Nov  4 03:00:00 srv kernel: BTRFS warning (device sdb1): devid 2 uuid 12 is missing\nNov  4 03:00:01 srv kernel: BTRFS warning (device sdb1): devid 3 uuid 13 is missing\nNov  4 03:00:02 srv sshd[1]: ok\n");
touch($prev, 1730000000);
$cfg = lk_clean_config(['read_previous' => false]);
t('previous log: off is off', lk_read_previous($compiled, $cfg) === 0);
$cfg = lk_clean_config([]);
t('previous log is read', lk_read_previous($compiled, $cfg) >= 2);
$f = lk_read_json(lk_findings_file())['findings'] ?? [];
$one = array_values(array_filter($f, fn($x) => $x['rule_id'] === 'btrfs-dev-missing'));
t('previous log: one finding with the count and its source', count($one) === 1 && $one[0]['repeat_count'] === 2 && $one[0]['log_source'] === 'syslog (previous boot)');
t('previous log: only once per boot', lk_read_previous($compiled, $cfg) === 0);

[$d] = lk_merge_hits(['findings' => []], [[['id' => 'ata', 'severity' => 'warning'], 'Nov  7 10:00:00 srv kernel: ata7.00: failed command: READ FPDMA QUEUED', 'syslog', 1000, 1]], 300, 500);
t('a finding names the drive its line means', array_map(fn($x) => ['name' => $x['name'], 'label' => $x['label']], $d['findings'][0]['drives'] ?? []) === [['name' => 'ata7.00', 'label' => 'cache (sdk, SSD 870, serial S1)']], json_encode($d['findings'][0]['drives'] ?? null));
[$d] = lk_merge_hits(['findings' => []], [[['id' => 'x'], 'Nov  7 10:00:00 srv nginx: worker exited', 'syslog', 1000, 1]], 300, 500);
t('a finding without a drive name has none', ($d['findings'][0]['drives'] ?? null) === []);

// M2: a drive the kernel drops. The port multiplier's config device is disabled at every boot ("unsupported device,
// disabling" then "disable device"): that "disable device" is no finding, the one after "revalidation failed" is.
$ids = function (array $lines) use ($ok) { $out = []; foreach ($lines as $l) $out[] = array_column(lk_match($ok, $l, 'syslog'), 'id'); return $out; };
$calm = array_fill(0, 6, 'Nov 21 23:40:44 srv kernel: ata9.00: configured for UDMA/133');
$boot = $ids(array_merge($calm, ['Nov 21 23:40:45 srv kernel: ata33.00: unsupported device, disabling', 'Nov 21 23:40:45 srv kernel: ata33.00: disable device']));
t('M2: the boot-time disable of a port multiplier config device is no finding', end($boot) === [], json_encode(end($boot)));
$drop = $ids(array_merge($calm, ["Nov 23 23:29:10 srv kernel: ata12.00: model number mismatch 'ST3000DM001-1CH166' != 'ASMT109x- Config'",
  'Nov 23 23:29:10 srv kernel: ata12.00: revalidation failed (errno=-19)', 'Nov 23 23:29:10 srv kernel: ata12.00: disable device',
  'Nov 23 23:29:22 srv kernel: ata12.00: detaching (SCSI 11:0:0:0)']));
$drop = array_slice($drop, 6);
t('M2: every line of a drop is a finding', in_array('ata-model-mismatch', $drop[0], true) && in_array('ata-revalidation-failed', $drop[1], true)
  && in_array('ata-device-disabled', $drop[2], true) && in_array('ata-device-detached', $drop[3], true), json_encode($drop));
$sevOf = array_column($rules, 'severity', 'id');
t('M2: the drop rules are warnings (a planned removal looks the same)', array_map(fn($i) => $sevOf[$i] ?? '', ['ata-model-mismatch', 'ata-revalidation-failed', 'ata-device-disabled', 'ata-device-detached', 'emhttpd-device-offline'])
  === array_fill(0, 5, 'warning'));
[$d] = lk_merge_hits(['findings' => []], [[['id' => 'ata-revalidation-failed', 'severity' => 'warning'], 'Nov 23 23:29:10 srv kernel: ata7.00: revalidation failed (errno=-19)', 'syslog', 1000, 1]], 300, 500);
t('M2: a drop finding names the drive', ($d['findings'][0]['drives'][0]['label'] ?? '') === 'cache (sdk, SSD 870, serial S1)', json_encode($d['findings'][0]['drives'] ?? null));
t('M2: a notification says the drive went away, and that a planned removal needs nothing', strpos(lk_kind('Nov 23 23:29:10 srv kernel: ata12.00: revalidation failed (errno=-19)')[0], 'went away') !== false
  && strpos(lk_kind('Dec 10 18:17:30 srv emhttpd: offline: X_Y (sdm) 512 5860533168')[0], 'went away') !== false && strpos(lk_kind('ata12.00: detaching (SCSI 11:0:0:0)')[1], 'If you removed the drive, there is nothing to do') === 0, json_encode(lk_kind('ata12.00: detaching (SCSI 11:0:0:0)')));

// a rule whose text was corrected (text_revised): its stored findings show the rule's text of today
$oldF = ['id' => 'p1', 'rule_id' => 'php-fpm-max-children', 'timestamp' => '2026-12-04T09:50:04+00:00', 'severity' => 'warning', 'name' => 'PHP-FPM worker pool exhausted', 'description' => 'old text', 'recommendation' => 'old advice', 'setting_path' => 'Settings > Management Access', 'config_file' => '', 'log_source' => 'syslog', 'log_line' => 'x'];
$rv = lk_findings_view([$oldF, ['timestamp' => '2026-12-21T05:12:39+00:00'] + $oldF, ['rule_id' => 'ata-revalidation-failed', 'name' => 'other rule'] + $oldF, ['rule_id' => 'no-such-rule'] + $oldF]);
t('a finding stored with the old text of a corrected rule shows the corrected name, text and severity', $rv[0]['name'] === 'Web GUI used all its PHP workers' && $rv[0]['severity'] === 'info' && strpos($rv[0]['description'], 'pm.max_children') !== false && strpos($rv[0]['recommendation'], 'Nothing to do for a single line') === 0 && $rv[0]['setting_path'] === '' && $rv[0]['config_file'] === '/etc/php-fpm.d/www.conf', json_encode($rv[0]));
t('also one stored by the old version on the day of the correction', $rv[1]['name'] === 'Web GUI used all its PHP workers' && $rv[1]['severity'] === 'info');
t('control: a rule without text_revised changes nothing, nor does a finding of a rule that is gone', $rv[2]['name'] === 'other rule' && $rv[2]['severity'] === 'warning' && $rv[2]['description'] === 'old text' && $rv[2]['setting_path'] === 'Settings > Management Access' && $rv[3]['name'] === 'PHP-FPM worker pool exhausted');
$fv = lk_read_json(lk_shipped_rules())['rules']; $withReport = array_filter($fv, fn($r) => isset($r['text_revised']) && preg_match('/^(ata-|smart|drive|disk)/', $r['id']) === 1);
t('text_revised is set on two rules, neither of the per-drive kind', count(array_filter($fv, fn($r) => isset($r['text_revised']))) === 2 && !$withReport);
// custom-rules.json whose "rules" is not a list: the shipped rules still load, and the findings page still shows
foreach ([false, 5, 'text'] as $bad) {
  file_put_contents(lk_flash('custom-rules.json'), json_encode(['rules' => $bad]));
  $n = 0; $shown = null; try { $n = count(lk_load_rules()); $shown = lk_findings_view([$oldF]); } catch (\Throwable $e) { $shown = get_class($e); }
  t('rules: ' . json_encode($bad) . ' in custom-rules.json counts as no custom rules', $n === count($fv) && is_array($shown) && $shown[0]['name'] === 'Web GUI used all its PHP workers', is_string($shown) ? $shown : "$n rules");
}
unlink(lk_flash('custom-rules.json'));

// M14: a finding is shown with the drive's name now, found by its serial. Unraid renumbers its unassigned devN slots;
// the label stored with the finding keeps the old number.
$view = function_exists('lk_findings_view') ? 'lk_findings_view' : fn($f) => $f;
$stored = [['id' => 'a1', 'rule_id' => 'r', 'log_source' => 'syslog', 'log_line' => 'ata7.00: x', 'drives' => [['name' => 'ata7.00', 'label' => 'dev9 (sdk, SSD 870, serial S1)', 'serial' => 'S1']]],
           ['id' => 'a2', 'rule_id' => 'r', 'log_source' => 'syslog', 'log_line' => 'sdk: x', 'drives' => [['name' => 'sdk', 'label' => 'dev9 (sdk, SSD 870, serial S1)']]],
           ['id' => 'a3', 'rule_id' => 'r', 'log_source' => 'syslog', 'log_line' => 'sdz: x', 'drives' => [['name' => 'sdz', 'label' => 'dev2 (sdz, OLD DISK, serial GONE1234)', 'serial' => 'GONE1234']]]];
$v = $view($stored);
t('M14: the label is the drive\'s current one, found by the serial', ($v[0]['drives'][0]['label'] ?? '') === 'cache (sdk, SSD 870, serial S1)', json_encode($v[0]['drives'] ?? null));
t('M14: also for a finding stored before the serial was kept (serial read from its label)', ($v[1]['drives'][0]['label'] ?? '') === 'cache (sdk, SSD 870, serial S1)', json_encode($v[1]['drives'] ?? null));
t('M14: a drive that is not on the server now keeps its old label and says so', ($v[2]['drives'][0]['label'] ?? '') === 'dev2 (sdz, OLD DISK, serial GONE1234)' && !empty($v[2]['drives'][0]['missing']), json_encode($v[2]['drives'] ?? null));
[$d] = lk_merge_hits(['findings' => []], [[['id' => 'ata', 'severity' => 'warning'], 'Nov  7 10:00:00 srv kernel: ata7.00: failed command: READ FPDMA QUEUED', 'syslog', 1000, 1]], 300, 500);
t('M14: a new finding keeps the drive\'s serial', ($d['findings'][0]['drives'][0]['serial'] ?? '') === 'S1', json_encode($d['findings'][0]['drives'] ?? null));

// T14: a missing VM file is named with its VM (example VMs, example paths)
@mkdir(lk_path('/etc/libvirt/qemu'), 0755, true);
file_put_contents(lk_path('/etc/libvirt/qemu/Example VM.xml'), "<domain type='kvm'>\n  <name>Example VM</name>\n  <devices>\n    <disk type='file' device='disk'>\n      <source file='/mnt/user/domains/Example VM/vdisk1.img'/>\n    </disk>\n    <disk type='file' device='cdrom'>\n      <source file='/mnt/user/isos/example &amp; co.iso'/>\n    </disk>\n  </devices>\n</domain>\n");
file_put_contents(lk_path('/etc/libvirt/qemu/Other.xml'), "<domain type='kvm'><name>Other</name><devices><disk type='file' device='disk'><source file=\"/mnt/user/domains/Other/vdisk1.img\"/></disk></devices></domain>");
$vmLine = fn($p) => "2026-12-10 13:22:19.210+0000: 66365: error : virQEMUFileOpenAs:10665 : Failed to open file '$p': No such file or directory";
$vmRule = ['id' => 'vm-disk-missing', 'severity' => 'warning'];
[$d] = lk_merge_hits(['findings' => []], [[$vmRule, $vmLine('/mnt/user/domains/Example VM/vdisk1.img'), 'libvirt', 1000, 1], [$vmRule, $vmLine('/mnt/user/isos/example & co.iso'), 'libvirt', 1000, 1],
                                          [$vmRule, $vmLine('/mnt/user/domains/Other/vdisk1.img'), 'libvirt', 1000, 1], [$vmRule, $vmLine('/mnt/user/domains/gone/vdisk1.img'), 'libvirt', 1000, 1]], 300, 500);
$vms = fn($fs) => array_map(fn($f) => $f['vm'] ?? null, $fs);
t('T14: a missing disk or ISO names its VM', $vms($d['findings']) === ['Example VM', 'Example VM', 'Other', ''], json_encode($vms($d['findings'])));
$old = array_map(function ($f) { unset($f['vm']); return $f; }, $d['findings']);
t('T14: a finding stored before this version gets its VM when shown', $vms($view($old)) === ['Example VM', 'Example VM', 'Other', ''], json_encode($vms($view($old))));
[$d] = lk_merge_hits(['findings' => []], [[['id' => 'x'], 'boom', 'vm:Example VM', 1000, 1]], 300, 500);
t('T14: a line from a VM\'s own log names that VM', ($d['findings'][0]['vm'] ?? null) === 'Example VM');

// tailer
$log = lk_path('/var/log/t.log');
file_put_contents($log, "old\n");
$t = new LkTailer($log, true); file_put_contents($log, "new\n", FILE_APPEND);
t('tailer from the end sees only new lines', $t->lines() === ['new']);
$t2 = new LkTailer($log, false);
t('tailer from the start sees everything', $t2->lines() === ['old', 'new']);

file_put_contents($log, "after\n"); clearstatcache();
$got = $t->lines(); t('tailer reads a rotated log', in_array('after', $got, true), json_encode($got));
file_put_contents($log, str_repeat(str_repeat('x', 999) . "\n", 9000));
$t3 = new LkTailer($log, false); $first = count($t3->lines()); $total = $first; foreach (range(1, 5) as $_) $total += count($t3->lines());
t('a large log is read in steps, nothing lost', $first < 9000 && $total === 9000, "$first $total");

// T14: Ack on a grouped row sends the ids of its entries separated by commas; the page endpoint acknowledges each one
lk_write_atomic(lk_findings_file(), json_encode(['findings' => array_map(fn($i) => ['id' => $i, 'rule_id' => 'r', 'acknowledged' => false], ['aaaaaaaaaaa1', 'aaaaaaaaaaa2', 'aaaaaaaaaaa3'])]));
$ajax = "$here/src/usr/local/emhttp/plugins/unraid-lookout/include/ajax.php";
exec('LK_ROOT=' . escapeshellarg($root) . ' php -r ' . escapeshellarg('$_SERVER["REQUEST_METHOD"] = "POST"; $_POST = ["action" => "acknowledge", "id" => "aaaaaaaaaaa1,aaaaaaaaaaa3"]; include $argv[1];') . ' ' . escapeshellarg($ajax), $out, $rc);
$acked = array_column(lk_read_json(lk_findings_file())['findings'], 'acknowledged', 'id');
t('T14: Ack of a grouped row acknowledges each of its entries, no other', $rc === 0 && implode('', $out) === '{"ok":true}' && $acked === ['aaaaaaaaaaa1' => true, 'aaaaaaaaaaa2' => false, 'aaaaaaaaaaa3' => true], implode('', $out) . json_encode($acked));
exit($fail);
