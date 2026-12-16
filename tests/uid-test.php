<?php
/* A finding names its drive by the drive's own id (uid) from the kit's DriveMap. Kit 2026.12.12 gives an NVMe drive that
 * reports its EUI-64 in sysfs and, as eui.<id>, as its WWN that EUI as uid; earlier kits passed the EUI over and gave
 * model and serial (ms:...). A finding stored with that earlier uid must still find the drive and show its current name.
 * Example data: the host nvme-mini of kit/render/hwfx (CC0), where nvme0n1 is a WD_BLACK SN850X.
 * Run: php tests/uid-test.php */
$here = dirname(__DIR__);
$root = "$here/tests/.work/uid";
exec('rm -rf ' . escapeshellarg($root));
foreach (['usr/local/share/unraid-lookout', 'boot/config/plugins/unraid-lookout', 'var/run/unraid-lookout', 'var/local/emhttp/plugins/unraid-lookout'] as $d) mkdir("$root/$d", 0755, true);
copy("$here/src/usr/local/share/unraid-lookout/rules.json", "$root/usr/local/share/unraid-lookout/rules.json");
require "$here/kit/render/hwfx/lib/hwfx.php";
$fx = "$root/drivemap"; mkdir("$fx/cmd", 0755, true);
$host = "$here/kit/render/hwfx/hosts/nvme-mini";
hwfx_load($host, $fx);
$lsblk = hwfx_json($host, 'lsblk');
hwfx_put("$fx/cmd/lsblk.json", json_encode($lsblk, JSON_UNESCAPED_SLASHES));
putenv("LK_ROOT=$root"); putenv("DRIVEMAP_ROOT=$fx"); putenv("LK_DRIVEMAP=$here/kit/runtime/drivemap/DriveMap.php");
require "$here/src/usr/local/emhttp/plugins/unraid-lookout/include/lookout.php";
$fail = 0;
function t(string $name, bool $ok, string $why = ''): void { global $fail; echo $ok ? "ok   $name\n" : "FAIL $name $why\n"; if (!$ok) $fail = 1; }

$map = lk_drive_map();
$old = (string)($map->lookup('nvme0n1')['uid'] ?? '');
t('control: without an EUI the uid is model and serial', $old === 'ms:WD_BLACK_SN850X_2000GB_EXNV00F0A7E6', $old);

// the drive reports its EUI-64 in sysfs ("%8ph") and lsblk prints it as the WWN
$real = (string)realpath("$fx/sys/block/nvme0n1");
t('control: the example tree is the test\'s own', $real !== '' && strpos($real, (string)realpath($fx) . '/') === 0, $real);
file_put_contents("$real/eui", "00 25 38 5a 91 b0 5f 3c\n");
file_put_contents("$real/wwid", "eui.0025385a91b05f3c\n");
foreach ($lsblk['blockdevices'] as &$b) if (($b['kname'] ?? '') === 'nvme0n1') $b['wwn'] = 'eui.0025385a91b05f3c';
unset($b);
hwfx_put("$fx/cmd/lsblk.json", json_encode($lsblk, JSON_UNESCAPED_SLASHES));
$map->refresh();
$now = $map->lookup('nvme0n1');
t('the EUI reported twice is the drive\'s uid', ($now['uid'] ?? '') === 'eui:0025385a91b05f3c', (string)($now['uid'] ?? ''));

// findings stored before: one with the earlier uid only (no serial, a label without one), one with a uid no drive has
$stored = [['id' => 'u1', 'rule_id' => 'r', 'log_source' => 'syslog', 'log_line' => 'nvme0n1: x', 'drives' => [['name' => 'nvme0n1', 'label' => 'nvme (nvme0n1, as stored)', 'uid' => $old]]],
           ['id' => 'u2', 'rule_id' => 'r', 'log_source' => 'syslog', 'log_line' => 'nvme9n1: x', 'drives' => [['name' => 'nvme9n1', 'label' => 'nvme (nvme9n1, as stored)', 'uid' => 'ms:NO_SUCH_DRIVE_X1']]]];
$v = lk_findings_view($stored);
t('a finding stored with the earlier uid shows the drive\'s current name', ($v[0]['drives'][0]['label'] ?? '') === DriveMap::label($now) && empty($v[0]['drives'][0]['missing']), json_encode($v[0]['drives'] ?? null));
t('control: a uid no drive has keeps the stored label', ($v[1]['drives'][0]['label'] ?? '') === 'nvme (nvme9n1, as stored)', json_encode($v[1]['drives'] ?? null));

// a new finding stores the uid the drive has now
[$d] = lk_merge_hits(['findings' => []], [[['id' => 'x', 'severity' => 'warning'], 'Dec 12 10:00:00 srv kernel: nvme0n1: I/O error, dev nvme0n1, sector 8', 'syslog', 1000, 1]], 300, 500);
t('a new finding stores the uid the drive has now', ($d['findings'][0]['drives'][0]['uid'] ?? '') === 'eui:0025385a91b05f3c', json_encode($d['findings'][0]['drives'] ?? null));
exit($fail);
