#!/bin/bash
# shellcheck disable=SC2015,SC2016
# The built package's pages with Unraid's real stylesheets, in headless Chrome: all themes, and the 6.12.15 stylesheets.
# Findings hold hostile text: nothing from a log may become markup. OUT=<dir> keeps the screenshots.
set -uo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd); NAME=unraid-lookout
OUT=${OUT:-$HERE/tests/.work/shots}; mkdir -p "$OUT"
# shellcheck disable=SC1091
. "$HERE/kit/render/render-lib.sh"
PLUGIN_ROOT=$HERE "$HERE/kit/render/fetch-webgui.sh"; PLUGIN_ROOT=$HERE "$HERE/kit/render/fetch-webgui.sh" 6.12
W=$HERE/tests/.work/render; rm -rf "$W"; mkdir -p "$W"
fail=0; ok() { echo "ok   $*"; }; bad() { echo "FAIL $*"; fail=1; }
FX=$W/fx; mkdir -p "$FX/var/local/emhttp/plugins/$NAME" "$FX/boot/config/plugins/$NAME" "$FX/usr/local/share/$NAME"
cp "$HERE/src/usr/local/share/$NAME/rules.json" "$FX/usr/local/share/$NAME/"
php -r '
$evil = "<img src=x onerror=\"document.title=\x27PWNED\x27\"><script>document.title=\x27PWNED\x27</script>";
$now = gmdate("c");
$f = [["id"=>"aaaaaaaaaaaa","timestamp"=>$now,"last_seen"=>$now,"rule_id"=>"btrfs-dev-missing","category"=>"filesystem","severity"=>"critical","name"=>"BTRFS device missing","description"=>"A device of the BTRFS pool is missing.","recommendation"=>"Check the cabling of the pool device.","setting_path"=>"Main > Pool","config_file"=>"","log_source"=>"syslog","log_line"=>"Nov  5 10:00:00 srv kernel: BTRFS warning (device nvme1n1p1): devid 2 uuid 12 is missing $evil","repeat_count"=>3,"acknowledged"=>false,"dedup_key"=>"k1","drives"=>[["name"=>"nvme1n1p1","label"=>"nvme (nvme1n1, WD Black SN850X, serial NV001)"],["name"=>"devid 2","label"=>"nvme2 (nvme0n1, WD Black SN850X, serial NV000) $evil"]]],
 ["id"=>"bbbbbbbbbbbb","timestamp"=>$now,"last_seen"=>$now,"rule_id"=>"usb-disconnect","category"=>"hardware","severity"=>"warning","name"=>"USB device disconnected $evil","description"=>$evil,"recommendation"=>$evil,"setting_path"=>$evil,"config_file"=>$evil,"log_source"=>"vm:$evil","log_line"=>"usb 1-2: USB disconnect","repeat_count"=>1,"acknowledged"=>false,"dedup_key"=>"k2","flood"=>true],
 ["id"=>"cccccccccccc","timestamp"=>$now,"last_seen"=>$now,"rule_id"=>"mcelog-dimm-prefill","category"=>"hardware","severity"=>"info","name"=>"mcelog DIMM database","description"=>"Harmless on most boards.","recommendation"=>"Nothing to do.","setting_path"=>"","config_file"=>"","log_source"=>"syslog (previous boot)","log_line"=>"mcelog: failed to prefill DIMM database","repeat_count"=>1,"acknowledged"=>true,"dedup_key"=>"k3"]];
// T14: three entries of two missing files of one VM (example VM and paths) are one row that names the VM
foreach ([[7200, "vdisk1.img", "v1"], [3600, "vdisk1.img", "v1"], [60, "../../isos/example.iso", "v2"]] as $i => [$ago, $file, $k]) { $t = gmdate("c", time() - $ago);
  $f[] = ["id"=>"dddddddddd0$i","timestamp"=>$t,"last_seen"=>$t,"rule_id"=>"vm-disk-missing","category"=>"vm","severity"=>"warning","name"=>"VM disk or ISO file not found","description"=>"A VM points to a disk image or ISO file that is not there.","recommendation"=>"Edit the VM and correct the path.","setting_path"=>"VMs","config_file"=>"","log_source"=>"libvirt","log_line"=>"error : virQEMUFileOpenAs:10665 : Failed to open file \x27/mnt/user/domains/Example VM/$file\x27: No such file or directory","repeat_count"=>3,"acknowledged"=>false,"dedup_key"=>$k,"vm"=>"Example VM"]; }
file_put_contents($argv[1], json_encode(["findings"=>$f]));' "$FX/var/local/emhttp/plugins/$NAME/findings.json"
export LK_ROOT=$FX LK_BIN=/bin/true LK_RC=/bin/true
php "$HERE/kit/render/drivemap-fixture.php" "$W/drives"; export DRIVEMAP_ROOT=$W/drives
TABS="Findings=LookoutFindings,Settings=LookoutSettings,Drives=LookoutDrives,About=LookoutAbout"
for spec in black white gray azure black:6.12 white:6.12; do
  theme=${spec%%:*}; gui=; [ "$spec" != "$theme" ] && gui=6.12
  web=$W/web-$theme${gui:+-$gui}; stage_web "$web" "$gui" || exit 1
  port=$(free_port); start_harness "$web" "$port" "$theme" "$TABS" "$gui"
  tag=$theme${gui:+-6.12}
  for tab in 1 2 3 4; do
    shot "http://127.0.0.1:$port/?tab=$tab" "$OUT/kit-unraid-lookout-$tag-$tab.png"
    [ -s "$OUT/kit-unraid-lookout-$tag-$tab.png" ] || bad "no screenshot $tag tab $tab"
  done
  dom "http://127.0.0.1:$port/?tab=1" "$W/dom-$tag.html"
  grep -q 'id="lk-tbody"\|lk-table' "$W/dom-$tag.html" || bad "$tag: no table"
  [ "$(grep -c 'lk-sev-critical' "$W/dom-$tag.html")" -ge 1 ] && ok "$tag: findings rendered" || bad "$tag: findings not rendered"
  grep -qi '<title>PWNED\|<img src="x"\|<img src=x' "$W/dom-$tag.html" && bad "$tag: log text became markup" || ok "$tag: log text stays text"
  grep -q 'More Unraid plugins' "$W/dom-$tag.html" && ok "$tag: About hint" || bad "$tag: About hint"
  grep -q "$(sed -n 's/^ *<!ENTITY version *"\([^"]*\)">.*/\1/p' "$HERE/$NAME.plg")" "$W/dom-$tag.html" && ok "$tag: About version" || bad "$tag: About version"
  grep -q 'Lookout is by the Lookout project' "$W/dom-$tag.html" && grep -q 'General Public License' "$W/dom-$tag.html" && ok "$tag: About names project, licence and source" || bad "$tag: About attribution"
  grep -q 'ex\. 21600' "$W/dom-$tag.html" && [ "$(grep -c 'class="lk-hint">[^<]*ex\. ' "$W/dom-$tag.html")" -ge 10 ] && ok "$tag: every setting has an example and a reason" || bad "$tag: setting hints"
  grep -q "class=\"lk-hint\">Even at 'Critical findings', a drive that goes away sends one notification per drive (ex\. 'Lookout: drive went away" "$W/dom-$tag.html" && ok "$tag: Settings says a drive that goes away always notifies, with an example" || bad "$tag: always-notify line"
  [ "$(grep -c 'data-dm-key=' "$W/dom-$tag.html")" = 9 ] && grep -q '>nvme2n1<' "$W/dom-$tag.html" && ok "$tag: Drives tab lists the nine drives" || bad "$tag: Drives tab: $(grep -c 'data-dm-key=' "$W/dom-$tag.html") rows"
  grep -q 'Drive: </span>devid 2 is nvme2 (nvme0n1' "$W/dom-$tag.html" && ok "$tag: a finding names its drive" || bad "$tag: finding drive line"
  [ "$(grep -o 'VM: </span>Example VM' "$W/dom-$tag.html" | wc -l)" = 1 ] && grep -q '3 entries with 2 different log lines' "$W/dom-$tag.html" && ok "$tag: one row for the VM's missing files, VM named" || bad "$tag: VM row: $(grep -o 'VM: </span>Example VM' "$W/dom-$tag.html" | wc -l)"
  if grep -E "PHP (Warning|Fatal|Parse)" "$web.log" | head -5; then bad "$tag: PHP errors"; fi
done
render_cleanup
[ $fail = 0 ] && echo "ALL PASSED" || echo FAILED
exit $fail
