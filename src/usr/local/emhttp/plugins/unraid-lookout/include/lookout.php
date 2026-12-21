<?php
/* Lookout core: paths, config, rules, tailing and the findings file. Used by the daemon (usr/local/bin/lookout)
 * and by include/ajax.php. LK_ROOT prefixes every path, for the tests. */
const LK_PLUGIN = 'unraid-lookout';
const LK_DEFAULTS = [
  'enabled' => true, 'max_findings' => 500, 'dedup_window' => 300,
  'monitor_syslog' => true, 'monitor_docker' => true, 'monitor_libvirt' => true, 'monitor_vm_logs' => true,
  'severity_filter' => 'info', 'notify' => 'critical', 'notify_cooldown' => 21600, 'muted' => [], 'read_previous' => true,
];
const LK_RANK = ['info' => 0, 'warning' => 1, 'critical' => 2];
const LK_FLOOD_SIGNATURES = 5;   // different messages of one rule from one source, inside the dedup window, before they fold into one
const LK_MAX_PREVIOUS_BYTES = 50000000;
const LK_MAX_LINE = 500;
const LK_MAX_READ = 4000000;      // per log per poll: a large log at the first start is read in steps
const LK_MAX_MATCH = 8192;        // bytes of a log line the rules see; syslog's own limit is 8 KB, longer is not a real message
const LK_MAX_HELD = 65536;        // a line still without its newline past this is cut there, the rest of it skipped
const LK_MAX_PATTERN = 1000;      // longest pattern a rule may have; the shipped ones stay under 200
const LK_MAX_JSON = 16000000;     // findings.json at 5000 findings stays well under this
const LK_MAX_CUSTOM_RULES = 1000000;
const LK_SOURCES = ['syslog', 'docker', 'libvirt'];
const LK_RECENT_LINES = 5;        // lines of one source a rule's exclude_previous looks back over
const LK_MAX_VM_XML = 1000000;    // a libvirt domain file larger than this is not read
const LK_MAX_DROPS = 200;         // drives remembered in drops.json, the most recent kept

function lk_path(string $p): string { return (getenv('LK_ROOT') ?: '') . $p; }
function lk_flash(string $f = ''): string { return lk_path('/boot/config/plugins/' . LK_PLUGIN . ($f !== '' ? "/$f" : '')); }
function lk_state(string $f = ''): string { return lk_path('/var/local/emhttp/plugins/' . LK_PLUGIN . ($f !== '' ? "/$f" : '')); }
function lk_run(string $f = ''): string { return lk_path('/var/run/' . LK_PLUGIN . ($f !== '' ? "/$f" : '')); }
function lk_shipped_rules(): string { return lk_path('/usr/local/share/unraid-lookout/rules.json'); }
function lk_pidfile(): string { return lk_path('/var/run/lookout.pid'); }

function lk_log(string $msg): void {
  $line = '[lookout] ' . date('Y-m-d H:i:s') . " $msg\n";
  $f = lk_path('/var/log/lookout.log');
  if (@file_put_contents($f, $line, FILE_APPEND) === false) fwrite(STDERR, $line);
}

/* A file larger than $max is not read: no file of ours gets near it, so it is not ours. */
function lk_read_json(string $f, int $max = LK_MAX_JSON): ?array {
  if (!is_file($f) || (int)@filesize($f) > $max) return null;
  $d = json_decode((string)@file_get_contents($f), true);
  return is_array($d) ? $d : null;
}

/* Text from a log, a rule or a file name, made safe to store, show and print: escape sequences (colours, terminal titles,
 * clipboard writes), other control characters, C1 controls and bidi overrides are taken out, a tab becomes a space, and
 * the result is valid UTF-8 of at most $max bytes. Anyone who can make a program write a log line controls that text. */
function lk_clean(string $s, int $max = LK_MAX_MATCH): string {
  if (strlen($s) > $max * 2) $s = substr($s, 0, $max * 2);
  $s = preg_replace('/\x1b(?:\[[0-?]*[ -\/]*[@-~]?|\][^\x07\x1b]*(?:\x07|\x1b\\\\)?|[PX^_][^\x1b]*(?:\x1b\\\\)?|[ -\/]*[0-~]?)/', '', $s) ?? '';
  $s = str_replace("\t", ' ', $s);
  $s = preg_replace('/[\x00-\x1f\x7f]|\xc2[\x80-\x9f]|\xe2\x80[\x8e\x8f\xaa-\xae]|\xe2\x81[\xa6-\xa9]/', '', $s) ?? '';
  if (preg_match('//u', $s) !== 1) $s = function_exists('mb_scrub') ? mb_scrub($s, 'UTF-8') : (preg_replace('/[\x80-\xff]/', '?', $s) ?? '');
  return lk_cut($s, $max);
}

/* At most $max bytes, never half a UTF-8 character. */
function lk_cut(string $s, int $max): string {
  if (strlen($s) <= $max) return $s;
  $s = substr($s, 0, $max);
  return preg_match('//u', $s) === 1 ? $s : (preg_replace('/[\xc0-\xff][\x80-\xbf]*$/', '', $s) ?? '');
}

function lk_write_atomic(string $f, string $data): bool {
  @mkdir(dirname($f), 0755, true);
  $tmp = "$f.tmp." . getmypid();
  if (@file_put_contents($tmp, $data) === false) { @unlink($tmp); return false; }
  if (@rename($tmp, $f)) return true;
  @unlink($tmp);
  return false;
}

/* ---- config ---- */
function lk_config(): array {
  return lk_clean_config(array_merge(LK_DEFAULTS, lk_read_json(lk_flash('config.json')) ?? []));
}

/* Only known keys, each of its own type and range; anything else falls back to the default. */
function lk_clean_config(array $in): array {
  $out = LK_DEFAULTS;
  foreach (['enabled', 'monitor_syslog', 'monitor_docker', 'monitor_libvirt', 'monitor_vm_logs'] as $k) {
    if (array_key_exists($k, $in)) $out[$k] = filter_var($in[$k], FILTER_VALIDATE_BOOLEAN);
  }
  foreach (['max_findings' => [10, 5000], 'dedup_window' => [0, 86400], 'notify_cooldown' => [300, 604800]] as $k => [$lo, $hi]) {
    if (isset($in[$k]) && is_numeric($in[$k])) $out[$k] = max($lo, min($hi, (int)$in[$k]));
  }
  if (is_string($in['severity_filter'] ?? null) && isset(LK_RANK[$in['severity_filter']])) $out['severity_filter'] = $in['severity_filter'];
  if (is_string($in['notify'] ?? null) && in_array($in['notify'], ['off', 'critical', 'warning'], true)) $out['notify'] = $in['notify'];
  if (array_key_exists('read_previous', $in)) $out['read_previous'] = filter_var($in['read_previous'], FILTER_VALIDATE_BOOLEAN);
  if (isset($in['muted']) && is_array($in['muted'])) {
    $out['muted'] = array_values(array_unique(array_filter($in['muted'], fn($m) => is_string($m) && preg_match('/^[A-Za-z0-9._:-]{1,80}$/', $m) === 1)));
  }
  return $out;
}

/* ---- rules ---- */
/* The shipped rules, then the user's own custom-rules.json on the flash drive, when their id is new.
 * Rules come only from the package and the flash drive: a pattern runs on every log line as root. */
function lk_load_rules(): array {
  $rules = []; $seen = [];
  /* "rules" that is not a list (false, a number, text in a hand-edited custom-rules.json) counts as no rules: array_merge
     would throw on it, and the findings page loads the rules too */
  $own = lk_read_json(lk_shipped_rules())['rules'] ?? []; $custom = lk_read_json(lk_flash('custom-rules.json'), LK_MAX_CUSTOM_RULES)['rules'] ?? [];
  $all = array_merge(is_array($own) ? array_values($own) : [], is_array($custom) ? array_values($custom) : []);
  foreach ($all as $i => $r) {
    $r = lk_check_rule($r, $i);
    if (!isset($r['_invalid'])) { if (isset($seen[$r['id']])) continue; $seen[$r['id']] = true; }
    $rules[] = $r;
  }
  return $rules;
}

/* One rule as the file has it, checked field by field: the rule with its text fields as plain strings, or
 * ['id' => a printable name for it, '_invalid' => why], which lk_compile reports with the rules that do not compile. */
function lk_check_rule($r, int $i): array {
  if (!is_array($r)) return ['id' => "#$i", '_invalid' => 'not an object'];
  $id = $r['id'] ?? null;
  if (!is_string($id) || preg_match('/^[A-Za-z0-9._:-]{1,80}$/', $id) !== 1) return ['id' => "#$i", '_invalid' => 'id must be 1 to 80 of A-Z a-z 0-9 . _ : -'];
  foreach (['pattern', 'exclude_pattern', 'exclude_previous'] as $k) {
    if ($k === 'pattern' || isset($r[$k])) {
      if (!is_string($r[$k] ?? null) || ($k === 'pattern' && $r[$k] === '') || strlen($r[$k]) > LK_MAX_PATTERN) return ['id' => $id, '_invalid' => "$k must be text of 1 to " . LK_MAX_PATTERN . ' characters'];
    }
  }
  if (isset($r['log_sources']) && (!is_array($r['log_sources']) || array_filter($r['log_sources'], fn($s) => !is_string($s) || !in_array($s, LK_SOURCES, true)))) {
    return ['id' => $id, '_invalid' => 'log_sources must be a list of ' . implode(', ', LK_SOURCES)];
  }
  if (isset($r['severity']) && !(is_string($r['severity']) && isset(LK_RANK[$r['severity']]))) return ['id' => $id, '_invalid' => 'severity must be info, warning or critical'];
  if (isset($r['always_notify']) && !is_bool($r['always_notify'])) return ['id' => $id, '_invalid' => 'always_notify must be true or false'];
  if (isset($r['context']) && $r['context'] !== 'oom') return ['id' => $id, '_invalid' => 'context must be "oom"'];
  if (isset($r['rate'])) {
    $q = $r['rate'];
    $int = fn($v, int $lo, int $hi) => is_int($v) && $v >= $lo && $v <= $hi;
    if (!is_array($q) || array_diff(array_keys($q), ['count', 'seconds', 'gap']) || !$int($q['count'] ?? null, 2, 1000) || !$int($q['seconds'] ?? null, 10, 86400)
        || (isset($q['gap']) && !$int($q['gap'], $q['seconds'], 86400))) {
      return ['id' => $id, '_invalid' => 'rate must be {"count": 2 to 1000, "seconds": 10 to 86400, "gap": seconds to 86400 (optional)}'];
    }
  }
  foreach (['name' => 120, 'category' => 40, 'description' => 2000, 'recommendation' => 2000, 'setting_path' => 200, 'config_file' => 200] as $k => $max) {
    if (!isset($r[$k])) continue;
    if (!is_string($r[$k])) return ['id' => $id, '_invalid' => "$k must be text"];
    $r[$k] = lk_clean($r[$k], $max);
  }
  return $r;
}

function lk_regex(string $pattern): string { return "\x01" . str_replace("\x01", '', $pattern) . "\x01i"; }

/* A pattern runs on every log line. One that PCRE gives up on, or that takes long, on these lines would do the same on a
 * real one, every time: the long runs of one kind of character are what makes nested repeats backtrack. */
function lk_regex_too_slow(string $re): bool {
  static $probes = null;
  if ($probes === null) {
    $probes = [];
    foreach (['a', '1', ' ', 'aA1 ', 'a.b/c-', "\xc3\xa4"] as $c) { $run = substr(str_repeat($c, 4096), 0, 4096); $probes[] = $run; $probes[] = "$run!"; $probes[] = "x $run\x01"; }
  }
  $t = microtime(true);
  foreach ($probes as $s) {
    if (@preg_match($re, $s) === false) return true;
    if (microtime(true) - $t > 0.05) return true;
  }
  return false;
}

/* [compiled rules, ids that are refused: invalid, not compiling, or too slow]. A compiled rule is [rule, pattern,
 * exclude_pattern or null, log sources, exclude_previous or null]. */
function lk_compile(array $rules): array {
  $ok = []; $bad = [];
  foreach ($rules as $r) {
    if (isset($r['_invalid'])) { $bad[] = $r['id']; continue; }
    $res = [lk_regex($r['pattern'])];
    foreach (['exclude_pattern', 'exclude_previous'] as $k) $res[] = ($r[$k] ?? '') !== '' ? lk_regex($r[$k]) : null;
    $refused = false;
    foreach ($res as $re) if ($re !== null && (@preg_match($re, '') === false || lk_regex_too_slow($re))) $refused = true;
    if ($refused) { $bad[] = $r['id']; continue; }
    $ok[] = [$r, $res[0], $res[1], $r['log_sources'] ?? [], $res[2]];
  }
  return [$ok, $bad];
}

/* A VM's own log counts as the source "libvirt" for rules; the finding still names the VM. A pattern that PCRE gives up
 * on (backtrack or stack limit) three times is not run again by this process: it would cost that on every line.
 * Call it for every line of a source, in order: a rule's exclude_previous is matched against the LK_RECENT_LINES lines
 * before this one from the same source (the kernel writes "unsupported device, disabling" right before the
 * "disable device" of the same port, which then means nothing is wrong). */
function lk_match(array $compiled, string $line, string $source): array {
  static $errors = [], $recent = [];
  $src = strncmp($source, 'vm:', 3) === 0 ? 'libvirt' : $source;
  $before = $recent[$source] ?? [];
  $recent[$source] = array_slice(array_merge($before, [$line]), -LK_RECENT_LINES);
  $fails = function (?string $re, string $text) use (&$errors, &$r) {
    if ($re === null) return 0;
    $m = preg_match($re, $text);
    if ($m === false && ($errors[$re] = ($errors[$re] ?? 0) + 1) === 3) lk_log("rule {$r['id']} stopped: " . preg_last_error_msg());
    return $m;
  };
  $hits = [];
  foreach ($compiled as $c) {
    [$r, $p, $x, $sources] = $c; $xp = $c[4] ?? null;
    if ($sources && !in_array($src, $sources, true)) continue;
    if (($errors[$p] ?? 0) >= 3 || ($x !== null && ($errors[$x] ?? 0) >= 3) || ($xp !== null && ($errors[$xp] ?? 0) >= 3)) continue;
    $m = $fails($p, $line);
    if ($m !== 1) continue;
    $e = $fails($x, $line);
    if ($e !== 0) continue;   // excluded, or the exclude pattern failed
    $quiet = false;
    foreach ($xp === null ? [] : $before as $prev) { $e = $fails($xp, $prev); if ($e !== 0) { $quiet = true; break; } }
    if (!$quiet) $hits[] = $r;
  }
  return $hits;
}

/* The rules that a line read at $now makes a hit of, as the daemon keeps them: lk_match(), then a rule with "rate" only
 * inside a burst (lk_rate), and a syslog line of the kernel's task dump noted with its kill (lk_oom_dump). A hit of a
 * rate rule carries '_since' (the time of the burst's first line) and '_held' (the lines of the burst before this one
 * that made no hit of their own) on the first line of the burst. */
function lk_line_hits(array $compiled, string $line, string $source, int $now): array {
  if ($source === 'syslog') lk_oom_dump($line, $now);
  $out = [];
  foreach (lk_match($compiled, $line, $source) as $r) {
    if (!isset($r['rate'])) { $out[] = $r; continue; }
    $b = lk_rate($r, lk_line_epoch($line, $now));
    if ($b !== null) $out[] = $r + $b;
  }
  return $out;
}

/* A rule with "rate": {"count": N, "seconds": S, "gap": G} makes a hit only once N of its lines (from any of its sources)
 * came within S seconds; from then on every line of it is a hit until G seconds (default S) pass without one, which ends
 * the burst. One line alone says little (a single php-fpm worker killed, one slow Docker call); a pile of them says
 * the server could not keep up. Times are the lines' own, so a log read late or two logs read in turns count right.
 * Returns null (no hit), [] (a hit inside a burst) or ['_since' => epoch of the burst's first line, '_held' => lines
 * before this one] for the line that starts the hits. */
function lk_rate(array $r, int $at, bool $reset = false): ?array {
  static $st = [];
  if ($reset) { $st = []; return null; }
  $n = (int)$r['rate']['count']; $win = (int)$r['rate']['seconds']; $gap = (int)($r['rate']['gap'] ?? $win);
  $s = $st[$r['id']] ?? ['t' => [], 'from' => null, 'last' => 0];
  if ($s['from'] !== null && $at <= $s['last'] + $gap && $at >= $s['from'] - $gap) {
    $s['last'] = max($s['last'], $at);
    $st[$r['id']] = $s;
    return [];
  }
  $s['from'] = null;
  $s['t'][] = $at;
  sort($s['t']);
  $s['t'] = array_slice($s['t'], -4 * $n);   // the newest by time; enough for one window of N in lines read out of order
  $hit = null;
  for ($i = 0; $i + $n - 1 < count($s['t']); $i++) if ($s['t'][$i + $n - 1] - $s['t'][$i] <= $win) { $hit = $i; break; }
  if ($hit !== null) {
    $held = count($s['t']) - $hit - 1;   // the burst's lines from its first one on, less this one
    $s = ['t' => [], 'from' => $s['t'][$hit], 'last' => max($s['t'])];
    $st[$r['id']] = $s;
    return ['_since' => $s['from'], '_held' => $held];
  }
  $st[$r['id']] = $s;
  return null;
}

/* What stays the same when a message repeats: the time stamp, numbers, addresses and ids are taken out. */
function lk_signature(string $line): string {
  $l = preg_replace('/^[A-Z][a-z]{2} +\d+ [\d:]+ \S+ /', '', $line) ?? $line;      // syslog prefix: date, time, host
  $l = preg_replace('/^\d{4}-\d\d-\d\d[T ][\d:.,]+\S* */', '', $l) ?? $l;           // ISO time stamp
  $l = preg_replace('/\b[0-9a-f]{2}(:[0-9a-f]{2}){3,}\b/i', '#', $l) ?? $l;           // MAC and similar
  $l = preg_replace('/\b0x[0-9a-f]+\b|\b[0-9a-f]{8,}\b/i', '#', $l) ?? $l;           // hex values and ids
  $l = preg_replace('/\d+/', '#', $l) ?? $l;                                         // numbers, pids, addresses
  return substr($l, 0, 200);
}

/* ---- tailing ---- */
class LkTailer {
  private $fh = null; private $ino = null; private string $path; private string $rest = ''; private bool $skip = false;
  public function __construct(string $path, bool $fromEnd = true) { $this->path = $path; $this->open($fromEnd); }
  private function open(bool $fromEnd): void {
    $st = @stat($this->path);
    $fh = $st ? @fopen($this->path, 'r') : false;
    if (!$fh) { $this->fh = null; $this->ino = null; return; }
    if ($fromEnd) fseek($fh, 0, SEEK_END);
    $this->fh = $fh; $this->ino = $st['ino']; $this->rest = ''; $this->skip = false;
  }
  /* complete new lines; a line still being written waits for its newline */
  public function lines(): array {
    if ($this->fh === null) { $this->open(false); if ($this->fh === null) return []; }
    clearstatcache(true, $this->path);
    $st = @stat($this->path);
    if ($st === false) { fclose($this->fh); $this->fh = null; return []; }
    if ($st['ino'] !== $this->ino) { $out = $this->drain(); fclose($this->fh); $this->open(false); return array_merge($out, $this->fh ? $this->drain() : []); }
    if ($st['size'] < ftell($this->fh)) { fseek($this->fh, 0); $this->rest = ''; }
    return $this->drain();
  }
  public function caughtUp(): bool {
    if ($this->fh === null) return true;
    clearstatcache(true, $this->path);
    return ftell($this->fh) >= (int)@filesize($this->path);
  }
  /* Lines come out cleaned (lk_clean) and at most LK_MAX_MATCH bytes. A line that grows past LK_MAX_HELD without its
   * newline is given as far as it got and the rest of it is skipped: held whole, it would fill the read budget of every
   * poll and the tailer would never reach the lines after it. */
  private function drain(): array {
    $data = $this->rest; $this->rest = '';
    while (!feof($this->fh) && strlen($data) < LK_MAX_READ) { $c = fread($this->fh, 65536); if ($c === '' || $c === false) break; $data .= $c; }
    fseek($this->fh, 0, SEEK_CUR);   // clears PHP's end-of-file state
    if ($this->skip) {
      $p = strpos($data, "\n");
      if ($p === false) return [];
      $data = substr($data, $p + 1); $this->skip = false;
    }
    $p = strrpos($data, "\n");
    $body = $p === false ? '' : substr($data, 0, $p);
    $tail = $p === false ? $data : substr($data, $p + 1);
    $out = [];
    foreach ($body === '' ? [] : explode("\n", $body) as $l) { $l = lk_clean($l); if (trim($l) !== '') $out[] = $l; }
    if (strlen($tail) > LK_MAX_HELD) {
      $l = lk_clean($tail);
      if (trim($l) !== '') $out[] = $l;
      $this->skip = true;
    } else $this->rest = $tail;
    return $out;
  }
}

/* ---- findings: one file, changed only under its lock, so the page and the daemon cannot undo each other ---- */
function lk_findings_file(): string { return lk_state('findings.json'); }

function lk_with_findings(callable $change): array {
  @mkdir(lk_state(), 0755, true);
  $lock = fopen(lk_state('findings.lock'), 'c');
  if ($lock) flock($lock, LOCK_EX);
  $d = lk_read_json(lk_findings_file()) ?? ['findings' => []];
  if (!isset($d['findings']) || !is_array($d['findings'])) $d['findings'] = [];
  $d = $change($d);
  $d['generated'] = gmdate('c');
  $d['total'] = count($d['findings']);
  // 'write_failed' is only on the returned copy, never stored: the page answers ok:false instead of "done"
  $saved = lk_write_atomic(lk_findings_file(), json_encode($d, JSON_PRETTY_PRINT | JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_SLASHES));
  if (!$saved) $d['write_failed'] = true;
  if ($lock) { flock($lock, LOCK_UN); fclose($lock); }
  return $d;
}

/* The drives a log line names, as the kit's drive map knows them: a line that says only ata7, sdk1 or devid 2 gets the
 * slot, model and serial beside it. [['name' => as written, 'label' => 'cache (sdk, model, serial X)', 'serial' => X,
 * 'uid' => the drive's own id], ...]. The kernel name in the log is the one the drive had then; the label is shown with
 * the drive's name at the time the page is opened (lk_findings_view), found by uid or serial, because Unraid renumbers
 * its unassigned slots (devN) when drives come and go. Empty when the package has no drive map. */
function lk_drives(string $line): array {
  $out = [];
  foreach (lk_drive_scan($line) as $h) $out[] = ['name' => $h['name'], 'label' => DriveMap::label($h['drive']), 'serial' => (string)$h['drive']['serial'], 'uid' => (string)$h['drive']['uid']];
  // Unraid's "offline:" line of a drive the server no longer knows (it went away): named as Lookout knew it when it went,
  // from drops.json by its serial, else by the model and serial tail in the line itself
  if (!$out && preg_match('/emhttpd: offline: (\S*)_(\S+) \((\w{1,32})\)/', $line, $m)) {
    $label = (string)(lk_drops()[lk_drop_key($m[2])]['label'] ?? '');
    if ($label === '') $label = trim(str_replace('_', ' ', $m[1])) . ' (serial ' . DriveMap::serialTail($m[2]) . ')';
    $out[] = ['name' => $m[3], 'label' => $label, 'serial' => $m[2], 'uid' => ''];
  }
  return $out;
}

/* The kit's drive map, refreshed once a minute (a daemon runs for weeks; drives come and go), or null without one. */
function lk_drive_map(): ?DriveMap {
  static $ready = null, $read = 0;
  if ($ready === null) {
    $lib = getenv('LK_DRIVEMAP') ?: __DIR__ . '/../kit/DriveMap.php';
    $ready = is_file($lib) && (require_once $lib) && class_exists('DriveMap');
  }
  if (!$ready) return null;
  $map = DriveMap::shared();
  if (time() - $read > 60) { $map->refresh(); $read = time(); }
  return $map;
}

/* The kit's DriveMap::scan() of a line: [['name' => as written, 'drive' => record], ...], or [] without a drive map. */
function lk_drive_scan(string $line): array {
  $map = lk_drive_map();
  return $map === null ? [] : $map->scan($line);
}

/* VM disk and ISO files by path => the VM's name, from libvirt's domain files (/etc/libvirt/qemu/*.xml, where Unraid's
 * libvirt keeps every VM), read again after a minute. Only the <name> and the file or dev of each <source> are taken. */
function lk_vm_files(): array {
  static $files = null, $read = 0;
  if ($files !== null && time() - $read <= 60) return $files;
  $files = []; $read = time();
  foreach (array_slice(glob(lk_path('/etc/libvirt/qemu/*.xml')) ?: [], 0, 500) as $f) {
    if ((int)@filesize($f) > LK_MAX_VM_XML) continue;
    $x = (string)@file_get_contents($f);
    if (!preg_match('#<name>([^<]{1,200})</name>#', $x, $n)) continue;
    $vm = lk_clean(html_entity_decode($n[1], ENT_QUOTES | ENT_XML1, 'UTF-8'), 100);
    preg_match_all('#<source\s[^>]*?\b(?:file|dev)=(["\'])(.*?)\1#s', $x, $m);
    foreach ($m[2] as $path) $files[html_entity_decode($path, ENT_QUOTES | ENT_XML1, 'UTF-8')] = $vm;
  }
  return $files;
}

/* The VM a finding is about: the VM of a VM's own log ("vm:<name>"), or the VM whose disk or ISO is a file quoted in a
 * libvirt line ('/mnt/user/domains/...'). '' when the line names none. */
function lk_vm_of(string $line, string $source): string {
  if (strncmp($source, 'vm:', 3) === 0) return substr($source, 3);
  if ($source !== 'libvirt' || !preg_match_all("#'(/[^']{1,4000})'#", $line, $m)) return '';
  $files = lk_vm_files();
  foreach ($m[1] as $p) if (isset($files[$p])) return $files[$p];
  return '';
}

/* Findings as the page shows them: each drive with the name it has now (found by its uid or serial; a finding stored by
 * an older version has the serial only in its label), or its old label with 'missing' when the drive is not on the
 * server now; a libvirt finding stored without its VM gets it. The findings file is not changed. */
function lk_findings_view(array $findings): array {
  // the drive map is built only when a finding names a drive: building it lists the block devices, every 30 s at most
  $map = array_filter($findings, fn($f) => is_array($f) && !empty($f['drives'])) ? lk_drive_map() : null;
  $known = $map !== null && $map->drives();
  /* a rule whose text was corrected says so (text_revised, the date of the correction): its findings are shown with
     the rule's text and severity of today, whatever was stored with them. Not by time: a finding stored by the old
     version an hour before the update carries the old text too. Only for rules whose findings carry the rule's own
     text (no per-drive report). */
  $revised = [];
  if (array_filter($findings, fn($f) => is_array($f) && is_string($f['rule_id'] ?? null))) {
    foreach (lk_load_rules() as $r) {
      if (is_string($r['text_revised'] ?? null) && $r['text_revised'] !== '' && !isset($r['_invalid'])) $revised[$r['id']] = $r;
    }
  }
  $plain = fn($v, int $max): string => lk_clean(is_string($v) ? $v : '', $max);
  foreach ($findings as &$f) {
    if (!is_array($f)) continue;
    $rv = $revised[$f['rule_id'] ?? ''] ?? null;
    if ($rv !== null) {
      $f['name'] = $plain($rv['name'] ?? null, 120);
      $f['description'] = $plain($rv['description'] ?? null, 2000);
      $f['recommendation'] = $plain($rv['recommendation'] ?? null, 2000);
      $f['setting_path'] = $plain($rv['setting_path'] ?? null, 200);   // where to look belongs to the text: the old place was part of what was wrong
      $f['config_file'] = $plain($rv['config_file'] ?? null, 200);
      if (is_string($rv['severity'] ?? null) && isset(LK_RANK[$rv['severity']])) $f['severity'] = $rv['severity'];
    }
    if (!isset($f['vm']) && is_string($f['log_line'] ?? null) && is_string($f['log_source'] ?? null)) $f['vm'] = lk_vm_of($f['log_line'], $f['log_source']);
    if (!$known || !is_array($f['drives'] ?? null)) continue;
    foreach ($f['drives'] as &$d) {
      if (!is_array($d)) continue;
      $serial = is_string($d['serial'] ?? null) ? $d['serial'] : '';
      if ($serial === '' && preg_match('/, serial ([A-Za-z0-9_.:+-]{1,80})\)$/', (string)($d['label'] ?? ''), $m)) $serial = $m[1];
      $now = is_string($d['uid'] ?? null) && $d['uid'] !== '' && strncmp($d['uid'], 'dev:', 4) !== 0 ? $map->byUid($d['uid']) : null;
      if ($now === null && $serial !== '') {
        foreach ($map->lookupAll($serial, 'id') as $c) if ((string)$c['serial'] === $serial) { $now = $c; break; }
      }
      if ($now !== null) { $d['label'] = DriveMap::label($now); unset($d['missing']); }
      elseif ($serial !== '') $d['missing'] = true;
    }
    unset($d);
  }
  unset($f);
  return $findings;
}

/* $hits: [[rule, line, source, epoch, count, (last line, last epoch)], ...]. The same message inside the dedup window counts on its finding. So
 * does a flood: past LK_FLOOD_SIGNATURES different messages of one rule from one source in the window, they fold into
 * the newest finding of that rule. Returns [data, the rules that got a new finding]. */
function lk_merge_hits(array $d, array $hits, int $window, int $max): array {
  $new = [];
  // what goes into findings.json is plain text whatever the rule or the line held: the page, the shell and the
  // notification all read it from there
  $text = fn($v, string $default, int $max) => is_string($v) ? lk_clean($v, $max) : $default;
  foreach ($hits as $h) {
    [$r, $line, $source, $when, $count] = $h;
    // an out-of-memory kill: the finding says what was killed, where, and what to do about that one (lk_oom_report)
    $oom = isset($h[7]) ? lk_oom_event((string)$h[7]) : null;
    $report = $oom !== null ? lk_oom_report($oom) : null;
    $source = lk_clean((string)$source, 120);
    $line = lk_clean((string)$line);
    // a kill: one finding per container (or VM, cgroup, task); lk_signature makes container ids alike
    // a burst of a rate rule (lk_rate): one finding for all its lines, from every source, until its gap passes; the
    // finding's first and last time are the burst's span
    $rate = isset($r['rate']);
    $key = $rate ? md5("{$r['id']}:rate") : md5("{$r['id']}:$source:" . lk_signature($line) . ($oom !== null ? ':' . lk_oom_target($oom) : ''));
    $win = $rate ? max($window, (int)($r['rate']['gap'] ?? $r['rate']['seconds'])) : $window;
    $count += (int)($r['_held'] ?? 0);
    $iso = gmdate('c', $when);
    // a burst is timed by its lines, not by when they were read (at the first start of a boot, a backlog is read at
    // once; a previous boot's log carries only its file time): its finding ends at the time of the hit's last line
    $at = $rate ? lk_line_epoch($line, $when) : $when;
    $lastIso = $rate ? gmdate('c', max($at, lk_line_epoch((string)($h[5] ?? $line), (int)($h[6] ?? $when)))) : $iso;
    $sameRule = []; $same = null;
    foreach ($d['findings'] as $i => $f) {
      if (($f['rule_id'] ?? '') !== $r['id'] || (!$rate && ($f['log_source'] ?? '') !== $source)) continue;
      if ($at - (int)strtotime($f['last_seen'] ?? '1970-01-01') >= $win) continue;
      $sameRule[] = $i;
      if (($f['dedup_key'] ?? '') === $key) $same = $i;
    }
    $target = $same ?? (count($sameRule) >= LK_FLOOD_SIGNATURES ? end($sameRule) : null);
    if ($target !== null) {
      $d['findings'][$target]['repeat_count'] = ($d['findings'][$target]['repeat_count'] ?? 1) + $count;
      // a burst's lines can come out of order (two logs): its end is the latest of them
      $d['findings'][$target]['last_seen'] = $rate ? max((string)($d['findings'][$target]['last_seen'] ?? ''), $lastIso) : $lastIso;
      if ($same === null) $d['findings'][$target]['flood'] = true;
      continue;
    }
    $d['findings'][] = [
      'id' => substr(md5("{$r['id']}:$line:$when:" . mt_rand()), 0, 12),
      'timestamp' => isset($r['_since']) && (int)$r['_since'] < $when ? gmdate('c', (int)$r['_since']) : ($rate ? gmdate('c', $at) : $iso), 'last_seen' => $lastIso, 'rule_id' => $r['id'],
      'category' => $text($r['category'] ?? null, 'unknown', 40),
      'severity' => is_string($r['severity'] ?? null) && isset(LK_RANK[$r['severity']]) ? $r['severity'] : 'info',
      'name' => $text($r['name'] ?? null, 'Unknown', 120),
      'description' => $report !== null ? lk_clean($report['summary'], 2000) : $text($r['description'] ?? null, '', 2000),
      'recommendation' => $report !== null && $report['advice'] !== '' ? lk_clean($report['advice'], 2000) : $text($r['recommendation'] ?? null, '', 2000),
      'setting_path' => $text($r['setting_path'] ?? null, '', 200), 'config_file' => $text($r['config_file'] ?? null, '', 200),
      'log_source' => $source, 'log_line' => lk_cut($line, LK_MAX_LINE), 'repeat_count' => $count,
      'acknowledged' => false, 'dedup_key' => $key, 'drives' => lk_drives($line), 'vm' => lk_vm_of($line, $source),
    ];
    if ($report !== null) $d['findings'][array_key_last($d['findings'])]['oom'] = $report['facts'];
    $new[$r['id']] = $r;
  }
  if (count($d['findings']) > $max) $d['findings'] = array_slice($d['findings'], -$max);
  return [$d, array_values($new)];
}

/* ---- notifications: one per drive (or per rule when no drive is named) per cooldown, through Unraid's own notify ---- */
const LK_NOTIFY_SUBJECT = 120;   // bytes; Unraid shows the subject in one line of its notification list and the mail's subject
const LK_NOTIFY_DESC = 300;      // bytes; the one-line description of the notification list, the bell popup and the agents
const LK_NOTIFY_MSG = 3000;      // bytes; the mail's body (notify -m): the drive, three quoted lines and the advice
const LK_NOTIFY_WRAP = 76;       // columns of the advice in the mail body
/* notify -m takes one argument; Unraid's notify splits it into mail lines at the two characters \n ('\n' in single
 * quotes: webGui/scripts/notify generate_email, `foreach (explode('\n',$message) as $line)`), writes it to the archive
 * file with each \n turned into <br> (`str_replace('\n','<br>',$message)`), and hands it to the agents as CONTENT. A
 * real line break would start a new key in that ini file, so the lines are joined with this two-character separator. */
const LK_NOTIFY_NL = '\n';
const LK_QUOTE_LINES = 3;        // log lines quoted in a notification; "+N more" for the rest
const LK_QUOTE_BYTES = 300;      // bytes of each quoted line
const LK_NOTIFY_MAX = 5;         // notifications in one flush; the groups past the fourth go out merged in the fifth

/* What a kernel line says happened, in words, with what to do about that kind of event. The rank picks the most telling
 * of several lines: an unreadable sector says more than the I/O error that follows it. [pattern, what, advice, rank] */
const LK_KINDS = [
  ['/critical medium error|Sense Key\s*:\s*Medium Error|\{[^}]*\bUNC\b|Unrecovered read error/i', 'unreadable sector (medium error)',
   'The drive could not read a sector. Run a SMART extended test and look at Reallocated, Current Pending and Offline Uncorrectable; if they grow, copy what matters off the drive and replace it.', 9],
  ['/nvme\d*:.*(?:controller is down|Removing after probe failure|Disabling device after reset failure|failure state error detected|frozen state error detected)/i', 'NVMe drive dropped off the bus',
   'Reseat the drive, check its temperature and firmware, and if it repeats try another slot or turn off NVMe power saving.', 9],
  ['/\bata\d+\.\d+: (?:revalidation failed|disable device|detaching \(SCSI|(?:model number|serial number|firmware revision) mismatch)|emhttpd: offline: /i',
   'drive went away (the kernel detached it)',
   'If you removed the drive, there is nothing to do. If not, check its data cable and power, the backplane or enclosure and its power supply.', 9],
  ['/critical target error|Sense Key\s*:\s*(?:Hardware Error|Aborted Command)/i', 'the drive failed the command (target error)',
   'The drive itself reported the failure. Check its SMART data and run an extended self-test.', 8],
  ['/\{[^}]*\bICRC\b|UDMA.?CRC|interface CRC/i', 'transfer checksum error (CRC, cable or port)',
   'Usually the cable, backplane or port, not the drive: reseat or replace the data cable or try another port.', 8],
  ['/SATA link down|Device offline|not ready after error recovery|softreset failed|device not ready/i', 'drive went offline (link down or not ready)',
   'Check the drive\'s power and data cables, its power splitter or backplane; for a USB drive the enclosure and its power supply.', 7],
  ['/critical nexus error|recoverable transport error|DID_(?:BAD_TARGET|NO_CONNECT|TIME_OUT)/i', 'connection to the drive lost (transport error)',
   'Check the cable, the controller and, for a USB drive, the enclosure.', 7],
  ['/nvme\d*:.*I\/O \d+ QID \d+ timeout|timeout error, dev|\btimed out\b/i', 'command timeout',
   'Check cabling, power and temperature. A drive that times out again and again may be failing.', 6],
  ['/hard resetting link|soft resetting link|COMRESET|link is slow|\bSError\b/i', 'SATA link reset',
   'A link reset is usually the cable, power or controller: reseat or replace the cable and try another port.', 5],
  ['/csum failed|checksum error/i', 'checksum mismatch in the file system',
   'Run a scrub. If the errors stay on one device, check that drive\'s SMART data and test the memory.', 5],
  ['/Buffer I\/O error|\bI\/O error\b/i', 'read or write failed (I/O error)', '', 3],
];

/* [what, advice, rank] of the most telling kind in a line; ['', '', 0] when none fits. */
function lk_kind(string $line): array {
  foreach (LK_KINDS as [$re, $what, $advice, $rank]) if (preg_match($re, $line) === 1) return [$what, $advice, $rank];
  return ['', '', 0];
}

/* The time a log line carries ("Dec 10 18:17:12" from syslog, "2026-12-10 18:17:12" from an ISO stamp), else the time
 * Lookout read it. Only digits, colons and a month name come from the line. */
function lk_line_time(string $line, int $epoch): string {
  if (preg_match('/^([A-Z][a-z]{2}) +(\d{1,2}) (\d\d:\d\d:\d\d)\b/', $line, $m)) return "$m[1] $m[2] $m[3]";
  if (preg_match('/^(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)/', $line, $m)) return "$m[1] $m[2]";
  // Docker's own log (logrus): time="2026-12-13T04:52:31.917007265-05:00", shown in the server's time like syslog
  if (lk_docker_time($line) !== null) return date('M j H:i:s', lk_docker_time($line));
  return date('M j H:i:s', $epoch);
}

/* The same time as an epoch, to put quoted lines in the order they were logged. Syslog gives no year: the one of $epoch,
 * or the year before when that would put the line more than a day after Lookout read it (a line from Dec 31 read on
 * Jan 1). $epoch itself when the line carries no time. */
function lk_line_epoch(string $line, int $epoch): int {
  if (preg_match('/^([A-Z][a-z]{2}) +(\d{1,2}) (\d\d:\d\d:\d\d)\b/', $line, $m)) {
    $y = (int)date('Y', $epoch);
    $t = strtotime("$m[2] $m[1] $y $m[3]");
    if ($t !== false && $t > $epoch + 86400) $t = strtotime("$m[2] $m[1] " . ($y - 1) . " $m[3]");
    return $t === false ? $epoch : $t;
  }
  if (preg_match('/^(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)/', $line, $m) && ($t = strtotime("$m[1] $m[2]")) !== false) return $t;
  return lk_docker_time($line) ?? $epoch;
}

/* The time of a line of Docker's own log, time="2026-12-13T04:52:31.917007265-05:00" (the zone is in it), or null. */
function lk_docker_time(string $line): ?int {
  if (!preg_match('/^time="(\d{4}-\d\d-\d\d)T(\d\d:\d\d:\d\d)(?:\.\d{1,9})?(Z|[+-]\d\d:\d\d)"/', $line, $m)) return null;
  $t = strtotime("$m[1]T$m[2]$m[3]");
  return $t === false ? null : $t;
}

/* The line without its syslog date and host, which the notification gives once. */
function lk_line_body(string $line): string {
  return preg_replace('/^[A-Z][a-z]{2} +\d+ [\d:]+ \S+ /', '', $line) ?? $line;
}

/* A rule with "always_notify" (the shipped ones: a drive that went away) notifies at every level but Off, and not when
 * muted: once per drive and drop (lk_flush, drops.json), not by the cooldown. */
function lk_notify_always(array $rule, array $config): bool {
  return ($rule['always_notify'] ?? false) === true && $config['notify'] !== 'off' && !in_array($rule['id'], $config['muted'], true);
}
/* Whether the settings want a notification for this rule at all: not off, not muted, severe enough. */
function lk_notify_wanted(array $rule, array $config): bool {
  if ($config['notify'] === 'off' || in_array($rule['id'], $config['muted'], true)) return false;
  $rank = is_string($rule['severity'] ?? null) ? (LK_RANK[$rule['severity']] ?? 0) : 0;
  return $rank >= LK_RANK[$config['notify']];
}

/* Wanted and outside the cooldown of $key (the rule id, or rule and drive); records the send in $sent. */
function lk_notify_due(array $rule, array $config, array &$sent, int $now, string $key = ''): bool {
  if (!lk_notify_wanted($rule, $config)) return false;
  $k = $key === '' ? $rule['id'] : $key;
  if ($now - ($sent[$k] ?? 0) < $config['notify_cooldown']) return false;
  $sent[$k] = $now;
  return true;
}

/* Text for Unraid's notify. It writes subject and description into an ini file, one key per line, escaping only " and \
 * (webGui/scripts/notify, ini_encode_value), shows them in its own page and mails them. So: no line breaks or control
 * characters (a line break starts a new key), no < or > (a rule's "<poolName>" becomes "‹poolName›"), no "${" (PHP's
 * ini parser expands ${NAME} inside double quotes), and short. No backslash either: it becomes "∖" (U+2216), because
 * notify splits the mail body at the two characters \n (LK_NOTIFY_NL), and most agents send their text through
 * `echo -e`, where \n, \c or \033 in a log line would break or cut the message. Quoted log lines go through here like
 * the rule text. */
function lk_notify_text($s, int $max): string {
  return lk_cut(trim(preg_replace('/ {2,}/', ' ', lk_notify_chars($s, $max * 2)) ?? ''), $max);
}

/* lk_notify_text() without folding spaces or trimming, for a line of the mail body, whose label column and indent are
 * spaces. The same characters are replaced or taken out. */
function lk_notify_chars($s, int $max): string {
  $s = lk_clean(preg_replace('/[\r\n]+/', ' ', is_string($s) ? $s : '') ?? '', $max);
  return lk_cut(str_replace(['<', '>', '${', '\\'], ["\u{2039}", "\u{203A}", '$ {', "\u{2216}"], $s), $max);
}

/* The mail body from its lines: each through lk_notify_chars(), joined with LK_NOTIFY_NL, whole lines up to
 * LK_NOTIFY_MSG bytes. A line cannot hold the separator: lk_notify_chars() has turned every backslash into "∖". */
function lk_notify_body(array $lines): string {
  $out = '';
  foreach ($lines as $l) {
    $l = rtrim(lk_notify_chars($l, LK_QUOTE_BYTES + 20));
    if (strlen($out) + strlen(LK_NOTIFY_NL) + strlen($l) > LK_NOTIFY_MSG) break;
    $out .= ($out === '' ? '' : LK_NOTIFY_NL) . $l;
  }
  return $out;
}

/* $s in lines of at most $width characters (not bytes: PHP's wordwrap() counts bytes and would cut a UTF-8 character in
 * a custom rule's advice), broken at spaces; a word longer than a line goes in pieces. $s is valid UTF-8 (lk_clean). */
function lk_wrap(string $s, int $width): array {
  $len = fn(string $x): int => (int)preg_match_all('/./us', $x);
  $lines = []; $cur = '';
  foreach (preg_split('/ +/', trim($s)) ?: [] as $word) {
    $pieces = preg_match_all('/.{1,' . $width . '}/us', $word, $m) ? $m[0] : [];
    foreach ($pieces as $piece) {
      if ($cur !== '' && $len($cur) + 1 + $len($piece) > $width) { $lines[] = $cur; $cur = $piece; }
      else $cur = $cur === '' ? $piece : "$cur $piece";
    }
  }
  if ($cur !== '') $lines[] = $cur;
  return $lines;
}

/* A quoted log line with every drive serial in it cut to its last 4 characters, as the rest of a mail shows a serial:
 * the serial of the drive the mail is about, both sides of the kernel's "serial number mismatch", and the serial in the
 * device id of Unraid's "online:"/"offline:" lines (MODEL_SERIAL), which names a drive the server may not know any more. */
function lk_mask_serials(string $line, ?array $drive): string {
  $tail = fn(string $x): string => DriveMap::serialTail($x) !== '' ? DriveMap::serialTail($x) : "\u{2026}";
  $serial = (string)($drive['serial'] ?? '');
  if (strlen(preg_replace('/[^A-Za-z0-9]/', '', $serial) ?? '') >= 8) $line = str_ireplace($serial, $tail($serial), $line);
  $line = preg_replace_callback("/(serial number mismatch ')([^']*)(' != ')([^']*)'/", fn($m) => $m[1] . $tail($m[2]) . $m[3] . $tail($m[4]) . "'", $line) ?? $line;
  return preg_replace_callback('/(emhttpd: (?:on|off)line: \S*_)(\S+)/', fn($m) => str_starts_with($m[2], "\u{2026}") ? $m[0] : $m[1] . $tail($m[2]), $line) ?? $line;
}

/* The drive in the mail body, one fact after another: "dev6 (unassigned) · sdc · ST4000DM004-2U9104 · serial …0G2P".
 * The same parts as DriveMap::label() with ['serial' => 'tail'], whose wording the subject and the Drives tab use. */
function lk_drive_line(array $d): string {
  $first = (string)($d['slot'] !== '' ? $d['slot'] : $d['device']);
  if (($d['slot_type'] ?? '') === 'Unassigned') $first .= ' (unassigned)';
  $tail = DriveMap::serialTail((string)$d['serial']);
  $parts = [$first, $d['slot'] !== '' ? (string)$d['device'] : '', (string)$d['model'], $tail !== '' ? "serial $tail" : ''];
  return implode(" \u{00B7} ", array_filter($parts, fn($p) => $p !== ''));
}

/* One notification from the hits of one drive (or of one rule when no drive is named): which drive, what happened,
 * when and how often, the log lines themselves (at most LK_QUOTE_LINES, each LK_QUOTE_BYTES), and what to do.
 * $hits: [[rule, line, source, first epoch, count, last line, last epoch], ...] in the order they were read.
 * $drive: ['name' => as the log wrote it, 'drive' => DriveMap record] or null.
 * $oom: the out-of-memory event the hits belong to (lk_oom_event), or null: its subject, facts and advice replace the
 * rule's. $also: the subjects of the kills merged into this notification. $again: why a kill is sent although its
 * target had a notification within the cooldown (lk_flush).
 * Returns ['subject', 'description', 'message', 'importance', 'link']. The description is one short line (when, and the
 * first sentence of the advice) for Unraid's notification list and the agents; the message is the mail's body, one fact
 * per line, joined with LK_NOTIFY_NL (see there). Every part, and every line of the message, has been through
 * lk_notify_text(). */
function lk_notify_message(array $hits, ?array $drive, ?array $oom = null, array $also = [], string $again = ''): array {
  $rules = []; $count = 0; $first = null; $last = null; $lines = [];
  foreach ($hits as $h) {
    [$r, $line, , $when, $n] = $h;
    $lastLine = $h[5] ?? $line; $lastWhen = $h[6] ?? $when;
    $rules[$r['id']] = $r;
    if (!isset($lines[$line])) $count += $n + (int)($r['_held'] ?? 0);   // a line two rules match counts once
    if ($first === null || $when < $first[0]) $first = [$when, lk_line_time($line, $when)];
    // a burst (rate rule): from its first line, which made no hit of its own
    if (isset($r['_since']) && (int)$r['_since'] < $first[0]) $first = [(int)$r['_since'], date('M j H:i:s', (int)$r['_since'])];
    if ($last === null || $lastWhen >= $last[0]) $last = [$lastWhen, lk_line_time($lastLine, $lastWhen)];
    foreach (array_unique([$line, $lastLine]) as $l) {
      if (isset($lines[$l])) continue;
      $e = $l === $line ? $when : $lastWhen;
      $lines[$l] = [count($lines), lk_kind($l), lk_line_time($l, $e), lk_line_epoch($l, $e)];
    }
  }
  $rules = array_values($rules);
  usort($rules, fn($a, $b) => (LK_RANK[$b['severity'] ?? 'info'] ?? 0) <=> (LK_RANK[$a['severity'] ?? 'info'] ?? 0));
  $rule = $rules[0];
  // the first line, then the most telling of the rest: a kind not quoted yet before another line of a kind already there
  $order = array_keys($lines);
  $quote = array_slice($order, 0, 1);
  $rest = array_slice($order, 1);
  while (count($quote) < LK_QUOTE_LINES && $rest) {
    $shown = array_map(fn($l) => $lines[$l][1][0], $quote);
    usort($rest, fn($a, $b) => [!in_array($lines[$b][1][0], $shown, true), $lines[$b][1][2], -$lines[$b][0]]
                            <=> [!in_array($lines[$a][1][0], $shown, true), $lines[$a][1][2], -$lines[$a][0]]);
    $quote[] = array_shift($rest);
  }
  usort($quote, fn($a, $b) => [$lines[$a][3], $lines[$a][0]] <=> [$lines[$b][3], $lines[$b][0]]);   // in the order they were logged
  $more = count($order) - count($quote);
  // the kinds of event, most telling first
  $kinds = [];
  foreach ($lines as [, $k]) if ($k[0] !== '') $kinds[$k[0]] = $k;
  uasort($kinds, fn($a, $b) => $b[2] <=> $a[2]);
  $top = $kinds ? reset($kinds) : null;
  $what = $top ? implode('; ', array_slice(array_keys($kinds), 0, 2)) : (is_string($rule['name'] ?? null) ? $rule['name'] : 'finding');

  $name = '';
  if ($drive !== null && preg_match('#^[A-Za-z0-9_.:+/-]{1,64}$#', (string)$drive['name'])) $name = (string)$drive['name'];
  $label = $drive !== null ? DriveMap::label($drive['drive'], ['serial' => 'tail']) : '';
  // no drive the server knows: the port the kernel named, with the model from its "model number mismatch" line
  $port = '';
  if ($label === '') foreach (array_keys($lines) as $l) if (preg_match('/emhttpd: offline: (\S*)_(\S+) \(/', $l, $pm)) {
    $port = (string)(lk_drops()[lk_drop_key($pm[2])]['label'] ?? '');
    if ($port === '') $port = trim(str_replace('_', ' ', $pm[1])) . ' (serial ' . DriveMap::serialTail($pm[2]) . ')';
    break;
  }
  if ($label === '' && $port === '') foreach (array_keys($lines) as $l) {
    if (preg_match("/\\bkernel: (ata\\d+)\\.\\d+: model number mismatch '([ -&(-~]{1,60})'/", $l, $pm)) { $port = "$pm[1] (" . trim($pm[2]) . ')'; break; }
    if ($port === '' && preg_match('/\bkernel: (ata\d+)[.:]/', $l, $pm)) $port = $pm[1];
  }
  $subject = 'Lookout: ' . ($top ? $top[0] : (is_string($rule['name'] ?? null) ? $rule['name'] : 'finding'));
  if ($label !== '') $subject .= " on $label";
  elseif ($port !== '') $subject .= " on $port";

  $ruleName = fn($r) => is_string($r['name'] ?? null) ? $r['name'] : (string)$r['id'];
  $when = $first[1] . ($count > 1 && $first[1] !== $last[1] ? " to $last[1]" : '') . ' (' . $count . ($count === 1 ? ' line)' : ' lines)');
  $advice = $top && $top[1] !== '' ? $top[1] : (is_string($rule['recommendation'] ?? null) ? $rule['recommendation'] : '');
  $report = $oom !== null ? lk_oom_report($oom) : null;
  if ($report !== null) {
    $subject = 'Lookout: ' . $report['subject'];
    if ($report['advice'] !== '') $advice = $report['advice'];
  }
  // the advice of a kill names the container and where its limit is set: more words than a disk event's
  $adviceText = lk_notify_text($advice, LK_NOTIFY_DESC * ($report !== null ? 4 : 2));

  // the mail body, [label or indent, text]: a label column of 8, the log lines and the advice indented under their
  // heading. Only the text goes through lk_notify_text(), which would fold the padding.
  $body = [];
  if ($drive !== null && $label !== '') {
    $body[] = ['Drive:  ', lk_drive_line($drive['drive'])];
    if ($name !== '' && !in_array($name, [$drive['drive']['device'], $drive['drive']['slot']], true)) $body[] = ['In log: ', lk_mask_serials($name, $drive['drive'])];   // a drive id holds the serial
  }
  if ($label === '' && $port !== '') $body[] = ['Port:   ', $port];
  if ($report !== null) foreach ($report['lines'] as $b) $body[] = $b;
  else $body[] = ['What:   ', $what];
  // a kill sent within the cooldown of its target (lk_flush): why this one is sent
  if ($again !== '') $body[] = ['Again:  ', $again];
  // a merged notification (past LK_NOTIFY_MAX): each kill in it by its own subject
  foreach ($also as $a) $body[] = ['Also:   ', $a];
  $body[] = [count($rules) > 1 ? 'Rules:  ' : 'Rule:   ', implode(', ', array_map($ruleName, $rules))];
  $body[] = ['When:   ', $when];
  $body[] = ['', ''];
  $body[] = ['Log:', ''];
  foreach ($quote as $l) $body[] = ['  ', lk_notify_text($lines[$l][2] . ' ' . lk_mask_serials(lk_line_body($l), $drive['drive'] ?? null), LK_QUOTE_BYTES)];
  if ($more > 0) $body[] = ['  ', "+$more more on Settings, Lookout"];
  if ($adviceText !== '') {
    $body[] = ['', ''];
    $body[] = ['What to do:', ''];
    foreach (lk_wrap($adviceText, LK_NOTIFY_WRAP - 2) as $w) $body[] = ['  ', $w];
  }
  $message = lk_notify_body(array_map(fn($b) => $b[0] . lk_notify_text($b[1], LK_QUOTE_BYTES), $body));

  // the one line: when, and the first sentence of the advice
  $firstAdvice = preg_match('/^.*?[.!?](?=\s|$)/u', $adviceText, $am) ? $am[0] : $adviceText;
  $description = "$when." . ($firstAdvice !== '' ? " $firstAdvice" : '');

  $link = '/Settings/Lookout';
  if ($name !== '' && $drive !== null && preg_match('/^[a-z0-9]{1,32}$/', (string)$drive['drive']['device'])) $link .= '?drive=' . $drive['drive']['device'];
  return [
    'subject' => lk_notify_text($subject, LK_NOTIFY_SUBJECT),
    'description' => lk_notify_text($description, LK_NOTIFY_DESC),
    'message' => $message,
    'importance' => array_filter($rules, fn($r) => ($r['severity'] ?? '') === 'critical') ? 'alert' : 'warning',
    'link' => $link,
  ];
}

/* Sends one message from lk_notify_message(), or a rule alone. As an argument list, no shell. */
function lk_notify(array $msgOrRule): bool {
  $m = isset($msgOrRule['subject'], $msgOrRule['description']) ? $msgOrRule : [
    'subject' => lk_notify_text('Lookout: ' . (is_string($msgOrRule['name'] ?? null) ? $msgOrRule['name'] : 'finding'), LK_NOTIFY_SUBJECT),
    'description' => lk_notify_text($msgOrRule['recommendation'] ?? '', LK_NOTIFY_DESC),
    'importance' => ($msgOrRule['severity'] ?? '') === 'critical' ? 'alert' : 'warning', 'link' => '/Settings/Lookout', 'message' => ''];
  $body = lk_notify_body(explode(LK_NOTIFY_NL, is_string($m['message'] ?? null) ? $m['message'] : ''));
  $bin = getenv('LK_NOTIFY') ?: '/usr/local/emhttp/webGui/scripts/notify';
  // Unraid's notify names its file "<event>-<epoch second>" and drops a second notification of the same event in the
  // same second without a word (scripts/notify: `if (file_exists($archive)) break;`), mail included: wait for the next
  // second. $last is taken after notify returned, so it is not earlier than the second notify used.
  static $last = 0;
  if (time() <= $last) time_sleep_until($last + 1);
  $p = @proc_open([$bin, '-e', 'Lookout', '-s', lk_notify_text($m['subject'], LK_NOTIFY_SUBJECT), '-d', lk_notify_text($m['description'], LK_NOTIFY_DESC),
                   '-i', $m['importance'] === 'alert' ? 'alert' : 'warning', '-l', lk_notify_text($m['link'], 200),
                   ...($body !== '' ? ['-m', $body] : [])],
                  [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
  $ok = is_resource($p) && proc_close($p) === 0;
  $last = time();
  return $ok;
}

/* The hits of rules that got a new finding, grouped by the drive their line names (the first drive it names), else by
 * out-of-memory kill (the lines of one kill), else by rule: [['drive' => scan hit|null, 'hits' => [...],
 * ('oom' => event)], ...]. */
function lk_notify_groups(array $hits, array $newRules): array {
  $groups = [];
  foreach ($hits as $h) {
    if (!isset($newRules[$h[0]['id']])) continue;
    $oom = isset($h[7]) ? lk_oom_event((string)$h[7]) : null;
    if ($oom !== null) {
      $g = 'oom:' . $oom['id'];
      if (!isset($groups[$g])) $groups[$g] = ['drive' => null, 'hits' => [], 'oom' => $oom];
      $groups[$g]['hits'][] = $h;
      continue;
    }
    $d = lk_drive_scan((string)$h[1])[0] ?? null;
    // a drive the server no longer knows (it went away) is still one port: its lines come in one mail, not one per rule
    $port = $d === null && preg_match('/\bkernel: (ata\d+)[.:]/', (string)$h[1], $pm) ? "port:$pm[1]" : '';
    // and Unraid's "offline:" line of such a drive is one drive, by the serial in it
    if ($d === null && preg_match('/emhttpd: offline: \S*_(\S+) \(/', (string)$h[1], $pm)) $port = 'serial:' . lk_drop_key($pm[1]);
    $g = $d !== null ? 'drive:' . $d['drive']['key'] : ($port !== '' ? $port : 'rule:' . $h[0]['id']);
    if (!isset($groups[$g])) $groups[$g] = ['drive' => $d, 'hits' => []];
    $groups[$g]['hits'][] = $h;
  }
  return $groups;
}

/* ---- out-of-memory kills ----
 * The kernel writes one kill in three lines (mm/oom_kill.c): "<task> invoked oom-killer: ..., order=N", then
 * "oom-kill:constraint=...,task_memcg=<cgroup>,task=<name>,pid=N" and "Out of memory: Killed process N (<name>) ...
 * anon-rss:NkB" ("Memory cgroup out of memory:" when a cgroup's own limit was hit). The daemon feeds every line a rule
 * with "context": "oom" matches to lk_oom_feed(), which puts the lines of one kill together into an event and, when the
 * cgroup is known, looks up right then what it was: a container by its id (name, image, memory limit), a VM, or the
 * server itself. Right then, because a container that is recreated later gets a new id and the old one names nothing.
 * The notification and the finding are written from the event (lk_oom_report). */
const LK_OOM_GAP = 60;            // seconds: a line of a kill this long after the last one starts a new kill
const LK_OOM_KEEP = 200;           // kills kept in memory, the newest
const LK_OOM_WAIT = 5;            // seconds the daemon holds a kill's lines for the rest of them before it notifies
const LK_DOCKER_TIMEOUT = 5;      // seconds a docker inspect may take; the daemon reads no log meanwhile
/* A stall: the daemon's loop, which pauses one second between rounds, did not come round for this long. Nothing of the
 * daemon's own takes that long (notifications, docker and the drive map are timed and left out), so the server could
 * not run it: on a server out of memory every program waits for its own code to be read back in. Two minutes: the time
 * after which the kernel itself reports a task as hung (kernel.hung_task_timeout_secs, default 120). Measured on the
 * monotonic clock, so a server that sleeps (S3) does not count. */
const LK_STALL_SECONDS = 120;
const LK_STALL_NEAR = 600;        // a stall that ended this long before a kill was read is "before the kill"
const LK_SYSLOG_TIMES = 5000;     // syslog line times kept, to count the lines inside a stall

function lk_stall_seconds(): int {
  $e = getenv('LK_STALL_SECONDS');
  return $e !== false && ctype_digit($e) && (int)$e > 0 ? (int)$e : LK_STALL_SECONDS;
}

/* Seconds the daemon spent in its own slow work (notifications, docker, the drive map) since the last call with no
 * argument, which returns them and starts again at 0. */
function lk_busy(?float $add = null): float {
  static $sum = 0.0;
  if ($add !== null) { $sum += $add; return $sum; }
  $s = $sum; $sum = 0.0;
  return $s;
}

/* The stalls of this daemon, [[from epoch, to epoch, seconds], ...], the newest last, at most 10. With $add: records one. */
function lk_stalls(?array $add = null): array {
  static $list = [];
  if ($add === []) $list = [];   // [] empties the list (tests)
  elseif ($add !== null) $list = array_slice(array_merge($list, [$add]), -10);
  return $list;
}

/* The time of every syslog line the daemon reads, at most LK_SYSLOG_TIMES, to count what was logged inside a stall. */
function lk_syslog_times(?string $line = null, int $now = 0): array {
  static $t = [];
  if ($line !== null) { $t[] = lk_line_epoch($line, $now); if (count($t) > LK_SYSLOG_TIMES + 500) $t = array_slice($t, -LK_SYSLOG_TIMES); }
  return $t;
}

/* The stall that ended at most LK_STALL_NEAR seconds before $now, with the syslog lines logged inside it (from < time <
 * $before, the time of the kill's first line), or null. 'lines' is null when the line times kept do not reach back. */
function lk_stall_before(int $now, int $before): ?array {
  $near = null;
  foreach (lk_stalls() as $s) if ($s[1] >= $now - LK_STALL_NEAR && $s[1] <= $now + 1) $near = $s;
  // read after the stall is not enough: the kill must have been logged during it or within LK_STALL_NEAR after it (a
  // kill read late from an old log is not "before the kill"); 60 s of slack for a clock that the syslog stamps differently
  if ($near === null || $before < $near[0] - 60 || $before > $near[1] + LK_STALL_NEAR) return null;
  $times = lk_syslog_times();
  $lines = null;
  if ($times && min($times) <= $near[0]) { $lines = 0; foreach ($times as $e) if ($e > $near[0] && $e < $before) $lines++; }
  return ['from' => $near[0], 'to' => $near[1], 'seconds' => $near[2], 'lines' => $lines];
}

/* What one kernel line of a kill says, as facts; [] for a line that is not one of them. Task names are what a program
 * set for itself, so they are cleaned like any log text. */
function lk_oom_parse(string $line): array {
  $task = fn(string $s): string => lk_clean(trim($s), 64);
  if (preg_match('/\bkernel: (?:\[[ \d.]+\] )?(.{1,64}?) invoked oom-killer: gfp_mask=\S+, order=(-?\d+)/', $line, $m)) {
    return ['invoker' => $task($m[1]), 'order' => (int)$m[2]];
  }
  if (preg_match('/\boom-kill:(constraint=CONSTRAINT_\w+,.*)$/', $line, $m)) {
    $f = ['global' => false];
    // key=value pairs between commas; the task name comes last and may itself hold a comma
    $rest = $m[1];
    if (preg_match('/,task=(.*),pid=(\d+),uid=(\d+)\s*$/', $rest, $t)) { $f['task'] = $task($t[1]); $f['pid'] = (int)$t[2]; $rest = substr($rest, 0, -strlen($t[0])); }
    foreach (explode(',', $rest) as $kv) {
      if ($kv === 'global_oom') { $f['global'] = true; continue; }
      [$k, $v] = array_pad(explode('=', $kv, 2), 2, '');
      if ($k === 'constraint') $f['constraint'] = lk_clean($v, 40);
      elseif ($k === 'oom_memcg') $f['oom_memcg'] = lk_clean($v, 300);
      elseif ($k === 'task_memcg') $f['memcg'] = lk_clean($v, 300);
    }
    return $f;
  }
  if (preg_match('/\b(Memory cgroup out of memory|Out of memory(?: \([^)]{1,40}\))?): Killed process (\d+) \((.{0,64}?)\) total-vm:(\d+)kB, anon-rss:(\d+)kB, file-rss:(\d+)kB, shmem-rss:(\d+)kB/', $line, $m)) {
    return ['killed_pid' => (int)$m[2], 'task' => $task($m[3]), 'memcg_kill' => $m[1] === 'Memory cgroup out of memory',
            'total_vm_kb' => (int)$m[4], 'anon_kb' => (int)$m[5], 'file_kb' => (int)$m[6], 'shmem_kb' => (int)$m[7]];
  }
  if (preg_match('/\boom_reaper: reaped process (\d+) /', $line, $m)) return ['reaped' => (int)$m[1]];
  return [];
}

/* The kills of this daemon by id, or with $set the whole list to keep. */
function lk_oom_events(?array $set = null): array {
  static $events = [];
  if ($set !== null) $events = array_slice($set, -LK_OOM_KEEP, null, true);
  return $events;
}
function lk_oom_event(string $id): ?array { return lk_oom_events()[$id] ?? null; }

/* One line of a kill, read at $now: the id of the kill it belongs to, or '' when the line is none of the kill's lines.
 * A line belongs to the newest kill unless it starts a new one ("invoked oom-killer" when the newest has its own
 * already, a "Killed process" of another pid), or came LK_OOM_GAP seconds after that kill's last line. The first line
 * of a kill also notes the memory of the server and a stall of the daemon just before; the cgroup line looks up what
 * was killed. */
function lk_oom_feed(string $line, int $now): string {
  $f = lk_oom_parse($line);
  if (!$f) return '';
  $events = lk_oom_events();
  $id = array_key_last($events);
  $at = lk_line_epoch($line, $now);
  $ev = $id !== null ? $events[$id] : null;
  if ($ev === null || abs($at - $ev['last']) > LK_OOM_GAP
      || (isset($f['invoker']) && (isset($ev['invoker']) || isset($ev['killed_pid'])))
      || (isset($f['constraint']) && (isset($ev['constraint']) || isset($ev['killed_pid'])))
      || (isset($f['killed_pid'], $ev['killed_pid']) && $f['killed_pid'] !== $ev['killed_pid'])
      || (isset($f['killed_pid'], $ev['pid']) && !isset($ev['killed_pid']) && $f['killed_pid'] !== $ev['pid'])
      || (isset($f['pid'], $ev['killed_pid']) && $f['pid'] !== $ev['killed_pid'])) {
    $id = substr(md5("$line:$now:" . mt_rand()), 0, 12);
    $ev = ['id' => $id, 'first' => $at, 'read' => $now, 'last' => $at] + lk_meminfo() + ['stall' => lk_stall_before($now, $at)];
  }
  $ev['last'] = $at;
  foreach ($f as $k => $v) if (!isset($ev[$k]) || $k === 'task') $ev[$k] = $v;
  if (isset($f['memcg']) && !isset($ev['where'])) $ev['where'] = lk_oom_where($f['memcg'], (string)($f['task'] ?? ''), $now, ($f['constraint'] ?? '') === 'CONSTRAINT_MEMCG');
  unset($events[$id]);
  $events[$id] = $ev;
  lk_oom_events($events);
  return $id;
}

/* A kill whose "Killed process" line is not read yet, and was first read less than LK_OOM_WAIT seconds ago. */
function lk_oom_waiting(string $id, int $now): bool {
  $ev = lk_oom_event($id);
  return $ev !== null && !isset($ev['killed_pid']) && $now - (int)$ev['read'] < LK_OOM_WAIT;
}

/* RAM and swap of the server, in kB, from /proc/meminfo; 'meminfo' false when it cannot be read. */
function lk_meminfo(): array {
  $m = [];
  preg_match_all('/^(MemTotal|SwapTotal):\s+(\d+) kB/m', (string)@file_get_contents(lk_path('/proc/meminfo')), $mm, PREG_SET_ORDER);
  foreach ($mm as $x) $m[$x[1]] = (int)$x[2];
  return ['ram_kb' => $m['MemTotal'] ?? 0, 'swap_kb' => $m['SwapTotal'] ?? 0, 'meminfo' => isset($m['MemTotal'])];
}

/* What a cgroup path is: ['kind' => docker|vm|lxc|host|cgroup, 'name', 'cgroup', ...]. A docker container is looked up
 * by its id right now: name, image, memory limit (HostConfig.Memory, bytes, 0 = none) and how it is managed (an Unraid
 * template, or the compose project and service). */
function lk_oom_where(string $memcg, string $task, int $now, bool $fresh = false): array {
  $w = ['kind' => 'cgroup', 'name' => '', 'cgroup' => $memcg, 'root' => $memcg];
  if (preg_match('#^(/(?:docker/|system\.slice/docker-)([0-9a-f]{12,64})(?:\.scope)?)(?:/|$)#', $memcg, $m)) {
    // 'root': the container's own cgroup, whose limit is HostConfig.Memory (the victim can be in a cgroup below it)
    $w = array_merge(['kind' => 'docker', 'name' => '', 'cgroup' => $memcg, 'root' => $m[1], 'id' => $m[2], 'checked' => $now], lk_docker_container($m[2], $fresh));
  } elseif (preg_match('#^/machine(?:\.slice)?/(?:machine-)?qemu-\d+-(.+?)(?:\.libvirt-qemu|\.scope)?(?:/.*)?$#', $memcg, $m)) {
    // libvirt escapes characters of the VM's name in the cgroup's name: "\x20" is a space, "\x2d" a dash
    $name = preg_replace_callback('/\\\\x([0-9a-fA-F]{2})/', fn($x) => chr(hexdec($x[1])), $m[1]) ?? $m[1];
    $w = ['kind' => 'vm', 'name' => lk_clean($name, 100), 'cgroup' => $memcg];
  } elseif (preg_match('#^/lxc(?:\.payload\.|/)([^/]{1,100})#', $memcg, $m)) {
    $w = ['kind' => 'lxc', 'name' => lk_clean($m[1], 100), 'cgroup' => $memcg];
  } elseif ($memcg === '/' || $memcg === '') {
    $w['kind'] = strncmp($task, 'qemu-system', 11) === 0 ? 'vm' : 'host';
  }
  return $w;
}

/* docker inspect of one container: ['name', 'image', 'limit' bytes, 'compose' project, 'service', 'template' bool], or
 * ['error' => why] when docker is not there, does not answer in LK_DOCKER_TIMEOUT seconds, or has no such container. */
function lk_docker_container(string $id, bool $fresh = false): array {
  // asked once a minute at most per id: a log read at the first start can hold many kills of the same container.
  // $fresh (a kill by a memory limit): asked again, as 'docker update' can change the limit without a new id.
  // 'checked' is when docker was asked, which the mail shows with the limit.
  static $seen = [];
  foreach ($seen as $k => [$t]) if (time() - $t > 60) unset($seen[$k]);
  if (isset($seen[$id]) && !$fresh) return $seen[$id][1];
  $seen[$id] = [time(), ['checked' => time()] + lk_docker_lookup($id)];
  return $seen[$id][1];
}
function lk_docker_lookup(string $id): array {
  $bin = getenv('LK_DOCKER') ?: '/usr/bin/docker';
  if (!is_executable($bin)) return ['error' => 'docker is not installed or not running'];
  $out = lk_exec_timed([$bin, 'inspect', '--type', 'container', $id], LK_DOCKER_TIMEOUT);
  $all = $out !== null ? json_decode($out, true) : null;
  $c = is_array($all) ? ($all[0] ?? null) : null;
  if (!is_array($c)) return ['error' => $out === null ? 'docker had no container with this id any more, or did not answer' : 'docker gave no record'];
  $labels = is_array($c['Config']['Labels'] ?? null) ? $c['Config']['Labels'] : [];
  $str = fn($v, int $max) => is_string($v) ? lk_clean($v, $max) : '';
  return [
    'name' => $str(ltrim((string)($c['Name'] ?? ''), '/'), 100), 'image' => $str($c['Config']['Image'] ?? '', 200),
    'limit' => max(0, (int)($c['HostConfig']['Memory'] ?? 0)),
    'compose' => $str($labels['com.docker.compose.project'] ?? '', 100), 'service' => $str($labels['com.docker.compose.service'] ?? '', 100),
    'template' => ($labels['net.unraid.docker.managed'] ?? '') === 'dockerman',
  ];
}

/* Runs a program (an argument list, no shell) for at most $timeout seconds: its output when it ended with status 0, else
 * null. A program still running after that is killed. Its time counts as the daemon's own (lk_busy). */
function lk_exec_timed(array $argv, int $timeout, int $max = 2000000): ?string {
  $t0 = hrtime(true);
  $p = @proc_open($argv, [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
  if (!is_resource($p)) return null;
  stream_set_blocking($pipes[1], false);
  $out = ''; $end = microtime(true) + $timeout; $eof = false;
  while (!$eof && strlen($out) <= $max && ($left = $end - microtime(true)) > 0) {
    $r = [$pipes[1]]; $w = null; $e = null;
    if (@stream_select($r, $w, $e, 0, (int)min(200000, $left * 1000000)) === false) break;
    $c = fread($pipes[1], 65536);
    if ($c !== false && $c !== '') $out .= $c;
    $eof = feof($pipes[1]);
  }
  fclose($pipes[1]);
  // the end of its output is not the end of the program: wait for it within the same deadline (proc_close would wait
  // for ever), and read its status here, because proc_close() returns -1 once proc_get_status() has seen the exit
  $rc = null;
  while ($eof) {
    $st = proc_get_status($p);
    if (!$st['running']) { $rc = $st['exitcode']; break; }
    if (microtime(true) >= $end) break;
    usleep(20000);
  }
  if ($rc === null) proc_terminate($p, 9);
  proc_close($p);
  lk_busy((hrtime(true) - $t0) / 1e9);
  return $eof && $rc === 0 && strlen($out) <= $max ? $out : null;
}

/* What a kill was done to, for the notification cooldown: a container or VM by name, else the cgroup, else the task. */
function lk_oom_target(array $ev): string {
  $w = $ev['where'] ?? [];
  if (($w['name'] ?? '') !== '') return ($w['kind'] ?? '') . ':' . $w['name'];
  if (($w['cgroup'] ?? '') !== '' && $w['cgroup'] !== '/') return 'cgroup:' . (($w['kind'] ?? '') === 'docker' ? ($w['id'] ?? '') : $w['cgroup']);
  return 'task:' . ($ev['task'] ?? '');
}

/* The target of a kill in words, for a sentence: "container plex", "VM Windows 11", "the server itself (python3)". */
function lk_oom_who(array $ev): string {
  $w = $ev['where'] ?? []; $name = (string)($w['name'] ?? ''); $task = (string)($ev['task'] ?? '');
  switch ((string)($w['kind'] ?? '')) {
    case 'docker': return 'container ' . ($name !== '' ? $name : substr((string)($w['id'] ?? ''), 0, 12));
    case 'vm': return $name !== '' ? "VM $name" : 'a VM';
    case 'lxc': return "LXC container $name";
    case 'cgroup': return 'cgroup ' . (string)($w['cgroup'] ?? '');
    default: return $task !== '' ? $task : 'the same process';
  }
}

/* Seconds in words: "6 h", "90 min". */
function lk_duration(int $s): string { return $s % 3600 === 0 ? intdiv($s, 3600) . ' h' : (int)round($s / 60) . ' min'; }

/* A line of the kernel's task dump (mm/oom_kill.c dump_tasks, "Tasks state (memory values in pages):"), which the kernel
 * prints between "invoked oom-killer" and the oom-kill line: for a kill by a memory limit, the tasks of that cgroup
 * only. The LK_OOM_TASKS largest by anon memory are kept with their kill, with the sum of all of them, so the
 * notification can name the others that filled the limit. Kernel 6.x has the columns rss_anon rss_file rss_shmem,
 * older kernels only rss; the header says which. Values are pages of 4 KiB (x86_64). */
const LK_OOM_TASKS = 6;
function lk_oom_dump(string $line, int $now): void {
  if (strpos($line, 'kernel: [') === false) return;
  $events = lk_oom_events();
  $id = array_key_last($events);
  if ($id === null) return;
  $ev = $events[$id];
  // the dump comes before the kill's own lines: a kill that has them, or one too long ago, gets no more rows
  if (isset($ev['pid']) || isset($ev['killed_pid']) || abs(lk_line_epoch($line, $now) - $ev['last']) > LK_OOM_GAP) return;
  if (preg_match('/\bkernel: \[  pid  \]\s+uid\s+tgid\s+total_vm\s+rss\s+(\S+)/', $line, $m)) { $ev['dump_cols'] = $m[1] === 'rss_anon' ? 'anon' : 'rss'; }
  else {
    $anon = ($ev['dump_cols'] ?? 'anon') === 'anon';
    $re = $anon ? '/\bkernel: \[\s*(\d+)\]\s+\d+\s+\d+\s+\d+\s+\d+\s+(\d+)\s+\d+\s+\d+\s+\d+\s+\d+\s+-?\d+ (.{1,64})$/'
                : '/\bkernel: \[\s*(\d+)\]\s+\d+\s+\d+\s+\d+\s+(\d+)\s+\d+\s+\d+\s+-?\d+ (.{1,64})$/';
    if (!preg_match($re, $line, $m)) return;
    $kb = (int)$m[2] * 4;
    $ev['tasks_n'] = ($ev['tasks_n'] ?? 0) + 1;
    $ev['tasks_kb'] = ($ev['tasks_kb'] ?? 0) + $kb;
    $t = $ev['tasks'] ?? [];
    $t[] = ['pid' => (int)$m[1], 'name' => lk_clean(trim($m[3]), 64), 'kb' => $kb];
    usort($t, fn($a, $b) => $b['kb'] <=> $a['kb']);
    $ev['tasks'] = array_slice($t, 0, LK_OOM_TASKS);
    $ev['tasks_col'] = $anon ? 'anon-rss' : 'rss';
  }
  $events[$id] = $ev;
  lk_oom_events($events);
}

/* $s as one word for a command the user may paste, or null. Names from the logs are chosen by whoever runs the program
 * (a process sets its own name, inside a container too): `$(...)`, backticks, `;` or a quote would run when pasted. Only
 * letters, digits, '.', '_' and '-' pass, at most 64 characters (a task name is at most 15), not starting with '-'. */
function lk_cmd_word(string $s): ?string {
  return preg_match('/^[A-Za-z0-9._][A-Za-z0-9._-]{0,63}$/D', $s) === 1 ? $s : null;
}

/* $kb in GiB with one decimal ("22.3 GiB"); the kernel's kB are KiB. */
function lk_gib(int $kb): string { return sprintf('%.1f GiB', $kb / 1048576); }

/* The notification and the finding of a kill: ['subject' (without "Lookout: "), 'lines' => [[label, text], ...] for the
 * mail body, 'advice', 'summary' (the lines as sentences, for the Findings tab), 'facts' (kept with the finding)]. */
function lk_oom_report(array $ev): array {
  $w = $ev['where'] ?? ['kind' => '', 'name' => '', 'cgroup' => ''];
  $kind = (string)($w['kind'] ?? ''); $name = (string)($w['name'] ?? '');
  $task = (string)($ev['task'] ?? '');
  $pid = (int)($ev['killed_pid'] ?? $ev['pid'] ?? 0);
  $proc = $task !== '' ? $task . ($pid ? " (pid $pid)" : '') : 'a process';
  $memcgOom = ($ev['constraint'] ?? '') === 'CONSTRAINT_MEMCG' || !empty($ev['memcg_kill']);
  // the kernel prints global_oom for every kill outside a memory cgroup, also for CONSTRAINT_CPUSET and
  // CONSTRAINT_MEMORY_POLICY, where only the memory nodes the process may use ran out: the constraint decides
  $global = !$memcgOom && (isset($ev['constraint']) ? $ev['constraint'] === 'CONSTRAINT_NONE' : !empty($ev['global']) || !isset($ev['oom_memcg']));
  $forced = ($ev['order'] ?? null) === -1;
  // a memory-cgroup kill: the limit that fired is on oom_memcg, which may be a parent of the victim's cgroup
  $limitCg = (string)($ev['oom_memcg'] ?? '');
  $ownLimit = !$memcgOom || $limitCg === '' || $limitCg === (string)($w['root'] ?? $w['cgroup'] ?? '');
  $limit = (int)($w['limit'] ?? 0);
  $ramKb = (int)($ev['ram_kb'] ?? 0);
  $short = isset($w['id']) ? substr((string)$w['id'], 0, 12) : '';
  switch ($kind) {
    case 'docker': $who = $name !== '' ? "container $name" : "container $short"; break;
    case 'vm': $who = $name !== '' ? "VM $name" : 'a VM'; break;
    case 'lxc': $who = "LXC container $name"; break;
    case 'host': $who = 'the server itself'; break;
    case 'cgroup': $who = 'cgroup ' . $w['cgroup']; break;
    default: $who = '';
  }
  $victim = $task !== '' ? "$task killed" : 'a process killed';
  if ($memcgOom && !$ownLimit) {
    $what = "The memory limit of cgroup $limitCg was reached; the kernel killed $proc" . ($who !== '' ? " in $who" : '') . '. The rest of the server was not short of memory.';
    $subject = "cgroup $limitCg hit its memory limit, $victim" . ($who !== '' ? " in $who" : '');
  } elseif ($memcgOom) {
    $what = ($who !== '' ? ucfirst($who) : 'A cgroup') . " hit its own memory limit; the kernel killed $proc. The rest of the server was not short of memory.";
    $subject = ($who !== '' ? $who : 'a cgroup') . ' hit its memory limit' . ($limit ? ' of ' . lk_gib(intdiv($limit, 1024)) : '') . ", $victim";
  } elseif ($forced) {
    // SysRq f starts the killer whether memory is short or not (mm/oom_kill.c: order -1, "sysrq")
    $what = "An out-of-memory kill was forced by hand (SysRq f: Alt+SysRq+F on a keyboard, or 'f' written to /proc/sysrq-trigger); the kernel killed $proc"
      . ($who !== '' && $kind !== 'host' ? " in $who" : '') . ', the largest user of memory. A forced kill alone does not show that memory ran out.';
    $subject = "out-of-memory kill forced by hand, $victim" . ($kind === 'host' ? ' (not in a container)' : ($who !== '' ? " in $who" : ''));
  } elseif ($global) {
    $what = "The whole server ran out of memory; the kernel killed $proc" . ($who !== '' && $kind !== 'host' ? " in $who" : '') . '.';
    $subject = "server out of memory, $victim" . ($kind === 'host' ? ' (not in a container)' : ($who !== '' ? " in $who" : ''));
  } else {
    $c = (string)($ev['constraint'] ?? 'unknown');
    $what = "Memory ran out inside a limit of the kind $c (a cpuset or memory policy, not the whole server); the kernel killed $proc" . ($who !== '' ? " in $who" : '') . '.';
    $subject = "out of memory ($c), $victim" . ($who !== '' ? " in $who" : '');
  }
  $lines = [['What:   ', $what]];
  if ($kind === 'docker') {
    if ($name !== '') {
      $lines[] = ['In:     ', "container $name, image " . (($w['image'] ?? '') !== '' ? $w['image'] : 'unknown') . ", id $short"];
      $at = date('H:i:s', (int)($w['checked'] ?? time()));
      $lines[] = ['Limit:  ', ($limit ? lk_gib(intdiv($limit, 1024)) . ($memcgOom && $ownLimit ? ', all of it in use' : '') : "none: $name may use all of the server's memory") . " (checked at $at)"];
    } else $lines[] = ['In:     ', "container $short (" . ($w['error'] ?? 'not found') . ', so its name is not known)'];
  } elseif ($kind === 'vm') {
    $lines[] = ['In:     ', ($name !== '' ? "VM $name" : 'a VM') . ' (its QEMU process)'];
  } elseif ($kind === 'host') {
    $lines[] = ['In:     ', 'the server itself, not a container or VM (cgroup /): Unraid, a plugin, or a program started from a terminal'];
  } elseif ($kind !== '') {
    $lines[] = ['In:     ', ucfirst($who)];
  }
  if (isset($ev['anon_kb'])) {
    $used = ($task !== '' ? $task : 'it') . ' used ' . lk_gib((int)$ev['anon_kb']) . ' (anon-rss)';
    if ((int)($ev['shmem_kb'] ?? 0) >= 1048576) $used .= ' and ' . lk_gib((int)$ev['shmem_kb']) . ' of shared memory (shmem-rss: tmpfs such as /dev/shm or /tmp)';
    if ($memcgOom && $ownLimit && $limit) $used .= ' of its ' . lk_gib(intdiv($limit, 1024)) . ' limit' . (!empty($ev['meminfo']) ? '; the server has ' . lk_gib($ramKb) . ' RAM' : '');
    elseif (!empty($ev['meminfo'])) $used .= ' of ' . lk_gib($ramKb) . ' RAM; ' . ((int)($ev['swap_kb'] ?? 0) > 0 ? lk_gib((int)$ev['swap_kb']) . ' swap' : 'no swap');
    $lines[] = ['Memory: ', $used];
  }
  $stall = is_array($ev['stall'] ?? null) ? $ev['stall'] : null;
  if ($stall !== null) {
    $min = max(1, (int)round($stall['seconds'] / 60));
    $lines[] = ['Before: ', "the server was likely unresponsive for about $min minute" . ($min === 1 ? '' : 's') . ' before the kill: Lookout, which checks the logs every second, could not run from '
      . date('H:i', (int)$stall['from']) . ' to ' . date('H:i', (int)$stall['to']) . ($stall['lines'] !== null ? '; syslog has ' . $stall['lines'] . ' line' . ($stall['lines'] === 1 ? '' : 's') . ' in that time' : '')];
  }

  // the others in the cgroup whose limit fired, from the kernel's task dump (lk_oom_dump): who held the rest of it
  $others = [];
  if ($memcgOom && !empty($ev['tasks'])) {
    $col = (string)($ev['tasks_col'] ?? 'rss');
    $victimKb = 0;
    foreach ($ev['tasks'] as $t) if ($pid && $t['pid'] === $pid) $victimKb = $t['kb'];
    $others = array_values(array_filter($ev['tasks'], fn($t) => !($pid && $t['pid'] === $pid)));
    $big = array_slice(array_filter($others, fn($t) => $t['kb'] >= 102400), 0, 3);   // 100 MiB and more, the 3 largest
    if ($big) {
      $sum = $victimKb ? '; all others together ' . lk_gib((int)$ev['tasks_kb'] - $victimKb) : '';
      // the dump lists the tasks of the cgroup whose limit fired: a parent's limit covers more than this container
      $in = $ownLimit ? ($who !== '' ? $who : 'that cgroup') : "cgroup $limitCg";
      $lines[] = ['Others: ', "in $in at the kill, from the kernel's list of its tasks ($col): "
        . implode(', ', array_map(fn($t) => "{$t['name']} (pid {$t['pid']}) " . lk_gib($t['kb']), $big)) . $sum];
    }
  }

  // what to do, for this kind of kill
  $advice = [];
  // ex. value of a limit: half as much again as the killed process used, rounded up to whole GiB, so that the limit
  // does not kill it at the size it had (a quarter of the RAM, at most 6g, when that is more); not when that is past
  // half of the RAM: a process that large on this server is more likely a runaway than its normal size
  $quarter = max(1, min(6, intdiv($ramKb, 4 * 1048576)));
  $anonKb = (int)($ev['anon_kb'] ?? 0);
  $needG = $anonKb > 0 ? (int)ceil($anonKb * 1.5 / 1048576) : 0;
  $fits = $needG > 0 && (empty($ev['meminfo']) || $needG * 1048576 <= intdiv($ramKb, 2));
  $exG = $fits ? max($quarter, $needG) : $quarter;
  $taskW = $task !== '' ? $task : 'the process';
  $ram = !empty($ev['meminfo']) ? 'the ' . lk_gib($ramKb) . ' of RAM' : "the server's RAM";   // /proc/meminfo unread: no number
  $exWhy = $fits && $needG >= $quarter ? 'half as much again as the ' . lk_gib($anonKb) . " $taskW used when it was killed, rounded up"
    : ($fits ? 'a quarter of the RAM, at most 6g, more than half as much again as the ' . lk_gib($anonKb) . " $taskW used when it was killed"
    : ($needG > 0 ? "a quarter of the RAM, at most 6g: $taskW used " . lk_gib($anonKb) . " when it was killed, too large a share of $ram to be its normal size, so the limit is meant to stop it well before that"
    : 'a quarter of the RAM, at most 6g'));
  // a forced kill picks the largest user whether memory was short or not: say who can start one before any advice
  if ($forced) $advice[] = "A forced kill is started by a person (Alt+SysRq+F) or a program writing 'f' to /proc/sysrq-trigger. If nobody meant to, look for the script or plugin that does it; if the server was stuck and someone forced it, the advice below is for that.";
  if ($kind === 'docker' && $name !== '') {
    $how = fn(string $g) => ($w['compose'] ?? '') !== ''
      ? "in its compose file (project {$w['compose']}, service " . (($w['service'] ?? '') !== '' ? $w['service'] : $name) . "): mem_limit: $g, then take the stack down and up"
      : (!empty($w['template']) ? "Docker tab, click its icon, Edit, switch Basic View to Advanced View (top right), add --memory=$g to Extra Parameters, Apply"
                                : "with the docker run option --memory=$g");
    $where = $how("{$exG}g");
    if ($memcgOom && !$ownLimit) $advice[] = "The limit that was reached is on cgroup $limitCg, not $name's own: look at what set it (a parent cgroup of Docker, a plugin or a script) and at what else runs in it.";
    elseif ($memcgOom) {
      // a larger value as the example: half as much again, rounded up to whole GiB, only while it stays under half of the RAM
      $nowG = $limit / 1073741824; $upG = (int)ceil($nowG * 1.5);
      $up = $limit && (empty($ev['meminfo']) || $upG * 1048576 <= intdiv($ramKb, 2)) ? $how("{$upG}g") . " (ex. {$upG}g, half as much again as the " . lk_gib(intdiv($limit, 1024)) . ' it has now)'
          : 'with a value above the ' . ($limit ? lk_gib(intdiv($limit, 1024)) . ' it has now' : 'present one') . ', where you set it before';
      // the dump shows the same program more than once with a large share: several at once filled the limit
      // (each with at least a quarter of the limit)
      $twins = $task !== '' && $limit ? count(array_filter($others, fn($t) => $t['name'] === $task && $t['kb'] * 4 >= intdiv($limit, 1024))) : 0;
      if ($twins) $advice[] = ($twins + 1) . " $task processes ran at once and together filled the limit. If that many at once is normal, raise the limit; if not, set how many may run at once in the app's own settings.";
      $advice[] = "$name used all of its limit. If that is its normal size, raise the limit: $up. If it grows until it hits any limit, it leaks: look at its own log from when it started to grow.";
    } elseif (!$global && !$forced) {
      $advice[] = "Only the memory that $name may use by its cpuset or memory policy ran out (" . ($ev['constraint'] ?? 'unknown') . "), not the whole server: look for --cpuset-mems in its Extra Parameters or its compose file, and remove it or allow more memory nodes.";
    } elseif ($limit === 0) {
      $advice[] = "Set a memory limit on $name: $where. ex. {$exG}g: $exWhy; keep it above its normal peak ('docker stats' over a day shows it) and well below $ram.";
      $advice[] = "Why: with a limit, only $name is killed when it runs away and the rest keeps running; without one, Linux first takes memory from everything else, and the server can stall for minutes before anything is killed.";
    } elseif ($global && !$forced) $advice[] = "The server ran out although $name has a limit: give the containers without one a limit too ('docker stats --no-stream' shows what each uses), and check that the limits, the VMs and Unraid together fit in $ram.";
  } elseif ($kind === 'docker' && $memcgOom && $ownLimit) {
    // its own limit fired and it was removed within seconds: a short job (docker run --rm by a script or plugin), not a
    // long-running container without a limit, so "set a limit" would be wrong: it had one and needed more
    $had = isset($ev['anon_kb']) ? ' (about ' . lk_gib((int)$ev['anon_kb']) . ', what it used when it was killed)' : '';
    $advice[] = "The container had a memory limit of its own and used all of it$had. It was gone before Lookout could look it up, so it ran only briefly: a job that a script, a plugin or a 'docker run --rm' command starts. If the job needs that memory, give it a larger --memory where it is started; if it grows until it hits any limit, it leaks.";
  } elseif ($kind === 'docker') {
    $advice[] = "The container was gone before Lookout could look it up. 'docker stats' shows what the containers use now; set a memory limit on the one that grows (Docker tab, Edit, Advanced View, Extra Parameters: --memory={$exG}g).";
  } elseif ($kind === 'vm') {
    $advice[] = 'Lower the memory of ' . ($name !== '' ? "VM $name" : 'the VM') . ' (VMs tab, click its icon, Edit, Memory) or of what else runs, so that the VMs, the containers and Unraid together fit in ' . $ram . '.';
  } elseif ($kind === 'host') {
    if (preg_match('/unraid-api/i', $task) === 1 || $task === 'node') $advice[] = "unraid-api (the API of Unraid Connect) is the Node.js program of a stock server: restart it with 'unraid-api restart', and update the Unraid Connect plugin.";
    else {
      $word = lk_cmd_word($task);
      $advice[] = 'A program of the server itself was killed, not a container or VM. This command shows what still runs under that name: ps aux | grep -F -- '
        . ($word !== null ? "'$word'." : "'NAME' (put the program's name in place of NAME: the name in the log has characters that are not safe in a command).")
        . ' If it belongs to a plugin, restart or update that plugin, or tell its author.';
    }
  } elseif ($memcgOom && !$ownLimit) {
    $advice[] = "The limit that was reached is on cgroup $limitCg: look at what set it and at what runs in it.";
  } elseif (!$memcgOom) {
    $advice[] = "'docker stats' and 'top' show what uses the memory now. Set a memory limit on containers that grow (Docker tab, Edit, Advanced View, Extra Parameters: --memory={$exG}g).";
  }
  if (preg_match('/plex/i', "$task $name " . ($w['image'] ?? '')) === 1) $advice[] = 'For Plex: set its transcoder temporary directory to a path on a disk, not /tmp or /dev/shm, which are in RAM and count as its memory.';

  $facts = ['kind' => $kind, 'name' => $name, 'task' => $task, 'pid' => $pid, 'constraint' => (string)($ev['constraint'] ?? ''), 'global' => $global,
            'limit' => $limit, 'image' => (string)($w['image'] ?? ''), 'id' => $short, 'anon_kb' => (int)($ev['anon_kb'] ?? 0), 'ram_kb' => $ramKb,
            'swap_kb' => (int)($ev['swap_kb'] ?? 0), 'manual' => $forced, 'limit_cgroup' => $limitCg, 'stall' => $stall,
            'others' => array_slice($others, 0, 3), 'example_g' => $exG];
  return [
    'subject' => $subject, 'lines' => $lines, 'advice' => implode(' ', $advice),
    'summary' => implode(' ', array_map(fn($l) => trim($l[0]) === 'What:' ? $l[1] : trim($l[0]) . ' ' . rtrim($l[1], '.') . '.', $lines)),
    'facts' => $facts,
  ];
}

/* ---- drives that went away: drops.json on the flash drive ----
 * One entry per drive that went away, keyed by a hash of its serial ("d:…"), or "p:ataN" when the server no longer knew
 * the drive and no line names its serial: ['label' => as Lookout named it (serial tail only), 'port' => its ataN,
 * 'at' => when the drop was notified, 'boot' => that boot's id, 'gone' => missing from the server's drives since,
 * 'back' => on the server again since]. A drive is back when it is on the server after it was missing, or after a reboot; its next drop line is a new
 * drop and notifies again. A "p:" entry cannot be looked up, so its port notifies again after "Notify again after".
 * It is on the flash drive so that a rescan, a restart, a reinstall or a reboot that reads the same lines again does not
 * notify again; it is written only when a drive goes away, goes missing or comes back. */
function lk_boot_id(): string { return trim((string)@file_get_contents(lk_path('/proc/sys/kernel/random/boot_id'))); }
function lk_drop_key(string $serial): string { return 'd:' . substr(md5(strtoupper(trim($serial))), 0, 16); }
function lk_drops(?array $set = null): array {
  static $drops = null, $seen = '';
  if ($set !== null) {
    uasort($set, fn($a, $b) => ($b['at'] ?? 0) <=> ($a['at'] ?? 0));
    $set = array_slice($set, 0, LK_MAX_DROPS, true);
    if ($set === $drops) return $drops;
    // kept in memory also when the flash drive cannot be written, so this daemon still notifies each drop once
    if (!lk_write_atomic(lk_flash('drops.json'), json_encode($set))) lk_log('cannot write drops.json on the flash drive: a drive that went away may be notified again after a restart');
    clearstatcache(true, lk_flash('drops.json'));
    $drops = $set; $seen = @filemtime(lk_flash('drops.json')) . ':' . @filesize(lk_flash('drops.json'));
    return $drops;
  }
  clearstatcache(true, lk_flash('drops.json'));
  $stamp = @filemtime(lk_flash('drops.json')) . ':' . @filesize(lk_flash('drops.json'));
  if ($drops === null || $stamp !== $seen) { $drops = array_filter(lk_read_json(lk_flash('drops.json')) ?? [], 'is_array'); $seen = $stamp; }
  return $drops;
}
/* The drops.json key of one notification group: the drive's serial, else a serial in Unraid's "offline:" line, else the
 * drive that went away from the same port in the last $within seconds (the server forgot it, the kernel still logs its
 * port), else the port. */
function lk_drop_group_key(array $grp, array $drops, int $within): string {
  $serial = (string)($grp['drive']['drive']['serial'] ?? '');
  if ($serial !== '') return lk_drop_key($serial);
  foreach ($grp['hits'] as $h) if (preg_match('/emhttpd: offline: \S*_(\S+) \(/', (string)$h[1], $m)) return lk_drop_key($m[1]);
  foreach ($grp['hits'] as $h) if (preg_match('/\bkernel: (ata\d+)[.:]/', (string)$h[1], $m)) {
    $best = ''; $at = time() - $within;
    foreach ($drops as $k => $e) if ($k[0] === 'd' && ($e['port'] ?? '') === $m[1] && (int)($e['at'] ?? 0) > $at) { $best = $k; $at = (int)$e['at']; }
    return $best !== '' ? $best : "p:$m[1]";
  }
  return 'g:' . substr(md5((string)$grp['hits'][0][0]['id']), 0, 16);
}
/* Marks the drives of drops.json that went missing from the server's drives, and those on it again after that or after a
 * reboot. The daemon calls it every 30 seconds. Building the drive map runs lsblk, btrfs and zpool, so it is asked only
 * while a drop is open, and only in the 2 minutes after the start or after the kernel's list of block devices changed
 * (a drive that goes or comes changes it; the map itself can be a minute old). */
function lk_drops_back(): void {
  static $list = null, $until = 0;
  $drops = lk_drops();
  $open = array_filter($drops, fn($e, $k) => $k[0] === 'd' && isset($e['at']) && empty($e['back']), ARRAY_FILTER_USE_BOTH);
  if (!$open) return;
  $now = implode(' ', @scandir((getenv('DRIVEMAP_ROOT') ?: '') . '/sys/block') ?: []);
  if ($now !== $list) { $list = $now; $until = time() + 120; }
  elseif (time() > $until) return;
  $map = lk_drive_map();
  if ($map === null) return;
  $here = [];
  foreach ($map->drives() as $d) if ((string)($d['serial'] ?? '') !== '') $here[lk_drop_key((string)$d['serial'])] = true;
  $boot = lk_boot_id();
  foreach ($open as $k => $e) {
    if (!isset($here[$k])) $drops[$k]['gone'] = true;
    elseif (!empty($e['gone']) || ($boot !== '' && ($e['boot'] ?? '') !== $boot)) $drops[$k]['back'] = true;
  }
  lk_drops($drops);
}

function lk_flush(array $hits, array $config, bool $notify = true): void {
  // the name of a drive that goes away, kept before the merge so that Unraid's "offline:" line, which may come in the
  // same batch after the kernel has dropped the drive, is still named (lk_drives)
  $drops = lk_drops(); $before = $drops;
  foreach ($hits as $h) {
    if (($h[0]['always_notify'] ?? false) !== true) continue;
    $port = preg_match('/\bkernel: (ata\d+)[.:]/', (string)$h[1], $pm) ? $pm[1] : '';
    // the first drive named, as lk_notify_groups groups the line (a "SCSI h:c:t:l" later in it can name another)
    foreach (array_slice(lk_drive_scan((string)$h[1]), 0, 1) as $d) {
      if ((string)$d['drive']['serial'] === '') continue;
      $k = lk_drop_key((string)$d['drive']['serial']);
      if (($drops[$k]['label'] ?? '') === '') $drops[$k]['label'] = DriveMap::label($d['drive'], ['serial' => 'tail']);
      if ($port !== '') $drops[$k]['port'] = $port;
    }
  }
  if ($drops !== $before) $drops = lk_drops($drops);
  $new = [];
  lk_with_findings(function ($d) use ($hits, $config, &$new) {
    [$d, $new] = lk_merge_hits($d, $hits, $config['dedup_window'], $config['max_findings']);
    return $d;
  });
  $newRules = [];
  foreach ($new as $r) $newRules[$r['id']] = $r;
  // a drive that went away counts once per drop, also when its lines fold into a finding that is already there
  foreach ($hits as $h) if (($h[0]['always_notify'] ?? false) === true) $newRules[$h[0]['id']] = $h[0];
  // a kill is news per container, also when it folds into a finding (flood past LK_FLOOD_SIGNATURES): the cooldown per
  // killed target below decides
  foreach ($hits as $h) if (isset($h[7]) && lk_oom_event((string)$h[7]) !== null) $newRules[$h[0]['id']] = $h[0];
  if (!$newRules) return;
  $f = lk_run('notified.json');
  $sent = lk_read_json($f) ?? [];
  $send = []; $before = $drops;
  foreach (lk_notify_groups($hits, $newRules) as $g => $grp) {
    // a drive that went away: once per drive and drop. What was already in the logs at the first start of a boot
    // ($notify false) is remembered as handled, so a later line of the same drop does not notify either.
    $always = array_filter($grp['hits'], fn($h) => lk_notify_always($h[0], $config));
    $due = false; $grp['drops'] = [];
    if ($always) {
      $k = lk_drop_group_key($grp, $drops, $config['notify_cooldown']);
      $e = $drops[$k] ?? [];
      if (!isset($e['at']) || !empty($e['back']) || ($k[0] !== 'd' && time() - (int)$e['at'] >= $config['notify_cooldown'])) {
        $drops[$k] = array_merge($e, ['at' => time(), 'boot' => lk_boot_id(), 'gone' => false, 'back' => false]);
        $due = $notify;
        if ($notify) $grp['drops'][$k] = $e;   // what to put back if the notification cannot be sent
      }
      if (!$due) $always = [];   // this drop was notified already: its lines do not ride along in another rule's mail
    }
    // the cooldown is per rule and drive: a second drive with the same error is news
    $wanted = array_filter($grp['hits'], fn($h) => ($h[0]['always_notify'] ?? false) !== true && lk_notify_wanted($h[0], $config));
    if ($notify && $wanted && isset($grp['oom'])) {
      // a kill: per rule and what was killed (a second container killed is news). The same target again within the
      // cooldown is sent when the kill ended a stall of the server (the time before it was the problem), and the
      // second kill of a target within the cooldown is sent once, saying that more go to the Findings tab only: two
      // kills of one container in a night are not one event. One decision per kill: its lines share the key.
      $h = reset($wanted);
      $key = $h[0]['id'] . ':' . md5('oom:' . lk_oom_target($grp['oom']));
      $prev = (int)($sent[$key] ?? 0);
      if (lk_notify_due($h[0], $config, $sent, time(), $key)) $due = true;
      else {
        $who = lk_oom_who($grp['oom']);
        $at = date('H:i', $prev); $span = lk_duration($config['notify_cooldown']);
        if (is_array($grp['oom']['stall'] ?? null)) {
          $due = true; $sent[$key] = time();
          $grp['again'] = "sent although $who had a notification at $at (cooldown $span), because this kill ended a stall of the server";
        } elseif ((int)($sent["$key:again"] ?? 0) < $prev) {   // none sent since this cooldown's notification
          $due = true; $sent["$key:again"] = time();
          $grp['again'] = "the second kill of $who within $span (the first notification was at $at); more kills of it in that time are listed on the Findings tab only";
        }
      }
    } else foreach ($notify ? $wanted : [] as $h) {
      $key = $grp['drive'] !== null ? $h[0]['id'] . ':' . md5($g) : '';
      if (lk_notify_due($h[0], $config, $sent, time(), $key)) $due = true;
    }
    $grp['hits'] = array_values(array_filter($grp['hits'], fn($h) => in_array($h, $always, true) || in_array($h, $wanted, true)));
    if ($due && $grp['hits']) $send[] = $grp;
  }
  // each notification can cost a second (see lk_notify): past LK_NOTIFY_MAX, the rest go out as one, without a drive
  if (count($send) > LK_NOTIFY_MAX) {
    $rest = array_splice($send, LK_NOTIFY_MAX - 1);
    $also = [];
    foreach ($rest as $r) if (isset($r['oom'])) $also[] = lk_oom_report($r['oom'])['subject'];
    $send[] = ['drive' => null, 'hits' => array_merge(...array_column($rest, 'hits')), 'drops' => array_merge(...array_column($rest, 'drops')), 'also' => $also];
  }
  foreach ($send as $grp) {
    if (lk_notify(lk_notify_message($grp['hits'], $grp['drive'], $grp['oom'] ?? null, $grp['also'] ?? [], $grp['again'] ?? ''))) continue;
    // not sent: the drop is not marked notified, so its next line tries again
    foreach ($grp['drops'] as $k => $e) { if ($e) $drops[$k] = $e; else unset($drops[$k]); }
  }
  if ($drops !== $before) lk_drops($drops);
  $changed = (bool)$send;
  if ($changed) lk_write_atomic($f, json_encode($sent));
}

/* The next line without its newline, at most LK_MAX_HELD bytes of it; the rest of a longer line is skipped. null at the end. */
function lk_fgets($fh): ?string {
  $l = fgets($fh, LK_MAX_HELD);
  if ($l === false) return null;
  if (substr($l, -1) === "\n") return substr($l, 0, -1);
  while (($more = fgets($fh, LK_MAX_HELD)) !== false && substr($more, -1) !== "\n");
  return $l;
}

/* One read of the log saved at the last shutdown, once per boot: what went wrong before this start.
 * Findings from it name the source "syslog (previous boot)". */
function lk_read_previous(array $compiled, array $config): int {
  $f = lk_path('/boot/logs/syslog-previous');
  $done = lk_run('previous-read');
  if (!$config['read_previous'] || is_file($done) || !is_file($f)) return 0;
  @touch($done);
  $fh = @fopen($f, 'r');
  if (!$fh) return 0;
  $start = max(0, (int)filesize($f) - LK_MAX_PREVIOUS_BYTES);
  if ($start > 0) { fseek($fh, $start); lk_fgets($fh); }
  $when = (int)filemtime($f); $source = 'syslog (previous boot)'; $hits = []; $n = 0; $min = LK_RANK[$config['severity_filter']];
  while (($line = lk_fgets($fh)) !== null) {
    $line = lk_clean($line);
    if (trim($line) === '') continue;
    // a burst of a rate rule is judged by the lines' own times (lk_rate)
    foreach (lk_line_hits($compiled, $line, 'syslog', $when) as $r) {
      if ((LK_RANK[$r['severity'] ?? 'info'] ?? 0) < $min) continue;
      $k = "{$r['id']}:" . lk_signature($line);
      if (isset($hits[$k])) { $hits[$k][4]++; $hits[$k][5] = $line; }
      else $hits[$k] = [$r, $line, $source, $when, 1, $line, $when];
      $n++;
    }
  }
  fclose($fh);
  if ($hits) lk_with_findings(function ($d) use ($hits, $config) { return lk_merge_hits($d, array_values($hits), $config['dedup_window'], $config['max_findings'])[0]; });
  return $n;
}

/* ---- daemon state ---- */
function lk_daemon_pid(): int {
  $pid = (int)@file_get_contents(lk_pidfile());
  return ($pid > 0 && file_exists("/proc/$pid") && strpos((string)@file_get_contents("/proc/$pid/cmdline"), 'lookout') !== false) ? $pid : 0;
}

function lk_status(): array {
  $s = lk_read_json(lk_state('state.json')) ?? [];
  $s['running'] = lk_daemon_pid() > 0;
  if (!$s['running'] || !isset($s['rules'])) {
    [$ok, $bad] = lk_compile(lk_load_rules());
    $s['rules'] = count($ok); $s['rules_bad'] = $bad;
  }
  return $s;
}
