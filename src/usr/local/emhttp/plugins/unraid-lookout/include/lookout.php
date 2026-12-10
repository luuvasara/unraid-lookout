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
  if (@file_put_contents($tmp, $data) === false) return false;
  return @rename($tmp, $f);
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
  $all = array_merge(lk_read_json(lk_shipped_rules())['rules'] ?? [], lk_read_json(lk_flash('custom-rules.json'), LK_MAX_CUSTOM_RULES)['rules'] ?? []);
  foreach (is_array($all) ? $all : [] as $i => $r) {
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
  foreach (['pattern', 'exclude_pattern'] as $k) {
    if ($k === 'pattern' || isset($r[$k])) {
      if (!is_string($r[$k] ?? null) || ($k === 'pattern' && $r[$k] === '') || strlen($r[$k]) > LK_MAX_PATTERN) return ['id' => $id, '_invalid' => "$k must be text of 1 to " . LK_MAX_PATTERN . ' characters'];
    }
  }
  if (isset($r['log_sources']) && (!is_array($r['log_sources']) || array_filter($r['log_sources'], fn($s) => !is_string($s) || !in_array($s, LK_SOURCES, true)))) {
    return ['id' => $id, '_invalid' => 'log_sources must be a list of ' . implode(', ', LK_SOURCES)];
  }
  if (isset($r['severity']) && !(is_string($r['severity']) && isset(LK_RANK[$r['severity']]))) return ['id' => $id, '_invalid' => 'severity must be info, warning or critical'];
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

/* [compiled rules, ids that are refused: invalid, not compiling, or too slow] */
function lk_compile(array $rules): array {
  $ok = []; $bad = [];
  foreach ($rules as $r) {
    if (isset($r['_invalid'])) { $bad[] = $r['id']; continue; }
    $p = lk_regex($r['pattern']);
    $x = ($r['exclude_pattern'] ?? '') !== '' ? lk_regex($r['exclude_pattern']) : null;
    if (@preg_match($p, '') === false || ($x !== null && @preg_match($x, '') === false)) { $bad[] = $r['id']; continue; }
    if (lk_regex_too_slow($p) || ($x !== null && lk_regex_too_slow($x))) { $bad[] = $r['id']; continue; }
    $ok[] = [$r, $p, $x, $r['log_sources'] ?? []];
  }
  return [$ok, $bad];
}

/* A VM's own log counts as the source "libvirt" for rules; the finding still names the VM. A pattern that PCRE gives up
 * on (backtrack or stack limit) three times is not run again by this process: it would cost that on every line. */
function lk_match(array $compiled, string $line, string $source): array {
  static $errors = [];
  $src = strncmp($source, 'vm:', 3) === 0 ? 'libvirt' : $source;
  $hits = [];
  foreach ($compiled as [$r, $p, $x, $sources]) {
    if ($sources && !in_array($src, $sources, true)) continue;
    if (($errors[$p] ?? 0) >= 3 || ($x !== null && ($errors[$x] ?? 0) >= 3)) continue;
    $m = preg_match($p, $line);
    if ($m === false) { if (($errors[$p] = ($errors[$p] ?? 0) + 1) === 3) lk_log("rule {$r['id']} stopped: " . preg_last_error_msg()); continue; }
    if ($m !== 1) continue;
    $e = $x === null ? 0 : preg_match($x, $line);
    if ($e === false) { if (($errors[$x] = ($errors[$x] ?? 0) + 1) === 3) lk_log("rule {$r['id']} stopped: " . preg_last_error_msg()); continue; }
    if ($e !== 1) $hits[] = $r;
  }
  return $hits;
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
  lk_write_atomic(lk_findings_file(), json_encode($d, JSON_PRETTY_PRINT | JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_SLASHES));
  if ($lock) { flock($lock, LOCK_UN); fclose($lock); }
  return $d;
}

/* The drives a log line names, as the kit's drive map knows them: a line that says only ata7, sdk1 or devid 2 gets the
 * slot, model and serial beside it. [['name' => as written, 'label' => 'cache (sdk, model, serial X)'], ...]. Read when a
 * finding is made, so it names the drive that had the name then. Empty when the package has no drive map. */
function lk_drives(string $line): array {
  $out = [];
  foreach (lk_drive_scan($line) as $h) $out[] = ['name' => $h['name'], 'label' => DriveMap::label($h['drive'])];
  return $out;
}

/* The kit's DriveMap::scan() of a line: [['name' => as written, 'drive' => record], ...], or [] without a drive map. */
function lk_drive_scan(string $line): array {
  static $ready = null, $read = 0;
  if ($ready === null) {
    $lib = getenv('LK_DRIVEMAP') ?: __DIR__ . '/../kit/DriveMap.php';
    $ready = is_file($lib) && (require_once $lib) && class_exists('DriveMap');
  }
  if (!$ready) return [];
  $map = DriveMap::shared();
  if (time() - $read > 60) { $map->refresh(); $read = time(); }   // a daemon runs for weeks; drives come and go
  return $map->scan($line);
}

/* $hits: [[rule, line, source, epoch, count, (last line, last epoch)], ...]. The same message inside the dedup window counts on its finding. So
 * does a flood: past LK_FLOOD_SIGNATURES different messages of one rule from one source in the window, they fold into
 * the newest finding of that rule. Returns [data, the rules that got a new finding]. */
function lk_merge_hits(array $d, array $hits, int $window, int $max): array {
  $new = [];
  // what goes into findings.json is plain text whatever the rule or the line held: the page, the shell and the
  // notification all read it from there
  $text = fn($v, string $default, int $max) => is_string($v) ? lk_clean($v, $max) : $default;
  foreach ($hits as [$r, $line, $source, $when, $count]) {
    $source = lk_clean((string)$source, 120);
    $line = lk_clean((string)$line);
    $key = md5("{$r['id']}:$source:" . lk_signature($line));
    $iso = gmdate('c', $when);
    $sameRule = []; $same = null;
    foreach ($d['findings'] as $i => $f) {
      if (($f['rule_id'] ?? '') !== $r['id'] || ($f['log_source'] ?? '') !== $source) continue;
      if ($when - (int)strtotime($f['last_seen'] ?? '1970-01-01') >= $window) continue;
      $sameRule[] = $i;
      if (($f['dedup_key'] ?? '') === $key) $same = $i;
    }
    $target = $same ?? (count($sameRule) >= LK_FLOOD_SIGNATURES ? end($sameRule) : null);
    if ($target !== null) {
      $d['findings'][$target]['repeat_count'] = ($d['findings'][$target]['repeat_count'] ?? 1) + $count;
      $d['findings'][$target]['last_seen'] = $iso;
      if ($same === null) $d['findings'][$target]['flood'] = true;
      continue;
    }
    $d['findings'][] = [
      'id' => substr(md5("{$r['id']}:$line:$when:" . mt_rand()), 0, 12),
      'timestamp' => $iso, 'last_seen' => $iso, 'rule_id' => $r['id'],
      'category' => $text($r['category'] ?? null, 'unknown', 40),
      'severity' => is_string($r['severity'] ?? null) && isset(LK_RANK[$r['severity']]) ? $r['severity'] : 'info',
      'name' => $text($r['name'] ?? null, 'Unknown', 120), 'description' => $text($r['description'] ?? null, '', 2000),
      'recommendation' => $text($r['recommendation'] ?? null, '', 2000),
      'setting_path' => $text($r['setting_path'] ?? null, '', 200), 'config_file' => $text($r['config_file'] ?? null, '', 200),
      'log_source' => $source, 'log_line' => lk_cut($line, LK_MAX_LINE), 'repeat_count' => $count,
      'acknowledged' => false, 'dedup_key' => $key, 'drives' => lk_drives($line),
    ];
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
  return $epoch;
}

/* The line without its syslog date and host, which the notification gives once. */
function lk_line_body(string $line): string {
  return preg_replace('/^[A-Z][a-z]{2} +\d+ [\d:]+ \S+ /', '', $line) ?? $line;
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
 * Returns ['subject', 'description', 'message', 'importance', 'link']. The description is one short line (when, and the
 * first sentence of the advice) for Unraid's notification list and the agents; the message is the mail's body, one fact
 * per line, joined with LK_NOTIFY_NL (see there). Every part, and every line of the message, has been through
 * lk_notify_text(). */
function lk_notify_message(array $hits, ?array $drive): array {
  $rules = []; $count = 0; $first = null; $last = null; $lines = [];
  foreach ($hits as $h) {
    [$r, $line, , $when, $n] = $h;
    $lastLine = $h[5] ?? $line; $lastWhen = $h[6] ?? $when;
    $rules[$r['id']] = $r;
    if (!isset($lines[$line])) $count += $n;   // a line two rules match counts once
    if ($first === null || $when < $first[0]) $first = [$when, lk_line_time($line, $when)];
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
  $subject = 'Lookout: ' . ($top ? $top[0] : (is_string($rule['name'] ?? null) ? $rule['name'] : 'finding'));
  if ($label !== '') $subject .= " on $label";

  $ruleName = fn($r) => is_string($r['name'] ?? null) ? $r['name'] : (string)$r['id'];
  $when = $first[1] . ($count > 1 && $first[1] !== $last[1] ? " to $last[1]" : '') . ' (' . $count . ($count === 1 ? ' line)' : ' lines)');
  $advice = $top && $top[1] !== '' ? $top[1] : (is_string($rule['recommendation'] ?? null) ? $rule['recommendation'] : '');
  $adviceText = lk_notify_text($advice, LK_NOTIFY_DESC * 2);

  // the mail body, [label or indent, text]: a label column of 8, the log lines and the advice indented under their
  // heading. Only the text goes through lk_notify_text(), which would fold the padding.
  $body = [];
  if ($drive !== null && $label !== '') {
    $body[] = ['Drive:  ', lk_drive_line($drive['drive'])];
    if ($name !== '' && !in_array($name, [$drive['drive']['device'], $drive['drive']['slot']], true)) $body[] = ['In log: ', $name];
  }
  $body[] = ['What:   ', $what];
  $body[] = [count($rules) > 1 ? 'Rules:  ' : 'Rule:   ', implode(', ', array_map($ruleName, $rules))];
  $body[] = ['When:   ', $when];
  $body[] = ['', ''];
  $body[] = ['Log:', ''];
  foreach ($quote as $l) $body[] = ['  ', lk_notify_text($lines[$l][2] . ' ' . lk_line_body($l), LK_QUOTE_BYTES)];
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
 * rule: [['drive' => scan hit|null, 'hits' => [...]], ...]. */
function lk_notify_groups(array $hits, array $newRules): array {
  $groups = [];
  foreach ($hits as $h) {
    if (!isset($newRules[$h[0]['id']])) continue;
    $d = lk_drive_scan((string)$h[1])[0] ?? null;
    $g = $d !== null ? 'drive:' . $d['drive']['key'] : 'rule:' . $h[0]['id'];
    if (!isset($groups[$g])) $groups[$g] = ['drive' => $d, 'hits' => []];
    $groups[$g]['hits'][] = $h;
  }
  return $groups;
}

function lk_flush(array $hits, array $config, bool $notify = true): void {
  $new = [];
  lk_with_findings(function ($d) use ($hits, $config, &$new) {
    [$d, $new] = lk_merge_hits($d, $hits, $config['dedup_window'], $config['max_findings']);
    return $d;
  });
  if (!$new || !$notify) return;
  $newRules = [];
  foreach ($new as $r) $newRules[$r['id']] = $r;
  $f = lk_run('notified.json');
  $sent = lk_read_json($f) ?? [];
  $send = [];
  foreach (lk_notify_groups($hits, $newRules) as $g => $grp) {
    // the cooldown is per rule and drive: a second drive with the same error is news
    $grp['hits'] = array_values(array_filter($grp['hits'], fn($h) => lk_notify_wanted($h[0], $config)));
    $due = false;
    foreach ($grp['hits'] as $h) {
      $key = $grp['drive'] !== null ? $h[0]['id'] . ':' . md5($g) : '';
      if (lk_notify_due($h[0], $config, $sent, time(), $key)) $due = true;
    }
    if ($due) $send[] = $grp;
  }
  // each notification can cost a second (see lk_notify): past LK_NOTIFY_MAX, the rest go out as one, without a drive
  if (count($send) > LK_NOTIFY_MAX) {
    $rest = array_splice($send, LK_NOTIFY_MAX - 1);
    $send[] = ['drive' => null, 'hits' => array_merge(...array_column($rest, 'hits'))];
  }
  foreach ($send as $grp) lk_notify(lk_notify_message($grp['hits'], $grp['drive']));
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
    foreach (lk_match($compiled, $line, 'syslog') as $r) {
      if ((LK_RANK[$r['severity'] ?? 'info'] ?? 0) < $min) continue;
      $k = "{$r['id']}:" . lk_signature($line);
      if (isset($hits[$k])) $hits[$k][4]++;
      else $hits[$k] = [$r, $line, $source, $when, 1];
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
