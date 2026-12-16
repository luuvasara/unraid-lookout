<img src="icon.png" width="96" alt="Lookout">

# Lookout for Unraid

A database of known Unraid log errors, each with what it means and what to do about it, and a small daemon that checks your logs against it.

Lookout especially goes after the obscure ones: errors whose message doesn't point at the real problem, and alarming lines that mean nothing.

When the log says `auth request unexpected status: 504`, nothing in that line mentions the real problem: every php-fpm worker is busy. Lookout lists it under Settings, Lookout with that explanation, what to check, and the setting or file it concerns.

## Messages that mislead

| The log says | What is usually behind it |
|---|---|
| `No space left on device`, with plenty of free space | BTRFS metadata chunks are full, or old Docker subvolumes are holding space |
| `Array has 1 failed device` | Parity is marked invalid; no device may have failed |
| `auth request unexpected status: 504` | Every php-fpm worker is busy, so the WebGUI's login check times out |
| `database is locked` in a container | Its SQLite database is on SMB, which lacks the file locking SQLite needs |
| `fork: Cannot allocate memory` | Can be exhausted inotify watches rather than RAM |
| `failed to register layer` | `docker.img` is damaged, usually after a full cache or an unclean shutdown |
| `failed to prefill DIMM database` | Harmless: the motherboard's tables are incomplete |

## Screenshots

![The Findings tab](docs/screenshots/findings.png)

The Findings tab: each message with what it means and what to do.

![A finding for a 504 error](docs/screenshots/finding-504.png)

`auth request unexpected status: 504` explained, with the log line shown.

![A finding for a failed device message](docs/screenshots/finding-array.png)

"Array has 1 failed device" can just mean parity is marked invalid.

![The Settings tab](docs/screenshots/settings.png)

The Settings tab.

## What it reads

- The system log, the Docker log, the libvirt log and the log of each VM, as they are written.
- At the first start of a boot, what is already in those logs.
- The log saved at the last shutdown, `/boot/logs/syslog-previous`, once per boot, if your server keeps one. Findings from it show the source "syslog (previous boot)".

To say which VM a missing disk or ISO file belongs to, it also reads the VM definitions in `/etc/libvirt/qemu`. When the kernel kills a process for lack of memory, it runs `docker inspect` on the container named in the kill (name, image, memory limit) and reads the RAM and swap size from `/proc/meminfo`.

It reads these logs, VM definitions and those two. It writes only its own files (findings, settings, log, run state and a list of drives that went away; see Files) and Unraid notifications when you turn them on. It never changes a server setting or restarts anything.

## Which drive

A log line often names a drive in a way that doesn't say which one it is: `ata7`, `sdk1`, `nvme2`, `7:0:2:0` or `btrfs devid 2`. A finding then also says which drive that is: its Unraid slot, model and serial. The slot is the one the drive has now, found by its serial, because Unraid renumbers its unassigned devices (devN) when drives come and go. The Drives tab lists every drive with all the names it goes by, and finds the drive a name or a pasted log line means.

## The rules

More than 100 rules in 13 categories, in `/usr/local/share/unraid-lookout/rules.json`. Each one has a pattern, a severity (critical, warning or info), a description, a recommendation and, where it applies, the setting or config file.

Your own rules go in `/boot/config/plugins/unraid-lookout/custom-rules.json`:

```json
{"rules": [{
  "id": "my-ups-lost",
  "category": "power",
  "name": "UPS connection lost",
  "pattern": "apcupsd.*communications with UPS lost",
  "log_sources": ["syslog"],
  "severity": "warning",
  "description": "The server cannot reach the UPS.",
  "recommendation": "Check the USB cable of the UPS."
}]}
```

`severity` is one level per rule. To let it follow the line, make two rules, as the shipped ones do for corrected and uncorrected errors, with `exclude_pattern` to keep them apart.

`pattern` is a case-insensitive regular expression. An optional `exclude_pattern` drops lines that also match it, and an optional `exclude_previous` drops a line when one of the 5 lines before it in the same log matches (the shipped "Drive disabled by the kernel" uses it for the harmless disable at boot of a port multiplier's config device). `"context": "oom"` reads the rule's lines as an out-of-memory kill (see Notifications; the shipped OOM rule has it). `"always_notify": true` makes a rule notify at every Notifications level but Off, once per drive until that drive was back (the shipped drive-drop rules use it, see Notifications). `"rate": {"count": 10, "seconds": 600, "gap": 1800}` makes a rule count only in a burst: a finding once 10 of its lines (from any of its log sources) came within 600 seconds, and every line after that belongs to the same finding until 1800 seconds pass without one (gap is optional, default the seconds). Use it for lines that are normal one at a time and a problem in a pile: the shipped "Web GUI stalled" rule has it, because one php-fpm worker killed is routine and dozens in a few minutes mean the server could not keep up. count is 2 to 1000, seconds 10 to 86400, gap from seconds to 86400. `log_sources` is any of `syslog`, `docker`, `libvirt`; without it the rule applies to all. An id that is already in the shipped rules is skipped. Reload Rules on the Findings tab loads them; `lookout check-rules` in a terminal lists the rules it skips and why: a field of the wrong type, an id other than letters, digits and `. _ : -`, a pattern that does not compile, is longer than 1000 characters or is very slow on long lines. A custom-rules.json over 1 MB is not read.

Log lines are checked, stored and shown without colour codes, other escape sequences and control characters, and at most 8 KB long.

Rules are read only from the package and the flash drive.

## Repeats and floods

The same message inside the dedup window (300 seconds by default) counts on one finding, also when numbers, addresses or ids in the line differ. When one rule produces more than five different messages from one source in that window, the rest fold into the latest finding, marked "(flood)".

## Notifications

Settings, Notifications: off, critical findings (default), or warning and critical findings. A notification says which drive (slot, kernel name, model and the last 4 characters of the serial, as the Drives tab names it), what happened (for example an unreadable sector or a SATA link reset), the first and last time and how many lines, quotes up to 3 of the log lines, and what to do for that kind of event. Its link opens the Drives tab on that drive.

The subject and a one-line description go to Unraid's notification list; the mail has the details below them, one fact per line, in plain text. Example mail body:

```
Subject: Lookout: unreadable sector (medium error) on dev2 (unassigned, sdj, ST4000VN006, serial …4D27)
Description: Dec 10 18:17:11 to Dec 10 18:17:14 (4 lines). The drive could not read a sector.
Importance: alert

Drive:  dev2 (unassigned) · sdj · ST4000VN006 · serial …4D27
In log: ata31.00
What:   unreadable sector (medium error); read or write failed (I/O error)
Rules:  Drive reports an unreadable sector (UNC), I/O error on block device
When:   Dec 10 18:17:11 to Dec 10 18:17:14 (4 lines)

Log:
  Dec 10 18:17:11 kernel: ata31.00: error: { UNC }
  Dec 10 18:17:12 kernel: critical medium error, dev sdj, sector 0 op 0x0:(READ) flags 0x80700 phys_seg 1 prio class 2
  Dec 10 18:17:12 kernel: Buffer I/O error on dev sdj, logical block 0, async page read
  +1 more on Settings, Lookout

What to do:
  The drive could not read a sector. Run a SMART extended test and look at
  Reallocated, Current Pending and Offline Uncorrectable; if they grow, copy
  what matters off the drive and replace it.
```

The details travel as Unraid's notification message (`notify -m`), the field Unraid mails below the description, line by line. Unraid's notification list shows the subject and the description only. Push agents (Settings, Notifications, Notification Agents) send the description by default; to get the details there too, add `$CONTENT` to the agent's message field.

One notification per drive (or per rule, when the line names no drive) within the cooldown, 6 hours by default; another drive with the same error gets its own. At most 5 go out at once, a second apart (Unraid keeps one notification per second and event); when more drives report in the same moment, the rest come together in the fifth. Mute on a finding stops the notifications of that rule; the finding is still listed.

A drive that goes away (the kernel detaches or disables it, or Unraid reports it offline) is a warning, because removing a drive looks the same, but it notifies even at "Critical findings": one notification per drive, whichever of its lines come first, and not again when the same lines are read again (a rescan, a restart, a reinstall or the previous boot's log). Lookout keeps those drives, by a hash of the serial, in `drops.json` on the flash drive. The next drop of that drive notifies again once it was back: missing from the server's drives and then present again, or present after a reboot. A drive the server no longer knows is matched by the serial in Unraid's offline line, or by its port; a port alone notifies again after the cooldown. Quoted lines are cut at 300 bytes and carry no line breaks, control characters, backslashes (shown as ∖) or angle brackets, because Unraid stores a notification one setting per line and splits the mail into lines at the two characters `\n`. They are mailed as they are, so a rule that matches lines with file names (the mover's, for example) mails those names too.

An out-of-memory kill gets one notification per kill that says what happened, in place of the rule's general text (example data):

```
Subject: Lookout: server out of memory, worker killed in container example-app

What:   The whole server ran out of memory; the kernel killed worker (pid 4711) in container example-app.
In:     container example-app, image example/app:1.2, id 0b1c2d3e4f5a
Limit:  none: example-app may use all of the server's memory (checked at 17:05:18)
Memory: worker used 22.3 GiB (anon-rss) of 31.1 GiB RAM; no swap
Before: the server was likely unresponsive for about 24 minutes before the kill: Lookout, which checks the logs every second, could not run from 16:41 to 17:05; syslog has 2 lines in that time
```

- Whole server or the container's own limit: the kernel's `oom-kill:` line says `CONSTRAINT_NONE` when the server ran out, `CONSTRAINT_MEMCG` when a cgroup hit its limit ("the rest of the server was not short of memory"). The limit that fired is the one on `oom_memcg`; when that is a parent cgroup and not the container's own, the mail names that cgroup. `CONSTRAINT_CPUSET` and `CONSTRAINT_MEMORY_POLICY` (only the memory nodes a process may use ran out) are said as such.
- The container is looked up by the id in that line (`docker inspect`: name, image, memory limit, Unraid template or compose project) the moment Lookout reads it, because a container that is recreated later gets a new id. A kill in a VM, an LXC container or on the server itself (cgroup `/`: Unraid, a plugin, a program started from a terminal) says so.
- What to do depends on that: for a container without a limit, where to set one (Docker tab, Edit, Advanced View, Extra Parameters `--memory=6g`, or `mem_limit:` in its compose file) and why; Plex and unraid-api advice only for Plex and unraid-api. The example value is half as much again as what the killed process used, rounded up to a whole G, because a limit at its last size would kill it at its normal peak; a quarter of the RAM (at most 6g) when that is larger, and also when half as much again would be more than half the RAM, since a process that large was running away. The mail says which of these it used.
- Others: when the kernel logs its task list before a container's own limit fired, the mail names the other large processes of that container at the kill (up to 3, 100 MiB or more) and what they used together, and says when two or more copies of the killed program ran at once, since together they filled the limit.
- `order=-1` in the log means the kill was forced by hand with SysRq f (Alt+SysRq+F, or `f` written to `/proc/sysrq-trigger`). The kernel then kills the largest user of memory whether memory ran out or not, so the mail says "forced by hand" instead of "the server ran out".
- Before: the daemon pauses one second between rounds. When a round comes more than 2 minutes late (the time after which the kernel reports a task as hung), not counting Lookout's own notifications and docker calls, the server could not run it; a kill read within 10 minutes after that says so, and `lookout.log` notes every such stall. A quiet syslog alone is not used: on a quiet server, gaps of half an hour between lines are normal.
- A second container killed is notified. The same one again within the cooldown is notified once more, saying it is the second kill; further kills of it in that time are on the Findings tab only. A kill that ends a stall (Before) is always notified, because the stall before it was the problem. When more than five notifications are due at once, the fifth lists each further kill by its subject.

A web GUI that stalls without a kill shows as "Web GUI stalled": 10 or more php-fpm workers killed with SIGKILL, or Docker's containerd timing out ("context deadline exceeded"), within 10 minutes. It is one finding for the whole burst with its first and last time, and its advice starts with the memory checks, because a server short of memory can stall for an hour before the kernel kills anything.
- A command in the advice (`ps aux | grep -F -- 'name'`) holds the process name only when it is one plain word (letters, digits, `. _ -`); a process chooses its own name, so anything else shows `NAME` in its place.

## Files

| Path | What |
|---|---|
| `/boot/config/plugins/unraid-lookout/config.json` | Settings |
| `/boot/config/plugins/unraid-lookout/custom-rules.json` | Your rules |
| `/boot/config/plugins/unraid-lookout/drops.json` | Drives that went away and were notified: a hash of the serial, the name with the serial's last 4 characters, the port, when; the latest 200 |
| `/var/local/emhttp/plugins/unraid-lookout/findings.json` | Findings, in RAM until the next reboot |
| `/var/log/lookout.log` | The daemon's own log |

## Command line

`lookout status`, `findings`, `findings json`, `ack <id>`, `clear`, `reload`, `check-rules`. Start and stop: `/etc/rc.d/rc.lookout start|stop|restart`.

## Install

Plugins, Install Plugin:

```
https://raw.githubusercontent.com/luuvasara/unraid-lookout/main/unraid-lookout.plg
```

Unraid 6.12 or later.

## Build

`./build.sh` on a workstation; `tests/run-tests.sh` runs the tests. The build, the About tab and the install message come from `kit/`, which is part of this repository.

## Licence

GPL-2.0, see [LICENSE](LICENSE). Copyright (C) 2026 Lookout project.
