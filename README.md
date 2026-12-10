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

It only reads logs. It never changes a setting or restarts anything.

## Which drive

A log line often names a drive in a way that doesn't say which one it is: `ata7`, `sdk1`, `nvme2`, `7:0:2:0` or `btrfs devid 2`. A finding then also says which drive that is: its Unraid slot, model and serial. The Drives tab lists every drive with all the names it goes by, and finds the drive a name or a pasted log line means.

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

`pattern` is a case-insensitive regular expression. An optional `exclude_pattern` drops lines that also match it. `log_sources` is any of `syslog`, `docker`, `libvirt`; without it the rule applies to all. An id that is already in the shipped rules is skipped. Reload Rules on the Findings tab loads them; `lookout check-rules` in a terminal lists the rules it skips and why: a field of the wrong type, an id other than letters, digits and `. _ : -`, a pattern that does not compile, is longer than 1000 characters or is very slow on long lines. A custom-rules.json over 1 MB is not read.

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

One notification per drive (or per rule, when the line names no drive) within the cooldown, 6 hours by default; another drive with the same error gets its own. At most 5 go out at once, a second apart (Unraid keeps one notification per second and event); when more drives report in the same moment, the rest come together in the fifth. Mute on a finding stops the notifications of that rule; the finding is still listed. Quoted lines are cut at 300 bytes and carry no line breaks, control characters, backslashes (shown as ∖) or angle brackets, because Unraid stores a notification one setting per line and splits the mail into lines at the two characters `\n`. They are mailed as they are, so a rule that matches lines with file names (the mover's, for example) mails those names too.

## Files

| Path | What |
|---|---|
| `/boot/config/plugins/unraid-lookout/config.json` | Settings |
| `/boot/config/plugins/unraid-lookout/custom-rules.json` | Your rules |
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
