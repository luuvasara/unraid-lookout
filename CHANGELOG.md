# Changelog

Copied by the build from the <CHANGES> block of unraid-lookout.plg; edit the .plg, not this file.

## 2026.12.21f
- "server reached max_children setting": the explanation is corrected. The limit is not fixed: it is pm.max_children in /etc/php-fpm.d/www.conf. The line means all web GUI workers existed and one more was wanted; requests over the limit wait in a queue and are not dropped. The usual cause is a burst of page requests, ex. a few hard refreshes (Ctrl+F5) of the Dashboard in a row, because every request, static files included, costs a login check in PHP.
- A single such line is now info (was a warning). New finding "Web GUI workers keep running out": three such lines within 10 minutes are a warning, because php-fpm logs one line per episode and episodes this close mean something holds the workers.
- The finding names the two settings and their files: pm.max_children in /etc/php-fpm.d/www.conf and http2_max_concurrent_streams in /etc/nginx/nginx.conf. Both files are in RAM, so a change is gone after a reboot.
- "auth request unexpected status: 504": the advice no longer says to close browser tabs (open tabs alone do not fill the workers), and no longer points to Settings, Management Access, which has no such setting.
- Findings of these two kinds stored by an older version are shown with the corrected text and level; the stored file is not changed.
- Findings on a narrow screen (a phone): the rows no longer lie over each other.
- A hand-edited custom-rules.json whose "rules" is not a list no longer stops the daemon or the findings page; it counts as no custom rules.

## 2026.12.18a
- Author shown as luuvasara.

## 2026.12.16b
- New finding "Web GUI stalled": 10 or more php-fpm workers killed with SIGKILL, or Docker's containerd timing out ("context deadline exceeded"), within 10 minutes. One finding for the whole burst, from its first line to its last, critical, with advice that starts with the memory checks (free -m, /proc/pressure/memory, docker stats), because a server short of memory can stall for an hour before anything is killed. One such line alone is not a finding.
- Custom rules: new field rate, ex. {"count": 10, "seconds": 600, "gap": 1800}, for lines that only matter in a pile.
- Out-of-memory kill: the example memory limit is now half as much again as what the killed process used, rounded up to a whole G (a quarter of the RAM, at most 6g, when that is larger), and the mail says how it got the number. Before, a 3.3 GiB process on a 16 GB server got 3g, a limit it would hit at its normal size.
- Out-of-memory kill in a container's own limit: when the kernel logged its task list, the mail names the other large processes of that container and what they used together, and says when several copies of the killed program ran at once.
- The same container killed a second time within the cooldown now sends one more notification that says so; further kills in that time are on the Findings tab. A kill that ends a stall of the server is always sent.
- Lines of Docker's own log now show the time they were logged instead of the time Lookout read them.
## 2026.12.16a
- A container that hit its own memory limit and was removed before Lookout could look it up (a short job, such as one a script starts with docker run --rm --memory) no longer gets the advice to set a memory limit: the mail says it had a limit of its own, used all of it (about how much), and that the job needs a larger --memory where it is started, or leaks.
## 2026.12.13a
- An out-of-memory kill now gets a notification that says what happened, instead of "Container killed by OOM" with advice for Plex and unraid-api. Example subject: "Lookout: server out of memory, worker killed in container example-app". The mail says whether the whole server ran out of memory or the container hit its own limit, names the container with its image and its memory limit (or "none"), how much the killed process used of the RAM, and whether there is swap.
- The container is looked up (docker inspect) when Lookout reads the kill, so the mail still names it after the container was recreated with a new id. A kill in a VM, an LXC container or on the server itself (Unraid, a plugin, a program from a terminal) says so.
- What to do fits the kill: for a container without a limit, where to set one, ex. "Docker tab, click its icon, Edit, switch Basic View to Advanced View (top right), add --memory=6g to Extra Parameters, Apply", or mem_limit in its compose file, with the reason. The Plex advice only for Plex, the unraid-api advice only for unraid-api.
- A kill forced by hand with SysRq f (Alt+SysRq+F, or f written to /proc/sysrq-trigger; order=-1 in the log) says so, instead of "the server ran out of memory", which a forced kill alone does not show. A limit on a parent cgroup is named as that cgroup's, and a cpuset or memory-policy kill is not called "the whole server".
- A command in the advice holds the process name only when it is one plain word; a process chooses its own name, so a name such as $(id) shows NAME in its place.
- The same program killed in a second container is notified too (container ids no longer make two kills look alike), and advice to raise a limit gives a larger value than the present one.
- When the server hung before the kill, the mail says for how long: "the server was likely unresponsive for about 24 minutes before the kill: Lookout, which checks the logs every second, could not run from 16:41 to 17:05". Lookout counts a round that comes more than 2 minutes late, not counting its own notifications and docker calls; every such stall is also noted in /var/log/lookout.log. A quiet syslog alone does not count: on a quiet server, half an hour without a line is normal.
- One notification per kill; a second container killed is notified, the same container again within the cooldown is not. The Findings tab shows the same explanation and advice.
- Custom rules: new field context ("oom").
## 2026.12.12b
- Drives tab: an NVMe drive that reports its EUI-64 both in sysfs and as its WWN now has that EUI as its id. A finding stored with the id the drive had before (model and serial, or its kernel name when it had no id of its own) still finds the drive and shows its current name.
- Drives tab: two drives that report the same id (clones, some USB bridges) each get a key of their own (their kernel name), also when a third drive's serial is one of those names, so Find marks the drive it found instead of both.
- Drives tab: a drive in two btrfs file systems answers to both, and the members of a ZFS or btrfs pool listed by a /dev/disk/by-id path are found.
- A model or serial with a byte that is not UTF-8 is shown instead of an empty cell on the Drives and About tabs.
- The installer now shows a short description of the package.
## 2026.12.11d
- A drive that goes away now sends a notification also at the default Notifications setting, "Critical findings": one per drive, for example "Lookout: drive went away (the kernel detached it) on disk3 (...)". On the Findings tab it stays a warning, since removing a drive looks the same. The same lines read again (after a restart, a reinstall or a reboot) send nothing new; the next drop of that drive sends one again once the drive was back. Mute the rule on the Findings tab, or set Notifications to Off, to stop it.
- Several drives that go away at once send one notification each.
- Lookout keeps the drives it notified about in drops.json on the flash drive: a hash of the serial, the name with the serial's last 4 characters, the port and when.
- Unraid's "offline:" line of a drive the server no longer knows names that drive as Lookout knew it, instead of a row without a drive, and comes with that drive's notification instead of a second one.
- Custom rules: new field always_notify (true or false).
## 2026.12.11c
- A drive that goes away is now a finding (warning). Before, a drive that fell off the server, or was pulled out, left nothing on the Findings tab. New rules for the kernel's "model number mismatch", "revalidation failed", "disable device" and "detaching" lines and for Unraid's "offline:" line, each naming the drive while the server still knew it. The advice reads right for a planned removal too: if you removed the drive, there is nothing to do; if not, check its cable and power. They are warnings: with the default Notifications setting, "Critical findings", they are listed but not notified; choose "Warning and critical findings" (Settings tab) to be told.
- The notification of a drive that went away: example subject "Lookout: drive went away (the kernel detached it) on dev6 (unassigned, sdm, WDC WD40EFRX-68N32N0, serial …1234)". When the server no longer knows the drive, the lines of its port come in one mail, named by the port and the model from the kernel's line, for example "on ata12 (WDC WD40EFRX-68N32N0)", instead of one mail per rule.
- Fix: a mail could show a drive's whole serial in "In log:" when the log named the drive by its Unraid id (MODEL_SERIAL), and in a quoted "online:"/"offline:" or "serial number mismatch" line. A mail now shows only the last 4 characters of a serial everywhere, as its Drive line always did.
- The "disable device" that the kernel logs at every boot for the config device of a port multiplier, right after "unsupported device, disabling", is not reported. Custom rules can do the same with the new field exclude_previous.
- Fix: "SATA link slow / speed downgrade" was reported at every boot for ports with nothing on them ("SATA link down (SStatus 4 ...)": the controller has switched the port off). It now fires only when a drive is on the port but its link is down (SStatus ending in 1), and also on the kernel's "limiting SATA link speed".
- Fix: a finding named its drive by the slot it had when the line was logged, for example "dev9 (sdc, ...)" after Unraid had renumbered the drive to dev6. The Findings tab now shows the slot the drive has now, found by its serial; a drive that is not on the server any more keeps its old name with "(not on the server now)". Findings stored by older versions are shown the same way.
- The Findings tab has one row per rule and message: the same message logged again later, and every missing disk or ISO file of one VM, is one row with how many entries, since when, and every different log line under Log. Ack acknowledges the whole row; the counts above the list count rows. Example: a VM whose disk and ISO file are missing, started on six different days, was 12 rows "VM disk or ISO file not found" and is now one row that names the VM.
- A missing VM disk or ISO file names its VM (for example "VM: Windows 11"), from the VM definitions in /etc/libvirt/qemu.
## 2026.12.11b
- Fix: after Stop or Restart, the next start could say "Already running" and end, with nothing running. The lock that 2026.12.11a added was still held by a daemon that was just ending, or by a notification it had started (a slow mail or push agent) when it was stopped. The programs the daemon starts no longer get the lock, and a start waits up to 5 seconds for an ending daemon to let go of it. A start that still cannot get it says "Not started" and why.
## 2026.12.11a
- Fix: Ack, Acknowledge All, Clear All and Mute said "done" when the findings or settings file could not be written (for example a full /var/local, which is in RAM). The list then came back at the next refresh with no word. Now the page says "Acknowledge failed: Cannot write the findings file." and keeps the list as it was. Every page action now reports the server's refusal the same way, and a half-written temporary file is removed.
- Fix: two starts at the same moment (a double click on Start, or the plugin's start together with the page's) could run two daemons, so every line was counted twice and notified twice. The daemon now holds a lock for as long as it runs; the second start says "Already running" and ends. A crash leaves no stale lock.
## 2026.12.10c
- The notification mail is laid out in lines. Before, everything was one long Description line. Now, in plain text, the mail has a short description, then one fact per line (for example "Drive:  dev6 (unassigned) · sdc · ST4000DM004-2U9104 · serial …0G2P", then "What:   unreadable sector (medium error)", "Rule:" and "When:"), the log lines under "Log:", one per line, and "What to do:".
- Unraid's notification list shows the subject and a one-line description: when, and the first sentence of what to do. The details travel as Unraid's notification message, which Unraid mails line by line below the description. A push agent sends the description by default; add $CONTENT to its message field for the details.
- Backslashes in a quoted log line are shown as ∖, because Unraid splits the mail into lines at the two characters \n and most push agents read backslash sequences.
## 2026.12.10b
- Notifications say which drive, what happened, when, and quote the log. Before, a mail read only "Lookout: I/O error on block device" with general advice. Now, example: subject "Lookout: unreadable sector (medium error) on dev2 (unassigned, sdj, ST4000VN006, serial …4D27)"; the description gives the drive, the kind of event, the first and last time with the number of lines, up to 3 of the log lines in the order they were logged (each at most 300 bytes, "+N more" for the rest), and what to do for that kind of event. The drive is named as the Drives tab names it, with only the last 4 characters of the serial, because a mail leaves the server.
- One notification per drive: the lines of one disk event (for example "ata2.00: error: { UNC }", "critical medium error, dev sdc" and "Buffer I/O error on dev sdc") come in one mail. The cooldown is per rule and drive, so a second drive with the same error is notified too.
- The notification's link opens the Drives tab and finds that drive.
- Fix: two Lookout notifications in the same second lost the second one, mail included, because Unraid names a notification by its event and second and skips one that exists. Lookout now waits for the next second. At most 5 notifications go out at once; when more drives report in the same moment, the rest come together in the fifth.
- Rule "I/O error on block device" also matches the kernel's "critical medium error", "critical target error", "timeout error" and similar lines. New rule "Drive reports an unreadable sector (UNC)".
- Drives tab: the find result says "unassigned" beside the slot of a drive in Unraid's unassigned list, for example "sdh → dev1 (unassigned, sdh, …)".
## 2026.11.21
- Fix: a request that failed (the session ended, a server error, no answer) showed nothing. Save settings looked the same whether the settings were saved or not, and Start/Stop Daemon, Reload Rules, Ack, Acknowledge All, Clear All and Mute did nothing visible. Each now says what failed and why (example: Reload rules failed: the server answered HTTP 500).
- Fix: when the server answered with a login page (the session had ended), Ack marked the finding as acknowledged on the page although nothing had changed on the server; Acknowledge All and Clear All had the same flaw. The page now keeps the list as it was and says that the session may have ended.
## 2026.11.12
- Log lines are cleaned before they are checked, stored or shown: colour codes and other terminal escape sequences, control characters and text direction overrides are taken out, and a line is cut at 8 KB.
- A log line of several megabytes without a line end no longer stops Lookout from reading the lines after it.
- `lookout findings` in a terminal prints no escape sequences, also from findings stored by an older version.
- Custom rules are checked field by field. A rule with a wrong type, an id other than letters, digits and . _ : -, a pattern over 1000 characters, or a pattern that is very slow on long lines is skipped and listed by `lookout check-rules` with the reason, instead of stopping the daemon. A custom-rules.json over 1 MB is not read.
- Settings with a wrong type fall back to the default instead of stopping the page or the daemon.
- Notifications carry no line breaks, control characters or angle brackets, and are kept short: Unraid stores them one setting per line.

## 2026.11.08a
- Drives tab: a drive behind more than one PCIe bridge now names its controller, not a bridge in between.

## 2026.11.07
- A finding whose log line names a drive by a kernel name, a port or a file system id (ata7, sdk1, nvme2, 7:0:2:0, btrfs devid 2) now says which drive that is: its Unraid slot, model and serial.
- New Drives tab: every drive with all the names it goes by, and a box that finds the drive a name or a pasted log line means.

## 2026.11.05a
- The description now leads with the errors Lookout is built for: obscure ones whose message doesn't point at the real problem, and alarming lines that mean nothing. The rules are unchanged.

## 2026.11.05
- First release.
- More than 100 rules for known Unraid log errors: disks, the array, file systems, hardware, network, Docker, VMs, shares and more. Each finding says what the error means, what to check, and which setting or file it concerns.
- Severity follows what the line says: a corrected memory or CPU error is listed as info, an uncorrected one as critical.
- Checks the system log, the Docker log and the libvirt and VM logs as they are written, and the log saved at the last shutdown, if your server keeps one.
- What is already in the logs at the first start is listed, without notifications. Notifications are for what happens from then on.
- A repeated error stays one finding with a count, also when numbers or addresses in the line differ. A flood of messages from one rule folds into one finding.
- Optional Unraid notifications for critical or warning findings: one per rule within a time you set, and any rule can be muted.
- Your own rules: custom-rules.json on the flash drive.
