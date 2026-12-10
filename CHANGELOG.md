# Changelog

Copied by the build from the <CHANGES> block of unraid-lookout.plg; edit the .plg, not this file.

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
