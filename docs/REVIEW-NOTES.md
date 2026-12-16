# Review notes

Questions from an automated whole-repository review (2026-12-10) that were checked against the code and need no change.

- `rc.lookout restart`: `lookout stop` waits up to 5 s, then sends SIGTERM and removes the pid file, so the following start sees "not running". The ending daemon can still hold its lifetime lock for a moment: since 2026.12.11b the start waits up to 5 s for it (2026.12.11a answered "Already running" there and did not start), and a notification program the daemon started does not inherit the lock.
- Stop during a pending notification: the daemon flushes what is pending after the stop flag, and `lookout stop` waits up to 5 s.
- Non-UTF-8 in `ajax.php` answers: the output of `lookout reload` and `rc.lookout` is fixed ASCII text; stderr goes to /dev/null.
- The static error counter surviving a reload is intended: it is keyed by the compiled pattern, so a changed pattern starts again.
- A shipped rule that stops compiling cannot hide: `tests/unit.php` asserts every rule compiles and `run-tests.sh` runs `check-rules`.
- The render harness shows one tab: the tabbed layout builds all four tabs into one document and the test asserts all four panels.
- `tests/readme-shots.mjs` viewport: README tooling only, the images are checked by eye when regenerated.
