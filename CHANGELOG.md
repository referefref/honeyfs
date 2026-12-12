# Changelog

## 2.0.1 (2026-12-12)

Fixes found during lab testing of 2.0.0. The same seed and `--now` now give a different world from 2.0.0, because dates and version strings are chosen in a new order.

- `honeyfs validate`: only real log rotations (`name.N` and `name.N.gz` for log files or files under a log directory) are checked against the live log, so versioned names such as `/usr/bin/pydoc3.11` in Cowrie's stock pickle no longer count as rotated logs.
- Directory times: every directory, including the top folder of a content source, gets a time from the world's timeline (when something was last created in it), so it lies between its oldest and newest content and never shows 1970. Database exports get the time of a nightly dump, the `content` folder the time of its newest source, and `mail.tar.gz` now carries its top folder.
- Version strings follow the install and update history. Kernel version, build number and build date come as one row from a dated table per distribution (Ubuntu 22.04 and 24.04, Debian 12, Rocky 9, Alpine 3.19 and 3.20), so one kernel always has the same build. The point release, OpenSSH and OpenSSL revisions are the newest published before the last update, and some hosts now stopped updating months ago. BusyBox firmware only uses BusyBox, kernel and Dropbear releases published before the firmware build.
- Android: build id, build date, incremental, security patch level and fingerprint come from one build of the phone model and are never newer than the update that installed it. macOS reports the release (with its build and Darwin version) current at its last update, and install.log lists the versions it went through. Windows UBR follows the monthly cumulative updates up to the last update.
- Live `auth.log`, `secure`, `kern.log`, `syslog`, `messages` and `cron` always hold recent entries (cron sessions, kernel notices, an administrator login) at every size; smaller sizes only mean fewer lines.
- Model summary: every rejected reply is counted, even when the call budget then ran out, and an exhausted budget is reported on its own (`manifest.json` gains `replies_rejected` and `llm_budget_exhausted`; `llm_failed` now counts back end errors only).

## 2.0.0 (2026-12-12)

Python package with a world model, OS profiles, content sources and exporters.
