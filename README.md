# honeyfs

honeyfs builds realistic, consistent fake filesystems and organisation content for honeypots and deception tools. It is a content layer, not an emulator: it produces the files, documents, mailboxes, databases and litter that make an existing honeypot (Cowrie, an SMB honeypot, a decoy database, a mail or web honeypot, an ADB honeypot) look like a real machine in a real company.

Everything is generated from one seed. The same seed gives the same company, people, hosts and files; a different seed gives a different world, so no two deployments share fixed values that could become a signature.

```
pip install .                      # Python 3.9 or later; PyYAML is the only required dependency
honeyfs profiles
honeyfs generate --os ubuntu-24.04 --role web-server --seed 42 --llm offline --out ./out --export dir,tar,cowrie
honeyfs validate ./out
```

## How it works

1. **World model.** The seed decides an organisation (name, domains, region and time zone, departments, 25 to 180 employees with titles, usernames, emails and phone numbers, managers, projects, customers, suppliers and a timeline). Every output shares it.
2. **Persona.** For a host, the profile and role add the machine: hostname in one of several naming schemes, network and peer servers, install, update and boot dates, then version strings that fit them: the point release, kernel (version, build number and build date as one row of a per-distribution table), OpenSSH and OpenSSL package revisions current at the last update, hardware, users (picked from the organisation's staff) and the software stack.
3. **Rendering.** Structured and system files are written from templates, never by a model: passwd, group, shadow (hashes in the right format that are hashes of nothing), hostname, hosts, os-release, fstab, sshd_config, crontabs, /proc files, service configuration, logs with rotations, shell histories, SSH keys and lures.
4. **Documents.** Free text (notes, runbooks, memos, meeting notes, READMEs, emails) comes from built-in offline generators, or from a language model if you configure one. Model replies are cleaned and checked (no code fences, preambles, refusals, placeholders or invented internal names), retried, and replaced by the offline text if they still fail.
5. **Metadata.** Every entry has an owner, group, mode, size and mtime: system files around the install date, package files at build dates, configuration edits later, user files in office hours in the persona's time zone, logs recent with older rotations behind them, binaries as size-only stubs of realistic sizes.
6. **Export** to a plain directory with a metadata sidecar, a tar.gz, a Cowrie bundle, or a zip.

## Quick start

Offline (no model, no network):

```
honeyfs generate --os debian-12 --role database-server --seed acme-db-1 --out ./db1 --export dir,tar
```

Local model through Ollama (or vLLM or any OpenAI-compatible server):

```
honeyfs generate --os ubuntu-22.04 --role file-server --seed fs7 --out ./fs7 \
    --llm ollama --model qwen2.5:3b --base-url http://HOST:11434/v1 --llm-max-calls 10 --llm-max-tokens 300
```

OpenAI: set `OPENAI_API_KEY` and use `--llm openai --model gpt-4o-mini`. Anthropic: set `ANTHROPIC_API_KEY` and use `--llm anthropic` (default model `claude-opus-5-5`; the native Messages API is called directly). Model use is limited to free-text documents; everything structural stays deterministic.

Model settings: `--llm-max-calls` (budget, default 40), `--llm-concurrency` (default 2), `--llm-timeout`, `--llm-retries`, `--llm-max-tokens`. Replies are cached by a hash of the request in `~/.cache/honeyfs` (or `%LOCALAPPDATA%\honeyfs\cache`), never inside the output; `--cache-dir` or `--no-cache` change that. The summary counts rejected replies, back end errors and documents written offline because the call budget ran out, each on its own. With a model, output is only as repeatable as the model; offline output is fully deterministic for a given `--seed` and `--now`.

`--size small|medium|large` controls the volume (staff, documents, log lines, binaries); `--depth` limits nesting of project trees; `--now` fixes the reference time (the default is the current hour).

## Profiles and roles

| Profile | Family | Roles |
|---|---|---|
| ubuntu-22.04, ubuntu-24.04, debian-12, rocky-9 | Linux (Debian, RHEL flavours) | web-server, database-server, file-server, dev-workstation, mail-server, ci-server |
| alpine-3.19, alpine-3.20 | Linux (Alpine, OpenRC, BusyBox userland) | web-server, database-server, file-server, mail-server, ci-server |
| busybox-router, busybox-ipcam | Embedded BusyBox | iot-device |
| windows-server-2019, windows-server-2022 | Windows | web-server (IIS), database-server (MSSQL), file-server, ci-server, domain-controller |
| windows-10, windows-11 | Windows | dev-workstation, file-server |
| macos-14, macos-15 | macOS | dev-workstation |
| android-13, android-14 | Android | mobile-device |

`honeyfs profiles` and `honeyfs roles` list them. Rocky Linux 9 stands in for RHEL 9.

Highlights per family:

- **Linux**: merged /usr where the release has it, distro-correct users and group ids, yescrypt or SHA-512 hash formats, systemd or OpenRC, netplan, ifupdown or NetworkManager, dpkg, rpm or apk databases, rsyslog classic or ISO timestamps, apt or dnf history matching the update timeline, kernels in /boot matching uname, /proc (cpuinfo, meminfo, mounts, version, uptime, partitions and more) consistent with df, mount, lscpu and free.
- **BusyBox**: BusyBox, kernel, libc, GCC and Dropbear versions drawn together from one firmware generation, with build dates that fit; router UCI configuration or camera ini files, DHCP leases, the BusyBox banner.
- **Windows**: a C:\ layout with correct names and case, CRLF text, desktop.ini files with Hidden and System attributes, NTUSER.DAT stubs, PowerShell history, setupact.log and netsetup.log naming the domain controller, IIS sites and W3C logs, SQL Server data and backups, SYSVOL and NTDS on domain controllers.
- **macOS**: SystemVersion.plist, SystemConfiguration preferences with the computer name, /private/etc and its links, applications with Info.plist, zsh history with timestamps, keychain stubs.
- **Android**: build.prop with a fingerprint, build id, incremental and security patch that agree, app sandboxes under /data/data owned by per-app uids, packages.list, SQLite databases for contacts, call log, SMS, browser history and chat apps that mention the organisation's people, projects and customers, Wi-Fi configuration, and /sdcard (via /storage/emulated/0 and /data/media/0) with DCIM, Download and Documents.

## Content sources

`honeyfs content` writes organisation-level content without a host, for tools that need data rather than a filesystem. `honeyfs generate --sources ...` writes the same content next to a host, sharing its world.

```
honeyfs content --seed acme --sources all --out ./acme
```

| Source | Output | Use with |
|---|---|---|
| share | `content/share/` department tree (Finance, HR, IT, Projects, Sales, Public, Scans) of .docx, .xlsx, .pdf, .csv, .txt (and .pptx if python-pptx is installed) with author, last modified by, company, created and modified dates and revision that agree with the file mtimes | Samba, OpenCanary or another SMB honeypot share, an NFS export |
| db | `content/db/mysql/01-schema-and-data.sql`, `postgres/01-schema-and-data.sql` (both load from `docker-entrypoint-initdb.d`), `mssql/init.sql`, `sqlite/*.db`, `mongo/<db>/<collection>.json` plus `init.js`, `redis/seed.redis` | decoy database containers and database honeypots |
| mail | `content/mail/Maildir/<user>/Maildir/{cur,new,tmp}` and `content/mail/mbox/<user>`, plus `content/mail.tar.gz` (Maildir names contain `:`, which Windows cannot store) with threads between staff, customers and suppliers | Dovecot or a mail honeypot |
| intranet | `content/intranet/` static HTML (department sites, news, document libraries), `site.json` and list CSVs | a web honeypot or any static server |
| git | `content/git/<project>/` repositories written as real git objects with dated commits by staff; credentials were committed and later removed, so they remain in the history | a decoy git server or a developer's home |

The office documents are written with the standard library (Office Open XML zips and a small PDF writer); no extra packages are needed. The datasets keep referential integrity (managers, departments, invoices and payments, products and suppliers).

Short walkthroughs:

- Samba: point a share at `content/share` (`path = /srv/decoy/share`, `read only = yes`) and browse it with `smbclient //host/share -N`.
- MariaDB: `docker run -e MARIADB_ROOT_PASSWORD=... -v $PWD/acme/content/db/mysql:/docker-entrypoint-initdb.d mariadb:11`.
- PostgreSQL: mount `content/db/postgres` the same way into the postgres image, or `psql -f 01-schema-and-data.sql`.
- Redis: `redis-cli < content/db/redis/seed.redis`.
- Dovecot: set `mail_location = maildir:/srv/decoy/mail/Maildir/%n/Maildir`.

## Exporters

- `dir`: the tree in `out/tree/` and the metadata in `out/tree.meta.json` (owner, group, mode, mtime, size, link targets, device numbers, Windows attributes), since an unprivileged user cannot set ownership. Symlinks and device nodes are recorded in the sidecar, not created. Size-only binaries are written as their magic header only (`--stub-mode header`, the default) or as sparse files of full size (`--stub-mode sparse`).
- `tar`: `out/<hostname>.tar.gz` with uid, gid, user and group names, modes, mtimes, symlinks and device nodes. Binaries are written at full size as a format header followed by zeros: gzip shrinks the zeros to almost nothing, and an extracted tree has realistic sizes. Extract it as root with `--same-owner` to keep ownership. Stubs larger than 256 MiB (swap files, database backups, page files) are left out of tar and zip exports and listed in the command output; the dir sidecar still records them.
- `cowrie`: see below.
- Android: use `dir` or `tar`. The tar holds the device root (`/system`, `/vendor`, `/data`) with app uids, modes and SELinux-free permissions; unpack `data/` over an emulator's userdata (for example with `adb root` and `adb push`, or into a mounted userdata image) or serve the tree from an ADB honeypot that exposes a filesystem.
- `zip`: for Windows profiles, a zip of the C: drive with DOS attributes (hidden, system, read-only), suitable to unpack as an SMB honeypot share.

`out/persona.json` holds the world model and persona; `out/manifest.json` lists every lure and the value placed in it, for alerting. Both are outside the tree.

## Cowrie walkthrough

```
honeyfs generate --os ubuntu-22.04 --role database-server --seed db-42 --out /home/cowrie/hfs --export cowrie \
    --cowrie-prefix /home/cowrie/hfs/cowrie
honeyfs cowrie-cfg-merge /home/cowrie/hfs/cowrie/cowrie.cfg.snippet /home/cowrie/cowrie/etc/cowrie.cfg
cp /home/cowrie/hfs/cowrie/userdb.txt /home/cowrie/cowrie/etc/userdb.txt     # optional
bin/cowrie restart
```

The bundle contains:

- `fs.pickle` in Cowrie's entry layout (`[name, type, uid, gid, size, mode, ctime, contents, target, realfile]`), with text files embedded, as Cowrie 2.6 and later read them; `--cowrie-base PATH` adds library entries from another pickle;
- `contents/`, the text files for `contents_path`;
- `txtcmds/` with `df`, `mount`, `dmesg`, `nproc`, `lscpu` and `top` output that matches the persona;
- `cmdoutput.json`, the `ps` process list with the role's services;
- `cowrie.cfg.snippet` setting hostname, kernel version and build string, hardware platform, the SSH banner and `ssh -V` string of the distribution's OpenSSH, boot offset and the paths above;
- `userdb.txt`, a suggestion that accepts a few weak passwords for real accounts only;
- in the snippet, SSH `ciphers`, `macs` and `compression` limited to the modern subset Cowrie's SSH library supports, instead of Cowrie's defaults (3DES, CAST, HMAC-MD5, pre-authentication zlib) that no current OpenSSH offers.

With this applied, `uname -a`, `hostname`, `cat /etc/os-release`, `ls /home`, `ps`, `df`, `free` and the logs agree with each other and with the persona, and Cowrie's well-known defaults (svr04, phil, the bundled /proc text) no longer appear. Some behaviour stays Cowrie's own (see Known limits).

## Lures and canaries

Each role places bait that fits it: `.aws/credentials`, `.env` files, `wp-config.php`, Django settings, `web.config` connection strings, `.git-credentials`, `.pgpass`, `.my.cnf`, Debian's `debian.cnf`, Postfix `sasl_passwd`, Jenkins `credentials.xml`, GitLab runner tokens, `unattend.xml` with the password encoded as Windows Setup does, logon scripts, PowerShell and bash histories with passwords and internal hosts, password spreadsheets, router and camera admin passwords, Wi-Fi keys, authenticator secrets and mail account settings on phones, and credentials in git history. SSH keys are freshly generated, structurally valid throwaway keys (Ed25519, ECDSA P-256 or RSA) that open nothing. Generated secrets use the real formats (AWS key ids are `AKIA` plus 16 base32 characters, GitHub tokens start `ghp_`) and are random.

Operator canaries go in a YAML or JSON file:

```yaml
aws:
  - access_key_id: AKIA...
    secret_access_key: ...
urls: [https://canary.example.net/abc]
dns: [k3x9.canary.example.net]
tokens:
  - name: gitlab
    value: glpat-...
place:            # optional: limit where each kind goes, by lure kind
  aws: [aws-credentials, laravel-env]
```

`--canaries canaries.yaml` puts them into the matching lures in place of generated values; the manifest marks them `"canary": true`.

## Safety

- Nothing is written outside the chosen output directory. Every name is checked as a single path component (no separators, drive letters, `.` or `..`, control characters), every write is resolved after following existing components and refused if a symlink is on the way, and the sidecar, manifest and cache must be outside the tree.
- Names suggested by a model are only accepted as bare file names; anything else is rejected, not repaired.
- It runs as an unprivileged user. The only network connection is the model endpoint you configure; there is no telemetry.
- `honeyfs validate <tree, output dir, tar.gz, zip or fs.pickle>` checks: unsafe names and links leaving the tree; placeholders (TODO, example domains, lorem ipsum, version `xx` and bracket placeholders); model leaks (code fences, chatty preambles, refusals, self-references); hostname agreement across hostname, hosts, /proc and log lines; passwd and shadow agreement and home ownership; future or pre-1990 timestamps, rotated logs newer than the live log, files sharing one mtime, too many empty files; and self-fingerprints such as Cowrie's defaults or the tool's own name. `--compare OTHER` reports non-stock files that are identical in two trees, which should be none for different seeds. Pickles are read with an unpickler that refuses all globals.

## Adding a profile

Copy the YAML file of the closest release in `honeyfs/profiles/`, give it a new `id`, and change the data: point releases with dates, the dated kernel table (`kernels`), os-release text, dated OpenSSH and OpenSSL revisions, package versions, system users and groups. Every row of a dated table must be a real release with its real date; honeyfs only ever reports rows from these tables. Files for a family are rendered by `honeyfs/render/<family>.py`; a new release of an existing family usually needs no code. Use `--profiles-dir DIR` to load profiles from elsewhere.

## Maintainers: refreshing the version tables

The dated tables in the profiles (kernels, point releases, OpenSSH and OpenSSL revisions, Windows UBRs, macOS builds, Pixel builds, BusyBox component dates) are filled from vendor sources by `scripts/update_tables.py`. It is a maintainer tool: it is not installed with the package, and honeyfs never uses the network while generating.

```
python scripts/update_tables.py --dry-run           # fetch and print what would change
python scripts/update_tables.py                     # fetch and rewrite the tables in place
python scripts/update_tables.py --only ubuntu,windows
```

It adds a row only when a vendor source names the version and gives its date, never extrapolates, keeps rows already present (a source that disagrees with one replaces it, and the summary says so) and prints a summary of the changes. Sources: Launchpad and changelogs.ubuntu.com (Ubuntu kernels and OpenSSH), Ubuntu ISO listings (point releases), Debian package changelogs and `dists/bookworm/ChangeLog`, Rocky Linux package and ISO listings, Alpine `releases.json` and the aports history on gitlab.alpinelinux.org, OpenSSL's NEWS.md (release dates in version strings), Microsoft release health pages, Apple's software update catalogue, Google's factory image list, busybox.net, kernel.org and the Dropbear change log. Two sources are opt-in: the Pixel list sits behind Google's terms for that page (`--accept-google-image-terms`), and `gdmf.apple.com` needs Apple's root certificate (`--apple-ca FILE`). The parsers are tested on saved snippets in `tests/fixtures/update_tables`, without network.

Where a source gives no exact time, the table uses the closest real date it has: Ubuntu kernels carry the upload time from the kernel changelog, Rocky kernels the package date in the repository, Alpine kernels the date of the upgrade commit, and Ubuntu and Rocky point releases the date of the ISO image (a few days before the announcement; dates already in a table are kept). Debian changed to automatic kernel ABI names with 6.1.148-1, after which the changelog no longer shows the ABI, so the Debian kernel table stops at 6.1.0-38. A host updated after the last row of a table reports that last row, which looks a few months behind on patches.

## Known limits

- Cowrie still prints some fixed text of its own: its `ps` adds sshd and shell rows dated `Jul22`, `w`, `last` and `ifconfig` have their own output, and the `txtcmds` set is limited. These are Cowrie's, not the pickle's.
- Binaries are size-only stubs. Cowrie answers `cat` of an executable with its bundled sample for the architecture.
- Windows output is a file set only; there is no registry hive content (NTUSER.DAT and similar are stubs).
- Standalone content (`honeyfs content`) names internal servers from the organisation; on a host it uses that host's peers. The two can name different servers for the same seed.
- PowerPoint decks need python-pptx; without it they are skipped.
- Determinism holds offline; with a model, replies depend on the model even with a fixed seed.
- Some version details have no public source and are derived per build, the same for every seed: a Pixel build's `ro.build.date` (placed 20 to 50 days before its patch month) and the sublevel and hash of its kernel, the build host number in Ubuntu's `/proc/version`, and BusyBox firmware version and build strings.

## Legacy

The original bash proof of concept (`honeyfs`, `chatgpt`, `honeyfs-merge.py`) is in `legacy/` for reference. It asks a model for every listing and file, which is what this version avoids.

## Licence

GPL-3.0, see LICENSE.
