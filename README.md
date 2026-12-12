# honeyfs
LLM Based Honeypot File System Creator

Honeypots that can be configured to replicate file systems, configurations and so on can benefit from the use of LLMs and other ML technologies in the creation of lures, files, context, and even complete file systems. Looking at the popular SSH and Telnet honeypot cowrie, the configuration allows for a honeyfs visible to an “authenticated” attacker, and careful crafting of this data will enable analysts to target or improve engagement with specific threat actors.

The following is a simple PoC that creates a fake file system using an LLM and some prompt engineering. It is not intended for production usage.

## Requirements

- bash and Python 3
- the OpenAI Python library, version 1 or later: `pip install "openai>=1"`
- an OpenAI API key, or any OpenAI-compatible endpoint (for example a local Ollama server)

## Usage

```bash
export OPENAI_API_KEY=sk-...            # any value for a local Ollama server
export HONEYFS_MODEL=gpt-4o-mini        # default gpt-4o-mini
# export OPENAI_BASE_URL=http://localhost:11434/v1   # optional: Ollama or another compatible API

bash honeyfs -o "Ubuntu 22.04 file server" -d 2 -f 8 -O ./honeyfs-out
```

| Option | Meaning |
|---|---|
| `-o` | the system to imitate (required) |
| `-d` | folder levels to create; 1 means top-level folders only (required) |
| `-f` | most entries per folder (default 10) |
| `-O` | output directory, created if needed (default `./honeyfs-out`) |

Optional settings: `HONEYFS_MAX_TOKENS` (default 1024), `HONEYFS_TEMPERATURE` (default 0.9) and `HONEYFS_TIMEOUT` in seconds (default 300).

Everything is written inside the output directory. Names suggested by the model are cleaned first: list markers and code fences are removed, and names that contain `/` or are `.` or `..` are skipped. Run it as an unprivileged user all the same.

## Using the output with Cowrie

Cowrie needs two things: the file contents (`contents_path`) and a filesystem pickle for directory listings. A pickle made from the generated tree alone has no `/etc/passwd`, so Cowrie would refuse every login. `honeyfs-merge.py` lays the generated tree over Cowrie's bundled filesystem instead (run it with Cowrie's Python):

```bash
cowrie-env/bin/createfs -l ./honeyfs-out -o var/lib/cowrie/honeyfs-gen.pickle
cowrie-env/bin/python honeyfs-merge.py var/lib/cowrie/honeyfs-gen.pickle var/lib/cowrie/honeyfs.pickle
```

Then point Cowrie at both in `etc/cowrie.cfg` and restart it:

```ini
[honeypot]
contents_path = /path/to/honeyfs-out

[shell]
filesystem = var/lib/cowrie/honeyfs.pickle
```

## Prompts and privacy

Each folder listing and each file is a separate model request, and every prompt goes to the endpoint you configure (api.openai.com by default). The prompts contain only the system description you pass with `-o` and the generated names.
