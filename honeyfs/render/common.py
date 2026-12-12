"""Shared rendering context and helpers."""
from __future__ import annotations

import datetime as dt
import gzip
import hashlib
import ipaddress
from dataclasses import dataclass, field
from typing import Any, Optional

from honeyfs.docs import DocSpec
from honeyfs.lures import LureBook
from honeyfs.persona import SIZES, Persona
from honeyfs.rng import Rng
from honeyfs.timeline import DAY, Clock
from honeyfs.tree import Tree

DEBIAN_SKEL_BASHRC = """# ~/.bashrc: executed by bash(1) for non-login shells.
# see /usr/share/doc/bash/examples/startup-files (in the package bash-doc)
# for examples

# If not running interactively, don't do anything
case $- in
    *i*) ;;
      *) return;;
esac

# don't put duplicate lines or lines starting with space in the history.
# See bash(1) for more options
HISTCONTROL=ignoreboth

# append to the history file, don't overwrite it
shopt -s histappend

# for setting history length see HISTSIZE and HISTFILESIZE in bash(1)
HISTSIZE=1000
HISTFILESIZE=2000

# check the window size after each command and, if necessary,
# update the values of LINES and COLUMNS.
shopt -s checkwinsize

# make less more friendly for non-text input files, see lesspipe(1)
[ -x /usr/bin/lesspipe ] && eval "$(SHELL=/bin/sh lesspipe)"

# set variable identifying the chroot you work in (used in the prompt below)
if [ -z "${debian_chroot:-}" ] && [ -r /etc/debian_chroot ]; then
    debian_chroot=$(cat /etc/debian_chroot)
fi

# set a fancy prompt (non-color, unless we know we "want" color)
case "$TERM" in
    xterm-color|*-256color) color_prompt=yes;;
esac

if [ "$color_prompt" = yes ]; then
    PS1='${debian_chroot:+($debian_chroot)}\\[\\033[01;32m\\]\\u@\\h\\[\\033[00m\\]:\\[\\033[01;34m\\]\\w\\[\\033[00m\\]\\$ '
else
    PS1='${debian_chroot:+($debian_chroot)}\\u@\\h:\\w\\$ '
fi
unset color_prompt force_color_prompt

# enable color support of ls and also add handy aliases
if [ -x /usr/bin/dircolors ]; then
    test -r ~/.dircolors && eval "$(dircolors -b ~/.dircolors)" || eval "$(dircolors -b)"
    alias ls='ls --color=auto'
    alias grep='grep --color=auto'
    alias fgrep='fgrep --color=auto'
    alias egrep='egrep --color=auto'
fi

# some more ls aliases
alias ll='ls -alF'
alias la='ls -A'
alias l='ls -CF'

# Alias definitions.
if [ -f ~/.bash_aliases ]; then
    . ~/.bash_aliases
fi

# enable programmable completion features
if ! shopt -oq posix; then
  if [ -f /usr/share/bash-completion/bash_completion ]; then
    . /usr/share/bash-completion/bash_completion
  elif [ -f /etc/bash_completion ]; then
    . /etc/bash_completion
  fi
fi
"""

DEBIAN_SKEL_PROFILE = """# ~/.profile: executed by the command interpreter for login shells.
# This file is not read by bash(1), if ~/.bash_profile or ~/.bash_login
# exists.
# see /usr/share/doc/bash/examples/startup-files for examples.
# the files are located in the bash-doc package.

# the default umask is set in /etc/profile; for setting the umask
# for ssh logins, install and configure the libpam-umask package.
#umask 022

# if running bash
if [ -n "$BASH_VERSION" ]; then
    # include .bashrc if it exists
    if [ -f "$HOME/.bashrc" ]; then
	. "$HOME/.bashrc"
    fi
fi

# set PATH so it includes user's private bin if it exists
if [ -d "$HOME/bin" ] ; then
    PATH="$HOME/bin:$PATH"
fi

# set PATH so it includes user's private bin if it exists
if [ -d "$HOME/.local/bin" ] ; then
    PATH="$HOME/.local/bin:$PATH"
fi
"""

DEBIAN_SKEL_LOGOUT = """# ~/.bash_logout: executed by bash(1) when login shell exits.

# when leaving the console clear the screen to increase privacy

if [ "$SHLVL" = 1 ]; then
    [ -x /usr/bin/clear_console ] && /usr/bin/clear_console -q
fi
"""

RHEL_BASHRC = """# .bashrc

# Source global definitions
if [ -f /etc/bashrc ]; then
	. /etc/bashrc
fi

# User specific environment
if ! [[ "$PATH" =~ "$HOME/.local/bin:$HOME/bin:" ]]
then
    PATH="$HOME/.local/bin:$HOME/bin:$PATH"
fi
export PATH

# Uncomment the following line if you don't like systemctl's auto-paging feature:
# export SYSTEMD_PAGER=

# User specific aliases and functions
if [ -d ~/.bashrc.d ]; then
	for rc in ~/.bashrc.d/*; do
		if [ -f "$rc" ]; then
			. "$rc"
		fi
	done
fi

unset rc
"""

RHEL_BASH_PROFILE = """# .bash_profile

# Get the aliases and functions
if [ -f ~/.bashrc ]; then
	. ~/.bashrc
fi

# User specific environment and startup programs
"""

RHEL_BASH_LOGOUT = "# ~/.bash_logout\n\n"


@dataclass
class Ctx:
    persona: Persona
    tree: Tree
    rng: Rng
    clock: Clock
    lures: LureBook
    docs: list = field(default_factory=list)
    depth: int = 3
    notes: list = field(default_factory=list)

    @property
    def p(self) -> Persona:
        return self.persona

    @property
    def size(self) -> dict:
        return SIZES[self.persona.size]

    def own(self, user: str, group: Optional[str] = None) -> tuple:
        return self.persona.own(user, group)

    # shortcuts -----------------------------------------------------------
    def file(self, path: str, text, mode: int = 0o644, user: str = "root", group: Optional[str] = None,
             mtime: Optional[int] = None, category: str = "config", **kw):
        if mtime is None:
            mtime = self.clock.at_install() if category in ("system", "stock") else self.clock.config_edit()
        return self.tree.add_file(path, text, mode=mode, own=self.own(user, group), mtime=mtime,
                                  category=category, **kw)

    def stock(self, path: str, text, mode: int = 0o644, user: str = "root", group: Optional[str] = None,
              mtime: Optional[int] = None):
        """A file as shipped by the distribution (identical on every install)."""
        return self.file(path, text, mode, user, group, mtime if mtime is not None else self.clock.package_build(self.p.install_ts), "stock")

    def dir(self, path: str, mode: int = 0o755, user: str = "root", group: Optional[str] = None,
            mtime: Optional[int] = None, **kw):
        return self.tree.mkdirs(path, mode=mode, own=self.own(user, group),
                                mtime=mtime if mtime is not None else self.clock.at_install(), **kw)

    def stub(self, path: str, size: int, mode: int = 0o755, magic: str = "elf", user: str = "root",
             group: Optional[str] = None, mtime: Optional[int] = None, category: str = "binary"):
        return self.tree.add_stub(path, size, mode=mode, magic=magic, own=self.own(user, group),
                                  mtime=mtime if mtime is not None else self.clock.package_build(),
                                  category=category)

    def link(self, path: str, target: str, mtime: Optional[int] = None, user: str = "root"):
        return self.tree.add_link(path, target, own=self.own(user),
                                  mtime=mtime if mtime is not None else self.clock.at_install())

    def doc(self, path: str, kind: str, owner, purpose: str, max_lines: int = 30, eol: str = "\n",
            facts: Optional[dict] = None, mtime: Optional[int] = None, llm: bool = True, mode: int = 0o644,
            group: Optional[str] = None) -> DocSpec:
        uname = owner.name if owner is not None else "root"
        if mtime is None:
            start = owner.created if owner is not None and owner.created else None
            mtime = self.clock.working(start=start, recent_bias=1.6)
        spec = DocSpec(path, kind, owner, mtime, purpose, max_lines, eol, facts or {}, llm)
        spec_meta = {"mode": mode, "own": self.own(uname, group)}
        self.docs.append((spec, spec_meta))
        return spec

    def lure(self, path: str, text, kind: str, values: dict, canary: bool = False, mode: int = 0o600,
             user: str = "root", group: Optional[str] = None, mtime: Optional[int] = None, **kw):
        e = self.file(path, text, mode, user, group, mtime, "lure", **kw)
        self.lures.record(path, kind, values, canary)
        return e


def public_ip(rng: Rng) -> str:
    from honeyfs.data import PUBLIC_PREFIXES
    a, spread = rng.pick(PUBLIC_PREFIXES)
    return f"{a + rng.randint(0, spread)}.{rng.randint(1, 254)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"


def fingerprint(rng: Rng) -> str:
    import base64
    return "SHA256:" + base64.b64encode(rng.bytes_(32)).decode().rstrip("=")


def gz(text: str, mtime: int) -> bytes:
    import io
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=mtime) as f:
        f.write(text.encode("utf-8"))
    return buf.getvalue()


def syslog_ts(zone, ts: int, style: str) -> str:
    d = zone.local(ts)
    if style == "iso":
        return d.strftime("%Y-%m-%dT%H:%M:%S.") + f"{(ts * 7919) % 1000000:06d}" + d.strftime("%z")[:3] + ":" + d.strftime("%z")[3:]
    return d.strftime("%b ") + f"{d.day:>2}" + d.strftime(" %H:%M:%S")


def machine_id(rng: Rng) -> str:
    return rng.hexstr(32)


def human_size(n: float) -> str:
    for unit in ["", "K", "M", "G", "T"]:
        if abs(n) < 1024 or unit == "T":
            if unit == "":
                return f"{int(n)}"
            return f"{n:.1f}{unit}" if n < 10 else f"{n:.0f}{unit}"
        n /= 1024.0
    return str(n)


def scaled(rng: Rng, base: int, spread: float = 0.12) -> int:
    return max(512, int(base * rng.uniform(1 - spread, 1 + spread)))


def stable_size(profile_id: str, name: str, base: int) -> int:
    """Binary size that is the same for every install of one profile, like a real distro."""
    h = int(hashlib.sha256(f"{profile_id}:{name}".encode()).hexdigest()[:8], 16)
    return max(1024, int(base * (0.85 + (h % 3000) / 10000.0)) // 8 * 8)
