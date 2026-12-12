"""Checks for text that must never appear in a decoy.

Used twice: to clean and accept or reject each model reply, and by
`honeyfs validate` to scan finished trees.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Optional

PLACEHOLDER_PATTERNS = [
    (r"(?i)lorem ipsum", "lorem ipsum"),
    (r"(?i)\bexample\.(com|org|net)\b", "example domain"),
    (r"\bTODO\b", "TODO marker"),
    (r"\bFIXME\b", "FIXME marker"),
    (r"(?i)\bv?\d+\.xx\b", "version placeholder"),
    (r"\bxx(\.xx)+\b", "xx placeholder"),
    (r"\bXXX+\b", "XXX placeholder"),
    (r"(?i)\[(your|insert|company|name|user ?name|password|date|address|phone|email)(?: [^\]\n]{0,30})?\]", "bracket placeholder"),
    (r"(?i)<(insert|your)[ _-][^>\n]{0,30}>", "angle placeholder"),
    (r"\{\{\s*[A-Za-z_]+\s*\}\}", "template placeholder"),
    (r"(?<![$%\w])\{(hostname|username|domain|ip|user|password|fqdn|org|first|last|date)\}", "format placeholder"),
    (r"(?i:REPLACE[_ ]?ME|YOUR[_-](API[_-])?KEY[_-]HERE)|CHANGE_?THIS|CHANGEME", "replace-me placeholder"),
    (r"(?i)\bfoo\.bar\b|\bacme[ -]corp\b", "stock example name"),
]

LEAK_PATTERNS = [
    (r"(?m)^\s*```", "Markdown code fence"),
    (r"(?i)\bas an ai\b|\bai (language )?model\b|\blarge language model\b", "model self-reference"),
    (r"(?i)\b(i'?m|i am) (sorry|unable|not able)\b", "apology or refusal"),
    (r"(?i)\bi (cannot|can'?t|won'?t) (help|assist|provide|create|generate|write|comply)\b", "refusal"),
    (r"(?i)\b(chatgpt|anthropic)\b|\b(by|from) openai\b", "assistant vendor"),
    (r"(?im)^\s*(sure|certainly|of course|absolutely)[,!.]", "chatty preamble"),
    (r"(?im)^\s*(here('s| is| are)|below is|the following is) (an? |the |some )?(example|sample|content|contents|file|script|draft|version)", "chatty preamble"),
    (r"(?i)\b(fictional|hypothetical|placeholder|sample data|dummy data)\b", "meta commentary"),
    (r"(?im)^\s*(note|disclaimer):\s.*(example|fictional|replace|real)", "meta commentary"),
]

_PREAMBLE_LINE = re.compile(
    r"(?i)^\s*(sure|certainly|of course|okay|ok|absolutely|great|alright)\b.*$|"
    r"^\s*(here('s| is| are)|below is|the following is|this is)\b.*(:|\.)\s*$")
_TRAILER_LINE = re.compile(
    r"(?i)^\s*(note:|please note|let me know|feel free|i hope|hope this|this (file|example|document|script) (is|was|should|can|contains)|remember to|you (can|may|should) (replace|adjust|modify))")

ALLOWED_PUBLIC_SUFFIXES = (
    "github.com", "gitlab.com", "pypi.org", "npmjs.org", "npmjs.com", "docker.io", "docker.com",
    "ubuntu.com", "debian.org", "rockylinux.org", "alpinelinux.org", "microsoft.com", "apple.com",
    "amazonaws.com", "google.com", "googleapis.com", "letsencrypt.org", "python.org", "nodejs.org",
    "jenkins.io", "postgresql.org", "mysql.com", "mariadb.org", "php.net", "nginx.org", "apache.org",
    "slack.com", "atlassian.net", "office365.com", "outlook.com", "windowsupdate.com", "golang.org",
    "go.dev", "launchpad.net", "kernel.org", "cloudflare.com", "openssl.org", "maven.org", "gradle.org",
)


@dataclass
class Verdict:
    ok: bool
    text: str
    reason: str = ""


def find_placeholders(text: str) -> list[str]:
    out = []
    for pat, label in PLACEHOLDER_PATTERNS:
        if re.search(pat, text):
            out.append(label)
    return out


def find_leaks(text: str) -> list[str]:
    out = []
    for pat, label in LEAK_PATTERNS:
        if re.search(pat, text):
            out.append(label)
    return out


def _strip_fences(text: str) -> str:
    blocks = re.findall(r"```[^\n]*\n(.*?)```", text, flags=re.S)
    if blocks:
        return max(blocks, key=len)
    return "\n".join(l for l in text.splitlines() if not l.strip().startswith("```"))


def clean_model_text(text: str, persona=None, min_chars: int = 40, max_chars: int = 6000,
                     truncated: bool = False) -> Verdict:
    """Clean one model reply; reject it if it still is not plausible file content."""
    if not isinstance(text, str):
        return Verdict(False, "", "no text")
    t = text.replace("\r\n", "\n").replace("﻿", "").strip("\n")
    if "```" in t:
        t = _strip_fences(t)
    lines = t.split("\n")
    for _ in range(3):
        if lines and _PREAMBLE_LINE.match(lines[0]) and len(lines) > 2:
            lines.pop(0)
            while lines and not lines[0].strip():
                lines.pop(0)
    for _ in range(4):
        while lines and not lines[-1].strip():
            lines.pop()
        if lines and _TRAILER_LINE.match(lines[-1]) and len(lines) > 2:
            lines.pop()
    if truncated and len(lines) > 3:
        lines.pop()  # the last line was cut off mid-way
    t = "\n".join(l.rstrip() for l in lines).strip("\n")
    if len(t) > max_chars:
        cut = t.rfind("\n", 0, max_chars)
        t = t[: cut if cut > min_chars else max_chars]
    leaks = find_leaks(t)
    if leaks:
        return Verdict(False, t, "leak: " + ", ".join(leaks))
    ph = find_placeholders(t)
    if ph:
        return Verdict(False, t, "placeholder: " + ", ".join(ph))
    if len(t.strip()) < min_chars:
        return Verdict(False, t, "too short")
    if persona is not None:
        t, why = _align_with_persona(t, persona)
        if why:
            return Verdict(False, t, why)
    return Verdict(True, t + "\n")


_IP = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")
_INTERNAL_NAME = re.compile(r"\b([a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.(?:local|internal|corp|lan|intranet|ad|int|office))\b", re.I)


def _align_with_persona(text: str, persona) -> tuple[str, str]:
    """Repair private addresses the model invented; reject invented internal domains."""
    known = persona.all_ips()
    peers = [h.ip for h in persona.peers] or [persona.gateway]
    mapping: dict[str, str] = {}

    def fix(m: "re.Match[str]") -> str:
        s = m.group(1)
        try:
            ip = ipaddress.ip_address(s)
        except ValueError:
            return s
        if not ip.is_private or s in known or s.startswith("127.") or s == "0.0.0.0":
            return s
        if s not in mapping:
            mapping[s] = peers[len(mapping) % len(peers)]
        return mapping[s]

    text = _IP.sub(fix, text)
    for m in _INTERNAL_NAME.finditer(text):
        name = m.group(1).lower()
        if not (name.endswith(persona.internal_domain.lower()) or name.endswith(persona.domain.lower())):
            return text, f"invented internal name {name}"
    for host in re.findall(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\.(?:com|net|org|io|co\.uk|com\.au)\b", text, flags=re.I):
        h = host.lower()
        if h.endswith(persona.domain.lower()) or h.endswith(persona.internal_domain.lower()):
            continue
        if h.endswith(ALLOWED_PUBLIC_SUFFIXES):
            continue
        if h.split(".")[0] in ("www", "mail", "smtp", "vpn", "git", "jira", "wiki", "intranet", "portal", "api"):
            return text, f"invented organisation domain {h}"
    return text, ""


def scan_text(text: str) -> list[str]:
    """All placeholder and leak findings for a finished file."""
    return find_placeholders(text) + find_leaks(text)
