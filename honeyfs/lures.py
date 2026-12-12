"""Bait: fake secrets in realistic formats, operator canaries and the manifest.

Every generated secret is random and belongs to nothing. Formats follow the
real thing (AWS access key ids start with AKIA and use the base32 alphabet,
GitHub tokens start with ghp_, and so on) so the bait is worth stealing and
easy to recognise when it is used later.
"""
from __future__ import annotations

import base64
import hashlib
import struct
from dataclasses import dataclass, field
from typing import Any, Optional

from honeyfs.rng import ALNUM, Rng

B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
AWS_SECRET = ALNUM + "/+"
WP_SALT = ALNUM + "!@#$%^&*()-_[]{}<>~`+=,.;:/?|"


def aws_key_id(rng: Rng) -> str:
    return "AKIA" + rng.chars(16, B32)


def aws_secret(rng: Rng) -> str:
    return rng.chars(40, AWS_SECRET)


def github_token(rng: Rng) -> str:
    return "ghp_" + rng.chars(36, ALNUM)


def gitlab_token(rng: Rng) -> str:
    return "glpat-" + rng.chars(20, ALNUM + "_-")


def gitlab_runner_token(rng: Rng) -> str:
    return "glrt-" + rng.chars(20, ALNUM + "_-")


def slack_webhook(rng: Rng) -> str:
    return f"https://hooks.slack.com/services/T{rng.chars(8, B32[:26] + '0123456789')}/B{rng.chars(10, B32[:26] + '0123456789')}/{rng.chars(24, ALNUM)}"


def laravel_key(rng: Rng) -> str:
    return "base64:" + base64.b64encode(rng.bytes_(32)).decode()


def django_secret(rng: Rng) -> str:
    return rng.chars(50, "abcdefghijklmnopqrstuvwxyz0123456789!@#%^&*(-_=+)")


def jwt_like(rng: Rng, sub: str) -> str:
    def b64u(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).decode().rstrip("=")
    head = b64u(b'{"alg":"HS256","typ":"JWT"}')
    body = b64u(('{"sub":"%s","iat":%d}' % (sub, 1700000000 + rng.randint(0, 50000000))).encode())
    return f"{head}.{body}.{b64u(rng.bytes_(32))}"


def wp_salt(rng: Rng) -> str:
    return rng.chars(64, WP_SALT).replace("'", "-").replace("\\", "/")


def docker_auth(user: str, password: str) -> str:
    return base64.b64encode(f"{user}:{password}".encode()).decode()


def unattend_password(password: str, kind: str = "AdministratorPassword") -> str:
    """Encode a password the way Windows Setup stores it with PlainText=false."""
    return base64.b64encode((password + kind).encode("utf-16-le")).decode()


# -- SSH keys ---------------------------------------------------------------
# Ed25519 public key derivation (RFC 8032), used so the throwaway private key
# and its .pub file are a matching pair.
_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BY = 4 * pow(5, _P - 2, _P) % _P
_B = (_xrecover(_BY), _BY)


def _edwards(P, Q):
    x1, y1 = P
    x2, y2 = Q
    x3 = (x1 * y2 + x2 * y1) * pow(1 + _D * x1 * x2 * y1 * y2, _P - 2, _P)
    y3 = (y1 * y2 + x1 * x2) * pow(1 - _D * x1 * x2 * y1 * y2, _P - 2, _P)
    return (x3 % _P, y3 % _P)


def _scalarmult(P, e: int):
    Q = (0, 1)
    while e > 0:
        if e & 1:
            Q = _edwards(Q, P)
        P = _edwards(P, P)
        e >>= 1
    return Q


def ed25519_public(seed: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = 2 ** 254 + sum(2 ** i * ((h[i // 8] >> (i % 8)) & 1) for i in range(3, 254))
    x, y = _scalarmult(_B, a)
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))


def _sshstr(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def _mpint(n: int) -> bytes:
    if n == 0:
        return _sshstr(b"")
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return _sshstr(b)


def _openssh_private(keytype: bytes, pub_blob: bytes, priv_fields: bytes, comment: str, rng: Rng) -> str:
    check = rng.getrandbits(32)
    body = struct.pack(">II", check, check) + _sshstr(keytype) + priv_fields + _sshstr(comment.encode())
    pad = 1
    while len(body) % 8:
        body += bytes([pad])
        pad += 1
    blob = (b"openssh-key-v1\x00" + _sshstr(b"none") + _sshstr(b"none") + _sshstr(b"")
            + struct.pack(">I", 1) + _sshstr(pub_blob) + _sshstr(body))
    b64 = base64.b64encode(blob).decode()
    lines = [b64[i:i + 70] for i in range(0, len(b64), 70)]
    return "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END OPENSSH PRIVATE KEY-----\n"


def ed25519_keypair(rng: Rng, comment: str) -> tuple[str, str]:
    """Freshly generated throwaway Ed25519 key in OpenSSH format, and its .pub line."""
    seed = rng.bytes_(32)
    pub = ed25519_public(seed)
    pub_blob = _sshstr(b"ssh-ed25519") + _sshstr(pub)
    priv = _sshstr(pub) + _sshstr(seed + pub)
    private = _openssh_private(b"ssh-ed25519", pub_blob, priv, comment, rng)
    public = f"ssh-ed25519 {base64.b64encode(pub_blob).decode()} {comment}\n"
    return private, public


_P256 = 2 ** 256 - 2 ** 224 + 2 ** 192 + 2 ** 96 - 1
_N256 = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_G256 = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
         0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def _p256_add(P, Q):
    if P is None:
        return Q
    if Q is None:
        return P
    if P[0] == Q[0]:
        if (P[1] + Q[1]) % _P256 == 0:
            return None
        lam = (3 * P[0] * P[0] - 3) * pow(2 * P[1], -1, _P256) % _P256
    else:
        lam = (Q[1] - P[1]) * pow(Q[0] - P[0], -1, _P256) % _P256
    x = (lam * lam - P[0] - Q[0]) % _P256
    return (x, (lam * (P[0] - x) - P[1]) % _P256)


def ecdsa_p256_keypair(rng: Rng, comment: str) -> tuple[str, str]:
    """Freshly generated throwaway ECDSA P-256 key in OpenSSH format, and its .pub line."""
    d = rng.randrange(1, _N256)
    R, Q, e = None, _G256, d
    while e:
        if e & 1:
            R = _p256_add(R, Q)
        Q = _p256_add(Q, Q)
        e >>= 1
    point = b"\x04" + R[0].to_bytes(32, "big") + R[1].to_bytes(32, "big")
    pub_blob = _sshstr(b"ecdsa-sha2-nistp256") + _sshstr(b"nistp256") + _sshstr(point)
    priv = _sshstr(b"nistp256") + _sshstr(point) + _mpint(d)
    private = _openssh_private(b"ecdsa-sha2-nistp256", pub_blob, priv, comment, rng)
    public = f"ecdsa-sha2-nistp256 {base64.b64encode(pub_blob).decode()} {comment}\n"
    return private, public


def _is_probable_prime(n: int, rng: Rng, rounds: int = 24) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = rng.randrange(2, n - 2)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _small_primes(limit: int = 4000) -> list:
    sieve = bytearray([1]) * limit
    sieve[0:2] = b"\x00\x00"
    for i in range(2, int(limit ** 0.5) + 1):
        if sieve[i]:
            sieve[i * i::i] = bytearray(len(sieve[i * i::i]))
    return [i for i in range(3, limit) if sieve[i]]


_SMALL = _small_primes()


def _prime(bits: int, rng: Rng) -> int:
    while True:
        c = rng.getrandbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        # walk odd numbers from c, skipping those with a small factor
        for k in range(0, 2000, 2):
            n = c + k
            if any(n % p == 0 for p in _SMALL):
                continue
            if _is_probable_prime(n, rng, rounds=12):
                return n


def rsa_keypair(rng: Rng, comment: str, bits: int = 2048) -> tuple[str, str]:
    """Freshly generated throwaway RSA key in OpenSSH format, and its .pub line."""
    e = 65537
    while True:
        p, q = _prime(bits // 2, rng), _prime(bits // 2, rng)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if phi % e:
            break
    n = p * q
    d = pow(e, -1, phi)
    iqmp = pow(q, -1, p)
    pub_blob = _sshstr(b"ssh-rsa") + _mpint(e) + _mpint(n)
    priv = _mpint(n) + _mpint(e) + _mpint(d) + _mpint(iqmp) + _mpint(p) + _mpint(q)
    private = _openssh_private(b"ssh-rsa", pub_blob, priv, comment, rng)
    public = f"ssh-rsa {base64.b64encode(pub_blob).decode()} {comment}\n"
    return private, public


# -- canaries and the manifest ---------------------------------------------
@dataclass
class Canaries:
    aws: list = field(default_factory=list)      # [{"access_key_id":..., "secret_access_key":...}]
    urls: list = field(default_factory=list)
    dns: list = field(default_factory=list)
    tokens: list = field(default_factory=list)   # [{"name":..., "value":...}]
    place: dict = field(default_factory=dict)    # kind -> list of lure kinds allowed

    @classmethod
    def load(cls, path: Optional[str]) -> "Canaries":
        if not path:
            return cls()
        import json
        import yaml
        with open(path, encoding="utf-8") as f:
            text = f.read()
        raw = json.loads(text) if path.endswith(".json") else yaml.safe_load(text)
        raw = raw or {}
        c = cls(
            aws=list(raw.get("aws", []) or []),
            urls=[str(u) for u in raw.get("urls", []) or []],
            dns=[str(d) for d in raw.get("dns", []) or []],
            tokens=list(raw.get("tokens", []) or []),
            place=dict(raw.get("place", {}) or {}),
        )
        for k in c.aws:
            if not {"access_key_id", "secret_access_key"} <= set(k):
                raise ValueError("each aws canary needs access_key_id and secret_access_key")
        for t in c.tokens:
            if "value" not in t:
                raise ValueError("each token canary needs a value")
        return c

    def allowed(self, kind: str, lure: str) -> bool:
        spots = self.place.get(kind)
        return True if not spots else lure in spots


class LureBook:
    """Hands out secrets for lures, preferring operator canaries, and records them."""

    def __init__(self, rng: Rng, canaries: Canaries) -> None:
        self.rng = rng
        self.c = canaries
        self.records: list[dict[str, Any]] = []
        self._aws_i = 0
        self._url_i = 0
        self._dns_i = 0
        self._tok_i = 0

    def record(self, path: str, kind: str, values: dict, canary: bool = False) -> None:
        self.records.append({"path": path, "kind": kind, "canary": canary, "values": values})

    def aws(self, lure: str) -> tuple[str, str, bool]:
        if self.c.aws and self.c.allowed("aws", lure):
            k = self.c.aws[self._aws_i % len(self.c.aws)]
            self._aws_i += 1
            return k["access_key_id"], k["secret_access_key"], True
        return aws_key_id(self.rng), aws_secret(self.rng), False

    def url(self, lure: str, default: str) -> tuple[str, bool]:
        if self.c.urls and self.c.allowed("url", lure):
            u = self.c.urls[self._url_i % len(self.c.urls)]
            self._url_i += 1
            return u, True
        return default, False

    def dns(self, lure: str, default: str) -> tuple[str, bool]:
        if self.c.dns and self.c.allowed("dns", lure):
            d = self.c.dns[self._dns_i % len(self.c.dns)]
            self._dns_i += 1
            return d, True
        return default, False

    def token(self, lure: str, default: str) -> tuple[str, bool]:
        if self.c.tokens and self.c.allowed("token", lure):
            t = self.c.tokens[self._tok_i % len(self.c.tokens)]
            self._tok_i += 1
            return str(t["value"]), True
        return default, False

    def password(self, persona) -> str:
        return self.rng.pick(persona.extra["passwords"])
