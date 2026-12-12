"""Seeded random numbers.

Every value that varies between deployments comes from here. Each part of the
generator asks for its own stream by label, so adding a new feature does not
shift the values that other parts produce for the same seed.
"""
from __future__ import annotations

import hashlib
import random
import string
from typing import Sequence, TypeVar

T = TypeVar("T")

ALNUM = string.ascii_letters + string.digits
UPPER_ALNUM = string.ascii_uppercase + string.digits
HASH64 = "./" + string.digits + string.ascii_uppercase + string.ascii_lowercase
B64 = string.ascii_uppercase + string.ascii_lowercase + string.digits + "+/"


class Rng(random.Random):
    """random.Random with a stable label-derived child stream."""

    def __init__(self, seed: object, label: str = "root") -> None:
        self.base_seed = str(seed)
        self.label = label
        digest = hashlib.sha256(f"{self.base_seed}\x00{label}".encode()).digest()
        super().__init__(int.from_bytes(digest, "big"))

    def child(self, label: str) -> "Rng":
        return Rng(self.base_seed, f"{self.label}/{label}")

    def pick(self, seq: Sequence[T]) -> T:
        if not seq:
            raise ValueError("pick from an empty sequence")
        return seq[self.randrange(len(seq))]

    def weighted(self, items: Sequence[tuple[T, float]]) -> T:
        total = sum(w for _, w in items)
        x = self.random() * total
        for item, w in items:
            x -= w
            if x <= 0:
                return item
        return items[-1][0]

    def chars(self, n: int, alphabet: str = ALNUM) -> str:
        return "".join(alphabet[self.randrange(len(alphabet))] for _ in range(n))

    def hexstr(self, n: int) -> str:
        return self.chars(n, "0123456789abcdef")

    def bytes_(self, n: int) -> bytes:
        return bytes(self.getrandbits(8) for _ in range(n))

    def subset(self, seq: Sequence[T], k: int) -> list[T]:
        k = max(0, min(k, len(seq)))
        return self.sample(list(seq), k)

    def chance(self, p: float) -> bool:
        return self.random() < p

    def uuid4(self) -> str:
        h = self.hexstr(32)
        variant = "89ab"[self.randrange(4)]
        return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-{variant}{h[17:20]}-{h[20:32]}"
