"""Timestamps that look like a machine with a history.

System files sit around the install date, package files at package build
dates, configuration edits later, user files in working hours in the persona's
time zone, and logs close to "now" with older rotations behind them.
"""
from __future__ import annotations

import datetime as dt
from typing import Optional

from honeyfs.rng import Rng

DAY = 86400

try:  # zoneinfo needs tz data; Windows hosts may lack it
    from zoneinfo import ZoneInfo
except Exception:  # pragma: no cover
    ZoneInfo = None  # type: ignore


class Zone:
    """Time zone with DST when tz data is available, fixed offset otherwise."""

    def __init__(self, name: str, fallback_minutes: int) -> None:
        self.name = name
        self.fallback = dt.timezone(dt.timedelta(minutes=fallback_minutes))
        self.tz: Optional[dt.tzinfo] = None
        if ZoneInfo is not None:
            try:
                self.tz = ZoneInfo(name)
            except Exception:
                self.tz = None

    def local(self, ts: float) -> dt.datetime:
        return dt.datetime.fromtimestamp(ts, tz=self.tz or self.fallback)

    def offset_str(self, ts: float) -> str:
        d = self.local(ts)
        off = d.utcoffset() or dt.timedelta(0)
        mins = int(off.total_seconds() // 60)
        sign = "+" if mins >= 0 else "-"
        mins = abs(mins)
        return f"{sign}{mins // 60:02d}{mins % 60:02d}"

    def abbrev(self, ts: float) -> str:
        name = self.local(ts).tzname() or "UTC"
        return name

    def to_ts(self, d: dt.datetime) -> int:
        if d.tzinfo is None:
            d = d.replace(tzinfo=self.tz or self.fallback)
        return int(d.timestamp())


def date_to_ts(d: dt.date) -> int:
    return int(dt.datetime(d.year, d.month, d.day, tzinfo=dt.timezone.utc).timestamp())


class Clock:
    """Seeded timestamp factory bound to one persona's history."""

    def __init__(self, rng: Rng, zone: Zone, install_ts: int, now: int, boot_ts: int,
                 updates: list[int]) -> None:
        self.rng = rng
        self.zone = zone
        self.install = install_ts
        self.now = now
        self.boot = boot_ts
        self.updates = sorted(updates)

    def jitter(self, ts: int, spread: int) -> int:
        return int(ts + self.rng.randint(0, max(1, spread)))

    def at_install(self, spread: int = 2400) -> int:
        """System files written by the installer (within the first hour)."""
        return self.jitter(self.install, spread)

    def package_build(self, before: Optional[int] = None) -> int:
        """Package build date: days or weeks before it was installed."""
        anchor = before if before is not None else self.rng.pick(self.updates or [self.install])
        return int(anchor - self.rng.randint(3, 75) * DAY - self.rng.randint(0, DAY))

    def update(self) -> int:
        """A moment during one of the package update sessions."""
        base = self.rng.pick(self.updates or [self.install])
        return self.jitter(base, 1800)

    def working(self, start: Optional[int] = None, end: Optional[int] = None,
                recent_bias: float = 1.0) -> int:
        """A plausible time someone saved a file: weekday, office hours, local time."""
        start = self.install + DAY if start is None else start
        end = self.now - 600 if end is None else end
        if end <= start:
            end = start + DAY
        for _ in range(50):
            frac = self.rng.random() ** (1.0 / recent_bias) if recent_bias != 1.0 else self.rng.random()
            ts = int(start + (end - start) * frac)
            d = self.zone.local(ts)
            if d.weekday() >= 5 and self.rng.random() > 0.08:
                continue
            hour = int(self.rng.triangular(7.6, 18.8, 11.5))
            minute = self.rng.randint(0, 59)
            second = self.rng.randint(0, 59)
            cand = d.replace(hour=min(hour, 23), minute=minute, second=second)
            out = int(cand.timestamp())
            if start <= out <= end:
                return out
        return int(start + (end - start) * self.rng.random())

    def config_edit(self) -> int:
        return self.working(self.install + DAY // 2, self.now - DAY)

    def recent(self, max_age: int = 3 * DAY) -> int:
        return int(self.now - self.rng.randint(30, max(60, max_age)))

    def since_boot(self) -> int:
        return int(self.boot + self.rng.randint(5, 240))

    def rotation(self, n: int, hour: int = 0, minute: int = 0) -> int:
        """End time of the n-th older rotated log (daily or weekly rotation at a fixed local time)."""
        d = self.zone.local(self.now - n * DAY)
        cand = d.replace(hour=hour, minute=minute, second=self.rng.randint(0, 59))
        ts = int(cand.timestamp())
        if ts > self.now:
            ts -= DAY
        return ts
