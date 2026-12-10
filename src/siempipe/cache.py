"""Read-through store for index counters.

Contract
--------
``Cache(index, capacity=64)``
    Store in front of the index it is bound to, keyed by the ``(family,
    value)`` pair the caller looked up.

``lookup(family, value, meter=None) -> {"n": int, "f": int} | None``
    Cached counters, or ``None`` when the value is absent from the cache.
    Every call tallies ``cache_hits`` / ``cache_misses``; the surrounding
    decision owns the ``query_ops`` charging.

``store(family, value, stat, meter=None) -> None``
    Keeps the counters handed in for later reads, evicting the oldest resident
    once the capacity is reached.

``peek(family, value) -> dict | None``
    Reads without touching counters or metrics.

``entries() -> [(family, value, n, f), ...]``
    Current residents in a stable, order-independent listing.

``dump() -> bytes`` / ``Cache.load(data, index) -> Cache``
    Encoding of the residents.

The store invalidates itself the moment the bound index grows: a resident can
only agree with the index while no row has been folded since it was stored, so
every :class:`~siempipe.index.Index` change bumps a version the cache checks
before each read.  Capacity zero is clamped to one resident so the store always
has somewhere to put a fresh reading.
"""

from __future__ import annotations

import json

from collections import OrderedDict

from .ingest import bump

DEFAULT_CAPACITY = 64
HEADER = b"SMC1"


class Cache:
    """Front store of per-key counters bound to one index."""

    def __init__(self, index, capacity=DEFAULT_CAPACITY):
        self._index = index
        self._capacity = max(1, int(capacity))
        self._items = OrderedDict()
        self._version = getattr(index, "version", 0)

    def _invalidate_if_stale(self):
        """Drop every resident once the bound index has changed."""
        current = getattr(self._index, "version", 0)
        if current != self._version:
            self._items.clear()
            self._version = current

    def lookup(self, family, value, meter=None):
        self._invalidate_if_stale()
        slot = self._items.get((family, value))
        if slot is None:
            bump(meter, "cache_misses")
            return None
        self._items.move_to_end((family, value))
        bump(meter, "cache_hits")
        return slot

    def store(self, family, value, stat, meter=None):
        self._invalidate_if_stale()
        key = (family, value)
        if key in self._items:
            self._items.move_to_end(key)
        self._items[key] = stat
        while len(self._items) > self._capacity:
            self._items.popitem(last=False)

    def peek(self, family, value):
        self._invalidate_if_stale()
        slot = self._items.get((family, value))
        return None if slot is None else dict(slot)

    def clear(self):
        self._items.clear()

    def entries(self):
        self._invalidate_if_stale()
        return sorted(
            (family, value, int(stat["n"]), int(stat["f"]))
            for (family, value), stat in self._items.items()
        )

    def dump(self, meter=None):
        payload = [list(row) for row in self.entries()]
        return HEADER + json.dumps(payload, separators=(",", ":")).encode("utf-8")

    @classmethod
    def load(cls, data, index):
        if not data.startswith(HEADER):
            raise ValueError("bad cache header")
        payload = json.loads(data[len(HEADER):].decode("utf-8"))
        instance = cls(index)
        for family, value, n, f in payload:
            instance._items[(family, value)] = {"n": int(n), "f": int(f)}
        return instance
