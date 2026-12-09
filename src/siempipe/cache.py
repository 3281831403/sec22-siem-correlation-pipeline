"""Read-through store for index counters.

Contract
--------
``Cache(index, capacity=64)``
    Store in front of the index it is bound to, keyed by ``(family, value)``
    so two families that happen to share a value never collide.

``lookup(family, value, meter=None) -> {"n": int, "f": int} | None``
    Cached counters, or ``None`` on a miss.  One ``query_ops`` unit per call
    plus one ``cache_hits`` / ``cache_misses`` unit.

``store(family, value, stat, meter=None) -> None``
    Keeps a copy of the counters handed in for later reads.  When the store is
    full the oldest resident is retired first; a capacity of zero or one keeps
    a single entry.

``peek(family, value) -> dict | None``
    Reads without touching counters or metrics.

``entries() -> [(family, value, n, f), ...]``
    Current residents in the order they were stored.  Entries cached before the
    index last changed are stale and never listed.

``dump() -> bytes`` / ``Cache.load(data, index) -> Cache``
    Encoding of the residents, sorted so bytes do not depend on store order.

Every resident is validated against :attr:`Index.revision`: folding a new row
advances the index, which instantly retires every entry cached against the old
counter generation, so a read-through can never hand back an outdated count.
"""

from __future__ import annotations

from collections import OrderedDict

from . import codec
from .ingest import bump

DEFAULT_CAPACITY = 64
HEADER = b"SMC1"


class Cache:
    """Front store of per-key counters with FIFO eviction and staleness checks."""

    def __init__(self, index, capacity=DEFAULT_CAPACITY):
        self._index = index
        self._capacity = max(0, int(capacity))
        self._items = OrderedDict()

    def _stale(self, slot):
        return slot["revision"] != getattr(self._index, "revision", 0)

    def _prune(self):
        for key in list(self._items):
            if self._stale(self._items[key]):
                del self._items[key]

    def lookup(self, family, value, meter=None):
        """Return the cached counters for one key, or ``None`` on a miss."""
        bump(meter, "query_ops")
        slot = self._items.get((family, value))
        if slot is None or self._stale(slot):
            if slot is not None:
                del self._items[(family, value)]
            bump(meter, "cache_misses")
            return None
        bump(meter, "cache_hits")
        return dict(slot["stat"])

    def store(self, family, value, stat, meter=None):
        """Cache a copy of ``stat`` for ``(family, value)``."""
        key = (family, value)
        self._items.pop(key, None)
        self._prune()
        if self._capacity == 0:
            # A zero-sized store keeps only the most recent entry, in place.
            self._items.clear()
        elif len(self._items) >= self._capacity:
            self._items.popitem(last=False)
        self._items[key] = {
            "stat": dict(stat),
            "revision": getattr(self._index, "revision", 0),
        }

    def peek(self, family, value):
        """Read one entry without touching counters or metrics."""
        slot = self._items.get((family, value))
        if slot is None or self._stale(slot):
            return None
        return dict(slot["stat"])

    def clear(self):
        self._items.clear()

    def entries(self):
        """Current, non-stale residents in storage order."""
        self._prune()
        return [(family, value, slot["stat"]["n"], slot["stat"]["f"])
                for (family, value), slot in self._items.items()]

    def dump(self, meter=None):
        """Encode the residents; sorted, so the bytes are order-independent."""
        return codec.encode_packet(HEADER, self.entries())

    @classmethod
    def load(cls, data, index):
        """Rebuild a cache bound to ``index`` from the output of :meth:`dump`."""
        rows = codec.decode_packet(data, HEADER)
        instance = cls(index)
        revision = getattr(index, "revision", 0)
        for family, value, n, f in rows:
            instance._items[(family, value)] = {
                "stat": {"n": int(n), "f": int(f)},
                "revision": revision,
            }
        return instance
