"""Attribute counters over the accepted SIEM alert rows.

Contract
--------
``FAMILIES``
    Ordered tuple of the five attribute families: ``(entity, index, verdict,
    rule, band)``.

``band_of(score) -> str`` and ``key_of(family, record) -> str``
    Map a canonical observation to the value used for one family.

``Index.add(record, meter=None) -> None``
    Fold one canonical record into the counters, one cell per family.  Every
    add advances :attr:`revision`, which the cache uses to retire stale entries.

``Index.examine(family, value, meter=None) -> {"n": int, "f": int}``
    Sighting and positive counts for one key, ``{"n": 0, "f": 0}`` when the key
    was never seen.

``Index.prior() -> float``
    The smoothed positive rate over the rows folded in so far.

``Index.entries() -> int`` and ``Index.keys() -> [(family, value), ...]``
    Current footprint of the counters.

``Index.dump() -> bytes`` / ``Index.load(data) -> Index``
    Order-independent encoding of the counters.

Rows are folded once per family, so an add is charged one ``index_ops`` unit per
family (five for the canonical schema).  Only the counters are retained: the
raw rows are never copied into the model, which keeps the snapshot small.
"""

from __future__ import annotations

from . import codec
from .ingest import bump

FAMILIES = ('entity', 'index', 'verdict', 'rule', 'band')
FIELD = {"entity": "entity", "index": "index", "verdict": "verdict",
         "rule": "rule", "band": "score"}
CONF_BANDS = (40, 70, 90)
HEADER = b"SMX1"


def band_of(value):
    """Bucket the score reading into one of ``g0``..``g3``."""
    for position, edge in enumerate(CONF_BANDS):
        if value < edge:
            return "g" + str(position)
    return "g3"


def key_of(family, record):
    """Value of ``family`` for a canonical record."""
    if family == "band":
        return band_of(record["score"])
    return record[FIELD[family]]


class Index:
    """Counters keyed by ``(family, value)`` without retaining the rows."""

    def __init__(self):
        self._stats = {}
        self._total = 0
        self._positives = 0
        self.revision = 0

    def add(self, record, meter=None):
        """Fold one canonical record into the five family counters."""
        label = record.get("escalate", 0)
        if not isinstance(label, int) or isinstance(label, bool):
            label = 0
        for family in FAMILIES:
            bump(meter, "index_ops")
            value = key_of(family, record)
            cell = self._stats.get((family, value))
            if cell is None:
                cell = [0, 0]
                self._stats[(family, value)] = cell
            cell[0] += 1
            cell[1] += label
        self._total += 1
        self._positives += label
        self.revision += 1

    def examine(self, family, value, meter=None):
        """Sighting and positive counts for one key."""
        cell = self._stats.get((family, value))
        if cell is None:
            return {"n": 0, "f": 0}
        return {"n": int(cell[0]), "f": int(cell[1])}

    def totals(self):
        """Return ``(row_count, positive_count)`` over the folded rows."""
        return self._total, self._positives

    def prior(self, mu=1.0):
        """Smoothed positive rate; the empty index starts neutral at 0.5."""
        return (self._positives + mu) / (self._total + 2.0 * mu)

    def entries(self):
        return len(self._stats)

    def keys(self):
        return list(self._stats)

    def rows(self):
        """All counter cells as ``[(family, value, n, f), ...]``."""
        return [(family, value, cell[0], cell[1])
                for (family, value), cell in self._stats.items()]

    def dump(self, meter=None):
        """Encode the counters; bytes do not depend on insertion order."""
        return codec.encode_packet(HEADER, self.rows())

    @classmethod
    def load(cls, data):
        """Rebuild an index from the output of :meth:`dump`."""
        rows = codec.decode_packet(data, HEADER)
        instance = cls()
        for family, value, n, f in rows:
            instance._stats[(family, value)] = [int(n), int(f)]
            # Each folded row is counted once per family, so only the entity
            # family restores the true row / positive totals.
            if family == "entity":
                instance._total += int(n)
                instance._positives += int(f)
        return instance
