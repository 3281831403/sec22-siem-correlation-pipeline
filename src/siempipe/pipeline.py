"""Pipeline: the entry point that wires intake, index, cache, query, report.

Contract
--------
``Pipeline()``
    Empty model.

``Pipeline.ingest(rows) -> {"accepted": int, "rejected": int}``
    Normalises a batch once and folds the accepted observations into the
    index.  Refused rows never touch the model, so an all-bad batch leaves the
    snapshot and the counters unchanged.

``Pipeline.query(rows) -> [hit, ...]``
    Answers one decision per query row that parses.

``Pipeline.snapshot() -> bytes``
    One deterministic byte string for the whole model state.  Each family
    writes its sorted value table once, followed by the compact counter pairs;
    cache residents travel as a bitmap over that same listing.  The encoding
    never carries raw rows and never depends on arrival order.

``Pipeline.metrics() -> dict``
    Counter mapping.

``Pipeline.report(truth=None) -> dict``
    :func:`siempipe.report.build` over the last decisions.

``Pipeline.load(data) -> Pipeline``
    Rebuild a model from :meth:`snapshot` bytes; a reloaded snapshot reads back
    cell by cell equal to the original.

``run(rows, queries, truth=None) -> {"decisions", "report", "snapshot",
"bytes"}``
    One-shot helper used by the checks and by ``tools/bench.py``.
"""

from __future__ import annotations

from . import cache as cache_module
from . import index as index_module
from . import ingest
from . import query as query_module
from . import report as report_module
from .index import FAMILIES

HEADER = b"SMP2"


def _uv(number):
    """Unsigned LEB128 encoding of one non-negative integer."""
    out = bytearray()
    number = int(number)
    while True:
        bite = number & 0x7F
        number >>= 7
        if number:
            out.append(bite | 0x80)
        else:
            out.append(bite)
            return bytes(out)


def _read_uv(data, position):
    number = 0
    shift = 0
    while True:
        bite = data[position]
        position += 1
        number |= (bite & 0x7F) << shift
        if not bite & 0x80:
            return number, position
        shift += 7


def _text(value):
    raw = value.encode("utf-8")
    return _uv(len(raw)) + raw


def _read_text(data, position):
    length, position = _read_uv(data, position)
    value = data[position:position + length].decode("utf-8")
    return value, position + length


class Pipeline:
    """Model state for one SIEM alert corpus."""

    def __init__(self):
        self._index = index_module.Index()
        self._cache = cache_module.Cache(self._index)
        self._meter = {}
        self._hits = []

    @property
    def index(self):
        return self._index

    @property
    def cache(self):
        return self._cache

    def ingest(self, rows):
        rows = list(rows)
        batch = ingest.ingest_batch(rows, self._meter)
        for record in batch["accepted"]:
            self._index.add(record, self._meter)
        ingest.bump(self._meter, "rows_seen", len(rows))
        ingest.bump(self._meter, "accepted", len(batch["accepted"]))
        ingest.bump(self._meter, "rejected", len(batch["rejected"]))
        return {"accepted": len(batch["accepted"]),
                "rejected": len(batch["rejected"])}

    def query(self, rows):
        rows = list(rows)
        self._hits = query_module.decide(self._index, self._cache, rows,
                                         self._meter)
        ingest.bump(self._meter, "queries_seen", len(rows))
        ingest.bump(self._meter, "queries_answered", len(self._hits))
        return self._hits

    def snapshot(self):
        """Compact, self-describing, order-independent model encoding."""
        cells = self._index.cells()
        residents = {(family, value)
                     for family, value, _n, _f in self._cache.entries()}
        parts = [HEADER]
        for family_id, family in enumerate(FAMILIES):
            values = sorted(value for fam, value, _n, _f in cells
                            if fam == family)
            parts.append(_uv(family_id))
            parts.append(_uv(len(values)))
            present = 0
            body = bytearray()
            for slot, value in enumerate(values):
                parts_slot = _text(value)
                stat = self._index.examine(family, value)
                body += parts_slot
                body += _uv(stat["n"])
                body += _uv(stat["f"])
                if (family, value) in residents:
                    present |= 1 << slot
            parts.append(_uv(present))
            parts.append(bytes(body))
        return b"".join(parts)

    @classmethod
    def load(cls, data):
        if not data.startswith(HEADER):
            raise ValueError("bad snapshot header")
        position = len(HEADER)
        pipe = cls()
        for expected_id, family in enumerate(FAMILIES):
            family_id, position = _read_uv(data, position)
            if family_id != expected_id:
                raise ValueError("bad family ordering")
            count, position = _read_uv(data, position)
            present, position = _read_uv(data, position)
            for slot in range(count):
                value, position = _read_text(data, position)
                seen, position = _read_uv(data, position)
                positives, position = _read_uv(data, position)
                pipe._index._stats[(family, value)] = [seen, positives]
                if present & (1 << slot):
                    pipe._cache._items[(family, value)] = {
                        "n": seen, "f": positives}
        pipe._cache._version = pipe._index.version
        return pipe

    def metrics(self):
        return dict(self._meter)

    def report(self, truth=None):
        self._meter["entries"] = self._index.entries()
        return report_module.build(self._hits, truth, self._meter)


def run(rows, queries, truth=None):
    """Ingest a SIEM alert batch, answer the queries and summarise one run."""
    pipe = Pipeline()
    pipe.ingest(rows)
    hits = pipe.query(queries)
    snapshot = pipe.snapshot()
    summary = pipe.report(truth)
    summary["bytes"] = len(snapshot)
    return {"decisions": hits, "report": summary, "snapshot": snapshot,
            "bytes": len(snapshot)}
