"""Pipeline: the entry point that wires intake, index, cache, query, report.

Contract
--------
``Pipeline()``
    Empty model.

``Pipeline.ingest(rows) -> {"accepted": int, "rejected": int}``
    Normalises a batch once and folds only the accepted observations into the
    index; refused rows never touch the model or its counters.

``Pipeline.query(rows) -> [hit, ...]``
    Answers one decision per accepted query row; malformed queries are skipped
    and counted under ``queries_rejected`` without changing the other results.

``Pipeline.snapshot() -> bytes``
    One compact byte string for the whole model state, independent of the order
    the rows arrived in.

``Pipeline.load(data) -> Pipeline``
    Rebuilds a model from a previous snapshot.

``Pipeline.metrics() -> dict``
    Counter mapping.

``Pipeline.report(truth=None) -> dict``
    :func:`siempipe.report.build` over the last decisions.

``run(rows, queries, truth=None) -> {"decisions", "report", "snapshot",
"bytes"}``
    One-shot helper used by the checks and by ``tools/bench.py``.

The snapshot stores the counter cells and the cache residents only -- the raw
rows are never duplicated -- and every listing is sorted before encoding, so
replaying the same batch in a different order yields the identical bytes.
"""

from __future__ import annotations

from . import cache as cache_module
from . import codec
from . import index as index_module
from . import ingest
from . import query as query_module
from . import report as report_module

HEADER = b"SMP1"
_SECTION_CELLS = 0
_SECTION_CACHE = 1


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
        """Validate the batch once and fold only accepted rows."""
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
        """Answer one decision per accepted query row."""
        rows = list(rows)
        self._hits = query_module.decide(
            self._index, self._cache, rows, self._meter)
        ingest.bump(self._meter, "queries_seen", len(rows))
        ingest.bump(self._meter, "queries_answered", len(self._hits))
        return self._hits

    def metrics(self):
        counters = dict(self._meter)
        counters["entries"] = self._index.entries()
        return counters

    def snapshot(self):
        """Encode counters and cache residents as one order-independent blob."""
        body = codec.encode_sections((
            (_SECTION_CELLS, self._index.rows()),
            (_SECTION_CACHE, self._cache.entries()),
        ))
        return HEADER + body

    @classmethod
    def load(cls, data):
        """Rebuild a pipeline (index + cache) from a snapshot."""
        if not data.startswith(HEADER):
            raise ValueError("bad snapshot header")
        sections, _position = codec.decode_sections(data, len(HEADER))
        pipe = cls()
        for family, value, n, f in sections.get(_SECTION_CELLS, ()):
            pipe._index._stats[(family, value)] = [int(n), int(f)]
            if family == "entity":
                pipe._index._total += int(n)
                pipe._index._positives += int(f)
        revision = pipe._index.revision
        for family, value, n, f in sections.get(_SECTION_CACHE, ()):
            pipe._cache._items[(family, value)] = {
                "stat": {"n": int(n), "f": int(f)}, "revision": revision}
        return pipe

    def report(self, truth=None):
        return report_module.build(self._hits, truth, self.metrics())


def run(rows, queries, truth=None):
    """Ingest a SIEM alert batch, answer the queries and summarise one run."""
    pipe = Pipeline()
    pipe.ingest(rows)
    hits = pipe.query(queries)
    snapshot = pipe.snapshot()
    metrics = pipe.metrics()
    metrics["bytes"] = len(snapshot)
    summary = report_module.build(hits, truth, metrics)
    return {"decisions": hits, "report": summary, "snapshot": snapshot,
            "bytes": len(snapshot)}
