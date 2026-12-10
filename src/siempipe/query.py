"""Decision scoring: decide which observations are worth a hit.

Contract
--------
``score_record(index, cache, record, meter=None) -> (float, [[family, value], ...])``
    The score of one canonical record together with the five keys it used.

``decide(index, cache, records, meter=None) -> [{"aid", "flag", "score",
"keys"}, ...]``
    One entry per query row that parses; a record is flagged once its score
    reaches :data:`HIT_THRESHOLD`.  Rows that fail intake are skipped and
    counted under ``queries_rejected`` without touching any other decision.

Every family contributes one reading.  The counter for a key is taken from the
read-through cache when it is warm and pulled from the index on a miss.  One
answered row is charged four ``query_ops`` units for the five-key decision,
and every cache miss adds one more unit together with an ``index_probes``;
hits and misses are always tallied.  The five positive rates are
Laplace-smoothed towards the index prior and averaged, which keeps sparse keys
from dominating a decision.
"""

from __future__ import annotations

from .ingest import Rejected, bump, normalize_record
from .index import FAMILIES, key_of

FLAG_BUDGET = 0.22
HIT_THRESHOLD = 0.334
_SMOOTHING = 2.5


def _reading(index, cache, family, value, meter):
    """Cached counters for one key, falling back to the index on a miss."""
    stat = cache.lookup(family, value, meter)
    if stat is None:
        bump(meter, "query_ops")
        bump(meter, "index_probes")
        stat = index.examine(family, value, meter)
        cache.store(family, value, stat, meter)
    return int(stat["n"]), int(stat["f"])


def score_record(index, cache, record, meter=None):
    """Average the smoothed positive rates of the record's five keys."""
    prior = index.prior()
    keys = []
    total = 0.0
    bump(meter, "query_ops", 4)
    for family in FAMILIES:
        value = key_of(family, record)
        keys.append([family, value])
        seen, positives = _reading(index, cache, family, value, meter)
        rate = (positives + _SMOOTHING * prior) / (seen + _SMOOTHING)
        total += rate
    return total / len(FAMILIES), keys


def decide(index, cache, records, meter=None):
    """Flag every record whose smoothed positive rate clears the threshold."""
    hits = []
    for raw in records:
        try:
            record = normalize_record(raw)
        except Rejected:
            bump(meter, "queries_rejected")
            continue
        score, keys = score_record(index, cache, record, meter)
        hits.append({"aid": record["aid"], "flag": score >= HIT_THRESHOLD,
                     "score": score, "keys": keys})
    return hits
