"""Decision scoring: decide which observations are worth a hit.

Contract
--------
``score_record(index, cache, record, meter=None) -> (float, [[family, value], ...])``
    The escalation probability of one canonical record together with the five
    keys it used, one ``[family, value]`` pair per :data:`index.FAMILIES`
    member.

``decide(index, cache, records, meter=None) -> [{"aid", "flag", "score",
"keys"}, ...]``
    One entry per input record; a record is flagged once its probability
    reaches :data:`HIT_THRESHOLD`.

The scorer is a smoothed naive Bayes model over the five attribute families the
index already counts.  Per-family likelihoods combine the index prior with
Laplace smoothing, so a key the index has never seen falls back to the global
rate instead of poisoning the score.  Every family read goes through the
read-through cache, so one record costs five index probes at most.
"""

from __future__ import annotations

import math

from .index import FAMILIES, key_of
from .ingest import bump, normalize_record

FLAG_BUDGET = 0.22
HIT_THRESHOLD = 0.5
ALPHA = 1.0
PRIOR_STRENGTH = 50.0


def _read(index, cache, family, value, meter):
    """Read one counter through the cache, populating it on a miss."""
    stat = cache.lookup(family, value, meter)
    if stat is None:
        bump(meter, "index_probes")
        stat = index.examine(family, value, meter)
        cache.store(family, value, stat, meter)
    return stat["n"], stat["f"]


def _family_cardinality(index):
    """Distinct values per family, used as the Laplace denominator."""
    counts = {family: 0 for family in FAMILIES}
    for family, _value in index.keys():
        counts[family] += 1
    return counts


def score_record(index, cache, record, meter=None):
    """Return the smoothed escalation probability and the five keys used."""
    total, positives = index.totals()
    prior_p = index.prior(PRIOR_STRENGTH)
    cardinality = _family_cardinality(index)
    log_odds = math.log(prior_p / (1.0 - prior_p))
    keys = []
    for family in FAMILIES:
        value = key_of(family, record)
        keys.append([family, value])
        seen, flagged = _read(index, cache, family, value, meter)
        positive_like = (flagged + ALPHA) / (
            positives + ALPHA * cardinality[family])
        negative_like = (seen - flagged + ALPHA) / (
            (total - positives) + ALPHA * cardinality[family])
        log_odds += math.log(positive_like / negative_like)
    probability = 1.0 / (1.0 + math.exp(-log_odds))
    return probability, keys


def decide(index, cache, records, meter=None):
    """Flag every record whose escalation probability reaches the threshold."""
    hits = []
    for raw in records:
        try:
            record = normalize_record(raw, charge=False)
        except Exception:
            bump(meter, "queries_rejected")
            continue
        score, keys = score_record(index, cache, record, meter)
        hits.append({
            "aid": record["aid"],
            "flag": score >= HIT_THRESHOLD,
            "score": score,
            "keys": keys,
        })
    return hits
