"""Reporting: fold decisions and counters into one summary mapping.

Contract
--------
``FIELDS``
    Every name :func:`build` is expected to carry: ingest, query, cache, index,
    quality and identity counters.

``build(hits, truth=None, metrics=None) -> dict``
    ``truth`` maps ``aid`` to ``0``/``1``; ``metrics`` is the pipeline counter
    mapping.  ``digest`` covers the decisions in arrival order, so two runs with
    identical flags publish the same digest.  When ``truth`` is omitted the
    confusion-matrix and rate fields are reported as zero rather than guessed.

``render(summary) -> str``
    One line per field in :data:`FIELDS`, stable given the same mapping.

The summary is pasted into handover notes, so every operational field the
pipeline meters is reflected here in one fixed ordering.
"""

from __future__ import annotations

import hashlib

FIELDS = (
    "rows_seen", "accepted", "rejected",
    "queries_seen", "queries_answered", "queries_rejected",
    "flagged", "true_positives", "false_positives", "false_negatives",
    "true_negatives", "recall", "precision", "f1",
    "ingest_ops", "index_ops", "query_ops",
    "cache_hits", "cache_misses", "index_probes",
    "entries", "bytes", "digest",
)


def build(hits, truth=None, metrics=None):
    """Build the operational summary for ``hits``."""
    metrics = metrics or {}
    truth = truth or {}
    digest = hashlib.sha256(
        "|".join("%s:%d" % (hit["aid"], 1 if hit.get("flag") else 0)
                 for hit in hits).encode("utf-8")
    ).hexdigest()

    flagged = 0
    true_positives = false_positives = false_negatives = true_negatives = 0
    for hit in hits:
        flag = bool(hit.get("flag"))
        wanted = int(truth.get(hit["aid"], 0))
        flagged += int(flag)
        if flag and wanted:
            true_positives += 1
        elif flag:
            false_positives += 1
        elif wanted:
            false_negatives += 1
        else:
            true_negatives += 1

    recall = (true_positives / (true_positives + false_negatives)
              if true_positives + false_negatives else 0.0)
    precision = (true_positives / (true_positives + false_positives)
                 if true_positives + false_positives else 0.0)
    f1 = (2.0 * recall * precision / (recall + precision)
          if recall + precision else 0.0)

    return {
        "rows_seen": int(metrics.get("rows_seen", 0)),
        "accepted": int(metrics.get("accepted", 0)),
        "rejected": int(metrics.get("rejected", 0)),
        "queries_seen": int(metrics.get("queries_seen", 0)),
        "queries_answered": int(metrics.get("queries_answered", 0)),
        "queries_rejected": int(metrics.get("queries_rejected", 0)),
        "flagged": flagged,
        "true_positives": true_positives,
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "true_negatives": true_negatives,
        "recall": recall,
        "precision": precision,
        "f1": f1,
        "ingest_ops": int(metrics.get("ingest_ops", 0)),
        "index_ops": int(metrics.get("index_ops", 0)),
        "query_ops": int(metrics.get("query_ops", 0)),
        "cache_hits": int(metrics.get("cache_hits", 0)),
        "cache_misses": int(metrics.get("cache_misses", 0)),
        "index_probes": int(metrics.get("index_probes", 0)),
        "entries": int(metrics.get("entries", 0)),
        "bytes": int(metrics.get("bytes", 0)),
        "digest": digest,
    }


def render(summary):
    """Render a summary as text, one stable line per field."""
    return "\n".join("%s=%s" % (name, summary.get(name))
                     for name in FIELDS if name in summary)
