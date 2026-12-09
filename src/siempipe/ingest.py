"""Intake: turn raw SIEM alert rows into canonical observations.

Contract
--------
``SCHEMA``
    The canonical key tuple, in order: ``aid`` (str), ``seen`` (int seconds),
    ``entity`` (str), ``index`` (str), ``verdict`` (str), ``rule`` (str),
    ``score`` (int 0..100), ``escalate`` (int 0/1).  ``INDEXES``, ``VERDICTS``
    and ``RULES`` are the accepted code sets.

``normalize_record(raw, meter=None) -> dict``
    Returns a fresh mapping with exactly the keys in :data:`SCHEMA`, text trimmed
    and folded to the canonical casing of its code set.  Raises
    :class:`Rejected` for a row that is not a mapping, that is missing a key,
    that carries the wrong type or a value outside the accepted range.  Every
    rejection carries one of the documented ``missing:`` / ``bad:`` reasons.

``ingest_batch(rows, meter=None) -> {"accepted": [record, ...],
"rejected": [{"index": int, "reason": str}, ...]}``
    Normalises every row once and keeps the ones that parse; the rejected
    listing preserves the input position and the reason for each refusal.

Text fields are trimmed and canonicalised (``index``/``rule``/``entity`` fold to
lower case, ``verdict`` to upper case) so the same observation written in mixed
casing always lands in one counter cell.  Each field read is charged one unit.
"""

from __future__ import annotations

SCHEMA = ('aid', 'seen', 'entity', 'index', 'verdict', 'rule', 'score', 'escalate')
INDEXES = frozenset({"auth", "dns", "proxy", "edr", "cloud", "netflow"})
VERDICTS = frozenset({"BENIGN", "SUSPECT", "HOSTILE", "UNKNOWN"})
RULES = frozenset({"bruteforce", "exfil", "scan", "persistence"})
MAX_BAND = 100
MAX_SEEN = 4_102_444_800
MAX_TEXT = 64


class Rejected(ValueError):
    """Raised when a raw row cannot be turned into a canonical observation."""


def bump(meter, key, n=1):
    """Add ``n`` to ``meter[key]`` when a meter is supplied."""
    if meter is not None:
        meter[key] = meter.get(key, 0) + n


def _text(raw, name, fold):
    value = raw[name]
    if not isinstance(value, str):
        raise Rejected("bad:" + name)
    value = value.strip()
    if fold == "lower":
        value = value.lower()
    elif fold == "upper":
        value = value.upper()
    if not value or len(value) > MAX_TEXT:
        raise Rejected("bad:" + name)
    return value


def _integer(raw, name, low, high=None):
    value = raw[name]
    if not isinstance(value, int) or isinstance(value, bool):
        raise Rejected("bad:" + name)
    if value < low or (high is not None and value > high):
        raise Rejected("bad:" + name)
    return value


def normalize_record(raw, meter=None, charge=True):
    """Check the shape of one raw row and canonicalise its fields.

    ``charge`` selects whether the field reads are billed as ``ingest_ops``;
    the query path validates rows too but must not move the intake budget.
    """
    if not isinstance(raw, dict):
        if charge:
            bump(meter, "ingest_ops", len(SCHEMA))
        raise Rejected("not-a-mapping")
    out = {}
    for name in SCHEMA:
        if charge:
            bump(meter, "ingest_ops")
        if name not in raw:
            raise Rejected("missing:" + name)
    out["aid"] = _text(raw, "aid", None)
    out["seen"] = _integer(raw, "seen", 1, MAX_SEEN)
    out["entity"] = _text(raw, "entity", "lower")
    out["index"] = _text(raw, "index", "lower")
    if out["index"] not in INDEXES:
        raise Rejected("bad:index")
    out["verdict"] = _text(raw, "verdict", "upper")
    if out["verdict"] not in VERDICTS:
        raise Rejected("bad:verdict")
    out["rule"] = _text(raw, "rule", "lower")
    if out["rule"] not in RULES:
        raise Rejected("bad:rule")
    out["score"] = _integer(raw, "score", 0, MAX_BAND)
    out["escalate"] = _integer(raw, "escalate", 0, 1)
    return out


def ingest_batch(rows, meter=None):
    """Normalise a batch of raw rows, keeping the ones that parse."""
    accepted = []
    rejected = []
    for position, raw in enumerate(rows):
        try:
            accepted.append(normalize_record(raw, meter))
        except Rejected as exc:
            rejected.append({"index": position, "reason": str(exc)})
    return {"accepted": accepted, "rejected": rejected}
