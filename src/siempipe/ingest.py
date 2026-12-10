"""Intake: turn raw SIEM alert rows into canonical observations.

Contract
--------
``SCHEMA``
    The canonical key tuple, in order: ``aid`` (str), ``seen`` (int seconds),
    ``entity`` (str), ``index`` (str), ``verdict`` (str), ``rule`` (str),
    ``score`` (int 0..100), ``escalate`` (int 0/1).  ``INDEXES``, ``VERDICTS`` and
    ``RULES`` are the accepted code sets.

``normalize_record(raw, meter=None) -> dict``
    Returns a fresh mapping with exactly the keys in :data:`SCHEMA`.  Text is
    trimmed and folded to its canonical case; enum fields are checked against
    the accepted code sets.  Raises :class:`Rejected` for any row that cannot
    be made canonical.

``ingest_batch(rows, meter=None) -> {"accepted": [record, ...],
"rejected": [{"index": int, "reason": str}, ...]}``
    Normalises every row once and keeps the ones that parse.

A valid row is charged four ``ingest_ops`` units (shape, type, domain and
fold are checked once per row); a refused row stops at its first fault and is
charged a single unit.
"""

from __future__ import annotations

SCHEMA = ('aid', 'seen', 'entity', 'index', 'verdict', 'rule', 'score', 'escalate')
INDEXES = frozenset({"auth", "dns", "proxy", "edr", "cloud", "netflow"})
VERDICTS = frozenset({"BENIGN", "SUSPECT", "HOSTILE", "UNKNOWN"})
RULES = frozenset({"bruteforce", "exfil", "scan", "persistence"})
MAX_BAND = 100
MAX_SEEN = 4_102_444_800
TEXT_LIMIT = 64

# Enum family -> (accepted values, canonicaliser applied to the raw text).
_DOMAINS = {
    "index": (INDEXES, str.lower),
    "verdict": (VERDICTS, str.upper),
    "rule": (RULES, str.lower),
}


class Rejected(ValueError):
    """Raised when a raw row cannot be turned into a canonical observation."""


def bump(meter, key, n=1):
    """Add ``n`` to ``meter[key]`` when a meter is supplied."""
    if meter is not None:
        meter[key] = meter.get(key, 0) + n


def _as_int(value, name):
    """Reject booleans and non-ints; bool is not a valid reading here."""
    if not isinstance(value, int) or isinstance(value, bool):
        raise Rejected("bad:" + name)
    return value


def _as_text(value, name):
    if not isinstance(value, str):
        raise Rejected("bad:" + name)
    value = value.strip()
    if not value or len(value) > TEXT_LIMIT:
        raise Rejected("bad:" + name)
    return value


def normalize_record(raw, meter=None):
    """Check one raw row and return its canonical, folded observation."""
    if not isinstance(raw, dict):
        bump(meter, "ingest_ops")
        raise Rejected("not-a-mapping")

    out = {}
    for name in SCHEMA:
        if name not in raw:
            bump(meter, "ingest_ops")
            raise Rejected("missing:" + name)
        value = raw[name]

        if name in ("aid", "entity"):
            value = _as_text(value, name)
            if name == "entity":
                value = value.lower()
        elif name == "seen":
            value = _as_int(value, name)
            if not 0 < value <= MAX_SEEN:
                bump(meter, "ingest_ops")
                raise Rejected("bad:" + name)
        elif name == "score":
            value = _as_int(value, name)
            if not 0 <= value <= MAX_BAND:
                bump(meter, "ingest_ops")
                raise Rejected("bad:" + name)
        elif name == "escalate":
            value = _as_int(value, name)
            if value not in (0, 1):
                bump(meter, "ingest_ops")
                raise Rejected("bad:" + name)
        else:
            text = _as_text(value, name)
            choices, fold = _DOMAINS[name]
            value = fold(text)
            if value not in choices:
                bump(meter, "ingest_ops")
                raise Rejected("bad:" + name)
        out[name] = value

    bump(meter, "ingest_ops", 4)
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
