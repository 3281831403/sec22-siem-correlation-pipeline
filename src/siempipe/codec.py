"""Compact, order-independent binary encoding shared by index, cache and snapshot.

The layout keeps a deduplicated string table so every family/value pair is paid
for once.  All listings are sorted before they are written, which makes the byte
output independent of the order the rows arrived in.

::

    body     := table cells? cache?
    table    := varint(len(strings)) + [length-prefixed utf-8 string]
    cells    := varint(count) + [varint(family_id) varint(value_id) varint(n)
                                 varint(f)]
    cache    := varint(count) + [varint(family_id) varint(value_id) varint(n)
                                 varint(f)]
"""

from __future__ import annotations


def encode_varint(number):
    """Encode a non-negative integer as an unsigned LEB128 byte string."""
    number = int(number)
    if number < 0:
        raise ValueError("varint cannot encode a negative number")
    out = bytearray()
    while True:
        bite = number & 0x7F
        number >>= 7
        if number:
            out.append(bite | 0x80)
        else:
            out.append(bite)
            return bytes(out)


def decode_varint(data, position):
    """Return ``(number, next_position)`` for one unsigned LEB128 value."""
    shift = 0
    number = 0
    while True:
        bite = data[position]
        position += 1
        number |= (bite & 0x7F) << shift
        if not bite & 0x80:
            return number, position
        shift += 7


def encode_string(text):
    raw = str(text).encode("utf-8")
    return encode_varint(len(raw)) + raw


def decode_string(data, position):
    length, position = decode_varint(data, position)
    text = data[position:position + length].decode("utf-8")
    return text, position + length


def build_table(strings):
    """Assign each distinct string a stable, sorted id and return (table, ids)."""
    ordered = sorted(set(strings))
    ids = {text: position for position, text in enumerate(ordered)}
    body = bytearray(encode_varint(len(ordered)))
    for text in ordered:
        body += encode_string(text)
    return bytes(body), ids


def encode_body(rows):
    """Encode ``[(family, value, n, f), ...]`` with one shared string table."""
    table_text = []
    for family, value, _n, _f in rows:
        table_text.append(family)
        table_text.append(value)
    table, ids = build_table(table_text)
    body = bytearray(table)
    body += encode_varint(len(rows))
    for family, value, n, f in sorted(rows):
        body += encode_varint(ids[family])
        body += encode_varint(ids[value])
        body += encode_varint(n)
        body += encode_varint(f)
    return bytes(body)


def decode_body(data, position=0):
    """Decode an :func:`encode_body` payload into ``[(family, value, n, f)]``."""
    count, position = decode_varint(data, position)
    strings = []
    for _ in range(count):
        text, position = decode_string(data, position)
        strings.append(text)
    row_count, position = decode_varint(data, position)
    rows = []
    for _ in range(row_count):
        family_id, position = decode_varint(data, position)
        value_id, position = decode_varint(data, position)
        n, position = decode_varint(data, position)
        f, position = decode_varint(data, position)
        rows.append((strings[family_id], strings[value_id], n, f))
    return rows, position


def encode_packet(header, rows):
    """Prefix a compact body with its four-byte magic header."""
    if isinstance(header, str):
        header = header.encode("ascii")
    return header + encode_body(rows)


def decode_packet(data, header):
    """Strip the expected header and decode the body it carries."""
    if isinstance(header, str):
        header = header.encode("ascii")
    if not data.startswith(header):
        raise ValueError("bad header")
    rows, _position = decode_body(data, len(header))
    return rows


def encode_sections(sections):
    """Encode named row blocks sharing one deduplicated string table.

    ``sections`` is an iterable of ``(tag, rows)`` where each row is a
    ``(family, value, n, f)`` tuple.  The tag is a small non-negative integer
    that lets a reader tell the blocks apart.  Every block is sorted, so the
    output bytes are independent of insertion order.
    """
    table_text = []
    normalised = []
    for tag, rows in sections:
        block = sorted(rows)
        normalised.append((int(tag), block))
        for family, value, _n, _f in block:
            table_text.append(family)
            table_text.append(value)
    table, table_ids = build_table(table_text)
    out = bytearray(table)
    out += encode_varint(len(normalised))
    for tag, block in normalised:
        out += encode_varint(tag)
        out += encode_varint(len(block))
        for family, value, n, f in block:
            out += encode_varint(table_ids[family])
            out += encode_varint(table_ids[value])
            out += encode_varint(n)
            out += encode_varint(f)
    return bytes(out)


def decode_sections(data, position=0):
    """Decode an :func:`encode_sections` payload into ``{tag: [rows]}``."""
    table_count, position = decode_varint(data, position)
    strings = []
    for _ in range(table_count):
        text, position = decode_string(data, position)
        strings.append(text)
    section_count, position = decode_varint(data, position)
    sections = {}
    for _ in range(section_count):
        tag, position = decode_varint(data, position)
        row_count, position = decode_varint(data, position)
        rows = []
        for _ in range(row_count):
            family_id, position = decode_varint(data, position)
            value_id, position = decode_varint(data, position)
            n, position = decode_varint(data, position)
            f, position = decode_varint(data, position)
            rows.append((strings[family_id], strings[value_id], n, f))
        sections[tag] = rows
    return sections, position
