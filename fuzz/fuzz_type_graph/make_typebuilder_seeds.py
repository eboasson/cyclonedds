#!/usr/bin/env python3
#
# Copyright(c) 2026 ZettaScale Technology and others
#
# This program and the accompanying materials are made available under the
# terms of the Eclipse Public License v. 2.0 which is available at
# http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
# v. 1.0 which is available at
# http://www.eclipse.org/org/documents/edl-v10.php.
#
# SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause
#

"""Write the seeds of fuzz_type_graph for ACTION_TYPEBUILDER.

Each seed is a type graph with a top-level type and a serialized sample of
it, so that the fuzzer reaches reading and writing samples from the start.
The samples are encoded here by hand; running a seed with
FUZZ_TYPE_GRAPH_STATS=2 shows whether the type was built and the data
normalized.

Usage: make_typebuilder_seeds.py [corpus directory]
"""

import struct
import sys
from pathlib import Path

# Type flags of the generator (fuzz_type_graph.cc): the extensibility is
# flags % 3, 0x40 selects a base type or a discriminator type, 0x800 makes
# strings and sequences unbounded, gives arrays a second dimension and
# makes a union discriminator a key.
FINAL, APPENDABLE, MUTABLE = 0, 1, 2
EXT_REF = 0x40
VARIANT = 0x800

# Member flags: the try-construct mode is flags % 4 (0 is DISCARD too)
DISCARD, USE_DEFAULT, TRIM = 1, 2, 3
EXTERNAL = 0x04
KEY = 0x20
OPTIONAL = 0x08
MUST_UNDERSTAND = 0x10
UNBOUNDED = 0x1000

# Primitive selectors
INT16, INT32, INT64, UINT8, FLOAT64, CHAR8, CHAR16 = 2, 3, 4, 5, 10, 11, 12


class Writer:
    """XCDR writer with the alignment rules of XCDR1 and XCDR2."""

    def __init__(self, version, little_endian=True):
        self.version = version
        self.order = "<" if little_endian else ">"
        self.buf = bytearray()
        self.dheaders = []

    def align(self, n):
        n = min(n, 8 if self.version == 1 else 4)
        while len(self.buf) % n:
            self.buf.append(0)

    def prim(self, fmt, value):
        size = struct.calcsize(fmt)
        self.align(size)
        self.buf += struct.pack(self.order + fmt, value)
        return self

    def u8(self, v): return self.prim("B", v)
    def u16(self, v): return self.prim("H", v)
    def i16(self, v): return self.prim("h", v)
    def i32(self, v): return self.prim("i", v)
    def u32(self, v): return self.prim("I", v)
    def i64(self, v): return self.prim("q", v)
    def u64(self, v): return self.prim("Q", v)
    def f64(self, v): return self.prim("d", v)

    def string(self, s):
        data = s.encode() + b"\0"
        self.u32(len(data))
        self.buf += data
        return self

    def begin_dheader(self):
        """Start a DHEADER (XCDR2 only), closed by end_dheader."""
        assert self.version == 2
        self.u32(0)
        self.dheaders.append(len(self.buf))
        return self

    def end_dheader(self):
        start = self.dheaders.pop()
        struct.pack_into(self.order + "I", self.buf, start - 4, len(self.buf) - start)
        return self

    def wstring(self, units):
        """A wide string as UTF-16 code units, with its length in bytes."""
        self.u32(2 * len(units))
        for u in units:
            self.u16(u)
        return self

    def pheader(self, pid, length):
        """XCDR1 parameter header."""
        return self.prim("H", pid).prim("H", length)

    def emheader(self, member_id, lc, must_understand=False):
        """EMHEADER of a mutable member, LC 0-3 for 1, 2, 4 and 8 bytes."""
        return self.u32((0x80000000 if must_understand else 0) | (lc << 28) | member_id)

    def payload(self):
        if self.version == 1:
            ident = 0x0001 if self.order == "<" else 0x0000
        else:
            ident = 0x0007 if self.order == "<" else 0x0006
        padding = (4 - len(self.buf) % 4) % 4
        return struct.pack(">HH", ident, padding) + bytes(self.buf) + bytes(padding)


def prim(selector):
    return {"kind": "TYPE_PRIMITIVE", "flags": selector}


def enum(bits, values, flags=0):
    # flags 1 makes it appendable; bit_bound is 1 + bit_bound % 32
    return {"kind": "TYPE_ENUM", "flags": flags, "values": list(values), "bit_bound": bits - 1}


def bitmask(bits, positions):
    # bit_bound is 1 + bit_bound % 64
    return {"kind": "TYPE_BITMASK", "values": list(positions), "bit_bound": bits - 1}


def array_member_id(index, bound, above):
    """The smallest member id greater than ABOVE for which an array wrapper
    of the member at INDEX has BOUND elements: valid_bound() takes
    1 + (id + index) % 16 unless bit 0x10 of id + index asks for a large
    bound."""
    n = bound - 1
    while n - index <= above:
        n += 32
    return n - index


def string(bound=None, flags=0):
    # bound is the number of characters, as valid_bound() computes it; flag 1
    # makes it a wide string
    t = {"kind": "TYPE_STRING", "flags": flags}
    if bound is not None:
        t["bound"] = bound - 1
    return t


def member(mid, type_index, flags=0, wrap=None, labels=()):
    m = {"id": mid, "type": type_index, "flags": flags, "labels": list(labels)}
    if wrap is not None:
        m["wrap"] = wrap
    return m


def text_bytes(data):
    return "".join(f"\\{b:03o}" for b in data)


def fmt_type(t):
    out = ["types {", f"  kind: {t['kind']}"]
    for field in ("flags", "related_type", "bound", "bit_bound", "base_type", "discriminator_type", "key_type"):
        if t.get(field):
            out.append(f"  {field}: {t[field]}")
    for v in t.get("values", ()):
        out.append(f"  values {{ value: {v} }}")
    for m in t.get("members", ()):
        parts = [f"id: {m['id']}", f"type: {m['type']}"]
        if m["flags"]:
            parts.append(f"flags: {m['flags']}")
        parts += [f"labels {{ value: {label} }}" for label in m["labels"]]
        if "wrap" in m:
            parts.append(f"wrap: {m['wrap']}")
        out.append("  members { " + " ".join(parts) + " }")
    out.append("}")
    return "\n".join(out)


def seed(types, root, samples, target=0):
    lines = ["allow_recursive_types: true", f"root: {root}"]
    lines += [fmt_type(t) for t in types]
    for data in samples:
        parts = ["action: ACTION_TYPEBUILDER"]
        if target:
            parts.append(f"target: {target}")
        parts.append(f'data: "{text_bytes(data)}"')
        lines.append("actions { " + " ".join(parts) + " }")
    return "\n".join(lines) + "\n"


def keyed_struct():
    # struct { @key long k; short s; string<8> str; sequence<long, 8> seq; }
    types = [prim(INT32), prim(INT16), string(8),
             {"kind": "TYPE_STRUCT", "flags": FINAL, "members": [
                 member(1, 0, KEY), member(2, 1), member(3, 2), member(4, 0, wrap="REF_SEQUENCE")]}]

    def sample(version, le):
        w = Writer(version, le)
        w.i32(0x11223344).i16(5).string("hi").u32(2).i32(1).i32(2)
        return w.payload()
    return seed(types, 3, [sample(1, True), sample(2, True), sample(2, False)])


def string_key():
    # struct { @key string<8> name; @key long long id; double v; }
    types = [prim(INT64), prim(FLOAT64), string(8),
             {"kind": "TYPE_STRUCT", "flags": FINAL, "members": [
                 member(1, 2, KEY), member(2, 0, KEY), member(3, 1)]}]

    def sample(version, le):
        return Writer(version, le).string("key").i64(-2).f64(1.5).payload()
    return seed(types, 3, [sample(1, True), sample(2, False)])


def keyed_union():
    # final union U switch (@key long) { case 1: long a; case 2: string<8> b; }
    types = [prim(INT32), string(8),
             {"kind": "TYPE_UNION", "flags": VARIANT | 1, "members": [
                 member(1, 0, labels=[1]), member(2, 1, labels=[2])]}]
    assert (VARIANT | 1) % 3 == FINAL

    def sample(version, le):
        return Writer(version, le).i32(2).string("abc").payload()
    return seed(types, 2, [sample(1, True), sample(2, True)])


def typedef_array_of_primitives():
    # typedef short A[2]; struct { @key short k; A x[3]; }
    types = [prim(INT16), {"kind": "TYPE_ARRAY", "related_type": 0, "bound": 1},
             {"kind": "TYPE_ALIAS", "related_type": 1},
             {"kind": "TYPE_STRUCT", "flags": FINAL, "members": [
                 member(5, 0, KEY), member(1, 2, wrap="REF_ARRAY")]}]
    values = [1, 2, 3, 4, 5, 6]

    def flat(version):
        w = Writer(version)
        w.i16(9)
        for v in values:
            w.i16(v)
        return w.payload()

    def nested():
        # The outer array has elements that are not primitive
        w = Writer(2)
        w.i16(9).begin_dheader()
        for v in values:
            w.i16(v)
        w.end_dheader()
        return w.payload()
    return seed(types, 3, [flat(1), nested(), flat(2)])


def typedef_array_of_strings():
    # typedef string<4> A[2]; struct { A x[2]; @key long k; }
    types = [string(4), {"kind": "TYPE_ARRAY", "related_type": 0, "bound": 1},
             {"kind": "TYPE_ALIAS", "related_type": 1}, prim(INT32),
             {"kind": "TYPE_STRUCT", "flags": FINAL, "members": [
                 member(1, 2, wrap="REF_ARRAY"), member(2, 3, KEY)]}]
    values = ["a", "bc", "def", ""]

    def flat(version):
        w = Writer(version)
        if version == 2:
            w.begin_dheader()
        for v in values:
            w.string(v)
        if version == 2:
            w.end_dheader()
        w.i32(42)
        return w.payload()

    def nested():
        w = Writer(2)
        w.begin_dheader()
        for i in range(2):
            w.begin_dheader()
            for v in values[2 * i:2 * i + 2]:
                w.string(v)
            w.end_dheader()
        w.end_dheader()
        w.i32(42)
        return w.payload()
    return seed(types, 4, [flat(1), nested(), flat(2)])


def appendable_optional():
    # @appendable struct { @key long k; @optional long o; short s; sequence<short, 8> seq; }
    types = [prim(INT32), prim(INT16),
             {"kind": "TYPE_STRUCT", "flags": APPENDABLE, "members": [
                 member(1, 0, KEY), member(2, 0, OPTIONAL), member(3, 1), member(4, 1, wrap="REF_SEQUENCE")]}]

    def sample(present):
        w = Writer(2)
        w.begin_dheader().i32(7)
        w.u8(1 if present else 0)
        if present:
            w.i32(-1)
        w.i16(3).u32(2).i16(1).i16(2)
        w.end_dheader()
        return w.payload()
    return seed(types, 2, [sample(True), sample(False)])


def mutable_keyed():
    # @mutable struct { @key long k; short s; long long l; }
    types = [prim(INT32), prim(INT16), prim(INT64),
             {"kind": "TYPE_STRUCT", "flags": MUTABLE, "members": [
                 member(1, 0, KEY | MUST_UNDERSTAND), member(2, 1), member(3, 2)]}]

    def sample(reversed_order):
        w = Writer(2)
        w.begin_dheader()
        members = [lambda: w.emheader(1, 2, True).i32(5),
                   lambda: w.emheader(2, 1).i16(-3),
                   lambda: w.emheader(3, 3).i64(1 << 40)]
        for m in (reversed(members) if reversed_order else members):
            m()
        w.end_dheader()
        return w.payload()
    return seed(types, 3, [sample(False), sample(True)])


def inherited_key():
    # struct B { @key long k; }; struct D : B { short s; }
    types = [prim(INT32), prim(INT16),
             {"kind": "TYPE_STRUCT", "flags": FINAL, "members": [member(1, 0, KEY)]},
             {"kind": "TYPE_STRUCT", "flags": EXT_REF | 2, "base_type": 2, "members": [member(2, 1)]}]
    assert (EXT_REF | 2) % 3 == FINAL

    def sample(version):
        return Writer(version).i32(3).i16(4).payload()
    return seed(types, 3, [sample(1), sample(2)])


def enum_union_member():
    # enum E { 0, 1, 2 }; struct S { @key long k; };
    # union U switch (E) { case 0: long a; case 1: S s; };
    # struct T { @key S key; U u; }
    types = [prim(INT32), {"kind": "TYPE_ENUM", "values": [0, 1, 2], "bit_bound": 31},
             {"kind": "TYPE_STRUCT", "flags": FINAL, "members": [member(1, 0, KEY)]},
             {"kind": "TYPE_UNION", "flags": EXT_REF | 2, "discriminator_type": 1, "members": [
                 member(1, 0, labels=[0]), member(2, 2, labels=[1])]},
             {"kind": "TYPE_STRUCT", "flags": FINAL, "members": [member(1, 2, KEY), member(2, 3)]}]
    assert (EXT_REF | 2) % 3 == FINAL

    def sample(version):
        return Writer(version).i32(7).u32(1).i32(9).payload()
    return seed(types, 4, [sample(1), sample(2)])


def sequence_of_structs():
    # struct E { long v; }; @appendable struct { @key long k; sequence<E, 4> s; }
    types = [prim(INT32), {"kind": "TYPE_STRUCT", "flags": FINAL, "members": [member(1, 0)]},
             {"kind": "TYPE_STRUCT", "flags": APPENDABLE, "members": [
                 member(1, 0, KEY), member(2, 1, wrap="REF_SEQUENCE")]}]

    def xcdr2():
        w = Writer(2)
        w.begin_dheader().i32(1).begin_dheader().u32(2).i32(10).i32(11).end_dheader().end_dheader()
        return w.payload()
    return seed(types, 2, [Writer(1).i32(1).u32(2).i32(10).i32(11).payload(), xcdr2()])


def unbounded_and_two_dimensional():
    # struct { @key long k; string s; long a[6][3]; sequence<long> q; }
    mid = 0x203  # bound from id + index 2: [1 + 0x205 % 16][1 + (0x205 >> 8) % 8]
    types = [prim(INT32), string(flags=VARIANT),
             {"kind": "TYPE_STRUCT", "flags": FINAL, "members": [
                 member(1, 0, KEY), member(2, 1), member(mid, 0, VARIANT, wrap="REF_ARRAY"),
                 member(4, 0, UNBOUNDED, wrap="REF_SEQUENCE")]}]

    def sample(version):
        w = Writer(version)
        w.i32(1).string("unbounded")
        for v in range(18):
            w.i32(v)
        w.u32(3).i32(7).i32(8).i32(9)
        return w.payload()
    return seed(types, 2, [sample(1), sample(2)])


def wide_string():
    # struct { @key long k; wstring<8> w; }
    types = [prim(INT32), string(8, flags=1),
             {"kind": "TYPE_STRUCT", "flags": FINAL, "members": [member(1, 0, KEY), member(2, 1)]}]

    def sample(version):
        w = Writer(version)
        w.i32(3)
        text = "w\u00e9!"
        w.u32(2 * len(text))
        for c in text:
            w.prim("H", ord(c))
        return w.payload()
    return seed(types, 2, [sample(1), sample(2)])


def mutable_union():
    # @mutable union U switch (long) { case 1: long a; case 2: short b; }
    types = [prim(INT32), prim(INT16),
             {"kind": "TYPE_UNION", "flags": MUTABLE, "members": [
                 member(1, 0, labels=[1]), member(2, 1, labels=[2])]}]

    def sample():
        w = Writer(2)
        w.begin_dheader().emheader(0, 2, True).i32(2).emheader(2, 1).i16(-7).end_dheader()
        return w.payload()
    return seed(types, 2, [sample()])


def wide_discriminators():
    # union A switch (long long) { case -1: long a; };
    # union B switch (short) { case 3: case 4: long b; default: long c; }
    types = [prim(INT64), prim(INT32), prim(INT16),
             {"kind": "TYPE_UNION", "flags": EXT_REF | 2, "discriminator_type": 0, "members": [
                 member(1, 1, labels=[-1])]},
             {"kind": "TYPE_UNION", "flags": EXT_REF | 2, "discriminator_type": 2, "members": [
                 member(1, 1, labels=[3, 4]), member(2, 1, 0x08)]}]
    lines = seed(types, 3, [Writer(2).i64(-1).i32(1).payload()]).splitlines()
    lines.append("actions { action: ACTION_TYPEBUILDER target: 1 data: \"%s\" }"
                 % text_bytes(Writer(2).i16(4).i32(77).payload()))
    lines.append("actions { action: ACTION_TYPEBUILDER target: 1 data: \"%s\" }"
                 % text_bytes(Writer(1).i16(9).i32(78).payload()))
    return "\n".join(lines) + "\n"


def mutable_inheritance():
    # @mutable struct B { @key long k; }; @mutable struct D : B { short s; }
    types = [prim(INT32), prim(INT16),
             {"kind": "TYPE_STRUCT", "flags": MUTABLE, "members": [member(1, 0, KEY | MUST_UNDERSTAND)]},
             {"kind": "TYPE_STRUCT", "flags": EXT_REF | 1, "base_type": 2, "members": [member(2, 1)]}]
    assert (EXT_REF | 1) % 3 == MUTABLE

    def sample():
        w = Writer(2)
        w.begin_dheader().emheader(1, 2, True).i32(8).emheader(2, 1).i16(9).end_dheader()
        return w.payload()
    return seed(types, 3, [sample()])


def use_default_enum():
    # @appendable enum E { 1, 2 }; struct { @key long k; @try_construct(USE_DEFAULT) E e; }
    # (a final enum refuses unknown values whatever the member says)
    types = [prim(INT32), {"kind": "TYPE_ENUM", "flags": 1, "values": [1, 2], "bit_bound": 31},
             {"kind": "TYPE_STRUCT", "flags": FINAL, "members": [member(1, 0, KEY), member(2, 1, 2)]}]

    def sample(version, e):
        return Writer(version).i32(1).u32(e).payload()
    return seed(types, 2, [sample(1, 7), sample(2, 2)])


def external_union_member():
    # union U switch (long) { case 1: @external long a; case 2: string<8> b; }
    types = [prim(INT32), string(8),
             {"kind": "TYPE_UNION", "flags": FINAL, "members": [
                 member(1, 0, 0x04, labels=[1]), member(2, 1, labels=[2])]}]
    return seed(types, 2, [Writer(1).i32(1).i32(5).payload(), Writer(2).i32(2).string("x").payload()])


def xcdr1_mutable():
    # @mutable struct { @key long k; short s; } in a parameter list
    types = [prim(INT32), prim(INT16),
             {"kind": "TYPE_STRUCT", "flags": MUTABLE, "members": [
                 member(1, 0, KEY | MUST_UNDERSTAND), member(2, 1)]}]
    w = Writer(1)
    w.prim("H", 0x4001).prim("H", 4).i32(6)
    w.prim("H", 2).prim("H", 2).i16(7)
    w.align(4)
    w.prim("H", 0x3f02).prim("H", 0)
    return seed(types, 2, [w.payload()])


def try_construct_struct_member():
    # @appendable enum E { 1, 2 }; struct S { E e; string<4> s; wstring<4> w; };
    # struct T { @key long k; @try_construct(USE_DEFAULT) S s; }
    # An unknown value of e discards s, which then gets its default value
    types = [prim(INT32), enum(32, [1, 2], flags=1), string(4), string(4, flags=1),
             {"kind": "TYPE_STRUCT", "flags": FINAL, "members": [
                 member(1, 1, DISCARD), member(2, 2), member(3, 3)]},
             {"kind": "TYPE_STRUCT", "flags": FINAL, "members": [
                 member(1, 0, KEY), member(2, 4, USE_DEFAULT)]}]

    def sample(version, e):
        return Writer(version).i32(4).u32(e).string("str").wstring([0x77]).payload()
    return seed(types, 5, [sample(1, 9), sample(2, 9), sample(2, 2)])


def try_construct_strings():
    # struct { @key long k; @try_construct(TRIM) string<3> a;
    #          @try_construct(USE_DEFAULT) string<3> b; }
    types = [prim(INT32), string(3),
             {"kind": "TYPE_STRUCT", "flags": FINAL, "members": [
                 member(1, 0, KEY), member(2, 1, TRIM), member(3, 1, USE_DEFAULT)]}]

    def sample(version, a, b):
        return Writer(version).i32(5).string(a).string(b).payload()
    return seed(types, 2, [sample(1, "abcdef", "ghijkl"), sample(2, "abcdef", "xy")])


def try_construct_sequence_element():
    # @appendable enum E { 1, 2 }; struct S { E e; };
    # struct T { @key long k; sequence<@try_construct(USE_DEFAULT) S, 4> q; }
    types = [prim(INT32), enum(32, [1, 2], flags=1),
             {"kind": "TYPE_STRUCT", "flags": FINAL, "members": [member(1, 1, DISCARD)]},
             {"kind": "TYPE_STRUCT", "flags": FINAL, "members": [
                 member(1, 0, KEY), member(3, 2, USE_DEFAULT, wrap="REF_SEQUENCE")]}]

    def xcdr1():
        return Writer(1).i32(6).u32(3).u32(1).u32(9).u32(2).payload()

    def xcdr2():
        w = Writer(2)
        w.i32(6).begin_dheader().u32(3).u32(1).u32(9).u32(2).end_dheader()
        return w.payload()
    return seed(types, 3, [xcdr1(), xcdr2()])


def try_construct_optional():
    # @appendable enum E { 1, 2 }; struct S { E e; };
    # struct T { @key long k; @optional @try_construct(USE_DEFAULT) S o; }
    types = [prim(INT32), enum(32, [1, 2], flags=1),
             {"kind": "TYPE_STRUCT", "flags": FINAL, "members": [member(1, 1, DISCARD)]},
             {"kind": "TYPE_STRUCT", "flags": FINAL, "members": [
                 member(1, 0, KEY), member(2, 2, OPTIONAL | USE_DEFAULT)]}]

    def sample(e):
        return Writer(2).i32(7).u8(1).u32(e).payload()
    return seed(types, 3, [sample(9), sample(1)])


def xcdr1_mutable_union():
    # @mutable union U switch (long) { case 1: long a; case 2: short b; }
    # in a parameter list: the discriminator has member id 0
    types = [prim(INT32), prim(INT16),
             {"kind": "TYPE_UNION", "flags": MUTABLE, "members": [
                 member(1, 0, labels=[1]), member(2, 1, labels=[2])]}]

    def sample(disc):
        w = Writer(1)
        w.pheader(0x4000, 4).i32(disc)
        if disc == 2:
            w.pheader(2, 2).i16(-7)
        else:
            w.pheader(1, 4).i32(12345)
        w.align(4)
        w.pheader(0x3f02, 0)
        return w.payload()
    return seed(types, 2, [sample(2), sample(1)])


def wide_characters():
    # struct { @key long k; wstring w; wchar c; } with a surrogate pair
    types = [prim(INT32), string(flags=1 | VARIANT), prim(CHAR16),
             {"kind": "TYPE_STRUCT", "flags": FINAL, "members": [
                 member(1, 0, KEY), member(2, 1), member(3, 2)]}]

    def sample(version):
        return Writer(version).i32(8).wstring([0x61, 0xd83d, 0xde00, 0x7a]).u16(0xe9).payload()
    return seed(types, 3, [sample(1), sample(2)])


def wchar_discriminator():
    # final union U switch (@key wchar) { case L'a': long a; case L'\u20ac': wstring<4> b; }
    types = [prim(CHAR16), prim(INT32), string(4, flags=1),
             {"kind": "TYPE_UNION", "flags": VARIANT | EXT_REF | 0, "discriminator_type": 0, "members": [
                 member(1, 1, labels=[0x61]), member(2, 2, labels=[0x20ac])]}]
    assert (VARIANT | EXT_REF | 0) % 3 == FINAL

    def sample(version, le, disc):
        w = Writer(version, le).u16(disc)
        if disc == 0x61:
            w.i32(5)
        elif disc == 0x20ac:
            w.wstring([0x78, 0xe9])
        return w.payload()
    # the last has a discriminator without a case
    return seed(types, 3, [sample(2, True, 0x61), sample(2, False, 0x20ac), sample(2, True, 0x62)])


def wide_string_keys():
    # struct { @key wstring w; @key wstring<3> b; @key wchar c; long v; }
    types = [string(flags=1 | VARIANT), string(3, flags=1), prim(CHAR16), prim(INT32),
             {"kind": "TYPE_STRUCT", "flags": APPENDABLE, "members": [
                 member(1, 0, KEY), member(2, 1, KEY), member(3, 2, KEY), member(4, 3)]}]

    def sample(version, le):
        w = Writer(version, le)
        if version == 2:
            w.begin_dheader()
        w.wstring([0xd83d, 0xde00]).wstring([0x61, 0x62]).u16(0xffff).i32(7)
        if version == 2:
            w.end_dheader()
        return w.payload()
    return seed(types, 4, [sample(2, True), sample(2, False)])


def enum_and_bitmask_arrays():
    # enum E8 : 8 bits { 0, 1, 2 }; enum E32 { 0, 1, 2 };
    # bitmask B16 { 0, 9, 15 }; bitmask B32 { 0, 31 }; bitmask B64 { 1, 40, 63 };
    # struct { @key long k; E8 a[2]; B16 b[2]; B32 c[1]; B64 d[2]; E32 e[3]; }
    types = [prim(INT32), enum(8, [0, 1, 2]), enum(32, [0, 1, 2]),
             bitmask(16, [0, 9, 15]), bitmask(32, [0, 31]), bitmask(64, [1, 40, 63]),
             {"kind": "TYPE_STRUCT", "flags": FINAL, "members": [
                 member(1, 0, KEY),
                 member(array_member_id(1, 2, 1), 1, wrap="REF_ARRAY"),
                 member(array_member_id(2, 2, 32), 3, wrap="REF_ARRAY"),
                 member(array_member_id(3, 1, 64), 4, wrap="REF_ARRAY"),
                 member(array_member_id(4, 2, 96), 5, wrap="REF_ARRAY"),
                 member(array_member_id(5, 3, 128), 2, wrap="REF_ARRAY")]}]

    def sample(version):
        w = Writer(version)
        w.i32(9)
        # In XCDR1 an enum takes 4 bytes whatever its bit bound
        if version == 2:
            w.begin_dheader().u8(2).u8(1).end_dheader()
            w.begin_dheader().u16(0x8001).u16(0x0200).end_dheader()
            w.begin_dheader().u32(0x80000001).end_dheader()
            w.begin_dheader().u64(1 << 63 | 1 << 40).u64(2).end_dheader()
            w.begin_dheader().u32(2).u32(0).u32(1).end_dheader()
        else:
            w.u32(2).u32(1)
            w.u16(0x8001).u16(0x0200)
            w.u32(0x80000001)
            w.u64(1 << 63 | 1 << 40).u64(2)
            w.u32(2).u32(0).u32(1)
        return w.payload()
    return seed(types, 6, [sample(1), sample(2)])


def enum_discriminators():
    # enum E8 : 8 bits { 0, 1 }; enum E16 : 16 bits { 0, 1 };
    # union A switch (E8) { case 0: long a; case 1: short b; };
    # union B switch (E16) { case 0: long a; case 1: short b; }
    types = [prim(INT32), prim(INT16), enum(8, [0, 1]), enum(16, [0, 1]),
             {"kind": "TYPE_UNION", "flags": EXT_REF | 2, "discriminator_type": 2, "members": [
                 member(1, 0, labels=[0]), member(2, 1, labels=[1])]},
             {"kind": "TYPE_UNION", "flags": EXT_REF | 2, "discriminator_type": 3, "members": [
                 member(1, 0, labels=[0]), member(2, 1, labels=[1])]}]
    lines = seed(types, 4, [Writer(2).u8(1).i16(-2).payload(), Writer(1).u32(0).i32(3).payload()]).splitlines()
    for data in (Writer(2).u16(1).i16(-4).payload(), Writer(1).u32(1).i16(5).payload()):
        lines.append("actions { action: ACTION_TYPEBUILDER target: 1 data: \"%s\" }" % text_bytes(data))
    return "\n".join(lines) + "\n"


def nested_mutable_inheritance():
    # @mutable struct B { long b; }; @mutable struct D : B { short d; };
    # @appendable struct T { @key long k; D x; }
    types = [prim(INT32), prim(INT16),
             {"kind": "TYPE_STRUCT", "flags": MUTABLE, "members": [member(1, 0)]},
             {"kind": "TYPE_STRUCT", "flags": EXT_REF | 1, "base_type": 2, "members": [member(2, 1)]},
             {"kind": "TYPE_STRUCT", "flags": APPENDABLE, "members": [member(1, 0, KEY), member(2, 3)]}]

    def sample(reversed_order):
        w = Writer(2)
        w.begin_dheader().i32(10).begin_dheader()
        members = [lambda: w.emheader(1, 2).i32(11), lambda: w.emheader(2, 1).i16(12)]
        for m in (reversed(members) if reversed_order else members):
            m()
        w.end_dheader().end_dheader()
        return w.payload()
    return seed(types, 4, [sample(False), sample(True)])


def external_array_member():
    # struct { @key long k; @external long a[3]; }
    types = [prim(INT32),
             {"kind": "TYPE_STRUCT", "flags": FINAL, "members": [
                 member(1, 0, KEY), member(array_member_id(1, 3, 1), 0, EXTERNAL, wrap="REF_ARRAY")]}]

    def sample(version):
        return Writer(version).i32(1).i32(2).i32(3).i32(4).payload()
    return seed(types, 1, [sample(1), sample(2)])


def shared_empty_structs():
    # struct L0 {}; struct Lk { L(k-1) a, b; } for k = 1..6;
    # @appendable struct A0 {}; @appendable struct A1 { A0 a, b; };
    # struct { @key long k; L6 m; sequence<L6> s; A1 a; }
    # L6 has 64 empty structs, none with anything in the data
    types = [prim(INT32), {"kind": "TYPE_STRUCT", "flags": FINAL, "members": []}]
    for k in range(1, 7):
        types.append({"kind": "TYPE_STRUCT", "flags": FINAL, "members": [member(1, k), member(2, k)]})
    types.append({"kind": "TYPE_STRUCT", "flags": APPENDABLE, "members": []})
    types.append({"kind": "TYPE_STRUCT", "flags": APPENDABLE, "members": [member(1, 8), member(2, 8)]})
    types.append({"kind": "TYPE_STRUCT", "flags": FINAL, "members": [
        member(1, 0, KEY), member(2, 7), member(3, 7, UNBOUNDED, wrap="REF_SEQUENCE"), member(4, 9)]})

    def sample(le):
        w = Writer(2, le)
        w.i32(5).begin_dheader().u32(3).end_dheader()
        w.begin_dheader().begin_dheader().end_dheader().begin_dheader().end_dheader().end_dheader()
        return w.payload()
    return seed(types, 10, [sample(True), sample(False)])


SEEDS = {
    "typebuilder_keyed_struct": keyed_struct,
    "typebuilder_string_key": string_key,
    "typebuilder_keyed_union": keyed_union,
    "typebuilder_typedef_array_of_primitives": typedef_array_of_primitives,
    "typebuilder_typedef_array_of_strings": typedef_array_of_strings,
    "typebuilder_appendable_optional": appendable_optional,
    "typebuilder_mutable_keyed": mutable_keyed,
    "typebuilder_inherited_key": inherited_key,
    "typebuilder_enum_union_member": enum_union_member,
    "typebuilder_sequence_of_structs": sequence_of_structs,
    "typebuilder_unbounded_and_two_dimensional": unbounded_and_two_dimensional,
    "typebuilder_wide_string": wide_string,
    "typebuilder_mutable_union": mutable_union,
    "typebuilder_wide_discriminators": wide_discriminators,
    "typebuilder_mutable_inheritance": mutable_inheritance,
    "typebuilder_use_default_enum": use_default_enum,
    "typebuilder_external_union_member": external_union_member,
    "typebuilder_xcdr1_mutable": xcdr1_mutable,
    "typebuilder_try_construct_struct_member": try_construct_struct_member,
    "typebuilder_try_construct_strings": try_construct_strings,
    "typebuilder_try_construct_sequence_element": try_construct_sequence_element,
    "typebuilder_try_construct_optional": try_construct_optional,
    "typebuilder_xcdr1_mutable_union": xcdr1_mutable_union,
    "typebuilder_wide_characters": wide_characters,
    "typebuilder_wchar_discriminator": wchar_discriminator,
    "typebuilder_wide_string_keys": wide_string_keys,
    "typebuilder_enum_and_bitmask_arrays": enum_and_bitmask_arrays,
    "typebuilder_enum_discriminators": enum_discriminators,
    "typebuilder_nested_mutable_inheritance": nested_mutable_inheritance,
    "typebuilder_external_array_member": external_array_member,
    "typebuilder_shared_empty_structs": shared_empty_structs,
}


def main():
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent / "fuzz_type_graph_seed_corpus"
    for name, make in SEEDS.items():
        (target / name).write_text(make())


if __name__ == "__main__":
    main()
