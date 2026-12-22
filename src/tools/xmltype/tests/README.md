# xmltype regression tests

These fixtures exercise XTypes 1.3 matching and sample construction between
two Cyclone DDS endpoints in one participant. The interoperability cases check
a reader value, a discarded write followed by a delivered control, or an
incompatible QoS policy. See the [xmltype user guide](../README.md) for the
command line, XML formats, and diagnostic output.

## Running the tests

From the repository root, use a build with `BUILD_TESTING`, `BUILD_XMLTYPE`,
and `ENABLE_TYPE_DISCOVERY` enabled. Substitute its path for `build`.

```sh
ctest --test-dir build -R '^xmltype_' --output-on-failure
```

The [CTest helper](CMakeLists.txt) runs each test in its fixture directory
and selects the in-process transport when `ENABLE_FAKEUDP` is enabled. To see
the exact command and working directory for a case, run, for example,
`ctest --test-dir build -V -R '^xmltype_nested_key_appendable_omitted_to_bare_xcdr1$'`.
The standalone `xmltype` examples below assume the executable is on your
`PATH`.

## Adding a case

Keep a group's XML type libraries, sample files, and `CMakeLists.txt` together.
For a new group, add an `add_subdirectory` entry in [CMakeLists.txt](CMakeLists.txt).
For example, the following registers the appendable variant of the nested-key
case where the writer omits a field that the reader has.

```cmake
xmltype_case(nested_key_appendable_omitted_to_bare
  -E XMLTYPE_EXTENSIBILITY=appendable
  -e defaulted.xml inner.xml topic.xml
  NestedKey::Omitted/NestedKey::Bare omitted.xml)
```

The helper adds `-r 1` and `-r 2` in separate tests with the suffixes
`_xcdr1` and `_xcdr2`. It also adds `-c 11001`, which forces type validation,
permits widening, and ignores sequence and string bounds. Override these
defaults with `XCDR 1` or `XCDR 2` to select one encoding, or with a setting
such as `TCE 01001` to check sequence bounds. `STRICT` selects the strict
interpretation of strong assignability with
`Compatibility/StrictAssignability`, and `DERIVED_KEYS` sets
`Compatibility/AllowDerivedKeys` for types with key members in derived
structs. `XTYPES_1_4_BETA1` sets `Compatibility/AssignabilityRules` to
`xtypes-1.4-beta1`, for the assignability rules of XTypes 1.4 Beta 1 where
they differ from those of 1.3, the default.

Use `-e` with expected data expressed in the **reader's type**. A trailing
field with a recognizable value helps catch misalignment after a skipped or
converted member. For an expected rejection, use `-q type-consistency` so
that both endpoints must report that policy. For an expected discard, pass
the oversized sample with `-d`, a fitting control sample as the final
argument, and its expected reader value with `-e`.
The [omission cases](omissions/CMakeLists.txt) exercise all three construction
policies. The `xmltype_expect_failure` helper tests the tool's own failure
messages by checking for exit status 1 and the expected diagnostic text,
and `xmltype_expect_usage_error` does the same for invalid options, which
exit with status 2.

Types without an `extensibility` attribute are final, as in `idlc`, unless
`-x appendable` or `-x mutable` changes the default; the
[default extensibility cases](default_extensibility/CMakeLists.txt) check
this. Give a type its extensibility explicitly when a case depends on it.

## Nested keys and must-understand

In the [nested-key cases](nested_key/CMakeLists.txt), the outer struct has
a keyed member `x` and an ordinary member `y`. Both inner structs can have
a key `k`. Omitting `k` in `y` is allowed in both directions: `y.k` does
not act as a key, so only must-understand could make it required. A reader
that declares `y.k` receives zero when the writer omits it, and `x.k` is
preserved. Marking the writer's `y.k` explicitly must-understand makes a
reader without it incompatible. With the XTypes 1.3 rules, the default, a
reader's must-understand `y.k` that is missing in the writer does so too.
With the 1.4 Beta 1 rules (`XTYPES_1_4_BETA1`) it may be missing: nothing
arrives that the reader could fail to understand, and it receives zero. The
same fixtures exercise mutable and appendable inner structs. The one-byte
field before `k` also exercises XCDR1 parameter padding for appendable
values.

The [must-understand cases](must_understand/CMakeLists.txt) check the same
rules without keys, for a struct as the topic type, as a member and as a
union case. An optional must-understand member of the writer also needs a
counterpart in an appendable reader, which could not tell that the writer
sent it, with either set of rules. A mutable reader without it matches and
drops the samples that contain it, because the flag travels with the
member. An optional must-understand member of the reader may be missing in
the writer.

From this directory, these commands check a delivered value and a rejection.

```sh
xmltype -E XMLTYPE_EXTENSIBILITY=appendable -r 1 -c 11001 -e nested_key/defaulted.xml \
  nested_key/inner.xml nested_key/topic.xml \
  NestedKey::Omitted/NestedKey::Bare nested_key/omitted.xml

xmltype -E XMLTYPE_EXTENSIBILITY=mutable -r 2 -c 11001 -q type-consistency \
  nested_key/inner.xml nested_key/topic.xml \
  NestedKey::Explicit/NestedKey::Omitted
```

## Collections

The [collection cases](collections/CMakeLists.txt) exercise
`sequence<Inner>`, `sequence<sequence<Inner>>` and `Inner[2]` using
XTypes 1.3. Each delivery check compares the elements and a trailing
`uint32` guard. The nested sequence has rows of lengths 2, 0 and 1.

The inner-bound change from 4 to 2 distinguishes ordinary assignability
from the strong assignability required for collection elements. Ignoring
bounds permits the nested sequence of primitives and the nested sequence
of mutable structs to match. For final struct elements, the changed inner
sequences are neither minimally equivalent nor delimited, so the pair
must report type inconsistency. See [XTypes 1.3 §§7.2.4.2–3 and Table 17](https://www.omg.org/spec/DDS-XTypes/1.3/PDF).

Renaming the field of the element is accepted when the reader ignores
member names, for mutable elements by the ordinary rules. For final
elements it takes the relaxed interpretation of strong assignability,
which leaves out member names that the reader ignores when it compares
minimal identifiers, so with `Compatibility/StrictAssignability` the pair
reports type inconsistency.

XCDR1 cannot encode collections of appendable structs: nothing marks the
end of an element, so a reader with another element type could not find
the next one. Topic creation refuses XCDR1 for these types, including an
identical-type control, and the XCDR1 tests check that xmltype reports the
representation as unavailable.

Maps are not supported. The [map cases](collections/map-key-length.xml)
check that a member or typedef with any of the map attributes of XTypes 1.3
7.3.2.4.3 is refused, rather than read as a member of the map's value type.

Run this experiment with
`ctest --test-dir build -R '^xmltype_(check_)?collection_' --output-on-failure`.

## Omissions and construction policies

The [omission cases](omissions/CMakeLists.txt) use a mutable payload
inside a final struct. The writer permits eight characters or six sequence
elements. The reader permits four characters or three elements. Both
members are optional. The endpoints ignore bounds during type matching
so the reader can apply its construction policy to the actual value.

The samples distinguish an absent member from a present empty string or
sequence. They also cover writer and reader schemas that omit both members.
One oversized input at a time exercises the reader's policy while keeping
the other member in bounds. Both encodings produce the following results.

| Reader policy | Seven-character string `Ab!?xyz` | Five-element sequence `[17, 258, 4660, 57005, 48879]` |
|---|---|---|
| `TRIM` | `Ab!?` | `[17, 258, 4660]` |
| `USE_DEFAULT` | Absent | Absent |
| `DISCARD` | Only the following control arrives | Only the following control arrives |

These are the construction rules in [XTypes 1.3, §7.2.2.7, Table 11](https://www.omg.org/spec/DDS-XTypes/1.3/PDF#page=72).
`USE_DEFAULT` gives a member the default value of its type, but an optional
member whose value is not provided is not present (§7.2.2.4.4.4.9), so
here the member is absent.
The member-presence rules are in [§7.2.4.4.8, Table 19](https://www.omg.org/spec/DDS-XTypes/1.3/PDF#page=83).
The reader checks two `uint32` guards on every delivery, one after the
optional members and one after the payload. On a trimmed sample, or one
with an absent member, they must be `0x73519bdf` and `0xc0dec0de`. The
fitting control uses `0x1234fedc` and `0x13579bdf`. A discarded sample has
no observable reader-side guard.

For both oversized inputs, the CDR normalizer returns `DISCARD` in XCDR1
and XCDR2. The reader drops the sample without a deserialization warning.
The `xmltype` cases check delivery and contents. The
`ddsc_cdrstream_tryconstruct_mutable_discard` test checks the normalizer's
return value directly.

Run the cases with
`ctest --test-dir build -R '^xmltype_(check_)?omissions_' --output-on-failure`.
The command below prints the TypeObjects and serialized bytes for one
case. Run it from [omissions](omissions/). Use `-r 1` for XCDR1.

```sh
xmltype -r 2 -c 11001 -E POLICY=trim -M -CC -e exact.xml \
  types.xml Omissions::Wide/Omissions::Narrow long_sequence.xml
```

## Union evolution

The [union cases](union_evolution/CMakeLists.txt) use mutable unions
with integer and enum discriminators. The integer cases place the union
inside a mutable struct or a sequence.
With both XCDR1 and XCDR2, the five-element sequence produced these
reader values. The last element and the trailing guard `0x73519bdf`
check alignment after the intervening arms.

| Discriminator | Writer arm | Reader arm |
|---|---|---|
| 3 | `common = 0x1234` | `common = 0x1234` |
| 9 | `extra = 0x1234567887654321` | No active arm |
| 41 | No active arm | `extra = 0` |
| −7 | No active arm | No active arm |
| 3 | `common = 0xfed2` | `common = 0xfed2` |

All five discriminators were preserved. In a separate struct case, giving
the reader a compatible default arm retained the full value at label 9.
Run the registered cases with `ctest --test-dir build -R '^xmltype_union_evolution_'`.

With identical arm labels, IDs and types, changing only the discriminator's
key annotation permits matching wherever the union is not the topic type.
The tests use an ordinary field of a mutable struct and compare the
delivered arm and guard in both directions. The top-level union control
rejects the same annotation difference: there, the discriminator decides
whether the topic has a key at all, so that one endpoint is keyed and the
other is not. See
[XTypes 1.3 §7.2.2.4.6, KeyErased](https://www.omg.org/spec/DDS-XTypes/1.3/PDF#page=65).

For a union-valued struct key whose discriminator is not a key, the
selected arm is part of the key. Every discriminator value that selects a
writer arm must then select a reader arm that holds the writer's arm
value unchanged. Writer label 9 with no corresponding reader arm or
default makes the endpoints incompatible. Adding a compatible reader
default lets the sample through with its arm and trailing guard intact.
With a key discriminator, only the discriminator is part of the key, and
label 9 is dropped as in an ordinary field. See
[XTypes 1.3 §7.2.4.4.8, Table 19](https://www.omg.org/spec/DDS-XTypes/1.3/PDF#page=84)
and the [key mapping cases](#key-mapping).

The [default label cases](union_evolution/default-labels.xml) check each
writer discriminator value that selects the writer's default member: an
explicit label of that member, and a value that a reader member lists
next to a label it shares with the writer. Before this check, both
matched with an incompatible reader member, so the reader dropped or
truncated the case.

The [enum cases](union_evolution/key-arms.xml) also check a writer
arm with two labels. Covering only one label is insufficient. Conversely,
explicit reader cases can cover a writer default when they exhaust the
writer's enum. Cases with different arm keys check that the same
compatibility rule applies when either side selects its default. A reader
that maps a missing enum literal to its own default can receive the
ordinary field. The same conversion prevents matching for a struct key.

The [union extensibility cases](union_extensibility/CMakeLists.txt) add
reader label 3, either on an existing member or for a reader-only member,
directly or through the reader's default. A final union requires identical
label sets, so these endpoints do not match. A writer of an appendable or
mutable union sends only the discriminator for value 3. The reader then
constructs its selected member with the default value, both in an ordinary
field and in a struct key. Appendable unions use XCDR2 only.

The [union label cases](union_labels/CMakeLists.txt) compare unions by the
values that select their members. Final unions match if the same values
select a non-default member and both or neither have a default member, so
a redundant label on the default member and a union with only a default
member match. Splitting a case changes the member that a label selects,
which only `ignore_member_names` allows. Other unions need a value that
selects a non-default member in both. A label shared only through the
default member of one side, as in `{case 7: a; case 8: b}` against
`{case 7: default: a}`, does not count.

The same directory has the cases for the rules for union members of both
versions that `Compatibility/AssignabilityRules` selects, through the
`XTYPES_1_4_BETA1` argument of `xmltype_case`. With the XTypes 1.4 Beta 1
rules, reordered and inserted cases with ids equal to the member index match
for final and appendable unions, a renamed case with a new id or swapped
labels do not, and a reused id needs an assignable type. With the 1.3 rules,
the default, members with the same name need the same id and vice versa, so
reordered and inserted cases and a reused id do not match, while a renamed
case with a new id and swapped labels do: the reader reads the value as the
member that the label selects in its own type.

## Key mapping

Each writer instance must remain a distinct reader instance, so every
writer key value must reach the reader unchanged. XTypes states its key
rules for the direct members of a struct. Cyclone applies them at every
depth of a key: union arms and discriminators, nested structs including
their bases, and the elements of sequences and arrays. A key may not
pass through `@try_construct` substitution or truncation anywhere. Enum,
bitmask and unsigned-integer keys need every writer value to be valid at
the reader. String and sequence keys need a reader bound at least as
large as the writer's, even when the QoS ignores bounds. Map keys are
rejected. A member of the topic struct must be a key on both sides or on
neither, and each pair of union arms in a key also follows the ordinary
rules.

Data outside the key keeps the ordinary rules. That includes structs and
unions with keys of their own that occur outside the topic key: as
sequence elements, union cases, the cases of a union topic or ordinary
members. Their key members identify nothing there, so no key rule applies
to them, as if their key annotations were erased (XTypes 1.3 §7.2.2.4.6,
KeyErased). Their key sets may differ, a key member may exist on one side
only, a string key may have a smaller bound if the QoS ignores bounds, and
a discriminator may be a key on one side only. As for any enum member,
`@try_construct` handles a literal the reader lacks. Only an explicit
must-understand makes such a member required: on the writer's member
always, and on the reader's member with the XTypes 1.3 rules, the default.
The [outside-key cases](key_mapping/outside-key.xml) check this in each
position, with inherited key members and with key discriminators, and the
same pairs as topic types as controls. A final struct in a sequence or as
a member of an appendable or final struct is compared through its minimal
identifier, which includes the key and must-understand annotations. The
relaxed interpretation of strong assignability, the default, ignores them;
with `Compatibility/StrictAssignability` they must be the same. As a key
member, a final struct with other key members never matches.

Each of the [key mapping pairs](key_mapping/CMakeLists.txt) has a
narrow and a wide type. The narrow reader rejects the wide writer, and
the wide reader receives the narrow writer's sample unchanged. Before
this check, the narrow readers matched in all of the following.

| Pair | Writer key the narrow reader would change |
|---|---|
| `enum` | literal `D`, replaced by the default literal `A` |
| `string_case` | a string arm longer than the reader's bound, truncated |
| `string_case_to_default` | the same string arm, reaching the reader's default arm |
| `enum_case` | an enum arm with literal `D` |
| `discriminator`, `key_discriminator` | discriminator `D`, replaced by `A` in a struct key |
| `topic_key_discriminator` | the same, in a union topic type with a key discriminator |
| `nested_union` | inner union case 3, missing at the reader |
| `union_sequence` | the same, in the elements of a sequence |
| `enum_sequence` | elements with literal `D` |
| `struct_sequence`, `struct_array` | elements of an unkeyed struct with a long string |
| `bitmask` | `uint8` values outside a bitmask with two flags |
| `bitmask_flags` | a bitmask with a third flag |
| `base_member` | a long string in the base of an unkeyed nested struct |

The narrow readers in the `key_discriminator`, `sequence_bound` and
`member_sequence_bound` pairs and the `case_extensibility` case were
already rejected. The `swapped_key` cases reject topic structs keyed on
different members. The remaining cases check what stays allowed. With a key discriminator,
union arms may evolve in either direction. A nested struct outside the
topic key follows the ordinary rules, whatever keys it or its base
declares. Several writer arms may reach the reader's default
arm, because the reader keeps the writer's discriminator.

## Mutable inheritance

The [inheritance cases](inheritance/CMakeLists.txt) use a mutable
base with two keys (`tenant` and `zone`) and an ordinary member (`epoch`).
The derived struct adds `flags`, `reading` and a trailing `guard`.
The second type pair reorders declarations in both the base and the
derived struct. Both XCDR1 and XCDR2 gave the following results.

| Change | Reader result |
|---|---|
| Reorder declarations, retain IDs | All six values were preserved in both directions, including guard `0xc0dec0de`. |
| Renumber the inherited `zone` key from 5 to 6 | Both endpoints reported incompatible type consistency in both directions. |
| Renumber the inherited non-key `epoch` from 32 to 34 | Only the reader's `epoch` defaulted to zero in either direction. |
| Base writer, derived reader | All inherited values arrived and the three derived fields defaulted to zero. |
| Derived writer, base reader | The three inherited values arrived and the reader skipped the derived fields. |

A separate case, `OnEmpty`, derives from a mutable struct without members. Its
only member arrived in both representations.

The renumbering cases ignore member names to isolate the effect of the
ID change. The stable-ID cases check names. The writer CDR dumps show
the data member order changing from `19,32,5,41,21,47` to
`5,19,32,21,41,47`. In the key-only samples the order changes from
`19,5` to `5,19`. These are serialized sample keys. RTPS KeyHash and
instance handles are outside the scope of these cases.

XTypes 1.3 does not allow a derived struct to declare key members, so that
its key is the key of its base. XTypes 1.4 Beta 1 allows it. Cyclone DDS
creates topics of types that contain such a struct only with
`Compatibility/AllowDerivedKeys`; remote types with them match whatever
the setting. The [derived-key cases](inheritance/derived-keys.xml) declare
a key in a struct whose base has none and check with `-I` that the
instances are those of the struct with the members of the base inlined,
also where the base is a key elsewhere in the topic type. The derived
struct does not match its base as the topic type or as a key member, in
either direction. Without the setting, creating the topic fails.

Run the cases with `ctest --test-dir build -R '^xmltype_inheritance_'`.
From [inheritance](inheritance/), the following command
also prints the TypeObjects, descriptor instructions, data and key bytes.

```sh
xmltype -r 2 -c 11001 -E ZONE_ID=5 EPOCH_ID=32 -M -CC -e sample.xml \
  types.xml Inheritance::Derived/Inheritance::Reordered sample.xml
```

## Instance identity

The [instance identity cases](instance_identity/CMakeLists.txt) keep one
writer and reader matched across a series of writes. Each letter in the
test is the expected instance for one write. Both endpoints must reuse the
handle for a repeated letter and distinguish every pair of different
letters. The reader also checks the entire sample, including the guard.
Changing only the payload and guard must leave the instance unchanged.

| Key fields | Writes per encoding | Distinct instances in XCDR1 and XCDR2 |
|---|---:|---|
| Two empty final structs | 3 | 1. Neither component has a value that can vary. |
| Tenant and an unbounded sequence of empty final structs | 9 | 4. The keys were (17, length 0), (18, length 0), (17, length 1), and (17, length 3). |
| Tenant and an unbounded sequence of final structs containing a `uint16` | 13 | 5. Changing the single element's value from 0 to `0x1234` added an instance at the same tenant and length. |
| A `float128`, an array of two and a final struct holding one | 8 | 7. Each change in a value is another instance, also from 0 to -0, as keys compare the bytes of the value. |

In every case, revisiting a key returned its original handle. The
negative controls deliberately give two labels to one key, or one label
to two keys, one of them to 0 and -0 as `float128` keys. These
expectations must fail.

[XTypes 1.3 §7.2.2.4.4.4.8](https://www.omg.org/spec/DDS-XTypes/1.3/PDF#page=62)
includes both a sequence's length and its elements in the key. The abstract
[structure model (§7.2.2.4.4.2)](https://www.omg.org/spec/DDS-XTypes/1.3/PDF#page=57)
allows any number of members, but the
[XML mapping (§7.3.2.5.1.2)](https://www.omg.org/spec/DDS-XTypes/1.3/PDF#page=117)
requires at least one. Cyclone accepts the zero-member XML definition.
The nonempty-element control uses a separate library that satisfies the
XML mapping.

For the empty pair, both members carry `IS_KEY` in the TypeObject. The
generated descriptor has zero leaf keys and the key payload is empty.
For the sequence of empty structs, the XCDR1 key payload is two 32-bit
words, tenant and element count. XCDR2 inserts a DHEADER of 4 before the
count. Even at length 3, the elements add no bytes. These observations
concern serialized sample keys and DDS instance handles. RTPS KeyHash
was not measured.

The regular CTests use one participant. A separate Cyclone run put the
writer and reader in different domains joined by the in-process transport.
All 50 writes across the two representations produced the same grouping.
Both endpoints matched without incompatible QoS. The remote writer
advertised the following root TypeIdentifier hashes in both encodings,
matching the types registered in each domain.

| Fixture | Minimal | Complete |
|---|---|---|
| Empty pair | `380b98df2a2a38dd3dfd90109464` | `ee14591d8060d4caefd9c0f4c8eb` |
| Sequence of empty structs | `caaef40076970cc71a8d59f3e7bd` | `bd3b349473e652167548d9896090` |
| Sequence of nonempty structs | `8deb5241b777bdddd1388c7e0df9` | `c356fcd7d9c15242f232cef94434` |

Run `ctest --test-dir build -R '^xmltype_(check_)?instance_identity_' -V`
to see the handle observations. From [instance_identity](instance_identity/),
the following command also prints the type descriptions, descriptors and
serialized keys. Change `-r 2` to `-r 1` for XCDR1.

```sh
xmltype -r 2 -c 11001 -M -CC -I -E ELEMENT=Empty empty.xml keyed.xml Identity::Keyed \
  A base.xml A update.xml B tenant.xml C one.xml D three.xml A base.xml
```

## Recursive type graph

The [recursive cases](recursive/CMakeLists.txt) use two mutually recursive
mutable structures. A `Node` has a bounded sequence of up to two `Edge`
values. Each edge contains a child node by value. An empty sequence
terminates a branch. A keyed `Envelope` contains the root node and a
trailing guard.

The [sample tree](recursive/base.xml) has four nodes and three edges.
The first child has a child of its own, and the second child is a leaf.
Guards follow each node's sequence, each edge's fields, and the root in
the envelope. The tests compare all eight guards.

| Writer and reader | Result in both XCDR1 and XCDR2 |
|---|---|
| Same schema, V1 or V2 | The full tree arrived, including the sibling after the nested branch. |
| V1 writer, V2 reader | The reader's added `uint64 extra` defaulted to zero on all three edges. |
| V2 writer, V1 reader | The reader skipped three distinct nonzero `extra` values and preserved every remaining field. |
| Different types for `Edge.cost` | Changing V2's `uint32` to `string` made both endpoints report incompatible type consistency in both directions. |
| Prune the tree, then change the envelope key | Replacing the whole branch with a leaf preserved the handle for key 7. Changing only the key to 8 produced a second instance. Revisiting each key recovered its handle. |

The rejection checks why the traversal of the graph matters. On reaching
`Edge.child`, the matcher has already visited the pair of node types.
It must still check the next edge member, `cost`.
[XTypes 1.3 §§7.2.4.2–3](https://www.omg.org/spec/DDS-XTypes/1.3/PDF#page=76)
define strong assignability and delimitation. The [sequence rule in Table 17](https://www.omg.org/spec/DDS-XTypes/1.3/PDF#page=80)
requires strongly assignable elements. Here the elements are mutable
structures, so the compatible addition satisfies that requirement in
both encodings. [Table 19](https://www.omg.org/spec/DDS-XTypes/1.3/PDF#page=83)
gives the member matching and construction rules.

`Edge` and `Node` form a strongly connected component (SCC) of length
two, with indices 1 and 2 respectively. The envelope is outside the
cycle. Reversing the XML declaration order left the component hashes,
indices and serialized samples unchanged. The hashes also stayed the same
between XCDR1 and XCDR2, as the [TypeIdentifier algorithm in §7.3.4.9.2](https://www.omg.org/spec/DDS-XTypes/1.3/PDF#page=133)
uses little-endian XCDR2 to serialize the TypeObjects in either case.

| Schema | Minimal SCC hash | Complete SCC hash | Writer data bytes, XCDR1 / XCDR2 |
|---|---|---|---|
| V1 | `412925699c822460149dc006eda6` | `490305b4bad60cbc6dae77cd415c` | 400 / 240 |
| V2 | `10ad1b1522d7df30a5108a3b96c0` | `f6f64a902bcab866967a2b128a8d` | 460 / 276 |

The byte counts exclude the encapsulation header. The serialized key for
`tree_id = 7` was identical across revisions within each encoding (20
bytes in XCDR1 and 12 in XCDR2).

The regular CTests use one participant. A separate two-domain Cyclone run
over `fakeudp` confirmed evolution, rejection and instance identity. For
each revision and encoding, a receiver that had registered no XML type
also built a descriptor from the discovered writer's TypeInformation,
retrieved the Minimal and Complete TypeObjects for the envelope and both
recursive types, and received the full tree.

Run the fixture group from the repository root with
`ctest --test-dir build -R '^xmltype_(check_)?recursive_' --output-on-failure`.
To inspect the recursive references and the writer's bytes, run the
following from [recursive](recursive/).

```sh
for x in 1 2; do
  xmltype -r "$x" -c 11001 -M -CC -E COST_TYPE=uint32 \
    E1=0x100000001 E2=0x200000002 E3=0x300000003 -e base.xml \
    v1.xml v2.xml RecursiveV2::Envelope/RecursiveV1::Envelope added.xml
done
```

## Enumerations and bitmasks

The [enumeration and bitmask cases](enum_bitmask/CMakeLists.txt) include a
16-bit bitmask without any flags. The value zero and the guard that follows
the bitmask were preserved in both XCDR1 and XCDR2.

The [bitset cases](enum_bitmask/bitset.xml) declare the same bitmask once
as `bitmask` and once as `bitset`, which RTI Connext's XML type schema
defines as an RTI extension with the same `flag` children. The XTypes XML
type representation has no `bitset` element. Both give the same type, so
they match in both directions and the value reaches the reader unchanged.
A [`bitset` with `bitfield` children](enum_bitmask/bitfield.xml), as for an
IDL bitset, is refused: bitsets are not supported.

The [enumerator order cases](enum_bitmask/order.xml) declare the same final
enum with its enumerators in descending and ascending order. The type lists
them by value either way (XTypes 1.3 7.3.4.5), so the two types match in both
directions, and both enumerators reach the reader unchanged. Two appendable
enums that give value 0 different names, one declared in descending order,
are refused in both directions.

The [enumerator value cases](enum_bitmask/value.xml) give an enumerator of
an appendable enum another value. Enumerators with the same name must have
the same value (XTypes 1.3 Table 18), so these types are refused in both
directions. An enum with an additional enumerator still matches.

## Try-construct placement

The [try-construct cases](try_construct/CMakeLists.txt) check where
`tryConstruct="trim"` is allowed. TRIM only applies to values that have a
length (XTypes 1.3 Table 11): strings and sequences, also as the elements
of an array. Loading the type library fails if TRIM is set on a union
discriminator, an `int32` member, an enum or bitmask member, a union case,
or the elements of an `int32` sequence. DISCARD and USE_DEFAULT on the
discriminator load. TRIM on an array of bounded strings trims each element:
a writer's string longer than the reader's bound of four reaches the reader
as its first four characters. An unknown `elementTryConstruct` value fails
to load, too.

The [array cases](try_construct/arrays.xml) set the try-construct of the
elements of an array with `arrayElementTryConstruct`, a Cyclone extension
like `elementTryConstruct` for sequences: the XML syntax has no place for the
element flags of an array. A string that is too long for the reader then
gets an empty value with `use_default`, and is trimmed with `trim`. With
`tryConstruct="use_default"` on the member instead, the whole array gets its
default value. The element setting appears in the printed type information,
and `trim` on the elements of an `int32` array fails to load.

Run them with `ctest --test-dir build -R '^xmltype_(check_|output_)?try_construct_'`.

## Preventing type widening

The [widening cases](widening/CMakeLists.txt) set `prevent_type_widening`
with `-c 11011`. An appendable reader with an optional member that the
writer lacks receives the writer's samples with that member absent, also
when the appendable type is nested in a mutable one.

A reader member that is not optional while the writer's is optional is
widening: the writer may leave it out. Such a pair does not match, while
the reverse pair does.

For unions, a discriminator value that is valid in both types must not
select a reader case while it selects no writer case: the reader would
construct that case with its default value. So an extra reader case or
label, or a reader default member, only matches a writer with a default
member, whereas a writer case that the reader lacks matches, and the
reader drops that sample. The cases cover `int32`, enum and boolean
discriminators. Appendable unions use XCDR2 only.

## Member names

The [member name cases](member_names/CMakeLists.txt) check that loading a
type library fails for a struct with a member named like a member of the
base type of its base type, and for a union with a case named
`discriminator`. Member names must be unique in a struct and its base
types, and the name of the discriminator is reserved.

## Minimal equivalence

The [minimal equivalence cases](minimal_equivalence/CMakeLists.txt) use a
final struct as the element of a bounded sequence, where XTypes 1.3
requires strong assignability. A final struct is not delimited, so the
minimal identifiers of the element types must be equal. By default Cyclone
compares them with differences erased that do not change the type: the
nested and automatic member id flags of structs and unions, aliases, the
order of union labels and labels on the default case, key and
must-understand flags, and member names if the reader ignores them. A
struct with automatically hashed member ids therefore matches one with
the same ids given explicitly, and a member type given through an alias
matches the type itself, unless `Compatibility/StrictAssignability` is
set. Another member type is always incompatible.

## Tool behavior

The [wide-discriminator union cases](unions/CMakeLists.txt) check that
discriminator `4294967303` selects the default arm even though its low 32
bits match label 7. A deliberately wrong expectation checks that the
comparison detects a mismatch in the 64-bit arm value. These fixtures
also test variable expansion in the writer and expected samples.

The [variable cases](variables/CMakeLists.txt) check command-line
assignments, environment fallback, explicit empty values, and a type
library whose filename contains an equals sign.
