# Cyclone DDS XTypes 1.3 caveats

## Extensibility in IDL

DDS-XTypes 1.3 specifies `appendable` when a type's extensibility is
unspecified and permits a compiler override. For an IDL declaration without
an extensibility annotation, Cyclone's compiler (IDLC) uses the following
rules. [DDS-XTypes 1.3, §7.3.1.2.1.8](https://www.omg.org/spec/DDS-XTypes/1.3/PDF#page=96)

| IDL declaration | Extensibility chosen by IDLC |
| --- | --- |
| Struct without a base, or union | `final` unless changed with `idlc -x`. |
| Derived struct | Its base's extensibility, regardless of `-x`. |
| Enum or bitmask | `appendable` with `-x appendable`, otherwise `final`. |

The XML type library importer (dyntypelib, and so `xmltype`) follows the
same rules, with `final` as the default unless changed with
`dtl_set_default_extensibility` or `xmltype -x`, so that a type without an
extensibility gets the same TypeIdentifier from IDL and from XML. Other
vendors' XML follows the XTypes default of `appendable`: read their
libraries with `xmltype -x appendable`.

## Type definitions and language bindings

- IDLC and the runtime C topic descriptor builder cannot map a type containing
  a map or bitset to a C sample.
- Union inheritance is unsupported.
- IDLC refuses `@external` on collection elements such as
  `sequence<@external T>`. Its C backend ignores explicit member `@default`
  values.
- IDLC ignores annotations written in the alternative `//@` syntax, as well
  as `@verbatim`, `@ignore_literal_names`, and `@non_serialized`. The
  CompleteTypeObjects it generates omit applied user-defined annotations.
- The C binding has no OMG `DynamicData` API for reading or writing individual
  sample members.
- XML type import covers a subset of the XML representation. For example,
  `xmltype` requires an explicit decimal integer value for each enumerator.
  XTypes also permits an expression or an omitted value. It refuses maps
  (members or typedefs with the `mapKeyType` or `mapMaxLength` attributes)
  and bitsets with `bitfield` children as unsupported. XSD type import is
  unsupported. [DDS-XTypes 1.3, §7.3.2.7.1](https://www.omg.org/spec/DDS-XTypes/1.3/PDF#page=118)

## Try-construct of sequence elements

`TRIM` on a bounded sequence only applies to its length: a reader drops the
elements beyond its bound. If an element cannot be constructed, the sequence
still discards the sample, or gives the enclosing value with `USE_DEFAULT` its
default value, wherever that element is, also beyond the bound. Giving the
elements their own `@try_construct` contains such failures, as in
`@try_construct(TRIM) sequence<@try_construct(USE_DEFAULT) string<4>, 3>`,
where a string that is too long becomes empty and the sequence is still
trimmed.

## Try-construct of optional members

An optional member with `USE_DEFAULT` whose value cannot be constructed is
absent, rather than present with the default value of its type: XTypes
initializes an optional member whose value is not provided as not present.
This holds for every type, from a string that is too long to a struct with a
value inside it that cannot be constructed. A bitmask with bits the reader
does not know is not such a value: the reader drops those bits. `TRIM` still
trims. The serialized data that `dds_takecdr` and `dds_readcdr` return keep
the value as received, as they do for any value that gets its default value
because something inside it cannot be constructed.
[DDS-XTypes 1.3, §7.2.2.4.4.4.9](https://www.omg.org/spec/DDS-XTypes/1.3/PDF)

## Try-construct of array elements

XTypes 1.3 gives the elements of an array a try-construct setting of their
own, separate from that of the member or union case, but IDL 4.2 has no place
to write it. IDLC accepts `@try_construct` between the name and the dimensions
of an array declarator as an extension, for members, union cases and
typedefs. It sets the try-construct flags of the elements only.
[DDS-XTypes 1.3, §7.3.1.2.1.12](https://www.omg.org/spec/DDS-XTypes/1.3/PDF)

```idl
typedef string<4> Names @try_construct(TRIM) [2];
struct S {
  string<4> a @try_construct(USE_DEFAULT) [2];
  @try_construct(USE_DEFAULT) string<4> b @try_construct(DISCARD) [2];
};
```

A `@try_construct` annotation on the member or case applies to its elements
too, unless the declarator has one of its own. `TRIM` is only accepted for
elements that are strings or sequences, or typedef'd arrays of those. Other
IDL compilers reject this syntax, so IDL shared with them has to hide it
behind a preprocessor condition.

A reader follows the type information. With `USE_DEFAULT` for the member or
case, an element that cannot be constructed gives the whole array its default
value, or makes an optional member absent; with `USE_DEFAULT` for the
elements, only that element gets its default value. In the example,
a string in `b` that is too long empties all of `b`, one in `a` only that
string. A member of a typedef'd array has no element setting at the point of
use, so `USE_DEFAULT` on it applies to the whole array. `TRIM` has no meaning
for an array as such (Table 11), so `TRIM` on the member or case applies to
elements that have `DISCARD`. Arrays of typedef'd arrays are arrays of
arrays: with `USE_DEFAULT` for the outer elements and `DISCARD` for the
inner ones, an inner element that cannot be constructed gives the whole
inner array its default value.

IDLC publishes `TRIM` on the member or case of an anonymous array on the
elements only, so that `@try_construct(TRIM) string<4> a[2]` and
`string<4> a @try_construct(TRIM) [2]` have the same type information.
Versions up to 11.1 also put it on the member or case, which gives such a
type, and every type that contains one, other type identifiers. Against
code generated by those versions, a final type with such a member or case
matches as the topic type and as a member of a mutable struct, but not, on
either side, as a member of a final or appendable struct or as the element
of a collection, where it must be strongly assignable, also with the relaxed
strong assignability; with `DISALLOW_TYPE_COERCION` it matches nowhere.
There is no option to keep the old identifiers. For a member of a typedef'd array, the member or case is the
only place for `TRIM`, and IDLC keeps it there, but warns, as other
implementations may not apply it to the elements. Putting it in the typedef
avoids that (`-Wno-trim-typedef-array` silences the warning).

The Dynamic Type API sets the element setting of an array type with
`dds_dynamic_type_set_try_construct`, and XML type definitions with an
`arrayElementTryConstruct` attribute next to `arrayDimensions`, both Cyclone
extensions. A `tryConstruct` attribute on such a member applies to the
array. So `tryConstruct="TRIM"` on it gives `TRIM` for the member and
`DISCARD` for the elements, which a reader handles as IDLC's form but which
has other type identifiers than both the form of IDLC now and that of
earlier versions. `arrayElementTryConstruct="TRIM"` instead gives the type
information of IDLC.

## Keys outside the topic key

Only the key of the topic type identifies instances. Cyclone applies the key
rules of the assignability table (XTypes 1.3 Table 19) to the topic type and
to everything in its key, at every depth, and makes sure that each writer
key reaches the reader unchanged. A struct or union with key members of its
own that is not part of the topic key, such as a sequence element, a union
case, the case of a union topic or an ordinary member, is compared as if its
key annotations were erased, the KeyErased view of 7.2.2.4.6, which 1.3
applies only to the members of a struct. So the key sets of such a struct may
differ, a key member may exist on one side only and then gets its default
value or is dropped, and the discriminator of such a union may be a key on
one side only. Only an explicit must-understand member can still make
such a member required, as described below. Final types in a sequence or as
members of an appendable or final struct are compared through their minimal
type identifiers, which include the key and must-understand annotations;
see strong assignability below for when these are ignored.
[DDS-XTypes 1.3, §7.2.4.4.8](https://www.omg.org/spec/DDS-XTypes/1.3/PDF#page=84)

## Key members in derived structs

XTypes 1.3 forbids key members in a struct that derives from another, so
that a derived struct has the key of its base. XTypes 1.4 Beta 1 allows
them. Cyclone creates topics of types that contain such a struct, anywhere,
only with `Compatibility/AllowDerivedKeys`; without it `dds_create_topic`
fails. The key of a derived struct with key members of its own is that of
the struct with the members of its bases inlined, also if the base has no
key or is a key elsewhere in the topic type, and such a struct does not
match its base as the topic type or in the topic key. Outside the topic key
the ordinary rules apply. Remote types with such structs are accepted and
matched whatever the setting. The check needs the type information of the
topic: topics of types without it (generated with `idlc -t`, a custom
sertype without it, or a build without the type library) are not checked.

IDLC refuses such key members, given with `@key` or with `#pragma keylist`,
unless given `-f derived-keys`, for every language it generates code for.
The option only accepts the IDL: the topics still need
`Compatibility/AllowDerivedKeys` at run time. `#pragma keylist` naming
only members of the base of a derived struct remains accepted without it.

`#pragma keylist` makes the member declaration that it names a key, which
differs from the struct with the members of its bases inlined in two ways.
Naming one of several declarators of a member (`long x, y;`) makes all of
them keys. A keylist for a derived struct that names a member of its base
makes that member a key of the base itself, and so of every other struct
derived from it and wherever the base is used. A derived struct with such a
keylist needs a base of its own.
[DDS-XTypes 1.3, §7.2.2.4.5](https://www.omg.org/spec/DDS-XTypes/1.3/PDF#page=63)

## Must-understand members

A must-understand member concerns a reader that receives a member it does
not know, so the reader's type must have every must-understand member of
the writer's type. XTypes 1.3 Table 19 exempts optional members from this,
while the other column of the same table requires the reader to have a
must-understand member whenever the writer's sample contains it, optional
or not. Cyclone follows the latter, as XTypes 1.4 Beta 1 does: an optional
member is exempt only in mutable types, where the flag travels with the
member and the reader drops just the samples that contain it. In an
appendable type the reader cannot see that the member was sent, so a
writer type with an optional must-understand member that the reader lacks
is not assignable. Cyclone DDS 11.1 and older accept such a pair.

XTypes 1.3 also requires a non-optional must-understand member of the
reader to exist in the writer. Cyclone does so by default, as do Cyclone
DDS 11.1 and older and the other implementations that are known. With
`Compatibility/AssignabilityRules` set to `xtypes-1.4-beta1`, Cyclone
follows 1.4 Beta 1, which drops that requirement: nothing arrives that the
reader could fail to understand, and the reader gets the default value of
the member. A node with that setting matches such a pair while a node with
the default, or an older version, does not, so the endpoints then match on
one side only. The setting is described under union members below.
Members that act as a key are required by the key rules regardless of the
must-understand flag, and a missing one is reported as a key mismatch.
[DDS-XTypes 1.3, §7.2.4.4.8](https://www.omg.org/spec/DDS-XTypes/1.3/PDF#page=84)

## Union members

For the names and ids of union members, Cyclone follows XTypes 1.3 by
default, and XTypes 1.4 Beta 1 if `Compatibility/AssignabilityRules` is set
to `xtypes-1.4-beta1`; the same setting selects the rule for the
must-understand members of the reader, see above. 1.3 requires members with
the same name to have the same id and vice versa, for every extensibility,
and has no other rules for them. 1.4 Beta 1 keeps that for mutable unions
only. In final and appendable unions, members with the same name may have
different ids if both ids equal the member index (the position of the case,
counting the discriminator as 0), as automatic ids do. So the cases of
final and appendable unions can be reordered, and cases can be inserted
into appendable unions; a final union still needs the same labels. In
return, a label must select members with the same name, unless
ignore_member_names is set, and with the same id, unless one of the ids
equals its index; and members with the same id that is not their index must
have assignable types. Labels of a default member are exempt from the
per-label rule, as they do not change which member a value selects. The ids
that `-f legacy-union-member-ids` assigns from 0 do not equal the index and
so count as explicit; ids that follow an explicit `@id` continue from it
and may equal their index.
[DDS-XTypes 1.3, §7.2.4.4.8](https://www.omg.org/spec/DDS-XTypes/1.3/PDF#page=84)

The 1.3 rules accept unions in which the labels of two members were
swapped, or a case was renamed and given another id under the same label,
so that a value written as one member is read as another.

In a mutable union too, a reader reads the case that the discriminator
selects in its own type, whatever the member id in the data, as both
versions construct the reader's case from the writer's case by the
discriminator value. In XCDR1, the case is the first parameter after the
discriminator whose id can be a member id: a parameter with `PID_IGNORE`,
another short id from 0x3F03 up or the implementation-extension flag is an
unknown member, which is skipped, or refused if it is must-understand or
the reader refuses unknown data. XCDR2 has no such ids.
[DDS-XTypes 1.3, §7.2.4.4.8, §7.4.1.2.1](https://www.omg.org/spec/DDS-XTypes/1.3/PDF#page=82)

The setting applies to every reader and writer of a domain instance and is
not sent in discovery, so two nodes with the same setting decide alike.
Cyclone DDS 11.1 and older, and the other implementations that are known,
follow 1.3. The two versions decide differently on the following pairs, so
that between nodes with different settings, or between a node set to
`xtypes-1.4-beta1` and one of those, the endpoints match on one side only. A
system should therefore use one setting throughout. Cyclone DDS 11.1 and
older also reject every final pair in which members with the same id have
different labels.

| Pair of unions | XTypes 1.3 (default, 11.1 and older) | XTypes 1.4 Beta 1 |
| --- | --- | --- |
| Final or appendable, cases reordered, automatic ids | Rejects | Accepts |
| Appendable, a case inserted before others, automatic ids | Rejects | Accepts |
| Appendable, a case replaced by one with another name and label but the same id | Rejects | Accepts, for an explicit id if the two types are assignable |
| Any extensibility, a case renamed and given another id under the same label | Accepts (11.1: not for final unions) | Rejects |
| Any extensibility, labels swapped between cases, or a case with several labels split | Accepts (11.1: not for final unions) | Rejects |
| Any extensibility, a member keeps its name and explicit id but moves to another label where the type is not assignable; with ignore_member_names, whatever the names | Accepts (11.1: not for final unions) | Rejects |
| With ignore_member_names, a label selects members with different ids, neither of them their index | Accepts (11.1: not for final unions) | Rejects |

1.4 Beta 1 also names an option of the type consistency policy for a reader
that selects the 1.3 rules, but neither describes it nor defines how it is
sent. Cyclone does not implement it: a setting of the reader alone would
only make the reader's side match.

## Order of union case labels

XTypes 1.3 Annex B orders the labels of a union member by value. IDLC, the
XML type library and the Dynamic Type API list them in increasing order of
the 32-bit signed integer that the type object holds, so that the label
0x80000000 of a `uint32` discriminator comes first (see below). IDLC in
Cyclone DDS 11.1 and older kept the order of declaration, so a union with a
case such as `case 3: case 1:` has another type identifier in C and C++
code generated by those versions, as do the types that contain it. IDLC
warns about such cases, unless given `-Wno-union-label-order`.

Cyclone DDS 11.1 and older compare union labels by their order. Against a
peer of such a version, a final union with such a case matches on one side
only if it is the topic type or a member of a mutable struct, and on
neither side if it must be strongly assignable, as a member of a final or
appendable struct or as the element of a collection. With
`DISALLOW_TYPE_COERCION`, such a union of any extensibility, and every type
that contains it, does not match those versions anywhere. `idlc -f
legacy-union-label-order` keeps the declared order, and so the identifiers
of earlier versions, for C and C++; the Python binding has the environment
variable `CYCLONEDDS_PYTHON_LEGACY_UNION_LABEL_ORDER` for this. This
version matches code generated with and without the option, except where
minimal identifiers are compared: with `DISALLOW_TYPE_COERCION`, and in a
strong position with `Compatibility/StrictAssignability` set to `true` on
either side (see strong assignability below).

## Nestedness and automatic member ids in minimal type objects

The minimal type object of a struct or union has the same type flags as the
complete one, but XTypes 1.3 Annex B defines `TypeFlagMinimalMask` to select
only the extensibility. IDLC and the library apply it: the nested flag
(`@nested`, `@default_nested`, `idlc -n true`, `dds_dynamic_type_set_nested`)
and the automatic member id flag (`@autoid(HASH)`, `autoid="hash"` in XML,
`dds_dynamic_type_set_autoid`) are only in the complete type object. Neither
affects assignability, so two types that differ only in these now have the
same minimal identifier. The library applies the mask when it derives a
minimal type object from a complete one, and keeps the flags of a minimal
type object it received, so that it reproduces the identifier of the
sender.
[DDS-XTypes 1.3, Annex B](https://www.omg.org/spec/DDS-XTypes/1.3/PDF#page=281)

IDLC and the library of Cyclone DDS 11.1 and older keep the flags, so such a
type and every type that contains it have another minimal identifier there.
Against those versions, and against a participant with
`Compatibility/StrictAssignability` set to `true`, a final type with one of
these flags does not match in a strong position, on either side, and with
`DISALLOW_TYPE_COERCION` it does not match anywhere. `idlc -f
legacy-minimal-type-flags` keeps the flags in the minimal type objects of
generated C and C++ code, and so the identifiers of earlier versions. This
version matches code generated with and without the option, except where
minimal identifiers are compared, as for the order of union case labels
above. Types from the Dynamic Type API, XML type libraries and
`dds_create_topic_descriptor` always leave the flags out. The latter also
applies to a complete type object received from an older version, so that
a topic made from it does not match that peer in these cases, and a minimal
dependency that the peer announces cannot be found among the local types
and has to be obtained through type lookup.

Matching may use a peer's complete type when its minimal type is not (yet)
known, for example because the local node has the same complete type. Where
strong assignability is strict, it does so only if the minimal identifier
derived from the complete type is the one the peer announced. Otherwise it
requests the peer's minimal type and decides once that is known, because
the peer compares the minimal identifiers and deciding on the derived one
would give a match on one side only.

## Union case labels of unsigned discriminators

A TypeObject holds case labels as 32-bit signed integers, so XTypes 1.3
gives no label for the values from 2^31 up of a `uint32` discriminator, and
none outside the `int32` range for 64-bit discriminators.
[DDS-XTypes 1.3, Annex B](https://www.omg.org/spec/DDS-XTypes/1.3/PDF#page=291)
Cyclone reads the label of a `uint32` or bitmask discriminator as the bit
pattern of the value, so that 0x80000000 is label -2147483648, and IDLC,
the XML type library and the Dynamic Type API produce such labels. Labels
of narrower unsigned discriminators must be the non-negative value: a label
with the sign extended, such as -1 for an `octet` value of 255, is invalid.
Labels of `uint64` discriminators must be in the range 0 to 2^31-1, those
of `int64` discriminators in the `int32` range, which the C serializer
extends with the sign, so that negative labels of an `int64` discriminator
work in IDLC, XML, the Dynamic Type API and from discovery alike. XTypes
1.4 adds 64-bit labels, which Cyclone does not support yet. Other
implementations may refuse TypeObjects with such labels, or read them
otherwise.

## Strong assignability

Where the writer's type is not delimited, XTypes 1.3 requires strong
assignability: a final struct or union used as a member of a final or
appendable struct or as the element of a collection must be equivalent to
the reader's type, which means it must have the same minimal
TypeIdentifier.
[DDS-XTypes 1.3, §7.2.4.3](https://www.omg.org/spec/DDS-XTypes/1.3/PDF#page=76)
Those identifiers also differ in things that do not change the type. By
default Cyclone compares minimal identifiers derived with the following
differences erased, at every depth:

- The nested and automatic member id flags of structs and unions, which
  `@nested` and `@autoid(HASH)` set and which say how a type was declared.
- Aliases, which XTypes 1.3 itself treats as their related type
  elsewhere, but which have type objects of their own below the outermost
  level.
- The order of the labels of a union case, and labels on the default case.
- The names of struct and union members, if the reader's type consistency
  policy sets ignore_member_names. The names of enum literals and bitmask
  flags still count.
- The key and must-understand flags of struct members and union
  discriminators. If the identifiers are otherwise equal, both types have
  the same members, so there is nothing left to be understood. In the
  topic key, the key members are compared separately, so a final struct
  with other key members still does not match there.

`Compatibility/StrictAssignability` set to `true` makes Cyclone require
equal minimal identifiers, as 1.3 says and as Cyclone DDS 11.1 and older
do. A participant announces in its SPDP message which comparison it uses.
Two Cyclone participants use the relaxed comparison only if both announce
it, so that they make the same decision; with Cyclone DDS 11.1 and older,
which do not announce it, the comparison is strict. Other vendors do not
announce it. With the setting `default`, Cyclone uses the relaxed
comparison with RTI Connext 7.0.0 and later, which it recognizes by vendor
id 1.1 and the product version in the SPDP message, and the strict one
with every other vendor and version, including RTI Connext without a
version or older than 7.0.0, RTI Connext Micro, TwinOaks CoreDX, eProsima
Fast DDS and vendors it does not know. In interoperability tests Connext
7.7.0 accepted pairs that only the relaxed comparison accepts, and CoreDX
6.14.1 compares strictly; other Connext versions have not been tested.
The thresholds are in one small table of vendors and first relaxed
versions, which so far only lists RTI Connext.

With `false`, Cyclone uses the relaxed comparison with every other vendor.
If the other side decides differently, a pair that only the relaxed
comparison accepts matches on one side only. A reader and a writer in the
same domain instance use the relaxed comparison unless the setting is
`true`.

The product version of a remote participant is generic: a major, minor and
patch number, taken from its SPDP message in a way that depends on the
vendor id in the RTPS header. RTI Connext and eProsima Fast DDS send it as
vendor-specific parameter 0x8000 with four octets, of which the first
three are the major, minor and patch numbers; a malformed or repeated copy
is ignored. Cyclone DDS and OpenSplice put "node/version/host/target" in
the internals of their participant version info, and the version is taken
from there if it reads as major.minor or major.minor.patch with an
optional suffix. OpenSplice puts a date where the patch number goes, as in
6.9.190705OSS, so a patch number above 255 counts as 0. For Cyclone DDS
peers the version does not affect the decision, because the relaxed
comparison depends on their configuration; what they announce decides.
Other vendors, among which TwinOaks CoreDX, have no known source yet.
Cyclone does not send its version in this form.

## Collections of bitmasks and integers

XTypes 1.3 makes a bitmask and the unsigned integer type of its size
assignable both ways, for example a bitmask with `@bit_bound(32)` and
`uint32`.
[DDS-XTypes 1.3, Tables 15 and 18](https://www.omg.org/spec/DDS-XTypes/1.3/PDF#page=61)
In XCDR2 a sequence or an array has a DHEADER only if its element type is
not primitive, and a map only if its key or element type is not, while
bitmasks and enums are not primitive.
[DDS-XTypes 1.3, §7.4.3.5.3](https://www.omg.org/spec/DDS-XTypes/1.3/PDF#page=153)
A reader of `sequence<uint32>` would take the DHEADER of a writer's
`sequence<BM>` for the length, and a reader of `sequence<BM>` would take
the length of a writer's `sequence<uint32>` for a DHEADER; either drops
the samples or misreads them. Cyclone deliberately
deviates from the tables here: such sequences and arrays are not
assignable, also nested in other collections and in the key, and neither
are maps if only one of them has a DHEADER because of such a pair,
whatever the data representation. A bitmask member and an integer member
are still assignable. Older versions and other vendors may match such
endpoints, which then match on one side only.

## Type discovery

TypeLookup neither requests nor answers `getTypeDependencies`. With an
incomplete advertised dependency list, endpoint matching can use `getTypes`
to fetch dependencies as their IDs become known. A global `dds_find_topic`
or `dds_create_topic_descriptor` can time out if a reply reveals another
dependency and no endpoint triggers the follow-up request.

A recursive type belongs to a strongly connected component (SCC) of types
that refer to each other. Its SCCIdentifier, the type identifier of a member
with `scc_index` 0, stands for the whole component (XTypes 1.3 7.3.4.9.3).
Cyclone lists it among the dependencies in type information instead of the
members, with the size of the sequence of their TypeObjects, also for the
component of the topic type itself (XTypes 1.3 7.6.3.2.1). It accepts both
forms in type information from others, requests the types of a component
with the SCCIdentifier, and answers a `getTypes` request for it with the
TypeObjects of all members, keyed by their own identifiers. A component is
in a reply completely or not at all; a component that is not completely
known is left out of the reply, and the other types requested are still
answered. Pairs keyed by an SCCIdentifier in a reply or a type map are
ignored.

The identifiers of the members of an SCC have the hash of the XCDR2
serialization of the sequence of their TypeObjects, little-endian and
including the DHEADER of the sequence (XTypes 1.3 7.3.4.9.2). Cyclone DDS
11.1.0, the first version with recursive types, left out the DHEADER, so
recursive types and the types that contain them have other identifiers in
11.1.0 and do not match between it and later versions. Neither side
reports a status or logs a warning for endpoints that do not match for this
reason, so all participants that use such types must be upgraded together.
Creating a topic from code generated by 11.1.0 for such a type fails with a
warning that the code must be regenerated, unless
`Compatibility/AllowMismatchingTypeId` is set; the topic then uses the old
identifiers. A component accepted under that option keeps the hash it came
with, but the minimal identifiers Cyclone derives from a complete component
use the current hash, so they can differ from the minimal identifiers its
producer announces. Cyclone DDS 11.1.0 ignores remote endpoints whose type
information lists an SCCIdentifier. An endpoint there without type
information therefore ignores an endpoint of this version for a recursive
type, while this version matches it by type name: the match is on one side
only.

A topic type that is an SCCIdentifier does not identify a type. Local type
information with such a topic type is refused. A remote endpoint with one is
logged with a warning and appears in the built-in topics, but it never
matches: it and the local endpoints report an incompatible QoS with policy
`DDS_TYPE_CONSISTENCY_ENFORCEMENT_QOS_POLICY_ID`, also if the type names are
equal. Remote topics with such a type are still ignored, with the warning.

## Wire representation

With default DataRepresentation QoS, Cyclone chooses the writer's encoding
from the entire type definition. When both versions are allowed, writers
default to XCDR2 for types containing an optional member or an appendable or
mutable aggregate, and to XCDR1 for all other types. Even for a final topic
struct, changing one member can change both the default and the available
encodings.

| Only member of the `@final` struct | Writer default | XCDR1 allowed? |
| --- | --- | --- |
| `long value;` | XCDR1 | Yes |
| `@optional long value;` | XCDR2 | Yes |
| `Inner value;`, where `Inner` is an appendable struct containing one `long` | XCDR2 | No |

XML wire encoding is unsupported.

An array whose element type is a typedef'd array, as in
`typedef long I2[2]; struct S { I2 x[3]; };`, is an array of arrays, not
the multi-dimensional array `long x[3][2]`, whose type information differs.
In XCDR2 the outer array therefore has a DHEADER, and so does every inner
array whose elements are not primitive.
[DDS-XTypes 1.3, §7.4.3.5](https://www.omg.org/spec/DDS-XTypes/1.3/PDF#page=153)
Versions up to 11.1 serialize it as the multi-dimensional array, with at
most one DHEADER for the whole array, and so do C topic descriptors that
their IDLC generated, also when used with this version: in XCDR2 they do
not interoperate with code generated by this version, with types built at
run time, or with other implementations, while the endpoints match. XCDR1
has no DHEADERs and is not affected, but the key hash of such keys changes
with the XCDR2 serialization.

`idlc -f legacy-flat-typedef-arrays` (CMake: `FEATURES
legacy-flat-typedef-arrays`) generates C topic descriptors that serialize
these arrays as versions up to 11.1 do, for XCDR2 compatibility with them.
It changes only the serializer instructions of the topic descriptors of that
invocation, not the type information, the C types or the keys, so it should
be used for all IDL of a system or for none. Types built at run time use the
encoding of the specification, unless their topic descriptor is built with
`dds_create_topic_descriptor_with_flags` and the flag
`DDS_TOPIC_DESCRIPTOR_LEGACY_FLAT_TYPEDEF_ARRAYS`, which gives the same
serializer instructions as the `idlc` option. Topics that Cyclone creates
itself from discovered types, such as with `dds_find_topic`, and the Python
binding always use the encoding of the specification.

The data representations that `@data_representation` allows for a type, or
for its module, also restrict every type that contains it, at any depth, as
an object is encoded together with the objects it contains.
[DDS-XTypes 1.3, §7.3.1.2.1.15](https://www.omg.org/spec/DDS-XTypes/1.3/PDF#page=103)

IDLC refuses a type for which no representation remains. For a topic type,
the remaining set is the restriction in the generated topic descriptor, and
the DataRepresentation QoS of its endpoints must be within it. Versions up
to 11.1.0 used only the annotation of the topic type itself and its modules,
so that a final topic type with a member of an XCDR2-only type allowed, and
by default wrote, XCDR1. Type identifiers do not change, but readers
generated by this version do not match writers generated by earlier versions
that use a representation that is no longer allowed, and readers generated
by earlier versions match writers generated by this version only if their
DataRepresentation QoS allows a remaining representation. Rebuild all
applications that use such a topic, allow the representation in the
contained type, or set a DataRepresentation QoS with XCDR2 on the writers
generated by earlier versions. IDLC warns about topic types that the types
they contain restrict to fewer of XCDR1 and XCDR2 than their own annotation
allows (`-Wno-nested-data-representation` silences it). A restriction that
leaves only representations the C binding does not support, such as only
XML, is kept as well, so that creating a topic of such a type fails.

Whether the C binding can encode a topic type in a representation it
allows is decided by the serializer, from the generated code, both by IDLC
and at topic creation. Earlier versions of IDLC refused some valid
combinations of `@data_representation` and extensibility instead, such as
an XCDR1-only final struct containing a mutable union, which the
serializer does support; and the outcome could depend on the order of the
annotations. IDLC now warns about a topic type that the C binding cannot
encode in any of the representations it allows
(`-Wno-unsupported-data-representation` silences it, `-Werror` makes it an
error). Examples are an XCDR1-only final struct with an appendable member,
which XCDR1 cannot delimit, and a type containing a final union whose
discriminator is an appendable enum with `@try_construct(USE_DEFAULT)`, as
the element of a sequence or array or as a member of a final or appendable
struct that other members follow: reading an unknown discriminator value
skips the rest of the union, which nothing delimits there. Creating a topic
of such a type fails with `DDS_RETCODE_UNSUPPORTED` and an error in the log.

The Dynamic Type API sets the same restriction with
`dds_dynamic_type_set_data_representation`, and the XML type library
importer with the `data_representation` attribute of the RTI schema (or its
synonym `allowed_data_representation`), as the XTypes XML has none. A topic
descriptor built at run time for a type then has the same restriction as
IDLC would generate. The set is not part of the type object, and a type
known only from a remote participant has none. A type identifier has one
set, or none, while the type is in the type library of the domain: the first
registration of a type with that identifier, or the first topic descriptor
built for a type containing it, fixes it. Registering an identical type with
another set, with a set where the first had none, or without one where it
had one, then fails with `DDS_RETCODE_PRECONDITION_NOT_MET`, so that one
registration cannot change the descriptors built for another, nor with that
whether a topic can be created again. The restriction is taken only from
types created with these, not from topic descriptors generated by IDLC.
