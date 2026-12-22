
Changelog for Eclipse Cyclone DDS
=================================

`Unreleased <https://github.com/eclipse-cyclonedds/cyclonedds/compare/0.7.0...master>`_
---------------------------------------------------------------------------------------

.......................................
Limitations on backwards compatibility:
.......................................

* Local readers still default to ``ALLOW_TYPE_COERCION``. Cyclone now
  interprets an omitted type consistency policy from a discovered reader
  as ``DISALLOW_TYPE_COERCION``, except for older Cyclone participants
  that used omission to mean ``ALLOW_TYPE_COERCION``.
  By default Cyclone publishes the policy explicitly for both kinds, so
  older writers also see the reader's intended setting.
  ``Compatibility/ExplicitlyPublishQosSetToDefault`` now accepts a
  comma-separated list of QoS policies and defaults to ``tce`` (type
  consistency enforcement). Existing XML ``true`` and ``false`` settings retain
  their meanings. With ``false``, an older Cyclone writer can interpret
  an omitted ``DISALLOW_TYPE_COERCION`` policy as allowing coercion.
  Users of ``dds_create_domain_with_rawconfig`` can set
  ``explicitly_publish_qos_mask`` to zero, ``UINT64_MAX``, or a mask of
  ``DDSI_QP_*`` values.
* The numeric value of ``DDS_DYNAMIC_MEMBER_ID_AUTO`` and
  ``DDS_DYNAMIC_MEMBER_ID_INVALID`` has changed from ``0x0f000000`` to
  ``0xf0000000``. The old value was a valid XTypes member id, contrary to the
  API documentation. Applications that used the numeric literal instead of the
  macro must update it; ``0x0f000000`` is now treated as an ordinary explicit
  member id.
* The Dynamic Type API now defines
  ``DDS_DYNAMIC_MEMBER_ID_DISCRIMINATOR`` for selecting a union discriminator
  in member property setters. Passing member id ``0`` for a union now selects
  an actual member with id ``0`` if one exists; otherwise it still selects the
  discriminator for compatibility with existing discriminator configuration
  code.
* The C binding now accounts for collections whose element keys serialize
  to zero bytes. If the complete serialized key fits in 16 bytes, the
  inline RTPS key hash can now contain the key directly.
* When a struct uses an unkeyed union as a key field, the C binding now
  includes the discriminator and the selected arm in the instance key.
  Regenerate C topic descriptors for affected types. Previously generated
  descriptors use only the discriminator and can identify instances
  differently from regenerated descriptors.
* Regenerate C topic descriptors produced by ``idlc`` 11.0.1 or earlier
  if the topic contains a union whose ``default`` arm precedes another
  arm. Those descriptors can select the wrong arm even for scalar
  members. With ``idlc`` 11.1.0, check unions whose ``default`` label
  precedes another label. For mutable unions the generated descriptor
  could give the default arm the wrong member ID, even for scalar arms.
  For any extensibility, regenerate if the default arm is a struct,
  union, or enum requiring value metadata, or if an earlier arm is an
  array, sequence, bounded string, or bitmask. The generated case
  table can contain incorrect branch targets or enum metadata offsets.
  These cases apply to both keyed and unkeyed unions.
  Also regenerate descriptors for unions whose discriminator uses a
  typedef of an enum or bitmask. Earlier generators could place the
  discriminator's value limit or valid-bit mask after the case table.
* The C binding now computes the RTPS key hash using big-endian XCDR2
  for both XCDR1 and XCDR2 samples. For XCDR1 samples this can change
  the serialized key bytes used to compute the hash and the decision to
  use MD5. The size calculation also handles large collection bounds
  for both representations. Peers that use the optional inline key hash may
  see a different value after upgrading. When a dispose or unregister
  supplies only a key hash, the C binding now decodes recoverable keys
  using the same XCDR2 rules.
* Regenerate C topic descriptors for key collections of structs to use
  canonical member-ID order and omit struct headers in the RTPS key
  hash. Older descriptors that omit the necessary member IDs retain
  their historical write order and decline ambiguous key-hash-only
  disposals and unregistrations.
* Regenerate C topic descriptors if a final or appendable derived
  struct lies on a direct key-member path and a derived key member has
  a smaller member ID than an inherited key member. This can happen
  when a struct with no explicit keys is itself a key field. Older
  descriptors place all inherited key members first in the RTPS key
  hash.
* Types made with the Dynamic Type API get another type identifier if their
  extensibility is set to mutable first and to something else later. They used
  to have both extensibilities. Setting an enum or bitmask to mutable now fails
  immediately.
* Types from discovery are now invalid, and so do not match, if they have more
  than one extensibility, use a bare string type kind as type identifier,
  have a member id above ``0x0fffffff``, or derive from a struct with another
  extensibility. Registering a dynamic type of the last kind fails as well.
* ``idlc`` and the Dynamic Type API now report an error if a sequential member
  id would exceed ``0x0fffffff``. The id used to wrap around to 0. Give the
  member an explicit id instead.
* In the Dynamic Type API, a struct with a base type now has the extensibility
  of its base unless the application sets another one. It used to be final.
  This changes the type identifier of structs derived from an appendable or
  mutable one without an explicit extensibility: they now match the equivalent
  IDL type, and no longer match the same type in older versions.
* Readers that favour source-specific multicast (SSM) now announce this
  with an Eclipse vendor-specific parameter (``0x801e``) instead of
  parameter id ``0x0072``, which the OMG assigns to ``TypeObjectV1``.
  Writers in Cyclone DDS 11.1 and older do not recognise it. If the SSM
  address comes from a network partition, they deliver to such readers by
  unicast or ordinary multicast instead. Readers in older versions keep
  SSM with new writers. Parameter id ``0x0072`` from other vendors is now
  ignored.
* ``Compatibility/IgnoreTypeInformation`` now applies to vendor id 1.1
  (RTI), as documented. A configuration listing 1.1 now really ignores
  type information from RTI endpoints.
* ``dds_write`` of a sample with a bitmask value that has a bit set that the
  bitmask does not name now fails for flat types too, as it already did for
  other types. It used to succeed for flat types, whose samples the writer
  copies to the wire as they are in memory. Readers of the same type in the
  same process then received the value, while other readers dropped the
  sample or, with ``USE_DEFAULT``, received 0. Raw samples over a PSMX-only
  path and ``dds_writecdr`` still bypass the check. Writing and reading flat
  types with a bitmask that does not name every bit of its holder is now
  somewhat slower, as such samples are no longer copied as a block.
* A reader now keeps the bits of a received bitmask value that its own type
  names and drops the others, as XTypes 1.3 Table 18 specifies. It used to
  drop the whole sample, or with ``@try_construct`` ``USE_DEFAULT`` or
  ``TRIM`` set the value to 0. This applies to members, collection elements
  and union cases outside the topic key, whatever their ``@try_construct``
  setting. In a key or a union discriminator such a bit still fails
  construction, and ``TRIM`` there now discards the sample instead of setting
  the value to 0. ``DISALLOW_TYPE_COERCION`` prevents matching writers whose
  bitmask has other flags; unnamed bits in data of the reader's own type are
  masked as well.
* A union discriminator with ``@try_construct`` ``TRIM`` is now refused: a
  discriminator has no length to trim (XTypes 1.3 Table 11). A received type
  with such a discriminator is invalid, so endpoints of that type no longer
  match, also with ``Compatibility/AllowInvalidTryConstruct``. The Dynamic
  Type API returns ``DDS_RETCODE_BAD_PARAMETER`` for it, so an XML type
  library with ``tryConstruct="trim"`` on a discriminator fails to load, and
  topic descriptors with ``TRIM`` on a discriminator are rejected. ``idlc``
  never accepted it. Such a discriminator used to act as ``USE_DEFAULT`` in
  some cases and as ``DISCARD`` in others.
* ``@try_construct`` ``TRIM`` is now only accepted where a value has a length
  to trim: on strings and sequences, also as the elements of an array (XTypes
  1.3 Table 11). The Dynamic Type API returns ``DDS_RETCODE_BAD_PARAMETER``
  for it on members and sequence elements of other types, including enums and
  bitmasks, and keeps that error in the type, so it can no longer be
  registered. An XML type library with such a ``tryConstruct="trim"`` fails
  to load, and topic descriptors with ``TRIM`` on an enum or on an unbounded
  sequence are rejected. Received types with it still match; a reader treats
  it as ``DISCARD``, where an enum with ``TRIM`` used to act as
  ``USE_DEFAULT`` in some cases. ``idlc`` now accepts ``TRIM`` on unbounded
  strings and sequences, where it has no effect on the data.
* A reader now discards a sample if a value in its key cannot be constructed,
  whatever the ``@try_construct`` setting: an enum or bitmask value it does
  not know, a bounded string, wide string or sequence beyond its bound, and a
  discriminator of a union in the key. ``USE_DEFAULT`` and ``TRIM`` used to
  apply there, so that samples of different instances could end up with the
  same key. A bitmask in the key used to be set to 0 for ``USE_DEFAULT``, and a
  received key used to be trimmed with ``TRIM``. Values outside the key,
  including a key discriminator of a union that is not itself part of the
  key, keep their ``@try_construct`` setting.
* A bounded sequence with ``@try_construct`` ``USE_DEFAULT`` now becomes empty
  if one of its elements cannot be constructed, where the sample used to be
  discarded. This is the first effect of the new handling of ``USE_DEFAULT``
  on values that contain others: a struct member, a union case, a sequence,
  an array, or the elements of a sequence or array of structs or unions with
  ``USE_DEFAULT`` in the topic descriptor get their default value, or are
  absent if they are optional members, if something inside them cannot be
  constructed. Nothing in the key gets a default value. Malformed data, a
  member that must be understood and a union discriminator with ``DISCARD``
  that cannot be constructed still reject or discard the sample. Topic
  descriptors with ``TRIM``, or ``USE_DEFAULT`` together with ``TRIM``, in
  these places are rejected. A sequence with ``TRIM`` still
  discards the sample, or gives the enclosing value with ``USE_DEFAULT`` its
  default value, if an element cannot be constructed, wherever that element
  is, also beyond the bound. Giving the elements their own
  ``@try_construct`` contains such failures.
* ``idlc`` and the topic descriptor builder now put ``@try_construct``
  ``USE_DEFAULT`` of struct members, union cases and unbounded sequences of
  any type, and of the elements of sequences and arrays of structs and
  unions, in the topic descriptor. A reader now gives such a value its
  default value if something inside it cannot be constructed, for example an
  enum value or a too long string in a struct, where it used to discard the
  sample. ``TRIM`` on these has no meaning and is left out, the type
  information does not change. An older library accepts topic descriptors
  with these settings, but ignores them and discards such samples as before.
* The try-construct of an array now follows the type information: the
  setting of the member, union case or sequence element applies to the array
  as a whole, the element flags to each element. ``idlc`` and the topic
  descriptor builder used to apply the member setting to each element and
  ignore the element flags. For ``@try_construct(USE_DEFAULT)`` on a
  member, union case or sequence element of a typedef'd array type, an
  element that cannot be constructed now gives the whole array its default
  value, where only that element got it before; the type information already
  said so. The same holds for ``tryConstruct``
  ``use_default`` on an XML array member and for a member set to
  ``USE_DEFAULT`` with the Dynamic Type API: the new XML attribute
  ``arrayElementTryConstruct`` and ``dds_dynamic_type_set_try_construct`` on
  an array type set the elements. ``TRIM`` on an array keeps applying to its
  elements. Topic descriptors generated by the new ``idlc`` for a typedef'd
  array with ``USE_DEFAULT``, used with an older library, discard samples
  with an element that cannot be constructed, as the older library ignores
  the setting of the array. Type identifiers do not change.
* An optional member with ``@try_construct`` ``USE_DEFAULT`` is now absent if
  its value cannot be constructed, as XTypes 1.3 initializes an optional
  member whose value is not provided as not present. An optional bounded
  string, wide string or sequence that is too long, and an optional enum
  value that the reader does not know, used to be present with the default
  value of its type: an empty string or sequence, or the default
  enumerator. A bitmask value is not affected, as a reader keeps the bits
  that its type names. ``TRIM`` still trims the value of an optional member.
  The serialized data from ``dds_takecdr`` and ``dds_readcdr`` now keep the
  value as received.
* The Dynamic Type API now lists the literals of an enum by increasing value
  and the flags of a bitmask by increasing position when it completes the
  type, as XTypes 1.3 section 7.3.4.5 requires. It used to keep the order in
  which they were added, which also applies to XML type libraries. A type with
  literals or flags added out of order therefore gets another type identifier,
  as do the types that use it. It is now the identifier that ``idlc`` gives
  the same type. Cyclone DDS from 11.0.0 for the Dynamic Type API and from
  11.1.0 for XML type libraries gives such types the old identifier. Adding
  literals and flags in increasing order gives the same identifier in all
  versions. The default literal does not change.
* Types from discovery are now invalid, and so do not match, if the literals
  of an enum are not in increasing order of value, or the flags of a bitmask
  not in increasing order of position, as XTypes 1.3 section 7.3.4.5
  requires. Type matching assumes this order and could give the wrong result
  for such types. A warning in the log names the type. Cyclone DDS from
  11.0.0 for the Dynamic Type API and from 11.1.0 for XML type libraries
  sends such types if the literals or flags were added out of order, and
  TwinOaks CoreDX lists them in the order of declaration, which matters for
  enums declared with ``@value`` and bitmasks declared with ``@position`` out
  of order. Endpoints of those types no longer match. For older versions of
  Cyclone DDS, adding them in increasing order, or ordering the XML elements
  that way, avoids this without upgrading. Setting
  ``Compatibility/AllowUnsortedLiterals`` makes Cyclone accept such types: it
  then sorts the literals and flags in its own copy of the type, keeping the
  default literal, and still serves the type object as it was received.
* Types from discovery are now invalid, and so do not match, if more than one
  literal of an enum is marked as the default. Type matching used the first of
  these and a reader the last, as the value for data that the reader cannot
  represent. ``idlc``, the Dynamic Type API and XML type libraries do not
  allow more than one default literal.
* A reader and a writer whose types contain appendable enums no longer match
  if a literal has the same name but another value in the two enums, as
  XTypes 1.3 Table 18 requires. They used to match, and the reader then
  dropped samples with that literal, or gave it the default literal with
  ``@try_construct`` ``USE_DEFAULT``. Older versions still accept such a pair,
  so with an older peer the endpoints match on that side only. Final enums,
  the default in IDL, already required the same literals.
* The reader's type must have every must-understand struct member of the
  writer's type, now also an optional one unless the types are mutable: an
  appendable writer type with an optional must-understand member that the
  reader lacks no longer matches, because the reader cannot tell whether the
  writer sent it and would lose it silently. In mutable types such a member
  is still accepted and the reader drops the samples that contain it. Older
  versions accept the appendable pair, so with an older peer the endpoints
  match on one side only. As before and as XTypes 1.3 requires, a
  non-optional must-understand member of the reader must exist in the
  writer; with ``Compatibility/AssignabilityRules`` set to
  ``xtypes-1.4-beta1`` it may be missing, as in XTypes 1.4 Beta 1, and the
  reader then gets its default value. Older versions, other vendors and
  nodes with the default setting refuse such a pair, so the endpoints then
  match on one side only.
* Type matching of unions no longer depends on the order in which the type
  information lists the labels of a case. XTypes 1.3 Annex B orders them by
  value, but Cyclone DDS 11.1 and older list them in the order of
  declaration, so that ``case 3: case 1:`` and ``case 1: case 3:`` gave
  final unions that did not match, also as a key of the topic type. A
  writer label that a reader had in another order selected no reader case,
  so the types of the two cases were not compared: appendable and mutable
  unions where such a label selects cases of incompatible types, which the
  reader used to misread, no longer match. Older versions still decide by
  the order, so with an older peer the endpoints may match on one side only.
* Final unions now match if the same values select a non-default member in
  both types and both or neither have a default member, as XTypes 1.3
  Table 19 requires identical sets of labels. Type matching used to require
  the same number of members and the same labels for each member id, so that,
  for example, splitting a case, an explicit label on the default member, or
  a union with only a default member gave unions that did not match. The
  rules for members decide whether a label selects corresponding members.
  Other unions still need a label in common, but it must now select a
  non-default member in both types: an explicit label of a default member
  selects that member also without the label. So ``{case 7: a; case 8: b}``
  no longer matches ``{case 7: default: a}``, which maps every value to
  ``a``, as ``{default: a}`` already did not. Older versions decide as
  before, so with an older peer the endpoints may match on one side only.
* ``Compatibility/AssignabilityRules`` selects the rules for the names and
  ids of union members, and for the must-understand members of the reader
  (see above): those of XTypes 1.3, the default, as before, or with
  ``xtypes-1.4-beta1`` those of XTypes 1.4 Beta 1. 1.3 requires members with
  the same name to have the same id and vice versa. With the 1.4 Beta 1
  rules and automatic member ids, reordering the cases of final and
  appendable unions and inserting cases into appendable unions is allowed; a
  case label must select members with the same name in both types, unless
  ``ignore_member_names`` is set, and explicit member ids must agree. So
  renaming a case together with its id, swapping labels between cases, or
  splitting a case with several labels does not match, nor does a member
  that keeps its name and explicit id on another label with a type that is
  not assignable. Ids generated with ``-f legacy-union-member-ids`` count as
  explicit. The setting applies to all readers and writers of the domain
  instance and is not sent. Older versions and the vendors that are known
  follow 1.3, so between nodes with different settings, or with such a peer
  and the 1.4 Beta 1 rules, the endpoints may match on one side only: a
  system should use one setting throughout. ``docs/dev/xtypes_relnotes.md``
  lists the pairs on which the rules differ. The 1.3 rules accept unions
  whose labels were swapped between cases, so that a value written as one
  member is read as another.
* Sequences and arrays of a bitmask no longer match those of the unsigned
  integer type of the same size, also inside other collections and in the
  key. XTypes 1.3 Tables 15 and 18 make a bitmask and such an integer
  assignable both ways, but in XCDR2 only a collection of the bitmasks has
  a DHEADER, so a reader dropped the samples or, for some values, silently
  read wrong data. The tables are defective here and Cyclone deliberately
  deviates from them, whatever the data representation. The same holds for
  maps with such a key or element type if only one of them has a DHEADER. A
  bitmask member still matches an integer member. Older versions and other
  vendors may still match such endpoints, which then match on one side
  only.
* Union case labels outside the range that a type object can carry, or
  outside the range of the discriminator, are now refused rather than
  wrapped around. ``idlc`` refuses a label of a ``uint64`` discriminator
  from 2^64-2^31 up when generating type information, which it used to
  emit as a negative label, and an XML type library refuses a label outside
  the range of the discriminator, also through typedefs, where it used to
  load 0x80000000 or 4294967295 for an ``int32`` discriminator as the
  labels -2147483648 and -1.
* A reader with ``prevent_type_widening`` no longer matches a writer whose
  type has an ``@optional`` member that the reader's type has as a
  non-optional member. The writer may leave the member out, and the reader
  would give it its default value, which is the widening the option
  prevents. Such a reader used to match and then drop the samples without
  the member. A rejection because of the option is now reported as type
  widening rather than as a difference in the number of members. Older
  versions accept these pairs, so with an older peer the endpoints match
  on one side only.
* Member names that the XTypes specification forbids are now refused: a
  name that occurs more than once in a struct and its base types, a name
  that occurs more than once in a union, and a union case named
  ``discriminator``. ``idlc`` used to compare a member only with those of
  the direct base type, and only with the same case. It now compares it
  with those of all base types, ignoring case as IDL requires for
  identifiers, so ``struct B : A { long X; }`` with ``x`` in ``A`` is an
  error, and it refuses a case named ``discriminator``. The Dynamic Type
  API, and therefore XML type libraries, accepted all of them and now
  return ``BAD_PARAMETER`` when adding such a member. A complete type
  object with such names, from discovery or from type information
  generated by an older ``idlc``, is invalid: creating the topic fails,
  and a warning names the member, once per type. Matching with older peers
  is not affected, because minimal type objects carry only hashes of the
  member names.
* ``idlc`` now reads the hexadecimal digits a to f in ``\x`` escapes of
  character and string literals as 10 to 15. It read them as 0 to 5, so
  ``'\xe9'`` became ``'I'``, and it also took g to p for digits. A type
  that uses such a literal, for example as a union case label, now gets
  other type information, which does not match that generated by older
  versions. A ``\x`` followed by g to p is now an error.
* A remote reader or writer whose topic type is an SCCIdentifier (the
  identifier of a strongly connected component of recursive types, with
  ``scc_index`` 0), which identifies no type, was silently ignored. It now
  appears in the built-in topics, with a warning in the log, and matches
  nothing: it and the local endpoints report an incompatible QoS with
  policy ``DDS_TYPE_CONSISTENCY_ENFORCEMENT_QOS_POLICY_ID``, also if the
  type names are equal. For this, ``struct ddsi_type_pair`` has a new
  member ``failure``, and its ``minimal`` and ``complete`` are null when it
  is set.
* The type identifiers of recursive types, and of all types that contain
  one, have changed. The hash of a strongly connected component of
  recursive types now covers the whole serialized sequence of TypeObjects,
  including its DHEADER, as XTypes 1.3 7.3.4.9.2 specifies and as the
  Python binding computes it; Cyclone DDS 11.1.0 left out the DHEADER.
  Regenerate C and C++ code that ``idlc`` 11.1.0 generated for such topic
  types: until then, creating the topic fails with
  ``DDS_RETCODE_BAD_PARAMETER``, and the log says that the code must be
  regenerated and for which topic. Such topics do not match between
  Cyclone DDS 11.1.0 and this version, on either side, and no status
  reports it, so upgrade all participants that use them together.
  ``Compatibility/AllowMismatchingTypeId`` lets code generated by 11.1.0
  create its topics, which then use the old identifiers, but in a mixed
  deployment it gives matches on one side only, so it is no way around
  this. A reader with ``DISALLOW_TYPE_COERCION`` compares the published
  identifiers exactly, so it rejects any writer whose identifier is from
  the other version.
* The type information of recursive types, and of types that contain one,
  now lists each strongly connected component of recursive types once
  among the dependencies, by its SCCIdentifier (``scc_index`` 0) with the
  size of the serialized sequence of its TypeObjects, instead of listing
  its members. This includes the component of the topic type itself, also
  if that type is the only member. XTypes 1.3 7.6.3.2.1 specifies this,
  and the Python binding does the same. Cyclone DDS 11.1.0 ignores remote
  readers and writers with such type information. With identifiers that
  differ already that changes nothing, except for an endpoint in 11.1.0
  that has no type information, for example from code generated with
  ``idlc -t``: this version still matches it by type name, but 11.1.0 now
  ignores the endpoint of this version, so the match is on one side only.
* ``idlc`` now lists the labels of a union case in the type information in
  increasing order, as XTypes 1.3 Annex B requires and as the Dynamic Type
  API and XML type libraries already did. It used to keep the order of
  declaration, so a union with a case such as ``case 3: case 1:``, and
  every type that contains it, now gets another type identifier, in C and
  in C++. ``idlc`` warns about such cases (``-Wno-union-label-order``
  silences it). Cyclone DDS 11.1 and older compare union labels by their
  order: with such a peer, a final union as the topic type or in a mutable
  struct matches on one side only, and in a final or appendable struct or a
  collection it matches on neither side. With ``DISALLOW_TYPE_COERCION``,
  such a union of any extensibility, and every type that contains it, no
  longer matches those versions at all. The new option
  ``-f legacy-union-label-order`` keeps the declared order and the old
  identifiers until all peers are upgraded. Code generated with and
  without it matches in this version, except under
  ``DISALLOW_TYPE_COERCION`` and, in a final or appendable struct or a
  collection, with ``Compatibility/StrictAssignability`` set to ``true``.
  The Python binding sorts the labels as well, unless the environment
  variable ``CYCLONEDDS_PYTHON_LEGACY_UNION_LABEL_ORDER`` is set.
* A member with ``@hashid("")`` now gets the hash of its name as member id,
  as with ``@hashid`` without a parameter, which is what XTypes 1.3
  7.3.1.2.1.1 specifies and what the Python binding does. ``idlc`` used the
  hash of the empty string, 0x098c1dd4, so the type identifiers of such
  types change, and so do the member ids in the data of mutable types. Types
  with such a member do not match those generated by earlier versions, on
  either side; ``@id(0x098c1dd4)`` keeps the old member id, and with it what
  matching compares, but the complete type identifier still changes, as it
  no longer has the ``@hashid`` annotation. ``idlc`` warns about
  ``@hashid("")`` (``-Wno-hashid-empty`` silences it), also for the Python
  binding, whose member ids do not change. The same holds for
  ``dds_dynamic_member_set_hashid`` with the empty string, and so for
  ``hashid=""`` in XML type libraries; it now also accepts ``NULL`` for the
  name, where it crashed, and setting the id that a member already has with
  automatic hashed ids, which it refused.
* ``idlc`` and the library now leave the nested and the automatic member id
  flags out of the minimal type objects of structs and unions, which keep
  only the extensibility, as ``TypeFlagMinimalMask`` in XTypes 1.3 Annex B
  selects. Complete type objects keep them. A struct or union that is
  ``@nested`` (also through ``@default_nested`` or ``idlc -n true``) or has
  ``@autoid(HASH)``, and every type that contains one, therefore gets
  another minimal type identifier: in C and C++ code once it is regenerated,
  and with the library for types from the Dynamic Type API
  (``dds_dynamic_type_set_nested``, ``dds_dynamic_type_set_autoid``), XML
  type libraries (``autoid="hash"``) and ``dds_create_topic_descriptor``. It
  is the identifier of the same type without these flags, so that such types
  now also match where minimal identifiers must be equal. Against Cyclone
  DDS 11.1 and older, and against a participant with
  ``Compatibility/StrictAssignability`` set to ``true``, a final type with
  such a flag no longer matches as a member of a final or appendable struct
  or as the element of a collection, on either side, with an incompatible
  QoS status; with ``DISALLOW_TYPE_COERCION`` this holds wherever the type
  occurs. The new option ``idlc -f legacy-minimal-type-flags`` keeps the
  flags, and the old identifiers, in generated code until all peers are
  upgraded. This version matches code generated with and without it, except
  under ``DISALLOW_TYPE_COERCION`` and, for such a type in a final or
  appendable struct or a collection, with
  ``Compatibility/StrictAssignability`` set to ``true``. The other kinds of
  types have no such option. Minimal type objects from
  discovery keep their flags, but a minimal identifier that the library
  derives from a complete type object of an older peer leaves them out: a
  dependency with the peer's identifier is then not found among the local
  types, so it has to come from that peer through type lookup, and a topic
  made from that complete type with ``dds_create_topic_descriptor`` may not
  match the peer. Where strong assignability is strict, matching likewise
  waits for the peer's minimal type rather than deciding on its complete
  type, so that both sides decide on the same identifiers. The Python
  binding builds its own type objects and leaves the flags out as well,
  without an option to keep them. Other vendors may keep the flags; with
  them, a pair that only the relaxed strong assignability accepts matches on
  the Cyclone side only.
* ``idlc`` now publishes ``@try_construct(TRIM)`` on a member or union
  case of an anonymous array, such as ``@try_construct(TRIM) string<4>
  a[2]``, on the elements only, as ``TRIM`` has no meaning for an array
  (XTypes 1.3 Table 11). It used to put it on the member or case too. The
  generated code behaves the same, but such a struct or union, and every
  type that contains one, gets other type identifiers once the code is
  regenerated. Against code generated by earlier versions, such a type, if
  final, no longer matches as a member of a final or appendable struct or
  as the element of a collection, on either side, also with the relaxed
  strong assignability; with ``DISALLOW_TYPE_COERCION`` this holds wherever
  it occurs. No option keeps the old identifiers: regenerate both sides. The
  form ``string<4> a @try_construct(TRIM) [2]`` gives the same type
  information. ``TRIM`` on a member, union case or sequence element of a
  typedef'd array still goes on the array, the only place for it; ``idlc``
  now warns about it, as other implementations may not apply it to the
  elements (``-Wno-trim-typedef-array`` silences it). Put it in the typedef
  instead: ``typedef string<4> SA @try_construct(TRIM) [2];``. The Python
  binding never publishes ``TRIM``, and C++ follows ``idlc``.
* ``@data_representation`` on a type, or on its module, now also restricts
  every type that contains it, through a base, member, union case,
  discriminator, sequence, array or typedef, at any depth, as an object is
  encoded together with the objects it contains (XTypes 1.3
  7.3.1.2.1.15). ``idlc`` used only the annotation of the topic type itself
  and its modules. Once C code is regenerated, the endpoints of a topic
  whose type contains a restricted type offer only the representations
  that remain, for example only XCDR2 for a final struct with a member of
  an XCDR2-only type. Type identifiers do not change, but matching with
  older applications does: readers built from regenerated code no longer
  match older writers that use an excluded representation, such as XCDR1,
  the default of older writers for final types, and older readers match
  rebuilt writers only if their DataRepresentation QoS allows a remaining
  representation. To mix rebuilt and older applications, rebuild all of
  them, let the contained type allow the representation, or give the older
  writers a DataRepresentation QoS with XCDR2. ``idlc`` warns about topic
  types that lose XCDR1 or XCDR2 this way
  (``-Wno-nested-data-representation`` silences it), and refuses a type for
  which no data representation remains, or that allows none of XCDR1, XML
  and XCDR2. Generated C code now also restricts a topic type that allows
  only representations the C binding does not support, such as only XML,
  so that creating the topic fails, where older applications use XCDR:
  allow XCDR2 in the annotation to keep using such a topic. C++ and Python
  code need the matching releases of their code generators, as the Python
  binding otherwise writes such final types in XCDR1 and no longer matches
  rebuilt C readers.
* Whether the C binding can encode a topic type in a data representation
  that the type allows is now decided by the serializer on the generated
  code, by ``idlc`` as well as at topic creation. ``idlc`` refused some valid
  IDL instead, by rules that depended on the order of the annotations or
  were wrong for some types: a mutable union that allows only XCDR1, or is
  contained in a type that does; an appendable struct that allows only
  XCDR1 and is also a member elsewhere; and ``@data_representation(XML)``
  before ``@appendable`` or ``@mutable``, which compiled in the other order.
  These now compile, so that, for example, a topic of an XCDR1-only final
  struct containing a mutable union can be used. For a topic type that the
  C binding cannot encode in any representation it allows, ``idlc`` now
  warns (``-Wno-unsupported-data-representation`` silences it, ``-Werror``
  makes it an error), and creating the topic fails with
  ``DDS_RETCODE_UNSUPPORTED`` and an error in the log, whatever the
  DataRepresentation QoS. Examples are a type that allows only XML and an
  XCDR1-only final struct with an appendable member, which ``idlc`` either
  refused or compiled without comment, and a type containing a final union
  whose discriminator is an appendable enum with
  ``@try_construct(USE_DEFAULT)``, as the element of a sequence or array or
  as a member of a final or appendable struct that other members follow,
  which ``idlc`` compiled without comment though creating a topic of it
  failed with ``DDS_RETCODE_BAD_PARAMETER``.
* The key of a struct that declares key members and derives from a keyless
  base no longer includes the members of that base, wherever the struct
  occurs: its key is that of the struct with the members of its bases
  inlined. Regenerate C topic descriptors of types in which a
  ``#pragma keylist`` names a member of such a struct through a key member
  of the topic type: ``idlc`` made the members of the base part of the key.
  Types built from type information (XML, the Dynamic Type API, Python) that
  are final got the wrong key when the keyless base is also a key elsewhere
  in the topic type, also as a key member of the derived struct itself;
  appendable ones only failed an assertion in debug builds. Their type
  identifiers do not change, so old and new nodes still match but group
  instances of the final ones differently: upgrade all nodes together.
  An optional member in such a base is no longer refused by ``idlc`` and no
  longer makes a type from discovery invalid.
* The same holds now for mutable types in which such a keyless base is also
  a key elsewhere in the topic type. Their descriptors mark the base of the
  derived struct with ``DDS_PLM_FLAG_BASE_NOT_KEY``, which ``idlc`` and the
  descriptor builder set for every mutable struct that declares a key over
  a keyless base, and the serializer leaves the members of such a base out
  of key data, key sizes and the key hash. Regenerate C topic descriptors of
  these types; for types built from type information (XML, the Dynamic Type
  API, Python), upgrade all nodes together, as their type identifiers do not
  change. An older library ignores the flag and keeps the wrong key.
* Creating a topic now fails with ``DDS_RETCODE_BAD_PARAMETER`` if its type
  contains, anywhere, a struct that derives from another struct and declares
  key members of its own, unless the new ``Compatibility/AllowDerivedKeys``
  is set (default false). XTypes 1.3 does not allow such key members; 1.4
  Beta 1 does. This affects types with a ``#pragma keylist`` that names a
  member of a derived struct itself, and XML, dynamic and Python types with
  such keys, which could all be used before. A ``#pragma keylist`` that
  names only members of the base is not affected. The check applies only to
  topics created by the application: registering a dynamic type or loading
  an XML type library still succeeds, and matching, also with remote types
  that contain such structs, does not depend on the setting, so nodes may
  differ in it. Only types with type information are checked, so not those
  generated with ``idlc -t`` or used in a build without the type library.
* ``idlc`` now refuses a ``#pragma keylist`` that names a member that a
  derived struct declares itself, which it used to accept, unless given the
  new option ``-f derived-keys``, for every language it generates code for.
  With the option it also accepts ``@key`` on such members, which it always
  refused. Members of the base named in a ``#pragma keylist`` for the
  derived struct need no option. The topics need
  ``Compatibility/AllowDerivedKeys`` at run time either way.
* Regenerate C topic descriptors for types with an array whose element type
  is a typedef'd array (e.g. ``typedef long I2[2]; struct S { I2 x[3]; };``),
  also as a union case, sequence element or key. Their XCDR2 serialization
  now follows XTypes 1.3 7.4.3.5: such an array is an array of arrays, the
  outer array has a DHEADER, and so does every inner array whose elements
  are not primitive. Cyclone DDS 11.1 and earlier, and the C++ and Python
  bindings before their matching releases, flatten these arrays into one,
  which RTI Connext and TwinOaks CoreDX reject or misread. Type information
  does not change, so old and new endpoints still match, but in XCDR2 a
  reader can drop the samples or deliver wrong values. XCDR1 sample
  bytes do not change; the key hash of keys of such types does. Writers use
  XCDR2 by default for types with ``@optional`` members or appendable or
  mutable parts, and for types restricted to it with
  ``@data_representation``; readers accept both. Topic descriptors generated
  by an older ``idlc`` keep the old encoding, also with the new library,
  while types built at run time (XML types, the Dynamic Type API, topics
  built from discovered types) use the new one. The try-construct settings
  now apply to each level: with ``USE_DEFAULT`` for the outer elements and
  ``DISCARD`` for the inner ones, an inner element that cannot be
  constructed gives the whole inner array its default value, as the type
  information says, where it used to get the default value itself.
* ``idlc -f legacy-flat-typedef-arrays`` (CMake: ``idlc_generate(...
  FEATURES legacy-flat-typedef-arrays)``) keeps the flattened encoding of
  arrays of typedef'd arrays in generated C, for XCDR2 compatibility with
  Cyclone DDS 11.1 and earlier, at the cost of compatibility with other
  implementations and with types built at run time: topics built from
  discovered types and Python always use the new encoding, and so do XML
  types and the Dynamic Type API unless their topic descriptors are built
  with ``DDS_TOPIC_DESCRIPTOR_LEGACY_FLAT_TYPEDEF_ARRAYS``. Type
  information, the C types and the keys do not change. It applies to every
  topic descriptor that one invocation of ``idlc`` generates; use it for all
  of a system's IDL or for none. It is only for interoperating with Cyclone
  DDS 11.1 and earlier, and will be deprecated in the next major release.
* ``dds_create_topic_descriptor_with_flags`` builds a topic descriptor from
  type information as ``dds_create_topic_descriptor`` does, which is the
  same with flags 0. With ``DDS_TOPIC_DESCRIPTOR_LEGACY_FLAT_TYPEDEF_ARRAYS``
  it flattens arrays of typedef'd arrays as Cyclone DDS 11.1 and earlier do,
  giving the same serializer instructions as ``idlc -f
  legacy-flat-typedef-arrays``, for XCDR2 compatibility with those versions
  of types built at run time from XML or with the Dynamic Type API. Unknown
  flags are refused. The ``xmltype`` tool sets the flag with ``-L``. The
  Python binding has no such option. Like the ``idlc`` option, it is only
  for interoperating with Cyclone DDS 11.1 and earlier, and will be
  deprecated in the next major release.
* Readers in Cyclone DDS 11.1 and earlier abort the process on receiving
  a sample of a type with a union with a wide character discriminator,
  which writers of this version can now write. Such readers can have a
  topic descriptor built from type information, or one that ``idlc``
  generated for a union of which the only case is the default one.
* Validation limits the storage that reading a sample, a serialized key,
  and type information or a type mapping from discovery allocates to
  16 MiB plus 64 times its size in bytes: the buffer of each sequence, each
  unbounded string and each external or optional member, each counting 16
  bytes more than its size, and each element of a sequence that has no
  bytes in the serialized form, such as an empty struct, counting at least
  16 bytes. Elements of a sequence that take much more memory than bytes in
  the serialized form, such as bounded strings, a union with cases that
  differ in size, appendable structs of which an older writer sends only
  the first members, and above all empty structs, of which the length of
  the sequence is all a writer sends, could make a reader, or a language
  binding reading the data, allocate and construct gigabytes for a sample
  of a few bytes. Data over the limit are rejected as invalid, data in
  which nothing takes more than 64 times as many bytes in memory as in the
  serialized form never are (see ``DDS_STREAM_SAMPLE_STORAGE_BASE``).
  Recovering a key from a key hash counts the same against 64 KiB, rather
  than one byte for each element without bytes. Writing such a sample
  fails, see the entry on writing samples that readers would drop.
* A reader now drops a sample with a string or wide string anywhere in it
  that contains a NUL character before its end, also outside the key and
  also beyond its bound, whatever its ``@try_construct`` setting: IDL strings
  have none. It used to accept such strings outside the key and read them up
  to the first NUL. In a string beyond its bound, NULs are still accepted
  where trimming or defaulting it puts them, as validated data look the same:
  one NUL at the bound or at the start, and in a wide string also two where
  they replace a surrogate pair there, even if the sender's data had none.
  The string then reads up to the first NUL. Converting such data in
  ``dds_writecdr`` and ``dds_forwardcdr`` fails with
  ``DDS_RETCODE_BAD_PARAMETER``, and the matching changes in the C++ and
  Python bindings refuse such strings when writing. Peers that send such
  strings, such as implementations based on ``std::string``, lose the whole
  sample at a Cyclone C or Python reader, with a warning in the log. Type
  objects and type mappings with such a string are refused too.
* Unions with a signed 64-bit discriminator can now have negative case
  labels: the label is an int32 in a type object, and the serializer now
  extends it with its sign. For such a type from discovery, an XML type
  library or the Dynamic Type API, a reader never selected the case and
  read its data as the default case, if there was one, and the C backend of
  ``idlc`` refused these labels. ``idlc`` now refuses labels from 2^31 to
  2^32-1 for such a discriminator also with ``-t``, as it already did with
  type information: in C topic descriptors that older versions generated
  with ``-t``, such a label now selects a negative value.
* The Dynamic Type API now refuses a union discriminator that is an alias
  of a type that cannot be a discriminator when creating the union, with
  ``DDS_RETCODE_BAD_PARAMETER``; it used to fail only when registering the
  type. A primitive type given as a type rather than with
  ``DDS_DYNAMIC_TYPE_SPEC_PRIM`` is now accepted as a discriminator.
* XML type libraries now make a struct without a base or a union without
  an ``extensibility`` attribute final, as ``idlc`` does, rather than
  appendable, and an enum or bitmask appendable only if the default is
  appendable. This changes the type identifiers of such types.
  ``dtl_set_default_extensibility`` now returns ``dds_return_t``, refuses
  invalid values and applies to libraries added after the call. In
  ``xmltype``, ``-x final|appendable|mutable`` sets that default, as for
  ``idlc``, and the XCDR version option is now ``-r 0|1|2``; use
  ``-x appendable`` for XML of other vendors, which follow the XTypes
  default.

Noteworthy bug fixes:

* Creating a topic for a type in which a mutable struct derives from an empty
  one no longer aborts. Such types could come from discovery, an XML type
  library or the Dynamic Type API.
* Bitmasks without flags are accepted in XML type libraries, in the Dynamic Type
  API and from discovery.
* XML type libraries accept ``bitset`` as another name for ``bitmask``, an
  RTI extension in Connext's XML type schema with the same ``flag``
  children. A ``bitset`` with ``bitfield`` children, an IDL bitset, is
  refused as not supported.
* XML type libraries refuse a member or typedef with any of the map
  attributes (``mapKeyType``, ``mapMaxLength`` and the others of XTypes 1.3
  7.3.2.4.3) as not supported. They used to ignore these attributes and
  build a member or typedef of the map's value type.
* A data representation QoS received in discovery now drops duplicate ids,
  keeping the first occurrence of each and their order, as was intended and
  as ``dds_qset_data_representation`` does. Built-in topic samples no longer
  list an id twice, and such a QoS now compares equal to one listing each id
  once, also in ``dds_qos_equal`` and when comparing topic definitions from
  discovery. Matching is unaffected.
* Remote endpoints are no longer ignored if their type information lists
  dependencies without giving their number (a count of -1).
* ``Compatibility/IgnoreTypeInformation`` is a string (a list of vendor
  ids) in the XSD and RNC schemas and in the documentation, rather than a
  boolean.
* A reader of a union topic whose discriminator is not a key no longer drops
  samples because a case struct lacks one of the reader's ``@key`` members.
  Such a topic has no key, so these members are ordinary data and get their
  default value. Previously the reader dropped the samples of a matched writer
  that left such a member out, for example because it is ``@optional`` in the
  writer's type.
* ``dds_stream_normalize_xcdr2_data`` now also treats a union topic whose
  discriminator is not a key as having no key, as ``dds_stream_normalize``
  does. It treated the ``@key`` members of a case struct as part of the key,
  so that it dropped data in which such a member was left out or could not
  be constructed, where ``@try_construct`` applies.
* Replacing an invalid value of a 64-bit bitmask with ``@try_construct``
  ``USE_DEFAULT`` or ``TRIM`` in a received XCDR2 sample no longer writes
  an 8-byte value at an address that may be only 4-byte aligned. On platforms
  that do not allow such accesses this could crash the reader.
* A reader now accepts an appendable union in XCDR1 data that has only a
  discriminator, because the writer's type has no case for its value, also if
  the reader's type does have a case for it. The case gets its default value
  (XTypes 1.3 Table 19), as it already did with XCDR2. Previously the reader
  dropped such samples. XCDR1 has no ``DHEADER``, but in all positions where
  a type supports XCDR1 the length of the enclosing data, optional member or
  mutable member bounds the union exactly. If a writer pads that length to a
  multiple of 4, a reader case that fits in the padding after the
  discriminator (up to 3 bytes after an octet discriminator) takes the padding
  as its value; a larger case still makes the reader drop the sample.
* A reader with ``prevent_type_widening`` set in its type consistency policy
  now receives the samples of a writer whose appendable type lacks some
  trailing members of the reader's type, if all of those members are
  ``@optional``. They are absent in the samples it receives. Type matching
  already allowed this, but the reader dropped every sample. A missing
  non-optional member still fails, as does a missing tail for a reader with
  ``DISALLOW_TYPE_COERCION``, as a writer of the reader's own type always
  sends the complete tail.
* A reader that trims a received wide string with ``@try_construct``
  ``TRIM``, or empties it with ``USE_DEFAULT``, no longer cuts a surrogate
  pair in half. If the bound falls inside a pair, the string ends before it,
  and an emptied string keeps no half of a pair at its start. On platforms
  with a 16-bit ``wchar_t`` a trimming reader used to receive a lone high
  surrogate, and normalizing the trimmed or emptied data again rejected it as
  malformed.
* ``idlc`` accepts ``@try_construct`` between the name and the dimensions of
  an array declarator, as in ``string<4> a @try_construct(USE_DEFAULT) [2];``
  and in typedefs. It sets the try-construct of the elements of the array in
  the type information, which IDL could not express: an annotation of the
  member or union case sets it for both, and the elements of a typedef'd
  array always had ``DISCARD``. This is a Cyclone extension of IDL; ``TRIM``
  is only accepted for elements that are strings or sequences, or typedef'd
  arrays of those. Existing IDL gets the same type information as before.
* Type matching no longer requires a struct to have as many key members in
  the reader's type as in the writer's. Where each key member exists in both
  types, the pair now matches if the struct is not the topic type, for
  example the element type of a sequence, and also if it is a key member of
  an appendable or final topic type and both versions have the same key, as
  ``{a; b}`` and ``{@key a; @key b}`` do. A final struct, the default in IDL,
  still needs the same key annotations in both versions where it is compared
  through its minimal type identifier: as a sequence element, or as a member
  of an appendable or final struct. Where the struct is the topic type, or a
  key member with a different key, the pair still does not match, and the
  reason now names the member. Older versions do not accept these pairs, so
  with an older peer the endpoints match on one side only.
* Type matching now ignores the key annotations of a struct or union that is
  not part of the topic key, for example a sequence element, a union case, the
  case of a union topic or an ordinary member, as their keys identify no
  instance. A ``@key`` member of such a struct may now exist in one of the
  types only: a reader gets its default value or ignores it, as it already did
  for a member of a mutable struct. The key sets may differ also where
  inherited, a string key bound only counts if the QoS does not ignore bounds,
  and the discriminator of such a union may be a key in one of the types only.
  Such pairs used to be rejected. Final types compared through their minimal
  type identifiers are the exception, as in the previous item. An explicit
  ``@must_understand`` on the writer's member still requires it in the
  reader's type. The key of the topic type is checked as before. Older
  versions do not accept these pairs, so with an older peer the endpoints
  match on one side only. Readers in the C++ binding need a matching update,
  otherwise they drop the samples of a writer that lacks such a member.
* A union reader whose enum or bitmask discriminator has ``@try_construct``
  ``DISCARD`` now matches a writer with a case label that the reader's
  discriminator cannot hold, whatever the type of that case. The reader drops
  such samples, so it never selects a case for them. Type matching used to
  require the reader's default case to be assignable from the writer's case,
  as if the label selected it. Older versions do not accept these pairs, so
  with an older peer the endpoints match on one side only.
* A mutable union whose enum or bitmask discriminator has
  ``@try_construct`` ``USE_DEFAULT`` can now be a sequence element or a
  member of a final or appendable struct that is not its last member.
  Creating a topic for such a type used to fail with a bad parameter error,
  although such a union bounds itself and its case in XCDR1 and XCDR2.
* A mutable union reader whose enum or bitmask discriminator has
  ``@try_construct`` ``USE_DEFAULT`` now matches a writer that has a value
  the reader cannot hold and that selects no case in the writer's type while
  the reader's default discriminator value selects one, or the other way
  around. The reader replaces the value by its default and gives its case
  the default value of the case's type, or skips the writer's case, as it
  already did for values that it can hold. Type matching used to reject
  these pairs. Older versions still do, so with an older peer the endpoints
  match on one side only.
* The same now holds for appendable unions, in XCDR2 and, where the type
  allows XCDR1 for such a union, also in XCDR1, now that a reader accepts
  an appendable union in XCDR1 data that has only a discriminator. Final
  unions still need the same labels and default case.
* Unions with a ``uint32`` discriminator can have case labels of 2^31 and up.
  A type object holds labels as 32-bit signed integers, so ``idlc`` refused
  such labels when generating type information, and type validation refused
  the negative labels that represent them, also from other vendors. Now the
  label of a ``uint32`` or bitmask discriminator is the bit pattern of the
  value, so that 0x80000000 is label -2147483648, in ``idlc``, in type
  validation, in XML type libraries and in the Dynamic Type API. Type
  information for other IDL does not change. Older versions consider a type
  with such a label invalid and ignore endpoints that use it.
* A reader with ``prevent_type_widening`` now decides for unions per
  discriminator value: it does not match a writer only if a value that is
  valid in both types selects a case of the reader's union but none of the
  writer's, so that the reader would construct that case with its default
  value. Previously any difference in the cases rejected the pair, also a
  writer case that the reader lacks, which the reader drops, and an extra
  reader case when the writer's union has a default member, which every
  other value selects. Older versions do not accept these pairs, so with an
  older peer the endpoints match on one side only. A rejection because of
  the option is reported as type widening, with the discriminator value.
* ``dds_lookup_instance`` on a reader now finds the instance also if the
  reader uses another data representation than the topic, for example XCDR1
  for a type that defaults to XCDR2. It used to return ``DDS_HANDLE_NIL``.
  In debug builds, ``dds_instance_get_key`` and
  ``dds_unregister_instance_ih`` no longer abort on an assertion for a reader
  or writer with such a data representation.
* The key hash of a sample of a keyless topic is now 16 zero bytes, also when
  MD5 is forced, as in the C++ and Python bindings. It was the MD5 hash of an
  empty key. On the wire this changes the inline ``PID_KEY_HASH`` of a keyless
  topic, which Cyclone sends only to a remote Cyclone reader that asks for it
  (only readers using a custom sertype that requests it). Cyclone ignores the
  value it receives for a keyless topic.
* A final struct or union that is a member of a final or appendable struct,
  or the element of a collection, must have the same minimal TypeIdentifier
  as the reader's type (XTypes 1.3, 7.2.4.3). Cyclone now ignores
  differences in it that do not change the type: the nested and automatic
  member id flags (``@nested``, ``@autoid(HASH)``) and the order of the
  labels of a union case, also labels on the default case. Such types
  failed to match before. ``Compatibility/StrictAssignability`` set to
  ``true`` keeps the strict comparison. Which comparison applies to a
  remote peer is described below.
* In the same positions, aliases are now ignored at every depth, as they are
  where XTypes 1.3 does not require equal minimal TypeIdentifiers. A final
  struct with a member of type ``L``, a typedef of ``long``, used to match
  the same struct with a ``long`` member only as the topic type itself, not
  as a member or a collection element. ``Compatibility/StrictAssignability``
  set to ``true`` keeps the strict comparison, and the same rules apply as
  above.
* If a reader ignores member names, that now also holds for the members of
  final structs and unions in the positions above, which used to have to
  have the same names as the writer's. Enum literals and bitmask flags
  still need the same names. ``Compatibility/StrictAssignability`` set to
  ``true`` keeps the strict comparison, and the same rules apply as above.
* Key and must-understand annotations on members of final structs, and key
  annotations on discriminators of final unions, are now ignored in the
  same positions, so that for example ``{@key long a; long b;}`` matches
  ``{long a; long b;}`` there. Outside the topic key a key identifies
  nothing, and with otherwise equal types nothing is left that must be
  understood. In the topic key, the key members of such a struct still
  have to be the same. ``Compatibility/StrictAssignability`` set to
  ``true`` keeps the strict comparison, and the same rules apply as above.
* Participants now announce in SPDP whether they use the relaxed
  comparison of the previous items, which is the default, or the strict
  one, selected by setting ``Compatibility/StrictAssignability`` to
  ``true``. Between two Cyclone DDS participants the relaxed comparison
  applies only if both use it, so that both sides reach the same decision.
  Cyclone DDS 11.1 and older do not announce it and compare strictly, so
  with them the strict comparison applies on both sides. Other vendors do
  not announce which comparison they use (see the next item). A reader and
  a writer in one domain instance use the relaxed comparison unless the
  option is set to ``true``.
* ``Compatibility/StrictAssignability`` now takes ``default``, ``true`` or
  ``false``, and ``default`` is the default. With ``default``, Cyclone uses
  the relaxed comparison with RTI Connext 7.0.0 and later, which it
  recognizes by the product version in the SPDP message, and the strict
  one with every other vendor and version, including TwinOaks CoreDX,
  eProsima Fast DDS, RTI Connext Micro, peers without a known version and
  vendors it does not know: XTypes 1.3 requires the strict one, and CoreDX
  uses it. Before, Cyclone used the relaxed comparison with every other
  vendor, which is what ``false`` now does: pairs that only the relaxed
  comparison accepts, for example a final struct with an alias in a member
  used in a sequence, no longer match those peers unless ``false`` is set.
  ``true`` keeps the strict comparison with every peer. Between Cyclone
  participants, what they announce still decides. The decision is made
  once per remote participant and traced on its discovery with the peer's
  product version (from RTI Connext, eProsima Fast DDS, Cyclone DDS and
  OpenSplice), and the debug monitor shows both.
* Registering a dynamic type, also from an XML type library, that contains
  a collection of a recursive type, where that recursive type contains a
  collection of the same type, as in a struct with a ``sequence<Node>``
  member and ``struct Node { long a; sequence<Node> kids; }``, now works.
  With separate dynamic types for the two collections, debug builds aborted
  on an assertion and release builds dropped one reference to the recursive
  type too many, so that releasing the dynamic type handles could access
  freed memory. With one dynamic type for both, or with the collection
  inside another collection, such as ``sequence<sequence<Node>>`` or an
  array of ``sequence<Node>``, registration failed and left records in the
  type library, on which debug builds aborted at shutdown. Types received
  from other participants were not affected.
* Remote endpoints whose type information lists the identifier of a whole
  strongly connected component of recursive types (an SCCIdentifier, with
  ``scc_index`` 0) as a dependency are no longer ignored. The Python
  binding announces dependencies this way. A TypeLookup request for an
  SCCIdentifier is now answered with all types of the component, and a
  component that is not completely known is left out of a reply instead
  of suppressing the whole reply. Local type information whose topic type
  is an SCCIdentifier is refused with a warning, and ``dds_get_typeobj``
  returns ``DDS_RETCODE_BAD_PARAMETER`` for an SCCIdentifier.
* TypeLookup requests for recursive types now list the SCCIdentifier of
  the strongly connected component, once, as XTypes 1.3 7.6.3.3.4.2
  requires. They listed every member of the component instead, and could
  list them twice if a type and its dependency were in the same component.
  Cyclone DDS 11.1.0 does not answer such requests, but its recursive types
  have other identifiers anyway.
* With topic discovery enabled, every discovery message for a remote topic
  whose type information could not be used, for example because its topic
  type is not a valid topic type, leaked a copy of the topic's QoS.
* Traces, and the type information comment that ``idlc`` puts in generated
  C code, now show the identifier of a recursive type with its kind, index,
  component length and hash. They showed a truncated string of zeros.
* ``idlc`` no longer aborts on an assertion when it generates type
  information for a union with a ``wchar`` discriminator; it reports that
  type information for such labels is not supported.
* ``dds_dynamic_member_set_hashid``, and so ``hashid`` in XML type
  libraries, now records the ``@hashid`` annotation in the complete type
  object, as ``idlc`` does, so that such a type has the complete type
  identifier of the same type from ``idlc``. This changes the complete
  type identifiers of such dynamic and XML types; the minimal ones, and so
  matching, are not affected.
* Topics created in one domain from two topic descriptors of the same type
  that differ only in the data representations they allow, for example
  because ``idlc`` versions generated them differently, no longer share
  one sertype. Debug builds aborted on an assertion, and release builds
  applied the restriction of the first such topic to the others.
* Topic descriptors with an array of arrays in the key whose inner array is
  not marked as key are now rejected. The key used to consist of the
  ``DHEADER`` of the outer array alone, so that samples of different
  instances could have the same key. Topic descriptors with an element
  try-construct setting on a sequence or array of arrays, which has no
  meaning there, are rejected too. Neither ``idlc`` nor the topic
  descriptor builder generates these.
* ``idlc`` no longer takes time exponential in the depth of nested anonymous
  sequences to print their names, but time proportional to the length of the
  names: a sequence nested 25 deep took half a minute.
* The C code that ``idlc`` generates for IDL with an empty struct compiles,
  also for a sequence or an array of it, a typedef of such an array, a
  struct derived from it, a union of which no case has storage, and a key
  of such types. The elements of a collection of empty structs have size 0,
  the struct leaves out such an array as it does an empty struct, and an
  external or optional array of them is a pointer to the empty struct. The
  ``allocbuf`` macro of a sequence of them allocates 1 byte, as reading one
  does. A topic of an empty struct, or of a struct of only empty structs, has
  a topic descriptor, with samples of 1 byte; this includes empty structs
  that are topics only by default, which had none. This is how the topic
  descriptor builder lays out these types, and the topic descriptors from
  both are the same.
* The topic descriptors that ``idlc`` generates give an inline member or
  union case of an empty struct the offset that the topic descriptor builder
  gives it, rather than 0: the end of the member before it, or the offset of
  the members of the union. Such a member has no storage in C and the
  serializer does not use its offset, but the descriptors from both now have
  the same instructions.
* The C code that ``idlc`` generates for a sequence of a typedef'd array of
  an anonymous sequence, such as ``sequence<Q2>`` with ``typedef
  sequence<long> Q2[2]``, now compiles. The topic descriptor used the size
  of a sequence type that is only generated if another member declares
  such a sequence.
* ``idlc`` reports an error in a union with a bitmask discriminator, such as
  an annotation it does not allow on a case or a flag beyond the bit bound,
  and exits with status 1. Debug builds aborted on an assertion after
  printing the error.
* ``idlc`` fails on ``@external`` anywhere but on a struct member or a union
  case, such as on a sequence element. It printed an error but exited with
  status 0 and generated code without it. The errors for ``@optional`` and
  ``@must_understand`` on a union case now say that they apply only to
  struct members, and the one for ``@key`` on a union case that only the
  discriminator of a union can be a key.
* ``idlc`` escapes quotes, backslashes, control characters and non-ASCII
  bytes in the C definitions of ``string`` and ``char`` constants. A
  constant such as ``"a\"b"`` or ``'\''`` gave C that did not compile.
* IDL accepts ``wstring`` constants and wide string literals, such as
  ``L"a\u20ac"``, of which adjacent ones are joined. A string literal of
  ASCII characters is accepted for a wide string too. A wide string literal
  cannot contain a null character, a lone surrogate or invalid UTF-8. In C a
  wide string constant is a ``wchar_t`` string literal, as a ``wstring``
  member is a ``wchar_t`` pointer. ``@default("...")`` on a ``wstring``
  member was accepted but gave a default without a value. Wide character
  literals accept ``\U`` escapes too.
* ``idlc`` refuses a constant or a ``@default`` value of a bounded string
  or wide string type that exceeds the bound, such as ``const string<2> S =
  "abc"``. The bound of a wide string counts UTF-16 code units.
* ``idlc`` refuses a case label of 2^31 or more for a bitmask discriminator
  of more than 32 bits when generating type information, as it does for
  ``uint64`` discriminators. Type objects hold labels as 32-bit signed
  integers, and an implementation that sign-extends such a label reads
  another 64-bit value.
* ``idlc`` warns about a struct or union that has no finite value, such as
  ``struct S { @external S next; }``, which cannot be used, and, with
  another message, about one that has finite values but an infinite default
  value, such as a union of which the default discriminator value selects
  an external case of the union itself, as samples that need the default
  value are dropped. ``-Wno-infinite-type`` and ``-Wno-infinite-default``
  leave the warnings out.
* ``idlc`` evaluates the value of ``@default`` on a member of a typedef'd
  type for the type that the typedef stands for. It made a value of no
  type, which was 0 or empty whatever the annotation said, and accepted
  any value, also a string for an integer.
* ``idlc`` refuses a string literal that contains a null character, such
  as ``"a\0b"``, as it does a wide string literal. IDL does not allow one,
  and the string ended at it without a warning, so ``const string S =
  "a\0b"`` was ``"a"`` and passed the check of a bound of 1. IDL with such
  a literal, also in an annotation, used to compile and now fails.
* ``idlc`` refuses a struct member or union case of the type being defined
  that is neither ``@external`` nor ``@optional`` nor in a sequence, also
  through a typedef or an array, such as ``struct S { S next; }``, as it
  already refused a member of a forward declared type that is not defined
  yet. It compiled such types, also when forward declared first, into C
  that does not compile, and a union without even a warning. IDL with such
  a member used to compile and now fails.
* Topic descriptors built from type information (XML types, the Dynamic
  Type API, topics built from discovered types) now lay out ``wchar``
  members and elements as ``wchar_t``, as ``idlc`` and the serializer do.
  They had the size and alignment of a 16-bit integer, so that the
  serializer read and wrote beyond these members, and beyond the sample if
  one was at its end.
* Samples of a final type that ends with a struct member whose type also
  occurs earlier in the topic type, such as ``struct S { P p; Q q; }`` with
  ``struct Q { P a; P b; }``, are now written and read in full. The writer
  and reader copy such samples as a block of memory, but left the members
  of that type out of the size of the block, so that their values were
  lost. Debug builds aborted on an assertion.
* Samples of a final type of which the first member is an empty
  appendable or mutable struct are now written with the header of that
  member. The writer copied such samples as a block of memory without the
  header, so that readers dropped them. Debug builds aborted on an
  assertion.
* A mutable type that holds a sequence of a mutable type derived from it,
  such as ``@mutable struct T1 { sequence<T2> s; }`` with ``@mutable
  struct T2 : T1``, no longer makes idlc, topic creation or the type
  builder recurse until the stack overflows when they inspect its
  descriptor, so that such types can now be used. To bound the recursion,
  normalizing received data now counts every reference to a member or base
  of a mutable type of which the instructions come earlier in the
  descriptor towards the limit of 100 on nesting, as it did for other
  references to earlier instructions, so that data nested through more
  than 100 such references is refused, also for a type that is not
  recursive. Topic descriptors with a mutable type that is its own base,
  directly or through other bases, are rejected.
* Unions with a wide character discriminator are supported. ``idlc``
  gave every case label of such a union the value 0, in the topic
  descriptor and in the type information, where debug builds aborted on
  an assertion, and writing or normalizing a sample of one aborted the
  process. The discriminator is a ``wchar_t`` in C, its case labels are
  wide character literals, and it is serialized as a UTF-16 code unit
  like any ``wchar``. The type builder also accepts ``wchar`` keys, as
  ``idlc`` does, including a discriminator that is a key. Topic creation
  fails with ``DDS_RETCODE_BAD_PARAMETER`` for a topic descriptor with a
  discriminator of a type that XTypes does not allow, which also aborted
  the process.
* A reader now drops a sample with a string or wide string in the key that
  contains a NUL character before its end, as IDL strings have none.
  Reading such a sample ended the string at the first NUL, but the key
  taken from the received data kept the characters that follow it, so that
  instances that the application could not tell apart had different keys
  and key hashes. Writing such a key through ``dds_writecdr`` or
  ``dds_forwardcdr``, or through the Python binding, which checks the data
  it writes the same way, now fails with ``DDS_RETCODE_BAD_PARAMETER``.
* A dispose or unregister that carries only a key hash is now accepted for
  a topic built from type information whose key contains a nonempty
  sequence of empty structs, up to 65536 elements in total. The key hash
  contains the key, but such key hashes were refused and the dispose or
  unregister dropped.
* A reader of a final type with an array of ``wchar`` in its key no longer
  aborts the process when it reads only the key of a sample, for example
  when taking the sample that a dispose of an instance it has not seen
  gives. Determining the size of such a key, which writing a key through
  a PSMX plugin needs, aborted as well. For a key that contains a
  sequence, a union, an array of elements that are not primitive or a
  member of an aggregate that is not final, ``dds_stream_getsize_key``
  now returns ``SIZE_MAX`` if the key cannot be serialized, as it does
  for other keys, where it returned 0.
* Building a topic descriptor from type information no longer leaks the
  key descriptors and a list of types when adding the member id table
  fails, which a remote peer could cause with its type information.
* Building a topic descriptor from type information for a struct that
  contains itself through an array of external elements now fails with
  ``DDS_RETCODE_UNSUPPORTED`` instead of ``DDS_RETCODE_BAD_PARAMETER``. The
  type is valid, but topic descriptors lay out the elements of an array
  inline.
* Building a topic descriptor from type information now fails with
  ``DDS_RETCODE_UNSUPPORTED`` for a type of which the instructions need a
  reference that does not fit in its 16 bits: a jump between the
  instructions of two types longer than 32767 instructions, a union or
  collection of which the instructions span more than 65535, or an entry
  in the member id table or the enum value metadata for an instruction
  beyond instruction 65535. Release builds gave such types, which a
  remote peer can send, instructions that jump to the wrong place, and
  debug builds aborted on an assertion. Debug builds also aborted for
  types with more than 32767 instructions, or more than 65535 in all, in
  which every reference fits, which work.
* Creating a topic for a type in which nested structs are used more than
  once, such as ``struct L1 { L0 a, b; }; struct L2 { L1 a, b; }; ...``,
  no longer takes time that grows exponentially with the depth of nesting,
  whether such structs are in the key or not, directly or as the elements
  of arrays or sequences. A remote peer could stall a reader built from
  discovered types this way.
* Building a topic descriptor from type information for a type of which
  the key fields need more than 65535 instructions, as a type whose key
  contains nested structs that are used more than once easily does, now
  fails with ``DDS_RETCODE_UNSUPPORTED`` right away. It collected all key
  fields first, taking time and memory exponential in the depth of
  nesting, which a remote peer could exploit. Looking for key fields in
  such nested structs that have none, such as empty structs, no longer
  takes exponential time either. A type with a key that holds itself
  through external members, which has infinitely many key fields, now
  gives ``DDS_RETCODE_BAD_PARAMETER`` where collecting them overflowed the
  stack.
* ``idlc`` reports an error for IDL of which the topic descriptor needs a
  reference from the instructions of one type to those of another that is
  longer than 32767 instructions, or a reference from the member id table
  or enum value metadata to an instruction beyond instruction 65535, where
  it aborted on an assertion or, in a release build, generated a
  descriptor with wrong references. Debug builds also aborted for member
  id table entries beyond instruction 32767, which work.
* ``idlc`` reports an error for a floating point constant of which the
  value contains a character, a boolean or a string, where debug builds
  aborted on an assertion and release builds gave the constant a
  meaningless value.
* ``idlc`` reports an error for IDL with a key that needs more
  instructions than it can generate, where it freed the memory for the
  keys twice and could crash.
* ``idlc`` accepts keys that need up to 65535 instructions, as many as a
  topic descriptor built from type information may have, where it refused
  keys needing more than 32767.
* IDL accepts wide character literals, such as ``L'a'``, ``L'\u20ac'``
  and ``L'\x41'``, as case labels of a ``wchar`` discriminator, as
  ``@default`` values of ``wchar`` members, and as values of ``wchar``
  constants and of ``wchar`` members of annotations, of which the
  declarations were a syntax error. Character literals are accepted
  there too, and integers are refused: ``idlc`` accepted any literal
  there but gave all of them the value 0, so that case labels could not
  be told apart. A case label that is an expression, such as ``'a' + 1``,
  gives an error where debug builds of ``idlc`` aborted, as does a
  character literal with more than four characters between the quotes,
  such as ``'\u20ac'``.
* The type builder accepts keys of wide strings, bounded and unbounded,
  and of arrays and sequences of them, as ``idlc`` does, where it refused
  to make a topic descriptor for such a type as unsupported. Their key
  hash is the same as with the descriptor of ``idlc``: the length in
  bytes and the UTF-16 code units in big-endian order, or the MD5 hash
  of them.
* ``idlc`` reports an error for an optional or external member that is an
  array of the struct or union that contains it, as it does for an array
  of a type that is only forward declared. It generated a pointer to an
  array of the type, which is not yet complete there, so that the C
  compiler refused the generated code.
* The type builder, and so ``dds_create_topic_descriptor``, refuses the
  types that creating a topic refuses for any descriptor, with the same
  error: types without a finite value and types of which a value
  needs too many external objects or too much storage. It made
  descriptors that ``dds_create_topic`` then refused. The type library
  still accepts such types, from a peer or from the Dynamic Type API, as
  they are valid and other language bindings may support them: they can
  match endpoints of other types that are assignable, and
  ``dds_find_topic`` for a remote topic of such a type fails with
  ``DDS_RETCODE_UNSUPPORTED``.
* A reader drops received data and serialized keys in a representation
  that its type does not allow, such as XCDR1 for a type annotated with
  ``@data_representation(XCDR2)`` or for a final struct with an appendable
  member, which XCDR1 cannot delimit. A writer of the type cannot use such
  a representation, and endpoints only match if the writer's
  representation is one the reader allows, but data in it from a remote
  writer, or through a PSMX, was read as if the type allowed it.
* Reading a serialized key, also to compute the key hash of a sample that
  arrives without one, skips the members in the key that have no bytes in
  it, also when the members outside the key do have bytes or storage. Its
  time no longer grows exponentially with the depth of a type that nests
  pairs of key structs whose key members are only empty structs, such as
  ``struct K0 { @key E e; A x; }`` with ``E`` an empty final struct and
  ``A`` an empty appendable struct: the key hash of a key nesting pairs of
  these 22 levels deep took over two seconds, and reading a key with a
  sequence of 1000 of them 12 levels deep three seconds.
* Releasing the last handle to a recursive type built with the Dynamic Type
  API that was never registered frees it, such as a struct containing a
  sequence of itself. Its types referred to each other, so that they were
  never freed, nor the registered types they referred to, and deleting the
  domain failed an assertion in a debug build. For a cycle that is large
  compared to the work done in building it, as when releasing the handles
  to a large cycle one by one, it may be a later release that frees it, or
  deleting the domain, so that the time taken remains linear. After such a
  cycle, the same holds for small cycles released before the next search,
  and until then the types they refer to remain in the type library.
* ``dds_dynamic_type_unref`` accepts a handle that holds no type because
  creating it failed, or because it was obtained from such a handle with
  ``dds_dynamic_type_ref`` or ``dds_dynamic_type_dup``, and does nothing,
  where it dereferenced a null pointer. The other operations refuse a
  zero-initialized handle with ``DDS_RETCODE_BAD_PARAMETER``.
* ``dds_dynamic_type_add_member`` releases the member type when it fails
  before handing it on, as when the type is registered or the handle is in
  an error state, and for a literal of an enumeration or a field of a
  bitmask. As documented, it takes ownership of the member type, and it
  did release it when the type library refused the member, but otherwise
  the member type and the registered types it referred to were leaked,
  and deleting the domain failed an assertion in a debug build. It also
  refuses a null member name instead of dereferencing it.
* ``dds_dynamic_type_create`` releases the types in the descriptor that it
  does not hand on to the new type, also when it fails: when it runs out of
  memory, which it now reports as ``DDS_RETCODE_OUT_OF_RESOURCES`` instead
  of aborting, when it refuses the descriptor or the entity, for a kind it
  does not support, and for types in members of the descriptor that the
  kind does not use. As documented, it takes ownership of them, but these
  were leaked together with the registered types they referred to. It also
  refuses a null type name instead of dereferencing it.
* Type validation refuses every recursive type of which a value contains
  itself, and every recursive type that is not a struct or union, also if
  the cycle is not on the path by which it first reaches the types on it.
  It accepted ``struct C { sequence<B> s; B b; }`` with ``struct B { A a;
  C c[3]; }`` and ``struct A { sequence<C> s; }``, as the paths it took
  went through the sequences, and ``struct T { T t; }`` when it reached
  ``T`` through an optional member, so that the type library accepted
  such types of infinite size from a peer or the Dynamic Type API, and the
  type builder then refused them. It now checks all cycles once it has
  found them, in time linear in the size of the type. Registering such a
  type with the Dynamic Type API from a recursive type failed only after
  the types got their identifiers, and left them in the type library, so
  that deleting the domain failed an assertion in a debug build.
* ``dds_dynamic_type_create`` and ``dds_dynamic_type_add_member`` refuse
  a base, element, discriminator or member type of another domain with
  ``DDS_RETCODE_BAD_PARAMETER``, and release it. They accepted it, and
  registering the type then failed an assertion in a debug build and
  crashed in a release build, while releasing a recursive type under
  construction could look at it with the lock of the wrong domain.
* Descriptor initialization, and so creating a topic, refuses a type that
  has no finite value, as a struct with an external member of its own type
  that is not optional, or a union of which every case that a discriminator
  value selects leads back to the union, and a type that uses such a type
  anywhere, also in a sequence, an optional member or another union case. A
  type of which only the default value is infinite, as a union of which the
  case that the default discriminator value selects (0, or the default
  literal of an enum) leads back to the type and another case does not, is
  accepted, but validation rejects a sample of which reading would construct
  that default value, as for a member of such a type missing from the data,
  and a try-construct ``USE_DEFAULT`` of such a value discards the sample.
  Reading a sample in which a member of such a type was missing exhausted
  the stack. It also refuses a type of which a value needs more than 4 GiB
  of storage whatever the data: the bytes of its external members that are
  not optional, and an allocation for each string and each such member, as
  constructing the value allocates them also when they have no bytes in the
  serialized form. A type with pairs of external members of a 1 MiB struct
  at 15 levels of nesting was accepted, so that 8 bytes from a peer could
  make a reader allocate 32 GiB. Validation charges what constructing the
  default value of a member that is missing from a sample allocates to the
  storage budget of the sample: of the members at the end of an appendable
  struct that an older writer does not send, of the members of a mutable
  struct that the sample does not have, and of the case of a union that it
  does not have. A sequence of mutable structs of 4 bytes each, without
  their external member of 32 KiB, made a reader allocate 256 MiB for a
  sample of 32 KiB. Descriptor initialization records this storage in a new
  member of ``struct dds_cdrstream_desc_mid_table``, which is part of
  ``struct dds_cdrstream_desc``, breaking binary compatibility for code that
  embeds the latter, such as the Python binding, which must be rebuilt.
* Creating a topic of a type that the serializer cannot handle logs an
  error naming the type and why: a type in it has no finite value, a value
  of it can need more storage than the serializer supports, or its types
  nest too deeply. It failed with ``DDS_RETCODE_UNSUPPORTED`` or
  ``DDS_RETCODE_BAD_PARAMETER`` without saying why, as it still does.
* Samples may nest at most 200 deep, ``DDS_MAX_SAMPLE_NESTING_DEPTH``,
  counting every nested struct, union, collection element and base type.
  Validation counted only the steps back to a type that contains the
  current one, which a ring of types takes once per round, so that a
  sample of a ring of 50 types could nest 5000 deep and a peer could make
  the receive thread run out of stack space. Samples of types that are
  not recursive are not affected, as they nest at most one deeper than
  the type. A recursive type allows 200 levels of recursion where each
  level is one nested value, and fewer where a level is more, as for the
  element of a sequence that derives from the type with the sequence,
  which allows 100. Reading, taking, writing and freeing a sample recurse
  through it on the application's thread, which for a sample of a
  recursive type that nests as deep as allowed needs up to about 650 KiB
  of stack in a debug build, 400 KiB in a release build, about 3 MiB in a
  debug build with UndefinedBehaviorSanitizer and several MiB with
  AddressSanitizer. That is more than macOS (512 KiB) and musl
  (128 KiB) give threads other than the main thread, so application
  threads that read or take samples of recursive types need at least as
  much as Cyclone's own threads get.
* Writing a sample or a key that readers would drop for its nesting or its
  storage fails with ``DDS_RETCODE_BAD_PARAMETER``, in ``dds_write``,
  ``dds_writedispose``, ``dds_dispose``, ``dds_unregister_instance`` and
  their variants, also for a loaned sample and through PSMX, rather than
  sending data that remote readers drop and readers in the same process
  get: a sample or key that nests deeper than
  ``DDS_MAX_SAMPLE_NESTING_DEPTH``, which ``dds_register_instance`` refuses
  as well, and a sample of which reading would allocate more storage than
  validating received data allows (see ``DDS_STREAM_SAMPLE_STORAGE_BASE``).
  Writing a very deep sample of a recursive type no longer exhausts the
  stack. The serializer counts the nesting and the storage at the same
  steps as validating received data does, but it does not check all that
  validation checks, such as the limit of 4 GiB on the buffer of a
  sequence in memory, so that remote readers may still drop a sample that
  a writer accepts. For a dispose or an unregister, which readers read as
  a key on its own, the storage is that of the key against the budget for
  the size of the key. Readers take the key of a sample from its data, so
  a key that only fits in the budget of its sample does not stop writing
  the sample, registering its instance or looking it up, but disposing or
  unregistering it fails, also by instance handle; writing and disposing
  it with ``dds_writedispose`` works. The nesting count follows the
  serializer instructions, in which an array of a typedef'd array is one
  collection with legacy flat typedef arrays and two otherwise.
  ``dds_stream_write_sample``, ``dds_stream_write_key``,
  ``dds_stream_getsize_sample`` and ``dds_stream_getsize_key`` refuse such
  samples too, while ``dds_stream_write``, ``dds_stream_write_with_mid`` and
  ``dds_stream_write_with_byte_order`` still write anything, without
  bounding the recursion or the storage. Serializing into a PSMX loan now
  returns ``DDS_RETCODE_BAD_PARAMETER`` for a sample it cannot serialize
  and ``DDS_RETCODE_OUT_OF_RESOURCES`` for the lack of a loan, where it
  returned one of these for both. A serdata written with ``dds_writecdr`` or
  ``dds_forwardcdr`` is only checked as far as whatever made it checks it:
  for the default sertype, making one from a sample or from serialized data
  checks the sample in the same way, but a key on its own made from a
  sample is not checked against the budget for a key. The Python binding
  makes a serdata from its own serialized data and so gets the same
  refusals of samples. The C++ binding serializes and reads samples with
  code of its own, which this does not cover. Serializing a sequence of
  which the buffer takes more than 4 GiB in memory no longer writes the
  wrong elements past the first 4 GiB.
* Creating a topic for a type of which the type information is known but
  the type map is missing or cannot be read, for example because the one
  in the topic descriptor is malformed, fails where it crashed: the type
  library needs the type objects in it.
* Types may nest at most 100 deep, ``DDS_MAX_TYPE_NESTING_DEPTH``,
  counting each base type, member type, discriminator and case type,
  element and key type and aliased type as one level, and the types of
  a recursive type, that contain each other, as nested in each other
  once. Type validation refuses types that nest deeper, whether from a
  peer or a topic descriptor, the Dynamic Type API refuses to register
  them, and ``idlc`` reports an error for them. Everything that handles
  a type recurses through the types it contains, and nothing but, in
  some cases, the recursion limit of validation limited how far.
* Type objects from a peer that arrive with the types containing others
  first no longer take time quadratic in the number of types to
  validate, be it a chain of types, a struct with many members or many
  types containing the same one. Each arrival validated all types
  waiting for it again; now only those for which something that matters
  changed are, using what is known about the types they contain. For a
  struct with 8000 members arriving before them, this went from 10 s to
  less than 0.1 s. Many structs derived from the same base types no
  longer take time quadratic in the number of members of the base types
  either, in whatever order they arrive: each checked its members
  against all of those of the base types, now it checks them once
  against each base type, using the members of it kept in order. For
  8000 structs derived from one with 8000 members, this went from 14 s
  to 0.03 s.
* Recursive types from a peer no longer take time quadratic in the
  number of types they refer to, or worse, to add to the type library.
  The collections and aliases on cycles through the members of a
  recursive type belong to it, and every dependency of a member that
  arrived made the type library look for them again from all members,
  following every path. It now looks only at what the new dependency can
  have changed, and at each type once. A recursive type with 8000 other
  types it refers to went from 97 s to 0.05 s, one struct referring to
  itself through 500 different sequences, which is not a valid type,
  from 28 s to less than 0.01 s, and 100 structs each referring to all
  others through external optional members from 14 s to 0.06 s.
* Adding a member of a recursive type to the type library no longer
  takes time proportional to the number of types in it, and removing a
  type from a recursive type no longer takes time proportional to the
  size of the recursive type. A peer sending many recursive types could
  make the first take time quadratic in their number, and one sending a
  type with many collections on cycles through it the second.
* ``idlc`` no longer takes time exponential in the number of types to
  find out which types require XCDR2 and for which types it is the
  default. It followed every path through the types each type contains,
  so that a chain of 30 structs each containing the previous one twice,
  or 30 structs each referring to all those before them, did not finish.
  It now decides for all types at once. ``idl_requires_xcdr2`` now also
  holds for a recursive type that contains itself where XCDR1 does not
  delimit it, such as an appendable struct with a sequence of itself,
  and for an appendable type that is a member of a final struct after a
  member that requires XCDR2: following the paths, it missed these. The
  code ``idlc`` generates for C and ``idl_xcdr2_is_default`` do not
  change.
* A topic descriptor of which the serializer instructions nest deeper
  than ``DDS_MAX_TYPE_NESTING_DEPTH`` is refused, as no valid type nests
  that deep, in whatever order the instructions of the nested types are.
  Initializing the descriptor followed the nesting recursively, so a
  malformed descriptor could exhaust the stack.
* Cyclone's own threads get at least 1 MiB of stack, and 8 MiB in
  builds with AddressSanitizer or UndefinedBehaviorSanitizer, unless their
  stack size is configured or the default of the platform is larger,
  except on Windows, where the default reserve is 1 MiB already, and on
  Zephyr and FreeRTOS. Handling a type from a peer that nests as deep as
  allowed takes up to about 350 KiB, more than the 128 KiB that musl gives
  threads, and with AddressSanitizer, which makes stack frames several
  times larger, more than the 512 KiB of macOS, where it overflowed the
  stack. UndefinedBehaviorSanitizer makes the stack frames of a debug build
  several times larger as well.
* Freeing a type in the type library no longer recurses through the
  types it depends on. Types from a peer are added before validation, and
  a chain of nested types need not even be invalid, so a peer could make
  the process run out of stack space when the last reference to such a
  chain was dropped, for example when the peer went away.
* Serializing, validating, reading and freeing a sample no longer take
  time exponential in the nesting depth of a type that uses an empty
  struct, or a struct of nothing but empty structs, in more than one
  place, other than as an external member. Such a value has nothing in
  memory, and if its types are final nothing in the serialized form, yet
  every one of them was visited, so that a 4-byte sample of a type
  nesting pairs of empty structs 22 levels deep took over a second, and a
  peer could choose such a type. Descriptor initialization now marks
  these values in its copy of the instructions and the serializer skips
  them.
* A reader with ``DISALLOW_TYPE_COERCION`` no longer drops samples of an
  appendable type ending in an empty struct, or a struct of nothing but
  empty structs. That member has no bytes in the serialized form, and
  validation took its absence for a writer of an older version of the
  type, which such a reader refuses.
* Descriptor initialization, and so creating a topic, refuses a type of
  which a value has more than 65536 external objects whatever the data:
  the storage of members that are external but not optional, counted
  through nested structs, arrays and union cases, and for each element of
  a sequence. Reading allocates them also when they have no bytes in the
  serialized form, as for an empty struct, and so does constructing a
  member that is missing from the data. A type that uses a struct with two
  such members at each of k levels of nesting needs 2^k of them, so that
  a sample of a few bytes from a peer could make a reader allocate a
  billion objects.
* Reading XCDR1 data skips a parameter with a reserved short parameter id,
  from 0x3F04 to 0x3FFF, as validation does, so that the case of a mutable
  union is then absent. It read such a parameter as the case of a mutable
  union or the member with that id of a mutable struct, from bytes that
  validation had not checked, so that a peer could make a reader read far
  beyond the end of the sample, as with a sequence length of a million in a
  parameter of 8 bytes. A member with such an id has an extended parameter
  header, as Cyclone writes it. Validation also charges the default value
  of the case to the storage budget of the sample.
* Validating, writing and computing the size of a sample or key in XCDR1
  fail for a type that XCDR1 cannot encode, as XCDR1 has no header that
  delimits an appendable struct or union where nothing else does, as in a
  final struct, a sequence, an array or a union case. Validation accepted
  XCDR1 data for such a type and read the appendable value up to the next
  bound, which could be the end of the sample. Readers and writers with
  XCDR1 for such a type were already refused, but a sertype that allows
  XCDR1 for it, as that of the Python binding did, could write and read
  it; such a writer now fails to write and readers drop such data.
* The serializer looks at a type in full in each place where it is used,
  also when it gets to the type again from inside it or from a type that
  uses it after it. It looked at such a type only in part, and so it could
  miss that nothing delimits a final union with a ``USE_DEFAULT``
  discriminator of an appendable enum in it, which it cannot then encode.
  It accepted such types and read the members after such a union from the
  bytes of a case it did not know in XCDR1. Creating a topic of such a type
  now fails, as it already did for a type that uses the union only where
  nothing delimits it.
* ``dds_writecdr`` and ``dds_forwardcdr`` now fail with
  ``DDS_RETCODE_BAD_PARAMETER`` rather than ``DDS_RETCODE_ERROR`` when the
  data are of another type and are not valid for the type of the writer, as
  ``dds_write`` does for a sample that cannot be serialized.
* A reader with ``DISALLOW_TYPE_COERCION`` now drops a sample of a writer
  matched by type name alone if it has data that the reader's type has no
  place for, at any depth: a member id that a mutable type lacks, or
  anything after the last member of an appendable type, except for the
  padding at the end of an XCDR1 parameter. It ignored such data, except
  after the end of the sample, which a reader with only
  ``prevent_type_widening`` no longer checks. The normalization flags
  ``PREVENT_TYPE_WIDENING`` and ``REQUIRE_FULL_CONSUMPTION`` are now called
  ``REFUSE_MISSING`` and ``REFUSE_UNKNOWN``; the old names remain.
* In XCDR1, a reader takes as the case of a mutable union the first
  parameter after the discriminator whose id can be a member id, whatever
  member id it is, as the discriminator identifies the case. Parameters
  with ``PID_IGNORE``, another short id from 0x3F03 up or the
  implementation-extension flag are skipped as unknown members, and the
  sample is dropped if such a parameter is must-understand or the reader
  refuses unknown data. Only ids from 0x3F04 up were skipped, and only
  right before the end of the list, while ``PID_IGNORE`` and ids with the
  implementation-extension flag were read as the case.
* Validating and reading a sample with a ``dds_cdrstream_desc`` that
  ``dds_cdrstream_desc_init`` did not initialize, such as one that
  ``idlc -f cdrstream-desc`` generates, now first compute the metadata that
  initialization would, without changing the instructions. Validation then
  also refuses a sample of which reading would construct an infinite default
  value, which exhausted the stack, and fails for a type that initialization
  refuses.
* Types built from type information, an XML type library or the Dynamic
  Type API can now have a float128 key, also as an array element or in a
  nested struct. Such a key holds the 16 bytes of the value and compares
  them as bytes, so that 0 and -0 are different instances. Extracting the
  big-endian key of an array of float128 no longer fails an assertion, and
  printing a float128 value gives all 32 hexadecimal digits.
* XML samples of dyntypelib and ``xmltype`` read a ``char16`` or a
  ``wstring`` as UTF-8, as they print it, rather than according to the
  locale, so that characters beyond ASCII also work in the C locale. Where
  ``wchar_t`` has 16 bits, a character beyond U+FFFF in a ``wstring`` is a
  surrogate pair, which printing now writes as one character. A union
  discriminator of a typedef of a signed integer, or a negative label of an
  int64 discriminator, now selects the case with that label in a sample.
* Types built with the Dynamic Type API can allow only some data
  representations, as ``@data_representation`` does in IDL, with
  ``dds_dynamic_type_set_data_representation``. Topic descriptors built
  for a type now restrict a topic to the representations that all types
  it contains allow, as ``idlc`` does. A type identifier has one set while
  the type is in use, so registering an identical type with another set,
  or with one where the first had none or the reverse, fails with
  ``DDS_RETCODE_PRECONDITION_NOT_MET``.
* XML type libraries can restrict the data representations of a type, or
  of the types in a module, with the ``data_representation`` attribute of
  the RTI schema or its synonym ``allowed_data_representation``, taking
  ``xcdr``, ``xcdr2`` and ``xml`` separated by ``|``.
* The C API has a type ``dds_float128_t`` for IEEE 754 binary128 values, in
  ``dds/ddsc/dds_float128.h``, which ``dds/dds.h`` includes. It holds the
  bits as a 128-bit integer in native byte order, takes 16 bytes and is
  aligned to 8 bytes. Functions convert it to and from ``double``, rounding
  to nearest with ties to even, and the x87 80-bit extended format. Inline
  functions convert it to and from ``long double`` where that is binary128,
  x87 extended or ``double``, and to and from ``_Float128`` or
  ``__float128`` where the compiler has one.
* ``idlc`` maps IDL ``long double`` to ``dds_float128_t`` in C, so that
  types with ``long double`` members, array and sequence elements, union
  cases and keys can be used; it refused them before. Such values are IEEE
  754 binary128 in 16 bytes, aligned to 8 bytes in XCDR1 and to 4 in
  XCDR2, as the topic descriptor builder already laid them out for types
  from discovery or the Dynamic Type API. Keys compare by their bits, so
  that ``+0`` and ``-0``, and NaNs with different bits, are different keys.
  A ``const long double`` is now a ``long double`` literal with the
  shortest decimal that gives the value back, such as ``0.5L``, where
  ``idlc`` printed it with six decimals as a ``double``. ``idlc`` computes
  it in the ``long double`` of the machine it runs on, so its precision and
  the generated text depend on that machine: on macOS arm64 and with MSVC
  it has the precision of a ``double``.
* ``dds_dynamic_type_dup`` of a registered type now gives a new type under
  construction with the same contents, which can be changed and registered.
  It failed an assertion in a debug build, and otherwise also copied the
  type identifier and the minimal type of the registered type, which a type
  under construction does not have. A handle to a type that another handle
  registered duplicates the registered type, and one to an aborted type
  gives ``DDS_RETCODE_PRECONDITION_NOT_MET``.

`V0.7.0 (2020-08-06) <https://github.com/eclipse-cyclonedds/cyclonedds/compare/V0.6.0...0.7.0>`_
-----------------------------------------------------------------------------------------------

This release brings support for the DDS Security 1.1 specification:authentication, access control and encryption. It also provides significant performance improvements with large samples, by better scheduling of retransmit requests and by avoiding the occasional excessive latency caused by dropping the heartbeat rate too soon.

One can choose to build Cyclone DDS without support for DDS Security if one wants to reduce the size of the resulting library. The default plug-ins are built only if security is enabled and OpenSSL is available, as those are implemented using the cryptographic operations and I/O primitives for handling certificates and exchanging keys that OpenSSL provides. If one chooses to exclude security support from the build, setting any security related property or adding it to the configuration files will result in participant creation failing with a "precondition not met" error.

A lot of effort has gone into testing and checking that malformed or unexpected messages are handled correctly, that message authentication codes are checked and that no data never goes out unencrypted by accident. Still, it is only prudent to assume the existence of vulnerabilities.

Noteworthy bug fixes:

* DATA_AVAILABLE was not always triggered when by a dispose and sometimes triggered in the absence of an observable state change (arrival of a dispose for an already-disposed instance where the dispose had not yet been read);
* Restores functionality of the "raw ethernet" mode as well as IPv6 with link-local addresses, both accidentally broken in 0.6.0;
* Fixes a crash in processing endpoint discovery data containing unrecognised locator kinds;
* Fixes type conversion for local historical data (e.g., mixed use of ROS 2 C/C++ type supports in combination with transient-local endpoints within a single process);
* Fixes a use-after-free of "lease" objects with manual-by-topic writers;
* Mark instance as "alive" in the reader history and generate an invalid sample to notify the application even if the sample itself is dropped because the same or a later one is present already (e.g., on reconnecting to a transient-local writer);
* Fix a crash when doing an instance lookup on a built-in topic using the key value;
* No longer auto-dispose instances as soon as some registered writer disappears, instead do it only when all of them have unregistered it;
* Fix performance of read_instance and take_instance by performing a proper instance lookup.

`V0.6.0 (2020-05-21) <https://github.com/eclipse-cyclonedds/cyclonedds/compare/V0.5.0...0.6.0>`_
-----------------------------------------------------------------------------------------------

* Support for mixed-language programming by supporting multiple (de)serializers for a single topic in a single process. This way, a program that consists of, say, C and C++ can use a different representation of the data in C than in C++. Before, all readers/writers in the process would be forced to use the same representation (or perform an additional copy). Currently C is still the only natively supported language, but one can use an evolving-but-reasonable-stable interface to implement different mappings.
* Improved QoS support: full support for deadline, lifespan and liveliness. The first is for generating notifications when a configured instance update rate is not achieved, the second for automatically removing stale samples, the third for different modes of monitoring the liveliness of peers.
* Improved scalability in matching readers and writers. Before it used to try matching a new local or remote reader or writer with all known local & remote entities, now only with the right group with the correct topic name.
* Improved tracing: discovery data is now printed properly and user samples have more type information allowing floating-point and signed numbers to be traced in a more readable form.
* Extension of platform support
  * Known to work on FreeBSD, CheriBSD
  * Known to work with the musl C library
* Windows-specific changes
  * Fixes multicasts to addresses also used by non-Cyclone processes (caused by accidentally linking with an old sockets library)
  * Correct handling of non-English network interface names

`0.5.1 (2020-03-11) <https://github.com/eclipse-cyclonedds/cyclonedds/compare/V0.5.0...0.5.1>`_
-----------------------------------------------------------------------------------------------

An interim tag for the benefit of ROS2

* Enable QOS features: liveliness, lifespan, deadline
* Fix issues on Windows where multicast data was not received

`V0.5.0 (2019-11-21) <https://github.com/eclipse-cyclonedds/cyclonedds/compare/V0.1.0...V0.5.0>`_
-------------------------------------------------------------------------------------------------

This is the fist release candidate for the long overdue second release of Eclipse Cyclone DDS.
We are updating the version number from 0.1 to 0.5 to make up for the lack of more timely releases and to reflect that progress towards a 1.0 release (a minimum profile DDS implementation + DDS security) has been more significant than a version of "0.2" would suggest.

Updates since the first release have been legion, pretty much without impact on application code or interoperatbility on the network.
Some of the highlights:

* Support for ROS2 Dashing and Eloquent (via an adaption layer).
* Support for an arbitrary number of concurrent DDS domains (fully independent instantiations of DDS) in a single process.
* Abstracting the notion of samples, types and reader history caches, allowing overriding the default implementations of these to get behaviours more suited to the applications.
  This is particularly relevant to language bindings and embedding Cyclone DDS in other frameworks, such as ROS2.
* Platform support is extended beyond the usual Linux/Windows/macOS: FreeRTOS is now known to work, as is Solaris 2.6 on sun4m machines.
* Acceptance of some malformed messages from certain implementations improved interoperability on the wire.

.......................................
Limitations on backwards compatibility:
.......................................

* A change in how implicitly created "publisher" and "subscriber" entities are handled: they now never lose their "implicitness", and in consequence, are now deleted when their last child disappears rather than deleted when their one child disappears.
* The set of entities that can be attached to a waitset is now restricted to those owned by the parent of the waitset, before one was allowed to attach entities from different participants to the same waitset, which is tantamount to a bug.
* A participant entity now has a parent. The "get_parent" operation no longer returns 0 for a participant because of the addition of two additional levels to the entity hierarchy: a domain, possibly containing multiple participants; and one that represents the entire library.
* The data from a reader for a built-in topic has been extended, breaking binary compatibility.


`V0.1.0 (2019-03-06) <https://github.com/eclipse-cyclonedds/cyclonedds/compare/7b5cc4fa59ba57a3b796a48bc80bb1e8527fc7f3...V0.1.0>`_
-------------------------------------------------------------------------------------------------------------------------------------

Eclipse Cyclone DDS’ first release!
