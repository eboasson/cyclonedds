# Cyclone DDS type assignability and DDS-XTypes 1.3: differences, Cyclone defects and spec defects

## 1. Scope and how to read this report

This report compares how Eclipse Cyclone DDS decides type assignability and endpoint matching with the text of OMG DDS-XTypes 1.3 (formal/20-02-04). The code examined is commit edc118d97 on branch `tests-using-xmltype`, whose base is 627373950. The six commits after the base (96f943ad1, 2a561a9d0, c7c804486, c876fc512, 0cdf6ac69, edc118d97) are deliberate changes; section 7 says what they change and how the triage judges them. Throughout, T1 is the reader type and T2 the writer type, as in 1.3 (7.6.3.4.2 Step 1 asks whether the subscription's type is assignable from the publication's).

The report lists 111 places where Cyclone's behaviour differs from some passage of 1.3. A difference from a passage is not in itself a Cyclone deviation. 1.3 contradicts itself in many places, mostly where an Annex B comment, an example, a table cell or an isolated sentence disagrees with the type system model and the normative rules. After triage, 40 of the 111 entries turned out to be defects in a 1.3 passage, where Cyclone follows the reading that agrees with the spec as a whole. 53 are Cyclone defects, 6 are Cyclone limitations, 5 are open questions that need a decision, and 7 are not an issue.

Method: six area reviews (foundations, structs, collections, enums, unions, TypeConsistencyEnforcement QoS) and a completeness pass over five gap areas (minimal equivalence, IDL-to-TypeObject mapping, TypeObject validation, type resolution and recursive types, object construction). Every finding was checked by two independent verifiers: one against the spec text, and one that reproduced the behaviour with a probe. Findings that did not survive are listed in the appendix. Each section was then written up from the verified findings, with re-probes where the verifiers disagreed or corrected a claim, and the sections were deduplicated against each other for this report.

Triage: after that, each entry was classified independently by two reviewers. A model-first reviewer read the cited passage against the spec as a whole and against the global data space model. A Cyclone-skeptic reviewer looked for ways in which Cyclone is wrong under every coherent reading. The two agreed on 75 of the 111 entries; for the other 36 a judge decided. All three applied the same principles:

1. Read the spec as a whole. A passage that conflicts with the rest of the spec or with its model is a defect of that passage. The type system model (Clause 7.2), the assignability tables, the TypeObject definitions and the DCPS model weigh more than comments, examples and isolated sentences.
2. The underlying model is a global data space: topics with instances identified by key, where a reader sees the writer's data as instances of its own type. Instance identity must be preserved: each writer instance maps to one reader instance, and distinct writer instances stay distinct. Data that cannot be interpreted (for example, because of different serialized widths) cannot be assignable. Everything that assignability compares must be representable in the TypeObject.
3. The type system is meant to support evolution. Appendable and mutable types, together with try_construct, govern what happens to values the reader cannot represent; for example, an appendable enum that accepts extra writer literals and lets try_construct decide the outcome is intended behaviour.
4. Corrections in XTypes 1.4 Beta 1 are evidence that the OMG saw a 1.3 defect. They are not the reference, but they support a reading.
5. Severity counts consequences with real peers built from normal IDL by compilers that follow the coherent reading, not with hypothetical peers that implement a defective sentence literally. Statements about the behaviour of other vendors' products are marked as assumptions unless known.
6. No overcorrection: where Cyclone is wrong under every coherent reading (bugs, unimplemented features that the spec clearly defines, inconsistencies between Cyclone's own components, data loss the spec does not call for), the entry says so.

Triage categories (exactly one per entry):

- **Cyclone defect.** Cyclone is wrong under every coherent reading of 1.3 and should be fixed.
- **Cyclone limitation.** Cyclone does not implement something 1.3 defines coherently (an annotation, a feature, a size limit). What it does is not wrong, but it is incomplete, with interop consequences.
- **Spec defect, Cyclone coherent.** The difference comes from a 1.3 passage that is wrong, incomplete or self-contradictory. Cyclone takes the reading that agrees with the spec as a whole and its model, and needs no change; an OMG issue may be worth raising.
- **Open question.** 1.3 leaves a real choice, with more than one reading coherent with the whole spec. A decision is needed; the entry states the readings, what each costs for interop, and which one Cyclone takes.
- **Not an issue.** Neither a Cyclone problem nor a spec problem worth raising, for example because the entry is mistaken or the difference has no observable effect.

"Spec text should also be fixed" is added to the triage when Cyclone must change and the spec text should be corrected too. Where an entry has parts in different categories, the dominant part decides and the triage paragraph describes the split.

Probes ran against the binaries of a Debug build of edc118d97 (address and undefined-behaviour sanitizers), with `LSAN_OPTIONS=detect_leaks=1` and `CYCLONEDDS_URI="<General><Transport>fakeudp</Transport></General>"`. Probe files are in temporary scratch space that will not survive: **`$XT13` stands for `/private/tmp/claude-501/s/176248971125/scratchpad/xt13`** throughout. Most probes use `xmltype` (src/tools/xmltype). Its `-c` option takes five digits which, from left to right, set ignore_sequence_bounds, ignore_string_bounds, ignore_member_names, prevent_type_widening and force_type_validation, always under ALLOW_TYPE_COERCION; `-c 11001` is the setting most probes use. `-x 1` and `-x 2` select XCDR1 and XCDR2. `-q type-consistency` checks that the endpoints do not match because of type consistency; for this option rc=0 means "rejected as expected" and rc=1 means "not rejected".

### Entry format

Each entry has a heading that states the difference, a table, and a fixed set of paragraphs:

- **Triage.** The category above, with "spec text should also be fixed" where it applies.
- **Kind.** Only the direction of Cyclone's behaviour relative to the text of the cited passage: stricter than it (Cyclone rejects a pair, refuses a type or drops data where that text matches, accepts or delivers), more permissive than it, different from it (another status, value, encoding or identifier), or in agreement with one passage and not with another. Kind is not a verdict; whether the passage or Cyclone is at fault is in the Triage row.
- **Origin.** *pre-existing* means present at the base 627373950; otherwise the branch commit is named and marked deliberate or not.
- **Interop severity.** high, medium, low or none, judged by the consequences with real peers that follow the coherent reading (no match, silent data loss, misread data, or only a different status) and by how likely the situation is.
- **Verification.** The verifiers' verdicts and any corrections they made. Codes such as F#3, S#2, C#1, E#11, U#7, Q#11 (area reviews: foundations, structs, collections, enums, unions, QoS) and G1#5 to G5#6 (gap areas) identify the original review findings; codes with an `m`, such as Sm4 or G4m3, are items a verifier noticed in passing. They are kept for traceability only.
- **Spec** links to the Markdown rendering of the specification next to this repository (`../xtypes-spec-review/DDS-XTypes-1.3.md`); `p.N` is the page of the PDF. **Code** gives paths relative to the repository root, at edc118d97.
- The paragraphs **Triage** (the reasoning and the recommended action), **XTypes 1.3** (paraphrased; quotations are at most 14 words), **Cyclone**, **Example**, **Interoperability impact**, **Evidence** and **Notes** follow. Interoperability impact describes what happens against a peer that takes the other reading; the Triage paragraph says whether real peers are expected to take it.

"Rejected" in an entry means the endpoints did not match because of type consistency. Cyclone reports that as incompatible QoS with policy id 24 and never raises INCONSISTENT_TOPIC (TCE-3, a Cyclone defect). "Matched but dropped" means the endpoints match and the reader then discards samples without any status.

The term **nested-final cascade** is used in several places (defined in section 4.1): strong assignability of a writer type that is not delimited (a final type; the 7.2.4.2 list also names appendable types under XCDR1, see AGG-7) reduces to equality of minimal TypeIdentifiers. So any difference in how two implementations encode a type makes every final struct or union that holds it as a member, element or case non-assignable, and makes DISALLOW_TYPE_COERCION reject the type itself. Whether a cascade happens with a real peer depends on whether that peer encodes the type differently; for most Part II entries that requires a peer that follows a defective passage literally.

Where two reviews reported the same difference, the full entry is in the section that fits best and the other ID remains as a one-line pointer, so that IDs stay stable: AGG-4 to UNION-11, AGG-9 to VAL-15 and VAL-16, TCE-4 to REP-5, VAL-4 to REP-9, VAL-5 to REP-4, and VAL-9 to KEY-14. Pointer entries are not counted among the 111 and take the triage of their target.

## 2. Summary

The tables below group the entries by triage category. Within each table, entries are sorted by severity (high, medium, low, none) and then by ID in report order (TCE, PTW, AGG, KEY, ENUM, UNION, REP, VAL, RES, CON). A dagger (†) marks Cyclone defects and open questions whose triage adds "spec text should also be fixed". Table 2.4 has no daggers: for a spec defect the spec text is the thing to fix by definition.

### 2.1 Cyclone defects

| ID | Issue | Severity | Action |
|---|---|---|---|
| AGG-1 | idlc gives unannotated structs, unions, enums and bitmasks FINAL extensibility instead of the 1.3 default APPENDABLE (dyntypelib already uses APPENDABLE) | high | Make APPENDABLE the idlc default, keep `-x final` as opt-in override; align the `dds_dynamic_type` default |
| UNION-1 | idlc emits case labels in declaration order while the assignability helpers assume value order: wrong minimal hash, identical unions rejected, incompatible ones accepted and misread | high | Sort labels in idlc `add_union_case`; reject unsorted received labels or compare a sorted copy; regression test |
| CON-1 † | A writer bit the reader bitmask does not name drops the sample or zeroes the whole bitmask, instead of keeping the common bits | high | Store `val & named_bits` for non-key bitmask members and elements; keep the strict rules for key members and discriminators |
| TCE-2 † | TypeInformation present but TypeObjects unobtainable (Minimal-profile peer, or Cyclone built without type discovery): never matches, no status, force_type_validation not applied | medium | Stop waiting when the peer has no TypeLookup endpoints; fail with a status under force_type_validation=TRUE; decide Step 2 fallback or failure under FALSE; log stuck endpoints |
| PTW-2 | With prevent_type_widening, pairs the matcher accepts lose every sample (extra trailing optional reader members; writer-optional member absent for a non-optional reader member) | medium | Make the deserializer agree with the matcher; reconsider REQUIRE_FULL_CONSUMPTION for coerced matches; regression tests |
| AGG-5 | Creating a topic for a mutable struct with an empty base struct aborts the process | medium | Set `ops_end` past the base's RTS; never abort on trailing metadata; regression test |
| ENUM-1 | Non-final enums that give the same literal name different values are accepted | medium | Check name-to-value consistency of common literals for every extensibility; regression test |
| ENUM-2 | Enum assignability assumes value-sorted literals; the dynamic type API does not sort them and validation does not check | medium | Sort literals at type completion (preserving the declared default); reject unsorted remote sequences or compare order-independently |
| UNION-2 | Final unions must have the same member-ID-to-labels mapping; the model needs only the same value-to-member label set | medium | Compare value-to-member label sets; drop the member-count check and same-ID pairing |
| UNION-3 | A writer label that a DISCARD reader discriminator cannot represent is still checked against the reader's default member | medium | Skip such writer labels when the reader discriminator discards (settle TRIM with UNION-4 first) |
| UNION-5 | With a USE_DEFAULT reader discriminator, pairs that Table 19 constructs by defaulting or truncating are rejected | medium | Limit the rejections to final unions; verify cdrstream for appendable and mutable unions |
| UNION-11 | An appendable union case the writer omits is defaulted only in XCDR2; under XCDR1 the pair matches and every such sample is dropped | medium | Accept the omission in XCDR1 when the parameter length ends after the discriminator; refuse the pair at matching where it cannot be detected |
| REP-8 † | TypeFlagMinimalMask is not applied, so IS_NESTED and IS_AUTOID_HASH change minimal hashes, even between Cyclone builds | medium | Apply the mask in idlc and the typewrap emit path; note the hash change |
| RES-1 | SCC hash computed without the XCDR2 sequence DHEADER that 7.3.4.9.2 requires | medium | Emit the DHEADER in `ddsi_typeobj_get_scc_hash` and idlc; wire-visible change to recursive TypeIdentifiers; fix with RES-3 and RES-5 |
| RES-3 | Individual SCC member ids are sent instead of the SCCIdentifier in dependent_typeids and getTypes requests | medium | Announce and request SCCIdentifiers; keep the member id only in typeid_with_size; fix with RES-5 |
| RES-5 | A received SCCIdentifier (scc_index 0) silently drops the remote endpoint; the TypeLookup server does not answer idx-0 requests | medium | Accept idx 0 in dependent_typeids and resolve it via getTypes(SCCIdentifier); answer atomically; reject an idx-0 root with a logged reason and preferably a status |
| CON-2 | `@try_construct(USE_DEFAULT)` does not contain a failure nested inside the member or element; the whole sample is dropped | medium | Carry TryConstruct on EXT/STU/UNI ops; map a nested DISCARD through the containing member's TryConstruct |
| TCE-3 | Type-consistency failures are reported as incompatible QoS policy 24, never as INCONSISTENT_TOPIC, and checked after partition, RxO and data representation | low | Implement INCONSISTENT_TOPIC (possibly with policy 24 alongside); check types before RxO; same partition rule for the keyed/keyless pre-check |
| TCE-5 | dependent_typeid_count = -1 with a non-empty list discards the whole discovery sample | low | Accept it, with the same per-element checks as for count >= 0 |
| TCE-8 † | With ignore_member_names = TRUE, the equivalence branch of strong assignability still compares member names | low | Make that equivalence test name-insensitive when the flag is set |
| TCE-13 | OMG-assigned PID 0x0072 reused without the vendor bit for "reader favours SSM" | low | Move to a vendor-specific PID; accept legacy 0x72 only from Eclipse peers; stop sending 0x72 |
| PTW-3 † | prevent_type_widening on unions requires identical reader cases and every writer label to select a reader member; no reading supports it | low | Remove the flag from the final-union identity rule and the label/default demands; then apply the PTW-1 direction; tests |
| PTW-4 | A mutable writer `@optional` member against a non-optional reader member is not counted as widening, yet absent values are then dropped | low | Make matcher and deserializer agree, consistently with the PTW-1 decision |
| AGG-8 | Derived key members and derived/base extensibility mismatches are accepted in discovered types | low | Reject them in ddsi TypeObject validation and dyntypelib, as idlc does |
| AGG-10 † | Map bounds are never checked, even with ignore_sequence_bounds = FALSE | low | Apply the ignore_sequence_bounds check (and DISALLOW treatment) to map bounds |
| AGG-12 | TypeIdentifiers with discriminator TK_STRING8/TK_STRING16 are accepted as unbounded strings | low | Treat only primitive kinds as discriminator-only identifiers; reject the others |
| AGG-13 | With AllowInvalidTryConstruct, try-construct bits 00 are normalised in plain collection headers but not in map key flags | low | Normalise map key_flags the same way |
| KEY-5 | Struct pairs with different numbers of key members are rejected even when every key member exists on both sides | low | Remove the key-count test; correct the comment |
| KEY-7 † | Outside the topic key, nested key rules still apply in collection elements, union cases and appendable/final members, although those keys identify no instance | low | Compare every struct pair outside the topic key in the KeyErased view; drop the non-topic key rules and the count check |
| KEY-11 † | Outside the topic key, a key-discriminator union follows the KeyHolder letter; empty final unions also fail with NO_OVERLAP | low | Drop KeyHolder and the per-value arm check outside the topic key (KEY-7); limit the common-label test to non-final unions (UNION-8) |
| KEY-12 | KeyErased does not erase key flags inherited from a base type | low | Expand the base chain before clearing IS_KEY |
| KEY-13 | KeyHolder of a keyless derived struct marks only its own members as key | low | Remove KeyHolder outside the topic key (KEY-7), or expand the base chain first |
| UNION-4 | A TRIM reader discriminator is treated as DISCARD when matching and as USE_DEFAULT at run time: data misread or dropped | low | Reject TRIM on discriminators (and enum/bitmask members) in validation and the dynamic type API; at minimum make matcher and cdrstream agree |
| UNION-6 | Explicit labels on the default member count as real labels, although the model calls them irrelevant | low | In the UNION-2 rework, compare by value-to-member mapping and ignore such labels |
| UNION-8 | The common-label rule is applied to final unions, so final unions with only a default member are rejected | low | Apply the NO_OVERLAP test only to non-final unions; re-check KEY-11 |
| REP-6 † | Key members do not get IS_MUST_UNDERSTAND, contrary to 7.2.2.4.4.4.8 (deliberate, for interop with a peer that rejects M on XCDR1 keys) | low | Keep while the interop constraint holds and document it; later set M in TypeObjects, decoupled from the XCDR1 wire flag |
| REP-10 † | Aliases make enclosing types non-equivalent; Cyclone unaliases only one level deep in strong assignability | low | Make Minimal equivalence and strong assignability alias-transparent at every depth; keep emitted identifiers |
| REP-13 | @data_representation on nested types does not restrict the topic type | low | Intersect the masks over all reachable types in idlc; error if nothing supported remains |
| REP-14 | A @data_representation mask without XCDR1 or XCDR2 (for example XML only) is silently dropped | low | Report an error, or warn and mark the type unusable for topics |
| REP-15 | `@hashid("")` hashes the empty string instead of the member name | low | Treat an empty parameter like a missing one; test |
| REP-16 | Sequential member IDs wrap past 0x0FFFFFFF | low | Report an error instead of wrapping; no change for the 0x0FFFC000 range |
| VAL-2 † | Labels of unsigned and char discriminators must be non-negative int32 values, so uint32 labels of 2^31 and above make the type invalid and idlc refuses legal IDL | low | Read int32 labels as bit patterns of the discriminator width; normalise before duplicate checks; idlc emits the bit pattern |
| VAL-6 | Recursive types whose cycle passes only through a map are rejected even with AllowRecursiveTypes=true | low | Count TK_MAP as indirection like TK_SEQUENCE; keep rejecting by-value cycles through union cases |
| VAL-7 | Several extensibility flags at once are accepted, then abort debug builds in assignability | low | Require exactly one of F/A/M (structs, unions), at most one of F/A (enums, bitmasks) |
| VAL-11 | Bitmasks with no bitflags are invalid | low | Accept an empty flag_seq after checking typebuilder and serializer |
| VAL-15 | Member IDs above 0x0FFFFFFF are accepted | low | Reject them in validation |
| VAL-16 | Name, inheritance and union-member-name rules are not validated | low | Reject such types in validation; keep accepting key members without M |
| VAL-17 | An enumeration with several IS_DEFAULT literals is accepted | low | Reject more than one |
| RES-6 | AllowMismatchingTypeId does not apply to the SCC hash check | low | Honour the option for SCC hashes; keep the strong-connectivity check |
| RES-9 | Cyclone's TypeLookup server drops getTypeDependencies requests without replying | low | Implement the server side, or at least reply with remoteEx |
| RES-11 | IgnoreTypeInformation accepts vendor id 1.1, as its documentation shows, but never applies it | low | Test `1 <= id[1] <= 32`; fix the documentation; add a test |
| CON-3 † | idlc copies a member's `@try_construct` into array element flags (not into sequence element flags) | low | A member annotation sets only member flags; add an element-level form; fix with CON-4 |
| CON-4 | The typebuilder ignores array element_flags and applies the member's TryConstruct to each element | low | Use the element flags for elements and the member's for the array; allow setting them in the dynamic type API |

### 2.2 Cyclone limitations

| ID | Limitation | Severity | Action |
|---|---|---|---|
| AGG-2 | An omitted non-optional member gets the implicit default, never its explicit `@default` | medium | Carry explicit defaults into the C descriptor and use them wherever defaults are constructed |
| AGG-3 | `@non_serialized` is ignored: the member is serialized, appears in the TypeObject and takes part in assignability | medium | Implement it in idlc (omit from ops, key and TypeObject; reject on keys) and in dyntypelib |
| RES-8 | Dependencies are discovered only through MINIMAL objects: complete_to_minimal ignored, ids inside COMPLETE replies never requested, getTypeDependencies never sent | medium | Extend the TypeLookup client accordingly; keep reply pairs regardless of order |
| TCE-12 | XTypes 1.1 TypeObjectV1 and TypeIdV1 are ignored; 1.1-only peers are matched on type name alone | low | Document; implement only if a real need appears (after TCE-13) |
| VAL-12 | Unions with no case members are invalid | low | Optionally accept them |
| RES-12 | scc_length is limited to 100, but validation depth limits recursive rings to about 49 types | low | Make the limits consistent and documented; make type teardown non-recursive |

### 2.3 Open questions

| ID | Question | Cyclone's choice | Severity |
|---|---|---|---|
| PTW-1 † | Which side is "wider" for prevent_type_widening on structs: the reader (the 7.6.3.4.1 rationale) or the writer (the bullet with the Step 1 convention, and 1.4 Beta 1) | Reader-wider: rejects a reader with extra non-optional members, accepts a wider writer. Converging on 1.4 Beta 1 is the interop-safer choice and requires re-deriving PTW-2 to PTW-4 | medium |
| KEY-14 | An optional member of a keyless struct used as a key: is the type ill-formed, or is the optional member part of the key (1.4 Beta 1, needs presence in key serialization and key hash)? | Ill-formed wherever it occurs, as in idlc | low |
| KEY-15 | A map reached implicitly in a key (member of a keyless key struct, union arm): is the type invalid, or is the map left out of the key (1.4 Beta 1, needs key extraction support)? | Invalid; directly designated map keys are rejected under every reading | low |
| VAL-10 † | What range of values an enum with a given bit_bound may have: n signed bits, the holder size, or an n-bit pattern | n signed bits (strictest); relaxing remote validation to holder fit costs nothing for interpretability | low |
| RES-7 | How to verify a received TypeObject against its id: re-serialize and hash, or hash the received bytes (tolerates 1.4 TypeObjects with appended members) | Re-serialize; on mismatch the type stays unresolved without a status. Keep the endpoints unmatched but log or report failures; follow DDSXTY15-12 | low |

### 2.4 Spec defects where Cyclone is coherent

| ID | Defect in 1.3 | OMG issue worth raising? | Severity |
|---|---|---|---|
| REP-3 | The member ID of the union discriminator is not stated; the model gives it ID 0 and cases from 1 | Only to confirm the 1.4 Beta 1 text as a 1.3 erratum | medium |
| TCE-1 | Step 1 does not name the relation for DISALLOW_TYPE_COERCION, and a forced-flags sentence suggests assignability; the model implies Minimal equivalence | Optional; answered in 1.4 Beta 7.2.5.4.2 | low |
| TCE-6 | Table 19 leaves keyed/keyless pairs undecided, and Step 2 treats an equal type name as sufficient | Optional: state that keyed and keyless types are never assignable | low |
| TCE-10 | The 7.6.3.4.1 policy defaults (bounds ignored) contradict the member defaults of the policy's own IDL | Optional; 1.4 Beta changes the policy default to FALSE | low |
| AGG-6 | The TypeObject cannot mark a member non-serialized | Yes: leave such members out of TypeObjects (and say whether they use up autoid IDs), or define a flag | low |
| AGG-7 | The 7.2.4.2 list does not count XCDR1 optional members, which a parameter header bounds, as delimited | Yes, together with TCE-8 | low |
| AGG-11 | No assignability or delimitedness rule for bitsets; Figure 16 and 7.2.2.4.4.1 disagree on whether a bitset is aggregated | Yes | low |
| KEY-1 | 7.6.3.4.1 says bounds are ignored without exempting key members, which breaks the instance mapping | Optional: the bound flags do not apply to key members | low |
| KEY-2 | Table 19 key rules cover only direct key members, though 7.2.2.4.4.4.8 puts nested elements and arms in the key | Yes: apply the key rules recursively to everything in the key | low |
| KEY-3 | No enumerated-key literal rule for key discriminators or discriminators of key unions | Yes | low |
| KEY-4 | Table 19 requires a key member to exist on the other side, not to be a key there | Yes: key designations must agree, recursively | low |
| KEY-6 | KeyErased applies only in the general member bullet, not in collection elements, union cases or appendable/final members | Yes, together with KEY-7 | low |
| KEY-8 | The enumerated-key rule misses integer-to-bitmask key conversions | Yes, in the Table 19 key-rules issue | low |
| KEY-9 | Unclear whether the enumerated-key rule covers bitmask flags, and on what basis | Minor clarification with KEY-8: flag positions | low |
| KEY-10 | KeyHolder of a key-discriminator union and the per-value union key bullet contradict each other | Yes | low |
| ENUM-3 | `@ignore_literal_names` has no TypeObject carrier, and Table 18's construction column contradicts it | Yes; 1.4 Beta 1 moves it to a QoS option | low |
| ENUM-4 | The Table 18 enum row omits the serialized-width condition that Table 32 implies | 1.3 erratum only; 1.4 Beta 1 adds the rule | low |
| ENUM-5 | A 7.3.1.2.1.11 sentence requires matching default literals that Table 18 does not; MemberFlagMinimalMask comment and value disagree | Yes (1.4 Beta 1 removes the sentence) | low |
| ENUM-6 | 1.3 does not require D on the implicit default literal, so a TypeObject may not identify the default | Yes | low |
| UNION-7 | Unclear whether a reader label the writer's discriminator cannot represent "selects" the writer's default | Clarification, with UNION-9 | low |
| UNION-9 | Example 5 is inconsistent, and Table 19 does not say which member a writer label reaches after USE_DEFAULT substitution | Yes | low |
| UNION-10 | Table 21 forbids `@try_construct` on the discriminator, while 7.2.2.7, 7.3.1.2.1.12, Table 19 and Example 5 use it | Yes, unless 1.4 Beta 1's separate row covers it | low |
| REP-1 | Annex B comment marks EnumTypeFlag/BitmaskTypeFlag "unused", suggesting flags 0, which cannot carry the extensibility Table 18 compares | Yes (DDSXTY14-24) | low |
| REP-2 | Annex B calls EnumTypeFlag/BitmaskTypeFlag unused, yet Table 18 compares enum extensibility and the flags are the only place to carry it; 7.3.1.2.1.8 names only aggregated types | Yes, with REP-1 (DDSXTY14-24); the idlc default is AGG-1 | low |
| REP-4 | 1.3 does not say a mutable-union case may not use ID 0 | Yes, with REP-3 | low |
| REP-5 | Annex B orders Minimal members by member_id, contradicting 7.3.4.5 (member_index); 7.3.4.4 on mutable member order | Yes (the struct comment is fixed in 1.4) | low |
| REP-7 | The Annex B UnionDiscriminatorFlag list omits M, which 7.2.2.4.4.4.6 requires | Yes, in a MemberFlag applicability issue with REP-6 | low |
| REP-9 | MemberFlagMinimalMask value 0x003f contradicts its comment (should be 0x007b) | Yes | low |
| REP-11 | Table 29 defines SMALL/LARGE only for 8-bit strings | Yes: SMALL whenever bounds fit an octet | low |
| REP-12 | 1.3 does not say whether D marks an implicit default literal | Editorial (1.4 settles it) | low |
| VAL-8 | No rule that undefined or unused flag bits are zero; per-kind flag lists wrong for enums, bitmasks and the discriminator | Yes, with REP-1, REP-2, REP-7 | low |
| VAL-13 | Name-hash collisions in Minimal TypeObjects are not addressed | Yes | low |
| RES-2 | Which vertices form an SCC: Figure 22 suggests plain collections, 7.3.4.1 makes them plain types | Yes | low |
| RES-4 | typeid_with_size must be the topic type's id, yet member ids of SCCs are banned from TypeInformation | Yes: root carries the member id, dependencies the SCCIdentifier | low |
| RES-14 | Assignability of recursive types is not defined | Yes: coinductive definition | low |
| CON-5 | TRIM on types other than strings, sequences and maps is unspecified; Table 19 writes "DEFAULT" for USE_DEFAULT | Optional | low |
| TCE-7 | The 7.6.3.4.1 bullet on ignore_member_names is inverted and self-contradictory | No new issue; fixed in 1.4 Beta 7.2.5.4.6 | none |
| KEY-16 | 7.2.2.4.4.4.8 does not list strings among allowed key types | Editorial | none |
| REP-17 | The 7.3.1.2.1.15 example uses an undefined literal XCDR | Editorial | none |
| CON-6 | 7.2.2.7 and 7.3.1.2.1.12 allow TryConstruct on map keys, while Table 17 fails the whole map | Optional | none |

### 2.5 Not an issue

| ID | Why | Severity |
|---|---|---|
| TCE-9 | ignore_member_names does not cover enum literal names; @ignore_literal_names does (see ENUM-3) | none |
| TCE-11 | Treating a TCE-less reader from an older Cyclone as ALLOW reproduces its real policy | none |
| VAL-1 | Try-construct bits 00 are defined as invalid; only non-conforming peers (for example Cyclone 0.9) send them, and AllowInvalidTryConstruct covers them | none |
| VAL-3 | A default member that no value can select contradicts 7.2.2.4.4.3; conforming compilers do not produce it | none |
| VAL-14 | No sample of an array with more than 2^32 elements can be transmitted | none |
| RES-10 | IgnoreTypeInformation is an opt-in workaround whose asymmetry is documented | none |
| RES-13 | AllowRecursiveTypes=false is a non-default hardening option with a documented cost | none |

Pointer entries, triaged with their target: TCE-4 (REP-5), AGG-4 (UNION-11), AGG-9 (VAL-15, VAL-16), VAL-4 (REP-9), VAL-5 (REP-4), VAL-9 (KEY-14).

### 2.6 What to fix first

Cyclone defects and limitations rated high or medium, in order of severity:

1. **AGG-1.** Unannotated IDL, the most common case, gives final types in Cyclone and appendable types from a compiler that follows 1.3, so the same IDL does not match itself across vendors; the fix is a compatibility break for existing Cyclone deployments, which `-x final` covers.
2. **UNION-1.** Labels listed out of value order in ordinary IDL give a hash no other compiler produces, reject identical unions and accept incompatible ones that are then misread, even between Cyclone applications.
3. **CON-1.** Adding a flag to a bitmask is standard evolution, yet a matched Cyclone reader drops or zeroes every sample in which the writer sets the new flag, Cyclone-to-Cyclone included.
4. **RES-1.** Cyclone's SCC hashes cannot equal those of a peer that follows 7.3.4.9.2, so recursive types never resolve against it; changes every recursive TypeIdentifier.
5. **RES-5.** A peer that names an SCC as 1.3 requires makes the endpoint disappear silently, and Cyclone does not serve such requests.
6. **TCE-2.** A conforming Minimal-profile peer, or Cyclone built without type discovery, leaves evolved types unmatched forever with no status.
7. **PTW-2.** With prevent_type_widening, a routine evolution step (a trailing `@optional` member) makes a matched reader drop all data.
8. **AGG-5.** A legal type, local or discovered, aborts the process.
9. **ENUM-1.** A literal whose value changed is not detected at discovery; samples are dropped later instead.
10. **ENUM-2.** Enums built with the dynamic type API or XML get hashes that differ from idlc's and wrong match decisions.
11. **UNION-2.** Final unions written from the same IDL by a compiler that numbers cases differently (REP-3, including Cyclone 11.0.x) never match.
12. **UNION-3.** Blocks the intended evolution of an enum discriminator under DISCARD, and contradicts Cyclone's own mirror rule (UNION-7).
13. **UNION-5.** Rejects the USE_DEFAULT discriminator evolution that the Table 19 construction column defines and Example 5 illustrates, although Cyclone's runtime can construct the appendable and mutable cases.
14. **UNION-11.** Under XCDR1 a matched pair drops every sample with an omitted appendable case, Cyclone-to-Cyclone included.
15. **REP-8.** `@nested` or `@autoid(HASH)` alone changes minimal hashes, so final containers and DISALLOW fail even between Cyclone applications built with different idlc options.
16. **RES-3.** Cyclone announces and requests SCC member ids where peers expect SCCIdentifiers; fix together with RES-1 and RES-5.
17. **CON-2.** `@try_construct(USE_DEFAULT)` on a struct, union or collection member does not contain a nested failure, so the whole sample is lost although the TypeObject advertises USE_DEFAULT.
18. **AGG-2** (limitation). Explicit `@default` values are silently replaced by zero whenever the writer type is narrower.
19. **AGG-3** (limitation). A `@non_serialized` member is serialized, so final and appendable types fail to match a peer that implements the annotation.
20. **RES-8** (limitation). Against a peer that lists dependencies partially and serves only COMPLETE objects, topic types with dependencies never resolve.

Two low-severity defects come next: KEY-7 (nested key rules outside the topic key, which also settles KEY-5, KEY-11, KEY-12 and KEY-13) and UNION-4 (TRIM discriminator misread). Groups worth fixing together: RES-1, RES-3 and RES-5 (one wire-visible change for recursive types); PTW-1 to PTW-4 (decide the direction first); UNION-2 with UNION-6 and UNION-8; and the pairs that match and then lose samples without a status: PTW-2, CON-1, CON-2, UNION-4 and UNION-11.

### 2.7 Candidate OMG issues

From the spec-defect entries, the open questions, and the Cyclone defects whose triage adds "spec text should also be fixed". Items marked (1.4) are already addressed in 1.4 Beta 1 and need at most a 1.3 erratum.

Type consistency enforcement:
- DISALLOW_TYPE_COERCION means Minimal equivalence; drop the forced-flags sentence: TCE-1 (1.4).
- ignore_member_names bullet inverted: TCE-7 (1.4). Policy defaults against IDL member defaults: TCE-10 (1.4).
- What Step 1 and Step 2 do when TypeInformation is present but TypeObjects cannot be obtained (Minimal profile): TCE-2.
- Define the equivalence branch of strong assignability modulo the active TCE relaxations or by serialized layout, and count XCDR1 optional members as delimited: TCE-8, AGG-7.
- ignore_sequence_bounds covers maps: AGG-10 (1.4). The bound flags do not apply to key members: KEY-1.
- prevent_type_widening: comment on 1.4 Beta 1 that the optional-member exemption lost its rationale under the writer-wider direction, and that union members need a rule: PTW-1, PTW-3.

Keys and instance identity:
- Keyed and keyless types are never assignable: TCE-6. Key designations must agree, recursively: KEY-4.
- Table 19 key rules apply recursively to everything 7.2.2.4.4.4.8 puts in the key, cover key discriminators and every key-value domain conversion (including integer to bitmask, by flag position): KEY-2, KEY-3, KEY-8, KEY-9.
- KeyErased applies wherever a nested type is compared outside the topic key: KEY-6, KEY-7.
- The per-value union key bullet applies only to unions with a non-key discriminator; KeyHolder of a key-discriminator union compares only discriminators: KEY-10, KEY-11.
- Optional members and maps reached through an implicit key: KEY-14, KEY-15 (1.4 chooses inclusion and exclusion respectively); remove "or map" from Table 19.
- Add string and wstring to the allowed key types: KEY-16.
- Bitmask masking must not apply to key members or discriminators; define "identified in both" for a UINT_n writer: CON-1.

Enumerated types:
- EnumTypeFlag/BitmaskTypeFlag carry F or A; 7.3.1.2.1.8 covers enums and bitmasks; unused or undefined bits shall be zero: REP-1, REP-2, VAL-8 (DDSXTY14-24).
- `@ignore_literal_names` has no TypeObject carrier: ENUM-3 (1.4 replaces it with a QoS option). Width condition for enums: ENUM-4 (1.4).
- Default literal: remove the 7.3.1.2.1.11 sentence, require D on the effective default: ENUM-5, ENUM-6, REP-12.
- Value range of an enum with bit_bound: VAL-10. Name-hash collisions in Minimal TypeObjects: VAL-13.

TypeObject representation:
- MemberFlag applicability: M on the discriminator, and whether K implies M in the TypeObject: REP-7, REP-6.
- Make TypeFlagMinimalMask normative; correct MemberFlagMinimalMask to 0x007b: REP-8, REP-9.
- Minimal member order by member_index (fix the union comment, settle the mutable-order claim): REP-5.
- Minimal equivalence modulo aliases: REP-10. SMALL mandatory for small bounds: REP-11.
- Non-serialized members in TypeObjects: AGG-6. Bitsets: aggregated or not, assignability and delimitedness: AGG-11.
- Editorial: XCDR literal in the @data_representation example: REP-17.

Unions:
- The discriminator has ID 0 and no case may use ID 0: REP-3, REP-4 (1.4).
- Example 5 typo; which member a writer label selects after USE_DEFAULT substitution; "selects" applies only to values representable in the other discriminator type: UNION-9, UNION-7, UNION-3.
- `@try_construct` on the discriminator in Table 21: UNION-10.
- Encoding of labels outside the int32 range: VAL-2 (1.4 adds TK_UNION64).

Object construction:
- IDL syntax for array-element `@try_construct`; collection elements in Table 21: CON-3.
- TRIM on types with nothing to trim means USE_DEFAULT; "DEFAULT" in Table 19 should read USE_DEFAULT: CON-5.
- TryConstruct on map keys: CON-6.

Type resolution and recursive types:
- SCC vertices exclude plain collections; a single self-referencing type is an SCC of length 1: RES-2.
- typeid_with_size carries the topic type's member id, dependent_typeids carry SCCIdentifiers: RES-4.
- Assignability of recursive types is coinductive: RES-14.
- Hash verification of TypeObjects with appended members: RES-7 (DDSXTY15-12).

### 2.8 Borderline classifications

A final consistency pass questioned the following classifications. They are left as triaged, with the other reading stated here so that the decision is yours.

- **PTW-1** (open question) could be a Cyclone defect. The 7.6.3.4.1 bullet is the only normative sentence, and it says a wider (writer) type is not assignable to a narrower (reader) type; 1.4 Beta 1 7.2.5.4.3 confirms that direction. Against this: the optional-member note defines widening in a way that only makes sense on the reader side, so the passage contradicts itself.
- **TCE-10** (spec defect, Cyclone coherent) could be an open question. The Annex D IDL of the policy has no @default, so missing appendable members are FALSE, and 1.4 Beta resolves the conflict towards FALSE, the opposite of the TRUE defaults Cyclone applies to a short parameter.
- **AGG-10** (Cyclone defect) could be an open question. 7.6.3.4.1 names only sequences and Table 17 has no bound condition for maps; under that reading map bounds are left to construction and try_construct.
- **KEY-13** (Cyclone defect): the faulty KeyHolder branch is reached only outside the topic key, where under KEY-7 KeyHolder should not apply at all. The observable outcome is accidentally right, and the fix belongs to KEY-7.
- **REP-6** (Cyclone defect) could be an open question. 7.2.2.4.4.4.8 says key members always have must_understand, but not that IS_MUST_UNDERSTAND must be written into the member flags; "K implies M" is coherent (VAL-16 takes that view), and according to commit 441678ad7 most implementations omit the flag.
- **VAL-11** (Cyclone defect) and **VAL-12** (Cyclone limitation) have the same pattern: a figure allows zero elements, IDL cannot produce the type, and Cyclone's validation actively refuses it. One of the two should change so that they match.
- **CON-3** (Cyclone defect): 7.3.1.2.1.12 applies @try_construct to an "element of a collection type and/or member", which makes copying a member annotation into the array element flags arguable. The parts that are wrong under every reading are Cyclone's internal inconsistencies (CON-4).
## 3. Part I: Assignability rules

### 3.1 Type consistency enforcement: policy semantics and matching integration

This section covers how Cyclone applies the TypeConsistencyEnforcementQosPolicy (7.6.3.4.1) and the two-step consistency rules (7.6.3.4.2) when matching endpoints: what DISALLOW_TYPE_COERCION compares, how ignore_member_names and force_type_validation are interpreted, what happens when type information is missing, unobtainable or partially encoded, how remote TCE values are defaulted, and how failures are reported. The ALLOW path (structural assignability) follows the 1.3 flag semantics. Several passages around 7.6.3.4.1 conflict with the rest of the spec: the forced-flags sentence for DISALLOW, the inverted ignore_member_names bullet, and policy defaults that disagree with the member defaults of the policy's own IDL. Table 19 also leaves keyed/keyless pairs undecided. In each case Cyclone takes the reading that agrees with the spec as a whole (DISALLOW as Minimal equivalence, TRUE ignores names, keyed and keyless types never match, a kind-only TCE parameter evaluated with the policy defaults its sender applies). 1.4 Beta corrects the DISALLOW and ignore_member_names passages in the direction Cyclone takes (TCE-1, TCE-7), and resolves the defaults conflict with FALSE policy defaults (TCE-10); it leaves the Table 19 key rule unchanged (TCE-6). After triage, the Cyclone defects are: endpoints whose TypeObjects cannot be obtained, for example from a conforming Minimal-profile peer, wait forever with no status and without applying force_type_validation (TCE-2); type-consistency failures are reported as incompatible QoS policy 24, never as INCONSISTENT_TOPIC, and checked after RxO (TCE-3); a dependent_typeid_count of -1 with a non-empty list makes the endpoint invisible (TCE-5); ignore_member_names does not reach the equivalence branch of strong assignability (TCE-8); and PID 0x0072 is used for a vendor-private flag (TCE-13). Not interpreting XTypes 1.1 TypeObjectV1 is a missing optional legacy feature (TCE-12).

#### TCE-1. DISALLOW_TYPE_COERCION is implemented as equality of the two minimal top-level TypeIdentifiers (Minimal equivalence); Step 1 does not name the relation, but 1.3 as a whole points to it
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | matches Step 1 read with 7.3.4.7 (Minimal equivalence); stricter than the 7.6.3.4.1 forced-flags sentence read as an assignability check (no assignability check, widened bounds rejected); looser than COMPLETE-equivalence or type-name readings of Step 1 (type names ignored) |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (Q#4, F#8); the spec verifier added the pre-XTypes "same type name" reading, which is included below; verifier notes Fm6 (reading (d)) and G1m4 merged |
| Spec | 7.6.3.4.1 ([p.244](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-244), [p.245](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-245)); 7.6.3.4.2 Step 1 ([p.246](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-246)); 7.3.4.7 ([p.129](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-129), [p.130](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-130)) |
| Code | src/core/ddsi/src/ddsi_qosmatch.c:253-260 (ddsi_qos_match_mask_p, DISALLOW branch); src/core/ddsi/src/ddsi_plist.c:516-525 (ddsi_apply_type_consistency_kind) |

**Triage:** Read as a whole, 1.3 settles the relation. 7.3.4.7 (p.129-130) makes Minimal equivalence the relation for writer/reader assignability and the data exchanged, leaving Complete equivalence to code generation and display, and strong assignability (7.2.4.3, 7.2.4.4.1, p.76) also uses MINIMAL. Readings (b) and (c) conflict with that model: type names are not part of the data, and 7.6.4.1 lets several Topic objects with different types share a topic name. Reading (d) depends on the forced-flags sentence in 7.6.3.4.1 (p.245), which has no effect once Step 1 (p.246) requires equivalence, because equivalent types are assignable under any flag setting; 1.4 Beta 7.2.5.4.2 says outright that DISALLOW means MINIMAL equivalence and drops that sentence. Cyclone takes reading (a); one small Cyclone inconsistency remains, in that try-construct bits are normalised in plain collection headers but not in hashed member flags, while differences in how implementations build minimal TypeObjects belong to REP-5 and the other Part II entries. Action: no change to Cyclone's DISALLOW semantics. Optionally raise an OMG issue (already answered in 1.4 Beta 7.2.5.4.2) to remove the forced-flags sentence and name MINIMAL in Step 1. Separately, decide whether try-construct flags should count in equivalence, and treat them the same way in plain and hashed identifiers.

**XTypes 1.3:** 7.6.3.4.1 says that under DISALLOW the writer and reader "must support the same data type", the degree of enforcement of pre-XTypes DDS. Step 1 says the reader's type "must be equivalent" to the writer's, but 7.3.4.7 defines two equivalences (MINIMAL and COMPLETE) and Step 1 picks neither. 7.6.3.4.1 also says that without coercion the flags behave as prevent_type_widening=TRUE and the other ignore_* flags FALSE, which only has an effect if assignability is evaluated. Taken in isolation, these passages admit four readings: (a) MINIMAL equivalence; (b) COMPLETE equivalence; (c) MINIMAL equivalence plus equal type names (pre-XTypes DDS identified types by name); (d) assignability with the forced flag set. Only (a) fits the spec as a whole (see Triage).

**Cyclone:** when both sides carry TypeInformation and the reader is DISALLOW, the two minimal top-level TypeIdentifiers are compared (ddsi_typeid_compare_assignability_check, a hash comparison that only normalises the try-construct bits in plain collection headers). No TypeObject is resolved, type names are not compared, and the flags forced by ddsi_apply_type_consistency_kind are never used on this path. This is reading (a).

**Example:**
- writer `final struct M::TA {long a; long b;}`, reader `final struct M::TB {long a; long b;}`, DISALLOW. Readings (a) and (d): match (Cyclone matches). Readings (b) and (c): no match.
- writer `final struct T {string<4> a;}`, reader `final struct T {string<8> a;}`, DISALLOW. Readings (a), (b) and (c): no match (Cyclone rejects, policy 24). Reading (d): match. The same pair matches in Cyclone under ALLOW with the strict flag set.

**Interoperability impact:** peers that take the coherent (MINIMAL) reading reach the same decisions as Cyclone. Only a peer that read Step 1 or the forced-flags sentence in isolation would differ: with COMPLETE equivalence or a type-name comparison it would reject renamed but structurally identical types that Cyclone accepts, and with assignability under the forced flags it would accept widened string or sequence bounds that Cyclone rejects. Because both sides evaluate the reader's policy, such a peer and Cyclone could then reach different decisions. Under reading (a) every difference in how implementations build minimal TypeObjects (Part II, for example REP-5 and the nested-final cascade) also becomes a DISALLOW rejection; those differences are tracked in their own entries.

**Evidence:** $XT13/qos-verify/p.c (output in $XT13/synth/probe/p.out): 5a DISALLOW M::TA vs M::TB matched; 5c DISALLOW string<4> to string<8> rejected with policy 24; 5d the same pair under ALLOW with ignore bounds FALSE and prevent_type_widening TRUE matched; 5e DISALLOW appendable writer {a,b}, reader {a} rejected. None of the DISALLOW rejections produced an "assignability check failed" trace line, so only the hash comparison ran. $XT13/tce/dis.c gives the same results. $XT13/verify-foundations/dis_probe.c: idlc types A::S{long x} and B::T{long x} match under DISALLOW.

**Notes:** an editorial OMG issue could name MINIMAL in Step 1 and remove the forced-flag sentence in 7.6.3.4.1; 1.4 Beta 7.2.5.4.2 already does both.

#### TCE-2. TypeInformation present but the TypeObject cannot be obtained: Cyclone never matches, raises no status, and has no type-name fallback, even with force_type_validation=FALSE
| | |
|---|---|
| Triage | Cyclone defect; spec text should also be fixed |
| Kind | does neither outcome that force_type_validation (7.6.3.4.1, 7.6.3.4.2 Step 2) provides for (Cyclone: waits for TypeLookup indefinitely, no status, no Step 2 fallback) |
| Origin | pre-existing |
| Interop severity | medium |
| Verification | spec and reproduction verifiers confirmed (Q#6; verifier note G4m1 merged); code reading only, because a peer that ignores TypeLookup cannot be simulated in-process |
| Spec | 7.6.3.4.2 Steps 1 and 2 ([p.246](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-246)); 7.6.3.4.1 force_type_validation ([p.246](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-246)); 7.6.3.2.1 ([p.236](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-236)) |
| Code | src/core/ddsi/src/ddsi_qosmatch.c:73-106 (is_endpoint_type_resolved), 261-266; src/core/ddsi/src/ddsi_endpoint_match.c:141-165 (writer_qos_mismatch, reader_qos_mismatch), 196-225 (topickind_qos_match_p_lock, TypeLookup request) |

**Triage:** The Minimal Network Interoperability profile (2.2.1, p.20) requires all of 7.6.3, including TypeInformation, but excludes the TypeLookup service (7.6.3.3); only the Basic profile adds it as a precondition for matching, so a conforming peer can announce TypeInformation and never serve a TypeObject. 1.3 covers the outcome through force_type_validation (p.246): with TRUE, Step 2 fails and INCONSISTENT_TOPIC is raised on both sides; with FALSE, matching may occur without complete type information, and falling back to type names and rejecting with a status are both coherent (1.4 Beta 7.2.5.4.1 says "may" and "permitted", so that sub-choice stays open). Cyclone does neither: is_endpoint_type_resolved fails and matching returns false without a reason, so no status is raised; force_type_validation is consulted only when an identifier is missing altogether (lines 227-239); and ddsi_tl_request_type (ddsi_typelookup.c:335ff) never checks whether the remote participant advertises the TypeLookup endpoints (Table 62). Cyclone is also inconsistent with itself: a supported build with ENABLE_TYPELIB=ON and ENABLE_TYPE_DISCOVERY=OFF still sends TypeInformation (ddsi_entity.c:185-194) but can neither request nor serve TypeObjects, so it is a Minimal-profile peer that never matches full Cyclone, or itself, on evolved types. Identical types still match because the identifiers resolve to the same local entry, hence medium rather than high; whether other vendors ship Minimal-profile builds is an assumption. Action: fix Cyclone so that, when the remote participant does not advertise the TypeLookup builtin endpoints (and in builds without type discovery), it stops waiting and decides: under force_type_validation=TRUE, fail with a type-consistency status; under FALSE, either fall back to Step 2 (type names) or fail with a status (an open choice; record it); in every case, log or trace endpoints still stuck on unresolved types. Raise an OMG issue asking how Steps 1 and 2 apply when TypeInformation is present but TypeObjects cannot be obtained (a Minimal-profile peer).

**XTypes 1.3:** Step 1 applies when both sides "specify a TypeObject"; Step 2 (exact type-name comparison) applies when either side does not provide one. With force_type_validation FALSE, matching "can occur without complete type information". 7.6.3.2.1 says a participant can use TypeLookup to obtain unknown TypeObjects. 1.3 does not describe explicitly the case where TypeInformation is announced but the TypeObject cannot be obtained, but force_type_validation decides its outcome, and the Minimal Network Interoperability profile (2.2.1, p.20), which requires TypeInformation but not TypeLookup, makes it a conforming situation.

**Cyclone:** under ALLOW, if neither the minimal nor the complete type (including dependencies) of either side is resolved, ddsi_qos_match_mask_p returns false with the reason left at DDS_INVALID_QOS_POLICY_ID, which the mismatch handlers ignore, so no status is raised. A TypeLookup request is issued for the proxy endpoint's minimal TypeIdentifier only; because of the `||` short-circuit only one side is flagged per attempt. Matching is retried only when resolution succeeds. force_type_validation is consulted only when a type identifier is absent altogether (lines 227-239), so its value makes no difference here, and there is no fallback to Step 2. Under DISALLOW no resolution is needed (TCE-1), so this only affects ALLOW readers.

**Example:** a remote writer of type T announces TypeInformation but its TypeLookup service never replies (or does not exist). A Cyclone reader of type T with ALLOW and force_type_validation=FALSE. Reading Step 2 and force_type_validation=FALSE together: match by type name. Cyclone: unmatched forever, no status on either side.

**Interoperability impact:** peers that announce TypeInformation but do not implement or do not answer TypeLookup (or answer only for COMPLETE identifiers) never match a Cyclone ALLOW reader or writer on types that are not identical, and the application gets no diagnostic. This includes conforming Minimal-profile peers and Cyclone's own builds with ENABLE_TYPE_DISCOVERY=OFF. A peer that falls back to type names decides "match", so the two sides disagree.

**Evidence:** code reading, confirmed independently by both verifiers.

**Notes:** the TypeLookup mechanics are in Part III; RES-7 and RES-8 are two Cyclone-internal causes of this situation, and a Minimal-profile peer is a conforming one.

#### TCE-3. Type-consistency failures are reported as incompatible QoS (policy 24); INCONSISTENT_TOPIC is never raised, and the type check runs after partition, RxO and data-representation checks
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | different status and evaluation order from 7.6.3.4.2 (incompatible QoS policy 24 instead of INCONSISTENT_TOPIC; type check after partition, RxO and data representation) |
| Origin | pre-existing |
| Interop severity | low (match decisions are unchanged; the observable status differs for every inconsistent pair) |
| Verification | spec and reproduction verifiers confirmed (Q#0; verifier note Qm3 merged as point (e)); the partition part is softer, see below; the verifier note (Qm2) that the data-representation failure reports policy 23 was corrected: Cyclone reports 25 |
| Spec | 7.6.3.4.2 ([p.246](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-246)); 7.6.3.4.1, no RxO semantics ([p.244](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-244)); Annex D policy id constants ([p.327](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-327), [p.328](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-328)) |
| Code | src/core/ddsi/src/ddsi_qosmatch.c:162-275 (ddsi_qos_match_mask_p); src/core/ddsi/src/ddsi_endpoint_match.c:141-165, 168-195; src/core/ddsc/src/dds_topic.c:105-130 (dds_topic_status_cb under `#if 0`) |

**Triage:** 7.6.3.4.2 (p.246) is clear and consistent with DCPS and with the rest of 1.3, in 1.3 and again in 1.4 Beta: a failed type-consistency check makes the topics inconsistent, raises INCONSISTENT_TOPIC on both topics and is evaluated before QoS, and 7.6.3.4.1 (p.244) gives the policy no RxO semantics. Cyclone never raises INCONSISTENT_TOPIC, reports REQUESTED/OFFERED_INCOMPATIBLE_QOS with policy 24 instead, checks the types only after partition, RxO and data representation, and in builds without typelib reports a type-name mismatch not at all; that holds under every reading, so it is a defect (largely an unimplemented status). Point (d) adds an internal inconsistency, since the keyed/keyless pre-check (TCE-6) reports policy 24 across non-matching partitions whereas every other type failure is silent there; point (c) is weak, because DDS does not make endpoints in disjoint partitions candidates. Match decisions are unchanged, so there is no wire-level effect: only applications that rely on the local status API, or are ported from other vendors, are affected, and the data-representation policy id (25 against 23 in Annex D, p.327) is likewise an API-constant difference. Action: fix Cyclone by implementing INCONSISTENT_TOPIC for type-consistency failures (possibly still raising policy 24 alongside it for compatibility), including the no-typelib type-name path; evaluate the type check before RxO QoS and decide where partitions come in; make the keyed/keyless pre-check follow the same partition rule as the other type checks; consider aligning or documenting the DataRepresentation policy id.

**XTypes 1.3:** if Step 1 or Step 2 fails, the endpoints shall not communicate and an INCONSISTENT_TOPIC status change shall be triggered on both Topics. Only if both steps succeed does matching proceed to QoS compatibility. The policy has no request-offer semantics.

**Cyclone:** ddsi_qos_match_mask_p checks, in order, topic name, partition, every RxO policy, data representation, and only then type consistency. A type failure sets the reason to DDS_TYPE_CONSISTENCY_ENFORCEMENT_QOS_POLICY_ID (24), which raises REQUESTED/OFFERED_INCOMPATIBLE_QOS. The only code that would update the inconsistent-topic status is compiled out. Consequences: (a) INCONSISTENT_TOPIC is never raised; (b) when both QoS and types are incompatible, only the QoS policy is reported and the types are never evaluated; this also holds for a data-representation mismatch, reported as policy 25; (c) with non-matching partitions no status is raised at all. 1.3 does not say whether a partition mismatch should still yield INCONSISTENT_TOPIC; DCPS ties that status to topics, so (c) is a weaker point than (a) and (b). (d) The keyed/keyless pre-check (TCE-6) runs before all of these and reports policy 24 even across non-matching partitions or with an incompatible reliability. (e) In builds without DDS_HAS_TYPELIB a type-name mismatch, and the keyed/keyless pre-check, report nothing at all (ddsi_qosmatch.c:268-275; ddsi_endpoint_match.c:186-190).

**Example:** writer `struct T {long a;}`, reader `struct T {string a;}`, both RELIABLE. 1.3: INCONSISTENT_TOPIC on both Topics. Cyclone: incompatible QoS with policy 24 on both endpoints. With the writer BEST_EFFORT, Cyclone reports policy 11 (reliability) and never evaluates the types; 1.3 would report INCONSISTENT_TOPIC and never get to the QoS.

**Interoperability impact:** an application or test written against a conforming implementation waits for on_inconsistent_topic and never gets it from Cyclone; it gets incompatible-QoS callbacks for a policy that 1.3 says is not RxO instead. Diagnostic tools report a different cause when both QoS and types differ.

**Evidence:** $XT13/qos-verify/p.c (output $XT13/synth/probe/p.out): 1a policy 24 on both sides, inconsistent_topic 0/0; 1b policy 11 and no assignability trace; 1c no status. $XT13/synth/probe/kp.c (output kp.out in the same directory): d1 writer XCDR1, reader XCDR2, inconsistent types: policy 25; k1 keyless writer, keyed reader in partitions x/y: policy 24, while the control k1' (identical keyed types, partitions x/y) gives no status; k2 the same keyless/keyed pair with a BEST_EFFORT writer: policy 24, not 11.

**Notes:** Cyclone's DDS_DATA_REPRESENTATION_QOS_POLICY_ID is 25, whereas Annex D defines DATA_REPRESENTATION_QOS_POLICY_ID = 23 (Cyclone uses 23 for PROPERTY). The value 24 for type consistency agrees with Annex D. This affects only applications that compare policy ids against another vendor's constants.

#### TCE-4. Merged into REP-5: DISALLOW rejects mutable types that differ only in member declaration order
This is the DISALLOW_TYPE_COERCION consequence of the 1.3 contradiction on the order of members in minimal TypeObjects (7.3.4.4 and Annex B against 7.3.4.5). REP-5 carries the merged description, the mutable-type example and the evidence (Q#5).

#### TCE-5. A TypeInformation with dependent_typeid_count = -1 and a non-empty dependent_typeids list makes Cyclone discard the whole discovery sample
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | stricter than 7.6.3.2.1 (rejects a combination that passage allows) |
| Origin | pre-existing |
| Interop severity | low (no implementation is known to send this, but the remote endpoint becomes invisible with only a log warning) |
| Verification | split out of Q#7; established by a new probe written for this report |
| Spec | 7.6.3.2.1 ([p.235](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-235), [p.236](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-236)) |
| Code | src/core/ddsi/src/ddsi_typelib.c:287-307 (typeinfo_dependent_typeids_valid), 317-333 (ddsi_typeinfo_valid); src/core/ddsi/src/ddsi_plist.c:822-826 (valid_type_information) |

**Triage:** 7.6.3.2.1 (p.235-236) is coherent and nothing elsewhere in the spec conflicts with it: dependent_typeid_count may be -1 to say the total is not provided, dependent_typeids "may contain some" of the identifiers, and the only length rule applies when the count is not -1. A count of -1 with a non-empty list is therefore well-formed, and listing direct dependencies without computing the transitive total is a natural way to use it. typeinfo_dependent_typeids_valid rejects it, which invalidates PID 0x75 and the whole SEDP parameter list, so the endpoint is invisible even for type-name matching; the count == -1 branch also skips the per-element kind and size validation applied in the other branch. No peer is known to send this combination, so severity is low, but the rejection is unwarranted under any reading and its consequence is out of proportion. Action: fix Cyclone to accept count == -1 with a non-empty list, applying the same per-element checks (equivalence kind, non-zero serialized size) as in the count >= 0 branch.

**XTypes 1.3:** dependent_typeid_count holds the total number of dependent hash identifiers and "may be set to -1" to say that this total is not provided. dependent_typeids "may contain some" of those identifiers. The only length constraint is that, when the count is not -1, the list is no longer than the count. A count of -1 with a non-empty list is therefore allowed.

**Cyclone:** typeinfo_dependent_typeids_valid rejects a count of -1 combined with a non-empty list. The TYPE_INFORMATION parameter is then invalid, ddsi_plist_init_frommsg fails for the whole parameter list, and the SEDP sample is dropped. The endpoint is never created, so it cannot match even by type name.

**Example:** a remote writer announces TypeInformation whose minimal and complete parts list one dependent type each with dependent_typeid_count = -1. 1.3: valid. Cyclone: "invalid parameter list ... pid 75 (TYPE_INFORMATION) invalid", remote writer ignored.

**Interoperability impact:** an implementation that lists only the direct dependencies and does not compute the transitive total would be invisible to Cyclone.

**Evidence:** $XT13/synth/probe/dep.c (output dep.out in the same directory), using a struct with one nested struct, so both halves have one dependent id: unmodified, ret=0; count -1 with the list kept, ddsi_typeinfo_valid=0 and ddsi_plist_init_frommsg ret=-3 (type_name lost as well); count -1 with an empty list, ret=0; count 5 with one entry, ret=0.

**Notes:** the fix is to drop the `_length > 0` rejection for count == -1 in typeinfo_dependent_typeids_valid and to apply the per-element checks in that branch as well.

#### TCE-6. A keyed/keyless entity-kind pre-check rejects the pair before any type rule runs, including when only type names are compared
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | stricter than the literal Table 19 key rule and the Step 2 type-name comparison (keyed and keyless types never match; decided from the RTPS entity kind before any type rule) |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (Q#9); verifier note Qm4 merged; ordering relative to partition and reliability checked with a new probe |
| Spec | 7.6.3.4.2 ([p.246](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-246)); Table 19 key rule ([p.84](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-84)) |
| Code | src/core/ddsi/src/ddsi_endpoint_match.c:168-195 (topickind_qos_match_p_lock) |

**Triage:** Under the global-data-space model a keyless topic has a single instance and a keyed topic one instance per key value: a keyless writer feeding a keyed reader splits one writer instance into many reader instances, the reverse collapses distinct writer instances into one, and dispose/unregister cannot be mapped either way. Table 19's key rule (p.84-85) states the intent (faithful transformation without aliasing or loss of information) but leaves keyless-to-keyed undecided, so its literal acceptance of P{a,b} to K{@key a} is a gap in that passage; Step 2 likewise treats an equal type name as sufficient although the RTPS entity kind shows the types differ. Rejecting the pair is the coherent decision and agrees with Cyclone's own key-faithfulness rule (KEY-4); in the type-name-only path the entity kind is the only evidence of keyedness, so using it is coherent. A peer built from normal IDL gives its entities the WITH_KEY/NO_KEY kind that matches its type, so the pre-check rejects nothing that should match; a peer using WITH_KEY entity ids for keyless types would deviate from RTPS entity-kind usage, and whether any vendor does so is not known. What remains is reporting: the pre-check (ddsi_endpoint_match.c:176) runs before the partition check, so policy 24 is reported across disjoint partitions and in place of a reliability mismatch, against Cyclone's own rule of reporting nothing across non-matching partitions. Action: no change to the decision. Optionally raise an OMG issue asking Table 19 to state that keyed and keyless types are not assignable in either direction. Move the pre-check after the topic/partition check so its status reporting follows the other type failures; this part is fixed under TCE-3.

**XTypes 1.3:** type consistency is decided by Step 1 (assignability or equivalence of the TypeObjects) or, without TypeObjects, by Step 2 (equal type names). Table 19 requires key members of either type to have a member with the same id in the other type; it does not mention the RTPS entity kind.

**Cyclone:** if the reader and writer GUIDs differ in entity kind (WITH_KEY vs NO_KEY), the pair is rejected with reason 24 before ddsi_qos_match_p runs. This is independent of type information, of the TCE kind, and of the partition and RxO QoS. The source comment notes that DDSI 2.2 and 2.3 relaxed the topicKind rule.

**Example:**
- Writer `final struct P {long a; long b;}`, reader `final struct K {@key long a; long b;}`, ALLOW. Literal Table 19: assignable (a appears in both). Cyclone: rejected by the pre-check. (Cyclone's own assignability would reject it too, because since c7c804486 xt_key_faithful_struct treats every member of a keyless struct as a key member; see KEY-4.)
- No TypeInformation on one side, equal type names, one keyed and one keyless entity: Step 2 succeeds; Cyclone rejects.
- A peer that uses a WITH_KEY entity id for a keyless type, with TypeObjects identical to Cyclone's: equivalent under 1.3; Cyclone rejects. (Such a peer would deviate from RTPS entity-kind usage; none is known.)

**Interoperability impact:** with peers built from normal IDL the decision coincides with Cyclone's key rule and with any coherent type check, and the pre-check mainly changes the status that is reported (TCE-3). Compared with the literal 1.3 text, it changes the decision in the type-name-only path (a keyed/keyless pair with equal names, which cannot preserve instance identity) and for peers whose entity kind does not follow the keyedness of the type.

**Evidence:** $XT13/qos-verify/p.c: 10a, 10b, 10c (final and mutable keyless/keyed pairs, both directions) rejected with policy 24, with no assignability trace. $XT13/synth/probe/kp.c: k1 rejected with policy 24 although the partitions do not match; k2 policy 24 rather than 11 with a BEST_EFFORT writer. $XT13/tce/key.xml (xmltype): K::Plain/K::Keyed rejected in both directions without an assignability trace.

#### TCE-7. ignore_member_names: 7.6.3.4.1 describes the flag inverted and self-contradictory; Cyclone follows 7.6.3.4.2 (TRUE ignores names)
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | follows 7.6.3.4.2 Step 1 and the flag name (TRUE: only member ids count); differs for TRUE from the self-contradictory 7.6.3.4.1 bullet |
| Origin | pre-existing |
| Interop severity | none (with the default FALSE all readings enforce names; with TRUE, peers that follow the coherent reading agree with Cyclone) |
| Verification | spec and reproduction verifiers confirmed (S#7, struct/union part of Q#10); noticed independently by seven further verifiers (Fm2, Fm5, Cm5, Em1, Em6, G2m4, G5m1) |
| Spec | 7.6.3.4.1 ([p.245](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-245)); 7.6.3.4.2 Step 1 ([p.246](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-246)); Table 19 name/id rules ([p.82](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-82), [p.83](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-83)) |
| Code | src/core/ddsi/src/ddsi_typewrap.c:4674 (struct), 4244 (union); defaults src/core/ddsi/src/ddsi_qosmatch.c:243-249 |

**Triage:** The 7.6.3.4.1 bullet (p.245) contradicts itself, since neither TRUE nor FALSE ignores names, and it also contradicts the flag's name and the normative algorithm in 7.6.3.4.2 (p.246), where TRUE means only member IDs affect assignability. The algorithm and the name agree, so the bullet is the defect; 1.4 Beta 7.2.5.4.6 corrects it in the direction Cyclone already implements. With the default FALSE every reading enforces names, and with TRUE a peer built on the coherent reading gives the same results as Cyclone. Action: no Cyclone change; the bullet is already corrected in 1.4 Beta 7.2.5.4.6, so at most an editorial issue for 1.3.

**XTypes 1.3:** the 7.6.3.4.1 bullet says that with TRUE, member names "are considered as part of assignability in addition to member IDs", and that with FALSE (the default) names "are not ignored", so neither value ignores names. 7.6.3.4.2 says that with TRUE, assignability "shall ignore the member names" and only member ids count. The flag name agrees with 7.6.3.4.2.

**Cyclone:** with TRUE, the Table 19 name/id consistency rule (members with the same name have the same id, members with the same id have the same name) is skipped for struct and union members. With FALSE it is enforced on the member name hashes.

**Example:** reader `@mutable struct R { @id(0) long x; @id(1) long y; }`, writer `@mutable struct W { @id(0) long x; @id(1) long yy; }`. FALSE: rejected under every reading (Cyclone rejects). TRUE: 7.6.3.4.2 and Cyclone accept; a literal reading of 7.6.3.4.1 rejects.

**Interoperability impact:** none with peers that follow 7.6.3.4.2. Only a peer that implemented the defective 7.6.3.4.1 bullet literally would invert the effect of TRUE; because both sides evaluate the reader's policy, a remote reader with TRUE could then be matched by a Cyclone writer but not by itself, or the reverse.

**Evidence:** $XT13/verify-structs-repro/f8.xml and $XT13/structs/names.xml: same id/different name and same name/different id pairs rejected with -c 11001 and accepted with -c 11101. $XT13/tce/nm.xml: N::A/N::B and N::A/N::C rejected with -c 11000, accepted with -c 11100. $XT13/verify-foundations/mn.xml: final {a} vs final {z} rejected with -c 11001, accepted with -c 11101.

**Notes:** the editorial fix of the 7.6.3.4.1 bullet is already in 1.4 Beta 7.2.5.4.6.

#### TCE-8. With ignore_member_names=TRUE, the equivalence test inside strong assignability still compares member names
| | |
|---|---|
| Triage | Cyclone defect; spec text should also be fixed |
| Kind | stricter than the 7.6.3.4.2 Step 1 ignore_member_names rule for members inside collections and final aggregates; follows the unparameterised equivalence branch of 7.2.4.3 literally (equivalence is name-sensitive regardless of the flag) |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (C#4) |
| Spec | 7.2.4.3 ([p.76](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-76)); 7.3.4.7 ([p.129](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-129), [p.130](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-130)); 7.6.3.4.2 Step 1 ([p.246](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-246)) |
| Code | src/core/ddsi/src/ddsi_typewrap.c:3758-3777 (xt_is_equivalent_minimal), 3804-3818 (xt_is_strongly_assignable_from) |

**Triage:** Step 1 of 7.6.3.4.2 (p.246) is explicit that with ignore_member_names only member IDs affect assignability (the inverted bullet on p.245 is TCE-7). The equivalence branch of strong assignability (7.2.4.3, p.76) exists so the reader can find the end of a non-delimited writer type inside a collection or final aggregate; member names never affect the serialized layout, so final structs that differ only in names serialize identically and, under this flag, match member by member by ID. Cyclone's name-sensitive equivalence (xt_is_equivalent_minimal, ddsi_typewrap.c:3758, takes no TCE) makes the flag rule false for nested types: PB to PA is accepted, but seq<PB> to seq<PA> and final structs containing them are rejected because of names alone, with no gain in safety. 7.2.4.3 is defective too, using Minimal-ID equality (which includes name hashes) as a coarse stand-in for "same layout", as AGG-7 shows for bounds-only differences; 1.4 Beta 7.2.5.4 supports the relaxation by saying that a TRUE ignore_* option overrides the corresponding stricter assignability requirement. The impact is a spurious rejection, only with a non-default flag. Action: fix Cyclone so that, with ignore_member_names TRUE, the equivalence test in xt_is_strongly_assignable_from is name-insensitive, either by comparing minimal identifiers computed with member name hashes masked or by a structural comparison that ignores names. Raise an OMG issue, together with AGG-7, asking 7.2.4.3 to define the equivalence branch modulo the active TCE relaxations, or in terms of identical serialized layout.

**XTypes 1.3:** T1 is strongly assignable from T2 if they are minimally equivalent, or if T1 is assignable from T2 and T2 is delimited. With ignore_member_names, "assignability checking shall ignore the member names". 1.3 does not say whether that also relaxes the equivalence branch of strong assignability; minimal TypeObjects carry member name hashes.

**Cyclone:** xt_is_equivalent_minimal takes no TCE and compares minimal TypeIdentifiers, so final structs that differ only in member names are never equivalent. Since a final struct is not delimited, the strong-assignability test then fails with WR_TYPE_NOT_DELIMITED, while the same two structs are assignable when compared directly.

**Example:** reader `struct S { sequence<PA> v; }` with `@final struct PA { long a; }`, writer `struct S { sequence<PB> v; }` with `@final struct PB { long b; }`, ignore_member_names=TRUE. Cyclone: not assignable. A name-insensitive equivalence reading: assignable. The topic pair PB to PA alone is accepted by Cyclone.

**Interoperability impact:** an implementation that drops names from the equivalence test when the flag is set matches collections of renamed final structs, and final or appendable structs with such members, where Cyclone does not. Cyclone's rejection is spurious: the pairs serialize identically.

**Evidence:** $XT13/verify-collections-repro/f5/t.xml with -c 11101: SeqB to SeqA rejected under -x 1 and -x 2 ("minimal identifiers differ and writer type is not delimited"); PB to PA and a mutable outer struct (MDirB to MDirA) match; a final outer struct (DirB to DirA) is rejected; appendable PA/PB in the sequence match. $XT13/collections/probe.c: direct FS{a} from FS{b} accepted, seq<FS{a}> from seq<FS{b}> rejected (WR_TYPE_NOT_DELIMITED).

**Notes:** strong assignability and delimitedness in general are covered by AGG-7.

#### TCE-9. ignore_member_names does not relax the enumeration literal-name rule
| | |
|---|---|
| Triage | Not an issue |
| Kind | agrees with Table 18 and 7.6.3.4.2 (literal names are relaxed only by @ignore_literal_names); differs only from extending the 7.5.2.6 "literals are members" wording to ignore_member_names |
| Origin | pre-existing |
| Interop severity | none |
| Verification | the verifiers disagreed. The Q#10 spec verifier called it conformant because Table 18 ties the literal-name rule to @ignore_literal_names; the E#10 reproduction verifier pointed to 7.5.2.6, which calls enum literals members. Both passages exist; on triage, 7.5.2.6 describes the DynamicType API representation, not assignability (see Triage). Reproduced by three verifiers |
| Spec | 7.6.3.4.2 Step 1 ([p.246](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-246)); Table 18 enumeration row ([p.81](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-81)); 7.3.1.2.1.11 ([p.97](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-97), [p.98](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-98)); 7.5.2.6 ([p.205](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-205)) |
| Code | src/core/ddsi/src/ddsi_typewrap.c:4135 (xt_is_assignable_from_enum, no TCE parameter), 4154 (FIXME for @ignore_literal_names) |

**Triage:** Read as a whole, 1.3 is not ambiguous here. Table 18 (p.81) gives enumeration literal names their own relaxation, @ignore_literal_names (7.3.1.2.1.11, p.97-98), and the ignore_member_names rule in 7.6.3.4.2 is phrased in terms of member IDs, which literals do not have. 7.5.2.6 (p.205) calls literals members only for the DynamicType API representation, a modelling choice rather than an assignability rule. 1.4 Beta confirms the separation, keeping ignore_member_names for aggregated types (7.2.5.4.6) and adding a distinct ignore_literal_names option (7.2.5.4.7). Cyclone's behaviour is the coherent one; the real gap, @ignore_literal_names not being implemented (FIXME at ddsi_typewrap.c:4154), is ENUM-3. Action: no change for this entry; the missing @ignore_literal_names support is tracked as ENUM-3.

**XTypes 1.3:** Table 18 requires literals with the same name to have the same value and the reverse, and says this "may be modified" with @ignore_literal_names (7.3.1.2.1.11), which takes effect only when both enums carry it. That points to a separate mechanism. The DynamicTypeMember clause (7.5.2.6), however, says each enumeration literal (and each bitmask flag) is considered a member of the type, and 7.6.3.4.2 says that with ignore_member_names only member ids count. Literals have no member ids; a reading that extended the flag to literals would have to use the value in their place.

**Cyclone:** enum literal names are compared regardless of ignore_member_names. @ignore_literal_names is not implemented (FIXME at line 4154), so the literal-name rule cannot be relaxed at all. Bitmask flag names are never compared, which agrees with Table 18 under either reading.

**Example:** reader enum `E1 {A = 0, B = 1}`, writer enum `E3 {A = 0, C = 1}`, inside appendable structs, ignore_member_names=TRUE. Cyclone: rejected. Reading that applies the flag to literals: accepted.

**Interoperability impact:** none with peers that follow Table 18. A peer that extended ignore_member_names to literal names would accept renamed literals that Cyclone rejects, giving asymmetric decisions when the reader sets the flag; whether any implementation does so is not known.

**Evidence:** `xmltype -x 2 -c 11100 -q type-consistency $XT13/enum/types.xml P::S3/P::S1` exits 0 (rejection confirmed), as with -c 11000 (rerun for this report). $XT13/tce/nm.xml: N::SE1/N::SE2 rejected with -c 11100.

**Notes:** the missing @ignore_literal_names support is ENUM-3.

#### TCE-10. A TCE parameter without the five option booleans gets the 7.6.3.4.1 policy defaults (bounds ignored), not appendable member defaulting; the two bytes after the kind in a 4-byte parameter are discarded
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | uses the 7.6.3.4.1 policy defaults where appendable member defaulting (7.2.2.4.4.4.7) of the Annex D IDL would give FALSE; ignores the two bytes after the kind in a 4-byte parameter |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (Q#13) |
| Spec | Annex D TypeConsistencyEnforcementQosPolicy ([p.328](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-328)); 7.6.3.4.1 defaults ([p.245](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-245)); 7.2.2.4.4.4.7 ([p.60](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-60)) |
| Code | src/core/ddsi/src/ddsi_plist.c:527-563 (deser_type_consistency) |

**Triage:** 1.3 contradicts itself on defaults: the Annex D IDL (p.328) gives no @default, so a missing appendable member defaults to FALSE (7.2.2.4.4.4.7), whereas 7.6.3.4.1 (p.245) makes both bounds flags default to TRUE; 1.4 Beta resolves this the other way, with FALSE policy defaults (7.2.5.4.4-5), which is evidence the OMG saw the conflict. For a peer that sends only the kind, what matters is what that peer applies to its own reader: per footnote 8 on p.244 both sides must reach the same conclusion, and a peer whose policy has only the kind (to our understanding the XTypes 1.1 policy, an assumption not checked against the 1.1 text) evaluates with the policy defaults, so Cyclone reproduces its evaluation. In a 4-byte parameter the two bytes after the 16-bit kind are almost certainly padding, whose content RTPS does not define, so discarding them rather than turning padding into policy is the robust choice. Conforming 1.2+ peers send all five booleans (an 8-byte parameter), which Cyclone reads as given, so only legacy or partial encoders are affected; key bounds are enforced independently of these flags (see the key entries). Action: no Cyclone change. Optionally raise an OMG issue to align the IDL member defaults with the policy defaults (1.4 Beta does so by changing the policy default to FALSE), document that short TCE parameters are treated as kind-only, and revisit Cyclone's defaults if 1.4 is adopted.

**XTypes 1.3:** the policy is an APPENDABLE struct (kind, then five booleans). Missing trailing members would normally take their type default, FALSE for booleans (7.2.2.4.4.4.7). 7.6.3.4.1, however, gives TRUE as the policy default for ignore_sequence_bounds and ignore_string_bounds.

**Cyclone:** if fewer than five bytes follow the 16-bit kind, all options take the 7.6.3.4.1 defaults (ignore_sequence_bounds and ignore_string_bounds TRUE, others FALSE), and any option bytes that are present are ignored. Because parameter lengths are multiples of 4, this is in practice a 4-byte parameter: the kind plus two bytes that may hold the first two booleans. With five or more bytes, each is read as given (padding reads as FALSE). Under DISALLOW the flags are then forced (ddsi_apply_type_consistency_kind).

**Example:** a remote reader sends a 4-byte TCE with kind ALLOW only; writer `string<9>`, reader `string<5>`. Cyclone: assignable (bounds ignored). Member-defaulting reading: ignore_string_bounds FALSE, not assignable. A 4-byte parameter whose two extra bytes are 0,0 is also read as "ignore bounds"; only under the member-defaulting reading would those bytes be booleans meaning "do not ignore bounds", and in a 4-byte parameter they are almost certainly padding.

**Interoperability impact:** conforming 1.2+ peers send all five booleans and are read as given. A peer sending a short TCE (a legacy or partial encoder that serializes only the members it supports) is evaluated with the policy defaults. If such a peer applied member defaulting to its own reader instead, a Cyclone writer would use a different flag set than the peer uses itself; a peer whose policy has only the kind evaluates with the policy defaults, as Cyclone assumes.

**Evidence:** $XT13/qos-verify/pl.c, PID 0x74 from a non-Eclipse vendor: length 4 with ALLOW and bytes 0,0, 1,1 or 0,1 all yield {isb=1 istb=1 imn=0 ptw=0 ftv=0}; length 8 with ALLOW and zero option bytes yields all FALSE; length 4 with DISALLOW yields ptw=1, others FALSE.

**Notes:** reading the two bytes that are present as booleans would remove the "discarded" part regardless of which default is chosen for the rest, but it would turn what is almost certainly padding into policy (see Triage).

#### TCE-11. A remote reader without a TCE parameter is treated as ALLOW, not DISALLOW, when it comes from an older Cyclone
| | |
|---|---|
| Triage | Not an issue |
| Kind | more permissive than the literal 7.6.3.4.1 "assume DISALLOW" rule (ALLOW with bounds ignored instead of DISALLOW), only for TCE-less readers from older Cyclone versions (Eclipse vendor, flag absent) |
| Origin | pre-existing |
| Interop severity | none (Cyclone-to-Cyclone version skew only; reproduces the old reader's real policy) |
| Verification | spec and reproduction verifiers confirmed (Q#12), code reading |
| Spec | 7.6.3.4.1 ([p.244](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-244)) |
| Code | src/core/ddsi/src/ddsi_discovery_endpoint.c:446-454 (legacy_cyclone), 124-130 (SEDP diff against the discovery default); src/core/ddsi/src/ddsi_plist.c:3476-3488 (ddsi_default_qos_reader, ddsi_default_qos_reader_discovery) |

**Triage:** The rule to assume DISALLOW (7.6.3.4.1, p.244) exists, as footnote 8 says, so that both sides reach the same conclusion when a peer omits the value. Older Cyclone readers omitted their actual ALLOW policy, and treating them as ALLOW, only for Eclipse-vendor participants without the DDSI_CYCLONE_FL_DISCOVERY_TCE_DISALLOW flag (ddsi_discovery_endpoint.c:446-452), reproduces the reader's own decision and so serves the purpose of the rule; readers from other vendors without the parameter get DISALLOW as specified. The remaining asymmetry, an older Cyclone writer reading a TCE-less current DISALLOW reader as ALLOW, is a property of the old version; the mismatch is one-sided and the reader still enforces its own decision, so no wrong data is delivered. Action: no change needed. Optionally always send TCE explicitly for DISALLOW readers, at a cost of a few bytes, to remove the old-writer asymmetry.

**XTypes 1.3:** when the built-in topic data of a remote endpoint carries no TCE value, DISALLOW_TYPE_COERCION shall be assumed, so that conforming and non-conforming implementations reach the same decision.

**Cyclone:** a remote reader without TCE is given the DISALLOW discovery default, except when its participant is Eclipse-vendor and lacks either the participant version info or the DDSI_CYCLONE_FL_DISCOVERY_TCE_DISALLOW flag; such a reader is given ALLOW with both bounds ignored, because older Cyclone versions omitted their (ALLOW) default. Current Cyclone sends TCE explicitly for ALLOW readers and omits it for DISALLOW readers whose other flags equal the discovery default.

**Example:** an older Cyclone reader omits TCE; a current Cyclone writer evaluates it as ALLOW. 1.3: assume DISALLOW.

**Interoperability impact:** none with other vendors, whose TCE-less readers are treated as DISALLOW. Between Cyclone versions, the choice reproduces the old reader's real policy. An older Cyclone writer still reads a TCE-less current Cyclone DISALLOW reader as ALLOW.

**Evidence:** code reading by both verifiers; the flag was introduced in 680661804, an ancestor of 627373950.

#### TCE-12. XTypes 1.1 TypeObjectV1 (PID 0x0072) and TypeIdV1 (PID 0x0069) are ignored, so a 1.1-only peer is matched on type name alone
| | |
|---|---|
| Triage | Cyclone limitation |
| Kind | does not implement the optional XTypes 1.1 TypeObjectV1/TypeIdV1 members of 7.6.3.2.2 (such peers fall back to Step 2 type-name matching) |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (Q#8); split from the PID collision in TCE-13 |
| Spec | 7.6.3.2.2 ([p.236](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-236)); 7.6.3.4.2 Step 1 ([p.246](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-246)); Annex D Publication/SubscriptionBuiltinTopicData ([p.328](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-328) to [p.331](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-331)) |
| Code | src/core/ddsi/src/ddsi_qosmatch.c:125-128 (type_pair_has_id), 223-239 |

**Triage:** 7.6.3.2.2 (p.236) keeps the optional TypeObjectV1 member (PID 0x0072) only by reference to XTypes 1.1; 1.3 defines neither its format nor how 1.3 assignability applies to it, and even the optional XTypes 1.1 Interoperability profile (2.3, p.20) asks only for Basic conformance plus XCDR1. Ignoring it is therefore a missing optional legacy feature, not a wrong reading: a 1.1-only peer gets Step 2 type-name matching (or rejection under force_type_validation), the outcome the non-normative note in 7.6.3.2.2 anticipates for peers without type information. Implementing it would mean a second type representation and a mapping from 1.1 TypeObjects to 1.3 types; which current products still send only TypeObjectV1 is not established here, and peers that also send TypeInformation are unaffected. In SSM-enabled builds PID 0x72 is consumed by the vendor flag (TCE-13), so it could not be interpreted anyway until that is fixed. Action: no change required; document that 1.1-only peers are matched by type name, and implement TypeObjectV1 only if a real interop need appears, after fixing TCE-13.

**XTypes 1.3:** the built-in topic data may carry @id(0x0072) TypeObjectV1 (1.1) and @id(0x0075) TypeInformation (1.2 and later). Step 1 applies when both sides "specify a TypeObject", without restricting this to TypeInformation. 1.3 does not explicitly require a 1.3 implementation to interpret TypeObjectV1.

**Cyclone:** only PID 0x0075 is used. A peer that sends only TypeObjectV1 is treated as having no type information, so Step 2 (exact type-name comparison) is applied, or the match fails if the reader sets force_type_validation.

**Example:** a 1.1 writer of type `A` sends only TypeObjectV1; the Cyclone reader's type `B` is assignable from it. A peer that evaluates TypeObjectV1: match. Cyclone: type names differ, rejected (policy 24). Conversely, same-named but incompatible types match in Cyclone.

**Interoperability impact:** against XTypes 1.1-era implementations, Cyclone's decisions are those of pre-XTypes DDS.

**Evidence:** code reading; $XT13/qos-verify/pl.c shows PID 0x69 (8 bytes) accepted and ignored.

#### TCE-13. Cyclone uses the OMG-assigned PID 0x0072 (TypeObjectV1) without the vendor-specific bit for its "reader favours SSM" flag
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | uses a PID that 7.6.3.2.2 and Annex D assign to TypeObjectV1 for a vendor-private flag, without the vendor-specific bit, when receiving and sending |
| Origin | pre-existing |
| Interop severity | low (only in SSM-enabled builds; affects 1.1-style peers) |
| Verification | spec and reproduction verifiers confirmed the parsing (Q#8); the transmit direction was checked in code for this report |
| Spec | 7.6.3.2.2 ([p.236](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-236)) |
| Code | src/core/ddsi/src/ddsi__protocol.h:300-304 (DDSI_PID_READER_FAVOURS_SSM 0x72u); src/core/ddsi/src/ddsi_plist.c:2045 (OMG PID table), 1974-1982 (dvx_reader_favours_ssm); src/core/ddsi/src/ddsi_discovery_endpoint.c:188-196 (sent), 535-539 (used) |

**Triage:** PID 0x0072 is the OMG-assigned id for TypeObjectV1 in the built-in topic data (7.6.3.2.2, p.236; Annex D p.328-331), and DDSI-RTPS reserves PIDs without the 0x8000 vendor bit for the standard; vendor-private parameters belong in the vendor-specific range or must be interpreted only from the same vendor. With DDSRT_HAVE_SSM, Cyclone parses 0x72 from every vendor as "reader favours SSM", so a foreign TypeObjectV1 whose first word reads as 1 marks a proxy reader as SSM-favouring, which changes the writer's choice of addresses and can cause delivery via SSM to a reader that has not joined. Cyclone readers that favour SSM also send a 4-byte value under 0x72, which a peer that decodes TypeObjectV1 cannot parse and might reject. This is wrong under any reading of either spec, though limited to SSM-enabled builds with SSM-favouring readers or 1.1-style peers. Action: fix Cyclone by moving the flag to a vendor-specific PID (with the 0x8000 bit, interpreted only for the Eclipse vendor), accepting legacy 0x72 only from Eclipse-vendor peers, and no longer sending 0x72.

**XTypes 1.3:** PID 0x0072 is assigned to the optional TypeObjectV1 member of the built-in topic data.

**Cyclone:** when DDSRT_HAVE_SSM is defined (it is in this build), PID 0x72 is in the non-vendor-specific table, so it is parsed for every vendor: the first four bytes are read as a uint32 and any extra bytes are accepted. A value of 1 marks the remote reader as favouring source-specific multicast; other values give 0. A Cyclone reader that favours SSM also sends PID 0x72 containing the 4-byte value 1.

**Example:** a 1.1-style peer sends a TypeObjectV1 whose first four bytes happen to read as 1: a Cyclone writer treats that reader as SSM-favouring. In the other direction, a peer that interprets PID 0x72 receives a 4-byte "TypeObject" from a Cyclone reader with SSM preference.

**Interoperability impact:** rare in practice, but it misuses an OMG-assigned PID in both directions; how the peer handles an undecodable TypeObjectV1 is up to that peer.

**Evidence:** $XT13/qos-verify/pl.c, vendor 1.15: PID 0x72 length 4 value 1 gives favours_ssm=1; length 16 starting 00 00 00 01 gives favours_ssm=1; length 16 starting 0x1234 gives favours_ssm=0.

**Notes:** moving the flag to a vendor-specific PID (with the 0x8000 bit, under the Eclipse vendor check) while still accepting 0x72 from Eclipse peers would remove the collision.

### 3.2 prevent_type_widening: direction, unions and runtime effects

This section covers the `prevent_type_widening` member of TypeConsistencyEnforcementQosPolicy (7.6.3.4.1, with Step 1 of 7.6.3.4.2 and the Table 19 construction rules it relies on). It looks at how Cyclone applies the flag to structs and unions in the assignability check, and what the flag changes at run time in the reader's derived sertype. In 1.3 the direction of "widening" is self-contradictory. For structs Cyclone takes the reader-is-wider reading that the widening rationale implies. For unions it applies a different, stricter rule that no reading supports. Separately, the flag also changes deserialization, so some pairs the matcher accepts lose every sample. After triage, the struct direction (PTW-1) is an open question that also needs a spec comment. The union rule (PTW-3), the run-time sample drops (PTW-2) and the matcher's handling of optional writer members (PTW-4) are Cyclone defects under every coherent reading. All of this applies only when a reader sets `prevent_type_widening = TRUE` under ALLOW_TYPE_COERCION. The default is FALSE. Under DISALLOW_TYPE_COERCION Cyclone compares minimal TypeIdentifiers and never reaches this code (`ddsi_qosmatch.c:253-256`).

All probes below use `xmltype -c`, whose five digits are ignore_sequence_bounds, ignore_string_bounds, ignore_member_names, prevent_type_widening and force_type_validation. So 11010 or 11011 means prevent_type_widening is on, and 11000 or 11001 means it is off. Fixtures: `$XT13/synth/ptw/t.xml`, runner `r.sh`, outputs `struct.out` and `union.out` in the same directory.

#### PTW-1. For structs, Cyclone rejects a wider reader and accepts a wider writer, as the widening rationale implies. The prevent_type_widening bullet, read with the spec's T1/T2 convention, says the opposite.
| | |
|---|---|
| Triage | Open question; spec text should also be fixed |
| Kind | opposite of the 7.6.3.4.1 prevent_type_widening bullet read with the Step 1 T1/T2 convention; same direction as that paragraph's widening rationale (a reader with extra non-optional members is "wider" and is rejected; a writer with extra members is accepted) |
| Origin | pre-existing |
| Interop severity | medium (applies only when the reader sets prevent_type_widening, which is off by default; with it set, peers that take different directions give opposite decisions on the basic "one side added a member" pair, so matches become one-sided) |
| Verification | spec and reproduction verifiers confirmed (findings S#6 and Q#1, and verifier notes Fm1, G5m0 and G5m5, describe the same difference; Sm1 and Sm3 are in the Notes); re-probed |
| Spec | 7.6.3.4.1 widening paragraph and prevent_type_widening bullet ([p.245](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-245)); 7.6.3.4.2 Step 1 ([p.246](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-246)); Table 19 STRUCTURE construction ([p.83](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-83)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:4822-4827` (T1 loop of `xt_is_assignable_from_struct`), `:4829-4855` (T2 loop, no widening test); `src/core/ddsc/tests/xtypes_assignability.c:491-495`, `:541-578` |

**Triage:** 7.6.3.4.1 (p.245) contradicts itself. Its rationale builds the wider O2 from O1 and objects to defaults that cannot be told apart from sent values, and its optional-member exemption only makes sense at the receiver. So the wider type is the reader's, as in numeric narrow-to-wide widening, and that is what Cyclone implements (`ddsi_typewrap.c:4823`, commit bb7ad48a8). The bullet, read with the Step 1 convention (p.246), instead forbids truncating a wider writer. Both are coherent reader-side preferences in a global data space, because the QoS is reader-only and not RxO. 1.4 Beta 1 7.2.5.4.3 (pdf p.101) chose the bullet's direction, which is evidence for it but does not make the rationale reading incoherent. Beta 1 keeps the optional exemption yet drops its only justification (under writer-wider, an optional writer extra is truncated like a non-optional one), so a spec comment is still needed. Severity is medium rather than high: the flag is non-default, but when peers disagree each side evaluates the reader's policy and the result is one-sided matches; nothing here assumes which products take which direction. Action: decide the direction. Converging on 1.4 Beta 1 (reject writer-only non-optional members, accept a reader that adds members) is the interop-safer choice; it means inverting the `:4823` test and the `type_widening` test data, then re-deriving PTW-2, PTW-3 and PTW-4. Send an OMG/FTF comment on Beta 1 saying the optional-member exemption has lost its rationale under the writer-wider direction and that the treatment of union members should be stated (PTW-3). Fix the stale comment at `ddsi_typewrap.c:4834` either way.

**XTypes 1.3:** The paragraph defines "T2 widens T1" as T2 having non-optional fields that T1 lacks (for example, T2 inherits from T1). The bullet says that TRUE causes "a wider type to not be assignable to a narrower type". Everywhere else 1.3 uses T1 for the reader type and T2 for the writer type (Step 1: the Subscription's type must be assignable from the Publication's). In that convention the definition and the bullet together reject a writer with extra non-optional members, which is really a ban on truncation. The rationale sentences point the other way. They construct an object O2 "of the wider type T2" from O1 and default its missing members, then argue that the defaults cannot be told apart from sent values. The note that optional members do not widen ("possible to tell whether that member's value was sent") makes sense only at the receiving side too. Read this way, the wider type is the reader's.

**Cyclone:** Follows the rationale. In the T1 (reader) loop, a non-optional reader member with no writer member of the same ID fails with NUMBER_OF_MEMBERS. Reader members marked optional are exempt. The T2 (writer) loop tests only FINAL, must-understand and key, so extra non-optional writer members are always accepted. The unit test says the T1/T2 inversion is deliberate (`xtypes_assignability.c:491-495`; the `type_widening` test expects "read narrow, write wide: all ok").

**Example:** `@appendable struct W { long a; long b; };` written, `@appendable struct R { long a; };` read, reader prevent_type_widening = TRUE. Bullet reading: reject. Cyclone: match, deliver `a`. Swap the roles (W = {a}, R = {a, b}): bullet reading accepts, Cyclone rejects. The same holds for @mutable, and for the inheritance case the spec cites.

**Interoperability impact:** Both sides evaluate assignability with the reader's announced policy. Take a Cyclone writer of {a, b} and a foreign reader of {a} with prevent_type_widening, where the foreign product follows the bullet. The foreign reader refuses the writer and Cyclone's writer matches it, which gives a one-sided match. The reverse pair also gets opposite decisions. 1.3 states as a property of the algorithm that writer and reader, each running it independently, arrive at the same conclusion (7.6.3.4.2, last paragraph, [p.246](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-246)). That property does not hold across implementations while the direction is open.

**Evidence:** `$XT13/synth/ptw/struct.out`. With 11010, XCDR1 and XCDR2: `AppAB→AppA` and `MutAB→MutA` match and deliver. `AppA→AppAB` and `MutA→MutAB` are rejected (policy 24; trace "assignability check failed ... STRUCTURE"). With 11000 all four match. Earlier probes agree: `$XT13/tce/ptw.xml`, `$XT13/qos-verify/t.xml`, `$XT13/verify-structs-repro/f7.xml`, `$XT13/verif-found/ptw.xml`, `$XT13/construct-tce/p5`, `$XT13/verify-construct/f3`.

**Notes:** The comment on the T2 loop (`ddsi_typewrap.c:4834`) says the loop also checks "same set of member IDs" when prevent type-widening is set, but the condition (`:4840-4842`) tests only FINAL. Given the deliberate reading, the comment is stale and suggests the bullet's direction is also enforced. The runtime flag REQUIRE_FULL_CONSUMPTION (PTW-2) does not reject writer-wider samples either: XCDR2 skips to the DHEADER end (`dds_cdrstream.c:6284-6285`), PL members are skipped, and XCDR1 appendable sets `*off = st->size` (`:6672-6674`). Possible OMG issue: both texts call T2 the wider type, but the rationale constructs the wider T2 object from T1, treating T2 as the reader type, while the bullet under the Step 1 convention treats T2 as the writer type. They need to agree on which role the wider type plays.

#### PTW-2. With prevent_type_widening, the reader drops every sample for some pairs the matcher accepts: an appendable reader whose extra trailing members are optional, and a mutable reader member that is non-optional where the writer's is optional
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | stricter than 7.6.3.4.1 and Table 19 construction (Cyclone's matcher accepts the pair, then its deserializer silently discards samples; 1.3 gives prevent_type_widening no effect at run time) |
| Origin | pre-existing (same code at 627373950, `dds_cdrstream.c:6199`, `:6287`) |
| Interop severity | medium (the flag is off by default; with it set, adding an `@optional` member at the end of an appendable reader type is a routine evolution step, and an older conforming writer then delivers nothing while showing as matched) |
| Verification | spec and reproduction verifiers confirmed the appendable case (Q#3). For G5#5, the reproduction verifier corrected the runtime claim: absent values are dropped, not delivered as defaults. Verifier note G5m4 merged. Re-probed both |
| Spec | 7.6.3.4.1 ([p.245](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-245)): optional members do not widen, and the flag is defined only as an assignability rule; Table 19 STRUCTURE construction ([p.83](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-83)) |
| Code | `src/core/ddsc/src/dds_sertype_default.c:233-235` (`sertype_default_derive_sertype`); `src/core/cdr/src/dds_cdrstream.c:6227-6230` (`stream_normalize_delimited_members`), `:6321-6327` (`mutable_member_is_required`), `:6829-6834` (full-consumption check) |

**Triage:** 1.3 defines prevent_type_widening only as an input to the assignability decision (7.6.3.4.1 and Step 1 of 7.6.3.4.2, pp.245-246). Once a pair is assignable, Table 19 construction (p.83) leaves a missing optional reader member absent and defaults a missing non-optional one. Cyclone's matcher exempts optional reader extras (`ddsi_typewrap.c:4823`) and accepts an optional writer member opposite a non-optional reader member (PTW-4), yet the deserializer then drops those samples, silently and while the pair shows as matched. Neither the letter (accept and default) nor the rationale (reject the match) gives "match, then drop", so this is an inconsistency between Cyclone's own components under any reading of the widening direction; REQUIRE_FULL_CONSUMPTION is also enabled for a coercing match, against its own header comment, though without visible effect. Severity is medium because the flag is off by default, but with it on a routine evolution step loses all data. Action: fix Cyclone so the runtime agrees with the matcher. In `stream_normalize_delimited_members`, treat trailing optional reader members as not required (or drop the runtime PREVENT_TYPE_WIDENING check, since the matcher already decides widening). Remove the PREVENT_TYPE_WIDENING term from `mutable_member_is_required` so a missing non-optional member is defaulted, or move that decision into the matcher (PTW-4). Do not enable REQUIRE_FULL_CONSUMPTION for coercing matches, and add regression tests for `AppA→AppAOpt` and `MW→MR` with b absent.

**XTypes 1.3:** prevent_type_widening changes only the assignability decision. Once the types are assignable, Table 19 says a T1 optional member missing from the T2 object "takes no value", and a missing non-optional T1 member takes its default. 1.3 defines no extra per-sample rejection.

**Cyclone:** For a reader with prevent_type_widening, the derived sertype gets DDS_STREAM_NORMALIZE_FLAG_PREVENT_TYPE_WIDENING | REQUIRE_FULL_CONSUMPTION. This affects deserialization in two ways:
(a) Appendable member lists (`stream_normalize_delimited_members`). When the data ends before the reader's ops do, and past the required prefix, normalization fails. It does not check whether the remaining reader members are optional. This applies at top level in XCDR1 and XCDR2, and to an appendable struct nested in a mutable one.
(b) Mutable types (`mutable_member_is_required`). Every non-optional reader member must be present in the parameter list. If the writer declares that member `@optional` and omits it, the sample fails.
In both cases the sample is dropped with "deserialization ... failed in type conversion" (local delivery) or the equivalent remote error, and no status reports it. A mutable reader whose extra member is optional (`MutA→MutAOpt`) is not affected.

**Example:** (a) Writer `@appendable struct A { long a; };`, reader `@appendable struct A { long a; @optional long b; };`, reader prevent_type_widening = TRUE. 1.3: match, deliver `{a, b absent}`. Cyclone: match, every sample dropped. (b) Writer `@mutable struct S { long a; @optional long b; };`, reader `@mutable struct S { long a; long b; };`. Cyclone matches (see PTW-4). A sample with b present is delivered, and a sample with b absent is dropped instead of yielding b = 0.

**Interoperability impact:** A conforming writer that uses the older appendable type, or that leaves an optional member unset, appears matched to a Cyclone reader with prevent_type_widening but never delivers the affected samples. The match decision itself suggests the pair is compatible.

**Evidence:** `$XT13/synth/ptw/struct.out`. With 11010, `AppA→AppAOpt` (x=1, x=2) and `MW→MR` with b absent (x=1, x=2) time out with "deserialization V::AppAOpt/V::MR failed in type conversion". `MW→MR` with b present delivers. Nested `OutW→OutR` (mutable outer, appendable inner with extra optional) times out at x=2. `MutA→MutAOpt` delivers. With 11000 all of these deliver, and the absent b becomes 0. Verifier probes agree: `$XT13/qos-verify/t.xml`, `$XT13/qos-spec/o11010.txt`, `$XT13/verify-construct/f6` (the original G5#5 command in `$XT13/construct-tce/p3` returns rc=1, not rc=0 as reported).

**Notes:** The header comment on REQUIRE_FULL_CONSUMPTION (`dds_cdrstream.h:120-127`) says the flag suits only writers whose type is equivalent to the reader's. Here it is enabled for an assignability-based match, though in practice it had no visible effect (see PTW-1 Notes). Fix hint: in (a), treat trailing optional reader members as not required. Either drop (b), or make it agree with the matcher (PTW-4).

#### PTW-3. For unions, prevent_type_widening makes every reader case identical to a writer case and requires every explicit writer label to select a reader member. Neither reading of 1.3 supports this, and it differs from Cyclone's struct rule
| | |
|---|---|
| Triage | Cyclone defect; spec text should also be fixed |
| Kind | stricter than every reading of 7.6.3.4.1 (which defines widening only for non-optional fields and says nothing about union cases; Cyclone rejects pairs that both directional readings, and the "does not apply to unions" reading, accept). Under the writer-wider reading, one corner is more permissive (writer-only default member) |
| Origin | pre-existing (`627373950:ddsi_typewrap.c:4246`, `:4276`). Made slightly stricter on this branch as a side effect of 96f943ad1 (default flag and exact label sequence now compared) and 0cdf6ac69 (explicit labels of the writer's default member now checked). Those commit messages discuss final unions and writer default labels, not prevent_type_widening |
| Interop severity | low (needs the non-default flag plus a non-final union whose cases changed, anywhere in the topic type; the effect is extra rejections or one-sided matches, never wrong data) |
| Verification | Q#2, U#2 and G5#2 describe one rule; all verifiers confirmed the rejections. The spec verifier corrected G5#2: a writer-only case is accepted when the reader union has a default member. The reproduction verifier corrected G5#2's claim that every non-default TCE kind takes this path: only ALLOW_TYPE_COERCION with the flag set does. Re-probed |
| Spec | 7.6.3.4.1 ([p.245](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-245)); Table 19 UNION assignability and construction ([p.82](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-82), [p.83](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-83)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:4303-4306` and `:4334-4335` (`xt_is_assignable_from_union`) |

**Triage:** No coherent reading supports Cyclone's union rule. Rule A (`:4305`) gives every reader member the final-union identity rule and Rule B (`:4334`) rejects any explicit writer label that selects no reader member, so a one-case difference is rejected in both directions: under Cyclone's own reader-wider struct reading (PTW-1) Rule B rejects truncation that reading allows, under the bullet / 1.4 Beta 1 reading Rule A has no basis, and if the option does not apply to unions neither rule has one. Table 19's union construction (p.83) does default a reader member when the writer's discriminator selects it in the reader type but selects nothing in the writer type, so a presence-only check on reader-only cases fits the rationale reading; requiring identical label sequences and default flags goes beyond "member present" under every reading, and that tightening arrived as a side effect of 96f943ad1 and 0cdf6ac69 because Rule A shares a condition with the final-union rule. The spec issue is real but small: 1.3 speaks only of "fields", and 1.4's "non-optional members" fits unions badly, since union members are never all present. Severity is low: the trigger is narrower than PTW-1 and no data is corrupted. Action: fix Cyclone by taking the prevent_type_widening condition out of the final-union identity rule at `:4305` and dropping the label-sequence and default-flag demands from the non-final path, then applying the direction chosen in PTW-1: under writer-wider keep only a Rule B-style check for writer cases or labels that select no reader member (and decide whether it covers the writer's default member); under reader-wider keep only a presence-only reader-case check. Add tests for the SX/SN/SL/SD pairs with the flag set, and fold the question of how the option applies to union members into the PTW-1 OMG comment.

**XTypes 1.3:** Widening is defined in terms of non-optional fields one type has and the other lacks. Union cases are not mentioned. Table 19 requires identical label sets only for final unions. Otherwise it requires one common non-default label and truncates a writer case that selects no reader member. When the writer's discriminator selects no writer member but does select a reader case, the construction rules set that reader member to its default. That gives three possible readings for unions: no effect, reject reader-only cases (rationale direction), or reject writer-only cases (bullet direction). In each reading, at least one direction of a "one case added" pair matches.

**Cyclone:** With the flag set:
- Rule A (`:4305`) applies the final-union identity rule to every reader member. A writer member must exist with the same ID, the same label sequence and the same default flag.
- Rule B (`:4334`) fails on any explicit writer label, including explicit labels on the writer's default member, that selects no reader member. A label that falls through to the reader's default member does select one.
The results are: writer-only explicit case rejected, unless the reader has a default member. Reader-only case rejected. An extra label on an existing member rejected in both directions. Writer-only default member (no explicit labels) accepted. Reader-only default member rejected. A writer case whose label falls through to the reader's default is accepted, and the value is delivered in the reader's default member. For structs the same flag rejects only reader-side extras (PTW-1).

**Example:** `@appendable union UN switch(long) { case 1: long x; case 2: long y; };` `UX` adds `case 3: long z;`. `UD` adds `default: long z;` instead. Each is wrapped in an appendable struct, and the reader sets prevent_type_widening = TRUE. Writer UX / reader UN: rejected. Writer UN / reader UX: rejected. 1.3 accepts at least one of these under any reading. Writer UD / reader UN: accepted, although like UX it adds a member the reader lacks.

**Interoperability impact:** A Cyclone reader with prevent_type_widening refuses a conforming writer whose mutable or appendable union differs by one case in either direction. A peer that applies widening to struct fields only matches both. The check recurses, so a union nested anywhere in the topic type is enough to make Cyclone report the pair as incompatible (policy 24, TCE-3).

**Evidence:** `$XT13/synth/ptw/union.out`, x=2. With 11000 all pairs deliver. With 11010: SX→SN, SN→SX, SL→SN, SN→SL, SN→SD and SX→SD are rejected (policy 24, "assignability check failed ... (UNION)"). SD→SN delivers. SDX→SD (writer case 4 falls to the reader default) delivers `z = 7`, and SD→SDX is rejected. Verifier probes: `$XT13/tce/un.xml`, `$XT13/qos-verify/t.xml`, U#2 `p.xml` and `v.xml` (mutable unions, same results), `$XT13/construct-tce/p5/types.xml`, `$XT13/verify-construct/f3`. The branch-side tightening rests on a code argument: base `627373950` skipped the writer default member in the T2 loop and accepted reader labels that were a prefix of the writer's. Under prevent_type_widening, HEAD rejects both.

**Notes:** Rule A shares its line with the deliberate final-union rule of 96f943ad1 (UNION-2), so tightening the final rule also tightened this one. The defaulting rationale supports at most a presence-only check on reader-only cases (Table 19 defaults a reader-only case that the writer's discriminator selects). It supports neither the identical label sequence and default flag that Rule A demands nor Rule B, since a writer-only case is truncated, not defaulted.

#### PTW-4. A mutable writer member that is @optional, matched to a non-optional reader member, does not count as widening, although the absent value would be defaulted indistinguishably, and the runtime then drops samples without it
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | the matcher agrees with the letter of 7.6.3.4.1 (a same-ID optional writer member is "present", so no widening) but not with the rationale Cyclone follows for direction (PTW-1); at run time it is stricter than Table 19 construction (samples without the value are dropped) |
| Origin | pre-existing |
| Interop severity | low (needs the flag, a mutable type and an optionality mismatch) |
| Verification | G5#5. The spec verifier confirmed the match decision. The reproduction verifier confirmed the match decision and corrected the runtime claim: samples without the value are dropped, see PTW-2(b). Re-probed |
| Spec | 7.6.3.4.1 ([p.245](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-245)); Table 19 STRUCTURE construction ([p.83](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-83)); the appendable/final same-'optional' rule ([p.85](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-85)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:4823` (`xt_is_assignable_from_struct`: only `!match` counts) |

**Triage:** The matcher accepts this pair (`:4823` counts only a missing ID; only mutable types can have the mismatch, p.85), while the same flag at run time drops every sample that omits the value (PTW-2(b)). End to end that is wrong under every reading: the letter and 1.4 Beta 1 (7.2.5.4.3) match and deliver the Table 19 default (p.83), and the rationale refuses the match. The accept is also inconsistent with the direction Cyclone currently takes: Cyclone follows the rationale for the direction (PTW-1), and under it a non-optional reader member that the writer may omit is exactly the indistinguishable-default case, so leaning on the letter's "not present" here mixes the two readings. Some fix is needed whichever way PTW-1 goes, so this is a defect rather than an open question; only the location of the fix depends on that decision. Severity is low: it needs the flag, a mutable type and an optionality mismatch, and the data loss is counted under PTW-2(b). Action: fix Cyclone consistently with PTW-1. With the 1.4 direction, keep the matcher's accept and remove the PTW-2(b) runtime rule so an absent value yields the default. With the reader-wider direction, count "writer optional, reader non-optional" as widening in `xt_is_assignable_from_struct`, and still remove the runtime drop so matcher and deserializer agree.

**XTypes 1.3:** By the letter, widening involves only fields "not present" in the other type. A same-ID writer member that is optional is present. By the rationale, the problem is a reader that receives a default it cannot tell apart from a sent value. That is exactly what happens when the writer omits an optional value and the reader's member is non-optional (Table 19: it takes its default). Only mutable types can have this mismatch, because appendable and final types require the same optional setting.

**Cyclone:** The matcher accepts the pair. At run time the same flag makes the omitted value fatal for the sample (PTW-2(b)). So Cyclone follows neither reading end to end: the letter would deliver the default, the rationale would reject the match.

**Example:** Writer `@mutable struct W { unsigned long a; @optional unsigned long b; };`, reader `@mutable struct R { unsigned long a; unsigned long b; };`, prevent_type_widening = TRUE. Letter: match and deliver b = 0 when absent. Rationale: no match. Cyclone: match, drop samples with b absent.

**Interoperability impact:** A peer that applies the rationale rejects the pair and Cyclone accepts it, so one side matches and the other does not. A peer that follows the letter (or 1.4 Beta 1) matches and expects absent values to become defaults, which a Cyclone reader instead drops. Data loss is covered under PTW-2.

**Evidence:** `$XT13/synth/ptw/struct.out` (`MW→MR`, 11010: matched; b present delivered; b absent dropped). Also `$XT13/verify-construct/f6`.

### 3.3 Structures and general rules

This section covers the general type-system rules that apply to aggregated types as a whole: the default extensibility (7.3.1.2.1.8), explicit member defaults used in object construction (7.2.2.4.4.4.9, Table 19), `@non_serialized` members (7.2.4.4.2), delimited types and strong assignability (7.2.4.2, 7.2.4.3), well-formedness of structures and inheritance (7.2.2.4.4.4, 7.2.2.4.5), and corner cases where 1.3 is incomplete (map bounds, bitsets) or Cyclone accepts identifiers that 1.3 does not define. The only high-severity item is a Cyclone defect: idlc's FINAL default extensibility, which makes unannotated IDL fail to match peers whose compilers apply the 1.3 default. The medium items are Cyclone defects and limitations: explicit `@default` values are not applied (wrong values, same match decision), `@non_serialized` is not implemented (matching fails against a peer that implements it), a mutable struct with an empty base aborts topic creation, and an appendable union case omitted under XCDR1 drops the sample (UNION-11). Three low items come from 1.3 passages that are incomplete or contradict the rest of the spec, where Cyclone takes the coherent reading: the TypeObject cannot mark non-serialized members (AGG-6), the delimited-types list ignores the XCDR1 parameter header around optional members (AGG-7), and bitsets have no rules at all (AGG-11). The other low items are small Cyclone defects: map bounds ignored by ignore_sequence_bounds, inheritance rules not enforced for discovered types, a malformed string identifier accepted, and an inconsistency in a non-default compatibility option.

#### AGG-1. idlc gives unannotated aggregated types (and enums/bitmasks) FINAL extensibility instead of APPENDABLE
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | different default from 7.3.1.2.1.8 (FINAL instead of APPENDABLE when no extensibility is given) |
| Origin | pre-existing |
| Interop severity | high |
| Verification | spec and reproduction verifiers confirmed (S#11); a spec verifier's extra item (G2m0: enums and bitmasks default to FINAL as well) checked in tree.c and merged |
| Spec | 7.3.1.2.1.8 ([p.96](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-96)); Table 19 extensibility condition ([p.82](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-82)); 7.2.3 (enumerated types final or appendable, [p.74](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-74)) |
| Code | src/tools/idlc/libidl/src/tree.c:1822, :2527 (struct/union), :2951 (`default_enumerated_extensibility`); src/tools/idlc/libidl/src/processor.c:477-487 (`set_type_extensibility` warning); src/tools/idlc/idlc/src/idlc.c:608-611 (`-x` help text); src/core/ddsi/src/ddsi_dynamic_type.c:528, :539, :581, :592; src/tools/dyntypelib/dyntypelib.c:932 |

**Triage:** 7.3.1.2.1.8 (p.96) is unambiguous and agrees with the rest of the spec: a type whose representation does not state its extensibility is appendable, and the permitted override is an opt-in option, not a different built-in default. Enums and bitmasks may be final or appendable (7.2.3, p.74) and Tables 18/19 compare that extensibility, so the same default applies to them. idlc defaults structs, unions, enums and bitmasks to FINAL and only warns, while dyntypelib defaults to APPENDABLE, so Cyclone's own front ends also disagree. This is the most consequential entry in the section: the same unannotated IDL compiled by a compiler that follows 1.3 gives APPENDABLE types, and the extensibility-equality rule of Table 19 (p.82) makes the pair non-assignable in both directions. Action: fix Cyclone by making APPENDABLE the idlc default for structs, unions, enums and bitmasks, keeping `-x final` as the opt-in override (with `-x mutable`, enums and bitmasks should fall back to appendable); align the `dds_dynamic_type` default with dyntypelib; and document the compatibility break with existing Cyclone deployments, which is a migration cost rather than a reason to keep FINAL.

**XTypes 1.3:** If a type's representation does not indicate its extensibility kind, it "shall be considered appendable". Implementations may offer a way to override the default, for example an IDL compiler option.

**Cyclone:** Without `-x`, idlc makes every struct and union without an extensibility annotation FINAL. It only warns that "the default extensibility for these types is 'final'" and that this may change. Enums and bitmasks are FINAL unless `-x appendable` is given (with `-x mutable` they stay FINAL). The C dynamic-type API (`dds_dynamic_type_create`) also starts structs, unions, enums and bitmasks as FINAL. Cyclone's XML front end (dyntypelib, used by xmltype) does default to APPENDABLE, so Cyclone's own front ends disagree with each other.

**Example:** `struct S { long x; };` with no annotation. A conformant compiler produces an APPENDABLE TypeObject; Cyclone idlc produces a FINAL one. Under 1.3 both sides should produce the same (appendable) type. In Cyclone, the pair fails the extensibility-equality rule in both directions.

**Interoperability impact:** The same unannotated IDL, compiled with Cyclone idlc and with a peer's conformant compiler, gives non-assignable types. TYPE_CONSISTENCY reports them incompatible and no data flows. Users must pass `-x appendable` (or annotate every type) to interoperate.

**Evidence:** Code argument (tree.c:1822/2527 fall back to `IDL_FINAL`; tree.c:2951 for enums/bitmasks), the idlc help text "(default: final)", and the processor.c warning. The extensibility-equality rule itself is exercised by many existing probes (for example $XT13/structs/inh_final.xml versus inh_appendable.xml).

**Notes:** The `-x` option is a permitted override; the deviation is the built-in default. How enum extensibility is carried and compared is REP-2 (and REP-1 for enum flags 0).

#### AGG-2. An omitted non-optional member gets the implicit default (zero), never its explicit `@default` value
| | |
|---|---|
| Triage | Cyclone limitation |
| Kind | less complete than Table 19 construction and 7.2.2.4.4.4.9 (explicit `@default` not applied; implicit default used instead) |
| Origin | pre-existing |
| Interop severity | medium |
| Verification | spec and reproduction verifiers confirmed (S#12); idlc warning re-checked |
| Spec | Table 19 STRUCTURE construction ([p.83](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-83)); 7.2.2.4.4.4.9 ([p.62](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-62), [p.63](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-63)) |
| Code | src/core/cdr/src/dds_cdrstream.c:4071-4076 (`dds_stream_skip_adr_insns_default`, FIXME); src/tools/idlc/libidl/src/annotation.c:421-446 (`annotate_default`); idlc C generator warning |

**Triage:** Table 19's structure construction rule (p.83) and 7.2.2.4.4.4.9 (pp.62-63) coherently define the default of an absent non-optional member: the explicit `@default` if the type gives one, otherwise the implicit default. The reader applies its own type's default, so nothing has to travel in the TypeObject, and this is exactly what makes appendable/mutable evolution useful. Cyclone parses `@default`, but the C generator drops it with a warning and dds_cdrstream uses only implicit defaults. The match decision and instance identity are unaffected (key members cannot be absent), but whenever a narrower writer type is involved, with any peer including Cyclone itself, the application silently gets 0 instead of the declared default; the only notice is a compile-time warning. Action: fix Cyclone (feature gap) by carrying explicit defaults into the C descriptor (a default-value table referenced from the ops) and using them in `dds_stream_skip_adr_insns_default` and wherever USE_DEFAULT construction applies; until then, consider making the warning an error when `@default` is used.

**XTypes 1.3:** When a T1 object is constructed from a T2 object that lacks a non-optional T1 member, that member takes its default value. 7.2.2.4.4.4.9 defines the default as the explicit default given in the type definition (an annotation), or otherwise the implicit default of the member type (Table 9). The reader knows its own type, so the explicit default need not travel in the TypeObject.

**Cyclone:** libidl accepts `@default`, but the C generator warns that explicit defaults are not supported and drops the value. dds_cdrstream initialises every absent member with the implicit default; its FIXME says only implicit defaults are used.

**Example:** Reader `@appendable struct T { long x; @default(5) long y; };`, writer `@appendable struct T { long x; };`. 1.3: the reader sees y = 5. Cyclone: y = 0.

**Interoperability impact:** The match decision is the same, but a Cyclone reader and a conformant reader present different values for the same received sample when the writer uses an older, narrower type.

**Evidence:** $XT13/synth/probe-agg/d.idl: `build/bin/idlc -l c d.idl` warns "Explicit defaults are not supported yet in the C generator"; the generated d.c/d.h do not contain the value 12345. Not probed at run time, because the XML type syntax used by xmltype cannot express `@default`.

**Notes:** Only the C binding and dds_cdrstream were examined; other language bindings have their own serializers.

#### AGG-3. `@non_serialized` is ignored: the member is serialized, appears in the TypeObject and takes part in assignability
| | |
|---|---|
| Triage | Cyclone limitation |
| Kind | does not implement 7.2.4.4.2 / 7.3.1.2.1.14 (annotation ignored; member serialized and included in the TypeObject) |
| Origin | pre-existing |
| Interop severity | medium |
| Verification | spec and reproduction verifiers confirmed (F#0, S#13), with the caveat that the outcome against a peer depends on how that peer represents the member (see AGG-6) |
| Spec | 7.2.4.4.2 ([p.77](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-77)); 7.3.1.2.1.14 ([p.103](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-103)) |
| Code | src/tools/idlc/libidl/src/annotation.c:1149-1157 (`warn_unsupported_annotation`), :1339-1342 (registration); no handling anywhere under src/core or src/tools/xmltype |

**Triage:** 7.2.4.4.2 (p.77) and 7.3.1.2.1.14 (p.103) clearly define `@non_serialized`: the member is not serialized, is ignored for compatibility and may not be a key. Since the TypeObject has no way to mark such a member (AGG-6), the only reading coherent with the model is that a non-serialized member is absent from both the data and the TypeObject. libidl warns and drops the annotation, so Cyclone serializes the member and includes it in the TypeObject: an unimplemented annotation, not wrong assignability. Against a peer that implements it, final types differ in their member lists, and appendable types with the member before others shift implicit member IDs, so Table 19 (pp.84-85) rejects them too; only mutable or hashed-ID types match, with an extra member on the Cyclone side. The annotation is rare (which vendors implement it is not known), but where it is used communication fails outright. Action: fix Cyclone (feature gap) by implementing `@non_serialized` in idlc, leaving the member out of the ops, the key and the TypeObject while keeping it in the language struct, and rejecting it on key members (or, short of that, reject the annotation with an error instead of silently serializing the member); handle the XML `nonSerialized` attribute likewise in dyntypelib.

**XTypes 1.3:** A member annotated `@non_serialized` is left out of serialization, and non-serialized members are ignored in type compatibility checking. A member may not be both non-serialized and a key.

**Cyclone:** libidl warns "@non_serialized is currently not supported, and will be skipped in parsing" and drops the annotation. The member gets an ordinary serialization op and an ordinary TypeObject member, so it is sent, expected and compared like any other member. The assignability code is correct for the TypeObject it is given; the gap is in the IDL front end.

**Example:** `@final struct S { long a; @non_serialized long b; long c; };` compiled by a peer that omits b from both data and TypeObject ({a, c}) and by Cyclone ({a, b, c}). 1.3: the types match. Cyclone: final-struct member sets differ, so the pair is rejected. With appendable extensibility the implicit member IDs shift unless b is last, so the pair is rejected as well; mutable types (or types with hashed member IDs) can match, but Cyclone sends b and the peer does not.

**Interoperability impact:** With a peer that honours the annotation, final types do not match, appendable types match only if the member is last, and where the types do match they carry an extra member on the Cyclone side (defaulted at the peer reader; defaulted at the Cyclone reader when the peer omits it).

**Evidence:** $XT13/foundations/ns.idl and $XT13/verify-foundations/ns.idl: idlc prints the warning, and the generated code has `DDS_OP_ADR` ops for a, b and c. xmltype with final {a,c} as writer and final {a,b,c} as reader (`-x 1 -c 11001 -q type-consistency`, verify-foundations/ns.xml) is rejected.

#### AGG-4. Merged into UNION-11: an appendable union case the writer omitted is defaulted only in XCDR2; under XCDR1 the sample is dropped after the endpoints match
The agg and unions reviews reported the same deviation independently. UNION-11 carries the merged description, the evidence from both and the fix hint.

#### AGG-5. Creating a topic for a mutable struct whose base struct has no members aborts the process
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | stricter than 7.2.2.4.5 (a legal type cannot be used: topic creation aborts) |
| Origin | pre-existing |
| Interop severity | medium |
| Verification | S#17: spec verifier confirmed the abort but could not locate it; reproduction verifier corrected the scope (only MUTABLE; appendable and final empty bases work) and located it. I reproduced it with idlc-generated ops, so it is in the core, not in xmltype/dyntypelib |
| Spec | 7.2.2.4.4.2 ([p.57](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-57)); 7.2.2.4.5 ([p.63](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-63)) |
| Code | src/core/cdr/src/dds_cdrstream.c:1333-1367 (`dds_stream_get_ops_info_plc_members`), :9786-9816 (`prepare_desc_metadata`, `abort ()` at :9814); reached from src/core/ddsc/src/dds_sertype_default.c:335 and src/core/ddsc/src/dds_topic.c:646 |

**Triage:** 7.2.2.4.4.2 (p.57) and 7.2.2.4.5 (p.63) allow inheriting from any structure, including an empty one, so the type is legal under any reading and nothing in the model makes an empty mutable base special. `dds_stream_get_ops_info_plc_members` records `ops_end` at the base's `RTS` instead of after it, so `prepare_desc_metadata` finds a stray `RTS` and calls `abort ()`. This was reproduced with idlc-generated ops, so it is a core robustness bug, not an xmltype artefact, and assignability is not involved. The same path serves topics created from discovered type information, so a legal type from a peer can crash a dynamic subscriber or tool; mutable structs with an empty base are uncommon, which keeps it at medium. Action: fix Cyclone by setting `ops_end` past the `RTS` that ends an empty base PLC list, returning an error instead of calling `abort ()` on unexpected trailing ops in `prepare_desc_metadata`, and adding a regression test for a mutable struct whose empty mutable base comes last in the ops; fix the idlc C generator for empty structs separately.

**XTypes 1.3:** A structure may inherit from any structure, including one with no members. Nothing in 7.2.2.4.5 restricts an empty base.

**Cyclone:** For a mutable derived struct, the ops are `PLC; PLM|BASE -> {PLC; RTS}; ...`. When the base has no members, `dds_stream_get_ops_info_plc_members` records the end of the ops at the base's `RTS`, not after it. If that base is last in the ops array, the counted ops are one word short of `m_nops`, and `prepare_desc_metadata` treats the leftover `RTS` as trailing metadata and calls `abort ()`. Assignability (`ddsi_xt_is_assignable_from`) is not involved. Appendable and final empty bases, and empty structs without a base, work.

**Example:** `@mutable struct B0 { }; @mutable struct E3 : B0 { long x; };` 1.3: legal. Cyclone: `dds_create_topic` aborts (SIGABRT).

**Interoperability impact:** Applications cannot create a topic for such a type, so they cannot communicate with peers that use it. The same descriptor path is used when a topic is created from discovered type information (dynamic subscribers and tools), so a peer's legal type can crash such a tool.

**Evidence:** $XT13/synth/probe-agg/eb.idl, main.c, eb (idlc-generated ops; the generated header was patched only to give the empty C structs a body, see Notes): the appendable topic is created, the mutable one aborts with rc=134, backtrace `prepare_desc_metadata dds_cdrstream.c:9814` ← `dds_cdrstream_desc_init_with_nops` ← `dds_sertype_default_init` ← `dds_create_topic`. Earlier probes: $XT13/structs/empty2.xml (all mutable, rc=134) and $XT13/verify-structs-repro/f18.xml (appendable/final rc=0, mutable rc=134).

**Notes:** Separately, the idlc C generator emits an incomplete C struct for an empty struct, so a derived struct with an empty base does not compile in C. That is a language-binding issue outside this section.

#### AGG-6. 1.3 gives the TypeObject no way to mark a member non-serialized, so 7.2.4.4.2 cannot be applied to members a TypeObject contains
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | stricter than 7.2.4.4.2 only for a TypeObject that contains a non-serialized member: Cyclone counts every member present in a TypeObject, and 1.3 gives no way to mark one as non-serialized |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (F#1) |
| Spec | 7.2.4.4.2 ([p.77](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-77)); 7.3.1.2.1.14 ([p.103](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-103)); Annex B MemberFlag ([p.280](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-280)) and AppliedBuiltinMemberAnnotations ([p.288](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-288)); XML `nonSerialized` attribute ([p.267](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-267)) |
| Code | src/core/ddsi/src/ddsi_typewrap.c (`xt_valid_member_flags`, struct assignability: no non-serialized handling) |

**Triage:** 7.2.4.4.2 (p.77) says non-serialized members are ignored in compatibility checks, but MemberFlag (p.280), AppliedBuiltinMemberAnnotations (p.288) and the Minimal member details give no way to mark such a member; only the XML representation has `nonSerialized` (p.267). The TypeObject describes the serialized type and is what Minimal-based matching compares, so the only coherent representation leaves the member out, which makes 7.2.4.4.2 automatic. Counting every member that is present, as Cyclone's core does, is then correct and needs no change; Cyclone's own IDL handling is AGG-3. Action: no change in the core. Raise an OMG issue asking that non-serialized members be left out of TypeObjects (and stating whether they use up member IDs under sequential autoid), or that a MemberFlag bit be defined.

**XTypes 1.3:** Non-serialized members are to be ignored in compatibility checking. However, MemberFlag has no non-serialized bit, AppliedBuiltinMemberAnnotations carries only unit, min, max and hash_id, and Minimal member details carry no annotations at all. Only the XML type representation has a `nonSerialized` attribute. 1.3 never says how such a member appears in a TypeObject.

**Cyclone:** Every member in a received TypeObject counts in assignability. This works if peers (a) leave non-serialized members out of the TypeObject, or (c) include them as ordinary members (then every implementation compares them). It cannot work for (b), a peer that marks them with a custom annotation in the Complete TypeObject, because assignability uses the Minimal TypeObject.

**Interoperability impact:** Depends on the peer's choice; reading (a) is the one coherent with the TypeObject model, and the only one that lets 7.2.4.4.2 be honoured with Minimal-based matching. Worth an OMG issue.

**Evidence:** Spec text (Annex B MemberFlag and AppliedBuiltinMemberAnnotations); grep of src/core for non_serialized finds nothing.

**Notes:** AGG-3 covers Cyclone's own IDL handling.

#### AGG-7. APPENDABLE counts as delimited regardless of encoding; the match decision differs from the 7.2.4.2 list only for XCDR1 optional members, which a parameter header delimits
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | more permissive than the 7.2.4.2 list of delimited types for XCDR1 optional members; elsewhere the same decision, reported under a different policy |
| Origin | pre-existing |
| Interop severity | low |
| Verification | F#2 confirmed by both verifiers and re-run by me. C#5: both verifiers said "partly" (conclusion correct, explanation of where XCDR1 is refused wrong); corrected here. S#16 confirmed by both. The delimitedness part of U#14 confirmed (it applies to all appendable aggregated types, not only unions). Verifier item Cm1 merged |
| Spec | 7.2.4.2 ([p.76](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-76)); 7.2.4.3 ([p.76](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-76)); Table 17 element rules ([p.79](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-79)); Table 19 appendable/final member rule ([p.85](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-85)) |
| Code | src/core/ddsi/src/ddsi_typewrap.c:3717-3747 (`xt_is_delimited_impl`, FIXME at :3743), :3804-3818 (`xt_is_strongly_assignable_from`), :4800 (appendable/final struct members); src/core/cdr/src/dds_cdrstream.c:1408, :1441-1449, :1476-1481 (XCDR1 scope in `dds_stream_get_ops_info1`); src/core/ddsi/src/ddsi_qosmatch.c:217 (data representation checked before type consistency); src/core/ddsc/src/dds_qos.c:901-952 (reader default offers XCDR1 when allowed) |

**Triage:** 7.2.4.2 (p.76) defines "delimited" by function: the receiver can find where the object ends. The list of kinds that follows, which says appendable types are not delimited under version 1, only approximates that: under XCDR1, 7.4.1.1.5.2 (p.139) puts a parameter header carrying the length before every optional member of a final or appendable struct, so an appendable value there is delimited, and Cyclone matches it and decodes it correctly. In every other strong-assignability position cdrstream removes XCDR1 from the reader's type, so the data-representation check refuses the XCDR1 writer; the FIXME in `xt_is_delimited_impl` therefore never lets Cyclone misread data, and the only visible effect is that policy 25 is reported instead of 24 (TCE-3). That removing XCDR1 also refuses MINIMAL-equivalent XCDR1 writers is a valid choice, since 1.3 makes XCDR1 optional for readers (p.228), and belongs with the data-representation entries. Action: keep the match decision; optionally pass the writer's data representation into the type check so that policy 24 is reported, and replace the FIXME with a comment explaining why XCDR1 positions are already covered. Raise an OMG issue asking 7.2.4.2 to count XCDR1 optional members, bounded by a parameter header, as delimited.

**XTypes 1.3:** APPENDABLE types are delimited only with encoding version 2; with version 1 they are not. T1 is strongly assignable from T2 if they are MINIMAL-equivalent, or if T1 is assignable from T2 and T2 is delimited. Strong assignability is required for collection elements and for members with the same index in appendable/final structs (optional members included).

**Cyclone:** `xt_is_delimited_impl` returns true for every APPENDABLE type (`/* FIXME: && encoding == XCDR2 */`), and the type check never sees the writer's data representation. The outcome depends on where the appendable type sits:
- As a direct `@optional` member of a final/appendable struct (and an appendable base within such a scope), cdrstream keeps XCDR1 because the XCDR1 parameter header around the optional bounds the value. The default reader QoS then offers XCDR1, so an XCDR1 writer with a non-equivalent appendable member type passes both the data-representation and the type check. Cyclone matches; the literal 7.2.4.2 list rejects.
- In every other strong-assignability position (collection element, non-optional member of a final/appendable struct, also nested inside a mutable member, tail of an appendable top-level struct), cdrstream withdraws XCDR1 from the reader's type. An XCDR1 writer is then refused by the DATA_REPRESENTATION check (reported as policy 25, `DDS_DATA_REPRESENTATION_QOS_POLICY_ID`, see TCE-3), which runs before type consistency, instead of TYPE_CONSISTENCY (policy 24). The match decision agrees with the 7.2.4.2 list; only the reported policy differs.
- Where XCDR1 remains available otherwise (top-level appendable type, appendable member directly in a mutable struct, mutable types anywhere), 1.3 needs only plain assignability, so delimitedness does not matter.

**Example:** Reader `@final struct R { long x; @optional A1 m; long y; }; @appendable struct A1 { long a; };` Writer (XCDR1) `@final struct R { long x; @optional A2 m; long y; }; @appendable struct A2 { long a; long b; };` Literal 7.2.4.2 list: not assignable (A2 not delimited under XCDR1, A1/A2 not equivalent). Cyclone: matched, because the XCDR1 parameter header delimits m; data delivered and decoded correctly.

**Interoperability impact:** Against a peer that applies the 7.2.4.2 list literally (whether any does is not known), matching is asymmetric: Cyclone reports the publication/subscription as matched while the peer reports an inconsistent topic, and no data flows from a peer writer. Data is never misread, because the parameter header delimits the optional value. In the collection case, users see a DataRepresentation incompatibility instead of a type inconsistency.

**Evidence:** $XT13/foundations/delim.xml (re-run): `xmltype -x 1 -c 11001 -C -e optr.xml delim.xml D::OptW/D::OptR optw.xml` rc=0, payload contains `01 7f 08 00` (XCDR1 extended parameter header); `-q type-consistency` prints "endpoints matched, expected incompatible QoS policy 24"; D::TailW/D::TailR with `-x 1` gives "XCDR1 unavailable" (rc 77). Independent probe $XT13/verify-foundations/dl.xml (same result). Collection and nested positions: src/tools/xmltype/tests/collections (SeqAdded/SeqBase, appendable elements, `-x 1` rc 77), $XT13/verify-collections-repro/f6/ (t.xml, u.xml: top-level appendable and appendable member of a mutable struct keep XCDR1), $XT13/verify-structs-repro/f17.xml (nested appendable in appendable struct: `-x 2` matches, `-x 1` rc 77).

**Notes:** In XCDR1, 1.3 itself puts a parameter header before every optional member of a final or appendable struct (7.4.1.1.5.2, [p.139](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-139)), which makes them delimited in the functional sense of 7.2.4.2, but the list in 7.2.4.2 does not take that into account. Following the list (passing the encoding into the type check) would make Cyclone reject a pair it can decode safely; the list is what should be corrected, via an OMG issue. Matching happens before any sample is seen, and a writer has exactly one representation, so an encoding-aware check is possible in Cyclone (the writer's DATA_REPRESENTATION is known at match time). For appendable unions under XCDR1 the result is worse than a mismatch in the reported status: the endpoints match and every sample with a case the writer omitted is then dropped, see UNION-11.

#### AGG-8. Inheritance rules of 7.2.2.4.5 are not enforced for discovered types: derived keys are accepted, and a derived/base extensibility mismatch leads to inconsistent rule selection
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | more permissive than 7.2.2.4.5 (ddsi and dyntypelib accept ill-formed derived types that idlc rejects) |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (part of S#14); I additionally found that idlc rejects derived keys, so only XML/dynamic and remote types reach the ddsi code |
| Spec | 7.2.2.4.5 ([p.63](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-63)); Table 19 expansion of base types ([p.85](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-85)) |
| Code | src/core/ddsi/src/ddsi_typewrap.c:1010-1027 (`xt_resolve_valid_struct_base_type`: only checks the base is a struct), :1840-1850 (struct validation), :3469-3495 (`xt_expand_basetype` returns a copy of the root base), :3533 (`xt_struct_has_key_in_chain`), :4612 versus :4800/:4823 |

**Triage:** 7.2.2.4.5 (pp.63-64) is clear and follows from the key model: a derived struct has the base's extensibility (or none) and defines no keys, so its key is the root base's key and instance identity is preserved between base and derived types. Cyclone's components disagree on this: idlc rejects derived keys, but ddsi validation, the dynamic-type API and dyntypelib accept them, and ddsi does not compare derived and base extensibility, so after `xt_expand_basetype` the member rules follow the root base's flags while the equality check (:4612) uses the derived flags. Conforming peers never produce such types, and Table 19's key-presence check already stops mixed key sets from matching, so instance identity across peers is not at risk; but types built with Cyclone's XML front end can carry derived keys that strict peers reject. Action: fix Cyclone by rejecting, in ddsi TypeObject validation, the dynamic-type API and dyntypelib, derived structs that set IS_KEY or whose extensibility differs from the base's, matching idlc.

**XTypes 1.3:** A derived structure has the base's extensibility (or none specified), defines no key fields (so the key is that of the root base), and repeats no base member name or ID.

**Cyclone:** idlc enforces the key rule ("Derived struct is not allowed to expand on keys"), but ddsi validation does not, and dyntypelib accepts derived keys. A derived struct that adds `@key` members gets a topic key made of base and derived keys. ddsi validation also does not compare derived and base extensibility. Assignability then checks extensibility equality on the derived types (:4612), but after `xt_expand_basetype` the expanded type carries the root base's flags, so the appendable/final member rules (:4800, :4823) are chosen by the root base's extensibility.

**Example:** `struct B { @key long a; }; struct D : B { @key long b; long c; };` 1.3: ill-formed. Cyclone (XML or remote TypeObject): accepted, key (a, b).

**Interoperability impact:** Conforming peers never produce such types. Cyclone accepts and uses types that a strict peer rejects, and for mixed-extensibility hierarchies the rules applied are inconsistent.

**Evidence:** $XT13/structs/dkey.xml and $XT13/verify-structs-repro/f15.xml: derived keys (in base and derived, or only in derived) match and deliver; `-I` shows an instance keyed on (a, b). $XT13/synth/probe-agg/eb.idl (first version, with `@key` in the derived struct): idlc rejects it. The extensibility-mismatch part is a code argument; the XML front end rejects such input before it reaches ddsi.

#### AGG-9. Merged into VAL-15 and VAL-16: basic structure well-formedness is not validated (duplicate member names, member IDs above 0x0FFFFFFF, key members without must_understand)
The same gaps were reported by the TypeObject-validation review. Duplicate member names and key members without must_understand are in VAL-16, and member IDs above 0x0FFFFFFF in VAL-15; both carry this entry's evidence. Why Cyclone has to accept key members without M is REP-6.

#### AGG-10. Map bounds are never checked, even with ignore_sequence_bounds = FALSE (7.6.3.4.1 names only sequences)
| | |
|---|---|
| Triage | Cyclone defect; spec text should also be fixed |
| Kind | more permissive than the purpose of ignore_sequence_bounds; agrees with the 7.6.3.4.1 wording, which names only sequences |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (C#3) |
| Spec | 7.2.4.4.6 Table 17 MAP_TYPE row ([p.80](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-80)); 7.6.3.4.1 ([p.245](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-245)); 7.2.2.4.3 ([p.53](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-53)) |
| Code | src/core/ddsi/src/ddsi_typewrap.c:4956-4968 (TK_MAP branch of `xt_is_assignable_from_impl_body`); compare :4946 (sequence bound check) |

**Triage:** Table 17 (p.80) gives no bound condition for sequences or maps; the bound check comes only from ignore_sequence_bounds in 7.6.3.4.1 (p.245), whose wording names sequences. Elsewhere 1.3 treats maps exactly like sequences: the same construction rule (O2.length ≤ T1.length), one key-member rule for sequence or map bounds (Table 19, p.84), and the footnote to Table 17 (p.79) groups sequence, map and string bounds as the ones allowed to change. A user who sets ignore_sequence_bounds = FALSE asks to rule out readers that would have to truncate or reject data, which applies to maps exactly as to sequences, and 1.4 Beta 1 says explicitly that the option covers maps. Cyclone enforces map bounds for key members (ddsi_typewrap.c:4757) but never for ordinary map members, regardless of the flag; this is latent today because the option defaults to TRUE and Cyclone cannot create local map types. Action: fix Cyclone by applying the ignore_sequence_bounds check (and the DISALLOW treatment, via `xt_check_bound`) to the map bound in the TK_MAP branch; note the 7.6.3.4.1 wording as an OMG issue (already fixed in 1.4 Beta 1).

**XTypes 1.3:** Table 17 has no bound condition for maps; the bound appears only in construction (O2.length ≤ T1.length). The TCE option speaks only of sequence bounds (and strings have their own flag); when FALSE, sequences require L1 ≥ L2. 1.3 does not say whether ignore_sequence_bounds governs map bounds.

**Cyclone:** The map branch checks only strong assignability of key and value types; the map bound is ignored regardless of the TCE flags.

**Example:** Reader `map<long,long,2>`, writer `map<long,long,4>` (or unbounded), ignore_sequence_bounds = FALSE. Cyclone: assignable. With the option applied to maps, as the rest of 1.3 implies and 1.4 Beta 1 states: not assignable.

**Interoperability impact:** Negligible today: Cyclone cannot create local map types (ddsi_typebuilder.c:698/:980 and dds_dynamic_type.c:237 return UNSUPPORTED), so map-against-map comparisons arise only with remote types and a future front end.

**Evidence:** $XT13/collections/probe.c and $XT13/verify-collections-repro/c/mp.c: with ignore_sequence_bounds = false, map<i32,i32,2> ← map<i32,i32,4> ACCEPT, ← unbounded ACCEPT; control seq<i32,2> ← seq<i32,4> REJECT (BOUND).

#### AGG-11. 1.3 has no assignability or delimitedness rule for bitsets; Cyclone accepts only equivalent bitsets
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | 1.3 gives no rule; Cyclone requires MINIMAL-equivalence (identical layout) and treats bitsets as not delimited |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (F#9); the "not delimited" part cannot be observed, because non-equivalent bitsets are never assignable |
| Spec | 7.2.4 ([p.74](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-74)); 7.2.4.2 ([p.76](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-76)); Figure 16 and 7.2.2.4.4.1 ([p.56](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-56)); Table 19 ([p.82](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-82)) |
| Code | src/core/ddsi/src/ddsi_typewrap.c:1938-1945 (validation FIXME), :4911-4976 (no bitset case), :3700-3706 (`xt_get_extensibility` returns 0) |

**Triage:** 1.3 contradicts itself on bitsets: Figure 16 (p.56) puts BITSET_TYPE among the aggregated types, but 7.2.2.4.4.1 lists only structures, unions and annotations; Table 19 has no bitset row, 7.2.4.2 does not cover bitsets, and BitsetTypeFlag is unused, so a bitset has no extensibility and behaves as a final type of fixed layout. 1.4 Beta 1 adds no rule either. The natural rule for such a type is identical layout, which is Cyclone's rule (assignable only when MINIMAL-equivalent), so it never accepts data it would misread; a more permissive rule modelled on bitmasks would be new design, not a reading of 1.3. Bitset TypeObjects are validated without holder-type or bit-position checks (FIXME at ddsi_typewrap.c:1938), but that is a validation gap that belongs with the VAL entries and does not affect this assignability decision. Action: no change to assignability; track holder-type, bit-position and bitcount validation of bitset TypeObjects under the VAL entries; raise an OMG issue asking whether a bitset is an aggregated type and what its assignability and delimitedness rules are.

**XTypes 1.3:** is-assignable-from is said to be defined for every pair of types, and Figure 16 lists BITSET_TYPE among the aggregated types. The text right below the figure (7.2.2.4.4.1) contradicts that: it names only three kinds of aggregated types, structures, unions and annotations. Table 19 has rows only for unions and structures, and 7.2.4.2 does not list bitsets among delimited types although their size is fixed. An OMG issue would need to settle both whether a bitset is an aggregated type and which assignability and delimitedness rules apply to it.

**Cyclone:** Bitset TypeObjects pass validation without holder or bit-position checks. Two bitsets are assignable only via the MINIMAL-equivalence shortcut; otherwise the result is INCOMPATIBLE_TYPE. Cyclone's IDL and XML front ends cannot produce bitsets.

**Interoperability impact:** Changing a bitset in a peer's type (for example adding a field) makes the containing types non-assignable in Cyclone. Another implementation might invent a more permissive rule (treating a bitset like a bitmask or a final struct), but 1.3 provides none.

**Evidence:** $XT13/verify-foundations/xtprobe.c: Minimal TypeObjects for bitset{3} and bitset{3,2} validate; assignable 0 in both directions, 1 for identical bitsets, 0 for appendable structs containing them.

#### AGG-12. TypeIdentifiers with discriminator TK_STRING8/TK_STRING16 (0x20/0x21) are accepted as unbounded strings
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | more permissive than Table 29 and the Annex B TypeIdentifier (accepts an identifier 1.3 does not define) |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (F#10) |
| Spec | 7.3.4.2 Table 29 ([p.124](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-124)); Annex B TypeIdentifier ([p.284](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-284)) |
| Code | src/core/ddsi/src/ddsi_typewrap.c:2404-2409 (`ddsi_xt_type_init_impl`), :1980 (validation, no checks), :523 (`ddsi_typeid_compare_acflag`) |

**Triage:** Table 29 (p.124) and the Annex B TypeIdentifier (pp.284-286) identify strings only by TI_STRING8/16_SMALL/LARGE, which carry a bound; TK_STRING8/16 (0x20/0x21) are TypeKinds, not TypeIdentifier discriminators, and a discriminator without a case of its own falls into the extension branch. There is no coherent reading in which 0x20/0x21 means an unbounded string, yet `ddsi_xt_type_init_impl` takes any discriminator ≤ TK_STRING16 as primitive-like and validation lists TK_STRING8/16 without checks. Conforming peers never send this, and since it reads as unbounded it can only make a bounded local reader reject the writer, so there is no data-misreading risk: a validation gap that gives meaning to malformed input. Action: fix Cyclone by treating only primitive TypeKinds as discriminator-only identifiers and rejecting 0x20/0x21 (and other non-primitive kinds in that range) in `ddsi_xt_type_init_impl` and validation.

**XTypes 1.3:** Only primitive TypeKinds are fully described by the discriminator. Strings are identified by TI_STRING8/16_SMALL/LARGE carrying a bound; the TypeIdentifier union has no case for the string TypeKinds.

**Cyclone:** Any discriminator ≤ TK_STRING16 is treated as primitive-like. A 0x20/0x21 identifier becomes a string type without a bound (unbounded), passes validation, and compares equal to any other identifier with the same discriminator.

**Interoperability impact:** None with conforming peers; a malformed identifier is accepted as an unbounded string instead of being rejected.

**Evidence:** $XT13/verify-foundations/xtprobe.c: a struct member TI with `_d = TK_STRING8` validates; reader {TK_STRING8} is assignable from writer {string<200>} with ignore_string_bounds = false, and reader {string<5>} is not assignable from it.

#### AGG-13. With AllowInvalidTryConstruct, try-construct bits 00 are normalized to DISCARD in plain collection headers but not in map key flags
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | inconsistent within Cyclone's non-default AllowInvalidTryConstruct option (1.3 makes the 00 flags invalid altogether) |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (C#7) |
| Spec | Annex B CollectionElementFlag / MemberFlag TRY_CONSTRUCT1/2 ([p.280](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-280)); 7.3.4.7 ([p.129](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-129)) |
| Code | src/core/ddsi/src/ddsi_typewrap.c:377-399 (`plain_collection_header_compare`), :580-581 and :590-591 (map key_flags compared raw), :1575-1611 (`xt_valid_member_flags`) |

**Triage:** Try-construct bits 00 are invalid in 1.3 (Annex B, p.280; 7.3.4.7, p.129); Cyclone rejects them by default, and `Compatibility/AllowInvalidTryConstruct` is a deliberate workaround for peers that emit them anyway. Within that workaround Cyclone is inconsistent: `plain_collection_header_compare` rewrites 00 to DISCARD in element_flags for assignability checks, but map key_flags are compared raw (ddsi_typewrap.c:580-581, :590-591), so the same difference is equivalent in one position and not in another. This is a bug in Cyclone's own compatibility rule with no spec basis. It is latent today (non-default option, a peer emitting invalid flags, and maps, which Cyclone cannot create as local types), so the severity is low at most. Action: fix Cyclone by applying the same 00-to-DISCARD normalisation to map key_flags (and any other flag field compared in `ddsi_typeid_compare_acflag`) when `is_assignability_check` is set.

**XTypes 1.3:** Try-construct bits 00 are invalid. Equivalence is equality of TypeIdentifiers.

**Cyclone:** By default, validation rejects 00. With `Compatibility/AllowInvalidTryConstruct` set, `ddsi_typeid_compare_acflag` (used by the MINIMAL-equivalence step of strong assignability and by DISALLOW_TYPE_COERCION) rewrites 00 to DISCARD in `PlainCollectionHeader.element_flags`, but compares map `key_flags` raw. Two plain identifiers differing only in 00 versus DISCARD count as equivalent for element flags, but not for map key flags.

**Example:** seq<seq<FS>> (FS final, so equivalence decides) with inner element_flags 00 at the reader and DISCARD at the writer: accepted. seq<map<i32,FS>> with key_flags 00 versus DISCARD: rejected.

**Interoperability impact:** Only with the non-default option and peers that emit invalid flags; the inconsistency can make otherwise identical map types fail to match.

**Evidence:** $XT13/verify-collections-repro/c/mp.c with AllowInvalidTryConstruct: seq<seq<FS>> 00 vs DISCARD ACCEPT (control USE_DEFAULT vs DISCARD REJECT); seq<map<i32,FS>> key_flags 00 vs DISCARD REJECT. Without the option, `ddsi_xt_validate` returns -3 for 00 flags.

### 3.4 Key members: Table 19 key rules, KeyErased, KeyHolder

This section covers the key conditions in the STRUCTURE_TYPE row of Table 19, the KeyErased and KeyHolder projections (7.2.2.4.6 and 7.2.2.4.7), the restrictions on key member types (7.2.2.4.4.4.8), and how all of these interact with the TypeConsistencyEnforcement bound flags. The guiding principle is the global data space: only the topic type's key identifies instances, and every writer instance must map to exactly one reader instance, with distinct writer instances kept distinct (the note on p.85 promises this, but the 1.3 rules do not fully deliver it). For the topic type, c7c804486 implements that principle as a recursive "faithful key" check: key bounds are enforced whatever the TCE flags say (KEY-1), the key rules apply at every depth of the key (KEY-2, KEY-3, KEY-8, KEY-9), key designations must agree (KEY-4), and a key-discriminator union is compared by its discriminator only (KEY-10). These differ from individual 1.3 sentences, but each time the sentence is the defective part (unqualified bound flags, key rules stated only for direct members, no key-designation rule, a self-contradictory KeyHolder construction), so Cyclone needs no change there and OMG issues are worth raising. Outside the topic key, where keys identify nothing, Cyclone is inconsistent: edc118d97 drops the enumerated-literal rule (KEY-6, coherent), but the key-bound and KeyHolder rules, a key-count pre-check and the inheritance handling of KeyErased and KeyHolder remain (KEY-5, KEY-7, KEY-11, KEY-12, KEY-13). Those are Cyclone defects, mostly over-rejections without any data hazard. KEY-14 and KEY-15 are real choices on which types may contain keys, where 1.4 Beta 1 picked a different reading than Cyclone, and KEY-16 is an editorial gap in the list of key types.

Unless stated otherwise the probes ran `xmltype -c 11001`, i.e. ALLOW_TYPE_COERCION with ignore_sequence_bounds, ignore_string_bounds and force_type_validation TRUE. "Rejected" means the endpoints reported type-consistency incompatibility. All code references are to src/core/ddsi/src/ddsi_typewrap.c at edc118d97 unless another file is named.

#### KEY-1. String and sequence key bounds are enforced even when ignore_string_bounds / ignore_sequence_bounds is TRUE (the default)
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | stricter than the 7.6.3.4.1 ignore_string_bounds / ignore_sequence_bounds sentences for key members; agrees with the Table 19 key-bound bullets, which do not mention the flags |
| Origin | pre-existing for direct key members (627373950:ddsi_typewrap.c:4467-4472, 4494-4503). c7c804486 extends it to deeper key positions (KEY-2) |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (F#3, S#8, Q#11). Both foundations verifiers noticed the sequence-key half separately (Fm0, Fm4), and a probe confirmed it. Origin corrected: Q#11 listed it as this branch only, but the direct-member check predates the branch |
| Spec | 7.2.4.4.8 Table 19 string, sequence/map key bullets ([p.84](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-84)); 7.6.3.4.1 ignore_sequence_bounds, ignore_string_bounds ([p.245](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-245)); 7.6.3.4.2 Step 1 ([p.246](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-246)); Table 16 has no string-bound rule ([p.78](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-78)) |
| Code | src/core/ddsi/src/ddsi_typewrap.c: xt_is_assignable_from_struct, non-topic branch :4741 (string), :4752 (sequence); xt_key_faithful_body :4572 (string), :4581 (sequence); xt_check_bound :3547. The ordinary rules at :4923, :4928 and :4946 do consult the flags |

**Triage:** within the topic key, a writer string or sequence longer than the reader bound can only be dropped or trimmed: dropping loses the instance and trimming merges instances. That contradicts the Table 19 note promising a key mapping without aliasing (p.85) and 7.2.2.4.4.4.8, which puts the whole value in the key (p.62). The defective text is the unqualified flag wording of 7.6.3.4.1 (p.245), not the key bullets (p.84); 1.4 Beta 1 sets both flag defaults to false while keeping the key bullets (README M1). The non-topic-key branch (ddsi_typewrap.c:4741, :4752) enforces bounds on keys that identify no instance; that part is a Cyclone defect and belongs to KEY-7. Action: no change for topic-key members. Optionally raise an OMG issue so that 7.6.3.4.1 says the bound flags do not apply to key members. Fix the non-topic-key branch under KEY-7.

**XTypes 1.3:** Table 19 requires reader length >= writer length for a string, sequence or map key member, and does not mention QoS. 7.6.3.4.1 says that when the flags are TRUE, which is the default, bounds are "not considered as part of the type assignability". It makes no exception for keys, and Step 1 says assignability takes the flags into account. Two readings of the text are possible: (a) the key bullets are structural rules that the flags leave alone; (b) the flags remove every bound comparison, and an over-long key is handled when the sample is constructed. Only (a) is coherent with the model: under (b) an over-long key value is either dropped (the instance is lost) or trimmed (distinct writer instances merge).

**Cyclone:** takes reading (a). Bounds of string and sequence key members are compared without consulting `tce`, and an unbounded writer against a bounded reader is rejected. This applies to the topic type's key members, to key members of nested key structs (including every member of a keyless struct used as a key, as KeyHolder implies), and to key members of keyed structs outside the topic key (KEY-7; there the keys identify no instance, so enforcing their bounds is part of the KEY-7 defect). Non-key bounds follow the flags.

**Example:** writer `struct T { @key string<10> k; }`, reader `struct T { @key string<5> k; }`, default TCE. Reading (b): assignable. Cyclone: rejected, "key incompatible". The same holds for `@key sequence<long,8>` read as `@key sequence<long,2>`.

**Interoperability impact:** raising a key string bound is a common evolution. A Cyclone reader reports the pair as incompatible (policy 24, see TCE-3). A peer that implemented reading (b) literally would match and then lose or merge instances whose key exceeds the reader bound; with peers that keep key bounds, the outcomes agree.

**Evidence:** `$XT13/foundations/keystr.xml` and `keystr2.xml`: TopW->TopR, TopWU->TopR (unbounded writer), NestW->NestR, NestMW->NestMR (keyless key struct) and NkW->NkR are all rejected. `$XT13/verify-foundations/ks.xml`: TW/TR, TWU/TR, NestW/NestR and OutW/OutR are rejected, while the non-key control NW/NR is accepted. `$XT13/verify-foundations/mn.xml` SW->SR (`sequence<long,8>` key into `<long,2>`, `-x 2`): rejected. `$XT13/verify-structs-repro/f9.xml`: rejected both as sequence-element structs and as topic types. `$XT13/tce/nm.xml` and `$XT13/qos-verify/t.xml` with `-c 11000`: key pairs rejected, non-key pairs accepted. The fixture key_mapping_sequence_bound_ignored (src/tools/xmltype/tests/key_mapping/CMakeLists.txt:48) depends on this behaviour.

**Notes:** the topic-key check lives in two places (the direct member check and xt_key_faithful_body, KEY-2); any OMG resolution that changed this would have to be applied to both.

#### KEY-2. In the topic key, bound and enum-literal checks are applied below the direct key member: key collection elements and union arms
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | stricter than the letter of Table 19, whose bound and enum-literal key bullets cover only the direct key member |
| Origin | this branch, deliberate (c7c804486) |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (F#4, C#0, the arm part of U#8, the collection part of E#11). Precision from the collections repro verifier (Cm4): the enum-element part differs from the letter only for appendable or mutable enums, because final enums with different literals fail Table 18 anyway |
| Spec | Table 19 key bullets ([p.84](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-84)); 7.2.2.4.6 KeyErased, defined for aggregated types only ([p.64](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-64)); Table 17 element rule ([p.79](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-79)); Table 18 ([p.81](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-81)); 7.6.3.4.1 ([p.245](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-245)) |
| Code | src/core/ddsi/src/ddsi_typewrap.c: xt_key_faithful_body :4553-4604 (enumerated :4564-4569, string :4570-4575, sequence :4580-4586, element recursion :4598-4602); xt_union_key_arm_assignable :4352-4382; topic_key branch of xt_is_assignable_from_struct :4709-4733 |

**Triage:** 7.2.2.4.4.4.8 puts every element of a key array or sequence in the key (p.62), and KeyHolder of a union with a non-key discriminator is the whole union, so the selected arm is key data too (7.2.2.4.7, p.66). The Table 19 bound and literal bullets cover only direct members (p.84); under the ordinary rules a narrower element or an extra appendable enum literal inside the key would alias or drop writer instances, which the p.85 note forbids. Applying the direct-member key rules at every depth of the topic key, as xt_key_faithful_body does, is the reading consistent with the model. Try_construct evolution is meant for ordinary data, and Table 19 already overrides it for direct enum keys. Action: no change in Cyclone. OMG issue: the Table 19 key rules should apply recursively to every value that 7.2.2.4.4.4.8 places in the key.

**XTypes 1.3:** the string, enumerated and sequence/map bullets apply to the key member m2 itself. An element of a key array or sequence is reached only through `KeyErased(m1.type)` is-assignable-from `KeyErased(m2.type)`. KeyErased leaves a collection unchanged, so Table 17 strong assignability applies, together with Table 16 and Table 18. Under those rules bounds follow the flags, and an appendable enum may have extra writer literals. A union arm in a key is constrained by the per-value bullet, `KeyHolder(m11.type)` assignable from `KeyHolder(m22.type)`. For a non-aggregated arm that is the ordinary rule, since KeyHolder is formally undefined there.

**Cyclone:** for every key member of the topic type, the key path recurses into array and sequence elements and into union arms (for unions whose discriminator is not a key). At every depth it requires the reader string bound and reader sequence bound to be >= the writer's, whatever the flags, and it requires every writer enum or bitmask value to be valid at the reader. The bound check on a direct key sequence agrees with Table 19 (subject to KEY-1); the checks on elements and arms go beyond its wording and fill the gap described in the triage.

**Example:** reader `struct T { @key string<5> ids[2]; }`, writer `struct T { @key string<9> ids[2]; }`, default TCE. Letter of 1.3: assignable. Cyclone: rejected (path `.[id=0][]`). The same applies to `@key sequence<string<9>>` against `sequence<string<5>>`, `@key sequence<sequence<long,4>>` against `sequence<sequence<long,2>>`, `@key E3 tags[2]` against `@key E2 tags[2]` (appendable, E3 = E2 plus one literal), and a key union member whose arm is `string<8>` at the writer and `string<4>` at the reader.

**Interoperability impact:** a writer type that widens a string or enum inside a key collection or key union arm matches under the letter of Table 19 but not with a Cyclone reader; a peer that matched such a pair would drop or alias the writer instances whose key values the reader cannot represent. The reverse direction matches.

**Evidence:** `$XT13/foundations/keystr3.xml`: ArrW/ArrR, SeqW/SeqR and UW/UR are rejected. `$XT13/verify-foundations/ks.xml` (`-x 2`): AW/AR, SW/SR and UW/UR are rejected, while the non-key union UNW/UNR is accepted. `$XT13/collections/probe.c` (direct calls to ddsi_xt_is_assignable_from): the five element cases are rejected with KEY_INCOMPATIBLE, and the direct sequence-bound control behaves as 1.3 requires. `$XT13/verify-collections-repro/f1/t.xml` and `te.xml`: all rejected, while the reverse pairs and the keyless control match. `$XT13/verify-unions-spec/q.xml` Q::SUSW/Q::SUSR and `$XT13/unions-verify/k.xml` K::SS8/K::SS4 (string arm): rejected. `$XT13/unions-verify/k3.xml` K3::S3/K3::S2 (enum arm): rejected, but matched when the member is not a key. Fixtures key_mapping_enum_sequence and key_mapping_string_case.

**Notes:** the commit says the XTypes key rules "only cover the direct key members of a struct". That is only partly right: 1.3 does recurse into struct and union key members through KeyHolder. Collection elements and non-aggregated arms, however, are outside the wording of Table 19, even though 7.2.2.4.4.4.8 makes them part of the key.

#### KEY-3. In the topic key, every writer discriminator value of a key union must be valid at the reader, including values that select no case
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | stricter than the Table 19 UNION_TYPE row and the per-value union key bullet, which state no literal rule for key discriminators |
| Origin | this branch, deliberate (c7c804486) |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (U#7, the discriminator part of U#8). For E#11 example (c) the spec verifier noted that a writer value that does select a writer case with no reader counterpart is rejected by 1.3 as well |
| Spec | Table 19 UNION_TYPE row ([p.82](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-82), [p.83](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-83)); STRUCTURE_TYPE structure/union and union key bullets ([p.84](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-84), [p.85](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-85)); 7.2.2.4.7 ([p.66](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-66)) |
| Code | src/core/ddsi/src/ddsi_typewrap.c: ddsi_xt_is_assignable_from :5185-5193 (union topic type); xt_key_faithful_union :4527-4550; xt_writer_invalid_value_count :4015 |

**Triage:** a key discriminator is the instance key (p.62), and in a key union with a non-key discriminator KeyHolder(U) = U, so the discriminator is key data as well (p.66). A writer discriminator value unknown to the reader is either discarded (the instance is lost) or, with a default, mapped onto the default's instance (aliasing). For enumerated key members the struct row forbids exactly this with the literal-subset rule, regardless of try_construct (p.84); the union row's omission of that rule (p.82) is a gap, and Cyclone fills it as the p.85 note requires. Whether the extra value selects a case does not matter. Action: no change in Cyclone. OMG issue: add the enumerated-key literal rule for key discriminators and for discriminators of unions used as keys.

**XTypes 1.3:** for a union topic type with a key discriminator, the union row requires only that both discriminators are keys (or neither is) and that the discriminators are strongly assignable. For a struct key member of union type with a non-key discriminator, KeyHolder is the union itself, so the ordinary union rules apply, and the per-value bullet constrains only writer values that select a writer member. A writer value unknown to the reader goes through the discriminator's TryConstruct at run time, which either discards the sample (losing the instance) or substitutes the default (merging it into another instance).

**Cyclone:** in both cases the discriminator goes through the key path, and every writer enum value must be valid at the reader (xt_writer_invalid_value_count == 0). This holds even when the extra writer literal selects no case, and even when the reader discriminator has `@try_construct(USE_DEFAULT)`.

**Example:** reader `@appendable union U switch(@key E2) { case A: long a; }`, writer the same with `switch(@key E3)` (E3 = E2 plus C), as topic types. Letter of 1.3: assignable. Cyclone: rejected (path `.<discriminator>`). Likewise `struct T { @key U k; }` with a non-key discriminator, E2 against E3, cases A and B only: letter of 1.3 assignable, Cyclone rejected.

**Interoperability impact:** after an enum literal is added to the discriminator of a keyed union topic, or of a union used as a key member, Cyclone readers refuse to match the new writer type. A peer following the letter matches and then loses or aliases the instances that carry the new literal.

**Evidence:** `$XT13/unions/q.xml` Q::UKER/Q::UKEW: rejected, reverse accepted. Q::SNKW/Q::SNKR: rejected on the discriminator enum. `$XT13/unions-verify/k.xml`: K::TU3/K::TU2 is rejected for appendable and mutable unions and with reader TC=use_default, and matches with DK=false. K::NS3/K::NS2 is rejected, and matches with MK=false. Fixtures key_mapping_discriminator and key_mapping_topic_key_discriminator.

#### KEY-4. A member of the topic struct must be a key on both sides or on neither
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | stricter than the Table 19 key-presence bullet, which requires only that a key member exist on the other side |
| Origin | this branch, deliberate (c7c804486) |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (S#2) |
| Spec | Table 19 key-presence bullet and the note on faithful key transformation ([p.84](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-84), [p.85](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-85)) |
| Code | src/core/ddsi/src/ddsi_typewrap.c:4709-4717 (`if (m1_k != m2_k)` at :4714, topic_key branch) |

**Triage:** Table 19 only requires that a key member on either side exist on the other (p.84), not that it also be a key there. The letter therefore admits a writer keyed on {a} with a reader keyed on {a,b}, or a keyed/keyless pair, which splits or merges writer instances, contrary to the p.85 note. README M2 records the same gap, and it persists in 1.4 Beta 1. Requiring identical key designation is the only rule that preserves the instance mapping in both directions; refusing such pairs is the safe outcome with any peer. Action: no change in Cyclone. OMG issue: corresponding topic-type members must agree on key designation, recursively for nested key structs.

**XTypes 1.3:** a member marked key on either side must exist on both sides. No bullet compares key designations. The note claims the rules make the key mapping faithful, but no rule enforces that.

**Cyclone:** for the topic-type pair, a matched member whose key flag differs between the two sides is rejected, so the key sets must be identical. A keyed writer type and a keyless reader type (or the reverse) that share the key members as ordinary members are rejected for the same reason. Before the branch the latter was already rejected by the count check (KEY-5); pairs with equal counts but different sets used to pass.

**Example:** reader `@mutable struct R { @key long a; @key long b; long c; }`, writer `@mutable struct W { @key long a; long b; @key long c; }`. 1.3 by the letter: assignable. Cyclone: rejected, "key annotation differs".

**Interoperability impact:** a peer following the letter would match these pairs and then merge or split instances; Cyclone refuses to match, which is the safe outcome. For keyed against keyless topic types, other DDS-level checks (topic kind, entity kinds) may already keep peers apart.

**Evidence:** `$XT13/structs/ktop.xml` with `-E RB=true -E WC=true`: rejected at member id 2. `$XT13/verify-structs-repro/f2.xml` (topic types ER/EW): rejected at member id 2. Fixture key_mapping_swapped_key.

#### KEY-5. A struct pair whose numbers of key members differ is rejected even when every key member exists on both sides
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | stricter than the Table 19 key-presence bullet, and not equivalent to it (differing counts are rejected, equal counts with different sets are accepted) |
| Origin | pre-existing (627373950:ddsi_typewrap.c:4414) |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (S#1). Further verifiers traced to this check the rejections cited in C#2 (KEY_DIFFERS), S#5 (keys {a} against {a,b}) and U#11 (case struct keyed on one side only) (Cm0, Sm4, and the U#11 spec verifier) |
| Spec | Table 19 key-presence bullet ([p.84](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-84)) |
| Code | src/core/ddsi/src/ddsi_typewrap.c:4632-4660 (t1_nkeys, t2_nkeys, `if (t1_nkeys != t2_nkeys)`, DDSI_NONASSIGN_KEY_DIFFERS) |

**Triage:** the key-count pre-check (ddsi_typewrap.c:4651-4660) is presented as a shortcut for the presence bullet, but it is not equivalent to it, and no coherent reading produces its outcome. Under the letter only presence matters (p.84); under the model reading (KEY-7) keys outside the topic key identify nothing and are erased; both accept {a} against {a,b} when b exists on both sides, which Cyclone rejects. If nested keys did matter for identity (KEY-4's logic), the sets would have to be equal and {a,b} against {a,c} rejected, yet Cyclone accepts that. It also contradicts Cyclone's own commit and code comments, which say these structs keep the XTypes rules or are ordinary data; for the topic type KEY-4 already subsumes the check. Consequence: a nested keyed struct (sequence element, union case, appendable/final member) whose key set evolves is refused, with no data hazard involved. Action: remove the `t1_nkeys != t2_nkeys` test; outside the topic key apply whatever KEY-7 settles (preferably KeyErased, i.e. no key checks); correct the comment at :4647-4650 and the edc118d97/c7c804486 description.

**XTypes 1.3:** the only presence condition is that a key member of either type has a member with the same ID in the other type. Nothing requires equal key flags or equal key counts.

**Cyclone:** before comparing members, it counts IS_KEY members after base expansion and rejects the pair if the counts differ. The check covers every struct pair compared outside the topic key: collection elements, union case types, and member types that appendable or final structs compare by strong assignability (KEY-7). Outside the topic key, equal counts with different sets ({a,b} against {a,c}) are accepted, so only the count decides. For the topic type, KEY-4 now subsumes the check.

**Example:** `struct ER { @key long a; long b; }` and `struct EW { @key long a; @key long b; }` (mutable). Reader `TR { @key long id; sequence<ER> s; }`, writer `TW { @key long id; sequence<EW> s; }`. 1.3 (any reading): assignable. Cyclone: rejected (path `.[id=2][]`).

**Interoperability impact:** an evolution that adds or removes `@key` on a member of a struct used inside sequences or unions is accepted by a peer following either the letter or the KeyErased reading, and rejected by Cyclone.

**Evidence:** `$XT13/structs/kseq.xml`: keys {a} against {a,b} rejected, keys {a,b} against {a,c} matched (rc=0). `$XT13/verify-structs-repro/f2.xml`: keys {a} against {a,b} rejected in both directions, keyed against keyless element rejected, {a,b} against {a,c} delivered. `$XT13/verify-collections-repro/f3/t.xml`: SeqN/SeqK rejected in both directions, while the direct members DirN/DirK match. `$XT13/verify-structs-repro/f6.xml`: NR{@key a; b} against NW{@key a; @key b} rejected under appendable and final outer types. `$XT13/unions-verify/k.xml` K::CS3/K::CS2 with IK3=false: rejected.

**Notes:** the code comment calls the count test a pre-processing step for the presence rule ("trivially false"). It is not: two types can have different key counts while every key member exists on both sides. The fix is to drop the count test outside the topic key. The commit message of c7c804486 says structs outside the topic key "keep the XTypes rules as written", which is inaccurate because of this check and KEY-6 (KEY-6 itself is a coherent departure from the letter). The code comment at `src/core/ddsi/src/ddsi_typewrap.c:4737-4739` ("keeps the rules of Table 19 except for the enum literal rule") has the same inaccuracy: it leaves out the key-count check (Sm5).

#### KEY-6. Outside the topic key, the enumerated key-literal rule is not applied (keyed structs as collection elements, union cases, appendable/final member types)
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | more permissive than the letter of the Table 19 enumerated-key bullet, which, with KeyErased missing in these positions, reaches nested keyed structs too (for bitmask key members, see KEY-9) |
| Origin | this branch, deliberate (edc118d97) |
| Interop severity | low |
| Verification | confirmed by spec and reproduction verifiers for C#1, E#12, S#4 and U#11 (part 1). For F#6 the spec verifier gave 'partly': clear for enums, but for bitmasks it depends on whether bit flags count as "literals" (KEY-9). The F#6 claim that writing k=5 times out could not be reproduced, because xmltype refuses to build that sample; the claim about the match is unaffected |
| Spec | Table 19 enumerated-key bullet ([p.84](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-84)); Table 17 ([p.79](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-79)); 7.2.4.3 ([p.76](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-76)); Table 19 UNION_TYPE per-label bullets ([p.82](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-82)) |
| Code | src/core/ddsi/src/ddsi_typewrap.c:4736-4749 (non-topic branch, comment "Not applied: For any enumerated key member ..."); the topic path keeps the check at :4564-4569 |

**Triage:** only the topic type's key identifies instances (7.2.2.4.4.4.8, p.61-62), and the general member bullet's use of KeyErased (p.84; 7.2.2.4.6, p.64) shows that nested keys outside the topic key are not meant to constrain assignability. That KeyErased is missing for collection elements, union cases and the appendable/final strong-assignability path is an omission in 1.3. Dropping the enum-literal rule there, so that an unknown writer literal falls to try_construct, is the intended evolution behaviour for ordinary data. The real defect is that the treatment is incomplete: string and sequence key bounds, KeyHolder and the count check still apply in the same positions, which belongs to KEY-7. Action: no change for this rule. Complete the same treatment for the other nested key rules under KEY-7, and raise the OMG issue (apply KeyErased everywhere outside the topic key) together with KEY-7.

**XTypes 1.3:** for an enumerated key member, every literal of the writer type must appear in the reader type. The rule applies to every struct pair compared. KeyErased is not applied to collection elements, union case types, or appendable/final member types (KEY-7), so under the literal reading the rule applies there too.

**Cyclone:** in the non-topic branch the string, sequence and KeyHolder key rules apply, but the enumerated-literal rule is skipped. An unknown writer literal is then handled by `@try_construct`, as for any enum member (DISCARD by default, or USE_DEFAULT). Inside the topic key the rule still applies (KEY-2).

**Example:** `enum E2 {A,B}`, `enum E3 {A,B,C}` (appendable). Reader `struct T { @key long id; sequence<S2> s; }` with `S2 { @key E2 k; long v; }`, writer the same with `S3 { @key E3 k; long v; }`. Letter of 1.3: not assignable. Cyclone: assignable.

**Interoperability impact:** a peer following the letter rejects the pair while Cyclone matches it; that rejection stems from the missing KeyErased (KEY-7), not from any identity concern, since S2.k identifies no instance. Cyclone-side behaviour is safe for data: an element carrying C is discarded or defaulted per the element's try-construct.

**Evidence:** `$XT13/verif-found/ek.xml` K::W/K::R: matched, while the topic-level pair K::S3/K::S2 is rejected. `$XT13/verify-collections-repro/f2/t.xml` Seq3->Seq2 and Arr3->Arr2: matched and delivered. `$XT13/structs/kenum.xml` and `$XT13/verify-structs-repro/f5.xml`: matched and delivered (rc=0), while SW/SR as topic types are rejected. `$XT13/verify-foundations/bma.xml` SW->SR (bitmask key): delivered. `$XT13/unions-verify/k.xml` K::CS3/K::CS2 (case struct): matched. `$XT13/collections/probe.c`: ACCEPT. Fixtures key_mapping_outside_key_enum and key_mapping_outside_key_enum_default (enum-keys-d.xml to enum-keys-default.xml: D delivered as A).

**Notes:** the edc118d97 message is accurate and makes no claim of conformance. It also removes an older bug in which bitmask key members were read through the enum representation (627373950, around :4474-4489).

#### KEY-7. Cyclone applies KeyErased only through the general member bullet, so nested key rules still apply in collection elements, union cases and appendable/final members, although those keys identify no instance
| | |
|---|---|
| Triage | Cyclone defect; spec text should also be fixed |
| Kind | follows the letter of Table 19 (KeyErased only in the general member bullet); stricter than the reading that erases keys wherever a nested type is compared outside the topic key |
| Origin | pre-existing |
| Interop severity | low |
| Verification | merges C#2 (spec verifier: 'partly'), S#5 (spec and repro verifiers: 'partly') and the reading part of U#11 (spec verifier: 'partly'). Corrected: the add/remove-`@key` examples of C#2 and S#5 do not show this ambiguity, because 1.3 accepts them under both readings and Cyclone rejects them only through KEY-5. Re-probed here with a KeyHolder example that is independent of the bound flags |
| Spec | Table 19 KeyErased bullet and appendable/final bullets ([p.84](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-84), [p.85](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-85)); UNION_TYPE per-label bullets ([p.82](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-82)); 7.2.2.4.6 ([p.64](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-64), [p.65](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-65)); Table 17 ([p.79](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-79)); 7.2.4.3 ([p.76](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-76)) |
| Code | src/core/ddsi/src/ddsi_typewrap.c: xt_is_assignable_from_view :4979-5020 (view reset to ORDINARY for non-aggregates :4987-4988); KeyErased member check :4704; appendable/final strong assignability on raw member types :4816; union case members compared with xt_is_assignable_from_impl :4272, :4329; xt_is_strongly_assignable_from :3804 |

**Triage:** in the model, key designations matter only in the topic type's key (7.2.2.4.4.4.8, p.61-62), and KeyErased (7.2.2.4.6, p.64) exists so that nested keys do not constrain member assignability. The 1.3 letter applies it only in the general member bullet, while the appendable/final bullet requires strong assignability of the raw member types (p.85) and collection elements and union cases go through Table 17 and the union row (p.79, p.82); the same nested evolution is thus accepted under a mutable container and rejected under an appendable one, which has no basis in the model (strong assignability, 7.2.4.3 p.76, is about delimiting, not keys). Cyclone is also inconsistent with itself: edc118d97 says these keys do not identify instances and drops the enum rule on that ground, yet the non-topic branch still applies flag-independent string and sequence key bounds (KEY-1), KeyHolder (KEY-11, KEY-13) and the count check (KEY-5). Only over-rejection results, without any data hazard; it is an assumption that most other vendors follow the letter here, in which case they reject the same pairs. Action: compare every struct and union pair outside the topic key in the KeyErased view (appendable/final member strong assignability, collection elements, union cases), dropping the non-topic-branch key rules and the count check. Raise an OMG issue: KeyErased should apply wherever a nested type is compared outside the topic key (Table 19 and 7.2.4.3).

**XTypes 1.3:** KeyErased appears only in the general struct-member bullet. The appendable/final bullet requires the raw member types to be strongly assignable. The union per-label bullets say only "assignable". Collection elements go through Table 17 strong assignability, and KeyErased is defined only for aggregated types, so `KeyErased(sequence<S>)` is `sequence<S>`. Read literally, a keyed struct keeps its key rules (key presence, string and sequence key bounds, KeyHolder of struct and union keys, enum literals) when it is a collection element, a union case type, or a member of an appendable or final struct, but not when it is a member of a mutable struct. That position-dependence is incoherent; the reading consistent with the model is that KeyErased was meant for every comparison outside the topic key, since such keys never identify an instance.

**Cyclone:** takes the literal reading, contrary to its own rationale for KEY-6. Mutable struct members pass through the KeyErased view only. Appendable/final members are checked in the KeyErased view and also by strong assignability of the raw types. Collection elements and union case types use the ordinary view. In those positions the non-topic struct branch applies Table 19 except for the enum rule (KEY-6), and adds the count check (KEY-5).

**Example:** mutable `PR { long x; }` and `PW { long x; long y; }`, with `SR { @key PR p; long v; }` and `SW { @key PW p; long v; }`. KeyHolder(PR) has one key member and KeyHolder(PW) has two. As a member of a mutable topic struct the pair is accepted. As a member of an appendable or final topic struct, as a sequence element, or as a union case type, it is rejected. Under the other reading all four are accepted.

**Interoperability impact:** an implementation that erases nested keys everywhere (the coherent reading) accepts these evolutions in appendable/final types, sequences and unions, while Cyclone rejects them, so the two sides disagree on the match. With default TCE this includes e.g. `sequence<Foo>` when Foo's key string bound or KeyHolder changes, while the mutable-member form of the same type matches. The keys concerned never identify instances, so there is no data hazard either way.

**Evidence:** `$XT13/synth/probes-keys/kepos.xml` (`-x 2 -c 11001 -q type-consistency`). P::DW/P::DR with OX=mutable: matched. With OX=appendable and OX=final: rejected ("strong assignability failed: key annotation or key member set differs", path `.[id=2].[id=1]`). P::QW/P::QR (sequence element): rejected. P::CW/P::CR (union case): rejected. `$XT13/verify-structs-repro/f6b.xml`: nested `@key string<5>` against `string<10>` is rejected with an appendable outer type and accepted with a mutable one. `$XT13/verify-collections-repro/f2/t.xml`: SeqS9->SeqS5 rejected, DirS9->DirS5 matched. `$XT13/unions-verify/k2.xml` K2::P3/K2::P2: matched even when the key sets differ.

**Notes:** the comment at ddsi_typewrap.c:4626-4629 says only collection elements and union cases fall outside the KeyErased view. It omits members of appendable and final structs.

#### KEY-8. A uint writer key read as a reader bitmask key is rejected unless the bitmask names every bit the writer type can set
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | stricter than the letter of the Table 19 enumerated-key bullet, which is phrased on the writer member being enumerated and so does not cover a uint writer key |
| Origin | this branch, deliberate (c7c804486) |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (F#5, E#11 example (a)) |
| Spec | Table 18 BITMASK_TYPE from UINT8/16/32/64 ([p.81](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-81)); Table 19 enumerated-key bullet ([p.84](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-84)) |
| Code | src/core/ddsi/src/ddsi_typewrap.c: xt_key_faithful_body :4564-4569; xt_writer_invalid_value_count :4015 (uint branch) |

**Triage:** when constructing a bitmask, Table 18 preserves only the bits identified in both T1 and T2 (p.81), so a uint writer key value with a bit the reader does not name is lost or reduced, aliasing or dropping writer instances contrary to the p.85 note. The enumerated-key bullet (p.84) exists for exactly this hazard but is phrased on the writer member being enumerated, so the uint-to-bitmask pair escapes it. Cyclone requires every writer value to be representable at the reader inside the topic key and applies only the ordinary rule outside it, which is the coherent reading. Action: no change in Cyclone. Include this in the OMG issue on the Table 19 key rules: they must cover every key-value domain conversion, including integer to bitmask.

**XTypes 1.3:** a bitmask is assignable from a UINT8 when its bound is 1 to 8 (and similarly for the wider types). The enumerated-key bullet applies only when the writer member is enumerated, and a uint is not, so by the letter no key rule restricts this pair, even though Table 18 construction keeps only the bits both types identify.

**Cyclone:** in the topic key, the pair is rejected if any writer value has a bit the reader bitmask does not name. Bitmask to uint is accepted. As a non-key member, uint to bitmask is accepted: outside the key the pair matches, and construction then fails for every writer value with a bit the reader does not name, so with the default DISCARD such samples are dropped (or the value is zeroed with USE_DEFAULT or TRIM; CON-1).

**Example:** reader `struct T { @key F2 k; }` with `@bit_bound(8) bitmask F2 { F0, F1 }`, writer `struct T { @key uint8 k; }`. Letter of 1.3: assignable. Cyclone: rejected ("key incompatible", t2 = UINT8). It is accepted if the bitmask names all 8 bits.

**Interoperability impact:** a writer whose key is a plain unsigned integer cannot be read by a Cyclone reader that models the same key as a sparse bitmask. A peer following the letter would match and then lose or merge the instances whose key has an unnamed bit set.

**Evidence:** `$XT13/foundations/bmkey.xml`: TO->TR and TB16->TF16 rejected, the reverse pairs accepted. `$XT13/verify-foundations/bm.xml`: KU8->KG2 and KU32->KH1 rejected, KU8->KG8 accepted, and the non-key NU8->NG2 accepted. `$XT13/verify-enum/k.xml` OctW/BitR: rejected, OctW/BitR8: accepted. Fixture key_mapping_bitmask (CMakeLists.txt:53).

#### KEY-9. Whether the enumerated-key rule covers bitmask flags. Cyclone compares flag positions only, never flag names
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | 1.3 text unclear; in the topic key, stricter than a Table 18-only reading (writer flag positions must be a subset of the reader's) and more permissive than a by-name reading of the enumerated-key bullet (names are ignored). Outside the topic key there is no check, per KEY-6 |
| Origin | this branch, deliberate (c7c804486 for the topic key; edc118d97 outside it) |
| Interop severity | low |
| Verification | the E#11 spec verifier corrected example (b): a writer with an extra flag is not more strict than 1.3 if flags count as literals. The F#6 spec verifier raised the same ambiguity. Reproduction verifiers confirmed both behaviours |
| Spec | 7.2.2.4.1 and Figure 11 (Bitmask is an EnumeratedType, [p.48](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-48)); 7.2.2.4.1.2 and Figure 13 (its elements are Bitflags, [p.50](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-50), [p.51](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-51)); Table 18 BITMASK row ([p.81](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-81)); Table 19 enumerated-key bullet ([p.84](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-84)) |
| Code | src/core/ddsi/src/ddsi_typewrap.c: xt_writer_invalid_value_count :4040-4050 (bitmask branch); xt_key_faithful_body :4564-4569 |

**Triage:** a bitmask is an EnumeratedType whose flags are identified by position (p.48-51), and Table 18 compares bitmasks by bit_bound and constructs them by bit index, never by flag name (p.81). For key faithfulness what matters is that every writer bit maps to the same reader bit, so requiring the writer's named positions to be a subset of the reader's is the right test; a name comparison would reject faithful pairs with no identity reason. The 1.3 wording ("literals" of an "enumerated key member") leaves unclear whether, and on what basis, bitmasks are covered. Outside the topic key Cyclone performs no check, consistent with KEY-6. Action: no change in Cyclone. Minor OMG clarification, together with KEY-8: for bitmask key members, the rule is about flag positions.

**XTypes 1.3:** the bullet speaks of an "enumerated key member" and of its "literals". Bitmasks are enumerated types, but their elements are called bit flags, not literals. If the bullet covers bitmasks, every writer flag (by name) must appear at the reader. If it does not, Table 18 applies, which compares only bit_bound.

**Cyclone:** in the topic key it requires the writer's named positions to be a subset of the reader's. A writer with an extra flag is rejected, as the "flags are literals" reading also requires. Flags at the same positions with different names are accepted, which that reading would reject. Outside the topic key nothing is checked: the pair matches, and construction then fails for writer values with a bit the reader does not name (CON-1).

**Example:** reader `struct T { @key KM1 k; }` with `bitmask KM1 { F0, F1 }`, writer `@key KM2 k` with `bitmask KM2 { G0, G1 }`. "Flags are literals": rejected. Table 18 only: assignable. Cyclone: assignable.

**Interoperability impact:** low. Renamed flags are rare. An implementation that compares names would reject a pair that Cyclone accepts, although every writer bit maps to the same reader bit.

**Evidence:** `$XT13/enum/deflit.xml` KM2->KM1 (key): accepted (rc=0). `$XT13/verify-enum/k.xml` BitWG/BitR: accepted, BitW3/BitR (extra writer flag): rejected. Fixture key_mapping_bitmask_flags.

#### KEY-10. A topic-key member of union type with a key discriminator: Cyclone checks only that the discriminator values map, and applies no key rules to the case arms
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | more permissive than the per-value union key bullet and the KeyHolder/common-label letter, which contradict each other here (see below) |
| Origin | this branch, deliberate (c7c804486) |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (U#9). The topic-key half of Um4 is merged here |
| Spec | Table 19 structure/union and union key bullets ([p.84](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-84), [p.85](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-85)); 7.2.2.4.7 and the Command__KeyHolder example ([p.66](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-66), [p.67](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-67)); UNION_TYPE common-label rule ([p.83](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-83)); 7.2.4.4.1 ([p.76](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-76)) |
| Code | src/core/ddsi/src/ddsi_typewrap.c: xt_key_faithful_union :4527-4550 (`if (!result \|\| disc_key) return result;` at :4546) |

**Triage:** with a key discriminator only the discriminator is in the union's key, and KeyHolder removes every case (p.62, p.66-67), so the arms of such a union key member are ordinary data. Read literally, 1.3 contradicts itself: two empty non-final KeyHolder unions share no non-default label under the UNION_TYPE row (p.83), so only equivalent unions would pass, and the per-value bullet (p.84-85) applies KeyHolder checks to arms that are not key data. Cyclone requires matching key flags and a faithful discriminator mapping, and checks the arms as data through the KeyErased member path (ddsi_typewrap.c:4704), which is the model's answer. Action: no change in Cyclone. OMG issue: the per-value union key bullet should apply only to unions with a non-key discriminator, and KeyHolder of a key-discriminator union should compare only the discriminators.

**XTypes 1.3:** two bullets apply. (1) KeyHolder of a union with a key discriminator removes every case, which leaves an empty union. For appendable or mutable unions, two empty unions are assignable only if they are equivalent (7.2.4.4.1), because no common non-default label can exist. (2) The per-value bullet covers any union key member: each writer discriminator value that selects a writer member must select a reader member with assignable KeyHolders. So the letter rejects a writer with an extra case. Read with (1), it also rejects any pair that is not equivalent, which hardly seems intended.

**Cyclone:** requires the discriminator flags to match and every writer discriminator value to be valid at the reader, and then returns without applying key rules to the arms (they are compared as ordinary data through the KeyErased member path). A writer-only case is accepted, a reader-superset enum is accepted, and a reader-subset enum is rejected.

**Example:** `struct T { @key U k; }`. Reader `union U switch(@key E3) { case A: long a; case B: long b; }`, writer the same plus `case C: long c;`. Letter of 1.3: rejected. Cyclone: accepted.

**Interoperability impact:** a peer that applies the per-value bullet rejects the pair, while Cyclone accepts it. The discrepancy is confined to key unions with key discriminators, which are uncommon.

**Evidence:** `$XT13/verify-unions-spec/q.xml`: Q::SKW/Q::SKR and Q::SKEW/Q::SKER are not rejected, Q::SKER/Q::SKEW is rejected. `$XT13/unions-verify/k.xml`: K::KS3C/K::KS3 and K::KS2/K::KS3 match, K::KS3/K::KS2 is rejected. `$XT13/synth/probes-keys/uk.xml` K::KS2/K::KS3 (writer E2, reader E3): matched for final, appendable and mutable unions.

**Notes:** the commit calls the literal outcome "over-rejecting". For the same union outside the topic key, see KEY-11.

#### KEY-11. Outside the topic key, a key member of union type with a key discriminator follows the KeyHolder letter: the discriminators must be equivalent, and empty final unions fail as well
| | |
|---|---|
| Triage | Cyclone defect; spec text should also be fixed |
| Kind | follows the KeyHolder and per-value union key letter outside the topic key (where KeyErased, per KEY-7, would apply no key rules); for final unions also stricter than the UNION_TYPE final rule, and its minimal-equivalence shortcut is stricter than strong assignability of the discriminators |
| Origin | pre-existing (627373950: the same KeyHolder shortcut, xt_union_key_arms_assignable and the NO_OVERLAP rule), deliberately retained by c7c804486 |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (U#10). Origin corrected from "this branch": the outside-key behaviour predates the branch, and c7c804486 created the inconsistency with KEY-10. The spec verifier called the final-union probe confounded; re-probed here with a mutable enclosing struct, and the final case is still rejected. Um4's claim that the arm check outside the topic key goes beyond 1.3 is wrong: it is the per-value bullet |
| Spec | 7.2.2.4.7 ([p.66](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-66), [p.67](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-67)); UNION_TYPE final and common-label rule ([p.83](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-83)); STRUCTURE_TYPE union key bullets ([p.84](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-84)) |
| Code | src/core/ddsi/src/ddsi_typewrap.c: xt_type_keyholder union branch :3593-3611; KeyHolder shortcut :5003-5009; xt_is_assignable_from_union `if (!any_match)` :4346 (applies to final unions too); non-topic branch :4770-4771 |

**Triage:** outside the topic key these keys identify nothing (KEY-7), so a key-discriminator union there should follow the ordinary union rules. Cyclone instead applies the contradictory KeyHolder letter: an equivalence shortcut requiring minimal-equivalent discriminators (:5005-5009), then NO_OVERLAP on empty projected unions, plus the per-value arm check that c7c804486 itself calls "over-rejecting" and removed in the topic key. The same struct is thus judged more strictly where its key identifies nothing (sequence element) than where it does (topic type, KEY-10), which no reading justifies. For final unions the result is wrong even by the letter: the union row requires identical label sets (p.83), two empty sets are identical, yet the `!any_match` test (:4346) rejects them, the same root cause as UNION-8. The spec part is the self-contradictory KeyHolder/common-label text of KEY-10. Action: under the KEY-7 fix, drop KeyHolder and the per-value arm check outside the topic key; independently, limit the common-label test to non-final unions (UNION-8); raise the OMG issue as in KEY-10.

**XTypes 1.3:** as in KEY-10. For final unions, the union row requires only identical label sets, so two empty KeyHolder unions with strongly assignable discriminators are assignable.

**Cyclone:** a shortcut accepts the KeyHolder pair only if the union flags and discriminator flags are equal and the discriminator types are minimal-equivalent. Otherwise the empty projected unions fail with NO_OVERLAP. That happens for final unions too, because the common-label test is not limited to non-final unions. The per-value arm check then also runs, so a writer-only case is rejected ("missing case/enum label").

**Example:** reader `struct Top { sequence<In> s; }` with `In { @key U k; }`, `U` = `final union switch(@key E3) { case A: long a; case B: long b; }`. Writer the same with `switch(@key E2)` (appendable enums). 1.3 for final: assignable. Cyclone: rejected. With `In` as the topic type, Cyclone accepts (KEY-10).

**Interoperability impact:** the same type evolution is accepted or rejected depending on whether the struct is the topic type or a sequence element. A peer that applies no key rules outside the topic key (the coherent reading) matches pairs that Cyclone rejects here; peers that resolve the 1.3 contradiction in yet other ways may disagree with Cyclone in either position. Only over-rejection results, without any data hazard.

**Evidence:** `$XT13/synth/probes-keys/uk.xml` (copy of `$XT13/unions-verify/k.xml`, mutable KS and TS structs, `-x 2 -c 11001 -E UX=...`). K::TS2/K::TS3 (writer E2, reader E3) is rejected for final, appendable and mutable. The trace for final shows "no common members/labels: strong assignability failed" at path `.[id=1][].[id=1]`. K::KS2/K::KS3 matched for all three. `$XT13/unions-verify/k.xml` K::TS3C/K::TS3 (writer-only case): rejected with "missing case/enum label". `$XT13/unions/r.xml` R::TopW/R::TopR: rejected, R::InW/R::InR: accepted.

**Notes:** the `!any_match` test applied to final unions is the same root cause as UNION-8 (final unions with only a default member). Final unions with no case members at all arise in practice only through KeyHolder, because validation rejects them otherwise (VAL-12).

#### KEY-12. KeyErased does not erase key flags inherited from a base type
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | stricter than 7.2.2.4.6 and the Table 19 base-expansion paragraph (inherited key flags survive KeyErased) |
| Origin | pre-existing (627373950:ddsi_typewrap.c:3493) |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (S#0) |
| Spec | 7.2.2.4.6 ([p.64](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-64)); Table 19 KeyErased bullet and base-expansion paragraph ([p.84](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-84), [p.85](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-85)); 7.2.2.4.5 ([p.63](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-63)) |
| Code | src/core/ddsi/src/ddsi_typewrap.c: xt_type_key_erased :3497-3519 (own members only); xt_expand_basetype :3469 (copies base members with their flags); count check :4656 |

**Triage:** KeyErased removes the key designation from every member (7.2.2.4.6, p.64), and Table 19 says base members count as if declared in the derived type (p.85). xt_type_key_erased (ddsi_typewrap.c:3497-3519) clears IS_KEY only on the struct's own members; xt_expand_basetype later copies the base members from the original graph with their key flags, so the count check and the non-topic key rules still apply to them. The inherited and flattened forms of the same data are then judged differently, which is wrong under every reading of 1.3 and also contradicts the model, since that member's keys identify no instance. A non-key derived member whose keyed base evolves is refused; there is no data hazard and the case is uncommon. Action: in the KeyErased projection also erase the key flags of base members, e.g. by expanding the base chain before clearing IS_KEY (this becomes moot for the count check once KEY-5 is fixed).

**XTypes 1.3:** KeyErased removes the key designation from every member. For all Table 19 conditions, base members count as if declared in the derived type.

**Cyclone:** the projection clears IS_KEY on the struct's own members only. The base type still points into the original graph, and the base members are expanded later with their key flags, so the count check (KEY-5) and the key rules apply to a member that 1.3 compares key-erased.

**Example:** all types @mutable: `BaseR { @key long a; long b; }`, `DerR : BaseR { long c; }`, `BaseW { @key long a; @key long b; }`, `DerW : BaseW { long c; }`. Reader `TopR { @key long id; DerR d; }`, writer `TopW { @key long id; DerW d; }`. 1.3: assignable. Cyclone: rejected. The flattened equivalent is accepted.

**Interoperability impact:** a non-key member of a derived type whose keyed base differs between versions makes a Cyclone reader report the pair as incompatible (policy 24, see TCE-3), while a peer that erases inherited key flags as 7.2.2.4.6 requires matches. Cyclone also judges the inherited and the flattened forms of the same data differently.

**Evidence:** `$XT13/structs/kebase.xml`: TopW/TopR rejected ("key annotation differs", member id 2), TopFW/TopFR matched and delivered. `$XT13/verify-structs-repro/f1.xml`: rejected in both directions, the flattened pair delivered.

#### KEY-13. KeyHolder of a keyless derived struct marks only the struct's own members as key, not the inherited ones
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | more permissive than 7.2.2.4.7 and the Table 19 base-expansion paragraph (inherited members of a keyless struct are not marked as key in KeyHolder) |
| Origin | pre-existing (the same else branch in 627373950). edc118d97 fixed the keyed-base case but not this one |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (S#3) |
| Spec | 7.2.2.4.7 ([p.66](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-66)); Table 19 structure/union key bullet and base-expansion paragraph ([p.84](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-84), [p.85](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-85)) |
| Code | src/core/ddsi/src/ddsi_typewrap.c: xt_type_keyholder :3552-3592 (else branch :3585-3590); used from the non-topic branch :4770 and xt_union_key_arms_assignable |

**Triage:** KeyHolder of a keyless struct marks every member as key (7.2.2.4.7, p.66), and Table 19 counts inherited members as members (p.85). xt_type_keyholder's else branch (ddsi_typewrap.c:3585-3590) marks only the struct's own members, so inherited members escape the key rules and the inherited and flattened forms are judged differently, a bug whatever reading is chosen. The only callers are outside the topic key (:4770 and the union-arm check); the topic-key path expands bases first (xt_key_faithful_struct) and is unaffected. Under the coherent reading (KEY-7) KeyHolder would not be applied there at all, so the permissive outcome is accidentally right; the practical effect is small, since the key that escapes the check identifies nothing. Action: remove the outside-topic-key KeyHolder use as part of KEY-7; if xt_type_keyholder is retained, expand the base chain before marking members.

**XTypes 1.3:** for a structure without key members, KeyHolder marks every member as key, and inherited members count as members.

**Cyclone:** when no key exists anywhere in the base chain, only the struct's own members get IS_KEY. The inherited members, expanded later from the original base, remain non-key, so in the KeyHolder comparison they follow the ordinary rules, and a writer may add base members. The topic key path is unaffected because it expands bases first (xt_key_faithful_struct). In the keyed-base branch, inherited non-key members are kept, which has no visible effect.

**Example:** `SBR { long p; }`, `SR : SBR { long q; }`, `SBW { long p; long extra; }`, `SW : SBW { long q; }`, with element structs `ER { @key SR k; long v; }` and `EW { @key SW k; long v; }` used in a sequence. Letter of 1.3: not assignable. Cyclone: assignable. The flattened form is rejected.

**Interoperability impact:** a peer applying KeyHolder by the letter rejects this pair and Cyclone accepts it; a peer applying KeyErased outside the topic key (KEY-7) accepts it, as Cyclone does by accident. Only keyless derived structs used as keys of nested keyed structs are affected.

**Evidence:** `$XT13/structs/khbase.xml`: TW/TR matched and delivered, the flattened variant (`-E RK=FR -E WK=FW`) rejected. `$XT13/verify-structs-repro/f4.xml`: same outcome, and EW/ER as topic types rejected.

#### KEY-14. An optional member of a keyless struct used as a key member invalidates every type that contains it
| | |
|---|---|
| Triage | Open question |
| Kind | 1.3 contradicts itself (no optional key members, yet KeyHolder makes every member of a keyless key struct a key); Cyclone takes reading (a), treating every member of a keyless struct reached through a key member as an implicit key member wherever the containing type is used; stricter than the reading 1.4 Beta 1 adopts |
| Origin | pre-existing |
| Interop severity | low |
| Verification | the reproduction verifier confirmed it (S#15). The spec verifier gave 'partly' and added a third reading, included here as reading (c). VAL-9 (G3#6, the same item seen from TypeObject validation, re-probed at HEAD) is merged here |
| Spec | 7.2.2.4.4.4.8 ([p.61](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-61), [p.62](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-62)); 7.2.2.4.7 ([p.66](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-66)) |
| Code | src/core/ddsi/src/ddsi_typewrap.c: xt_validate_impl struct case :1849-1885 (implicit_keys, with the A/B/C example in the comment); xt_valid_member_flags :1596 |

**Triage:** 1.3 forbids optional key members (p.61), while its KeyHolder adds a key designator to each member of a keyless struct used as a key (p.66), which produces optional key members; either side can be read as the defective one. Reading (a), ill-formed wherever it occurs (type validity is context-free), is what Cyclone does (xt_validate_impl :1849-1885), consistently with idlc. Reading (c), the optional member is simply part of the key, also preserves identity, because absent and present values stay distinct and XCDR2 can encode presence; 1.4 Beta 1 explicitly adopts it (beta 7.2.3.2.4.4.8, p.86), evidence that the OMG saw a 1.3 gap. Reading (b), context-dependent validity, is not coherent. Cost of (a): Cyclone refuses types, including C where B is only data, that a 1.4-following peer accepts; cost of (c): key serialization and key hash must handle presence. Action: decide between keeping (a) and adopting (c) as in 1.4 Beta 1 (which needs presence support in key serialization and key hash); either way raise an OMG issue to make 1.3 state which reading holds.

**XTypes 1.3:** key members shall never be optional. A key member of a keyless struct type contributes the whole value. The prohibition is worded for members designated as key, and KeyHolder (which marks all members as key) is an assignability construct. Readings: (a) `B { @key A y; }` with `A { @optional long x; }` is ill-formed everywhere; (b) it is ill-formed only where B's key matters, so `C { B z; }` is valid; (c) it is well-formed even as a topic type: the prohibition covers only members designated as key, which `A.x` is not, and `A.x` simply becomes part of the key, presence included. (a) and (c) both preserve instance identity; (b) makes validity depend on context and is not coherent.

**Cyclone:** reading (a). Validation propagates the in-key state through key members into keyless nested structs, and rejects the optional member even when B is only a non-key member of the topic type C.

**Example:** `struct A { @optional long x; }; struct B { @key A y; }; struct C { B z; long w; };` with C as the topic type. Cyclone: type invalid (Bad Parameter), no match. Readings (b) and (c): valid.

**Interoperability impact:** a peer using reading (c), as 1.4 Beta 1 does, or (b) can publish C, while Cyclone fails to register or resolve the type.

**Evidence:** `$XT13/structs/optkey.xml` and `$XT13/verify-structs-repro/f16.xml`: "dynamic_type_register ... C failed: Bad Parameter". With x non-optional, C matches and delivers. `$XT13/verify-validation-repro/p.c` (group `implkey`, re-run): A VALID; B, `C { long id; B b; }` and `C2 { @key long id; B b; }` INVALID.

#### KEY-15. Table 19 has a bound rule for map key members, but 7.2.2.4.4.4.8 forbids map keys. Cyclone rejects them
| | |
|---|---|
| Triage | Open question |
| Kind | 1.3 inconsistent (Table 19 has a bound rule for map keys that 7.2.2.4.4.4.8 forbids); agrees with 7.2.2.4.4.4.8 for directly designated map keys; for maps reached implicitly (keyless key structs, union arms in a key), stricter than the exclusion reading 1.4 Beta 1 adopts (the type is invalid rather than the map being left out of the key) |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (S#9). The repro used the C test ddsc_typewrap_deferred_topic_key, because xmltype cannot express maps |
| Spec | 7.2.2.4.4.4.8 ([p.62](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-62)); Table 19 sequence/map key bullet ([p.84](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-84)) |
| Code | src/core/ddsi/src/ddsi_typewrap.c: xt_validate_impl TK_MAP :1961-1965 ("map used in a topic key"); unreachable map-bound check :4757; key path rejects maps :4592-4594 |

**Triage:** for a directly designated map key there is nothing to decide: 7.2.2.4.4.4.8 forbids it (p.62), the "or map" in the Table 19 bound bullet (p.84) is dead text, and Cyclone's rejection is correct. The substantive part is a map reached implicitly, as a member of a keyless struct used as a key or as a union arm in a key: Cyclone rejects any map with in_key set (xt_validate_impl :1961-1965). 1.3's wording that maps cannot be included in the key can be read either as making the type invalid (Cyclone) or as excluding the map from the implicit key; 1.4 Beta 1 explicitly chooses exclusion (beta p.86). Both readings preserve instance identity: exclusion lets such types register with 1.4-following peers but changes what the user may think the key is, while invalidity is simpler but refuses those types. Action: keep rejecting directly designated map keys. Decide whether maps reached implicitly make the type invalid (current behaviour) or are excluded from the key as in 1.4 Beta 1, which would need key-extraction support. Optionally drop the dead map-bound check at ddsi_typewrap.c:4757 and ask the OMG to remove "or map" from Table 19.

**XTypes 1.3:** 7.2.2.4.4.4.8 says members of map type cannot be part of the key. Table 19 nevertheless gives a length rule for "any sequence or map key member".

**Cyclone:** type validation rejects any map reachable from a key member, including maps inside keyless key structs and union arms in a key. Such types never reach assignability, and the map bound check in the struct rule is dead code.

**Example:** `struct S { @key map<long,long> m; }`. Cyclone: type invalid. A peer reading Table 19 as allowing map keys would compare bounds.

**Interoperability impact:** for directly designated map keys, none in practice: Cyclone's choice matches 7.2.2.4.4.4.8, and a peer accepting such keys would be following dead text. For maps reached implicitly, a peer that excludes them from the key, as 1.4 Beta 1 does, can publish types that Cyclone refuses to register.

**Evidence:** src/core/ddsc/tests/typewrap.c:1253-1322 (ddsc_typewrap_deferred_topic_key, MapKey case) passes with the LSAN and fakeudp settings: BAD_PARAMETER, state INVALID.

#### KEY-16. 7.2.2.4.4.4.8 does not list strings among the types allowed as keys. Cyclone accepts string keys
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | more permissive than the 7.2.2.4.4.4.8 list of key member types (string keys are allowed); agrees with Table 19 and the spec's own examples |
| Origin | pre-existing |
| Interop severity | none |
| Verification | noticed by the structs spec verifier and by the TypeObject-validation spec verifier (Sm0, G3m3), and checked against the spec text here |
| Spec | 7.2.2.4.4.4.8 ([p.62](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-62)); 7.2.2.3 (strings are collections, not primitives, [p.45](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-45)); Table 19 string-key bullet ([p.84](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-84)); 7.2.2.4.6 example `@key string airline` ([p.64](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-64)) |
| Code | src/core/ddsi/src/ddsi_typewrap.c: xt_validate_impl rejects only TK_MAP in a key (:1961) |

**Triage:** the list of allowed key types in 7.2.2.4.4.4.8 (p.62) omits strings, which 7.2.2.3 classifies separately (p.45), yet Table 19 has a string-key bound rule (p.84) and the spec's own KeyErased/KeyHolder examples key on a string airline (p.64, p.66). This is an editorial omission. Cyclone accepts string keys, which is the reading of the spec as a whole, so peers built from normal IDL see no interop consequence. Action: no change in Cyclone. Editorial OMG issue: add string and wstring to the allowed key member types.

**XTypes 1.3:** the list of allowed key member types is primitive, aggregation, enumeration, bitmask, array and sequence (and aliases of these). Strings are a separate kind (7.2.2.3), yet Table 19 has a string-key rule and the spec's own examples use string keys.

**Cyclone:** accepts string keys and applies the bound rule (KEY-1). This is clearly the intended reading. A strictly literal implementation would reject such types.

**Interoperability impact:** none in practice. Listed as a text defect worth an OMG issue.

### 3.5 Enumerated types (enum and bitmask)

This section covers the ENUMERATION_TYPE and BITMASK_TYPE rows of Table 18 (7.2.4.4.7), the bitmask/unsigned-integer rows of Table 15, @ignore_literal_names (7.3.1.2.1.11), @default_literal (7.3.1.2.1.10) with the enum default of Table 9, the literal ordering of 7.3.4.5, and the enum serialization widths of Table 32. All of these apply equally to enums used as members, collection elements, union discriminators and keys, because `xt_is_assignable_from_enum` is the only enum-versus-enum path. Bitmask assignability conforms. For enums there are two Cyclone defects. Cyclone misses a literal name that has different values on the two sides (ENUM-1). Its comparison also depends on the literals being in value order, which its own dynamic types do not guarantee (ENUM-2). The other four entries come from 1.3 passages that are defective or incomplete. @ignore_literal_names has no carrier in the TypeObject (ENUM-3). The enum row of Table 18 omits the serialized-width condition that Table 32 implies (ENUM-4). One sentence of 7.3.1.2.1.11 cites a default-literal condition that Table 18 does not contain (ENUM-5). And 1.3 does not say that the D flag must mark an implicit default (ENUM-6). In those four, Cyclone takes the reading that agrees with the spec as a whole, and 1.4 Beta 1 corrects or clarifies each passage.

#### ENUM-1. Non-final enums that give the same literal name different values are accepted
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | more permissive than the Table 18 ENUMERATION_TYPE row (for appendable and mutable enums) |
| Origin | pre-existing |
| Interop severity | medium |
| Verification | spec and reproduction verifiers confirmed (E#0). The finding's claim that 7.6.3.4.2 requires both sides to reach the same conclusion is an overstatement and has been removed. The final-enum case was re-probed: Cyclone rejects it correctly. |
| Spec | 7.2.4.4.7 Table 18, ENUMERATION_TYPE row ([p.81](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-81)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:4135-4172` `xt_is_assignable_from_enum` |

**Triage:** Table 18 makes name/value consistency bidirectional, and the Clause 7.2 model agrees: every literal has a name and an Int32 value, each unique in its type (Table 4, p.49), so renumbering a literal is a semantic conflict, not evolution for try_construct to absorb. No other passage contradicts the rule, and 1.4 Beta 1 keeps it unchanged. Cyclone means to enforce it, but compares name hashes only at equal values, so a name that changes value is caught only when it also causes a value collision: writer `{A=0,X=1,B=2}` against reader `{A=0,B=1}` is rejected, but `{A=0,B=2}` against `{A=0,B=1}` is accepted. No sample is misread, because value 2 does not exist at the reader, but the programming error goes undetected, samples are silently dropped instead of the mismatch being reported at discovery, and a peer that applies the rule disagrees with Cyclone on the match. Action: fix Cyclone by also checking in `xt_is_assignable_from_enum`, for every extensibility, that each literal name present in both types has the same value (a second pass over the literals sorted by name hash, or a lookup during the merge), rejecting with `NAME_HASH_DIFFERS` or a new reason; add a regression test with the appendable `{A=0,B=1}` / `{A=0,B=2}` pair in both directions.

**XTypes 1.3:** Table 18 applies the name/value consistency rule in both directions. Literals that share a name must share a value, and literals that share a value must share a name. Only @ignore_literal_names relaxes this.

**Cyclone:** It walks the two value-sorted literal lists in a merge and compares name hashes only where the values are equal. When the values differ, an appendable enum just advances the lower side, so a name present on both sides at different values is never compared. Final enums are unaffected: any value mismatch in the walk returns `MISSING_CASE`. No QoS setting changes this.

**Example:** reader `@appendable enum E {A=0, B=1}`, writer `@appendable enum E {A=0, B=2}`, each inside `struct T { E e; }`. 1.3: not assignable in either direction. Cyclone: assignable in both directions.

**Interoperability impact:** A conforming peer rejects the pair, while Cyclone matches it, so the two sides disagree about the match. At run time the writer's `B` (2) is not a valid reader value. With the default TryConstruct DISCARD, samples carrying `B` are silently dropped instead of the mismatch being reported at discovery. If the enum is part of the topic key, the separate key check (every writer value must be valid at the reader, KEY-2) still rejects the pair.

**Evidence:** `$XT13/enum/types.xml`: `xmltype -x 2 -c 11001 -e a.xml types.xml P::S2/P::S1 a.xml` and `P::S1/P::S2` both give rc=0, and `-q type-consistency P::S2/P::S1` gives rc=1 (not rejected). `$XT13/verify-enum/t.xml` (`{RED=0,GREEN=1}` vs `{RED=0,GREEN=5}`) behaves the same, and with `-d` it shows the GREEN sample discarded. Re-probe `$XT13/synth/probe-enums/f.xml`, results in `result.txt` there: `-q type-consistency` gives rc=0 (rejected) for the final pair `F::W/F::R` in both directions and rc=1 (not rejected) for the appendable pair `F::WA/F::RA` in both directions. The same code exists at 627373950.

**Notes:** A fix needs a name-to-value lookup in addition to the value merge, for example by also walking the literals sorted by name hash.

#### ENUM-2. Enum assignability assumes value-sorted literals, but neither validation nor Cyclone's dynamic types guarantee that order
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | both stricter and more permissive than Table 18 for literal sequences not in value order; Cyclone's dynamic types also produce TypeObjects that violate the 7.3.4.5 ordering |
| Origin | pre-existing |
| Interop severity | medium |
| Verification | spec and reproduction verifiers confirmed both effects (E#5). Correction: only the merge walk in `xt_is_assignable_from_enum` depends on order. `xt_union_label_in_enum` and `xt_writer_invalid_value_count`, which the finding also named, scan linearly and are order-independent. |
| Spec | 7.3.4.5 ([p.127](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-127)); Annex B Complete/MinimalEnumeratedLiteralSeq ([p.298](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-298)); 7.2.4.4.7 Table 18 ([p.81](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-81)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:4147-4169` (merge walk), `1378` `xt_valid_enum_values` (no order check), `2147-2156`/`2333-2342` (TypeObject import keeps wire order); `src/core/ddsi/src/ddsi_dynamic_type.c:990-1053` `ddsi_dynamic_type_add_enum_literal` (appends in call order) |

**Triage:** 7.3.4.5 and the Annex B comments make value order the canonical form of both literal sequences, so that TypeObject serializations and TypeIdentifier hashes are the same across vendors, while Table 18 defines assignability on literal sets. Cyclone breaks both: the dynamic type API (and so XML types via dyntypelib) appends literals in call order and nothing sorts them at completion or TypeObject export, so the same type gets a different TypeIdentifier from idlc's or a conforming peer's; and validation accepts unsorted remote sequences that the order-dependent merge walk then evaluates wrongly in both directions. Union labels are already sorted in the dynamic API, so the enum path is also inconsistent with Cyclone itself. Normal IDL-compiled peers send sorted sequences, so the exposure falls mainly on Cyclone dynamic-type users, who get wrong match decisions and types that do not hash-match peer types. Action: fix Cyclone by sorting enum literals by value at dynamic type completion (after IS_DEFAULT has been set on the first-declared literal, so the declared default survives), and by rejecting unsorted remote sequences in `xt_valid_enum_values` or making the comparison order-independent; add tests that build an enum with literals out of order.

**XTypes 1.3:** 7.3.4.5 requires both enumerated literal sequences to be "ordered in increasing values of their numeric value". Table 18 defines assignability on the literal sets, whatever their order.

**Cyclone:** The merge walk is correct only if both sequences are ascending. Validation sorts copies of the literals to detect duplicates but never checks the order of the sequence itself, so an unsorted remote TypeObject is accepted. The dynamic type API appends literals in call order without sorting, which also affects types built from XML through dyntypelib. As a result Cyclone itself produces non-canonical TypeObjects, with TypeIdentifiers that differ from the canonical ones for the same type. idlc does sort.

**Example:** (a) Too strict: final `{B=1, A=0}` (built in that order) against final `{A=0, B=1}` is the same set, so it is assignable in 1.3, but Cyclone rejects it in both directions. (b) Too permissive: appendable `{Y=1, W=0}` against appendable `{X=0, Y=1}` conflicts at value 0 (W against X), so it is not assignable in 1.3, but Cyclone accepts it in both directions.

**Interoperability impact:** Applications that build enums with the dynamic type API in non-ascending order get wrong match decisions among Cyclone endpoints. They also publish TypeObjects that a strict peer may reject as malformed, or that it may evaluate differently. A non-conforming remote TypeObject is evaluated incorrectly instead of being rejected.

**Evidence:** `$XT13/enum/order.xml`: `-e oa.xml order.xml O::SRev/O::SFwd` and the reverse direction both give "unexpected incompatible QoS 24" (rc=1). `-q type-consistency order.xml O::SRevApp/O::SFwdApp` and the reverse direction both give "endpoints matched, expected incompatible" (rc=1). `$XT13/verify-enum/u.xml` reproduces both effects with other values. A C probe shows that `ddsi_xt_validate` accepts an unsorted list (returns 0).

**Notes:** The fix is either to sort in `ddsi_dynamic_type_add_enum_literal` (or at type finalisation), as is already done for union labels, and reject unsorted remote sequences in `xt_valid_enum_values`, or to make the comparison independent of order. The fallback in ENUM-6 (`seq[0]`) also assumes sorted literals.

#### ENUM-3. @ignore_literal_names has no TypeObject carrier in 1.3; Cyclone does not honour it, so enums that differ only in literal names are always rejected
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | stricter than the 7.3.1.2.1.11 text (which 1.3 gives no TypeObject representation) |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (E#1). Precision: matching uses the minimal type when it is resolved and the complete type otherwise. Cyclone does keep custom annotations in complete types, but the enum check never consults them. |
| Spec | 7.2.4.4.7 Table 18 ([p.81](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-81)); 7.3.1.2.1.11 ([p.97](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-97), [p.98](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-98)); Annex B EnumTypeFlag "unused" ([p.281](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-281)), AppliedBuiltinTypeAnnotations and MinimalTypeDetail ([p.289](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-289)), CompleteTypeDetail ([p.290](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-290)), Minimal/CompleteEnumeratedHeader ([p.299](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-299)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:4154` (FIXME, unconditional name-hash compare); `src/tools/idlc/libidl/src/annotation.c:1153` (warns and skips); `src/core/ddsi/src/ddsi_typelib.c:3692-3693` (minimal preferred for matching) |

**Triage:** 7.3.1.2.1.11 defines @ignore_literal_names, but the Minimal TypeObject, which 7.3.4.4 says holds everything that affects assignability, has no slot for it (EnumTypeFlag unused, empty MinimalTypeDetail, no enum header detail, AppliedBuiltinTypeAnnotations holding only verbatim). The only possible carrier is a custom annotation in the Complete TypeObject, with no agreed annotation TypeIdentifier, and the construction column of Table 18 still treats a renamed literal as unconstructible, so the 1.3 feature is not interoperably implementable; 1.4 Beta 1 confirms this by replacing it with a reader-side ignore_literal_names TypeConsistency option (README M6). Cyclone warns about the annotation, drops it and compares names, which is the conservative choice, keeps literal identity intact and is the only behaviour implementable from what TypeObjects carry. Whether any peer honours the annotation through complete types is an assumption, not known; a peer matching on minimal TypeObjects cannot. Action: no Cyclone change for 1.3 (keep the idlc warning, reword or remove the FIXME); raise an OMG issue, or point to the 1.4 change, about the missing carrier and the contradicting construction column; if 1.4 support is added later, implement the reader QoS option, not the annotation.

**XTypes 1.3:** If both enums carry @ignore_literal_names with value TRUE, literal names are ignored for assignability and only values count. The spec's example, MyEnum1 `{ENUM1, ENUM2, ...}` against MyEnum2 `{ENUM_A, ENUM2, ...}`, is declared assignable.

**Cyclone:** Name hashes of equal-valued literals are always compared. idlc warns that the annotation is unsupported and drops it, so Cyclone's own TypeObjects never carry it. A remote complete TypeObject that carries it is matched without regard to it.

**Example:** the spec's MyEnum1/MyEnum2 pair, both annotated. 7.3.1.2.1.11: assignable. Cyclone: rejected with `NAME_HASH_DIFFERS`, in either role and also as union discriminators.

**Interoperability impact:** Enums that differ only in literal names never match a Cyclone endpoint, annotated or not. That differs from a peer only if the peer honours the annotation, and whether any peer does is not known (an assumption either way); one that matches on minimal TypeObjects cannot, because 1.3 gives the annotation no place there. Because Cyclone drops the annotation from its own type, a peer that does honour it sees it on one side only and also rejects the pair.

**Evidence:** Code: the only reference in `src/core` is the FIXME. C probe with the spec's example returns 0 (not assignable). xmltype `V::Rn/V::R` gives `-q` rc=0 (rejected), also with `-c 11101`. Pre-existing at 627373950 (`ddsi_typewrap.c:4115`).

**Notes:** Spec gap worth an OMG issue: 1.3 has no builtin slot for this annotation in either TypeObject. EnumTypeFlag is "unused", MinimalTypeDetail is empty (reserved for future extension) and the minimal enum header has no detail at all, and the builtin type annotations of a Complete TypeObject (AppliedBuiltinTypeAnnotations) hold only verbatim. The only way to carry it is as a custom annotation (ann_custom) in a Complete TypeObject. Any implementation that matches on minimal types therefore cannot honour it, and an implementation would need complete TypeObjects on both sides and agreement on the custom-annotation encoding. The 1.3 construction column ("name or value ... does not exist in T1") also does not say how a renamed literal is constructed. Raised by three verifiers (Fm3, Um1, Qm0). TCE-9 covers the related question whether ignore_member_names relaxes the literal-name rule.

#### ENUM-4. Enums must use the same serialized width (bit_bound holder class), a condition the 1.3 enum row of Table 18 omits
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | stricter than the 1.3 ENUMERATION_TYPE row of Table 18 (which has no bit_bound condition) |
| Origin | this branch, deliberate (2a561a9d0) |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed, for each of the three merged findings |
| Spec | 7.2.4.4.7 Table 18 ([p.81](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-81)); 7.4.1.1.3.1 Table 32 ([p.138](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-138)); 7.3.1.2.1.5 ([p.95](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-95)); 7.2.4.4.4 rationale ([p.77](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-77)); Table 19 discriminator bullet ([p.82](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-82)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:4129-4146` (`xt_enum_holder_size` and its use in `xt_is_assignable_from_enum`) |

**Triage:** Table 32 serializes an enum as Int8, Int16 or Int32 according to its bit_bound and XCDR carries no width information, so a reader cannot decode a writer enum of another width class; data that cannot be interpreted cannot be assignable. The 7.2.4.4.4 rationale against width-changing conversions and the equal-bound condition of the neighbouring BITMASK row point the same way, so the missing condition in the 1.3 enum row is a defect of that row, not a permission, and 1.4 Beta 1 adds exactly Cyclone's rule (bit bounds in the same group 1-8, 9-16 or 17-32; README M6). Cyclone accepts differing bounds within one class, which is correct because the literal-value checks cover range differences. A peer that matched such a pair under the letter of 1.3 would misread the data, so Cyclone's refusal is the only data-preserving outcome; match decisions differ only for pairs that are broken anyway, which normal IDL rarely produces, and whether a given vendor matches them is not known. Action: no Cyclone change; update the code comment and commit message to cite 1.4 Beta 1 Table 18, and record the omission as a 1.3 erratum (already resolved in 1.4 Beta 1).

**XTypes 1.3:** The ENUMERATION_TYPE row places no condition on bit_bound, unlike the BITMASK row (T1.bound == T2.bound). Table 32 nevertheless serializes enums as Int8, Int16 or Int32 for bit bounds 1-8, 9-16 and 17-32. Read literally, the spec makes enums of different widths assignable without defining how a reader decodes the other width. The 7.2.4.4.4 rationale argues against such width-changing conversions.

**Cyclone:** It rejects the pair (`DDSI_NONASSIGN_BOUND`) unless both bit bounds fall in the same holder class. Bounds within one class (5 against 8, 12 against 16, 17 against 32) are accepted. This applies regardless of TCE flags and wherever enums are compared: members, elements, union discriminators and keys.

**Example:** reader `@bit_bound(8) enum E {A, B}`, writer `@bit_bound(16) enum E {A, B}`, appendable. 1.3 Table 18 read literally: assignable. Cyclone and 1.4 Beta 1: rejected. The same applies to `union U switch (E16)` against `switch (E32)`.

**Interoperability impact:** A peer that applied the 1.3 enum row literally would match such a pair and then misread the data. Cyclone refuses it, which preserves data integrity; the match decisions differ only for pairs whose data cannot be exchanged correctly in any case.

**Evidence:** C probe `$XT13/enum/probe.c` (1 = assignable): bb8<-bb16 0, final bb32<-bb16 0, bb5<-bb8 1, bb17<-bb32 1. Verifier probe: bb16<-bb8 0, bb16<-bb9 1, bb16<-bb17 0. Union probe `$XT13/unions-verify/c/bb.c`: 32/16, 32/8, 16/8 and 12/32 are rejected for both the enum and a mutable union on it, while 32/17 and 16/12 are accepted. Repository test `ddsc_xtypes_assignability_enum_width` passes. No xmltype probe exists because dyntypelib supports only bitBound 32 for enums.

**Notes:** The commit message and code comment say that XTypes defines no such rule, which is accurate for the letter of 1.3 but should now cite 1.4 Beta 1. The earlier review (`/Users/erik/AI/xtypes-spec-review/README.md`, M6) records that 1.4 Beta 1 adds a matching width-group requirement. The entry covers findings E#4, F#7 and U#13.

#### ENUM-5. Default literal and assignability: one 7.3.1.2.1.11 sentence says it must match, Table 18 does not; Cyclone follows Table 18
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | agrees with Table 18; more permissive than the first sentence of 7.3.1.2.1.11 (the default literal is not compared, for final enums too) |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (for both merged findings, the plain-enum variant E#8 and the discriminator variant U#15) |
| Spec | 7.3.1.2.1.11 first sentence ([p.97](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-97)); 7.3.1.2.1.10 ([p.97](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-97)); 7.2.4.4.7 Table 18 ([p.81](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-81)); Table 9 ENUM_TYPE and UNION_TYPE ([p.61](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-61)); Annex B MemberFlag / MemberFlagMinimalMask ([p.280](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-280)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:4135-4172` (no IS_DEFAULT check), `3909-3917` `xt_enum_default_value`, `6319-6333` (minimal literal flags copied unmasked) |

**Triage:** Table 18, the normative assignability definition, compares extensibility, name/value consistency and, for final enums, the literal set, and says nothing about the default. The default is a reader-local construction property (Table 9, 7.3.1.2.1.10: absent members, USE_DEFAULT, union defaults), the wire carries only the value, and keys must be present on both sides, so a different writer default affects neither data interpretation nor instance identity. The opening sentence of 7.3.1.2.1.11 cites Table 18 for a rule the table does not contain, introduces a section about literal names, and is contradicted by its own example, so it is a slip for "literal names"; 1.4 Beta 1 removes it. The Annex B MemberFlagMinimalMask comment listing D is contradicted by the MemberFlagMinimalMask value 0x003f, and D is needed in the TypeObject anyway to identify the default (ENUM-6), not to compare types; whether any real peer implements the alternative reading is unknown. Action: no Cyclone change; raise an OMG issue to correct the first sentence of 7.3.1.2.1.11 (already removed in 1.4 Beta 1) and the comment/value mismatch of MemberFlagMinimalMask.

**XTypes 1.3:** Table 18 lists only extensibility, name/value consistency and, for final enums, identical literals, so the default literal is irrelevant to assignability. The first sentence of 7.3.1.2.1.11 nevertheless says that for assignable enums "the default literal must be the same", citing Table 18. The Annex B MemberFlag group, headed as flags that affect assignability, includes D for enumeration literals, although the mask value excludes it. The sentence is evidently a slip for "literal names", since it introduces @ignore_literal_names, and the spec's own example for that annotation differs in the name of the implicit default literal.

**Cyclone:** It follows Table 18. IS_DEFAULT is never compared, for appendable or final enums, or for discriminator enums. USE_DEFAULT substitution and the union default use the reader's own default literal.

**Example:** reader `enum E {@default_literal A, B}`, writer `enum E {A, @default_literal B}`. Table 18 and Cyclone: assignable. The 7.3.1.2.1.11 sentence read literally: not assignable. The pair `union U switch (E)` behaves the same way.

**Interoperability impact:** A peer that implemented the 7.3.1.2.1.11 sentence literally would reject pairs that Cyclone accepts; whether any peer does is not known. The defaults substituted for absent members or invalid discriminators differ per side, which is intended: each reader constructs values with its own default.

**Evidence:** `$XT13/enum/deflit.xml`: `D::SB/D::SA` matches (rc=0), and final `D::SFB/D::SFA` matches with `-x 2` and `-x 1`. C probe: `{A0[D],B1}<-{A0,B1[D]}` gives 1 for appendable and final. Discriminator variant `V::F16W_s/V::F16R_s` (mutable union) matches, and `$XT13/unions-verify/c/bb.c` gives union assignable=1.

**Notes:** A related point is in Part II (REP-9, REP-12). The MemberFlagMinimalMask comment lists D, but its value 0x003f selects X instead. Cyclone keeps IS_DEFAULT in minimal literals, and idlc sets it on the implicit first-declared literal. Enums that differ only in their (implicit) default therefore have different minimal TypeIdentifiers, which matters for minimal equivalence under DISALLOW_TYPE_COERCION and for nested final types. That is coherent: per Table 4 (p.49) declaration order, and with it the default, is part of the type's definition, so such types differ for equality but not for assignability. Declaration order matters only through the default it implies: idlc sorts the literals by value, so two enums with the same literals and the same default have the same minimal TypeIdentifier whatever the declaration order.

#### ENUM-6. When a TypeObject marks no literal IS_DEFAULT, the first declared literal cannot be recovered and Cyclone falls back to the lowest value
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | different from Table 9 only for a foreign TypeObject without any D literal: Cyclone's fallback (`seq[0]`, the lowest value) can differ from the first-declared literal, which such a TypeObject does not identify (1.3 does not say whether D marks an implicit default) |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed from the code (E#9; verifier note Um0 merged). Not probed end to end, because xmltype and idlc always set IS_DEFAULT. |
| Spec | Table 9 ENUM_TYPE ([p.61](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-61)); 7.3.1.2.1.10 ([p.97](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-97)); 7.3.4.5 ([p.127](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-127)); Annex B EnumeratedLiteralFlag ([p.280](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-280)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:3909-3917` `xt_enum_default_value`, `3997` `xt_union_disc_default_value`, `4204` (`t1_disc_def_v`); `src/tools/idlc/libidl/src/descriptor_type_meta.c` `get_enum_literal_flags`; `src/core/ddsi/src/ddsi_dynamic_type.c:273-277` |

**Triage:** In 1.3 the implicit default is the first declared literal (Table 9, 7.3.1.2.1.10) and Table 4 makes declaration order significant, yet 7.3.4.5 orders TypeObject literals by value, which erases that order. Since the reader's default drives the USE_DEFAULT and union-default behaviour that assignability evaluates, it must be representable, and the D flag is the only place for it, so a conforming TypeObject must set D on the implicit default too; 1.3 never says so, and 1.4 Beta 1 supports this reading (IS_DEFAULT marks the default literal, the first one when none is marked). Cyclone's idlc and dynamic API always set D, which is the coherent behaviour. For a foreign TypeObject without any D the information is simply missing, and the `seq[0]` fallback equals the first declared literal whenever values are implicit, differing only when explicit @value annotations make another literal the lowest; no better fallback exists, and whether any peer omits D is unknown. Action: no Cyclone change beyond the ENUM-2 fix, which makes the fallback well defined; raise an OMG issue requiring D on the effective default literal, explicit or implicit; optionally trace when a remote enum TypeObject has no D literal.

**XTypes 1.3:** An enum's default is "the first literal in the enumeration" (Table 9), unless @default_literal names another (7.3.1.2.1.10). 7.3.4.5 orders TypeObject literals by value, and 1.3 does not say whether D must be set on an implicit default. Without D, the first-declared literal cannot be recovered from a TypeObject.

**Cyclone:** It uses the first literal with IS_DEFAULT, or otherwise `literals.seq[0]`, which is the lowest value in a sorted TypeObject. This value is the reader's default discriminator in union assignability, which drives the USE_DEFAULT and default-member checks. idlc and the dynamic type API always set D (on the first declared literal if none is explicit), so the fallback applies only to foreign TypeObjects, for example a remote reader type evaluated on behalf of a local writer.

**Example:** remote reader `enum D {@value(5) A, @value(1) B}` sent without any D flag, used as a union discriminator with `@try_construct(USE_DEFAULT)`. The peer's default is A (5). The TypeObject does not say so, and Cyclone assumes B (1).

**Interoperability impact:** Only for a peer that omits D on the implicit default and uses explicit values that make the first declared literal other than the lowest (whether any peer omits D is an assumption, not verified): Cyclone and the peer can then disagree on which reader case an invalid writer discriminator falls into, and so on the union match decision.

**Evidence:** Code argument above. No probe can be built with xmltype.

**Notes:** The question whether D is set for an implicit default (REP-12) is the other side of this spec gap. If unsorted literals are accepted (ENUM-2), `seq[0]` is not even the lowest value. VAL-17 is the opposite case: with several D literals, `xt_enum_default_value` takes the first one.

### 3.6 Union assignability (non-key members)

This section covers the UNION_TYPE row of Table 19 (7.2.4.4.8): the identical-label-set rule for final unions, the common-label rule for other unions, the per-label member rules, and the default-member rules. It also covers how the reader discriminator's TryConstruct setting (7.2.2.7, 7.3.1.2.1.12) feeds into those rules, and the value ordering of `UnionCaseLabelSeq` (Annex B). Union keys are covered in the keys section (KEY-3, KEY-10, KEY-11). The most serious problem is a pre-existing Cyclone defect: idlc emits case labels in declaration order, but the assignability code assumes value order, so identical unions are rejected and incompatible ones accepted (UNION-1). Most of the other Cyclone defects are matching rules that are stricter than the union model requires. Final unions must have the same member-ID-to-labels mapping rather than the same label set (UNION-2), and explicit labels on the default member, which 7.5.2.7.2 calls semantically irrelevant, are compared as well (UNION-6). Final unions must also share a non-default label (UNION-8). With an enum discriminator, Cyclone adds type-level checks for discriminator values that, under the construction rules, are discarded or defaulted (UNION-3, UNION-5). Two defects are inconsistencies between Cyclone's matcher and its deserializer. A TRIM discriminator is accepted at matching time but behaves like USE_DEFAULT at run time, which can misread data (UNION-4). An omitted appendable case is defaulted only in XCDR2 and dropped in XCDR1 (UNION-11). The remaining three entries come from 1.3 passages that are incomplete or contradict the rest of the spec, and in each of them Cyclone takes the reading that agrees with the spec as a whole: reader labels the writer cannot send (UNION-7), USE_DEFAULT substitution and the Example 5 typo (UNION-9), and the Table 21 row on @try_construct for the discriminator (UNION-10).

#### UNION-1. idlc emits case labels in declaration order, but the assignability code assumes value order: identical unions are rejected and incompatible ones accepted
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | differs from the Annex B value ordering of `UnionCaseLabelSeq`: idlc emits labels in declaration order, while Cyclone's dynamic-type builder sorts them and the assignability helpers assume value order. As a result Cyclone is both stricter (identical unions rejected) and more permissive (incompatible unions accepted) than the Table 19 union rules |
| Origin | pre-existing |
| Interop severity | high |
| Verification | spec and reproduction verifiers confirmed (G1#0; the reproduction verifier repeated it end to end with idlc-generated types on fakeudp) |
| Spec | Annex B `UnionCaseLabelSeq` ([p.291](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-291)); Table 19 UNION_TYPE ([p.82](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-82), [p.83](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-83)) |
| Code | `src/tools/idlc/libidl/src/descriptor_type_meta.c:952-1002` (`add_union_case`); `src/core/ddsi/src/ddsi_typewrap.c:3836` `xt_union_label_selects`, `:3853` `xt_union_labels_match`, `:3865` `xt_union_label_seq_contains`; `:1270` `xt_valid_union_case_labels`; `src/core/ddsi/src/ddsi_dynamic_type.c:881` (qsort) |

**Triage:** The canonical order of `UnionCaseLabelSeq` is more than a comment. TypeObjects are hashed to give type identity (7.3.4), so the same IDL gives the same TypeIdentifier from every compiler only if the label order is deterministic, and Annex B (p.291) fixes that order as by value. No coherent reading lets an implementation emit declaration order. Cyclone's own components disagree: idlc copies labels in declaration order, the dynamic-type builder sorts them, and the assignability helpers assume value order, while `xt_valid_union_case_labels` neither rejects nor normalises an unsorted sequence. The result is a wrong minimal hash for ordinary IDL (`case 3: case 1:`), identical final unions rejected, and incompatible appendable or mutable pairs accepted and then misread, even between two Cyclone applications; idlc already sorts enum literals and bitflags, so union labels are the odd one out. Action: fix Cyclone by sorting labels in idlc `add_union_case`. In `xt_valid_union_case_labels`, reject an unsorted received sequence, or have the helpers compare a sorted copy while leaving the received hash unchanged. Add a regression test with labels declared out of order.

**XTypes 1.3:** In the normative TypeObject IDL, the label sequence of a union member carries the comment "Ordered by their values". Final unions need identical label sets. Every non-default writer label that selects a reader member (including through the reader's default) must select one whose type is assignable from the writer member's type. A writer label that selects no reader member is allowed; that member is truncated when the object is constructed.

**Cyclone:** idlc copies each case's labels in the order they are declared. The dynamic-type builder (and therefore xmltype) sorts them. Type validation sorts a private copy to find duplicates, but it neither rejects nor normalises an unsorted sequence. All three label helpers in the assignability code assume value order. `xt_union_labels_match` compares element by element, `xt_union_label_selects` does a merge walk, and `xt_union_label_seq_contains` does a binary search. The last one is used by `xt_union_explicit_member_for_label`, which finds the reader member that a writer label selects. Declaring the labels of one case out of order therefore gives a TypeObject whose minimal hash differs from the hash a conforming peer computes for the same IDL. It also gives wrong decisions, even between two Cyclone applications.

**Example:**
- `@final union U switch(long){case 3: case 1: long a; case 2: short b;}` against the same union declared with `case 1: case 3:`. 1.3: equivalent, so assignable both ways. Cyclone: rejected in both directions (MISSING_CASE). An enclosing final struct is rejected too (WR_TYPE_NOT_DELIMITED), because the hashes differ and a final union is not delimited.
- Reader `@appendable union R switch(long){case 3: case 1: @id(1) long a; case 2: @id(2) short b;}`, writer `@appendable union W switch(long){case 2: @id(2) short b; case 1: @id(3) float c;}`. 1.3: not assignable, because writer label 1 selects `float c` and reader label 1 selects `long a`. Cyclone: assignable, because the binary search for 1 in [3,1] fails. The same reader with sorted labels is rejected (INCOMPATIBLE_TYPE).

**Interoperability impact:** A Cyclone application whose IDL declares `case B: case A:` (enums) or `case 3: case 1:` publishes a TypeObject and hash that no conforming peer produces for the same IDL. Final unions, and final types containing them, then fail to match the peer. With appendable or mutable unions, a writer whose label selects a member of an incompatible type can be accepted, and its data is then misread. An unsorted TypeObject received from a peer is processed with the same broken helpers.

**Evidence:** `$XT13/minequiv/t1.c`, `t3.c` and `t1.out`. In the dump, the idlc minimal union has labels=3,1 against 1,3, with different minimal hashes. The probe gives MISSING_CASE both ways, WR_TYPE_NOT_DELIMITED for `outer{seq<U>}`, ASSIGNABLE for R[3,1] <- W (float), and INCOMPATIBLE_TYPE for R[1,3] <- W. End to end: `$XT13/verify-minequiv/e2e/V.idl`, `e2e.c`, `trace.log`.

**Notes:** idlc already sorts enum literals and bitflags (`src/tools/idlc/libidl/src/descriptor_type_meta.c:1382-1383` for enum literals, `:1482-1483` for bitflags), so union labels are the only exception. A fix is to sort in `add_union_case`, and to either sort or reject unsorted sequences in `xt_valid_union_case_labels`.

#### UNION-2. Final unions must have the same member-ID-to-labels mapping (same member count, the same IDs, the same labels and default flag per member); 1.3 requires only an identical label set
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | stricter than the Table 19 final-union rule (identical label set): Cyclone also requires the same member count, the same member IDs, and the same labels and default flag per ID |
| Origin | pre-existing: the member-count check and the same-ID pairing. This branch, deliberate (96f943ad1): exact label-sequence length per member and the per-member default flag. |
| Interop severity | medium |
| Verification | spec and reproduction verifiers confirmed (finding U#0 and verifier note G2m7, merged) |
| Spec | Table 19 UNION_TYPE, name/ID bullet and last bullet ([p.82](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-82), [p.83](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-83)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:4234` (`i1_max != i2_max` for FINAL), `:4278-4283` (`m2_labels_match`, including IS_DEFAULT), `:4305` (`(FINAL \|\| prevent_type_widening) && (!m2_id_match \|\| !m2_labels_match)`) |

**Triage:** The Table 19 union row (p.82-83) is based on behaviour: the right T1 member must be selected from the T2 discriminator value and transformed. For a final union that means the same label set, with each label passing the per-label type rule. Final encoding carries only the discriminator and the selected member, never member IDs, so neither the IDs nor the spread of labels over members affects how the data is read. Cyclone's bijection (`:4234`, `:4278-4283`, `:4305`) borrows the final-struct rule "same set of member IDs" (p.85), which rests on position-based struct encoding and has no union counterpart. 1.4 Beta 1 (7.2.5.5.9) points the same way: for non-mutable unions it accepts IDs that differ when they equal the member index, and it adds no member-count rule, although it checks names per label, so the label-split example would fail there unless `ignore_member_names` is set. The concrete harm involves real peers: together with REP-3 (0-based versus 1-based case IDs, including Cyclone 11.0.x), final unions written from the same IDL never match, even with `ignore_member_names`. Requiring a default on both sides or neither is a reasonable part of "identical set"; tying it to the member with the same ID is not. Action: fix Cyclone so that final unions are compared by their value-to-member label sets (explicit labels plus presence of a default), relying on the per-label and default-member type rules. Drop the member-count check and the same-ID pairing at `:4234` and `:4305`. Revisit the prevent_type_widening reuse of this rule separately (PTW-3).

**XTypes 1.3:** For final unions the "set of labels is identical". Members are related only through the name/ID bullet (a shared name implies a shared ID, and the reverse) and through the per-label type rules. Unlike the STRUCTURE_TYPE row, nothing requires the same member count, the same member IDs, or the same distribution of labels over members.

**Cyclone:** A final pair is rejected when the member counts differ. Each reader member must also have a writer member with the same ID, an identical label sequence and the same IS_DEFAULT flag. This applies with `ignore_member_names` TRUE as well. Before 96f943ad1, a reader label sequence could be a prefix of the writer's, and the default flag was not compared. The commit message states the 1.3 rule correctly ("the same label set"), but the code enforces this stricter bijection. When `prevent_type_widening` is TRUE, line 4305 applies the same check to appendable and mutable unions (PTW-3).

**Example:** `@final union R switch(long){case 1: case 2: long a;}` against `@final union W switch(long){case 1: long a; case 2: long b;}`. 1.3: assignable. Cyclone: rejected. Similarly, with `ignore_member_names` TRUE, a writer whose case IDs are 0/1 is rejected against a reader with 1/2 for the same labels and types. 1.3: assignable.

**Interoperability impact:** A peer that applies the 1.3 rule matches final unions in which one member's labels were split over two members, or in which IDs differ (reordered cases with sequential IDs, `@id`/`@hashid` changes) while names are ignored. Cyclone does not. Because positions do not depend on member IDs in final encoding, the per-label type checks are enough to make such pairs safe. The member pairing is not needed for that. The 0/1 against 1/2 case in the example is exactly what REP-3 produces against peers that number union cases from 0: through this rule, final unions from such peers never match Cyclone's, even with `ignore_member_names` TRUE.

**Evidence:** `$XT13/unions/p.xml`. `P::S1W/P::S1R` and `P::S1bW/P::S1bR` (`-x 2 -c 11001`) are both REJECTED, "missing case/enum label". I re-ran them for this report with `$XT13/synth/unions-probe/q.sh`. `$XT13/unions-verify/v.xml` `V::F1W/V::F1R` and `V::F1bW/V::F1bR` are REJECTED with `-x 1` and `-x 2`, and the latter also with `-c 11101`.

**Notes:** Comparing the default flag (96f943ad1) is a reasonable reading. "Other than the default label" suggests that the default counts as a label, so it must be present on both sides. 1.3 does not, however, require it to be on the member with the same ID. UNION-6 covers explicit labels on the default member.

#### UNION-3. A writer label that is not a valid value of the reader's discriminator (DISCARD) is still checked against the reader's default member
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | stricter than the Table 19 construction column, Table 18 and Example 5, under which such a writer label constructs no T1 object; Cyclone treats it as selecting the reader's default member |
| Origin | pre-existing |
| Interop severity | medium |
| Verification | spec and reproduction verifiers confirmed (U#3). The spec verifier notes that a purely numeric reading of "selects ... T1's default label" supports Cyclone. |
| Spec | Table 19 UNION_TYPE bullet on non-default labels in T2, and the construction column ([p.82](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-82)); Table 18 ENUMERATION_TYPE construction ([p.81](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-81)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:4005-4012` (`xt_union_selected_reader_member`), `:3902` `xt_union_selected_member` (falls back to the default member), loop `:4315-4337` |

**Triage:** Under DISCARD, a writer literal missing from the reader's enum cannot construct T1's discriminator (Table 18, p.81), so O2 cannot construct T1 at all (Table 19 construction column, p.82); Example 5 (p.102) says exactly this for the unannotated pair. Cyclone's own runtime agrees: `read_normalize_enum_tryconstruct` (`dds_cdrstream.c:4801`) and its bitmask counterpart discard such samples under TC_DISCARD. The check at `:4322` (via `:4005-4012` falling back to the default member) therefore guards a data flow that neither the spec nor Cyclone's runtime ever performs. It is inconsistent with Cyclone's own mirror rule (UNION-7) and blocks the intended enum evolution. 7.2.2.4.4.3 (p.58) defines selection over discriminator values, and Table 18 with Example 5 settles that an unrepresentable value selects nothing, so the numeric reading is not a coherent alternative and no OMG issue is needed. Action: fix Cyclone by skipping, in the writer-label loop (`:4318-4337`), writer labels for which `xt_union_disc_value_valid(t1_disc, label)` is false, but only when the reader discriminator actually discards at run time (DISCARD). Settle TRIM together with UNION-4 first: the runtime treats TRIM as USE_DEFAULT, so a "not USE_DEFAULT" condition would widen the misread. This mirrors `xt_union_member_reaches_writer_default`. A one-line Table 19 clarification could go into the UNION-9 issue.

**XTypes 1.3:** Each non-default writer label that "select[s] some member in T1" needs an assignable reader member. A writer enum value that does not exist in the reader's enum "cannot construct any object of type T1" (Table 18). Without DEFAULT on the reader's discriminator, O2 then cannot construct T1 (Table 19 construction column), so the sample is not delivered. Two readings were considered. (a) Construction reading: such a label never selects a T1 member in practice, so the bullet does not apply to it. (b) Numeric reading: any value that matches no explicit reader label "selects" the member of T1's default label, so the reader's default member must be assignable from the writer member. Cyclone takes (b). Reading (a) is the one that agrees with Table 18, the construction column and Example 5 (see Triage).

**Cyclone:** Unless the reader discriminator has USE_DEFAULT, a writer label that is not a literal of the reader's enum (or has bits outside the reader's bitmask) is looked up like any other value. It finds no explicit member, so it maps to the reader's default member, and that member must be assignable from the writer member.

**Example:** `enum E2 {A, B}; enum E3 {A, B, C};` (both appendable). Reader: `@appendable union R switch(E2){case A: long a; default: string d;}`. Writer: `@appendable union W switch(E3){case A: long a; case C: long c;}`. 1.3 (construction reading): assignable, and samples with C are discarded. Cyclone: rejected (string `d` against long `c`).

**Interoperability impact:** This blocks a normal evolution path for enum-discriminated unions. A newer writer adds an enum literal with its own case, and an older reader has a catch-all `default` member of a different type. Cyclone rejects the pair, while a peer that follows the construction rules matches it and drops the samples with the new literal.

**Evidence:** `$XT13/unions/p.xml` `P::S4W/P::S4R` (re-run: REJECTED, "incompatible type ... STRING8 ... INT32") and `q.xml` `Q::S4cW/Q::S4cR` (REJECTED). `$XT13/unions-verify/v.xml` `V::F4W_s/V::F4R_s` (mutable union) is REJECTED.

**Notes:** UNION-7 is the mirror image for reader labels that are invalid at the writer. There Cyclone takes the coherent reading (such a label selects nothing), so the two rules are asymmetric; the asymmetry is to be removed on this side. With USE_DEFAULT the value is deliberately sent to the member that the default value selects (UNION-9). The fix would be to skip writer labels that are invalid at the reader when the reader discriminator is DISCARD.

#### UNION-4. A reader discriminator with @try_construct(TRIM) is treated as DISCARD during matching but as USE_DEFAULT at run time, so data is misread or silently dropped
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | inconsistent within Cyclone: matching treats TRIM like DISCARD, the deserializer like USE_DEFAULT, idlc rejects it; Table 11 leaves TRIM on a discriminator unspecified and allows treating it as an error |
| Origin | pre-existing |
| Interop severity | low |
| Verification | the spec verifier confirmed (U#5). The reproduction verifier corrected the scope: the misread happens with appendable unions, while mutable unions drop the sample and the finding's unannotated example (final under Cyclone's default extensibility) is rejected by the label-set rule. Verifier note Um5 is merged here. |
| Spec | 7.2.2.7 Table 11, TRIM row ([p.73](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-73)); 7.3.1.2.1.12 ([p.99](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-99)); Table 19 construction column ([p.82](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-82)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:3919-3923` (`xt_try_construct_is_use_default`), `:4005-4012`, `:4342`; `src/core/cdr/src/dds_cdrstream.c:4788-4803` (`read_normalize_enum_tryconstruct`, `case TC_TRIM: case TC_USE_DEFAULT`); `src/tools/idlc/libidl/src/annotation.c:1117-1124` |

**Triage:** Table 11 (p.73) limits TRIM to strings, sequences and maps and allows treating other uses as an error, and the discriminator construction rule (Table 19, p.82) mentions only DEFAULT. A coherent implementation must therefore either reject TRIM on a discriminator or give it one consistent meaning. Cyclone does neither: `xt_try_construct_is_use_default` (`:3919`) gives it the DISCARD treatment, `read_normalize_enum_tryconstruct` and `dds_stream_get_ops_info_uni` treat it as USE_DEFAULT, and idlc rejects it while the dynamic-type API and TypeObject validation accept it. Pairs that are rejected under USE_DEFAULT then match, and the reader decodes the writer's member payload as a different member (70000 delivered as short 4464) or drops samples: silent corruption between Cyclone's own components. Severity is low despite the misread because only a reader type built through the dynamic-type API or XML (or a discovered TypeObject used as a reader type) can carry the annotation; writers built from normal IDL merely trigger it. Action: fix Cyclone by rejecting TRY_CONSTRUCT_TRIM on a union discriminator (and on enum or bitmask members generally) in TypeObject validation and in `ddsi_dynamic_type` `set_try_construct`, matching idlc; as a minimum, make the matcher and cdrstream agree.

**XTypes 1.3:** TRIM applies only to strings, wide strings, sequences and maps. On other types the behaviour "is unspecified and may be treated as an error". For the discriminator, the construction column mentions only DEFAULT.

**Cyclone:** The union assignability rules recognise only USE_DEFAULT. A TRIM discriminator therefore gets the DISCARD treatment: writer labels that are invalid at the reader are not mapped to the default-value member, and there is no check of unlabeled invalid writer values. In cdrstream, however, TRIM shares the USE_DEFAULT branch, so an invalid enum or bitmask discriminator is replaced by the default value, and the reader decodes the writer's payload as the member that value selects. idlc rejects the annotation on an enum ("cannot be applied to types which cannot have bounds"). Neither the dynamic-type API (`set_try_construct`) nor TypeObject validation rejects it.

**Example:** Reader `@appendable union R switch(@try_construct(TRIM) E2){case A: short a; case B: long b;}`, writer `@appendable union W switch(E3){case A: short a; case B: long b; case C: long c;}`. Cyclone matches them, although the same pair is rejected with USE_DEFAULT. The writer sends `C`/`c=70000`, and the reader delivers `A`/`a=4464` (70000 mod 65536). With mutable unions the pair also matches, and that sample is dropped. With final unions that have identical labels and an unlabeled writer literal C, inside a mutable struct, TRIM matches and every sample with C is dropped, whereas USE_DEFAULT is rejected at matching time (MISSING_CASE).

**Interoperability impact:** A Cyclone reader built from a dynamic type or an XML type with a TRIM discriminator matches any conforming writer that has added an enum literal. Depending on extensibility, it then delivers wrong values without error or loses samples. No reading of 1.3 permits the misread.

**Evidence:** `$XT13/unions/t.xml` and `tin2.xml`, re-run for this report: `TC=trim AT=int16` NOT REJECTED, `TC=use_default` REJECTED, `TC=discard` NOT REJECTED. `xmltype -x 2 -c 11001 -E TC=trim -E AT=int16 -f xml t.xml T::SW/T::SR tin2.xml` delivers `<discriminator>A</discriminator><a>4464</a>`. Final unions: `$XT13/unions-verify/t6b.xml` with `SX=mutable`: TRIM NOT REJECTED and the sample is dropped "in type conversion", USE_DEFAULT REJECTED. idlc check: `$XT13/synth/unions-probe/trim.idl` is rejected.

**Notes:** One consistent behaviour is needed. Either reject TRIM on a discriminator during type validation, or treat it identically, as DISCARD or as USE_DEFAULT, in both `xt_try_construct_is_use_default` and cdrstream.

#### UNION-5. With a USE_DEFAULT reader discriminator, Cyclone rejects pairs in which 1.3 defaults the reader member or truncates the writer member
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | stricter than the Table 19 construction column, for every extensibility (for final unions in non-delimited data, the construction rule cannot be carried out when decoding with the reader type, so there the extra checks act as a safety measure) |
| Origin | pre-existing |
| Interop severity | medium |
| Verification | U#4, parts (b) and (c). The reproduction verifier confirmed. The spec verifier answered "partly": (b) and (c) below are clear deviations, while part (a) of the original finding is a legitimate reading and has moved to UNION-9. This entry follows that correction. |
| Spec | Table 19 UNION_TYPE construction column ([p.82](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-82), [p.83](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-83)); 7.2.2.7 Table 11 ([p.72](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-72)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:4097-4130` (`xt_union_writer_unlabeled_invalid_disc_values_assignable`, rejections at `:4113` and `:4117`), called at `:4342` |

**Triage:** The Table 19 construction column (p.82-83) defines both cases fully: the invalid discriminator becomes the default value, a reader member the writer did not send gets its default value (b), and a writer member that selects nothing at the reader is truncated (c). Example 5 (p.102) shows this as the intended enum-evolution use of a USE_DEFAULT discriminator. For appendable unions in XCDR2 (DHEADER) and mutable unions (EMHEADER) the reader can detect an omitted member and skip a surplus one; Cyclone's runtime already defaults an omitted appendable case (c876fc512), `normalize_mutable_uni_xcdr2` accepts a mutable union with nothing after the discriminator, and under DISCARD Cyclone accepts exactly the truncation of (c) that it rejects under USE_DEFAULT. The rejections are therefore over-broad and inconsistent with Cyclone's own handling of the same layout. The final-union part is a defensible limitation, not something the model requires: in non-delimited encodings, rejecting (b) prevents a misparse, and cdrstream already refuses such representations. Action: fix Cyclone by limiting the (b) and (c) rejections to unions whose data is not delimited (final unions). For appendable and mutable unions, accept the pair, and verify that cdrstream defaults the omitted reader member and skips the truncated writer member for mutable unions as it does for appendable XCDR2.

**XTypes 1.3:** The type rules do not mention TryConstruct. At construction time, an invalid discriminator is set to its default value. If that value selects a reader member that the writer did not send, the member is "set to its default value". If it selects no reader member, the writer member is "truncated".

**Cyclone:** When the reader discriminator is USE_DEFAULT and the writer can produce discriminator values that are invalid at the reader and carry no explicit writer label, the following applies.
- (b) If the writer has no default member and the reader's default value selects a member, the pair is rejected (MISSING_CASE).
- (c) If the writer has a default member and the reader's default value selects no member, the pair is rejected (MISSING_CASE). If both exist, the reader member must be assignable from the writer's default member.

This holds for every extensibility. Separately, cdrstream refuses a data representation in which such a discriminator (enum or bitmask, USE_DEFAULT or TRIM) is not delimited (`dds_stream_get_ops_info_uni`, `dds_cdrstream.c:1264-1270`). For example, a final struct containing a final union with such a discriminator cannot be used with XCDR2 at all.

**Example:**
- (b) Reader `@appendable union R switch(@try_construct E2){case A: long a; case B: long b;}`, writer `@appendable union W switch(E3){case A: long a; case B: long b;}`. 1.3: assignable, and value C becomes A with `a = 0`. Cyclone: rejected.
- (c) Reader `{case B: long b;}`, writer `{case B: long b; default: long d;}`, with reader default value A. 1.3: assignable, and C becomes A, which selects nothing, so `d` is truncated. Cyclone: rejected. The same reader accepts that writer under DISCARD, even though writer value A then truncates `d` in exactly the same way.

**Interoperability impact:** USE_DEFAULT on a discriminator is meant for enum evolution: a reader keeps working when the writer adds literals. A conforming peer matches (b) and (c) for appendable and mutable unions. Cyclone does not, although for appendable unions in XCDR2 its runtime can construct the result of (b), since c876fc512 defaults an omitted appendable case (for mutable unions this remains to be verified, see Triage).

**Evidence:** `$XT13/unions/p.xml` `P::S5W/P::S5R` (b) and `P::S6W/P::S6R` (c), both re-run: REJECTED. `$XT13/unions-verify/v.xml` with UX ∈ {mutable, appendable, final} and TC ∈ {discard, use_default, trim}: `F5bW/F5bR` and `F5cW/F5cR` are rejected only with use_default. For final unions, (c) is also rejected by the label-set rule.

**Notes:** For final unions, (b) is what prevents a misparse: the writer sends only the discriminator, and the reader would read the next field as `a`. That could be kept while (b) and (c) are relaxed for appendable (XCDR2) and mutable unions.

#### UNION-6. Explicit labels on the default member count as real labels, although 1.3 calls them semantically irrelevant
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | differs from 7.5.2.7.2, which calls such labels semantically irrelevant: stricter for final unions (the labels must match), more permissive in the common-label rule (a label shared only through the default members counts) |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (U#12) |
| Spec | 7.5.2.7.2 default_label ([p.208](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-208)); Table 19 UNION_TYPE ([p.82](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-82), [p.83](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-83)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:3836-3863`, `:4278-4285`, `:4305`, `:4315-4337` |

**Triage:** The union type model (7.2.2.4.4.3, p.58) defines a union as a mapping from discriminator values to members, and 7.5.2.7.2 (p.208) says explicit labels on the default member do not change it. Two final unions with identical mappings are therefore the same final type for every purpose assignability serves, and they serialize identically. Cyclone's `label_seq` comparison (`:4281`, and the pairing of UNION-2) rejects them, and its common-label test (`:4284`, `:4346`) counts a value that selects only the default member on both sides. A "syntactic" reading is not coherent with the model: it makes matching depend on syntax the spec declares meaningless, and on whether a peer's TypeObject generator keeps or drops such labels (unverified for other vendors). That the TypeObject carries `label_seq` does not make the labels meaningful, and the writer-label loop (`:4318`) gives the same result under both readings; the impact is a matching decision for unusual IDL, with no misread data. Action: fix Cyclone, low priority, as part of the UNION-2 rework: compare final unions by value-to-member mapping, ignoring explicit labels on the default member, and exclude such labels from the common-label test. No OMG issue needed; an editorial note in Table 19 pointing to 7.5.2.7.2 is optional.

**XTypes 1.3:** 7.5.2.7.2 says that explicit labels on the default member are "semantically irrelevant", because the default member applies either way. Table 19 refers to "labels" without saying whether these count, both in the identical-set rule for final unions and in the common-label rule.

**Cyclone:** The identity check for final unions compares the default member's explicit labels, so `{case 1: default: a; case 2: b}` and `{default: a; case 2: b}` differ. The common-label rule counts a label that is shared only through the two default members. Since 0cdf6ac69 those labels are also checked in the per-label writer loop. That part gives the same result under either reading, because the reader member selected is the same.

**Example:** `@final union R switch(long){case 1: default: long a; case 2: long b;}` against `@final union W switch(long){default: long a; case 2: long b;}`. Both map values to members in the same way. Following 7.5.2.7.2: assignable. Cyclone: rejected both ways. In the other direction, two appendable unions whose only shared explicit label 7 sits on both default members are accepted by Cyclone. An implementation that ignores such labels finds no common label and rejects them. The same reader is rejected (NO_OVERLAP) against a writer that lacks the redundant label, although the mapping is the same.

**Interoperability impact:** The decision differs from a peer that follows 7.5.2.7.2 only for IDL with redundant labels on the default member. That is unusual, but Cyclone's idlc keeps those labels in the TypeObject (`add_union_case` skips only the `default` label itself).

**Evidence:** `$XT13/unions/d.xml`: `D::SW/D::SR` re-run REJECTED, `D::TW/D::TR` re-run NOT REJECTED. `$XT13/unions-verify/d13.xml` (`D13::FW/FR` REJECTED both ways; `D13::AW/AR` match; `AW2` NO_OVERLAP).

**Notes:** 7.5.2.7.2 together with the union model already settles the point for both the identical-set rule and the common-label rule; at most an editorial cross-reference in Table 19 would help.

#### UNION-7. A reader label that is not a valid value of the writer's discriminator is exempt from the rule about T1 labels that select the T2 default
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | more permissive than a numeric reading of the Table 19 bullet on T1 labels that select the T2 default: Cyclone does not apply it to reader labels the writer's discriminator cannot represent (a value that T2 cannot represent selects no T2 member) |
| Origin | this branch (0cdf6ac69). The filter is deliberate code, but the commit message does not mention it. |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (U#6). That the pair was rejected before 0cdf6ac69 rests on reading the code: the old condition `!(m1->flags & IS_DEFAULT) && !t1_selects_t2_member && t2_def_m`. |
| Spec | Table 19 UNION_TYPE bullet on non-default labels in T1 that select the T2 default ([p.82](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-82)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:4175-4186` (`xt_union_member_reaches_writer_default`), `:4291-4300` |

**Triage:** The bullet (p.82) exists to make sure the writer's default-member payload can be read into the reader member it reaches. A reader label for a literal that the writer's enum or bitmask cannot represent never receives any writer payload, so there is nothing to check. Read with the row's stated purpose (select the T1 member from the T2 discriminator value) and the construction column, such a label selects nothing in T2, which is what Cyclone's filter implements; the matching decision is safe. The literal sentence leaves the point open, and only an implementation that applied it numerically to values the writer cannot send would disagree, a hypothetical that should not drive severity. The asymmetry with UNION-3 is a Cyclone problem on the UNION-3 side. Action: no Cyclone change; mention the filter in a code comment or commit note. Raise an OMG clarification, which can go into the UNION-9 issue together with the UNION-3 point: "selects" applies only to values representable in the other side's discriminator type.

**XTypes 1.3:** If a non-default T1 label selects T2's default member, the T1 member's type must be assignable from the T2 default member's type. 1.3 does not say whether a T1 label outside T2's enum (or bitmask) "selects" T2's default.

**Cyclone:** Only reader labels that are valid values of the writer's discriminator are considered. A reader label for a literal missing from the writer's enum is skipped.

**Example:** Reader `@appendable union R switch(E3){case A: long a; case C: string c;}`, writer `@appendable union W switch(E2){case A: long a; default: long d;}`. Numeric reading of the bullet: rejected (C "selects" `d`, and string is not assignable from long). Construction reading, and Cyclone: accepted. With the string member on label B, which is valid at the writer, Cyclone rejects the pair.

**Interoperability impact:** Cyclone's reading is safe, because the writer can never send C. Peers that follow the construction reading agree with Cyclone; only an implementation that applied the sentence numerically would reject the pair, and no such peer is known.

**Evidence:** `$XT13/unions/q.xml` `Q::STW/Q::STR`, re-run: NOT REJECTED. `$XT13/unions-verify/v.xml` `V::F7W_s/V::F7R_s` matches, and the control `V::F7W_s/V::F7cR_s` is REJECTED.

**Notes:** UNION-3 is the mirror image: a writer label that is invalid at the reader is not filtered. The two rules are therefore asymmetric; the fix belongs in UNION-3.

#### UNION-8. The common-label rule is applied to final unions, so final unions that have only a default member are rejected
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | stricter than the Table 19 last bullet, which requires a common non-default label only for non-final unions |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (U#1) |
| Spec | Table 19 UNION_TYPE last bullet ([p.83](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-83)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:4346` (`if (!any_match) ... DDSI_NONASSIGN_NO_OVERLAP`) |

**Triage:** Table 19 (p.83) requires an identical label set for final unions and a common non-default label only "otherwise". Cyclone applies the common-label test at `:4346` to every extensibility. For final unions with identical non-empty label sets it always passes, so in practice it only rejects final unions whose only member is the default member (for example, string bounds that differ under `ignore_string_bounds`), plus empty final KeyHolder projections (KEY-11). Nothing in the model justifies rejecting two final unions with identical (empty) label sets and assignable default members, since the identical-set rule already rules out unrelated final unions; this is a coding slip in an edge case. Action: fix Cyclone by applying the NO_OVERLAP test only when the extensibility is not FINAL, then re-check KEY-11.

**XTypes 1.3:** For final unions the label sets must be identical. "Otherwise", meaning for appendable and mutable unions, there must be a common label other than the default label.

**Cyclone:** `any_match` is required for every extensibility, and it is computed only from explicit labels. Two final unions that are not equivalent and whose only member is a default member (no explicit labels) are rejected with NO_OVERLAP. Final unions with identical non-empty label sets always satisfy `any_match`, so only this case is affected.

**Example:** `@final union R switch(long){default: string<10> x;}` against `@final union W switch(long){default: string<20> x;}`, with `ignore_string_bounds` TRUE. 1.3: assignable. Cyclone: rejected.

**Interoperability impact:** This is an edge case. The same root cause also rejects final unions whose KeyHolder projection is empty (KEY-11).

**Evidence:** `$XT13/unions/p.xml` `P::S3W/P::S3R`, re-run: REJECTED, "no common members/labels". `$XT13/unions-verify/v.xml` `V::F2W/V::F2R` is REJECTED with `-x 1` and `-x 2`. The appendable version is also rejected, which is correct under 1.3.

#### UNION-9. 1.3 does not say which reader member a writer label reaches after a USE_DEFAULT discriminator substitution, and Example 5 contradicts itself; Cyclone uses the member selected by the default value
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | fills a gap in the Table 19 type rule the way Example 5 describes: a substituted writer label is checked against, and constructs, the member that the reader's default discriminator value selects; stricter than a reading that exempts substituted labels from the per-label check |
| Origin | pre-existing |
| Interop severity | low |
| Verification | part (a) of finding U#4, reclassified by the spec verifier as a legitimate reading, merged with verifier note G2m5. The runtime behaviour was checked for this report. |
| Spec | Table 19 UNION_TYPE ([p.82](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-82)); 7.3.1.2.1.12.5 TryConstruct Example 5 ([p.101](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-101), [p.102](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-102)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:4005-4012` (`xt_union_selected_reader_member` substitutes `t1_disc_def_v`), loop `:4315-4337`; `src/core/cdr/src/dds_cdrstream.c:4803` |

**Triage:** The Table 19 header (p.82) requires that the selected T1 member be transformed correctly. Under USE_DEFAULT the construction column (p.82-83) sets O1's discriminator to its default value, which selects a member, and Example 5 (p.102) says that member is constructed from the writer's member; its e1/e2 slip gives the same meaning whichever way it is corrected. Cyclone checks that member against the writer member (`:4005-4012`, `:4322`) and decodes it from the writer payload at run time (`dds_cdrstream.c:4803`), which is complete and consistent. A truncate-and-default reading contradicts Example 5's explicit wording, leaves O1's selected member unspecified, and gives up the guarantee the header promises. The spec defects are the typo and Table 19's silence on how a substituted discriminator selects; whether any vendor reads it otherwise is unknown. Action: no Cyclone change. Raise an OMG issue to correct Example 5 (e1_value versus e2_value) and to state in Table 19 that, with a USE_DEFAULT reader discriminator, a T2 label invalid in T1 selects the member chosen by T1's default discriminator value, which must be assignable from the T2 member; the same issue can note that under DISCARD such labels select nothing (UNION-3).

**XTypes 1.3:** The type rule covers non-default writer labels that "select some member in T1". It does not say whether a label that becomes the default value through USE_DEFAULT selects the member for that default value. In Example 5, the default literal is ENUM2, which selects `e2_value`, yet the text says that `O1.e1_value` is "constructed from O2.e3_value". Both possible corrections (e1 should read e2, or the default should be ENUM1) mean that the member selected by the default value is constructed from the writer's member. Example 5 also uses unannotated unions. Under the 1.3 default (appendable, 7.3.1.2.1.8, [p.96](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-96)) they are not final, so the label-set rule does not apply.

**Cyclone:** Each writer label that is invalid at the reader is checked against the member selected by the reader's default value. At run time the discriminator is replaced by the default value, and that member is decoded from the writer's member payload. This agrees with Example 5 once the typo is corrected.

**Example:** Reader `@appendable union R switch(@try_construct E2){case A: short a; case B: long b;}`, writer `@appendable union W switch(E3){case A: short a; case B: long b; case C: long c;}`. Cyclone rejects the pair (short `a` against long `c`). With `a` declared long, it matches, and `C`/`c=70000` is delivered as `A`/`a=70000`, for appendable and mutable unions alike. A peer that read "selects some member in T1" as excluding such substituted labels, against Example 5, would match the short version and construct `a` by its own TryConstruct rule.

**Interoperability impact:** Cyclone follows Example 5. It is unknown whether another vendor reads Table 19 otherwise; if one does, matching decisions for USE_DEFAULT discriminators differ, and the OMG clarification would settle it.

**Evidence:** `$XT13/unions/t.xml` with `TC=use_default AT=int16`, re-run: REJECTED. `$XT13/unions-verify/v.xml` `V::F5aW_s/V::F5aR_s` with `AT=int32` and UX ∈ {appendable, mutable}, TC ∈ {use_default, trim}, input `$XT13/unions-verify/in6.xml`: matched, and the reader delivered `<discriminator>A</discriminator><a>70000</a>` (run for this report).

**Notes:** A candidate for an OMG issue: fix Example 5 and state in Table 19 how USE_DEFAULT discriminators interact with the per-label rule. This entry is part (a) of finding U#4; UNION-5 keeps the parts that are clear deviations. UNION-3 covers the DISCARD counterpart (a writer label invalid at the reader without USE_DEFAULT).

#### UNION-10. Table 21 forbids @try_construct on the union discriminator, while 7.2.2.7, 7.3.1.2.1.12 and Example 5 allow it; Cyclone allows it
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | more permissive than the Table 21 row (Cyclone accepts @try_construct on the discriminator); agrees with 7.2.2.7, 7.3.1.2.1.12, the Table 19 construction column, Example 5 and the TypeObject discriminator flags |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (G2#7) |
| Spec | Table 21 ([p.104](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-104)); 7.2.2.7 ([p.72](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-72)); 7.3.1.2.1.12 ([p.99](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-99)); Example 5 ([p.102](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-102)) |
| Code | `src/tools/idlc/libidl/src/annotation.c:1099-1103`; `src/tools/idlc/libidl/src/descriptor_type_meta.c:532-543` |

**Triage:** Table 21 (p.104) excludes the union discriminator from @try_construct, but the rest of the spec says the opposite: 7.2.2.7 (p.72) extends TryConstruct to the discriminator, 7.3.1.2.1.12 (p.99) lists it, the Table 19 construction column (p.82) refers to the discriminator's TryConstruct DEFAULT, Example 5 (p.102) annotates the switch type, and Annex B gives UnionDiscriminatorFlag the try-construct flags, so the TypeObject can represent it. The table row is the defect, probably from grouping @try_construct with @id, @hashid and @external; 1.4 Beta 1 confirms this by listing @try_construct separately for union members including the discriminator. Cyclone takes the reading of the rest of the spec and acts on it consistently in idlc, assignability and cdrstream. Whether any compiler follows the Table 21 row literally is an assumption, not a known fact. Action: no Cyclone change. On the OMG side, confirm that the 1.4 Beta 1 correction covers this; otherwise raise an issue to give @try_construct its own Table 21 row that includes the union discriminator.

**XTypes 1.3:** Table 21 lists `@try_construct` (in the same row as `@id`, `@hashid` and `@external`) for "Union members (except union discriminator)". 7.2.2.7 and 7.3.1.2.1.12 say it extends to the discriminator, and Example 5 writes `switch ( @try_construct T1Enum )`.

**Cyclone:** idlc accepts `@try_construct` on the switch type and sets the discriminator flags to USE_DEFAULT (0x12, including the must-understand flag), and the assignability code and cdrstream act on it.

**Interoperability impact:** A compiler that followed the Table 21 row literally would reject such IDL or drop the annotation (whether any does is not known). Its TypeObject would then carry DISCARD, which gives a different hash and a different handling of discriminator values that are out of range.

**Evidence:** `$XT13/idlmap/flags.idl`: the dump shows `UNION U disc flags=0x12`.

#### UNION-11. An appendable union case that the writer omits but the reader has is defaulted only in XCDR2; under XCDR1 the endpoints match and every such sample is dropped
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | stricter than the Table 19 construction column at run time, in XCDR1 only (samples are dropped instead of defaulting the reader case); the match decision follows 1.3. 1.3's own XCDR1 encoding of appendable types makes the construction rule impossible in general, but not in the layout below |
| Origin | pre-existing; c876fc512 (this branch, deliberate) added the defaulting for XCDR2 only |
| Interop severity | medium |
| Verification | runtime part of U#14: spec verifier confirmed; reproduction verifier corrected "only with other vendors' XCDR1 data" to "also between two Cyclone endpoints". Verifier note Um3 is the same observation. Re-checked independently by two section writers. AGG-4 is merged here |
| Spec | Table 19 UNION_TYPE construction column ([p.82](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-82), [p.83](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-83)); 7.4.1.2 PL_CDR ([p.140](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-140)); 7.4.3.5.3 rule (29), appendable types in XCDR1 encoded as final ([p.165](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-165)) |
| Code | `src/core/cdr/src/dds_cdrstream.c:1000-1008` (`union_case_may_be_omitted` requires `DDSI_RTPS_CDR_ENC_VERSION_2`), `:6240` |

**Triage:** The Table 19 construction rule (p.82-83) sets a reader-only selected member to its default value whatever the encoding, and Cyclone's match decision assumes that behaviour. An appendable union that is a direct member of a mutable struct in PL_CDR is bounded by its parameter header (7.4.1.2, p.140), even though rule (29) encodes the union itself without a DHEADER, so the reader can see that only the discriminator was sent, just as with the XCDR2 DHEADER. Cyclone defaults the case only in XCDR2 (`union_case_may_be_omitted`) and drops every such sample in XCDR1: silent data loss after a successful match, which the spec does not call for and which also happens between two Cyclone endpoints. Where XCDR1 really cannot delimit the union, the coherent remedy is for matching or the data-representation choice to account for it, not a silent drop. Severity is medium on the assumption that some peers default to XCDR1 for mutable types; no specific vendor has been verified. Action: fix Cyclone so that in XCDR1 an omitted appendable union case is accepted when the enclosing parameter length ends right after the discriminator, and the reader member is defaulted. Where the omission cannot be detected in XCDR1, make the type or data-representation check refuse the pair (see AGG-7).

**XTypes 1.3:** If the discriminator value selects a reader member but no writer member, the reader member is set to its default. The rule does not depend on the encoding. An appendable union that is a direct member of a mutable struct needs only plain (not strong) assignability, so such pairs match in either encoding. In XCDR1, rule (29) encodes appendable types like final ones, without a DHEADER.

**Cyclone:** c876fc512 accepts the omitted case only when the union's XCDR2 DHEADER ends immediately after the discriminator. An appendable union can be a direct member of a mutable struct written with PL_CDR (`-x 1`); in the probes, topic creation with XCDR1 failed for final and appendable wrapper structs around an appendable union. In that layout the union value is bounded by its parameter header, so the reader could detect the omission, but normalization rejects the sample ("failed in type conversion") and it is lost. The type check still matches the endpoints, so the failure is silent apart from the trace. In XCDR2 the same pair delivers the reader case with its default value. In the opposite direction, where the writer has an extra case that the reader lacks, truncation works in XCDR1 because the PL member header delimits the union.

**Example:** Writer `@appendable union W switch(octet){case 1: unsigned long a; case 2: unsigned long b;}`, reader the same plus `case 3: unsigned long c;`, each as a member of a `@mutable` struct. The writer sends discriminator 3. 1.3: the reader gets 3 with `c = 0`. Cyclone XCDR1: the sample is dropped. Cyclone XCDR2: `c = 0`.

**Interoperability impact:** Peers that publish XCDR1 (PL_CDR) data with appendable unions nested directly in mutable structs lose every sample whose discriminator selects a reader-only case. This also happens between two Cyclone endpoints, because Cyclone allows XCDR1 for this type shape. The match decision itself assumes construction behaviour that exists only for XCDR2.

**Evidence:** `$XT13/unions-verify/x1.txt` (fixture `src/tools/xmltype/tests/union_extensibility/types.xml`, `WriterSlot/WiderSlot`, `RD_EXTRA=3`, `-x 1`): the payload shows member 1 with parameter length 1 (the discriminator only), then "deserialization UnionExt::WiderSlot failed in type conversion" and a time-out; with `-x 2` the defaulted case is delivered. Re-run for this report: `$XT13/synth/unions-probe/x1.xml` with `SX=mutable`, `X::SN/X::SW`, `in_n3.xml`, `-x 1`: "deserialization X::SW failed in type conversion". The truncation direction (`X::SW/X::SN`, `in_w3.xml`) delivers the sample with the correct guard under `-x 1` and `-x 2`.

**Notes:** The c876fc512 commit message describes the XCDR2 encoding only, so XCDR1 was deliberately left out of scope; its claim that Table 19 requires defaulting is correct. Fix hint: in XCDR1, accept the omission when the enclosing parameter length ends after the discriminator. Related to AGG-7 (delimitedness ignores the data representation).

## 4. Part II: What gets compared: TypeObject representation and validation

### 4.1 TypeObject representation and minimal equivalence

This section covers what Cyclone writes into TypeObjects and how it compares them: the Annex B flag lists and minimal masks, Minimal member order (7.3.4.4/7.3.4.5), minimal equivalence by TypeIdentifier (7.3.4.7, Table 29), member ID assignment (7.3.1.2.1.1, 7.2.2.4.4.4.4) and @data_representation (7.3.1.2.1.15). Most items stem from contradictions inside 1.3 itself, chiefly Annex B comments against the type model and the body text. In those items (REP-1, REP-2, REP-3, REP-4, REP-5, REP-7, REP-9, REP-11, REP-12, REP-17) the comment, example, isolated sentence or gap in the text is the defective part. Cyclone takes the reading that agrees with the spec as a whole, so only a peer that implements the defective passage literally is affected, and OMG issues are worth raising (1.4 Beta 1 already corrects several). The real Cyclone defects are: key members lack IS_MUST_UNDERSTAND, deliberately, for interop (REP-6); TypeFlagMinimalMask is not applied, so @nested and @autoid(HASH) change minimal hashes even between Cyclone applications (REP-8); aliases are transparent only one level deep in strong assignability (REP-10); @data_representation is not intersected over nested types (REP-13) and an XML-only mask is dropped (REP-14); @hashid("") hashes the empty string (REP-15); and sequential IDs wrap past 0x0FFFFFFF (REP-16). A difference in encoding rarely changes the top-level match decision, but strong assignability of a non-delimited (final) writer type reduces to equality of minimal TypeIdentifiers (`xt_is_strongly_assignable_from`), so any encoding difference makes **every final struct or union that holds the affected type as a member, element or case** non-assignable (`WR_TYPE_NOT_DELIMITED`, "minimal identifiers differ"), and DISALLOW_TYPE_COERCION rejects the type itself; this section calls that the *nested-final cascade*. A few items go further: a TypeObject from a peer that follows a defective passage literally is rejected as invalid (REP-1, REP-4, REP-9), the same IDL gets different member IDs (REP-3 against Cyclone 11.0.x and older, REP-15), or a peer following the Annex B member order would have its data silently misread (REP-5).

#### REP-1. Enum and bitmask TypeObjects with flags 0 (no extensibility, as an Annex B comment suggests) are rejected as invalid by default
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | stricter than the Annex B EnumTypeFlag/BitmaskTypeFlag "Unused" comment; agrees with Figure 13, Table 12 and Table 18, which need enum extensibility to be carried |
| Origin | pre-existing |
| Interop severity | low |
| Verification | Four findings (G1#5, G2#4, E#2, G4#6). All verifiers confirmed the default rejection. The spec verifier of G2#4 noted that the encoding question is itself ambiguous (see REP-2), but that rejecting by default is more strict than 7.3.1.2.1.8. The repro verifier of G1#5 corrected what happens with AllowInvalidExtensibility=true (re-probed; see REP-2). |
| Spec | Annex B TypeFlag typedefs: EnumTypeFlag, BitmaskTypeFlag "Unused. No flags apply" ([p.281](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-281)); 7.3.1.2.1.8 ([p.96](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-96)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:1542-1549` `xt_valid_type_flags` (called for ENUM/BITMASK from `xt_validate_impl`, ~1912-1929); remote types via `src/core/ddsi/src/ddsi_typelib.c:1369-1373` `validate_component`; `src/core/ddsi/src/ddsi__cfgelems.h:1181` (AllowInvalidExtensibility, default false) |

**Triage:** The type model makes enumerated types FINAL or APPENDABLE (Figure 13, p.50; Table 12, p.74), and Table 18 (p.81) compares that extensibility and requires identical literals when final. Assignability can only compare what the TypeObject carries, and enum_flags/bitmask_flags is the only place for it, so the Annex B "Unused" comment (p.281) is the defective passage and flags 0 cannot come from an implementation that follows the spec as a whole. The 7.3.1.2.1.8 appendable default (p.96) is stated for aggregated types (AGG-1 applies it to unannotated enums and bitmasks as well) and covers representations that cannot express extensibility; it does not license emitting 0 where the representation can. Rejecting such a TypeObject is therefore coherent, and the opt-in AllowInvalidExtensibility (commit 6d4c41807 says some implementations omit the flag) is a pragmatic tolerance that maps 0 to APPENDABLE. Severity is low because peers that follow the coherent reading are unaffected; which real products send 0 is not established here, and the silent no-match without a status is a diagnosability weakness rather than a conformance issue. Action: no change to matching; keep the opt-in tolerance and optionally log a clear warning naming AllowInvalidExtensibility when a received enum or bitmask has flags 0. Raise an OMG issue to fix the Annex B EnumTypeFlag/BitmaskTypeFlag comments (IS_FINAL or IS_APPENDABLE, exactly one set), already cited in the code as DDSXTY14-24.

**XTypes 1.3:** An Annex B comment says no type flags apply to enumerated and bitmask types. An implementation that follows that comment literally sends `enum_flags = 0` and `bitmask_flags = 0`. 7.3.1.2.1.8, stated for aggregated types, says that when the representation of a type does not indicate its extensibility, the type "shall be considered appendable". The type model and Table 18, however, give enums an extensibility that must be compared (REP-2), and the flags field is the only place in the TypeObject that can carry it.

**Cyclone:** `xt_valid_type_flags` returns BAD_PARAMETER for an enum or bitmask whose flags contain neither IS_FINAL nor IS_APPENDABLE. The code comment notes that the Annex B comment calls the field unused. The check is skipped only when Compatibility/AllowInvalidExtensibility is true, which is not the default. Validation is shared by local and received (TypeLookup) types. A received type that fails is marked invalid, and so is every type that depends on it. The endpoint then never matches and no status is raised. With the option set, flags 0 are read as APPENDABLE (`xt_get_extensibility`, `3684-3698`), in line with the 7.3.1.2.1.8 default.

**Example:** peer `enum E {A, B}; @final struct S { E e; };` with minimal `enum_flags = 0`. Under the Annex B comment: a valid type, identical to the reader's. Under the type model it is not a valid TypeObject, because enum_flags must carry the enum's extensibility. Cyclone: "ddsi_xt_type_add_typeobj with invalid type object", S stays unresolved (TYPE_UNRESOLVED), no match.

**Interoperability impact:** With default configuration, every topic type from a peer that implements the Annex B comment literally and contains an enum or bitmask at any depth is unusable, even when the IDL is byte-identical on both sides, and no status reports why. Peers that set IS_FINAL or IS_APPENDABLE are unaffected.

**Evidence:** Re-run for this report: `$XT13/verify-minequiv/mut/p` → `$XT13/synth/rep-probe/mut.out`, section F6. Enum flags 0 gives `add_typeobj ret -3` and REJECT code 1 (TYPE_UNRESOLVED) for E, FE{E} and OFE{FE}, in both directions. Earlier probes: `$XT13/enum/probe.c` (ddsi_xt_validate gives -3 for enum flags 0 and bitmask flags 0, and 0 for FINAL or APPENDABLE); `$XT13/v-idlmap/c/probe.c` (installs the TypeObject through `ddsi_type_add_typeobj`, the TypeLookup path; -3 by default, 0 with the option); `$XT13/verify-recursive/h1/p7.c` (S{E c} unresolved by default, resolved with the option).

**Notes:** Making 0 mean APPENDABLE by default would extend the tolerance to every such peer; conformance does not require it, and on its own it still leaves the extensibility mismatch of REP-2 against unannotated (final) Cyclone enums. VAL-8 covers how Cyclone validates the other flag fields that Annex B marks "Unused" (there it requires them to be zero).

#### REP-2. Enum extensibility is carried in enum_flags (which an Annex B comment calls unused) and compared, and unannotated Cyclone enums are FINAL
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | differs from the Annex B "Unused" comment and from reading 7.3.1.2.1.8 as the only source of enum extensibility; agrees with Figure 13, Table 12 and the Table 18 ENUMERATION_TYPE row. enum_flags/bitmask_flags carry IS_FINAL or IS_APPENDABLE, enum extensibility must be equal, and flags 0 (accepted only with AllowInvalidExtensibility) count as APPENDABLE. |
| Origin | pre-existing |
| Interop severity | low |
| Verification | E#3: spec and reproduction verifiers confirmed. The consequence with AllowInvalidExtensibility=true comes from the G1#5 repro correction and from verifier notes G1m3/G4m0, and was re-probed for this report. Em2 (7.3.1.2.1.8 names only aggregated types) is merged here. |
| Spec | 7.2.4.4.7 Table 18, ENUMERATION_TYPE row ([p.81](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-81)); 7.2.3 Table 12 ([p.74](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-74)); 7.2.2.4.1.2 Figure 13 ([p.50](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-50)); 7.3.1.2.1.8 ([p.96](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-96)); Annex B TypeFlag and its typedefs ([p.281](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-281)) |
| Code | `src/tools/idlc/libidl/src/descriptor_type_meta.c:597-620` `get_bitmask_flags`/`get_enum_flags`; `src/core/ddsi/src/ddsi_typewrap.c:3684-3698` `xt_get_extensibility`, `4135-4172` `xt_is_assignable_from_enum` (comment at 4139 cites OMG issue DDSXTY14-24) |

**Triage:** The same model argument as REP-1 applies. Figure 13 and Table 12 (p.50, p.74) give enums and bitmasks FINAL or APPENDABLE extensibility, and the Table 18 ENUMERATION_TYPE row (p.81) makes enum extensibility part of assignability and the final case stricter, so it must be in the TypeObject and must be compared, which is reading 1 and what Cyclone does (`descriptor_type_meta.c:597-620`, `ddsi_typewrap.c:4135-4142`). Reading 2 rests only on an Annex B comment and on 7.3.1.2.1.8 naming aggregated types; it would make @final on an enum meaningless for matching and leave the Table 18 final-literal rule impossible to evaluate. Not comparing bitmask extensibility agrees with Table 18's bitmask row. The real interop cost is separate: idlc defaults unannotated enums to FINAL (APPENDABLE only with `-x appendable`, `tree.c:2948-2952`), while 1.3 makes APPENDABLE the default, so a peer whose compiler applies the spec default produces an appendable enum that never matches Cyclone's plain enum; that is the default-extensibility deviation of AGG-1, and the rejection between final and appendable enums is what Table 18 requires. Checking this entry also turned up a small idlc defect: `idl_has_unset_extensibility_r` (`tree.c:4172`) never warns for unannotated enums and bitmasks, and returns after the first module, so later modules are skipped. Action: no change to the encoding or the comparison; settle the unannotated-enum default under AGG-1; fix `idl_has_unset_extensibility_r` to include enums and bitmasks and to continue past the first module. OMG issue (DDSXTY14-24): Annex B should list F/A for EnumTypeFlag/BitmaskTypeFlag, and 7.3.1.2.1.8 should cover enums and bitmasks.

**XTypes 1.3:** The passages conflict. The type model gives enumerated types an extensibility of FINAL or APPENDABLE (Figure 13, Table 12). Table 18 requires equal extensibility for assignable enums, and identical literals when they are final. But the Annex B comments assign it no place in the TypeObject: the F/A/M comment lists only "Struct, Union", and EnumTypeFlag/BitmaskTypeFlag are marked unused. 7.3.1.2.1.8 says @extensibility applies to aggregated types. In reading 1 the flags carry the extensibility. In reading 2 the flags are 0, every enum seen through a TypeObject is appendable by 7.3.1.2.1.8, and @final on an enum has no effect on matching. Only reading 1 is consistent with the type model and Table 18.

**Cyclone:** Reading 1. idlc writes IS_FINAL or IS_APPENDABLE into both the minimal and the complete object. Without an annotation it writes IS_FINAL, because idlc's default extensibility is final (AGG-1). `xt_is_assignable_from_enum` rejects enums whose extensibility differs (`DIFFERENT_EXTENSIBILITY`). Bitmask extensibility is never compared, which agrees with Table 18.

**Example:** reader `enum E {A, B};` from Cyclone (flags IS_FINAL), writer `enum E {A, B};` from a reading-2 peer (flags 0), with AllowInvalidExtensibility=true so that REP-1 does not apply first. Reading 2: assignable. Cyclone: E, FE{E} and OFE{FE} are all rejected with DIFFERENT_EXTENSIBILITY. If the Cyclone enum is @appendable, E and FE{E} match. OFE{FE} is still rejected through the nested-final cascade, because the enum hashes differ.

**Interoperability impact:** The cost that matters with real peers comes from idlc's default, not from the encoding: a plain IDL enum from Cyclone fails against any peer, whatever its encoding reading, whose IDL compiler applies the 7.3.1.2.1.8 appendable default to enums, because Cyclone's unannotated enums are final (AGG-1). Against a reading-2 peer, which follows the Annex B comment literally, a plain IDL enum from Cyclone never matches, even with the compatibility option. A final enum and an appendable enum with the same literals never match in Cyclone, as Table 18 requires; reading 2 would match them.

**Evidence:** Re-run for this report: `$XT13/synth/rep-probe/mut-allowinv.out` (same probe with `<Compatibility><AllowInvalidExtensibility>true</AllowInvalidExtensibility></Compatibility>`). `[enum0]` E, FE and OFE give code 3 (DIFFERENT_EXTENSIBILITY) both ways. `[enum0 appendable]` E and FE are ASSIGNABLE, and OFE gives code 4 (WR_TYPE_NOT_DELIMITED). `$XT13/enum/types.xml`: final enum {A,B} against appendable {A,B} is rejected, and final {A,B,D} against final {A,B} is rejected both ways. idlc dump `$XT13/idlmap/flags.idl`: E 0x1, @appendable EA 0x2, bitmask BM 0x1.

**Notes:** Worth an OMG issue (the code already cites DDSXTY14-24). The spec fix is to state the existing encoding (F or A in enum_flags/bitmask_flags) in Annex B and to extend 7.3.1.2.1.8 to enums and bitmasks. VAL-8 covers the validation of the other "Unused" flag fields.

#### REP-3. Union case member IDs are numbered from 1, because the discriminator is member 0
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | differs from a reading of 1.3 that leaves the discriminator without a member ID (CommonDiscriminatorMember has no member_id); follows 7.2.2.4.4.3 with 7.3.1.2.1.1: the discriminator holds member ID 0, so sequential case IDs start at 1 |
| Origin | pre-existing (6d20fffda, before the branch base) |
| Interop severity | medium |
| Verification | Both verifiers said "partly" (G2#0). Two claims were corrected. (1) 6d20fffda is already in the 11.1.0 tag in this repository. So the break is between Cyclone 11.1.0 and later on one side and 0.10.x/11.0.x on the other; it is not true that released Cyclone versions in general number from 0. (2) The rejection of final unions even with ignore_member_names comes from Cyclone's per-ID final-union label rule, not from 1.3. That rule is pre-existing and was tightened by 96f943ad1. G2m3 is merged here. |
| Spec | 7.3.1.2.1.1 ([p.92](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-92), [p.93](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-93)); 7.2.2.4.4.3 ([p.57](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-57)); Annex B CommonDiscriminatorMember, no member_id ([p.291](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-291)); 7.4.3.5.3 rules (27)/(28) ([p.164](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-164), [p.165](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-165)); Table 19 UNION_TYPE row ([p.82](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-82), [p.83](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-83)) |
| Code | `src/tools/idlc/libidl/src/tree.c:1424-1458` `assign_field_ids` (`first_sequential_id = 1u` at 1439), `1342-1358` `assign_id`; `src/tools/idlc/idlc/src/idlc.c:588` (`-f legacy-union-member-ids`); `src/core/ddsi/src/ddsi_dynamic_type.c:893`; `src/core/ddsi/src/ddsi_typewrap.c` `xt_is_assignable_from_union` (name/ID rule ~4241-4262; final-union per-ID label check at 4305) |

**Triage:** 7.2.2.4.4.3 (p.57) makes the discriminator the first member of the union, 7.3.1.2.1.1 (p.92-93) gives the first member of a base-less aggregated type ID 0 and each later member the previous ID plus one, 7.2.2.4.4.4.4 (p.59) requires unique member IDs, and rules (27)/(28) (p.164-165) serialize the discriminator as an MMEMBER, which needs an ID. Together these give reading A (discriminator 0, cases from 1); reading B leaves the mutable-union discriminator without an ID and numbers final and mutable unions differently, so it is not coherent, and CommonDiscriminatorMember lacking member_id is consistent with an ID fixed at 0. 1.4 Beta 1 confirms reading A: the discriminator is the first member and has ID 0 (7.2.3.2.4.3, p.79), and its 7.3.1.13.2 example assigns case IDs 1 and 2. Cyclone implements reading A everywhere. Severity is medium only because of Cyclone 0.10.x/11.0.x, which number from 0; that is a Cyclone versioning matter, which `idlc -f legacy-union-member-ids` addresses for final and appendable unions, not a spec conformance one. Two side points belong elsewhere: the rejection of final unions despite ignore_member_names comes from Cyclone's per-ID label rule (UNION-2), and final/appendable unions accepting an explicit case `@id(0)` (`tree.c:1475-1481` checks only mutable unions) duplicates the discriminator's ID, a minor Cyclone inconsistency that is harmless on the wire. Action: no change to the numbering; reject (or at least warn about) an explicit case ID 0 for all union extensibilities outside `-f legacy-union-member-ids`; document the break with Cyclone 11.0.x and older together with the legacy flag; handle the final-union rule under UNION-2. An OMG issue is needed only to carry the 1.4 text into 1.3 errata.

**XTypes 1.3:** Without an explicit @id, the first member of an aggregated type with no base gets ID 0 and each later member gets the previous ID plus one. 7.2.2.4.4.3 says the discriminator is "always considered to be the first member of a union". But the TypeObject's CommonDiscriminatorMember has no member_id, and rules (27)/(28) serialize the discriminator as an MMEMBER without stating which ID it carries. In reading A the discriminator has ID 0 and the cases start at 1. In reading B the discriminator has no ID and the first case gets 0. Reading B leaves the mutable-union discriminator without the ID its encoding needs; reading A follows from the passages above, and 1.4 Beta 1 states it outright. Table 19 requires union members with the same name to have the same ID, and the reverse, unless names are ignored.

**Cyclone:** Reading A, for all extensibilities, in idlc and in the dynamic-type API (`ddsi_dynamic_type_add_union_member`). The only way to get reading B is `idlc -f legacy-union-member-ids`, and only for final and appendable unions. Mutable unions always start at 1. Cyclone is not consistent about reading A either: final and appendable unions accept an explicit case `@id(0)`, which a discriminator owning ID 0 would forbid (compare REP-4).

**Example:** `union U switch (long) { case 1: long a; case 2: long b; };`. Cyclone: a=1, b=2. Cyclone 11.0.x (or a reading-B peer): a=0, b=1. 1.3 read as a whole, and 1.4 Beta 1 explicitly, give a=1, b=2, but the same IDL should still match itself across Cyclone versions. Cyclone: an appendable or mutable U matches only with ignore_member_names. A final U never matches, even with ignore_member_names, because Cyclone pairs final-union members by ID before comparing labels; 1.3 asks only for an identical label set. Every type that contains U fails too.

**Interoperability impact:** Any 0-based peer is affected: Cyclone 0.10.x/11.0.x and Cyclone built with the legacy flag; whether other implementations take reading B is not established here. Every union published with default TCE gets a different match decision against such a peer. Minimal hashes differ in all cases, so DISALLOW_TYPE_COERCION rejects as well.

**Evidence:** idlc dumps `$XT13/idlmap/ids.idl` and `$XT13/v-idlmap/a.idl`: final, appendable and mutable unions all give IDs 1, 2, and structs start at 0. An explicit @id(0) case gives 0, 1. `$XT13/v-idlmap/b.idl` (`-f legacy-union-member-ids`): final and appendable give 0, 1; mutable gives 1, 2. xmltype `$XT13/idlmap/x/types.xml` (`p.sh`, `p2.sh`), with writer IDs 0/1 against reader IDs 1/2. Final, `-c 11001`: rejected, "member ids differ for same name hash". Final, `-c 11101`: rejected, "missing case/enum label: reader member id=1". Appendable: rejected with `11001`, matched and sample delivered with `11101`. `git tag --contains 6d20fffda` lists 11.1.0.

**Notes:** The final-union per-ID rule is UNION-2 (made stricter by 96f943ad1). The inverted 1.3 wording of ignore_member_names is TCE-7. 1.4 Beta 1 already gives the discriminator ID 0, so the OMG issue is only a 1.3 erratum.

#### REP-4. Mutable unions reserve member ID 0 for the discriminator: case ID 0 is rejected in IDL, dynamic types and received TypeObjects
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | stricter than the 1.3 sentence making IDs 0-0x0FFFBFFF available to applications, for mutable-union cases; follows from the discriminator holding ID 0 (REP-3) and member-ID uniqueness (7.2.2.4.4.4.4) |
| Origin | pre-existing (6d20fffda) |
| Interop severity | low |
| Verification | Both verifiers said "partly" (G2#1). The behaviour was reproduced, including the remote TypeLookup path. The classification was corrected: under reading A, member-ID uniqueness forbids a case with ID 0, so Cyclone conforms under that reading. VAL-5 (the same item seen from TypeObject validation; spec and reproduction verifiers confirmed) is merged here |
| Spec | 7.2.2.4.4.4.4 ([p.59](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-59)); 7.2.2.4.4.3 ([p.57](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-57)); 7.3.1.2.1.1 ([p.92](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-92)); 7.4.3.5.3 rules (27)/(28) ([p.164](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-164), [p.165](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-165)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:1203-1245` `xt_valid_union_member_ids` (from `xt_validate_impl`, also for remote types via `src/core/ddsi/src/ddsi_typelib.c:1373`); `src/tools/idlc/libidl/src/tree.c:1475-1481`; `src/core/cdr/src/dds_cdrstream.c:5840-5895` `normalize_mutable_uni_xcdr2` (discriminator `m_id != 0` and case `m_id == 0` are errors), `5904-5920` `normalize_mutable_uni_xcdr1` (`phdr_mid != 0` is an error) |

**Triage:** Under the coherent reading established in REP-3 (7.2.2.4.4.3 p.57, 7.3.1.2.1.1 p.92-93), which 1.4 Beta 1 7.2.3.2.4.3 (p.79) states outright, the discriminator owns member ID 0. Member IDs must be unique within the type (7.2.2.4.4.4.4, p.59), so a mutable-union case with ID 0 collides with the discriminator and makes the PL_CDR/PL_CDR2 encoding (rules 27/28, p.164-165) ambiguous, because two EMHEADERs could carry ID 0. Rejecting such a case in idlc, in the dynamic type builder and in received TypeObjects, and requiring the discriminator's EMHEADER/PID to be 0 on the wire, is therefore what the spec as a whole requires; the 1.3 sentence that 0..0x0FFFBFFF is free for applications says nothing about unions and does not override uniqueness. Only a reading-B peer is affected, and reading B has no defined discriminator ID for mutable unions, so it cannot interoperate on the wire anyway; whether any real implementation uses it is not established here. Final/appendable unions accepting case ID 0 is the inconsistency noted under REP-3. Action: no change for mutable unions (make final/appendable consistent per REP-3); include in the REP-3 OMG issue that the discriminator has ID 0 and a case may not use it, as 1.4 Beta 1 already implies.

**XTypes 1.3:** IDs 0 to 0x0FFFBFFF are available to application types, and no sentence reserves an ID in unions. Mutable-union encoding needs an ID for the discriminator; read as a whole (REP-3), 1.3 gives it ID 0, and member IDs must be unique, so a case cannot also have ID 0.

**Cyclone:** For mutable unions only, a case with ID 0 is an error in idlc ("reserved for the union discriminator") and in the dynamic-type builder. `xt_valid_union_member_ids` rejects it in local and received TypeObjects alike, so the type is invalid. On the wire Cyclone writes the discriminator with EMHEADER/parameter ID 0. When reading, it requires that ID and treats a case header with ID 0 as a normalization error, in XCDR2 and XCDR1. Final and appendable unions accept a case with ID 0.

**Example:** `@mutable union U switch (long) { case 1: @id(0) long a; case 2: long b; };`, or the same union without @id from a reading-B peer that numbers from 0. Under reading B the type would be valid, although reading B gives the discriminator no ID for the parameter-list encoding. Cyclone: the received TypeObject is invalid, so there is no match.

**Interoperability impact:** No match with a reading-B peer for any mutable union, with any TCE setting. If that peer also writes a non-zero discriminator ID on the wire, Cyclone would drop every sample. Peers that follow reading A are unaffected.

**Evidence:** `$XT13/v-idlmap/c/probe.c` (TypeObject installed through `ddsi_type_add_typeobj`). Mutable union with case IDs 0/1 gives -3 (BAD_PARAMETER) and 1/2 gives 0. Final and appendable unions with 0/1 give 0. xmltype `$XT13/idlmap/x/types.xml` with `-E EXT=mutable -E WA=0 -E WB=1`: "add_member failed: Bad Parameter". The existing test `ddsc_typewrap/invalid_union_typeobject` (MutableUnionMemberIdZero) expects BAD_PARAMETER. `$XT13/verify-validation-repro/p.c` (validation view, group `mutunion0`, re-run): flags 0x4 (mutable) with case IDs 0,1 INVALID; flags 0x2 and 0x1 VALID.

**Notes:** VAL-5 (the validation side, G3#7) is merged here. The REP-3 OMG issue should state the discriminator's member ID 0 for 1.3 (as 1.4 Beta 1 does); REP-3 and REP-4 then follow from it.

#### REP-5. Minimal member order: Cyclone follows 7.3.4.5 (member_index), not Annex B (member_id), and mutable types keep declaration order
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | differs from the Annex B MinimalStructMemberSeq/MinimalUnionMemberSeq "ordered by member_id" comments and, for mutable types, from the 7.3.4.4 remark on member order; follows 7.3.4.5: Minimal struct and union members are in declaration (member_index) order for every extensibility |
| Origin | pre-existing |
| Interop severity | low |
| Verification | Spec and reproduction verifiers confirmed (G1#1). The repro verifier refined the consequence for mutable types: a final struct that contains a reordered mutable type loses equivalence but stays assignable, because the mutable type is delimited. The only rejection then is DISALLOW_TYPE_COERCION. Qm5 is merged here. TCE-4 (Q#5, the DISALLOW consequence for mutable types; reproduced by both verifiers, who reclassified it from "more strict" to ambiguity because 7.3.4.5 requires member_index order) is merged here. |
| Spec | 7.3.4.4 ([p.126](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-126)); 7.3.4.5 ([p.126](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-126), [p.127](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-127)); Annex B MinimalStructMemberSeq, MinimalUnionMemberSeq ([p.289](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-289), [p.291](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-291)); Table 19 appendable/final rules ([p.85](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-85)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:2017-2066` `add_minimal_typeobj` (sequence position taken as member_index), `4622-4623` (comment noting the Annex B difference) and the position-paired rules in `xt_is_assignable_from_struct`, `6238-6265` (emit); `src/tools/idlc/libidl/src/descriptor_type_meta.c` (members emitted in declaration order); `src/core/ddsi/src/ddsi_qosmatch.c:255` (DISALLOW comparison) |

**Triage:** For final and appendable types the serialized order is declaration order, and Table 19 (p.85) states their rules by member_index, which a Minimal object sorted by member_id cannot recover. Such an object cannot tell apart final types that serialize in different orders, which leads to the silent misread in the example, so the Annex B "ordered by member_id" comments (p.289, p.291) contradict the model and the normative 7.3.4.5 member_index rule (p.126-127) is the coherent one. 1.4 Beta 1 keeps member_index in its body text and corrects the struct comment, which is evidence that OMG saw the Annex B defect (the union comment was missed). The mutable part is a weaker internal tension: 7.3.4.4 says Minimal omits member order for mutable types, while 7.3.4.5 prescribes member_index for all, and 1.4 keeps that; Cyclone follows 7.3.4.5, at the cost that reordered but otherwise identical mutable types hash differently, which matters only under DISALLOW_TYPE_COERCION and for equality short-cuts, since assignability still pairs mutable members by ID. Sorting mutable members by ID would be the model-favoured alternative, but no implementation can adopt it unilaterally without breaking hash agreement, and the misread scenario needs a peer that implements the defective comment literally. Action: no Cyclone change. OMG issue: fix the MinimalUnionMemberSeq comment (still wrong in 1.4 Beta 1) and either delete the 7.3.4.4 claim about mutable member order or define an ID-sorted Minimal order for mutable types only.

**XTypes 1.3:** 7.3.4.5 orders Minimal struct and union members by member_index. Annex B differs (1.3 gives no reason for this): it orders the Complete member sequences by member_index but MinimalStructMemberSeq "by common.member_id" and MinimalUnionMemberSeq by member_id as well. 7.3.4.4 says Minimal leaves out member order for MUTABLE types. The Annex B member_id ordering agrees with 7.3.4.4: it drops declaration order (for every extensibility, so for final and appendable types as well). Only the 7.3.4.5 member_index ordering keeps it. Table 19 states the appendable/final rules in terms of member_index, and that index cannot be recovered from a Minimal object sorted by ID. This makes 7.3.4.5 the coherent rule for final and appendable types and the Annex B comments the defective part.

**Cyclone:** It emits members in declaration order and reads the sequence position of a received Minimal object as member_index, without checking or normalising the order. Final and appendable structs are paired by position. Mutable types also keep declaration order, so their minimal hash depends on it.

**Example:** `@final struct S { @id(5) long x; @id(2) long y; };`. Cyclone: [5, 2]. An Annex-B peer: [2, 5]. Annex B reading: the same type. Cyclone: STRUCT_MEMBER_MISMATCH in both directions (also for appendable). The opposite case is worse. The Annex-B peer's minimal object for S is byte-identical to Cyclone's for `struct S2 { @id(2) long y; @id(5) long x; }`, so Cyclone sees equal TypeIdentifiers and matches. But the peer serializes x first and Cyclone reads y first, so **data is silently misread**. The misread follows from the Annex B order discarding the serialized order, not from Cyclone's choice. For mutable types: writer `@mutable struct T { @id(0) long a; @id(1) long b; }`, reader `@mutable struct T { @id(1) long b; @id(0) long a; }`, DISALLOW_TYPE_COERCION. 7.3.4.4/Annex B reading: equivalent, match. 7.3.4.5 reading and Cyclone: no match (policy 24). Under ALLOW_TYPE_COERCION the pair matches, because assignability pairs mutable members by ID.

**Interoperability impact:** Only types whose member IDs do not increase in declaration order are affected (explicit @id, @autoid(HASH)). Against a peer that implements the Annex B comments literally (whether any does is not established here), such final and appendable structs are rejected (and so is everything containing them), or misread as above. Mutable structs, and unions of any extensibility, still match at top level, but their hashes differ. DISALLOW_TYPE_COERCION then rejects them, a reordered final union nested in a final type triggers the nested-final cascade (a mutable one does not, being delimited), and under ALLOW Cyclone has to resolve them through TypeLookup instead of short-circuiting on equal identifiers. Two Cyclone applications that declare the same mutable type in different orders also get different hashes.

**Evidence:** `$XT13/synth/rep-probe/mut.out` (re-run), section F2. The id-sorted S52 hash `a94a87ffc45d` equals Cyclone's S25 hash. Final and appendable against the Annex-B order give REJECT code 13 both ways; mutable gives ASSIGNABLE. `$XT13/minequiv/t2.c` (D.idl) gives the same results, including `@autoid(HASH)`. `$XT13/verify-minequiv/e2e/e2x.c` (re-run for this report): mutable U52 against U25 matches under ALLOW and does not match under DISALLOW. (The "DISALLOW" lines in `mut.out` show ASSIGNABLE only because that probe calls `ddsi_xt_is_assignable_from` directly, and DISALLOW is applied in QoS matching, not there.) `$XT13/qos-verify/p.c` (from TCE-4): 6a DISALLOW, mutable members a@0, b@1 declared in either order: no match, policy 24, no assignability trace; 6b the same pair under ALLOW matches. `$XT13/tce/dis.c` gives the same results.

**Notes:** TCE-4 (the DISALLOW consequence for mutable types, Q#5) is merged here. For final and appendable types only the 7.3.4.5 order keeps the serialized order in Minimal. The misread case is the one to cite in an OMG issue: under the Annex B reading, Minimal cannot tell apart final types that serialize in different orders.

#### REP-6. Key members do not get IS_MUST_UNDERSTAND, contrary to 7.2.2.4.4.4.8
| | |
|---|---|
| Triage | Cyclone defect; spec text should also be fixed |
| Kind | omits the IS_MUST_UNDERSTAND flag that 7.2.2.4.4.4.8 requires on key members (unless @must_understand is explicit) |
| Origin | pre-existing (deliberate, 441678ad7, for interoperability with RTI XCDR1) |
| Interop severity | low |
| Verification | Spec and reproduction verifiers confirmed (S#10, and the key part of G1#4). |
| Spec | 7.2.2.4.4.4.8 ([p.61](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-61)); Annex B MemberFlag, MemberFlagMinimalMask ([p.280](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-280)); 7.2.4.3 ([p.76](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-76)) |
| Code | `src/tools/idlc/libidl/src/descriptor_type_meta.c:470-495` `get_struct_member_flags` (M only from @must_understand); `src/core/ddsi/src/ddsi_typewrap.c:1575-1600` `xt_valid_member_flags` (accepts K without M), `3804-3818` `xt_is_strongly_assignable_from` |

**Triage:** 7.2.2.4.4.4.8 (p.61) says key members always have must_understand set, no passage of 1.3 contradicts it, and it fits the model, since a reader that cannot interpret the key cannot place a sample in an instance. Must-understand is encoded in MemberFlag and IS_MUST_UNDERSTAND is inside MemberFlagMinimalMask (p.280), so it is part of the minimal identity. Cyclone sets M only for an explicit @must_understand (`descriptor_type_meta.c:470-495`); commit 441678ad7 explains this as a deliberate choice for interop with an implementation that rejects XCDR1 data carrying M on keys, says most implementations omit M as well, and calls the result wrong. So it is a deviation under every coherent reading, chosen for interop; its effect is confined to hashes (final keyed structs nested in final/appendable containers or sequences, and DISALLOW_TYPE_COERCION, against peers that do set M), because Cyclone's assignability does not depend on M for keys. The coupling that makes the TypeObject flag follow the XCDR1 opcodes is Cyclone-internal. There is also a spec-side problem: the flag is redundant with K, the spec makes it part of the minimal hash without saying it must be materialized, and implementations diverge on it; the deviation also clashes with REP-7, where Cyclone does set the parallel implied M on the discriminator. Action: keep the deliberate behaviour while the interop constraint holds, but document it as a known deviation; the eventual fix is to decouple the TypeObject M flag from the XCDR1 parameter-header opcode and set M on key members, which changes TypeIdentifiers of keyed nested types and needs a compatibility plan. OMG issue: state whether K implies M in the TypeObject (materialized, or masked for hashing) so that hashes do not depend on it.

**XTypes 1.3:** Key members "shall always have their must understand attribute set to true". M is inside MemberFlagMinimalMask, so it is part of the minimal hash.

**Cyclone:** idlc and the XML/dynamic-type path set IS_MUST_UNDERSTAND only for an explicit @must_understand, not for @key. Validation accepts both forms, so the effect is limited to TypeIdentifiers.

**Example:** `@final struct N { @key long a; long b; }; struct T { @key long id; sequence<N> n; };`. A peer that follows 7.2.2.4.4.4.8 sets M on N.a. 1.3: the same type. Cyclone: "wr type not delimited ... minimal identifiers differ", no match.

**Interoperability impact:** Only final keyed structs are affected, through the nested-final cascade: used as a sequence or array element (rejected for every outer extensibility), or as a direct member of a final or appendable struct. DISALLOW_TYPE_COERCION rejects any keyed type. A strict peer could also reject Cyclone's types as ill-formed.

**Evidence:** `$XT13/structs/mukey.xml` (sequence of final keyed struct, differing only in M on the key): rejected for final, appendable and mutable outer types. `$XT13/structs/mukey2.xml` (direct member): rejected for final and appendable, accepted for mutable. Same results in `$XT13/verify-structs-repro/f11.xml` and `f11b.xml`; with N appendable or mutable everything matches. `$XT13/synth/rep-probe/mut.out` (re-run), section F5: FK against key-M-set FK is ASSIGNABLE, and OFK{FK} gives code 4 both ways.

**Notes:** REP-7 is the parallel discriminator rule, which Cyclone does follow. Against peers that also omit M on keys (441678ad7 says most do; not checked here), Cyclone's TypeIdentifiers agree. VAL-16 covers the validation side (a received key member without M is accepted). A peer-tolerant fix could normalise M on key members (and on the discriminator) before hashing, but that changes Cyclone's own TypeIdentifiers.

#### REP-7. The union discriminator always gets IS_MUST_UNDERSTAND, as 7.2.2.4.4.4.6 requires, although the Annex B flag list omits it
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | differs from the Annex B UnionDiscriminatorFlag applicability comment (T1, T2, K); follows 7.2.2.4.4.4.6 and Figure 18 |
| Origin | pre-existing |
| Interop severity | low |
| Verification | G1#4 (discriminator part): confirmed by both verifiers. G2#5 (discriminator part): both verifiers reclassified it from "different semantics" to ambiguity. Re-probed. |
| Spec | 7.2.2.4.4.4.6 ([p.60](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-60)); Annex B MemberFlag, UnionDiscriminatorFlag ([p.280](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-280)) |
| Code | `src/tools/idlc/libidl/src/descriptor_type_meta.c:533-544` `get_union_discriminator_flags`; `src/core/ddsi/src/ddsi_typewrap.c:1607-1615` (validation accepts M on the discriminator, comment "must-understand not in spec") |

**Triage:** 7.2.2.4.4.4.6 (p.60) says the discriminator always has must_understand set, and Figure 18 (p.58) shows it as a constraint of UnionDiscriminator. The Annex B MemberFlag comments (p.280) are applicability lists that omit it, and under principle 1 the normative text and the model outweigh a comment; a reader that does not understand the discriminator cannot interpret the union at all. So setting M on the discriminator (`descriptor_type_meta.c:533-544`) is the coherent reading, and accepting either form on receive while not using M in assignability is a tolerant, harmless choice. Hash differences, and with them the nested-final cascade and DISALLOW_TYPE_COERCION failures, arise only against a peer that follows the comment literally; whether real peers do is not established here. The inconsistency with REP-6 is real but lies on Cyclone's key side, not here. Action: no Cyclone change; include in an OMG issue on MemberFlag applicability that the UnionDiscriminatorFlag comment should list M, and settle REP-6 consistently in the same issue.

**XTypes 1.3:** 7.2.2.4.4.4.6 says the discriminator always has the must-understand attribute (Figure 18 shows it too). The Annex B comments list IS_MUST_UNDERSTAND for StructMember only, and UnionDiscriminatorFlag as T1, T2, K; those comments are incomplete with respect to the normative text.

**Cyclone:** It always sets M on the discriminator (flags 0x11 by default), in both the minimal and the complete object. It accepts a received discriminator with or without M, and M plays no part in assignability.

**Example:** `@final union U switch (long) { case 1: long a; case 2: long b; }; @final struct O { U u; };`, with a peer that follows the Annex B list (discriminator flags 0x01). U against U: assignable. O against O: rejected (WR_TYPE_NOT_DELIMITED) in both directions.

**Interoperability impact:** Every union gets a different hash from a peer that takes the Annex B reading (whether any real peer does is not established here). Final types that contain a final union are rejected through the nested-final cascade, and DISALLOW_TYPE_COERCION rejects every union-bearing type.

**Evidence:** `$XT13/synth/rep-probe/mut.out` (re-run), section F5: `UX vs disc-M-cleared UX` is ASSIGNABLE, and `OUX vs OUX{peer UX}` gives code 4 both ways. `$XT13/minequiv/t1.c` gives the same. The idlc dumps (`$XT13/idlmap/ids.idl`, `flags.idl`) show disc flags 0x11 for every union.

**Notes:** REP-6 and REP-7 apply two parallel "shall always" rules in opposite ways; the inconsistency lies on the REP-6 side, where Cyclone deliberately omits M on keys. An OMG issue on MemberFlag applicability should treat both rules the same.

#### REP-8. TypeFlagMinimalMask is not applied: IS_NESTED and IS_AUTOID_HASH stay in minimal struct and union flags
| | |
|---|---|
| Triage | Cyclone defect; spec text should also be fixed |
| Kind | keeps more in Minimal than TypeFlagMinimalMask and 7.3.4.4 allow: IS_NESTED and IS_AUTOID_HASH stay, so @nested and @autoid(HASH) change minimal TypeIdentifiers; agrees only with the generic "All flags apply" comments |
| Origin | pre-existing |
| Interop severity | medium |
| Verification | G1#2: both verifiers said "partly" and reclassified it from "more strict" to ambiguity, because the TypeFlag header says these flags affect assignability. The behaviour was confirmed end to end. The H-on-unions part of G2#5 (reclassified to ambiguity by both verifiers), G1m1, G3m2 and G2m1 are merged here. G3m4's statement that a mask-applying peer is harmless is wrong (see dropped). |
| Spec | Annex B TypeFlag, StructTypeFlag/UnionTypeFlag, TypeFlagMinimalMask ([p.280](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-280), [p.281](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-281)); 7.3.4.4 ([p.126](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-126)); 7.3.4.7 ([p.130](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-130)) |
| Code | `src/tools/idlc/libidl/src/descriptor_type_meta.c:451-466` `get_struct_flags`, `498-514` `get_union_flags`, the same value used for minimal and complete (~1196-1197, ~1228-1229); `src/core/ddsi/src/ddsi_typewrap.c:6238`, `6256` (emit copies flags unmasked); `DDS_XTypes_TypeFlagMinimalMask` is defined in `src/core/ddsi/include/dds/ddsi/ddsi_xt_typeinfo.h:250` but never used |

**Triage:** 7.3.4.4 (p.126) defines Minimal as leaving out information that does not affect assignability, and Annex B defines TypeFlagMinimalMask (0x0007, F/A/M, p.281) explicitly as the mask that removes the flags that do not. Nothing in the type model or Tables 18/19 gives @nested or @autoid(HASH) a role in assignability: @nested only concerns topic eligibility, and H only records how IDs were derived, while the IDs themselves are in the TypeObject. The generic "DO affect assignability" header and "All flags apply" describe applicability in the Complete object and do not override the specific mask, so every coherent reading drops N and H from Minimal, and Cyclone never applies the mask. The consequence is worse than a peer mismatch: IS_NESTED also follows idlc's default-nested option and @default_nested on modules (`processor.c:451-470`, `530`), so the same IDL compiled with different idlc options, or two IDL files differing only in @nested or in @autoid(HASH) against equal explicit IDs, give different minimal hashes, and final-in-final types (common, since final is idlc's default) then fail, as does DISALLOW_TYPE_COERCION at top level, Cyclone against Cyclone. Whether other vendors apply the mask is not established here. The spec should still say normatively that the masks apply when building the Minimal TypeObject. Action: fix Cyclone by applying TypeFlagMinimalMask to struct and union flags when emitting the minimal TypeObject (idlc `descriptor_type_meta.c` and the typewrap emit path); this changes minimal TypeIdentifiers of @nested/@autoid(HASH) types relative to older Cyclone, so plan the compatibility break. OMG issue: make the use of the minimal masks normative in 7.3.4.4/7.3.4.5 and fix the TypeFlag header comment.

**XTypes 1.3:** TypeFlagMinimalMask (0x0007, F/A/M only) is described as removing the flags that do not affect assignability. 7.3.4.4 says Minimal omits information that would not affect assignability, and no Table 19 rule uses N or H. But the TypeFlag header says these flags "DO affect assignability", StructTypeFlag and UnionTypeFlag say "All flags apply", and no body text says the mask must be applied when building a Minimal TypeObject. On H for unions, the bitmask comment lists "Struct" only, while UnionTypeFlag says all flags apply.

**Cyclone:** It sets IS_NESTED for @nested and IS_AUTOID_HASH for @autoid(HASH) on structs and on unions, in both minimal and complete objects, and never masks them. Validation accepts H on unions. N and H play no part in Cyclone's assignability rules, but they change the hash.

**Example:** `@final @nested struct N { long x; }; @final struct O { N n; };` against the same IDL without `@nested`, or against a peer that applies the mask. N against N: assignable. O against O: rejected (WR_TYPE_NOT_DELIMITED) in both directions. The same happens for `@autoid(HASH)` against explicit `@hashid` IDs that are equal.

**Interoperability impact:** The nested-final cascade applies against a peer that applies the mask (or that clears H on unions). It also applies between two Cyclone applications whose IDL differs only in @nested, or in @autoid(HASH) against equivalent explicit IDs, and between applications built from the same IDL with different idlc default-nested settings. DISALLOW_TYPE_COERCION rejects even the top-level type.

**Evidence:** `$XT13/minequiv/dump`: @nested N1 has flags 0x0009 and N2 has 0x0001; @autoid(HASH) H1 has 0x0011 and @hashid H2 has 0x0001. `$XT13/minequiv/t3.c` and `t1.c` ("IS_NESTED masked", "IS_AUTOID_HASH masked"): inner types ASSIGNABLE, outer types NOT assignable both ways. `$XT13/verify-minequiv/e2e/e2e.c`: TN1{N1} against TN2{N2} and TH1{H1} against TH2{H2} do not match ("strong assignability failed: minimal identifiers differ"). H1 against H2 at top level matches under ALLOW and not under DISALLOW. The idlc dump `$XT13/idlmap/ids.idl` shows the @autoid(HASH) union UH with flags 0x11.

**Notes:** Applying TypeFlagMinimalMask when emitting minimal objects would remove the Cyclone-against-Cyclone failure. It would also change Cyclone's minimal TypeIdentifiers for every @nested or @autoid(HASH) type.

#### REP-9. MemberFlagMinimalMask: its value contradicts its comment on D and X; Cyclone applies no mask and keeps D, so unions from a peer applying the value are rejected as invalid
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | keeps D, which the mask value 0x003f drops, and keeps X, which the mask comment drops; agrees with the comment on D and with the MemberFlag header ("DO affect type assignability") |
| Origin | pre-existing |
| Interop severity | low |
| Verification | G1#3: spec and reproduction verifiers confirmed. The repro verifier added the MemberFlag header as a third reading. Em7 and G2m2 are merged here. Re-probed. VAL-4 (validation angle; spec and reproduction verifiers confirmed) is merged here. |
| Spec | Annex B MemberFlag, MemberFlagMinimalMask ([p.280](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-280)); Table 19 UNION_TYPE row ([p.82](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-82), [p.83](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-83)) |
| Code | `src/tools/idlc/libidl/src/descriptor_type_meta.c:546-556` `get_union_case_flags`, `623-629` `get_enum_literal_flags`; `src/core/ddsi/src/ddsi_typewrap.c:1289-1293` (label-less member without D is invalid), `6247`, `6265`, `6330` (emit copies member flags unmasked); `src/core/ddsi/include/dds/ddsi/ddsi_xt_typeinfo.h:203` (`DDS_XTypes_MemberFlagMinimalMask` defined as 63, never used) |

**Triage:** The mask value 0x003f (p.280) contradicts its own comment (T1, T2, O, M, K, D) and the model. D identifies the default union branch, on which the Table 19 union rules (p.82-83) depend, and the default enum literal, which object construction needs; a Minimal object without D cannot express a label-less default branch. So the value is a typo (it should be 0x007b), keeping D is the coherent reading, and rejecting a received union member that has neither labels nor D is correct for an object that cannot be interpreted. X is a minor sub-question on which the readings differ. By the comment and 7.3.4.4, IS_EXTERNAL should be dropped from Minimal, since @external is a storage and binding property (7.2.2.4.9, 7.3.1.2.1.4) that does not change serialization or assignability; that would make Cyclone's unmasked X a small deviation of the REP-8 kind. But plain collection identifiers carry X in element_flags inside fully-descriptive TypeIdentifiers that no mask can touch, so 1.3 itself makes X part of identity there, and keeping X is defensible; @external is rare either way. Only peers that apply the literal 0x003f value are affected by the D part, which is a defective reading. Action: no change for D. With REP-8, consider applying the coherent member mask (T1, T2, O, M, K, D = 0x007b) in Minimal so that X is dropped, which changes hashes only for @external members. OMG issue: correct the MemberFlagMinimalMask value to include D and decide consistently whether X is part of minimal identity, including plain collection element flags.

**XTypes 1.3:** The mask comment says it "Selects T1, T2, O, M, K, D", but the value 0x003f is bits 0-5, which is T1, T2, X, O, M, K. Under the value, IS_DEFAULT (bit 6) is dropped from Minimal and IS_EXTERNAL is kept. Under the comment it is the other way round. The value contradicts the model: a Minimal union could not mark its default member, and when the default member also has labels, the Table 19 default rules could not be evaluated.

**Cyclone:** No mask. Minimal union members keep D (default case) and X, and minimal enum literals keep D (REP-12). A received minimal union member that has neither labels nor D makes the TypeObject invalid.

**Example:** `@final union U switch (long) { case 1: long a; default: short b; };` from a peer that applies 0x003f (b's flags 0x01 instead of 0x41). Value reading: the same type. Cyclone: "invalid type object", TYPE_UNRESOLVED, no match. If the default member also has a label (`case 2: default:`), a final U is rejected with MISSING_CASE and an appendable U matches.

**Interoperability impact:** Against a value-reading peer (one that implements 0x003f literally; whether any does is not established here): every union with a label-less `default:` arm is unresolvable, and final unions whose default arm has labels are rejected. Every enum (REP-12) and every union with a default gets a different hash, so the nested-final cascade applies. Against a comment-reading peer, members with @external get different hashes (a rare annotation).

**Evidence:** `$XT13/synth/rep-probe/mut.out` (re-run), section F4. UD with D cleared: `add_typeobj ret -3`, REJECT code 1 both ways. UD2 (default plus label) with D cleared: code 7 (MISSING_CASE) both ways. Enum literal D cleared: E and FE ASSIGNABLE, OFE code 4. `$XT13/minequiv/t2.c` gives the same, with appendable "default+label, D masked" ASSIGNABLE. Validation view: `$XT13/verify-validation-repro/p.c` (group `default`, re-run): `switch(long){0; member without labels, no D}` INVALID ("union member without case labels or default").

**Notes:** VAL-4 (validation angle, G3#8) is merged here: the check at `ddsi_typewrap.c:1289-1293` is what turns a peer's use of the mask value into a hard failure, which is the right outcome for a union member that cannot be interpreted. Fixing the mask value to include D would fit the comment, the header and Table 19.

#### REP-10. Aliases appear in Minimal TypeObjects, so `typedef long L` and `long` give non-equivalent enclosing types
| | |
|---|---|
| Triage | Cyclone defect; spec text should also be fixed |
| Kind | stricter than the alias semantics of Table 6 and Table 12 for members nested inside the compared types; follows the 7.3.4.7 letter (identifier equality, with aliases kept in Minimal) there, while unaliasing the immediate pair |
| Origin | pre-existing |
| Interop severity | low |
| Verification | Split from G1#6, which both verifiers confirmed. The repro verifier noted that Table 6 makes 1.3's intent fairly clear (a typedef is not a distinct type), so this part is close to "more strict". |
| Spec | 7.3.4.7 ([p.130](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-130)); 7.2.2.4.2 Table 6 alias row ([p.52](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-52)); Table 12 ALIAS_TYPE ([p.74](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-74)); 7.3.4.4 ([p.126](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-126)); Annex B MinimalAliasType ([p.295](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-295)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:3758-3777` `xt_is_equivalent_minimal`, `3804-3818` `xt_is_strongly_assignable_from` (unaliases only the immediate pair); `src/tools/idlc/libidl/src/descriptor_type_meta.c` (`TK_ALIAS` minimal objects for typedefs) |

**Triage:** Strong assignability (7.2.4.3, p.76) exists so that a non-delimited writer type can be read without a length header, and aliases cannot affect that: a typedef introduces no distinct type (Table 6, p.52), aliases are equivalent to their base types (Table 12, p.74), and Minimal equivalence is meant to relate types that are the same for assignability and data (7.3.4.7, p.129-130). Defining it as Minimal TypeIdentifier equality while Annex B keeps MinimalAliasType (p.295) makes the relation finer than its stated purpose, a defect in that passage that 1.4 Beta 1 has not fixed; under the model, struct{L} and struct{long} must be strongly assignable. Cyclone does not follow the letter consistently either: `xt_is_strongly_assignable_from` (`ddsi_typewrap.c:3804`) unaliases the immediate pair, treating aliases as transparent one level deep, but nested members are still compared by hash, so `typedef A AA` matches A while struct{AA} does not match struct{A}. That is neither the letter nor the model, and the letter reading only rejects matches whose data has an identical layout. Comparing modulo aliases does not change any emitted hash, so there is no interop cost and nothing to decide. Severity is low: the only effect is failed matches, Cyclone to Cyclone included, and it needs typedef differences inside final types nested in final types. Action: fix Cyclone by making the Minimal-equivalence and strong-assignability checks alias-transparent at every depth (compare the type graphs structurally with aliases resolved), keeping emitted TypeIdentifiers unchanged. OMG issue: define Minimal equivalence modulo aliases, or explain why MinimalAliasType takes part in it.

**XTypes 1.3:** Minimal equivalence means equal fully-descriptive or equal minimal TypeIdentifiers. A typedef "does not introduce a distinct type" (Table 6), aliases are semantically equivalent to their base types (Table 12), and Minimal should omit what does not affect assignability. Yet Annex B defines MinimalAliasType, so a minimal member type may refer to an alias.

**Cyclone:** It emits minimal alias objects, and member type IDs refer to the alias. Equivalence is pure identifier equality. Strong assignability unaliases the pair being compared, but not the members inside it, so an enclosing final type's hash still contains the alias and is compared as is. Aliases are thus transparent one level deep only.

**Example:** `typedef long L; @final struct A { L x; }; @final struct T { A a; };` against `@final struct A { long x; }; @final struct T { A a; };`. A against A: assignable. T against T: no match ("minimal identifiers differ", writer not delimited).

**Interoperability impact:** Applications sharing a data model where one side uses a typedef and the other the base type, inside a final type nested in a final type, do not match. This happens between Cyclone applications too. The same occurs against a vendor that resolves aliases in Minimal, and DISALLOW_TYPE_COERCION rejects as well.

**Evidence:** `$XT13/minequiv/t3.c`: "struct{typedef long} vs struct{long}: ASSIGNABLE (minimal ids differ)", while outer{struct{L}} against outer{struct{long}} gives WR_TYPE_NOT_DELIMITED. `$XT13/verify-minequiv/e2e/e2e.c`: A1{L x} against A2{long x} matches at top level, while TA1{A1} against TA2{A2} does not.

#### REP-11. Table 29 leaves SMALL/LARGE open for plain collections and wide strings, and identifier equality makes the two encodings different types
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | stricter than a reading that equates SMALL and LARGE identifiers with the same bound; Cyclone emits SMALL when the bound/dimensions are at most 255 (extending the TI_STRING8 rule) and compares identifiers literally, as 7.3.4.7 defines |
| Origin | pre-existing |
| Interop severity | low |
| Verification | Split from G1#6, which both verifiers confirmed. The spec verifier corrected the claim that strings use SMALL below 256: that rule exists for 8-bit strings only, and wide strings are as open as collections. |
| Spec | 7.3.4.2 Table 29 ([p.124](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-124), [p.125](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-125)); 7.3.4.7 ([p.130](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-130)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:3758-3777` `xt_is_equivalent_minimal`, ~6055-6110 (SMALL threshold when emitting); `src/tools/idlc/libidl/src/descriptor_type_meta.c:266-386` `get_plain_typeid` |

**Triage:** 7.3.4.2 (p.124) says the TypeIdentifier identifies each type (more precisely each equivalence class) uniquely, 7.3.4.5 (p.126) requires TypeObject serialization to be bitwise identical across vendors, and 7.3.4.7 (p.130) defines equivalence by identifier equality; all of these presuppose a canonical identifier for each type. Table 29 (p.124-125) gives the SMALL-below-256 rule only for 8-bit strings and leaves wide strings and plain collections open, which is a gap that 1.4 Beta 1 leaves as well. Cyclone's choice, SMALL whenever the bound and every array dimension fit in an octet, is the obvious canonical extension of the string rule, and literal comparison is the identifier equality the spec defines. Only a peer that emits LARGE for small bounds is affected, through the nested-final cascade and DISALLOW_TYPE_COERCION; whether any real peer does is not known here. Action: no Cyclone change required; optionally normalise LARGE-with-small-bound to SMALL before comparing received identifiers, for robustness. OMG issue: make SMALL mandatory whenever the bound or dimensions fit in an octet, for all plain identifiers.

**XTypes 1.3:** Table 29 has an explicit below-256 rule only for TI_STRING8_SMALL. For TI_STRING16 and every plain sequence, array and map, it says only that SMALL and LARGE indicate how the bound is represented. 1.3 does not make either encoding canonical for small bounds, while 7.3.4.7 defines equivalence by identifier equality.

**Cyclone:** It always emits SMALL for bounds up to 255 and accepts either encoding on input. A LARGE identifier with a small bound is a different identifier, so equivalence fails and the nested-final cascade applies.

**Example:** `@final struct I { sequence<long, 10> s; }; @final struct O { I i; };`, with a peer that encodes `s` as TI_PLAIN_SEQUENCE_LARGE(10). I against I: assignable. O against O: rejected in both directions.

**Interoperability impact:** Only against a vendor that uses LARGE plain-collection (or wide-string) identifiers for small bounds; none is known here.

**Evidence:** `$XT13/synth/rep-probe/mut.out` (re-run), section F7: FS against FS(seq LARGE) is ASSIGNABLE, and OFS against OFS{FS seq LARGE} gives code 4 both ways. `$XT13/minequiv/t1.c` gives the same.

**Notes:** An OMG issue could make SMALL mandatory below 256 for all plain identifiers, as for TI_STRING8. Normalising before comparing would also work.

#### REP-12. Cyclone sets IS_DEFAULT on an enum's implicit default literal
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | fills a gap in 1.3: D marks the default literal whether or not it was declared with @default_literal; differs from a reading that sets D only for an explicit @default_literal |
| Origin | pre-existing |
| Interop severity | low |
| Verification | Verifier note G1m2. Checked against the code and the spec for this report, and confirmed by the G1#3 repro dump. |
| Spec | 7.3.1.2.1.10 ([p.97](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-97)); Table 9 ([p.60](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-60), [p.61](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-61)); Annex B MemberFlag ([p.280](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-280)); 7.3.4.5 literal order ([p.127](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-127)) |
| Code | `src/tools/idlc/libidl/src/descriptor_type_meta.c:623-629` `get_enum_literal_flags` (D on `_enum->default_enumerator`, which is the first literal when there is no @default_literal) |

**Triage:** Every enum has a default literal: the first declared one unless @default_literal says otherwise (7.3.1.2.1.10, p.97; Table 9). Both Complete and Minimal literal sequences are ordered by value (7.3.4.5, p.127), so declaration order is lost, and without D on the implicit default the receiver cannot reconstruct the default that object construction (USE_DEFAULT, Table 9) relies on; 7.3.4.3 also needs it for a lossless IDL round trip of the Complete object. Marking the effective default with D is therefore the only information-preserving reading, and 1.4 Beta 1 7.3.3.4 describes IS_DEFAULT as marking the default enum literal without restricting it to explicit annotations. A peer that sets D only for an explicit @default_literal produces a different enum hash, which matters only for the nested-final cascade and DISALLOW_TYPE_COERCION; the enum's own assignability is unaffected. Action: no Cyclone change; include in an editorial OMG issue for 1.3 that IS_DEFAULT marks the effective default literal (1.4's wording already settles it). The receive-side fallback when no literal carries D belongs to ENUM-6.

**XTypes 1.3:** Without @default_literal, the default of an enum is its first literal. D applies to enumeration literals, but 1.3 does not say whether it must be set when the default is implicit. Minimal literals are ordered by value, so without D a receiver cannot tell which literal was declared first.

**Cyclone:** It always sets D on the default literal, including the implicit first literal. The choice preserves information. A peer that sets D only for an explicit @default_literal, however, produces a different enum hash.

**Example:** `enum E { B = 1, A = 0 }; @final struct I { E e; }; @final struct O { I i; };`. Cyclone sets D on B. A peer that sets no D gets a different hash, so O is rejected through the nested-final cascade.

**Interoperability impact:** Enclosing final types, and DISALLOW_TYPE_COERCION, against peers that set D only when it is explicit. Assignability of the enum itself is unaffected.

**Evidence:** `$XT13/minequiv/dump`: enum literal v=0 has fl=0x0040 without @default_literal. `$XT13/synth/rep-probe/mut.out`, section F4: literal D cleared gives OFE code 4.

**Notes:** ENUM-6 (enums section) covers the receive side. When no literal carries D, Cyclone takes the lowest value as default, not the first declared literal. That choice only works if peers always set D, which is what Cyclone itself does here.

#### REP-13. @data_representation on nested types does not restrict the topic type
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | more permissive than 7.3.1.2.1.15 for types contained in the topic type: only the topic type and its enclosing modules determine the allowed representations, and a nested type's restriction is ignored |
| Origin | pre-existing |
| Interop severity | low |
| Verification | Split from G2#8, on which both verifiers said "partly". The repro verifier narrowed the scope: the effect is visible only for final nested types, because Cyclone already refuses XCDR1 for appendable or mutable content. |
| Spec | 7.3.1.2.1.15 ([p.103](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-103), [p.104](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-104)) |
| Code | `src/tools/idlc/libidlc/src/libidlc__descriptor.c:3678-3682`; `src/tools/idlc/libidl/src/tree.c:1027-1036` `idl_allowable_data_representations`; `src/core/ddsc/src/dds_topic.c:636-640`; `src/core/ddsc/src/dds_qos.c:901-956` |

**Triage:** 7.3.1.2.1.15 (p.103-104) restricts the representations that may encode an object of the annotated type. When Out is serialized, its In member is an object of type In encoded in the same stream, so the topic's allowed set must be the intersection over every type it contains (members, elements, union cases, bases, through aliases), including module-level annotations on those types. Cyclone's `idl_allowable_data_representations` (`tree.c:1027-1036`) looks only at the topic type and its enclosing modules, and `libidlc__descriptor.c:3678-3682` uses that result, so for a final nested type marked XCDR2-only the writer defaults to XCDR1, against that type's own declaration. Cyclone already applies a transitive rule for the XCDR2 requirement of appendable and mutable content, so its own components disagree. The 1.3 text already says what is needed, since no other reading keeps the annotation meaningful; at most an editorial sentence would help, so no OMG fix is required. Severity is low because it needs an explicit @data_representation on a final nested type. Action: fix idlc to intersect the @data_representation masks, module-level ones included, over all types reachable from the topic type when setting the descriptor restriction, and report an error when the intersection leaves no supported representation.

**XTypes 1.3:** The allowed_kinds bits list the representations allowed "for objects of the annotated data type". The annotation applies to type and module declarations. 1.3 does not separately state how a member type's restriction affects an enclosing topic type, but a member value is an object of its type and is encoded in the same stream as its container, so the restriction carries over.

**Cyclone:** The topic descriptor's restriction is taken from the topic type (through aliases) and its enclosing modules only. A nested type's annotation is ignored. The restriction is not in the TypeObject, so peers see it only through the DataRepresentation QoS.

**Example:** `@final @data_representation(XCDR2) struct In { long x; }; @final struct Out { In i; };` as the topic. Cyclone: the writer defaults to XCDR1 and serializes In in XCDR1, which In's declaration forbids. A peer that intersects allowed kinds over nested types offers and accepts only XCDR2. With `@appendable In`, Cyclone already refuses XCDR1.

**Interoperability impact:** A Cyclone XCDR1 writer fails the DataRepresentation QoS match with such a peer's XCDR2-only reader, and nested objects are encoded in a representation their type forbids.

**Evidence:** `$XT13/idlmap/dr/dr.idl`: M_Inner and M_Outer1 have RESTRICT_DATA_REPRESENTATION, M_Outer and M_Outer2 do not; `dr/mod.idl`: module-level annotations apply. `$XT13/v-idlmap/dr/p.c` (with `d.idl`, `d2.idl`): OutFF (final nested XCDR2) defaults to XCDR1 and accepts XCDR1; InF as topic gets XCDR2 and refuses XCDR1 (-3); OutA (appendable nested) gets XCDR2 and refuses XCDR1.

#### REP-14. A @data_representation mask without XCDR1 or XCDR2 (for example XML only) is silently dropped
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | more permissive than 7.3.1.2.1.15: a mask with no XCDR bit (for example XML only) is treated as unrestricted |
| Origin | pre-existing |
| Interop severity | low |
| Verification | Split from G2#8. The spec verifier classified this part as a plain deviation, not an ambiguity. The repro verifier reproduced it. |
| Spec | 7.3.1.2.1.15 ([p.103](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-103)) |
| Code | `src/tools/idlc/libidlc/src/libidlc__descriptor.c:3678-3682` (RESTRICT only if the mask contains XCDR1 or XCDR2) |

**Triage:** The annotation's meaning is unambiguous (7.3.1.2.1.15, p.103): only the representations whose bits are set may be used, so `@data_representation(XML)` forbids XCDR1 and XCDR2 for the type. Cyclone not implementing XML is by itself a legitimate limitation, but idlc then drops the restriction entirely (`libidlc__descriptor.c:3678-3682` sets RESTRICT only if an XCDR bit is present), so the type becomes unrestricted and matches XCDR peers. That silently turns a stated constraint into its opposite, which no reading supports; the coherent response for an implementation without XML is to reject the IDL or the topic, or at least warn. The spelling is rare, so severity is low. Action: fix idlc to report an error (or warn and mark the type as unusable for topics) when the allowed mask contains no representation Cyclone supports, instead of treating it as unrestricted.

**XTypes 1.3:** Objects of the annotated type may use only the representations whose bits are set. `@data_representation(XML)` forbids XCDR.

**Cyclone:** Cyclone does not implement XML. When the mask has neither XCDR bit, idlc does not set DDS_TOPIC_RESTRICT_DATA_REPRESENTATION, so the type is unrestricted and offers and accepts XCDR1 and XCDR2. It neither refuses the type nor warns.

**Example:** `@data_representation(XML) struct X { long a; };`. 1.3: no XCDR endpoint may exist for X. Cyclone: XCDR1 by default, XCDR2 accepted.

**Interoperability impact:** Cyclone endpoints match peers using XCDR for a type its author restricted to XML. Rejecting the IDL (or the topic) would be the conforming response for an implementation without XML.

**Evidence:** `$XT13/idlmap/dr/xml.idl`: m_flagset has no RESTRICT flag. `$XT13/v-idlmap/dr/p.c`: OnlyXml defaults to XCDR1 and accepts XCDR2.

#### REP-15. @hashid("") hashes the empty string instead of the member name
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | different semantics from 7.3.1.2.1.1: `@hashid("")` hashes the empty string instead of the member name |
| Origin | pre-existing |
| Interop severity | low |
| Verification | Spec and reproduction verifiers confirmed (G2#2). The expected hashes were computed independently. |
| Spec | 7.3.1.2.1.1 ([p.92](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-92), [p.93](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-93)) |
| Code | `src/tools/idlc/libidl/src/annotation.c` `annotate_hashid` (~72-115; line 110 `if (!name) name = decl->name->identifier;` covers only the missing parameter) |

**Triage:** 7.3.1.2.1.1 (p.92-93) says twice that @hashid with no parameter or with the empty string derives the ID from the member name, and the annotation's own declaration gives the parameter the default "", so the two cases are the same by construction; 1.4 Beta 1 keeps the wording and no passage says otherwise. `annotate_hashid` falls back to the name only when the parameter is absent, so every `@hashid("")` member gets 0x098C1DD4, which differs from any conforming compiler for the same IDL (affecting mutable wire IDs and the Table 19 name/ID rule), and two such members in one type collide. This is a plain bug; the spelling is rare, so severity is low. Action: fix idlc by treating an empty-string parameter like a missing one (`if (!name || !*name) name = decl->name->identifier;`) and add a test.

**XTypes 1.3:** With @hashid used without a parameter "or with the empty string", the member ID is computed from the member name. The spec says this twice.

**Cyclone:** It falls back to the member name only when there is no parameter. With `@hashid("")` it hashes "", so every such member gets 0x098C1DD4, and two such members in one type cause a duplicate-ID error.

**Example:** `struct S { @hashid("") long color; };`. 1.3: ID 0x0FA5DD70 (hash of "color"). Cyclone: 0x098C1DD4.

**Interoperability impact:** The same name gets different IDs, so the Table 19 name/ID rule fails (unless names are ignored) and mutable wire parameter IDs differ. It needs this rare spelling in the IDL.

**Evidence:** `$XT13/idlmap/ids.idl`: HashEmpty.color 0x098c1dd4, while hash-autoid color is 0x0fa5dd70. Repro verifier's probe: `@hashid("") colour` gives 0x098c1dd4 and `@hashid("colour")` gives 0x00c96c29 (the 1.3 value). `@hashid` without a parameter is correct (shade 0x0ac79da7).

**Notes:** Fix: treat an empty-string parameter like a missing one.

#### REP-16. Member IDs: sequential IDs wrap past 0x0FFFFFFF, and explicit IDs in the range 1.3 reserves above 0x0FFFBFFF are accepted
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | more permissive than 7.3.1.2.1.1 (sequential IDs wrap instead of failing) and than the 7.2.2.4.4.4.4 sentence reserving 0x0FFFC000-0x0FFFFFFF (explicit IDs there are accepted) |
| Origin | pre-existing |
| Interop severity | low |
| Verification | Spec and reproduction verifiers confirmed (G2#3). The spec verifier noted that the 1.3 hash algorithm (mask 0x0FFFFFFF) can itself produce IDs above 0x0FFFBFFF. |
| Spec | 7.2.2.4.4.4.4 ([p.59](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-59)); 7.3.1.2.1.1 ([p.92](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-92)-[p.94](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-94)) |
| Code | `src/tools/idlc/libidl/src/tree.c:1355-1356` `assign_id` (comment "identifiers silently overflow"); `src/tools/idlc/libidl/src/annotation.c:50-67` `annotate_id` (checks against 0x0FFFFFFF only) |

**Triage:** Sequential IDs are the previous ID plus one (7.3.1.2.1.1, p.92-93) and IDs stop at 0x0FFFFFFF (7.2.2.4.4.4.4, p.59), so a member after `@id(0x0FFFFFFF)` has no valid ID; `assign_id` (`tree.c:1355-1356`) wraps silently to 0, which no reading permits, and idlc should report an error. The second half does not hold up as a defect: the 1.3 reservation of 0x0FFFC000-0x0FFFFFFF has no stated purpose, 1.3's own hash algorithm masks with 0x0FFFFFFF and can produce IDs in that range, and 1.4 Beta 1 7.2.3.2.4.4.4 drops the reservation sentence. Rejecting explicit @id values there while hashed IDs land there would be inconsistent, so `annotate_id` checking against 0x0FFFFFFF matches the coherent reading. Normal IDL never triggers either case, and a conforming peer would reject the wrapping IDL rather than build a different type, so severity is low; no new OMG issue is needed because 1.4 already removed the defective sentence. Action: fix idlc to report an error when a sequential ID would go past 0x0FFFFFFF instead of wrapping; make no change for the 0x0FFFC000-0x0FFFFFFF range.

**XTypes 1.3:** Member IDs are 28 bits, and one sentence makes only 0 to 0x0FFFBFFF available to application-defined types. A sequential ID is the previous ID plus one, with no wraparound, so a member after `@id(0x0FFFFFFF)` has no valid ID. The hash algorithm, which masks with 0x0FFFFFFF, can land in the reserved range, and 1.3 does not deal with that; 1.4 Beta 1 drops the reservation.

**Cyclone:** It computes `(last + 1) & 0x0FFFFFFF`, so the next member silently gets 0 when that ID is free. Explicit `@id` up to 0x0FFFFFFF is accepted, including the reserved 0x0FFFC000-0x0FFFFFFF. Neither idlc nor TypeObject validation checks 0x0FFFBFFF.

**Example:** `struct W { @id(0x0FFFFFFF) long a; long b; };`. 1.3: an error. Cyclone: b = 0. `struct W2 { @id(0x0FFFC000) long a; };` is accepted, as hashed IDs in that range are.

**Interoperability impact:** A peer that rejects such IDL, or reports an error instead of wrapping, ends up with no type or a different type. Explicit IDs in 0x0FFFC000-0x0FFFFFFF pose no more risk than hashed IDs, which 1.3's own algorithm can place there.

**Evidence:** `$XT13/idlmap/ids.idl`: Wrap gives a=0x0fffffff, b=0x00000000. The repro verifier's probe accepts W2 with ID 0x0fffc000.

**Notes:** VAL-15 has the receive side (IDs above 0x0FFFFFFF accepted in received TypeObjects).

#### REP-17. The 1.3 @data_representation example uses an undefined literal XCDR, which idlc rejects
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | stricter than the 7.3.1.2.1.15 example, which uses an undefined literal; follows the DataRepresentationMask definition (XCDR1, XML, XCDR2 only) |
| Origin | pre-existing |
| Interop severity | none |
| Verification | Spec and reproduction verifiers confirmed (G2#9). |
| Spec | 7.3.1.2.1.15 ([p.103](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-103)) |
| Code | `src/tools/idlc/libidl/src/annotation.c:1276-1288` (built-in DataRepresentationMask) |

**Triage:** DataRepresentationMask defines XCDR1, XML and XCDR2 (7.3.1.2.1.15, p.103), and the example right below uses an undefined XCDR, an editorial slip; 1.4 Beta 1 fixes the `@posiiton` typo but keeps the XCDR example. The definition is normative and the example is not, so idlc correctly rejects an unresolved name. The only effect is that IDL copied from the example does not compile, with no wire or matching impact; whether any compiler accepts the example's spelling is not known here. Action: no Cyclone change (accepting XCDR as an alias of XCDR1 would be an optional convenience); raise an editorial OMG issue on the example literal and the `@posiiton` typo.

**XTypes 1.3:** DataRepresentationMask defines XCDR1, XML and XCDR2 (XCDR2's annotation is misspelled `@posiiton(2)`), but the example right below it writes `@data_representation(XCDR | XCDR2)`.

**Cyclone:** It follows the definition. The example fails with "Scoped name 'XCDR' cannot be resolved".

**Interoperability impact:** IDL portability only. IDL written for a compiler that accepts `XCDR` does not compile with idlc. There is no wire effect.

**Evidence:** `$XT13/idlmap/dr/ex.idl`: idlc exits 1 with the unresolved-name error.

**Notes:** Worth an editorial OMG issue (example literal and `@posiiton` typo). Accepting `XCDR` as an alias of XCDR1 would be a harmless extension.

### 4.2 TypeObject validation: which remote types are refused or wrongly accepted

This section covers `ddsi_xt_validate` (`xt_validate_impl` and its helpers in `src/core/ddsi/src/ddsi_typewrap.c`). It runs on every local and received TypeObject before assignability, and decides whether a type is well-formed. An invalid remote type is never matched and raises no status. The relevant 1.3 rules are scattered over 7.2.2 (the type system model), 7.3.4.8 (recursive types) and the Annex B comments on the flag fields. All differences here are pre-existing, and none of the six branch commits changes validation. After triage, several of Cyclone's refusals follow from reading the spec as a whole and need no change: try-construct 00 is defined as invalid (VAL-1), a default member that no value can select contradicts 7.2.2.4.4.3 (VAL-3), and no sample of an array above 2^32 elements can ever be transmitted (VAL-14). Unused flag bits (VAL-8) and colliding literal name hashes (VAL-13) are refused where 1.3 lacks a receiver rule; those are spec gaps for the OMG. The real Cyclone defects go both ways. Cyclone refuses well-defined types: uint32 labels of 2^31 and above in their only possible encoding (VAL-2), recursion through maps (VAL-6) and empty bitmasks (VAL-11). It accepts types that are malformed under every reading: several extensibility flags, which can abort a debug build (VAL-7), member IDs above 28 bits (VAL-15), broken name, inheritance and key rules (VAL-16) and several default literals (VAL-17). Unions without cases are an unimplemented corner of the model (VAL-12), and the value range of an enum with a bit_bound is an open question (VAL-10).

#### VAL-1. Try-construct bits 00 on any member, discriminator or collection element make the whole remote type invalid
| | |
|---|---|
| Triage | Not an issue |
| Kind | in agreement with the Annex B MemberFlag comment that labels 00 INVALID (a TypeObject carrying 00 is refused); stricter than a receiver that reads 00 as the 7.2.2.7 DISCARD default |
| Origin | pre-existing |
| Interop severity | none |
| Verification | spec and reproduction verifiers confirmed (G3#1); re-probed at HEAD |
| Spec | Annex B MemberFlag ([p.280](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-280)); 7.2.2.7 and Table 11 ([p.72](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-72)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:1575-1630` `xt_valid_member_flags`; `src/core/ddsi/src/ddsi__cfgelems.h:1173-1180` (`Compatibility/AllowInvalidTryConstruct`, default false) |

**Triage:** Annex B (p.280) defines the TRY_CONSTRUCT pair 00 as INVALID and 01, 10 and 11 as DISCARD, USE_DEFAULT and TRIM. 7.2.2.7 (p.72) makes DISCARD the default, so a conforming generator writes 01 when no annotation is given; no passage makes 00 a valid way to say DISCARD. Refusing a TypeObject that carries a value the spec defines as invalid is therefore a reading of the whole spec, not of an isolated comment, and nothing in 1.3 conflicts with it. The peers that send 00 are non-conforming: Cyclone 0.9 (git history shows idlc emits proper flags from 0.10.1 on, and the dynamic-type builder sets DISCARD) and, per Cyclone's code comment, some other implementations, which have not been identified. `Compatibility/AllowInvalidTryConstruct` (default false) covers them; in that mode equivalence maps 00 to DISCARD (`ddsi_typewrap.c:382-396`). Action: no change; keep the compatibility switch and its documentation, and optionally mention it in a trace message for mixed deployments with Cyclone 0.9. At most, raise with the OMG a general sentence on how receivers treat malformed TypeObjects.

**XTypes 1.3:** The Annex B comment on TRY_CONSTRUCT1/2 labels the combination 00 "INVALID". 7.2.2.7 says DISCARD applies unless a try-construct annotation says otherwise, so a conforming TypeObject never carries 00. Neither text spells out what a receiver does with a TypeObject that does.

**Cyclone:** Any struct member, union member, union discriminator, collection element (including the `element_flags` in a plain-collection TypeIdentifier) or map key whose flags have neither T1 nor T2 makes the type invalid, and with it every type that depends on it. `AllowInvalidTryConstruct=true` accepts 00. The code comment acknowledges that some implementations emit 00, and that Cyclone 0.9 did so itself.

**Example:** a remote `struct S { long x; }` whose member flags are 0, from a non-conforming peer that means the DISCARD default. Cyclone (default configuration): invalid, never matches. With `AllowInvalidTryConstruct=true`: valid, matches.

**Interoperability impact:** With default configuration, every topic with a member, collection or union from a non-conforming peer that leaves the flags at 0 (such as Cyclone 0.9) fails to match, silently. Peers that emit valid flags are not affected.

**Evidence:** `$XT13/verify-validation-repro/p.c` (re-run): struct member, discriminator, union member, plain-sequence element, plain-map key and plain-map element flags 0 are each INVALID; all are VALID with `allow_invalid_try_construct=1`. TRIM and USE_DEFAULT on an int32 member are VALID (Table 11 allows treating TRIM on other types as an error, but does not require it).

**Notes:** AGG-13 covers how equivalence treats 00 when the option is on.

#### VAL-2. Union labels of unsigned and char discriminators must be non-negative int32 values, so uint32 labels of 2^31 and above and sign-extended char/octet labels make the type invalid
| | |
|---|---|
| Triage | Cyclone defect; spec text should also be fixed |
| Kind | stricter than Figure 18 (Int64 case values over the discriminator's whole range): labels that Annex B UnionCaseLabelSeq can only carry as negative int32 bit patterns are refused, because Cyclone range-checks the int32 as a value |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (G3#0); re-probed at HEAD |
| Spec | 7.2.2.4.4.3 and Figure 18 ([p.58](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-58)); Annex B UnionCaseLabelSeq ([p.291](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-291)); 7.5.2.7.8 ([p.209](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-209)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:1073-1131` `xt_union_label_range`, `1320-1327` (range check in `xt_valid_union_case_labels`); `src/tools/idlc/libidl/src/descriptor_type_meta.c:988-998` |

**Triage:** Figure 18 (p.58) gives case values as Int64 over the discriminator's full range, and IDL allows `case 0x80000000` on an `unsigned long`. Annex B carries labels as `sequence<long>` (p.291), so for a uint32 label of 2^31 or more the int32 bit pattern is the only possible encoding. Cyclone rejects that encoding and idlc refuses the legal IDL outright, so Cyclone cannot represent a type the model defines, and it is inconsistent with itself: for bitmask discriminators `xt_union_label_range` already reads labels as their uint32 bit pattern. Range-checking the int32 as a value is not a coherent alternative, because it leaves legal IDL without a TypeObject; the worry about two encodings of one label only arises for 8/16-bit sign extension (233 and -23), which is a tolerance choice (normalise before the duplicate check). Labels of 64-bit discriminators outside int32 cannot be represented in 1.3 at all, a spec defect that 1.4 Beta 1 acknowledges with TK_UNION64. Severity is low because such labels are uncommon, but the topic is refused silently; that peers use the bit pattern is an assumption, though no other encoding exists. Action: fix Cyclone. For unsigned and char discriminators of 32 bits or less, read an int32 label as its bit pattern truncated to the discriminator width, and check duplicates and coverage on the normalised values. Make idlc emit uint32 labels of 2^31 and above as their int32 bit pattern. Keep refusing 64-bit labels outside int32. Raise an OMG issue on encoding labels in UnionCaseLabelSeq (largely addressed by 1.4's TK_UNION64).

**XTypes 1.3:** Figure 18 types each case value as Int64, but Annex B carries labels as `sequence<long>` (int32). 1.3 never says how a label outside the int32 range is encoded: a uint32 value of 2^31 or more, any 64-bit value beyond int32, or a char value above 0x7F from a platform with signed char. The only label rules are no duplicate explicit values, at most one default, and a non-empty label list for non-default members.

**Cyclone:** For BYTE, CHAR8, UINT8, CHAR16, UINT16, UINT32 and UINT64 discriminators the range minimum is 0, so every negative int32 label makes the union invalid. A uint32 label 0x80000000 carried as its two's-complement int32 (-2147483648) is rejected, as are a uint64 label truncated to -1 and a char label `'\xe9'` sign-extended to -23. Cyclone's idlc refuses labels outside INT32_MIN..INT32_MAX, so Cyclone never produces such types, and refuses legal IDL such as `case 0x80000000` on an `unsigned long`. A peer that truncates 64-bit labels can also create duplicates, which are rejected as such.

**Example:** `union U switch (unsigned long) { case 1: long a; case 0x80000000: long b; }; struct T { U u; };` sent with `label_seq = {-2147483648}` for `b`. Bit-pattern reading: valid, matches itself. Cyclone: invalid, never matches.

**Interoperability impact:** A peer that uses uint32 labels at or above 2^31 (uncommon, but legal IDL) and encodes them as their int32 bit pattern, the only encoding Annex B allows (that peers do so is an assumption), has every topic containing that union refused, silently. So does a peer that sign-extends 8/16-bit unsigned or char labels.

**Evidence:** `$XT13/verify-validation-repro/p.c` (re-run, group `labels`): uint32 label (int32)0x80000000 INVALID, 0x7fffffff VALID; uint64 -1 INVALID; uint16 -1 INVALID, 65535 VALID; char8 -23 INVALID, 233 VALID; uint8 -1 INVALID; int64 -1 VALID; a struct containing the uint32 union INVALID. Also `$XT13/validation/probe.c`. idlc on `$XT13/synth/probe-val/lab.idl`: "Case label value must be in range INT32_MIN..INT32_MAX".

**Notes:** Interpreting a negative label of an unsigned discriminator of at most 32 bits as its unsigned bit pattern, truncated to the discriminator width, would accept both the uint32 and the sign-extension cases. Labels of 64-bit discriminators beyond int32 remain unrepresentable in 1.3; that is a spec defect, which 1.4 Beta 1 addresses with TK_UNION64.

#### VAL-3. A default member that no discriminator value can select (explicit labels cover the whole domain) makes the union invalid
| | |
|---|---|
| Triage | Not an issue |
| Kind | follows 7.2.2.4.4.3 (each type-specific member, the default included, has one or more discriminator values); stricter than a reading that admits a default member with no value |
| Origin | pre-existing (64a027dd2) |
| Interop severity | none |
| Verification | spec and reproduction verifiers confirmed the behaviour (G3#5) and called it more strict. The 7.2.2.4.4.3 text that each type-specific member is associated with "one or more values" supports Cyclone. |
| Spec | 7.2.2.4.4.3 and Figure 18 ([p.58](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-58)); 7.5.2.7.2 ([p.208](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-208)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:1252-1268` `xt_union_labels_cover_domain`, `1352-1359`; `src/tools/idlc/libidl/src/tree.c:2436-2441` (idlc rule) |

**Triage:** 7.2.2.4.4.3 (p.58) associates each type-specific member with one or more discriminator values. Its note that not every value needs a member covers values without members, not members without values. A default member with an empty value set therefore contradicts the explicit text, and no other passage or part of the model argues for it; Cyclone's validation (`xt_union_labels_cover_domain`) and idlc agree with each other and with the spec. The evolution argument fails: a writer literal unknown to the reader's enum cannot be stored in the reader's discriminator, so the discriminator's try_construct decides and the reader's dead default member is never selected, while a writer whose enum has the extra literal has a valid union in its own right. That IDL itself forbids a default when the labels cover the domain is from memory of the IDL union rules and was not checked against IDL 4.2; compilers that follow it (idlc does) never produce such a type. Action: no change.

**XTypes 1.3:** 7.2.2.4.4.3 says each type-specific member is associated with one or more discriminator values, and that the default member gets every value no other member names. It also says not every value needs a member, which concerns values without a member, not a member without values. So a default member left with no value contradicts the text. Figure 18 gives `case` multiplicity 1..*, which may count implicit values. A reading in which such a default is reachable through values a writer type adds by evolution does not hold (see the triage).

**Cyclone:** If the default member has no explicit labels and the explicit labels of the other members cover the discriminator domain (both booleans, every enum literal, every combination of the bitmask's flags, every value of an 8/16-bit integer), the union is invalid. idlc refuses the same IDL ("non-default labels cover entire range of switch type").

**Example:** `enum E { A, B }; union U switch (E) { case A: long a; case B: long b; default: long d; };`. Cyclone: invalid, never matches. A writer with `enum E { A, B, C }` could not reach a reader's `d` either: C cannot be stored in the reader's discriminator, so the discriminator's try_construct decides.

**Interoperability impact:** Only a peer whose tooling accepts this IDL and publishes the type has every topic containing the union refused. Compilers that follow the IDL union rules (idlc does) do not produce it.

**Evidence:** `$XT13/verify-validation-repro/p.c` (re-run, group `default`): `switch(boolean){FALSE;TRUE;default}` and `switch(enum{A,B}){A;B;default}` INVALID. idlc on `$XT13/synth/probe-val/def.idl` gives the error above.

**Notes:** Whether IDL 4 itself forbids such a default is outside 1.3 and was not checked.

#### VAL-4. Merged into REP-9: a union member without labels and without IS_DEFAULT is invalid, so a peer applying the literal MemberFlagMinimalMask value has every union with a label-less default refused
The validation view of the MemberFlagMinimalMask comment/value disagreement. REP-9 carries the merged description and this entry's evidence.

#### VAL-5. Merged into REP-4: case member ID 0 makes a mutable union invalid
The validation view of the discriminator member-ID question (REP-3, REP-4). REP-4 carries the merged description and this entry's evidence.

#### VAL-6. Recursive types whose cycle passes only through a map are rejected even with AllowRecursiveTypes=true (rejecting by-value cycles through union cases is correct)
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | stricter than 7.3.4.8, which allows any dependency cycle: Cyclone does not count maps as indirection, and also rejects by-value cycles that pass only through union cases (the Triage row separates the two) |
| Origin | pre-existing (7d1b8554c) |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (G3#2). Corrected scope (repro verifier): only cycles without any sequence and without any @external/@optional edge are affected; `map<long, sequence<Node>>` is accepted. |
| Spec | 7.2.2.4 ([p.47](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-47)); 7.3.4.8 ([p.130](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-130)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:1723-1750` `xt_validate_path_enter`, `xt_validate_cycle_is_valid`; `1961-1980` (TK_MAP); `src/core/ddsi/src/ddsi__cfgelems.h:1196` (`AllowRecursiveTypes`, default true) |

**Triage:** `xt_validate_path_enter` counts TK_SEQUENCE as indirection but not TK_MAP (`ddsi_typewrap.c:1722-1734`), so `map<long,Node>` is invalid while `sequence<Node>` and `map<long,sequence<Node>>` are valid. In the model a map is a variable-length collection whose elements are out of line, just like a sequence, so no reading of 1.3 tells them apart. 7.2.2.4.9 (p.65) cannot justify the difference: it concerns a member directly naming its containing type or an incomplete type, would forbid `sequence<Node>` just as much, and its "typically cause errors" wording is too vague to be a well-formedness rule; the C++ guarantee of incomplete element types for vector, list and forward_list only concerns building local types. The defect also matters for remote appendable or mutable types whose extra member is a recursive map: the reader could drop that member, but the whole type is refused. A by-value cycle that passes only through union cases is a separate matter: it cannot be laid out without @external or a collection edge, 7.2.2.4.9 points to @external for it, and rejecting it is coherent. Action: fix Cyclone: count TK_MAP like TK_SEQUENCE as indirection in `xt_validate_path_enter`; keep rejecting by-value cycles that pass only through union cases.

**XTypes 1.3:** Type definitions may be recursive. 7.3.4.8 handles arbitrary dependency cycles through strongly connected components and places no restriction on the edges or kinds a cycle passes through (its example uses `sequence<@external TreeNode>`).

**Cyclone:** A cycle is accepted only if it contains an aggregate and at least one sequence or one @external/@optional edge. Maps are not counted as indirection, and neither are union cases.

**Example:** `struct Node { long v; map<long, Node> kids; };`. 1.3: valid, matches itself. Cyclone: invalid. `struct S { U u; }; union U switch (long) { case 0: long x; case 1: S s; };` is also invalid; this one cannot be laid out by value without @external or a collection edge, so rejecting it is coherent.

**Interoperability impact:** A peer whose language binding supports map-based trees publishes the type with SCC identifiers; Cyclone refuses it. The same tree with `sequence<Node>` matches.

**Evidence:** `$XT13/verify-validation-repro/p.c` (re-run, group `rec`, types in PARTIAL_RESOLVED state as in `validate_component`): `map<long,Node>` INVALID, `sequence<Node>` VALID, `map<long,sequence<Node>>` VALID, struct/union cycle INVALID (validating either type), `@optional Node next` VALID.

**Notes:** Validation also fails for dependency paths deeper than 100 nested types (`XT_VALIDATE_MAX_DEPTH`, `ddsi_typewrap.c:44`); RES-12 covers that limit and its effect on recursive types. RES-13 covers the opposite setting: with AllowRecursiveTypes=false every recursive type is dropped.

#### VAL-7. Several extensibility flags at once are accepted, and then abort debug builds in assignability
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | more permissive than Annex B TypeFlag (exactly one of F/A/M on a struct or union) and than the single-valued enum/bitmask extensibility of Figure 12 |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (G3#3). The release-build behaviour is a code argument. Correction: H on unions is not a deviation (UnionTypeFlag says all flags apply). G1m0 merged. |
| Spec | Annex B TypeFlag ([p.281](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-281)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:1522-1555` `xt_valid_type_flags`, `3684-3710` `xt_get_extensibility` (assert at 3708), `4140`, `4194`, `4612`; `src/core/ddsi/src/ddsi_typebuilder.c:420-431` `get_extensibility` |

**Triage:** Annex B TypeFlag (p.281) requires exactly one of IS_FINAL, IS_APPENDABLE and IS_MUTABLE on a struct or union, and enum and bitmask extensibility, which must be carried in the same flags (REP-1, REP-2), is likewise one of final or appendable (Figure 12, p.49). `xt_valid_type_flags` only checks for at least one (`ddsi_typewrap.c:1530-1531`), so F|A and the other combinations pass and reach the assert in `xt_get_extensibility` (`ddsi_typewrap.c:3708`), which aborts a debug build; in a release build such a type silently fails to match, and the typebuilder picks yet another interpretation. Every coherent reading calls these types malformed, so they should be refused in validation, not asserted against later. No peer built from IDL sends them, so interop severity is low; the risk is robustness against buggy or hostile input. Action: fix Cyclone: in `xt_valid_type_flags` require exactly one of F/A/M for structs and unions and at most one of F/A for enums and bitmasks; add regression tests.

**XTypes 1.3:** Exactly one of IS_FINAL, IS_APPENDABLE, IS_MUTABLE is set on a struct or union. Enum and bitmask extensibility is likewise either final or appendable (Figure 12). Annex B's comment marks their type flags "unused", but the flags field is the only place to carry that extensibility (REP-1/REP-2).

**Cyclone:** Validation requires at least one of F/A/M for structs and unions, and allows any non-empty subset of F|A for enums and bitmasks. A type with F|A, F|M, A|M or F|A|M passes. `xt_get_extensibility` then asserts and aborts a debug build. In a release build the combined value differs from every single flag, so extensibility comparisons fail against any normal type, and only an identical multi-flag type matches. The typebuilder picks M over A over F, a third interpretation.

**Example:** remote writer struct with flags IS_FINAL|IS_APPENDABLE against a local `@final` reader. 1.3: malformed. Cyclone: debug build aborts; release build silently does not match.

**Interoperability impact:** A buggy or hostile peer can crash debug-built Cyclone processes during matching. Rejecting such types in validation would give a clean failure instead.

**Evidence:** `$XT13/verify-validation-repro/p.c` (re-run): `extflags` struct/union flags 0x3, 0x5, 0x6, 0x7 VALID, enum F|A VALID; `extassign` aborts with the assertion in `xt_get_extensibility`, `ddsi_typewrap.c` line 3708; `extassign_self` (F|A against F|A) gives assignable=1. `$XT13/minequiv-verify/v1.c` reaches the same assertion through `ddsi_type_add_typeobj`.

#### VAL-8. Bits outside the Annex B per-kind flag lists, including fields marked "Unused", make the type invalid
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | stricter than the Annex B per-kind flag lists, which do not say what a receiver does with other bits (Cyclone rejects them); departs from those lists where the rest of 1.3 requires it: enum and bitmask type flags, marked "Unused", carry extensibility (REP-1, REP-2), and M is accepted on the discriminator (7.2.2.4.4.4.6) |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (G3#4). Correction: the discriminator check also accepts M, which Annex B does not list (G3m1, G3m6, G5m3 merged); annotation types are not validated at all. |
| Spec | Annex B MemberFlag and TypeFlag typedefs ([p.280](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-280), [p.281](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-281)); 7.2.2.4.4.4.6 ([p.60](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-60)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:1522-1555` `xt_valid_type_flags`, `1575-1630` `xt_valid_member_flags` |

**Triage:** The Annex B header (p.280-281) says MemberFlag and TypeFlag bits affect assignability, and every bit goes into the hashed TypeIdentifier, so a receiver cannot treat an unknown or "unused" bit as don't-care. A bit that a later revision defines, such as 1.4 Beta's optional union branches, changes how data is interpreted, so refusing such a type is safer than misreading it. 1.3 never says that undefined or unused bits shall be zero or what a receiver does with them, and its per-kind lists are wrong in two places: they mark EnumTypeFlag and BitmaskTypeFlag unused although Table 18 and Figure 12 need extensibility (REP-1, REP-2), and they omit M on the discriminator although 7.2.2.4.4.4.6 (p.60) requires it there (REP-7). Cyclone departs from the lists exactly where the rest of the spec requires it and rejects everything else (`ddsi_typewrap.c:1522-1630`), which is coherent. Peers built from normal IDL set none of these bits, so the practical effect is small. Action: no Cyclone change. OMG issue: state that undefined or unused flag bits shall be zero and may be rejected, and correct the Annex B per-kind lists (enum and bitmask extensibility; M on the discriminator), in coordination with REP-1, REP-2 and REP-7.

**XTypes 1.3:** Annex B lists the flags that apply per kind (struct member T1,T2,O,M,K,X; union member T1,T2,D,X; discriminator T1,T2,K; enum literal D) and marks alias, collection, bitflag, bitset-member and annotation-parameter flags "Unused. No flags apply". It does not say whether a receiver rejects or ignores other bits, although its header says the flags affect assignability. 7.2.2.4.4.4.6 separately says the discriminator always has must-understand set, which the discriminator list omits.

**Cyclone:** Rejects any bit outside the per-kind list: non-zero alias `related_flags` or alias type flags, flags on sequence/array/map/bitset types, bitflags and bitset members, D on struct members, X on a discriminator, struct/union type-flag bits outside F|A|M|N|H, struct/union type flags with none of F, A or M set (`src/core/ddsi/src/ddsi_typewrap.c:1530-1531`), and MemberFlag bits 7-15 or TypeFlag bits 5-15 anywhere. One exception is M on the discriminator, accepted but not required (code comment: "must-understand not in spec"). The other goes the opposite way: for EnumTypeFlag and BitmaskTypeFlag, which Annex B also marks "Unused", Cyclone does not require zero but requires IS_FINAL or IS_APPENDABLE, and by default rejects flags 0 (`:1544-1549`, code comment: the spec says unused, but the flag is actually used for extensibility). That is REP-1 and REP-2.

**Example:** a remote `typedef long MyLong;` with `related_flags = TRY_CONSTRUCT1`, used as a member type. A receiver that ignored unused bits would accept it. Cyclone: the whole topic type is invalid.

**Interoperability impact:** Only a peer that sets bits 1.3 leaves undefined is affected; peers built from normal IDL set none. A bit defined by a later spec revision makes the affected types unmatchable without diagnostics, which is safer than misinterpreting their data.

**Evidence:** `$XT13/verify-validation-repro/p.c` (re-run, group `unused`): alias `related_flags` T1, alias type flags F, hashed-sequence CollectionTypeFlag F, struct flags F|0x20, struct member D, struct member bit 7 and discriminator T1|X are INVALID; discriminator T1|M VALID. Group `extra`: discriminator K without M VALID.

**Notes:** REP-7 covers Cyclone always setting M on the discriminator. REP-1 and REP-2 cover the enum and bitmask flag exception.

#### VAL-9. Merged into KEY-14: an optional member of a keyless struct used as a key member makes every type containing it invalid
KEY-14 has the full description, the three readings and this entry's evidence.

#### VAL-10. Enum literal values must fit a signed integer of bit_bound bits
| | |
|---|---|
| Triage | Open question; spec text should also be fixed |
| Kind | stricter than 7.3.1.2.1.5, which does not relate bit_bound to @value (Cyclone limits values to -(2^(bb-1))..2^(bb-1)-1, not just to the holder size) |
| Origin | pre-existing (e959b38a4) |
| Interop severity | low |
| Verification | from verifier-noticed items Em0 and Em5, checked here: code read and existing probe re-run; idlc also checked |
| Spec | 7.3.1.2.1.5 ([p.95](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-95)); 7.4.1.1.3.1 Table 32; 7.5 DynamicData type expansions |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:1063-1071` `xt_enum_value_min/max`, `1408-1416` in `xt_valid_enum_values`; `src/tools/idlc/libidl/src/processor.c:405` (idlc rule) |

**Triage:** 7.3.1.2.1.5 (p.95) allows bit_bound from 1 to 32 and allows explicit @value, but never relates the two. The DynamicData rule (p.224) allows conversion to any signed integer type with at least bit_bound bits, which for bit_bound 5 is Int8, so it only implies that values fit the holder; 7.5.1.2.2 (p.172) points the other way, defining the bitmask binding as an "as if" @bit_bound(n) enum with values 1<<pos that can exceed the signed n-bit range. Three coherent readings remain, none contradicting a normative passage: (a) values fit in n signed bits (Cyclone, `ddsi_typewrap.c:1063-1071`, idlc `processor.c:405`), which fits IDL's idea of bit_bound as a size in bits; (b) values only need to fit the Table 32 holder; (c) values fit in n bits as an unsigned or two's-complement pattern. Data stays fully interpretable under all three because serialization uses the holder, and values that do not fit the holder are invalid under every reading; (a) is the strictest and refuses types that a peer using (b) or (c) would accept. Whether any IDL compiler accepts, for example, @bit_bound(5) with @value(20) has not been verified (assumption). Action: decide between keeping (a) and relaxing remote validation to (b), the most tolerant at no cost to interpretability (idlc may keep (a) locally). Raise an OMG issue to state the permitted value range for an enum with a given bit_bound.

**XTypes 1.3:** 7.3.1.2.1.5 lets bit_bound take values 1 to 32 and allows explicit `@value`s, but never says the values must fit in bit_bound bits. Table 32 only maps bit bounds 1-8, 9-16 and 17-32 to Int8, Int16 and Int32 holders. The DynamicData clause converts an enum to any signed integer with at least bit_bound bits; for bit_bound 5 that includes Int8, so it only implies values fit the holder. The bitmask binding (7.5.1.2.2) uses an equivalent @bit_bound(n) enum with values 1<<pos, which can exceed the signed n-bit range.

**Cyclone:** A literal outside the signed bit_bound range makes the enum invalid, even if it fits the holder. idlc refuses the same IDL ("Enumerator overflow ... allowed range is -16..15 (bit_bound 5)").

**Example:** `@bit_bound(5) enum E { A, @value(20) B };`. Holder reading: valid (20 fits Int8). Cyclone: invalid. Values outside the holder (bit_bound 8, value 200) cannot be serialized at all, so rejecting those is uncontroversial.

**Interoperability impact:** Only peers that treat bit_bound as a holder-size selector (or an n-bit pattern) and allow such values are affected; whether any exist has not been verified.

**Evidence:** `$XT13/verify-enum/p.c` (re-run): "bb5 value 20 validate=-3 bb8 value 200=-3 bb8 value 127=0". idlc on `$XT13/synth/probe-val/bb.idl` gives the error above.

#### VAL-11. Bitmasks with no bitflags are invalid
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | stricter than Figure 13 and Table 5 (Bitflag multiplicity 0..@bit_bound) |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (E#7); also noticed as G3m0 and G3m5; re-probed |
| Spec | 7.2.2.4.1.2, Figure 13 and Table 5 ([p.50](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-50), [p.51](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-51)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:1452-1462` `xt_valid_bitmask_positions` |

**Triage:** Figure 13 and Table 5 (p.50-51) give Bitflag multiplicity 0..@bit_bound, in deliberate contrast to the 1..* literals of enumerations (Figure 12), and the XML representation also allows zero flags. An empty bitmask has a fully defined holder, serializes and compares without difficulty, and no passage in 1.3 forbids it, yet `xt_valid_bitmask_positions` (`ddsi_typewrap.c:1452-1462`) rejects an empty flag_seq and so makes every type containing it unmatchable. That is active rejection of a well-defined type, so a defect rather than a limitation; the union-label code already handles zero flags (allowed mask 0; coverage nlabels == 1<<0). Only XML-built or dynamic-type peers can produce such a type, because IDL needs at least one flag, so the effect is minimal. Action: fix Cyclone: accept an empty flag_seq in validation, after confirming that the typebuilder and serializer handle zero flags.

**XTypes 1.3:** Figure 13 gives Bitflag multiplicity 0..@bit_bound, and a bitmask need not name every bit it reserves. Enumerations, by contrast, need at least one literal (Figure 12: 1..*).

**Cyclone:** An empty `flag_seq` makes the bitmask, and every type containing it, invalid ("bitmask has no bitflags"). Empty enums are rejected too, which conforms.

**Example:** `@bit_bound(16) bitmask Reserved {}` built through XML or dynamic types. 1.3: valid. Cyclone: invalid.

**Interoperability impact:** Only placeholder bitmasks built without IDL (IDL needs at least one flag) are affected.

**Evidence:** `$XT13/verify-validation-repro/p.c` (group `extra`): bit_bound 8 with zero flags INVALID. `$XT13/verify-enum/p.c`: "bitmask noflags validate=-3".

#### VAL-12. Unions with no case members are invalid
| | |
|---|---|
| Triage | Cyclone limitation |
| Kind | stricter than Figure 18 (case_member multiplicity 0..*); matches the IDL and XML representations, which need at least one case |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec verifier confirmed (G3#13); reproduction verifier reproduced it (the original finding was code inspection only) |
| Spec | 7.2.2.4.4.3, Figure 18 ([p.58](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-58)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:1203-1213` `xt_valid_union_member_ids` |

**Triage:** Figure 18 (p.58) gives case_member multiplicity 0..*, Annex B's member_seq has no minimum, and 7.2.2.4.4.3 explicitly allows discriminator values that select no member, so a union whose only content is its discriminator is the limiting case of a legal type, with a defined serialized form. Both textual representations, IDL and XML (Annex A caseDecl with default minOccurs 1, p.270), need at least one case, so only DynamicTypeBuilder-built types can be affected. Cyclone's rejection ("union has no members") is therefore an unimplemented corner of the model, not a wrong reading, with negligible interop effect. Action: optional, low priority: accept unions with zero members in `xt_valid_union_member_ids` once the typebuilder and cdrstream handle them; otherwise document it as an unsupported corner.

**XTypes 1.3:** Figure 18 gives `case_member` multiplicity 0..*, and Annex B `member_seq` has no minimum. The IDL and XML representations need at least one case.

**Cyclone:** A union with zero members is invalid ("union has no members").

**Example:** a dynamically built `union U switch (long) {}`. Type system model: allowed. Cyclone: invalid.

**Interoperability impact:** Only types built through DynamicTypeBuilder at a peer can be affected.

**Evidence:** `$XT13/verify-validation-repro/p.c` (re-run, group `struct`): "union with no members" INVALID.

#### VAL-13. Enum and bitmask literals whose distinct names share a 4-byte name hash make the type invalid
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | stricter than 7.2.2.4.1.1 and 7.2.2.4.4.4.5, which require unique literal names but say nothing about colliding name hashes |
| Origin | pre-existing |
| Interop severity | low |
| Verification | reproduction verifier confirmed (G3#11); spec verifier "partly". Adopted its correction: the swapped-colliding-names assignability example is not a deviation, because the two types are minimal-equivalent and 7.2.4.4.1 makes them mutually assignable. |
| Spec | 7.2.2.4.1.1 Table 4 ([p.49](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-49)); 7.2.2.4.4.4.5 ([p.59](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-59)); 7.2.4.4.1 ([p.76](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-76)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:966-971` `set_member_detail`, `1424-1437` (enum), `1452-1515` `xt_valid_bitmask_positions`; name rules on hashes at `4155`, `4249`, `4679` |

**Triage:** Minimal TypeObjects identify enum literals and members only by a 4-byte name hash (7.2.2.4.4.4.5, p.59), and enum and bitmask assignability matches literals by name. If two literals collide, the minimal form cannot tell them apart: `{a=0,b=1}` and `{a=1,b=0}` then have identical minimal TypeObjects, and a peer would silently swap meanings, which breaks the model's requirement that the reader sees the writer's values. 1.3 never addresses name-hash collisions, although it does treat member-ID collisions (@hashid) as errors; that gap is the spec defect. Rejecting colliding literal hashes is the coherent choice, also in complete objects, because a peer sends the minimal object of the same type alongside. Struct members have the same exposure in final or appendable minimal structs and Cyclone does not check them: a minor internal inconsistency, negligible with natural names (birthday bound around 2^16 names). Action: no change needed for enums and bitmasks; optionally apply the same hash-collision check to struct and union member names for consistency; raise an OMG issue on name-hash collisions in minimal TypeObjects.

**XTypes 1.3:** Literal names must be unique; nothing requires their 4-byte MD5 hashes to be unique. 1.3 says nothing about hash collisions.

**Cyclone:** Enum and bitmask validation rejects duplicate name hashes, in minimal and complete objects alike (for complete objects the hash is recomputed from the name). Struct members with colliding hashes are accepted, so the treatment is inconsistent. The same-name/same-ID rules in assignability compare hashes even for complete types; that can differ from a name comparison only for types that contain a collision and are not minimal-equivalent.

**Example:** `enum E { m31821, m47923 };` (both hash to b87bff35). 1.3 text: no rule against it, but its minimal TypeObject cannot tell the two literals apart. Cyclone: invalid.

**Interoperability impact:** Negligible with natural names (the birthday bound is about 2^16 names), but collisions are easy to construct.

**Evidence:** `$XT13/verify-validation-repro/p.c` (re-run, group `collide`): complete enum INVALID, struct with the same member names VALID; swapped names give assignable 1, control 0.

#### VAL-14. Arrays whose total element count exceeds UINT32_MAX are invalid
| | |
|---|---|
| Triage | Not an issue |
| Kind | stricter than 7.2.2.4.3, which puts no upper limit on the product of array bounds |
| Origin | pre-existing |
| Interop severity | none |
| Verification | spec and reproduction verifiers confirmed (G3#12); re-probed |
| Spec | 7.2.2.4.3 ([p.55](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-55)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:1652-1675` `xt_valid_array_bounds` |

**Triage:** 7.2.2.4.3 (p.55) puts no upper limit on the product of array bounds, but a single sample of an array with more than 2^32 elements exceeds 4 GiB even for octets. Neither XCDR lengths and DHEADERs nor the RTPS DATA_FRAG sampleSize (all unsigned 32-bit) can carry that, so no peer can ever exchange data of such a type, and refusing it in validation has no observable interop effect. Rejecting zero bounds conforms. Action: no change.

**XTypes 1.3:** Each dimension bound is greater than zero, and an array's overall bound is the product of its dimensions, with no upper limit. An array of arrays is a distinct type.

**Cyclone:** Rejects zero bounds (conforms) and any product above UINT32_MAX, multiplying through nested array element types, aliases included.

**Example:** `struct S { octet a[65536][65536]; };`. 1.3 text: no limit, but no sample of it can be transmitted. Cyclone: invalid.

**Interoperability impact:** None; samples of such arrays exceed the XCDR and RTPS 32-bit length limits.

**Evidence:** `$XT13/verify-validation-repro/p.c` (re-run, group `array`): `octet[65536][65536]` INVALID, `octet[65536][65535]` VALID, `octet[0]` INVALID.

#### VAL-15. Member IDs above 0x0FFFFFFF are accepted
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | more permissive than 7.2.2.4.4.4.4 (member IDs are 28-bit values) |
| Origin | pre-existing |
| Interop severity | low |
| Verification | reproduction verifier confirmed (G3#9); spec verifier "partly", adopted: accepting IDs in the reserved range 0x0FFFC000..0x0FFFFFFF is not a validation deviation. G2m6 merged. The ID-range part of AGG-9 (S#14) is merged here. |
| Spec | 7.2.2.4.4.4.4 ([p.59](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-59)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:1151-1250` `xt_valid_struct_member_ids`, `xt_valid_union_member_ids` |

**Triage:** 7.2.2.4.4.4.4 (p.59) states that member IDs are unsigned 28-bit values (0..0x0FFFFFFF), so that binary representations can put metadata in the remaining bits; the XCDR2 EMHEADER has exactly 28 ID bits, and the hash algorithm masks with 0x0FFFFFFF (p.94). An ID of 0x10000000 or above is malformed under every reading, yet Cyclone validates only uniqueness, so it matches such types; for a mutable type a peer would send the ID truncated, and Cyclone's assignability would compare an ID that differs from the one on the wire. Cyclone's own idlc can wrap sequential IDs past 0x0FFFFFFF (REP-16), an inconsistency between Cyclone's components. Accepting the reserved range 0x0FFFC000..0x0FFFFFFF is fine, because the spec's own hashing can produce those IDs. Only malformed peers produce such types. Action: fix Cyclone: reject member IDs above 0x0FFFFFFF in `xt_valid_struct_member_ids` and `xt_valid_union_member_ids`; fix idlc ID assignment so it never wraps past 0x0FFFFFFF (REP-16).

**XTypes 1.3:** Member IDs lie in 0..0x0FFFFFFF (28 bits). 0..0x0FFFBFFF is available to application-defined types; the rest is reserved, but 1.3 gives a receiver no rule to reject it, and its own hash algorithm can produce such IDs.

**Cyclone:** Struct and union validation checks only for duplicates (and ID 0 in mutable unions). IDs such as 0x10000000 or 0xFFFFFFFF are accepted, although an EMHEADER has only 28 ID bits.

**Example:** remote `@mutable struct S { @id(0x10000001) long a; };`. 1.3: malformed. Cyclone: valid.

**Interoperability impact:** Only malformed peer types are affected; Cyclone matches them and cannot encode the member faithfully in XCDR2, instead of rejecting the type.

**Evidence:** `$XT13/verify-validation-repro/p.c` (re-run, group `memberid`): struct and union member IDs 0x0fffbfff, 0x0fffc000, 0x0fffffff, 0x10000000 and 0xffffffff all VALID. `$XT13/v-idlmap/c/probe.c` (through `ddsi_type_add_typeobj`): final union with case IDs 0x10000001 and 0xF0000002 accepted. Cyclone's XML front end rejects IDs of 2^28 and above before they reach ddsi, so no xmltype probe is possible (AGG-9).

**Notes:** REP-16 covers the idlc side (sequential IDs wrap past 0x0FFFFFFF, and the reserved range is accepted). AGG-9 is merged here and into VAL-16.

#### VAL-16. Structural rules on names, inheritance and key must-understand are not validated
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | more permissive than 7.2.2.4.4.2, 7.2.2.4.4.3, 7.2.2.4.4.4.1 and 7.2.2.4.5 (names, `discriminator`, inheritance); also more permissive than 7.2.2.4.4.4.8 (key members without M are accepted; the Triage paragraph explains why that part needs no change) |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (G3#10); re-probed. The names and key-M parts of AGG-9 (S#14, spec and reproduction verifiers confirmed) are merged here |
| Spec | 7.2.2.4.4.2 ([p.57](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-57)); 7.2.2.4.4.3 ([p.57](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-57)); 7.2.2.4.4.4.1 ([p.59](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-59)); 7.2.2.4.4.4.8 ([p.61](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-61)); 7.2.2.4.5 ([p.63](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-63)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:1010-1027` `xt_resolve_valid_struct_base_type`, `1151-1201`, `1840-1885` |

**Triage:** 7.2.2.4.4.2 (p.57) makes a derived struct whose member names or IDs collide with its base ill-formed; 7.2.2.4.5 (p.63) gives a derived struct the same or unspecified extensibility and no key fields of its own, so its key equals the root's; 7.2.2.4.4.4.1 requires unique member names and 7.2.2.4.4.3 reserves `discriminator` in unions. These rules protect the model: added keys break the mapping from derived-type instances to base-type instances in the global data space, mixed extensibility leaves the serialized form undefined, and duplicate names make name-based mapping ambiguous. Cyclone checks only ID uniqueness and that the base is a struct, so it accepts and uses such types where it should refuse them; only malformed peer types are affected. One sub-part is coherent: not requiring IS_MUST_UNDERSTAND on key members, because keys are must-understand by definition, so the flag adds nothing, and Cyclone's own TypeObjects omit it (REP-6), so enforcing it would break matching with Cyclone peers. Action: fix Cyclone: in validation reject derived structs that add keys or change extensibility, duplicate member names (complete objects, including across the base chain) and union members named `discriminator`; keep accepting key members without M (at least until REP-6 is fixed and deployed).

**XTypes 1.3:** Member names are unique, including across a struct and its ancestors. `discriminator` is reserved as a union member name. A derived struct has its base's extensibility (or none specified) and defines no key members. Key members always have must-understand set.

**Cyclone:** Validation checks member-ID uniqueness across the inheritance chain and that the base is a struct, nothing else. Duplicate member names, a derived member named like a base member, a derived struct with different extensibility or added keys, a union member named `discriminator`, and key members without IS_MUST_UNDERSTAND are all accepted. Name checks are only possible for complete objects.

**Example:** `@final struct B { @key long k; }; @mutable struct D : B { @key long k2; };`. 1.3: malformed. Cyclone: valid. Likewise `struct S { @id(1) long a; @id(2) long a; }` as a complete TypeObject: 1.3 ill-formed; Cyclone accepts it, and a sample prints `{"a":1,"a":0}`.

**Interoperability impact:** Only malformed peer types are affected; Cyclone uses them where it should refuse them. A derived struct that adds keys changes instance identity relative to peers that use the base key. Not requiring M on keys is needed in practice, because Cyclone's own TypeObjects omit it (REP-6).

**Evidence:** `$XT13/verify-validation-repro/p.c` (re-run, group `struct`): all five cases VALID. From AGG-9: `$XT13/verify-structs-repro/f15.xml`: DupName{a id 1; a id 2} and D3:B2 (derived `a` duplicating base `a`) register and deliver; key members without M: the f11 probes in the same directory.

**Notes:** AGG-8 covers what the unvalidated inheritance rules do in assignability. AGG-9 (names, IDs, key M in structs) is merged here and into VAL-15. The `discriminator` name check is only here.

#### VAL-17. An enumeration with several IS_DEFAULT literals is accepted
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | more permissive than 7.3.1.2.1.10 and Table 9 (one default literal per enumeration) |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (E#13). G3m7 merged; its second point (an enum with no D literal is accepted) conforms, since the first literal is then the default. |
| Spec | 7.3.1.2.1.10 ([p.97](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-97)); Table 9 ([p.61](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-61)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:1616-1619` (per-literal flag check), `1918-1923` (no count check), `3909-3917` `xt_enum_default_value` |

**Triage:** An enumeration has exactly one default literal: the first, or the one marked @default_literal (7.3.1.2.1.10, p.97; Table 9, p.61). A TypeObject with several IS_DEFAULT literals leaves the default value undefined, and that value matters for try_construct USE_DEFAULT and for union default discriminators; 1.4 Beta states "at most one" explicitly. Cyclone checks each literal's flags on its own with no count check (`ddsi_typewrap.c:1918-1923`), and `xt_enum_default_value` silently takes the first flagged literal. The union validator does reject several default members, and idlc and the dynamic type API refuse a second default, so this is an inconsistency between Cyclone's own components. Only malformed peer types are affected. Action: fix Cyclone: count IS_DEFAULT literals in enum validation and reject more than one.

**XTypes 1.3:** An enumeration has one default literal: the first, or the one with `@default_literal`. 1.3 does not state the limit explicitly, but two defaults leave the default value undefined.

**Cyclone:** Each literal's flags are checked on their own, so several literals may carry D. `xt_enum_default_value` (used for the default discriminator value in union assignability) takes the first flagged literal in sequence order. idlc and the dynamic type API refuse a second default locally.

**Example:** remote enum `{ A = 0 [D], B = 1 [D] }`. 1.3: malformed. Cyclone: valid, default A.

**Interoperability impact:** Only malformed peer types are affected; Cyclone silently picks one default.

**Evidence:** `$XT13/verify-validation-repro/p.c` (re-run, group `extra`): two D literals VALID; no D literal VALID. `$XT13/verify-enum/p.c`: "two default validate=0".

**Notes:** ENUM-6 covers the case with no D literal at all.

## 5. Part III: Type resolution

### 5.1 Type resolution: TypeLookup, recursive types (SCCs), hash verification and resolution options

This section covers how Cyclone obtains and accepts remote type definitions: TypeInformation and the TypeLookup service (7.6.3.2.1, 7.6.3.3.4), SCC identifiers for recursive types (7.3.4.8-7.3.4.9), verification of received TypeObjects against their hash ids, the options that change resolution (AllowMismatchingTypeId, AllowRecursiveTypes, IgnoreTypeInformation), and how assignability terminates on recursive types. For non-recursive types the TypeLookup client and server interoperate with a peer that follows 1.3, except when the peer serves only COMPLETE objects with partial dependency lists (RES-8, a Cyclone limitation) or relies on getTypeDependencies (RES-9, a missing server operation). For recursive types the entries fall into two groups. Where 1.3 is incomplete or contradicts itself, Cyclone takes the reading that fits the spec as a whole: plain collections are not SCC vertices (RES-2), typeid_with_size carries the topic type's member id (RES-4), and assignability of recursive types is coinductive (RES-14). These call for OMG issues, not Cyclone changes. Where the coherent reading is clear, Cyclone is wrong: it hashes SCCs without the sequence DHEADER (RES-1), announces and requests member ids instead of SCCIdentifiers (RES-3), silently drops endpoints that use an SCCIdentifier and does not serve such requests (RES-5), and offers no override for SCC hash verification (RES-6). Together these keep recursive types from interoperating with a peer that follows the coherent reading. A recurring diagnosability problem is that an endpoint is left unmatched or undiscovered without any status. When a received TypeObject fails verification, leaving the endpoint unmatched rather than falling back to Step 2 is correct (RES-7); the silence is not. When no TypeObject can be obtained at all, TCE-2 treats a Step 2 fallback and a rejection with a status as both coherent.

#### RES-1. The SCC hash is computed without the XCDR2 sequence DHEADER that 7.3.4.9.2 step 4.d requires
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | differs from 7.3.4.9.2 step 4.d with XCDR2 rule (12): the hashed bytes omit the sequence DHEADER |
| Origin | pre-existing |
| Interop severity | medium (recursive types only; interop also needs agreement on the vertex set, RES-2) |
| Verification | spec and reproduction verifiers confirmed (G4#0), each with its own probe; rerun for this report |
| Spec | 7.3.4.9.2 steps 4.c-4.e ([p.133](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-133)); 7.4.3.5.3 rule (12) ([p.160](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-160)); Annex B, TypeObject is an @appendable union; 7.3.4.7 ([p.129](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-129)) |
| Code | src/core/ddsi/src/ddsi_typewrap.c:5717-5745 (ddsi_typeobj_get_scc_hash), :5960-5996 (xt_typeid_gen_finalize_recursive_scc); src/core/ddsi/src/ddsi_typelib.c:709-741 (type_scc_verify_component_hash); src/tools/idlc/libidl/src/descriptor_type_meta.c (idlc uses the same scheme) |

**Triage:** 7.3.4.9.2 step 4.d (p.133) is unambiguous and agrees with the rest of the spec: TypeObject is an appendable union, so XCDR2 rule (12) (7.4.3.5.3, p.160) puts a DHEADER before the sequence length, and the TypeObject IDL, the XCDR2 rules and the algorithm all agree (1.4 Beta 7.3.3.10.3 repeats the step unchanged). ddsi_typeobj_get_scc_hash writes a bare count and then the objects. Cyclone is self-consistent (idlc, runtime, verification), but its SCC ids cannot equal those of any peer that follows the rule, and because RES-6 has no override such recursive types never resolve or match. Severity is medium rather than high: only recursive types are affected, interop also depends on agreeing on the vertex set (RES-2), and it is an assumption, not verified, which other vendors emit SCC ids at all. Action: fix Cyclone by emitting the sequence DHEADER in ddsi_typeobj_get_scc_hash and in idlc's matching code (descriptor_type_meta.c); this changes every recursive TypeIdentifier, including those in generated code, so regenerate and note it as a wire-visible change. Fix together with RES-3 and RES-5, which block a peer following the coherent reading first.

**XTypes 1.3:** the TypeObjects of a multi-type SCC are put in a TypeObjectSeq in scc_index order. That sequence is serialized as an XCDR version 2 little-endian sequence, and the first 14 bytes of its MD5 become the SCC hash. TypeObject is not a primitive type, so rule (12) applies: DHEADER, then length, then the elements.

**Cyclone:** ddsi_typeobj_get_scc_hash writes a bare 4-byte little-endian element count, followed by the TypeObjects (each with its own union DHEADER), and hashes that. The sequence DHEADER is missing. idlc, runtime id generation (dynamic types) and receive-side verification all use this same function or scheme, so Cyclone is self-consistent. No configuration option changes it.

**Example:** `module M { struct TreeNode; struct TreeNode { long data; sequence<TreeNode> children; }; };`. 1.3: hash = MD5(DHEADER, count, objects). Cyclone: hash = MD5(count, objects). The resulting minimal and complete TypeIdentifiers differ from the peer's, and so does every id that depends on them.

**Interoperability impact:** a peer that follows rule (12) gets different SCC ids for every recursive type. Cyclone rejects the peer's components in hash verification, so they never resolve and there is no match. Because of RES-6, AllowMismatchingTypeId=true does not help. A peer that verifies hashes rejects Cyclone's components in the same way. A peer that does not verify can resolve Cyclone's types, but DISALLOW_TYPE_COERCION (which compares minimal ids, see TCE-1) never matches the two implementations' recursive types.

**Evidence:** $XT13/recursive/p1/probe.c (output $XT13/synth/res-probe/p1.out). It zeroes the intra-SCC hashes as in step 4.b.i and recomputes both ways. TreeNode: the id hash 08cfbd1b60b8e93d5e65473c2974 equals MD5(len+objs), while MD5(DHEADER+len+objs) = e35ce65b372618656c799ddce008. The 2-type SCC A/B: 5d70f3f12963e3a0ee5ffb568d4d against 00477e77d40b9372e96e87e5ceb0. $XT13/recursive/p4/probe.c (output $XT13/synth/res-probe/p4.out) injects A's component, hashed per rule (12), through ddsi_tl_add_types: "resolved after reply: 0" with AllowMismatchingTypeId false and true. The Cyclone-hashed variant resolves in both cases. The reproduction verifier's independent probe $XT13/verify-recursive/h1/probe.c gives the same result for all four ids of V::Node and V::Pp.

**Notes:** RES-2 is an independent second reason why SCC ids differ between implementations. Fixing the DHEADER changes every recursive TypeIdentifier Cyclone generates, including those that idlc writes into generated code.

#### RES-2. Which vertices form an SCC. Cyclone excludes plain collections, so a self-referencing struct becomes a 1-type SCC
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | differs from Figure 22, the "Container.member" naming of step 4.b and the letter of step 4.a; agrees with 7.3.4.1 (Cyclone: only types with a TypeObject are vertices, and collection edges are forwarded to the element type) |
| Origin | pre-existing |
| Interop severity | low (only against a peer that follows Figure 22 literally; whether any does is not known) |
| Verification | spec and reproduction verifiers confirmed (G4#3) |
| Spec | 7.3.4.8 and 7.3.4.8.1 ([p.130](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-130), [p.131](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-131)); 7.3.4.9.1 Figure 22 ([p.131](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-131), [p.132](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-132)); 7.3.4.9.2 steps 1-4 ([p.132](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-132), [p.133](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-133)); 7.3.4.1 (plain types have only a TypeIdentifier) |
| Code | src/core/ddsi/src/ddsi_typewrap.c:5382-5406 (xt_typeid_gen_add_dep_non_hash), :5534-5542 (xt_typeid_gen_scc_is_recursive), :5617-5627 (name sort), :5911-5950; ddsi_typeobj_scc_verify_strongly_connected |

**Triage:** 7.3.4.1 (p.124) states normatively that plain types, including anonymous collections with only @external/@try_construct, have only a TypeIdentifier, and 7.3.4.6.4 (p.128) makes a plain collection's id an indirect hash computed from its element id. Such a collection cannot be a member of the hashed TypeObjectSeq, and making it one (reading (a), as Figure 22 suggests) would give one equivalence class two ids, an SCC id inside the cycle and a plain id elsewhere, contradicting 7.3.4.2. Figure 22 illustrates the dependency digraph, not the vertex set for hashing. Step 4.a's "regular algorithm" cannot work for a lone type with a self-loop, because the object would contain its own hash, so it can only mean an acyclic singleton; Cyclone's scc_length 1 is the only workable choice, and the "Container.member" naming then applies only to non-plain anonymous types. 1.4 Beta adds sorting labels but still leaves the vertex rule open (review D4). Action: no Cyclone change; raise an OMG issue stating that SCC vertices are the non-plain types only, plain collections are transparent edges, and a single type with a self-loop takes the SCC path with scc_length 1.

**XTypes 1.3:** in 7.3.4.8.1, the dependency graph's vertices are types, with an edge from a collection to its element. 7.3.4.9.1 and Figure 22 put TreeNode and `sequence<TreeNode>` together in one cycle. Step 4.b gives anonymous types a "Container.member" name for sorting, which only makes sense if anonymous collections can be SCC members. On the other hand, 7.3.4.1 says plain collections have only a TypeIdentifier, while step 4.b.ii needs a TypeObject for every member. Step 4.a's "regular algorithm" for a single-type SCC cannot handle a type that refers to itself. Two readings follow from the letter. (a) Collections are vertices: TreeNode forms a 2-type SCC that includes a sequence TypeObject, which contradicts 7.3.4.1 and the indirect-hash ids of 7.3.4.6.4. (b) Plain collections are not vertices: TreeNode is a 1-type SCC with a self-loop, which needs an SCC id although the letter of step 4.a says otherwise.

**Cyclone:** follows reading (b), the one consistent with the TypeIdentifier/TypeObject model. Plain collections and fully descriptive types are never vertices. A self-loop marks a single type as recursive, and it gets a TI_STRONGLY_CONNECTED_COMPONENT id with scc_length 1. The "Container.member" naming rule is never used. Received components must be strongly connected over edges traced through plain-collection ids.

**Example:** the TreeNode type of RES-1. Reading (a): scc_length 2, members sorted "M::TreeNode" < "M::TreeNode.children". Cyclone: scc_length 1, scc_index 1, no dependent ids.

**Interoperability impact:** peers that follow reading (b) agree with Cyclone. Against a peer that follows Figure 22 literally (reading (a)), the two give different scc_length, scc_index and hash values for every recursive type, with the consequences of RES-1: the type does not resolve, the SCC verification cannot be bypassed (RES-6), and DISALLOW never matches. Such a peer may also send a component that is not strongly connected under Cyclone's edge rules, which Cyclone rejects. Whether any vendor implements reading (a) is not known.

**Evidence:** $XT13/synth/res-probe/p1.out: TreeNode minimal and complete top "d=0xb0 len=1 idx=1", dependent_typeid_count 0. $XT13/synth/res-probe/ti.out (probe $XT13/verify-recursive/h1/ti.c): V::Node with `sequence<Node,4>` gives "len=1 idx=1". The code is as cited.

**Notes:** a candidate OMG issue: state that plain collections are not vertices (their edges pass through to the element/key types), that a single type with a self-loop takes the SCC path with scc_length 1, and that the anonymous-type labels apply only to non-plain anonymous types.

#### RES-3. Cyclone sends individual SCC member ids where 1.3 requires the SCCIdentifier: in TypeInformation dependent_typeids and in getTypes requests
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | differs from 7.6.3.2.1, 7.6.3.3.4.1 and 7.6.3.3.4.2: member ids where those passages require the SCCIdentifier |
| Origin | pre-existing |
| Interop severity | medium (recursive types only; currently masked by RES-5) |
| Verification | spec and reproduction verifiers confirmed (G4#1). The topic type's own id has been split off into RES-4 because it is a spec contradiction, not a plain deviation |
| Spec | 7.6.3.2.1 ([p.236](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-236)); 7.6.3.3.4.1 ([p.242](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-242)); 7.6.3.3.4.2 ([p.243](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-243)); 7.3.4.9.3 ([p.134](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-134)) |
| Code | src/core/ddsi/src/ddsi_typelib.c:2612-2660 (dependent id construction); src/core/ddsi/src/ddsi_typelookup.c:198-214 (tl_typeid_copy_request_ids), :68-104 (tl_request_get_deps) |

**Triage:** 7.6.3.2.1 (p.236), 7.6.3.3.4.1 (p.242) and 7.6.3.3.4.2 (p.243) consistently require SCC dependencies and TypeLookup requests to use the SCCIdentifier (scc_index 0), and replies to treat the component atomically. This fits the model: SCC members can only be verified and resolved as a unit, and 7.3.4.9.3 (p.134) makes the SCCIdentifier derivable from any member id; 1.4 Beta keeps the same rules. The only real conflict is the topic type's own id (RES-4). Cyclone lists members individually and expands requests to idx 1..n, so a coherent server, which need only answer for ids it announced (7.6.3.3.4, p.242), may leave its requests unanswered, and a coherent receiver may reject its TypeInformation. Severity is medium: recursive types only, the outcome depends on peer tolerance, real peers' SCC support is not known, and RES-5 currently masks the effect. Action: fix Cyclone so that dependent_typeids announce one SCCIdentifier per dependent SCC (including other members of the topic type's own SCC) and getTypes requests use SCCIdentifiers, keeping the member id only for typeid_with_size (RES-4); do this together with RES-5 so idx 0 is accepted and served.

**XTypes 1.3:** TypeInformation must not contain individual ids of SCC members, only the identifier of the whole SCC (scc_index = 0). The type_ids of getTypes and getTypeDependencies requests follow the same rule. A reply to an SCCIdentifier request returns the whole component or none of it.

**Cyclone:** dependent_typeids lists every other member of the topic type's SCC individually (scc_index >= 1), and each other SCC the type depends on as one entry per member. A getTypes request expands each SCC into scc_length ids with scc_index 1..n.

**Example:** `struct A { sequence<B> b; }; struct B { sequence<A> a; };` (a 2-type SCC), topic type A. 1.3: dependent_typeids contains the SCCIdentifier (idx 0). Cyclone: top idx=1, dependency idx=2, for both minimal and complete.

**Interoperability impact:** a peer that follows 7.6.3.3.4 (which is coherent here) may not answer requests for member ids it never announced, and may reject or misinterpret a TypeInformation that contains them. The request-side deviation is currently masked: Cyclone drops the endpoints of a peer that announces SCCIdentifiers before it would ever send it a request (RES-5).

**Evidence:** $XT13/synth/res-probe/p1.out (A: "minimal top ... len=2 idx=1", "dep ... len=2 idx=2"). $XT13/synth/res-probe/ti.out (V::Pp top idx=1 dep idx=2, V::Qq top idx=2 dep idx=1). The request construction was established by reading tl_typeid_copy_request_ids.

#### RES-4. The TypeInformation id of a recursive topic type. Cyclone announces the member id (scc_index >= 1)
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | follows the "of the TopicType" rule of 7.6.3.2.1 (p.235) rather than the SCCIdentifier rule of the same clause (p.236) (Cyclone: typeid_with_size is the topic type's own SCC member id) |
| Origin | pre-existing |
| Interop severity | low (recursive topic types only) |
| Verification | both verifiers agreed that 1.3 contradicts itself here (G4#1 remarks) |
| Spec | 7.6.3.2.1 ([p.235](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-235), [p.236](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-236)); 7.3.4.9.3 ([p.134](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-134)) |
| Code | src/core/ddsi/src/ddsi_typelib.c:2612-2660; src/core/ddsi/src/ddsi_typelib.c:797-812 (ddsi_type_scc_attach_locked) |

**Triage:** 7.6.3.2.1 requires typeid_with_size to hold the hash id of the topic type (p.235) and also forbids individual SCC member ids in TypeInformation (p.236). An SCCIdentifier cannot say which member is the topic type, while the matching algorithm, and in the global data-space model the reader, must know which type the writer's samples have; applying the ban to typeid_with_size would make Step 1 impossible. So the "of the TopicType" rule must win for the root, and the SCC rule can coherently apply only to dependencies. 1.4 Beta keeps the contradiction, and the 1.4 review (README D4) proposes exactly this split. Cyclone announces the member id, which is the coherent reading; how it reacts to a received idx-0 root is part of RES-5. Action: no change to what Cyclone sends; raise an OMG issue stating that typeid_with_size carries the topic type's member id (scc_index >= 1) and dependent_typeids carry SCCIdentifiers.

**XTypes 1.3:** minimal.typeid_with_size (and the complete one) must hold the Hash TypeIdentifier "of the TopicType". The same clause forbids individual SCC member ids in TypeInformation and requires the SCCIdentifier instead. An SCCIdentifier cannot say which member of the SCC is the topic type, so the two rules cannot both hold for a recursive topic type.

**Cyclone:** announces the topic type's own member id (scc_index >= 1). On receipt it requires a member id (RES-5).

**Interoperability impact:** a peer that gives the SCC rule priority announces idx 0 as the top id. That id cannot identify the topic type, and Cyclone currently drops such endpoints silently (RES-5). A peer that gives the SCC rule priority on receipt may reject Cyclone's TypeInformation. No choice satisfies every sentence of 7.6.3.2.1; the member-id reading is the only one under which the topic type can be identified, and peers following it agree with Cyclone.

**Evidence:** as for RES-3.

**Notes:** a candidate OMG issue: allow the member id for typeid_with_size only. When a peer does send an idx-0 top id, the complete TypeObjects together with the SEDP type_name would still let a receiver find the member.

#### RES-5. A received SCCIdentifier (scc_index 0) silently drops the remote endpoint, and Cyclone's TypeLookup server returns nothing for it
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | stricter than 7.3.4.9.3 and 7.6.3.2.1: rejects scc_index 0, which those passages use to name a whole SCC |
| Origin | pre-existing |
| Interop severity | medium (recursive types only) |
| Verification | spec and reproduction verifiers confirmed (G4#2), each with its own probe; rerun for this report |
| Spec | 7.3.4.9.3 ([p.134](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-134)); 7.6.3.2.1 ([p.236](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-236)); 7.6.3.3.4 and 7.6.3.3.4.2 ([p.242](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-242), [p.243](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-243), [p.244](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-244)); 7.6.3.4.2 ([p.246](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-246)) |
| Code | src/core/ddsi/src/ddsi_typewrap.c:451-456 (ddsi_type_scc_id_is_valid_impl); src/core/ddsi/src/ddsi_typelib.c:2226-2237 (type_add_deps), :797-812 (ddsi_type_scc_attach_locked), :2538-2563 (ddsi_type_ref_proxy); src/core/ddsi/src/ddsi_proxy_endpoint.c:139-141; src/core/ddsi/src/ddsi_discovery_endpoint.c:561, 572; src/core/ddsi/src/ddsi_typelookup.c:518-534 (ddsi_tl_handle_request) |

**Triage:** under the coherent reading of 7.3.4.9.3 (p.134), 7.6.3.2.1 (p.236) and 7.6.3.3.4.2 (pp.243-244) (see RES-3, RES-4), scc_index 0 in dependent_typeids and getTypes requests is the normal way to name an SCC; a receiver must accept it and a server must answer it with the whole component. Cyclone's type_add_deps already has a loop that expands an SCC dependency into members 1..n, but ddsi_type_scc_id_is_valid_impl rejects idx 0 first, the proxy endpoint is never created (no match, no status, nothing in the built-in topics), and ddsi_tl_handle_request returns nothing for an idx-0 request. An idx-0 root id (RES-4) is genuinely unusable, so rejecting it is defensible, but silently discarding the endpoint is not. Severity is medium: only recursive types are affected, and which other vendors emit SCC ids is an assumption. Action: fix Cyclone to accept idx 0 in dependent_typeids and resolve it through getTypes(SCCIdentifier), to answer idx-0 requests atomically with all members, and to accept idx 0 in dds_get_typeobj; for an idx-0 root, either resolve the member via the complete objects and type_name or create the proxy unmatched and report the reason, rather than dropping it.

**XTypes 1.3:** scc_index = 0 identifies a whole SCC. Senders must use it in TypeInformation and in TypeLookup requests (RES-3). A provider returns the SCC's TypeObjects as a unit. If type checking fails, both topics get INCONSISTENT_TOPIC (7.6.3.4.2).

**Cyclone:** ddsi_type_scc_id_is_valid_impl requires 1 <= scc_index <= scc_length. ddsi_typeinfo_valid still accepts the TypeInformation. Then an idx-0 entry in dependent_typeids makes type_add_deps fail, and an idx-0 top id makes ddsi_type_scc_attach_locked fail. ddsi_type_ref_proxy returns BAD_PARAMETER, proxy_endpoint_common_init aborts, and the discovery code ignores the error. The proxy reader or writer is simply never created: no match, no Step 2 name comparison, no status of any kind. On the server side, ddsi_tl_handle_request finds no type for an idx-0 id and leaves it out of the reply. dds_get_typeobj with idx 0 also fails.

**Example:** a peer publishes topic type A of the SCC {A, B} with dependent_typeids = [SCCIdentifier(A,B)], as 1.3 requires. 1.3: resolve via getTypes(SCCIdentifier), then run Step 1. Cyclone: the remote writer never appears.

**Interoperability impact:** every endpoint of a peer that follows the coherent reading and lists an SCCIdentifier in its dependent_typeids (which 7.6.3.2.1 requires whenever it lists a dependency that belongs to an SCC; the list may also be left empty) is invisible to Cyclone, even when the reader's type is identical. A peer that requests Cyclone's recursive types by SCCIdentifier, as 1.3 requires, gets an empty reply. Strictly, 7.6.3.3.4 only obliges a server to answer for ids it announced, and Cyclone never announces idx 0 (RES-3). But because 1.3 obliges requesters to use idx 0, such a peer cannot obtain Cyclone's recursive types at all.

**Evidence:** $XT13/recursive/p3/probe.c (output $XT13/synth/res-probe/p3.out): "dds_get_typeobj(SCCIdentifier idx 0) ret=-4", "ddsi_type_lookup_locked_impl(idx 0) -> 0x0", "ddsi_type_ref_proxy with dep SCCIdentifier idx 0: ret=-3", "with top SCCIdentifier idx 0: ret=-3 valid=1". $XT13/verify-recursive/h1/p0.c (output $XT13/synth/res-probe/p0.out): same results, with idx 1 and 2 found and idx 0 not found.

**Notes:** this is the first barrier a peer following the coherent reading hits. RES-1/RES-2 (hash), RES-3 (requests) and RES-6 (verification) would block next. Dropping the endpoint without any status is a pattern shared with RES-7, RES-12 and RES-13, and with TCE-2.

#### RES-6. AllowMismatchingTypeId does not apply to SCCs: the SCC hash and strong-connectivity checks always run
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | stricter than Cyclone's own documented AllowMismatchingTypeId behaviour; 1.3 neither requires nor forbids hash verification |
| Origin | pre-existing |
| Interop severity | low (the escape hatch matters only until RES-1/RES-2/RES-3 are resolved) |
| Verification | spec and reproduction verifiers confirmed (G4#4). The reproduction verifier used a consistently altered hash, the spec verifier the rule-(12) hash |
| Spec | 7.3.4.9.2-7.3.4.9.3 ([p.133](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-133), [p.134](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-134)); 7.6.3.3.4.2 ([p.243](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-243), [p.244](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-244)) |
| Code | src/core/ddsi/src/ddsi_typelib.c:709-760 (type_scc_verify_component_hash, type_scc_verify_component_pairs), :1878-1892 (ddsi_type_add_scc_typeobjs_locked); compare :1672 (non-SCC path tests allow_mismatching_typeid); src/core/ddsi/src/ddsi_typelookup.c:640-672 |

**Triage:** 1.3 neither requires nor forbids hash verification (7.3.4.9.2-7.3.4.9.3, pp.133-134), so the issue is consistency inside Cyclone. Compatibility/AllowMismatchingTypeId is documented as accepting an id-to-object entry that does not match, and the non-SCC path honours it (ddsi_typelib.c:1672), but ddsi_type_add_scc_typeobjs_locked always enforces the SCC hash, so the option silently does nothing for recursive types. Accepting a component under its received SCC hash is feasible because the members reference each other consistently through that hash. The strong-connectivity check is a structural precondition of Cyclone's cycle-ownership logic and should stay. With peers that follow the coherent reading the mismatch comes from Cyclone's own RES-1 bug, hence low severity. Action: fix Cyclone (minor) by skipping the SCC hash comparison when AllowMismatchingTypeId=true while keeping the strong-connectivity check, or else document that the option does not apply to SCCs.

**XTypes 1.3:** defines how SCC ids are computed. It neither requires nor forbids receivers to recompute them, and says nothing about a component whose hash does not reproduce.

**Cyclone:** every received SCC goes through ddsi_type_add_scc_typeobjs_locked, which recomputes the component hash (RES-1 scheme) and requires the members to be strongly connected (RES-2 edge rules), whatever the setting of Compatibility/AllowMismatchingTypeId. On failure the SCC stays unresolved. Non-SCC ids are verified only when AllowMismatchingTypeId=false (RES-7).

**Interoperability impact:** any difference in SCC hashing (DHEADER, vertex set, name ordering, a TypeObject that does not round-trip) makes the peer's recursive types permanently unresolvable. Setting AllowMismatchingTypeId=true, which works for non-recursive types, does not help here. Against peers that follow the coherent reading, the hash difference that triggers this comes from Cyclone's own RES-1 bug.

**Evidence:** $XT13/synth/res-probe/p4.out: rule-(12) variant "resolved after reply: 0" with AllowMismatchingTypeId false and true; Cyclone variant 1 with both. $XT13/verify-recursive/h1/p5.c (output $XT13/synth/res-probe/p5.out): a component with byte 0 of the hash flipped consistently in all ids and references gives resolved=0 for both settings, and the original resolved=1 for both. The LeakSanitizer reports in that output come from the probe, not from Cyclone.

#### RES-7. How to verify a received TypeObject against its id. Cyclone re-serializes it and compares hashes; with AllowMismatchingTypeId=false (the default) a mismatch leaves the type unresolved, with no status
| | |
|---|---|
| Triage | Open question |
| Kind | no 1.3 passage prescribes or forbids verification; stricter than not verifying (Cyclone: verify the id by re-serializing the deserialized TypeObject; on mismatch, discard it and wait) |
| Origin | pre-existing |
| Interop severity | low (exact for 1.3 peers that serialize deterministically; becomes relevant once peers send 1.4 TypeObjects) |
| Verification | spec and reproduction verifiers confirmed (G4#5). Both verifiers corrected "for good" to "until the peer supplies a matching object": a later rematch re-requests the type, but an unchanged peer reply fails the same way |
| Spec | 7.3.4.6.2 ([p.127](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-127), [p.128](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-128)); 7.6.3.3.4.2 ([p.243](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-243), [p.244](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-244)); 7.6.3.4.2 Steps 1 and 2 ([p.246](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-246)) |
| Code | src/core/ddsi/src/ddsi_typelib.c:1660-1680 (ddsi_type_add_typeobj_impl_common); src/core/ddsi/src/ddsi_qosmatch.c:73-106 (is_endpoint_type_resolved), 261-266; src/core/ddsi/src/ddsi_typelookup.c:612-620 |

**Triage:** a hash TypeIdentifier is the hash of the sender's serialized TypeObject (7.3.4.6.2, pp.127-128), and checking that an object reproduces its id fits the identity model: one id must not stand for two different types. With 1.3 peers that serialize deterministically, Cyclone's re-serialize-and-hash check is exact, so the severity is low. But the TypeObject constructs are appendable so the schema can evolve, and 1.4 Beta appends an optional member to MinimalStructMember (review D1); Cyclone's 1.3 model would drop it in the round trip and the check would fail for every type from such a peer (OMG issue DDSXTY15-12 tracks the gap). The readings are: (1) re-serialize, as now, which is strict but breaks forward compatibility; (2) hash the received bytes, which tolerates appended members but must handle encapsulation, endianness, SCC groups and COMPLETE objects sent for MINIMAL requests; (3) do not verify, which interoperates most widely but lets a bad peer poison the type cache. Not falling back to Step 2 is correct, because both sides sent TypeInformation and name matching would weaken the guarantee; the only flaw is the missing diagnostic (TCE-2). Action: decide between (1) and (2) before peers using 1.4 TypeObjects appear, follow and support DDSXTY15-12, keep the endpoints unmatched, and log or report verification failures.

**XTypes 1.3:** a hash TypeIdentifier is defined as a hash over the serialized TypeObject. Receivers are not required to check this. Step 1 applies when both sides "specify a TypeObject", and Step 2 (type names) applies when one side does not. A TypeObject that is received but does not match its id falls under neither step.

**Cyclone:** ddsi_type_add_typeobj_impl_common deserializes the object into Cyclone's TypeObject model, re-serializes it, and compares the MD5 with the requested id. On a mismatch with AllowMismatchingTypeId=false it resets the type to UNRESOLVED and discards the object. Matching then stops at is_endpoint_type_resolved with no reason set, so there is no Step 2 and no incompatible-QoS or INCONSISTENT_TOPIC notification. With AllowMismatchingTypeId=true the object is accepted under the requested id (non-SCC only, see RES-6).

**Example:** a peer sends a TypeObject that contains something Cyclone's deserializer drops or normalizes, for example appended members of an @appendable TypeObject construct from a later spec revision. The peer computed its id over its own bytes. Not verifying, or hashing the received bytes: accept the object. Cyclone: unresolved, unmatched, silent. (A Step 2 fallback is not a coherent outcome here, since both sides sent TypeInformation.)

**Interoperability impact:** for a 1.3 peer that serializes deterministically the recomputed hash matches. Any representational difference that does not survive Cyclone's TypeObject round trip silently prevents matching, unless the user sets AllowMismatchingTypeId=true. Cyclone's README records that the 1.3/1.4 TypeLookup round trip is lossy (OMG issue DDSXTY15-12).

**Evidence:** $XT13/verify-recursive/h1/p6.c (output $XT13/synth/res-probe/p6.out): W::S TypeInformation with a modified hash, followed by a reply with the true object. AllowMismatchingTypeId=false gives "dom 1: ... resolved=0", true gives "dom 2: ... resolved=1". The probe-side leak reports can be ignored.

**Notes:** the general case is TCE-2: TypeInformation is present but no usable TypeObject can be obtained, for whatever reason (no TypeLookup server, no reply, verification failures as here, replies Cyclone cannot use as in RES-8). There is no status. For a received TypeObject that fails verification, as here, not falling back to Step 2 is correct; for a TypeObject that cannot be obtained at all, TCE-2 treats a Step 2 fallback and a rejection with a status as both coherent under force_type_validation=FALSE.

#### RES-8. Cyclone discovers dependencies only through MINIMAL objects: it ignores complete_to_minimal, never requests ids found inside received COMPLETE objects, and never sends getTypeDependencies
| | |
|---|---|
| Triage | Cyclone limitation |
| Kind | narrower than 7.6.3.2.1 and 7.6.3.3.4.2 allow a peer to rely on: dependency discovery only through MINIMAL objects and listed ids |
| Origin | pre-existing |
| Interop severity | medium |
| Verification | spec verifier confirmed by code reading. Reproduction verifier "partly", with a corrected description based on probes; this entry uses the corrected description (G4#10). Merged with verifier note G4m3 (no getTypeDependencies client) |
| Spec | 7.6.3.2.1 ([p.235](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-235), [p.236](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-236)); 7.6.3.3.4.1 ([p.242](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-242)); 7.6.3.3.4.2 ([p.243](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-243), [p.244](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-244)) |
| Code | src/core/ddsi/src/ddsi_endpoint_match.c:203-236 (request uses ddsi_type_pair_minimal_id with INCLUDE_DEPS); src/core/ddsi/src/ddsi_typelookup.c:68-104 (tl_request_get_deps), 216-288 (create_tl_request_msg), 561-697 (ddsi_tl_add_types); complete_to_minimal appears only in the generated serializer (src/core/ddsi/src/ddsi_xt_typelookup.c) |

**Triage:** 1.3 coherently allows dependent_typeids to be partial or empty with a count of -1 (7.6.3.2.1, pp.235-236), and a server to answer MINIMAL requests with COMPLETE objects plus complete_to_minimal, from which the receiver is expected to rebuild the MINIMAL objects since MINIMAL is a projection of COMPLETE (7.6.3.3.4.2, pp.243-244). Cyclone walks only the MINIMAL dependency graph: it never reads complete_to_minimal, never requests ids found inside received COMPLETE objects and never sends getTypeDependencies. Against a peer that both omits dependencies and serves only COMPLETE objects, every topic type with dependencies stays unresolved and silently unmatched; whether any shipping peer behaves like this is an assumption, not verified, and peers that list dependencies or serve MINIMAL objects work. Dropping reply pairs whose complete id is not yet known, which makes resolution depend on pair order, is a small robustness bug within this entry. Action: extend Cyclone's TypeLookup client to rebuild or link MINIMAL objects via complete_to_minimal, request ids found in received COMPLETE objects, send getTypeDependencies when dependent_typeid_count is -1 or exceeds the list length, and process reply pairs independently of their order.

**XTypes 1.3:** dependent_typeids may be empty or partial, and dependent_typeid_count may be -1. A participant that receives an incomplete list "may" call getTypeDependencies. It may also find ids inside TypeObjects received from getTypes and request those. A server may answer a MINIMAL request with COMPLETE objects plus complete_to_minimal, which the spec says lets the receiver rebuild the MINIMAL objects.

**Cyclone:** requests only MINIMAL ids. It finds dependencies only through the minimal typedeps graph: the minimal dependent_typeids plus the received MINIMAL objects. A COMPLETE object in a reply resolves the complete type only if Cyclone already knows that complete id. Its dependencies are registered, but never requested, because request construction walks only the still-unresolved minimal type. complete_to_minimal is never read, MINIMAL objects are never rebuilt, and getTypeDependencies is never sent, even when dependent_typeid_count exceeds the list length. Reply pairs for complete ids not yet known when the pair is processed are dropped, so pair order matters.

**Example:** `@final struct Inner { long x; }; @final struct S { Inner i; long y; };`. The peer's TypeInformation lists no dependencies (count -1 or 0, empty list), and the peer answers the getTypes(S_min) request with only S_complete. 1.3: Cyclone may request Inner via complete_to_minimal, the ids inside S_complete, or getTypeDependencies, and then match. Cyclone: S never resolves with its dependencies, and the endpoints stay unmatched with no status. If the minimal dependencies are listed, Cyclone requests [S_min, Inner_min] and converges, possibly after an extra round trip when Inner_complete comes before S_complete in the reply.

**Interoperability impact:** a peer that announces partial dependency lists and serves COMPLETE objects only, both of which 1.3 allows, never matches Cyclone for any topic type that has dependencies. A peer that serves MINIMAL objects, or that lists all dependencies, works. Whether any shipping implementation combines both behaviours is not known.

**Evidence:** $XT13/verify-recursive/h1/p11b.c (output $XT13/synth/res-probe/p11b.out). dom 1, reply order [Inner_c, S_c]: complete incl deps=0 after one reply, 1 after a second identical reply. dom 2, order [S_c, Inner_c]: 1. dom 4, no dependencies listed and only S_c returned: "complete ... (incl deps)=0; minimal resolved=0", and still 0 after a second reply. p11.c (output $XT13/synth/res-probe/p11.out) gives the same results. grep finds no sender of getTypeDependencies under src/core/ddsi/src.

#### RES-9. Cyclone's TypeLookup server drops getTypeDependencies requests without replying
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | does not implement an operation 7.6.3.3.4 and 7.6.3.3.4.1 define and require a TypeLookup server to answer |
| Origin | pre-existing |
| Interop severity | low (Cyclone's TypeInformation always lists all dependencies) |
| Verification | spec and reproduction verifiers confirmed by code reading (G4#11); the mitigation was confirmed by probe |
| Spec | 7.6.3.3.4 and 7.6.3.3.4.1 ([p.242](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-242), [p.243](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-243)) |
| Code | src/core/ddsi/src/ddsi_typelookup.c:510-515 (ddsi_tl_handle_request) |

**Triage:** 7.6.3.3.4 requires a participant implementing TypeLookup to respond to requests for any TypeIdentifier it announced, and 7.6.3.3.4.1 (pp.242-243) fully defines getTypeDependencies as one of the service's two operations. ddsi_tl_handle_request traces any non-getTypes request as "unknown req-type" and drops it, without even the ReplyHeader remoteEx error the request/reply framing allows. In a request/reply protocol leaving a mandatory request unanswered is wrong behaviour, not mere incompleteness, so this is a defect under every reading. The impact is small: Cyclone announces every dependency with dependent_typeid_count equal to the list length, so a peer that reads the list never needs the call; a peer that always calls getTypeDependencies would stall, but no such peer is known (assumption). Action: implement the getTypeDependencies server side, returning the full dependency set the type library already holds (SCC ids where applicable, empty continuation_point), or at minimum send a remoteEx error reply instead of dropping the request.

**XTypes 1.3:** a participant that implements TypeLookup must respond to requests for any TypeIdentifier it announced. getTypeDependencies is one of the service's two operations.

**Cyclone:** any request other than getTypes is traced as "unknown req-type" and discarded. No reply is sent, not even an empty or error reply.

**Interoperability impact:** a peer that always calls getTypeDependencies first, rather than reading dependent_typeids, gets no answer, and may never resolve Cyclone's types or match. Cyclone sets dependent_typeid_count equal to the list length and lists every dependency, so a peer that reads the list has no need to call it.

**Evidence:** code as cited. $XT13/synth/res-probe/ti.out shows "min dep count 1 len 1".

#### RES-10. IgnoreTypeInformation sends only Cyclone's side to Step 2, while the peer still runs Step 1
| | |
|---|---|
| Triage | Not an issue |
| Kind | differs from the assumption of 7.6.3.4.2 that both sides see the same discovery data: with the non-default option, Cyclone applies Step 2 to a pair for which the peer applies Step 1 |
| Origin | pre-existing |
| Interop severity | none (opt-in, documented workaround; the default is empty) |
| Verification | spec and reproduction verifiers confirmed (G4#9); the one-sidedness follows from the code, and no end-to-end test with two vendors was run. The vendor-id defect in the same finding is split off as RES-11 |
| Spec | 7.6.3.4.2 ([p.246](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-246)) |
| Code | src/core/ddsi/src/ddsi_serdata_plist.c:201-207; src/core/ddsi/src/ddsi_qosmatch.c:222-240; src/core/ddsi/src/ddsi__cfgelems.h:1206-1220 |

**Triage:** 7.6.3.4.2 (p.246) assumes both sides see the same discovery data and so decide alike. IgnoreTypeInformation is a non-default, Cyclone-specific workaround for peers whose type information is unusable; 1.3 defines no such mechanism, and a user who opts out of the other side's data knowingly breaks that symmetry. SEDP data cannot be tailored per remote vendor, so Cyclone cannot make the peer drop to Step 2 as well, and the option's documentation already warns that endpoints may match when they should not, or fail to match when they should. The asymmetry is the known price of an opt-in escape hatch, not a deviation in default behaviour. Action: no change; optionally state in the documentation that the peer still applies Step 1 to Cyclone's TypeInformation.

**XTypes 1.3:** Step 1 applies when both sides provide type information, Step 2 when one does not. Because both sides see the same discovery data, 1.3 notes that reader and writer can run the algorithm independently and reach the same result.

**Cyclone:** for vendors listed in Compatibility/IgnoreTypeInformation, PID_TYPE_INFORMATION is removed from received SEDP data. qosmatch then compares type names, or rejects if force_type_validation is set, even though the peer did send TypeInformation. The peer receives Cyclone's TypeInformation and runs Step 1.

**Example:** a Cyclone reader of type `M::T {long a;}` and a remote writer of type `N::T {long a;}`, with the remote vendor listed. Cyclone: names differ, so the reader rejects the writer. The peer: assignable, so it treats the pair as matched. For two types with the same name that are not assignable, the decisions are reversed.

**Interoperability impact:** with the option set, the two sides can reach different match decisions, which 1.3's design assumes cannot happen. The option's own documentation warns about this, and users get it only by opting in.

**Evidence:** code as cited.

#### RES-11. IgnoreTypeInformation accepts vendor id 1.1 (RTI), as its documentation example shows, but never applies it
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | inconsistency between Cyclone's configuration parser, receive path and documentation (no 1.3 rule involved) |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (G4#9); merged with verifier note G4m5 |
| Spec | none (vendor ids per DDSI-RTPS 9.3.1.5) |
| Code | src/core/ddsi/src/ddsi_config.c:1292-1313 (uf_vendorid_list); src/core/ddsi/src/ddsi_serdata_plist.c:203; src/core/ddsi/src/ddsi__cfgelems.h:1206-1220 |

**Triage:** no 1.3 rule is involved; Cyclone's own parser, receive path and documentation disagree. uf_vendorid_list accepts 1.1 and sets bit 0, but ddsi_serdata_plist.c:203 consults the mask only for 1 < id[1] <= 32, so bit 0 is never tested. The option text gives "1.1,1.16" (RTI and Cyclone) as its example and then restricts N to 1<N<=32, so the most likely real use, ignoring RTI Connext's type information, silently does nothing. Action: change the receive-path test to 1 <= id[1] <= 32, remove the contradictory 1<N restriction from ddsi__cfgelems.h, and add a test that 1.1 takes effect (alternatively, reject 1.1 in the parser and change the example).

**Cyclone:** the parser accepts 1.N for N >= 1 and sets bit N-1, so "1.1" yields mask 0x1. The receive path applies the mask only when 1 < vendorid.id[1] <= 32, so bit 0 is never consulted. The option description gives "1.1,1.16" (RTI and Cyclone) as its example and, in the next paragraph, restricts N to 1<N<=32. A user who follows the example gets no effect and no warning.

**Interoperability impact:** the documented way to make Cyclone ignore RTI Connext type information silently does nothing.

**Evidence:** $XT13/verify-recursive/h1/p10.c (output $XT13/synth/res-probe/p10.out): "1.1 domain=<valid> mask=0x1", "1.1,1.16 ... mask=0x8001", "1.0" and "1.33" rejected.

**Notes:** either allow N = 1 in the receive-path test or reject 1.1 in the parser and fix the example.

#### RES-12. Implementation limits: scc_length at most 100, and a validation depth of 100 that in practice limits recursive rings to 49 types
| | |
|---|---|
| Triage | Cyclone limitation |
| Kind | stricter than 7.3.4.9, which sets no bounds; Cyclone's own limits also disagree with each other |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec verifier confirmed by code reading. Reproduction verifier "partly", with a corrected description: the effective SCC limit is about 49, not 100 (G4#12, merged with verifier note G4m2). Rerun for this report |
| Spec | 7.3.4.9.2-7.3.4.9.3 ([p.133](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-133), [p.134](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-134)), which set no bounds |
| Code | src/core/ddsi/src/ddsi__typewrap.h:37 (DDSI_TYPE_SCC_MAX_WIRE_TYPES); src/core/ddsi/src/ddsi_typewrap.c:44 (XT_VALIDATE_MAX_DEPTH), 451-456, 1819-1825 (xt_validate_impl), 1990-2003 (ddsi_xt_validate_for_resolution); src/tools/idlc/libidl/src/descriptor_type_meta.c:41, 2008 (IDLC_TYPE_SCC_MAX_WIRE_TYPES) |

**Triage:** 1.3 sets no bound on SCC size or nesting depth (7.3.4.9, pp.131-134), and implementation limits are legitimate resource and attack-surface protection. Cyclone's limits, however, disagree: idlc and the wire validity check allow 100 SCC members, while XT_VALIDATE_MAX_DEPTH=100, applied inside an SCC where nothing can be skipped, rejects rings of about 50 or more types at runtime. So idlc accepts types that Cyclone's own dds_create_topic rejects, and the advertised 100-type limit is not the effective one; this internal inconsistency is a small defect inside an otherwise acceptable limitation. Peer types near these sizes are rare. The stack overflow while freeing very deep types (recursive ddsi_type_unref_locked) is a separate robustness bug that remote types could also reach. Action: keep limits but make them consistent, either by not counting depth through already-entered SCC members so a 100-type SCC passes, or by lowering the cap in idlc and ddsi to the effective value; document the limits, and separately make type teardown iterative or depth-bounded.

**XTypes 1.3:** no upper bound on scc_length or nesting depth.

**Cyclone:** an SCC id with scc_length > 100 is invalid, and idlc enforces the same cap. Separately, xt_validate_impl fails with NOT_ENOUGH_SPACE at depth 100. The depth counts every struct and collection level within the part of the graph that is validated together. Independently hashed dependencies that are already validated are skipped, so long chains of distinct non-recursive types are not limited. Inside an SCC nothing can be skipped, so a ring of structs linked through sequences reaches depth 100 at 50 types. Once dependencies are resolved, the error becomes BAD_PARAMETER: dds_create_topic fails for local types, and remote types become INVALID and never match.

**Example:** a ring `struct T_i { long x; sequence<T_{i+1}> n; }` of 50 types. idlc accepts it, 1.3 accepts it, and Cyclone rejects the type at runtime.

**Interoperability impact:** a peer's recursive type with an SCC of about 50 or more types, or with very deep nesting inside one SCC, never matches. This is rare in practice.

**Evidence:** $XT13/verify-recursive/h13/q.c (output $XT13/synth/res-probe/q.out): "scc 30/40/49 -> <topic handle>", "scc 50/51/60/70/99 -> -3". The reproduction verifier saw "type validation recursion depth exceeded" in the trace, and idlc rejects a 101-type SCC with "maximum is 100". A 400-level chain of separately hashed @final structs creates its topic successfully (verifier run).

**Notes:** the same verifier saw a stack overflow while a domain holding a 150- or 400-level nested type was deleted (recursive ddsi_type_unref_locked -> ddsi_type_free -> ddsi_xt_type_fini_owned, see $XT13/verify-recursive/h13/out.txt, ASAN build only). That is a robustness defect, not a 1.3 deviation (see the dropped list), but deep remote types could reach the same path when proxies are removed.

#### RES-13. AllowRecursiveTypes=false (non-default) silently drops remote endpoints whose types are recursive
| | |
|---|---|
| Triage | Not an issue |
| Kind | stricter than 1.3 by local, opt-in configuration (recursive types are ordinary 1.3) |
| Origin | pre-existing |
| Interop severity | none (non-default hardening option with a documented interop cost; the default, true, is not affected) |
| Verification | spec and reproduction verifiers confirmed (G4#8); rerun for this report |
| Spec | 7.3.4.8-7.3.4.9 ([p.130](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-130) to [p.134](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-134)); 7.2.2.4.9 ([p.69](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-69)); 7.6.3.4.2 ([p.246](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-246)) |
| Code | src/core/ddsi/src/ddsi_typelib.c:1548-1552, 1888-1889, 2226-2227, 2286-2291; src/core/ddsi/src/ddsi_typelookup.c:86, 241, 339, 593; src/core/ddsi/src/ddsi_typewrap.c:1775, 1792; src/core/ddsi/src/ddsi__cfgelems.h:1196-1205 |

**Triage:** recursive types are ordinary 1.3 (7.3.4.8-7.3.4.9, pp.130-134), and AllowRecursiveTypes=false is a non-default hardening option whose documentation states the cost: no interop with applications that use recursive types. Cyclone treats any TypeInformation it refuses this way, for example an invalid top-level type. 7.6.3.4.2 (p.246) governs how matching is decided, not whether discovery data that the local configuration refuses must still become a visible endpoint, and no spec text governs a locally chosen refusal to support a feature; not creating state for refused input fits the option's attack-surface purpose. What remains is diagnosability, since the drop is silent (as in RES-5 and TCE-2), and that affects only users who opted in. Action: no change needed; optionally log a rate-limited warning when a remote endpoint or topic is refused because AllowRecursiveTypes=false.

**XTypes 1.3:** recursive types and SCC ids are an ordinary part of the type system. 7.6.3.4.2 describes Step 2 and INCONSISTENT_TOPIC for deciding matches; it does not address discovery data that a local configuration refuses.

**Cyclone:** with Compatibility/AllowRecursiveTypes=false, any SCC id in a remote TypeInformation makes ddsi_type_ref_proxy return UNSUPPORTED. The proxy endpoint is not created, so there is no Step 2 name comparison and no status. TypeLookup replies containing SCCs are ignored, and local recursive types fail topic creation.

**Interoperability impact:** with the option off, peers that use recursive types disappear from discovery without any status. The option's documentation states the interop cost. It is a hardening option, and the only remaining point is diagnosability: the failure is silent, as in RES-5.

**Evidence:** $XT13/verify-recursive/h1/p9.c (output $XT13/synth/res-probe/p9.out): "local recursive topic in dom1: -3", "ref_proxy recursive with AllowRecursiveTypes=false: -2".

**Notes:** VAL-6 covers the recursive types that are rejected even with AllowRecursiveTypes=true: cycles only through a map (a Cyclone defect) and by-value cycles only through union cases (rejected correctly).

#### RES-14. Assignability of recursive types. Cyclone uses a greatest-fixpoint (coinductive) reading, memoizing (reader, writer, view) triples
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | 7.2.4.4 leaves the circular definition unresolved; Cyclone takes the greatest fixpoint (a pair already under examination counts as assignable) |
| Origin | pre-existing. The KEY view added in c7c804486 (this branch, deliberate) fits the same memo correctly |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (G4#7). The spec verifier corrected one side remark, see Notes |
| Spec | 7.2.4.4 ([p.76](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-76), [p.77](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-77)); 7.2.4.3; 7.3.4.8 ([p.130](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-130)) |
| Code | src/core/ddsi/src/ddsi_typewrap.c:4979-5014 (xt_is_assignable_from_view, memo at 4995), 4630 (topic_key by pointer identity) |

**Triage:** 7.2.4.4 (pp.76-77) defines assignability recursively over member, element and discriminator types, and 7.3.4.8 (p.130) explicitly admits recursive types, but 1.3 never says how the circular definition is resolved. A least-fixpoint reading rejects every recursive pair, contradicting the spec's own support for recursive types, and a depth-bounded reading depends on an arbitrary bound; the greatest fixpoint is the only reading coherent with the whole spec, and it still finds every mismatch reachable through the cycle. Cyclone memoizes (reader, writer, view) triples within one top-level check, and every caller propagates false straight to the root (e.g. the union member checks at ddsi_typewrap.c:4272-4335), so memoizing successes is sound; the KEY view fits the same memo. Peers that follow the coherent reading behave the same. Action: no Cyclone change; raise an OMG issue asking that assignability of recursive types be defined coinductively, with a pair already under examination counting as assignable.

**XTypes 1.3:** assignability is defined recursively over member, element and discriminator types, and recursive types are allowed. 1.3 does not say how to resolve the resulting circular definition. A least-fixpoint reading rejects every recursive pair. A depth-bounded unfolding gives results that depend on the bound.

**Cyclone:** xt_is_assignable_from_view returns true when the (unaliased reader, unaliased writer, view) triple is already in the visited set of the current top-level check. Entries are never removed, so the set also memoizes. This is sound under the coinductive reading: every caller propagates a false result straight to the root, and projections (KeyErased, KeyHolder) are shallow, so memo keys always point into the original graphs. Mismatches reached only through the cycle are still detected.

**Example:** writer `A::P` / reader `B::P`, both `@final struct P { long v; sequence<Q> q; }; @final struct Q { short v; sequence<P> p; };` with different module names: match. With `C::Q.v` declared as `long`, the pair is rejected (policy 24). Under a least-fixpoint reading both are rejected.

**Interoperability impact:** peers that follow the coinductive reading agree with Cyclone. An implementation that uses another reading would disagree on every recursive pair, but such a reading makes recursive types unusable (least fixpoint) or arbitrary (bounded), so Cyclone's reading is the natural interpretation to propose to OMG.

**Evidence:** $XT13/verify-recursive/x8/t.xml (A::P to B::P matches and delivers; A::P to C::P rejected with "incompatible QoS ... policy 24"). $XT13/recursive/p2/t2.xml: a recursive key sequence with bound 3 at the writer and 2 at the reader is rejected, with the failure reported at .k.kids[].kids. Bound 3 against bound 3 with different type names matches. The xmltype fixtures recursive_incompatible_* pass.

**Notes:** a nested occurrence of the topic type, such as `sequence<Topic>` inside Topic, gets the topic-key rules. The reason is that topic_key is decided by pointer identity with the root pair (line 4630), not the memo. These rules are at least as strict as 1.3's Table 19 rules (and stricter than Cyclone's own non-topic rules, see KEY-6), so there is no separate deviation.

## 6. Part IV: Construction behaviour that matching relies on

### 6.1 Object construction that the match decision relies on

This section covers the object-construction rules that the assignability tables pair with each type rule: TryConstruct (7.2.2.7, Table 11, 7.3.1.2.1.12), the construction columns of Tables 17, 18 and 19, and the IDL-to-TypeObject mapping of `@try_construct` for collection elements. These rules decide what a matched reader actually delivers. Apart from the TypeIdentifiers that CON-3 affects, Cyclone's match decisions in this area agree with 1.3, but after triage four entries are Cyclone defects in its runtime construction or in how it records TryConstruct. A writer bit unknown to the reader bitmask causes the whole sample to be dropped or the whole value to be zeroed, where the bitmask model keeps the common bits (CON-1; for key members and union discriminators Cyclone's strictness is justified, and 1.3 lacks a rule for them). `@try_construct(USE_DEFAULT)` is honoured only at the leaf where a failure is detected, so it never contains a failure nested inside a struct, union or collection (CON-2). Array element flags are handled inconsistently, both in idlc's IDL mapping (CON-3) and in the typebuilder (CON-4). The remaining two entries are 1.3 defects where Cyclone takes the reading that fits the spec as a whole: TRIM on types that have nothing to trim (CON-5), and TryConstruct on map keys (CON-6). All entries are pre-existing; none comes from the six commits on this branch.

#### CON-1. A writer bit that the reader bitmask does not name makes construction fail (sample dropped, or the whole bitmask zeroed); Table 18 keeps the bits common to both types, which is right for ordinary members and elements
| | |
|---|---|
| Triage | Cyclone defect; spec text should also be fixed |
| Kind | stricter than the Table 18 BITMASK construction rule (Cyclone treats an unnamed writer bit as a construction failure where the rule keeps the common bits: data loss). For key members and discriminators, where 1.3 has no specific rule, Cyclone's matcher is also stricter |
| Origin | pre-existing |
| Interop severity | high |
| Verification | spec and reproduction verifiers confirmed both findings (E#6, G5#1). Re-run for this report at HEAD. Both spec verifiers noted that "bits identified in both" is undefined for a UINT_n writer; no reading of it makes construction fail, so the deviation stands |
| Spec | 7.2.4.4.7 Table 18, BITMASK_TYPE construction column ([p.81](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-81)); 7.2.2.4.1.2 and Table 5 ([p.50](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-50), [p.51](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-51)); 7.2.2.7 Table 11 ([p.72](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-72)) |
| Code | `src/core/cdr/src/dds_cdrstream.c:917` `bitmask_value_valid`, `:4856-4876` `read_normalize_bitmask_tryconstruct`, `:5155ff` `normalize_bitmaskarray`; `src/core/ddsi/src/ddsi_typebuilder.c:887-898` (mask = OR of the flag positions; idlc does the same); `src/core/ddsi/src/ddsi_typewrap.c:4015-4064` `xt_writer_invalid_value_count` (used at `:4103`, `:4411`, `:4566`), `:1311-1340` (union label validation) |

**Triage:** Table 18 BITMASK (p.81) has a single construction rule with no failure case and no TryConstruct step: keep the value of every bit position both types name. That fits 7.2.2.4.1.2 (pp.50-51), which models a bitmask as a bounded set of Boolean flags of which only some need names, and 1.4 Beta 1 keeps the text while adding a bitmask-to-UINT rule that sums only the named flags. For ordinary data, masking is the bitmask counterpart of an appendable or mutable struct dropping members it does not know: every bit the reader keeps is fully interpretable. So Cyclone's drop under DISCARD and its zeroing of the whole value under USE_DEFAULT/TRIM (`dds_cdrstream.c:4856-4876`) lose data no reading calls for, Cyclone-to-Cyclone included, whenever a writer sets a newly added flag. The same-type "unnamed bit" case does not matter in practice, because Cyclone's writer already refuses such values (`dds_cdrstream_write.part.h:48ff`). The split: for key members and union discriminators, masking would merge distinct writer instances (F0 and F0|F2 both become F0) or select a different case, so Cyclone's strict handling in the matcher (`xt_writer_invalid_value_count`, label validation) follows the instance-identity principle, and the spec issue is that 1.3 (whose Table 19 key rules do not cover bitmasks) never says so. Action: in normalize/deserialize, store `val & named_bits` for non-key bitmask members and elements instead of applying TryConstruct (TRIM on a bitmask then becomes moot); keep the matcher's invalid-value rules for key members and discriminators, and recheck KEY-8, UNION-3 and UNION-5 against the new construction. OMG issue: state that masking does not apply to key members (for example a key rule requiring the writer's named bits to be a subset of the reader's) or to discriminators, and define "identified in both" for a UINT_n writer.

**XTypes 1.3:** A bitmask object is constructed by keeping, at the same index, the value of every bit that both types name ("Preserve bit values by index for all bits identified in both T1 and T2"). The row defines no failure case and does not involve TryConstruct. Writer bits that the reader does not name are simply not carried over. 7.2.2.4.1.2 also says that "The bitmask need not identify every bit it reserves".

**Cyclone:** The reader ops carry a mask of the flag positions the reader type names. Any received value with a bit outside that mask counts as a construction failure, and the member's TryConstruct is applied. With the default DISCARD the sample is dropped. With USE_DEFAULT, and also with TRIM, the entire value is set to 0, so the common bits are lost as well. This applies to bitmask members, union case members, collection elements and union discriminators. It also applies when writer and reader use the identical bitmask type and the writer sets a reserved but unnamed bit, although a Cyclone writer never produces such a value, because it already refuses it (`dds_cdrstream_write.part.h:48ff`). The matcher accepts these pairs, as 1.3 does: bitmask to bitmask with equal bit_bound, and UINT8/16/32/64 to a bitmask of matching bound. No QoS setting changes this.

The assignability code uses the same model. `xt_writer_invalid_value_count` counts writer values with bits outside the reader's named flags as invalid. That count drives the union default-discriminator rules (UNION-3, UNION-5) and the topic-key rules (KEY-2, KEY-3, KEY-8), and union validation rejects case labels that set unnamed bits. For key members and discriminators this strictness is what instance identity requires (see the triage); for ordinary members and elements it is not.

**Example:** reader `@bit_bound(8) bitmask Flags2 { F0, F1 }; struct R { Flags2 f; uint32 g; };`, writer `@bit_bound(8) bitmask Flags3 { F0, F1, F2 }; struct W { Flags3 f; uint32 g; };`. Sample `f = F0|F2` (5), `g = 7`. 1.3: delivered as `f = F0` (1), `g = 7`. Cyclone: dropped. With `@try_construct(USE_DEFAULT)` or `TRIM` on `f`, Cyclone delivers `f = 0`, `g = 7`. A writer declaring `uint8 f` gives the same results.

**Interoperability impact:** Adding a flag to a bitmask is the standard way to evolve one. Once a writer (Cyclone or another implementation) sets the new flag, an older Cyclone reader drops every such sample, although the match succeeded and a reader following Table 18 would deliver the sample with the new flag cleared. With a bitmask discriminator, the literal Table 18 rule would construct the masked value, which may select a different case; Cyclone applies the discriminator's TryConstruct instead, which avoids silently switching cases and is kept by the triage.

**Evidence:** Re-run for this report, `$XT13/synth/con-probe/types.xml` (copied from `$XT13/construct-tce/p1`): `xmltype -x 2 -c 11001 -E TC=<tc> -e <exp> types.xml P::BmW/P::BmR bm5.xml`. With TC=discard, expecting either f=1 or f=0 times out ("timed out waiting for a valid reader sample"). With TC=use_default and TC=trim the reader receives `{"f":0,"g":7}`: expecting f=1 fails and expecting f=0 passes. The uint8 writer `P::BmU` also times out. Verifier probes: `$XT13/verify-construct/f2/types.xml` (same results for `-x 1` and `-x 2`; the `-d` controls show the endpoints matched) and `$XT13/verify-enum/bm.xml` (bit_bound 16, writer bit 9 set: dropped with DISCARD, 0 with TRIM/USE_DEFAULT instead of 3). `bitmask_value_valid` and the TryConstruct branch exist at 627373950.

**Notes:** Storing `val & bits` instead of failing, for non-key members and elements, would follow Table 18. The key-path and union rules (`xt_writer_invalid_value_count` for bitmasks, and label validation rejecting unnamed bits) stay strict, but must be rechecked against the new construction. See KEY-8, UNION-3 and UNION-5.

#### CON-2. `@try_construct(USE_DEFAULT)` does not contain a failure nested inside the member or element: the whole sample is dropped
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | stricter than 7.2.2.7/Table 11 and the Table 17 and Table 19 construction rules (a nested failure is not contained by the containing member's or element's USE_DEFAULT: data loss) |
| Origin | pre-existing |
| Interop severity | medium |
| Verification | C#6: spec and reproduction verifiers confirmed. G5#0: reproduction verifier confirmed; spec verifier gave "partly": the USE_DEFAULT part is a clear deviation, but TRIM on struct/union types is unspecified in 1.3, so that part has been moved to CON-5. A spec verifier's extra item (Cm2, arrays and nested aggregates) is merged here and was re-probed for this report |
| Spec | 7.2.2.7 and Table 11 ([p.72](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-72), [p.73](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-73)); 7.2.4.4.6 Table 17 ARRAY and SEQUENCE construction ([p.79](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-79), [p.80](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-80)); 7.2.4.4.8 Table 19 UNION construction ([p.82](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-82), [p.83](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-83)) and STRUCTURE construction ([p.84](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-84)); 7.3.1.2.1.12 ([p.98](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-98), [p.99](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-99)) |
| Code | `src/core/cdr/src/dds_cdrstream.c`: `normalize_seq` `:5429-5466` (TryConstruct consulted only for `num > bound`), `normalize_arr` `:5471-5479`, `normalize_seq_arr_body` `:5287-5426` (element results returned unchanged; STU/UNI/SEQ/ARR elements `:5376-5414`), `normalize_union_case_value` `:5609-5623`, `stream_normalize_adr_impl` case `DDS_SOP_VAL_EXT` `:6072-6105`; `src/tools/idlc/libidlc/src/libidlc__descriptor.c:568-622` `set_try_construct` (`default: return`); `src/core/ddsi/src/ddsi_typebuilder.c` `typebuilder_add_type` STRUCTURE/UNION (member tc not used) |

**Triage:** Construction is recursive under 7.2.2.7 and Table 11 (p.72): USE_DEFAULT contains a failure at the member or element it is applied to, whatever caused it below, and Table 17 ARRAY/SEQUENCE (pp.79-80), Table 19 UNION (p.82) and STRUCTURE (p.84) and 7.3.1.2.1.12 (pp.98-99) apply this at every level with no exception by member type. Cyclone consults TryConstruct only at the leaf where the failure is detected, and idlc (`set_try_construct`, `default: return`) and the typebuilder do not even emit the flag for struct/union-typed members, cases or elements, while the TypeObject advertises USE_DEFAULT. That is a defined feature left unimplemented, and Cyclone's runtime contradicts what its own TypeObject publishes; under any reading it causes data loss the spec does not call for. Severity is medium: under the default DISCARD the behaviour matches 1.3, so only applications that explicitly asked for containment are affected, but for them normal evolution (a peer lengthening a string bound inside a nested struct) makes samples silently disappear from matched endpoints. Action: carry the TryConstruct flag on EXT/STU/UNI (and collection-of-aggregate: ARR, unbounded SEQ) ops in idlc and the typebuilder, and in normalize and deserialize map a nested DISCARD result through the TryConstruct of the containing member, case or element (USE_DEFAULT gives the Table 9 default and construction continues).

**XTypes 1.3:** Construction is recursive. If a nested element or member cannot be constructed, the TryConstruct of that element or member decides the outcome. With USE_DEFAULT it is set to its Table 9 default and the enclosing object is still constructed (Table 11). Table 19 STRUCTURE says that for a member that cannot be constructed the behaviour is "determined by the TryConstruct setting of the member". Table 19 UNION lets construction succeed if the selected member has DEFAULT. Table 17 does the same for array and sequence elements. Under DISCARD the failure propagates one level up, to the enclosing element or member, where that level's TryConstruct applies. None of this is limited to particular member types.

**Cyclone:** cdrstream applies TryConstruct only where a failure is detected: a bounded string or wstring that is too long, a bounded sequence that is too long, an invalid enum value, or a bitmask value with unnamed bits (CON-1). A DISCARD result from anywhere below that point goes straight to the top level, and the sample is dropped. The TryConstruct of the containing member, union case or collection element is never consulted. This covers:
- a sequence or array member with USE_DEFAULT whose element fails under the element's own DISCARD (for example a string that is too long);
- a struct- or union-typed member with USE_DEFAULT, when something inside it fails;
- a union case of struct or union type with USE_DEFAULT;
- a sequence element of struct or union type with element USE_DEFAULT, and an array of structs whose member has USE_DEFAULT.

For struct- and union-typed members and elements the flag is not even present in the ops: idlc and the typebuilder drop it. The TypeObject still advertises USE_DEFAULT, and the matcher accepts the pair, as 1.3 does. Leaf cases work correctly: a bounded string, a bounded sequence (over its bound), an enum and a bitmask member or case, and string or enum elements with element USE_DEFAULT or TRIM.

**Example:** reader `struct InR { string<4> s; uint32 x; }; struct OutR { @try_construct(USE_DEFAULT) InR in; uint32 g; };`, writer `struct InW { string<8> s; uint32 x; }; struct OutW { InW in; uint32 g; };` (string bounds ignored by default). Sample `{in: {s: "abcdefg", x: 5}, g: 7}`. 1.3: delivered as `{in: {s: "", x: 0}, g: 7}`. Cyclone: matched, sample dropped. Likewise, reader `@try_construct(USE_DEFAULT) sequence<string<3>,4> v` (element DISCARD) and writer `sequence<string<8>,4> v` with `v = ["ab", "abcdef"]`: 1.3 gives `v = []`, Cyclone drops the sample.

**Interoperability impact:** An application that explicitly asked for a nested failure to be defaulted loses whole samples from a writer of an evolved type (Cyclone or another implementation), for example a writer that lengthened a string bound inside a nested struct. A reader that follows Table 11 with the same type delivers them. Nothing is reported, because the endpoints match normally.

**Evidence:** Re-run for this report in `$XT13/synth/con-probe`:
- `nest.xml` `N::SsW/N::SsR` (`-E MP=use_default`, input `ss_in.xml`, expected `ss_def.xml`): timed out; the `-d ss_in.xml -e ss_ok.xml` control passes, so the pair matched and the sample was dropped.
- `nest.xml` `N::AsW/N::AsR` (array `InR a[2]`, member USE_DEFAULT): timed out; the control passes.
- `p2/types.xml` (copied from `$XT13/construct-tce/p2`): `P::OutW/P::OutR` with TC=use_default against `out_def.xml` timed out, and the control passes. The union case of struct type `P::UOW/P::UOR` (`u1.xml` against `u1def.xml`) and the sequence of structs with element USE_DEFAULT `P::SqW/P::SqR` (`sq.xml` against `sq_def.xml`) also timed out.

Verifier probes: `$XT13/collections/et.xml`, `$XT13/verify-collections-repro/f7/t.xml` (also `-x 1`, and final and mutable outer structs), and `$XT13/verify-construct/f1/types.xml`. Its `-CC` dump shows `memberflags={USE_DEFAULT}` on the reader member, with no TC flag in the ops.

**Notes:** A fix needs a TryConstruct flag on EXT/STU/UNI ops, and both normalize and deserialize must map a nested DISCARD through the containing member's or element's mode. TRIM on struct/union-typed members is discussed in CON-5.

#### CON-3. idlc copies a member's `@try_construct` into the array element flags, but not into sequence element flags; 1.3 gives no explicit IDL syntax for element-level `@try_construct` on arrays
| | |
|---|---|
| Triage | Cyclone defect; spec text should also be fixed |
| Kind | goes beyond 7.3.1.2.1.12 and Table 21: a member annotation on an array declarator also sets the array's element_flags, which no passage specifies (1.3 gives no array-element syntax; the @external precedent in 7.3.1.2.1.4 puts element annotations before the dimensions) |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed G2#6 as an ambiguity. Verifier extra items G5m2 (same mapping, its construction effect) and G2m8 (Table 21 lists no collection elements) are merged here. The finding's statement that Cyclone's assignability ignores element flags has been corrected: they matter in the equivalence step (probe below) |
| Spec | 7.2.2.7 ([p.72](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-72)); 7.3.1.2.1.12 ([p.98](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-98), [p.99](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-99)) and Example 4 ([p.101](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-101)); Table 21 ([p.104](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-104)); 7.3.1.2.1.4 @external on array elements ([p.95](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-95)) |
| Code | `src/tools/idlc/libidl/src/descriptor_type_meta.c:557-595` `get_sequence_element_flags`, `get_array_element_flags` (used at `:291`, `:299`, `:1140`); `src/tools/idlc/libidl/src/annotation.c:1066-1130` `annotate_try_construct` |

**Triage:** The TypeObject keeps member_flags and an array's element_flags as independent properties, and 7.2.2.7 (p.72) and 7.3.1.2.1.12 (pp.98-99) treat member and collection-element TryConstruct as distinct targets. The only element-level syntax shown is inside `sequence<>` (Example 4), and the @external rule (7.3.1.2.1.4, p.95) places an element annotation between the declarator and the dimensions; 1.3 gives no explicit array-element syntax and Table 21 (p.104) lists `@try_construct` for members only, which is the spec issue. Under every coherent reading an annotation in front of the member sets only member_flags; Cyclone's copying of it into array element_flags (`get_array_element_flags`) has no textual support, differs from idlc's own sequence mapping, and differs from Cyclone's dynamic-type API, which always publishes array element DISCARD, so the same type gets different TypeObjects and hashes depending on which Cyclone front end built it. It also makes "member USE_DEFAULT, element DISCARD" (default the whole array) impossible to express. The interop cost is limited to arrays annotated with `@try_construct`: TypeIdentifiers differ from those of a compiler that applies the annotation to the member only (an assumption about other compilers), which affects DISALLOW_TYPE_COERCION and strong assignability of such arrays nested in collections. Action: a member annotation sets only the member flags; array element flags come from an element-level form following @external (`T a @try_construct(X) [N]`) or else stay DISCARD; add array element TryConstruct to the dynamic-type API; fix together with CON-4. OMG issue: give the array-element syntax and add collection elements to Table 21.

**XTypes 1.3:** 7.3.1.2.1.12 says the annotation sets the TryConstruct of a collection element and/or an aggregated member, and lists array elements among its targets. Without the annotation the behaviour is DISCARD. The only element-level syntax given is inside `sequence<>` (Example 4: `sequence<@try_construct(TRIM) String5, 10>`). Array dimensions are part of the declarator, and 1.3 gives no `@try_construct`-specific syntax for an array element. The closest precedent is 7.3.1.2.1.4 (@external), which marks array elements external by placing the annotation between the declarator name and the dimensions (`Foo array_of_foo @external [42];`). Table 21 lists `@try_construct` only for struct members and union members, not for collection elements. Three readings of the IDL can be proposed. (i) A member annotation applies only to the member, and an array element stays DISCARD. (ii) The member annotation also stands for the array element. (iii) By analogy with @external, an element-level annotation is written before the dimensions (`T a @try_construct(X) [N]`), and a member annotation in front applies only to the member, as in (i). Only (i) and (iii) are coherent with the TypeObject, which keeps member and element flags independent; (ii) ties them together, and the @external precedent argues for (iii) and against (ii).

**Cyclone:** idlc follows reading (ii) for arrays only. `@try_construct(X) T a[N]` gives member flags X and PlainArray/ArrayType `element_flags` X (minimal and complete). Through a typedef'd array the alias element is DISCARD. Cyclone's dynamic-type API always publishes array element DISCARD (CON-4), so the same struct built through it gets different element flags than through idlc. For sequences the member annotation stays on the member, and the element is DISCARD unless `sequence<@try_construct(X) T, N>` is used. idlc accepts that form, which Table 21 does not list. Element flags are part of the plain-collection TypeIdentifier and of the type hash. The structural assignability rule ignores them, but the minimal-equivalence step of strong assignability compares them, and so does DISALLOW_TYPE_COERCION (TCE-1).

**Example:** `struct S { @try_construct(USE_DEFAULT) string<8> names[4]; };`. Cyclone: array element_flags USE_DEFAULT, so one name that is too long is defaulted on its own. Reading (i): element DISCARD and member USE_DEFAULT, so the whole array is defaulted (CON-4).

**Interoperability impact:** For the same IDL, Cyclone and a compiler using reading (i) or (iii) publish different TypeIdentifiers (which reading other compilers use is an assumption, not verified). The types are never "identical". Under DISALLOW_TYPE_COERCION the pair is rejected. Where such an array of a non-delimited element type (for example a final struct) occurs inside another collection, strong assignability fails and the pair is rejected. The constructed values also differ, as in the example.

**Evidence:** idlc dumps by the verifiers. `$XT13/idlmap/flags.idl`: `arr` member 0x002 with element 0x2; `tarr` (typedef) element 0x1; `seq_m` element 0x1; `seq_e` element 0x3. `$XT13/v-idlmap/tc.idl`: the same, plus minimal objects carry the same element flags. New C probe `$XT13/synth/con-probe/arrflags.c` (calls `ddsi_xt_is_assignable_from`, ALLOW_TYPE_COERCION): `sequence<FS[2]>` with array element flags USE_DEFAULT versus DISCARD is REJECTed in both directions; the equal-flags control and a direct `FS[2]` member with differing flags are ACCEPTed.

**Notes:** Related: AGG-13 (element flags 00 in the equivalence step), UNION-10 (the Table 21 discriminator omission).

#### CON-4. Types built by the typebuilder ignore array `element_flags` and apply the member's TryConstruct to each element
| | |
|---|---|
| Triage | Cyclone defect |
| Kind | different construction from Table 17 ARRAY and Table 11 (the array element is governed by the member's TryConstruct instead of the TypeObject's element_flags) |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (G5#3); merged with a reproduction verifier's extra item (Cm3). Re-run for this report. Cm3's claim that "member DISCARD, element USE_DEFAULT" drops the sample follows from the code but was not actually probed, because xmltype cannot set array element flags (it printed `elementflags={DISCARD}` regardless) |
| Spec | 7.2.4.4.6 Table 17 ARRAY construction ([p.79](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-79)); 7.2.2.7 Table 11 ([p.72](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-72)); Table 19 STRUCTURE construction ([p.84](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-84)) |
| Code | `src/core/ddsi/src/ddsi_typebuilder.c:924-951` (TK_ARRAY: array tc DISCARD, element built with the member's `tc`; contrast TK_SEQUENCE `:916`, `get_tc (element_flags)`); `src/core/ddsi/src/ddsi_dynamic_type.c:571` (array element_flags fixed to DISCARD; `ddsi_dynamic_type_set_try_construct` `:1316-1321` handles only sequences) |

**Triage:** Table 17 ARRAY (p.79) with Table 11 (p.72) is unambiguous: element_flags govern an element that fails, and only under element DISCARD does the failure propagate to the member, whose TryConstruct then applies to the whole array. The typebuilder's TK_ARRAY branch gives the array DISCARD and builds each element with the member's tc without ever reading element_flags, inconsistent with its own TK_SEQUENCE branch (`get_tc (element_flags)`), and the dynamic-type API fixes array element_flags at DISCARD with no setter. So a Cyclone reader built from a dynamic type, from XML or from a discovered TypeObject does not do what the TypeObject it accepted says, under every reading. Matching is unaffected and the data difference arises only when TryConstruct is used on arrays, so the interop impact is small. Action: pass `get_tc` of the array element_flags to the element and the member's tc to the array itself (for multi-dimensional flattening, take the innermost element flags); allow `ddsi_dynamic_type_set_try_construct` on arrays; containment at the member level depends on the CON-2 fix.

**XTypes 1.3:** An element that cannot be constructed is handled by the element's TryConstruct (`element_flags`). With DISCARD the array cannot be constructed, and the member's TryConstruct then applies to the array as a whole. With member USE_DEFAULT the whole array takes its default, every element defaulted.

**Cyclone:** For types built by the typebuilder (the dynamic-type API, the XML front end used by xmltype, and `dds_create_topic_descriptor` from a TypeInformation), array elements are built with the member's TryConstruct, and `element_flags` is never read. The dynamic-type API always publishes element DISCARD and has no way to change it. So a dynamic-type reader whose TypeObject says "member USE_DEFAULT, element DISCARD" defaults only the failing element, and a member TRIM trims each string element. A TypeObject with element USE_DEFAULT and member DISCARD is built as DISCARD. idlc-generated types are not affected in the same way, because idlc writes the member flag into `element_flags` (CON-3), so their behaviour matches what they publish. The match decision is not affected.

**Example:** reader (dynamic type) `struct R { @try_construct(USE_DEFAULT) string<4> a[2]; @try_construct(USE_DEFAULT) E2 e[2]; }` with element flags DISCARD, writer `struct W { string<8> a[2]; E3 e[2]; }`. Sample `a = ["abcdefg", "ab"]`, `e = [C, B]`. 1.3: `a = ["", ""]`, `e = [A, A]`. Cyclone: `a = ["", "ab"]`, `e = [A, B]`.

**Interoperability impact:** A Cyclone reader built from a dynamic type, an XML definition or a discovered TypeObject delivers partly defaulted arrays, while a reader that follows Table 17 with the same TypeObject delivers all-default arrays (or keeps elements that Cyclone defaults).

**Evidence:** Re-run for this report: `$XT13/synth/con-probe/p2/types.xml` `P::ArW/P::ArR`, input `ar.xml`. TC=use_default equals `ar_eldef.xml` (`a = ["", "ab"]`, `e = [0, 1]`, rc=0). TC=trim equals `ar_eltrim.xml` (`a = ["abcd", "ab"]`, `e = [0, 1]`, rc=0). Verifier probes: `$XT13/verify-construct/f4/types.xml` (the type dump shows `memberflags={USE_DEFAULT}` with `elementflags={DISCARD}`), and `$XT13/verify-collections-repro/f7/a.xml` (`string<3>[2]` reader, input `["ab", "abcdef"]`: `["ab", ""]` with member USE_DEFAULT, `["ab", "abc"]` with member TRIM).

**Notes:** Passing `get_tc (array.c.element_flags)` for the element, and the member's tc for the array itself, would match Table 17. Containment at the member level then depends on CON-2.

#### CON-5. TRIM on member types other than string, sequence and map. Cyclone accepts it outside idlc and treats it as containment (as USE_DEFAULT) where nothing can be trimmed; its other per-type results come from CON-1, CON-2 and CON-4
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | more permissive than the letter of the Table 11 TRIM row (which leaves TRIM on other types unspecified and allows treating it as an error) outside idlc, where Cyclone accepts it; idlc takes the error option. At run time Cyclone follows the Table 11 opening and Tables 17/19 ("USE_DEFAULT or TRIM" contains the failure): enum = USE_DEFAULT. The bitmask (0), array (per element) and struct/union (DISCARD) results are the CON-1, CON-4 and CON-2 defects |
| Origin | pre-existing |
| Interop severity | low |
| Verification | spec and reproduction verifiers confirmed (G5#4). Corrected: idlc does not accept TRIM on these types (it rejects it unless the type is a bounded string, wstring or sequence); only the dynamic-type API, the XML front end and received TypeObjects accept it. The TRIM half of G5#0 (union case of struct type) is merged here, as the spec verifier advised |
| Spec | 7.2.2.7 Table 11, TRIM row ([p.73](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-73)); Table 19 UNION construction column ([p.82](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-82)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:1575-1625` `xt_valid_member_flags`; `src/core/cdr/src/dds_cdrstream.c:4788-4812` `read_normalize_enum_tryconstruct`, `:4856-4876` `read_normalize_bitmask_tryconstruct`; `src/tools/idlc/libidl/src/annotation.c:1117-1124`; `src/tools/idlc/libidlc/src/libidlc__descriptor.c:568-622`; `src/core/ddsi/src/ddsi_typebuilder.c:881-884` (final enum) |

**Triage:** Table 11's TRIM row (p.73) opens by defining TRIM as a mode in which the failure is contained, then restricts the trimming mechanics to string, wstring, sequence and map and leaves other types unspecified, possibly an error; Table 19 UNION (p.82) and Table 17 for array, sequence and map elements (pp.79-80) treat "USE_DEFAULT or TRIM" as containment for any type. The gap is in the spec, and the reading that fits it as a whole is that TRIM always contains the failure, so for a failure that is not about length the only possible result is the Table 9 default. That is what Cyclone does (`read_normalize_enum_tryconstruct` handles TC_TRIM and TC_USE_DEFAULT in one branch); idlc rejecting TRIM on non-bounded types uses the error option 1.3 allows, and accepting it in received or dynamic TypeObjects is the liberal choice that preserves interop, a front-end restriction rather than a different meaning. The places where Cyclone's result differs have their own entries (struct/union members and cases fall back to DISCARD because no TC flag reaches the ops for any mode, CON-2; a bitmask becomes 0 because of the spurious unnamed-bit failure, CON-1; a member TRIM on an array is applied to each element instead of through the element flags, CON-4) and are not counted here. Rejecting TRIM in received TypeObjects would only refuse peers for no gain, since a member's TryConstruct governs only reader-side construction and does not enter matching (except for the discriminator, UNION-4). Action: no Cyclone change beyond CON-1, CON-2 and CON-4; after CON-2, make sure the new STU/UNI/EXT TC flag maps TRIM to the USE_DEFAULT path as the enum code does. Optional OMG issue: define TRIM on a failure that is not about length (or on a type with no length) as USE_DEFAULT, and correct Table 19's "DEFAULT" to "USE_DEFAULT".

**XTypes 1.3:** The Table 11 TRIM row first describes TRIM as containing the failure, then says the trimming applies only to string, wide string, sequence and map. For other types the behaviour is "unspecified and may be treated as an error". Table 19 UNION, however, lets construction succeed when the selected member has "DEFAULT or TRIM", whatever its type, and Table 17 treats "USE_DEFAULT or TRIM" alike for collection elements.

**Cyclone:** Type validation checks only that the TryConstruct bits are not 00, so TRIM on any member or element type passes. The dynamic-type API and the XML front end accept it. idlc rejects `@try_construct(TRIM)` unless the type is a bounded string, wstring or sequence (arrays of those included). At run time:
- enum: treated as USE_DEFAULT (the default literal is substituted), which is the containment reading;
- bitmask: the whole value becomes 0, a consequence of the CON-1 defect (with masking there is no failure to trim);
- array: applied to each element, a consequence of the CON-4 defect;
- struct- or union-typed member, or union case: the flag is not in the ops for any mode, so it behaves as DISCARD and the sample is dropped, including the union case that Table 19 UNION would let construct; this is the CON-2 defect, not a TRIM choice.

A final enum gets REJECT whatever the annotation. Member TryConstruct does not affect matching, except for the union discriminator (UNION-4).

**Example:** reader (XML or dynamic type) `struct R { @try_construct(TRIM) E2 e; uint32 g; }` with `@appendable enum E2 { A, B }`, writer `struct W { E3 e; uint32 g; }` with `E3 { A, B, C }`. Value C: Cyclone delivers A, which is what the containment reading of TRIM gives. The letter of the Table 11 TRIM row leaves it unspecified, so an implementation following that sentence literally may reject the type or drop the sample.

**Interoperability impact:** Small. For a discovered TypeObject with TRIM on such a member, Cyclone and an implementation that takes the TRIM row's "error" option may differ in whether the type is accepted at all, and in what a matched reader delivers. Such TypeObjects do not come from IDL compiled by idlc, which rejects the annotation there; whether other compilers emit them is not known.

**Evidence:** Re-run for this report: `$XT13/verify-construct/f5/types.xml` `V::W/V::R` (TRIM on an enum member): writer value 2 delivered as 0 (rc=0 against `def.xml`). idlc: `$XT13/synth/con-probe/trim.idl` (TRIM on an enum member) is rejected ("can not be applied to types which cannot have bounds"), and `trim2.idl` (TRIM on `string<4> a[2]`) is accepted. TRIM on a struct member (`p2` `P::OutW/P::OutR`, TC=trim) drops the sample (CON-2 evidence). TRIM on a bitmask gives 0 (CON-1 evidence).

**Notes:** The union-discriminator variant is UNION-4.

#### CON-6. Table 17 says a map key that cannot be constructed fails the whole map, while 7.2.2.7 and 7.3.1.2.1.12 allow TryConstruct on map keys. Cyclone has no map construction at all
| | |
|---|---|
| Triage | Spec defect, Cyclone coherent |
| Kind | no behavioural difference: validation accepts key TryConstruct, as 7.2.2.7 and 7.3.1.2.1.12 allow; no Cyclone endpoint constructs maps, so neither the Table 17 rule nor key TryConstruct is ever applied; the matcher ignores key and value TryConstruct, which do not enter assignability |
| Origin | pre-existing |
| Interop severity | none |
| Verification | spec and reproduction verifiers confirmed (G5#6). On the sub-claim that the map bound is never compared: a map-bound check exists in the struct key-member rule (`src/core/ddsi/src/ddsi_typewrap.c:4757`), but it is unreachable, because validation rejects any map reachable from a key member (`:1961-1965`, see KEY-15), so in effect the bound is never compared. Map bounds are covered by AGG-10 and map key members by KEY-15, so both are left out here |
| Spec | 7.2.4.4.6 Table 17 MAP_TYPE ([p.80](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-80)); 7.2.2.7 ([p.72](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-72)); 7.3.1.2.1.12 ([p.99](../xtypes-spec-review/DDS-XTypes-1.3.md#pdf-page-99)) |
| Code | `src/core/ddsi/src/ddsi_typewrap.c:4956-4967` (TK_MAP in `xt_is_assignable_from_impl_body`); `src/core/ddsi/src/ddsi_typebuilder.c:698`, `:980`; `src/core/ddsc/src/dds_dynamic_type.c:237` |

**Triage:** Table 17 MAP_TYPE (p.80, kept verbatim in 1.4 Beta 1) says a key that cannot be constructed fails the whole map and only value elements follow TryConstruct. That is the reading consistent with the model: map keys identify entries just as topic keys identify instances, and trimming or defaulting keys would merge distinct writer entries into duplicate reader keys, which 1.3 has no rule to resolve. The general lists in 7.2.2.7 (p.72) and 7.3.1.2.1.12 (p.99) that allow TryConstruct on map keys are therefore the defective passages, and key TryConstruct can only coherently mean DISCARD. Cyclone has no map construction at all and its matcher correctly keeps TryConstruct flags out of the assignability decision, so no Cyclone behaviour diverges; accepting USE_DEFAULT/TRIM in key_flags during validation has no effect. That Cyclone cannot construct maps at all is a missing feature that this report does not count as a separate entry; the related matching issues are map bounds (AGG-10, a Cyclone defect) and map key members (KEY-15, an open question). Action: no Cyclone change now; if map construction is ever implemented, treat key TryConstruct as DISCARD (a key failure fails the map). Optional OMG issue: remove map keys from the TryConstruct targets in 7.2.2.7 and 7.3.1.2.1.12, or state that key construction failure always fails the map.

**XTypes 1.3:** Table 17 says that if a key of O2 cannot construct T1's key type, the whole map cannot be constructed. Only value elements follow TryConstruct. 7.2.2.7 and 7.3.1.2.1.12 explicitly allow TryConstruct on the map key as well. If key TryConstruct is honoured, trimming or defaulting keys can produce duplicate keys, and 1.3 does not say how to resolve them.

**Cyclone:** Validation accepts USE_DEFAULT and TRIM in `key_flags`. The matcher requires strong assignability of the key and value types and does not look at their TryConstruct flags. No Cyclone endpoint can hold a map: the typebuilder and the dynamic-type API return UNSUPPORTED for maps, and idlc's C back end has no map type. The map rules are reachable only through custom sertypes that supply type information containing maps.

**Example:** reader `map<@try_construct(TRIM) string<4>, long>`, writer `map<string<8>, long>`, entries `{"abcdeX": 1, "abcdeY": 2}`. Table 17 (the coherent reading): the map fails (the member's TryConstruct then applies). Literal 7.2.2.7 reading: both keys trim to `"abcd"`, a duplicate. Cyclone: matched; construction not implemented.

**Interoperability impact:** None for the C API. For custom-sertype bindings with maps, Cyclone itself does no map construction, so whatever happens is up to the binding.

**Evidence:** Code reading. C probe by the reproduction verifier, `$XT13/verify-construct/f7/probe.c`: a reader `map<string<4>,int32>` with key flags TRIM passes `ddsi_xt_validate`, and the key and value flags do not change the assignability result.

## 7. Deliberate changes on this branch

The six commits after 627373950 were made deliberately. This section lists, per commit, the entries in which a branch commit is the origin or changes the outcome, with their triage, and the places where a commit message or code comment describes the behaviour inaccurately. Everything not listed here is pre-existing.

In short: c7c804486, 2a561a9d0 and edc118d97, and the reader-label filter of 0cdf6ac69, implement the model (instance identity, interpretable data, evolution through try_construct) where 1.3 is incomplete or contradicts itself; the entries they produce are spec defects with Cyclone coherent, and the OMG issues are listed in section 2.7. edc118d97 leaves that treatment incomplete outside the topic key (KEY-5, KEY-7, KEY-11, KEY-12, KEY-13). c876fc512 is right but covers only XCDR2 (UNION-11). 96f943ad1 goes beyond the model by tying final-union labels to member IDs (UNION-2), and as a side effect tightens the prevent_type_widening union rule (PTW-3).

**96f943ad1 (final unions: identical labels).**
- UNION-2 (Cyclone defect): compares the exact label sequence and the IS_DEFAULT flag per member. The member-count check and the pairing by member ID are older. Requiring a default on both sides or on neither is a reasonable part of "identical label set"; tying labels and the default to the member with the same ID is not, because final encoding carries no member IDs. **Discrepancy:** the commit message states the 1.3 rule correctly ("the same label set"), but the code enforces a stricter member-ID-to-labels bijection.
- PTW-3 (Cyclone defect): the same line (`ddsi_typewrap.c:4305`) also implements the union rule for prevent_type_widening, so this commit tightened PTW-3 as a side effect. The message does not mention prevent_type_widening.
- REP-3 (spec defect, Cyclone coherent): Cyclone's numbering of cases from 1 is the coherent reading, but because final unions are paired by member ID, final unions from a peer that numbers cases from 0 (including Cyclone 11.0.x and older) never match, even with ignore_member_names. Fixing UNION-2 removes this consequence.
- UNION-6 (Cyclone defect): the label-sequence comparison makes explicit labels on the default member count.

**2a561a9d0 (enums: equal serialized widths).**
- ENUM-4 (spec defect, Cyclone coherent): enums of different bit_bound holder classes are not assignable, also as union discriminators and keys. This implements the principle that data a reader cannot interpret cannot be assignable: Table 32 serializes enums with a width chosen by bit_bound, and the 1.3 enum row of Table 18 omits the condition. The commit message and code comment correctly say that 1.3 has no such rule; they should also cite 1.4 Beta 1 Table 18, which adds the same width-group rule.

**c7c804486 (topic key: faithful key mapping at any depth).**
- This commit implements the global-data-space requirement that each writer instance maps to exactly one reader instance and distinct writer instances stay distinct, which the Table 19 note on p.85 promises but the key bullets do not fully deliver. KEY-1, KEY-2, KEY-3, KEY-4, KEY-8, KEY-9 (topic-key part) and KEY-10 are therefore triaged as spec defects where Cyclone is coherent: no Cyclone change, with OMG issues on the unqualified bound flags, key rules stated only for direct members, missing key-designation and key-discriminator rules, integer-to-bitmask keys, and the self-contradictory KeyHolder construction for key-discriminator unions.
- KEY-1: extends the always-enforced key bounds from direct key members to every depth of the topic key, which is coherent. The flag-independent key bounds that the non-topic branch still applies are part of the KEY-7 defect.
- KEY-11 (Cyclone defect): the pre-existing KeyHolder behaviour outside the topic key is retained, so the same union key is judged more strictly where it identifies nothing (a sequence element) than where it does (the topic type). The commit calls the literal outcome "over-rejecting" and removed it in the topic key only.
- TCE-6 (spec defect, Cyclone coherent): since this commit, keyed-against-keyless typed pairs are also rejected by assignability (KEY-4), so the entity-kind pre-check mostly changes the reported status; that reporting part is fixed under TCE-3.
- RES-14 (spec defect, Cyclone coherent): the KEY view added here fits the recursion memo correctly; the commit adds nothing to that entry.
- **Inaccuracies:** the message says the XTypes key rules "only cover the direct key members of a struct". The Table 19 bound and literal bullets do cover only direct members, but through KeyHolder 1.3 applies the key rules to nested struct and union key members; collection elements and non-aggregated union arms are what Table 19 leaves out (KEY-2 Notes). The message also says structs outside the topic key "keep the XTypes rules as written"; that is not so, because of the key-count check (KEY-5) and, since edc118d97, the skipped enumerated-key rule (KEY-6) (KEY-5 Notes; verifier note Sm5). The triage target there is neither: it is the KeyErased view everywhere outside the topic key (KEY-7). The code comment at `src/core/ddsi/src/ddsi_typewrap.c:4737-4739` has the same inaccuracy: it says a struct outside the topic key keeps the rules of Table 19 except for the enum literal rule, but the key-count check (KEY-5, `:4656`) is not a Table 19 rule. The code comment at `ddsi_typewrap.c:4626-4629` omits members of appendable and final structs from the positions outside the KeyErased view (KEY-7 Notes).

**c876fc512 (appendable union: default an omitted case).**
- UNION-11 (Cyclone defect): the defaulting is implemented for XCDR2 only; under XCDR1 the endpoints match and the samples are dropped, also when an enclosing parameter header shows that only the discriminator was sent. The commit message describes only the XCDR2 encoding, so the scope is stated accurately, and its claim that Table 19 requires defaulting is correct.
- UNION-5 (Cyclone defect): since this commit the runtime can construct the appendable pairs that UNION-5 still rejects, so matcher and runtime disagree.

**0cdf6ac69 (check every writer label that selects a union default).**
- UNION-7 (spec defect, Cyclone coherent): reader labels that are not valid values of the writer's discriminator are skipped in the rule about T1 labels that select the T2 default. Such a label never receives writer data, so there is nothing to check. **Inaccuracy (omission):** this filter is deliberate code but the commit message does not mention it; a code comment should explain it.
- UNION-3 (Cyclone defect, pre-existing) is the mirror case: writer labels that a DISCARD reader discriminator cannot represent are still checked against the reader's default member. The fix mirrors this commit's filter.
- UNION-6: explicit labels on the writer's default member are now checked in the per-label loop; this gives the same result under either reading of 7.5.2.7.2.
- PTW-3: explicit labels of the writer's default member are now also checked under prevent_type_widening, tightening PTW-3 as a side effect; the message does not mention prevent_type_widening.
- The removal of the reader-default-member exemption has no observable effect (appendix, unions, Um2).

**edc118d97 (key members outside the topic key as ordinary data).**
- KEY-6 (spec defect, Cyclone coherent): the enumerated key-literal rule is not applied outside the topic key, where keys identify no instance, so an unknown writer literal falls to try_construct as intended for ordinary data. 1.3 applies KeyErased only in the general member bullet; that omission is the spec defect. The commit message is accurate. The commit also removes an older bug in which bitmask key members were read through the enum representation.
- KEY-9 (outside-key part): no bitmask key check outside the topic key, consistent with KEY-6.
- The treatment is incomplete (Cyclone defects): outside the topic key, flag-independent string and sequence key bounds, KeyHolder and the key-count check still apply (KEY-7, KEY-11, KEY-5), and KeyErased does not erase inherited key flags (KEY-12).
- KEY-13 (Cyclone defect): the commit fixed KeyHolder for keyless derived structs with a keyed base, but not for those whose whole base chain is keyless. Removing KeyHolder outside the topic key under KEY-7 makes this moot.

Pre-existing code comments that are stale or misleading, noted in passing: the comment on the T2 loop of `xt_is_assignable_from_struct` (`ddsi_typewrap.c:4834`) claims a "same set of member IDs" check under prevent_type_widening that the code does not perform (PTW-1 Notes); the comment calling the key-count test a pre-processing step for the presence rule (KEY-5 Notes).

## Appendix. Items dropped as non-deviations, and merge bookkeeping

Findings or verifier notes that were refuted, judged not to be deviations, or merged into another entry, per section. These items were settled before the triage of section 1, so "deviation" and "ambiguity" here are the classification used at that stage. The six duplicates removed while assembling this report (AGG-4, AGG-9, TCE-4, VAL-4, VAL-5, VAL-9) are listed in section 1 and kept as pointer entries.

### A.3.1 Type consistency enforcement: policy semantics and matching integration

- Q#7 (TypeInformation with TK_NONE in `complete`, wrong-kind or zero-size dependent ids, or a dependent list longer than its count, causes the SEDP sample to be dropped): such TypeInformation violates the "shall contain" requirements of 7.6.3.2.1, and 1.3 prescribes nothing for invalid input, so this is a robustness choice and not a deviation (spec verifier "partly"; reproduced). The one conforming case it covers, count -1 with a non-empty list, is reported as TCE-5.
- Q#10, bitmask part ("bitmask flag names are still checked"): false; xt_is_assignable_from_bitmask compares only bit_bound, as Table 18 requires (spec verifier).
- Q#10, enum part: merged into TCE-9; struct/union part merged into TCE-7.
- F#8: same deviation as Q#4, merged into TCE-1.
- Fm6 (DISALLOW could mean assignability with forced flags): merged into TCE-1 as reading (d).
- G1m4 (every minimal-hash divergence becomes a DISALLOW rejection): merged into TCE-1 and TCE-4 (TCE-4 is now part of REP-5); the individual divergences are in Part II.
- Fm2, Fm5, Cm5, Em1, Em6, G2m4, G5m1 (inverted ignore_member_names wording): merged into TCE-7 (Cm5's strong-assignability remark is TCE-8).
- Qm1 (DISALLOW with a complete-only type pair compares a NULL minimal id and rejects): not reachable; remote TypeInformation must contain both identifiers to be accepted (ddsi_typeinfo_valid) and local types always have both.
- Qm2 (data-representation check precedes the type check): merged into TCE-3, with the reported policy id corrected from 23 to 25.
- Qm3 (builds without DDS_HAS_TYPELIB report nothing): merged into TCE-3 as point (e).
- Qm4 (entity-kind pre-check rejects identical types on mismatched entity kinds): merged into TCE-6.

### A.3.2 prevent_type_widening: direction, unions and runtime effects

- G5#2's statement that "any non-default TCE kind" behaves the same way: corrected in PTW-3. DISALLOW_TYPE_COERCION forces the flag TRUE (`ddsi_plist.c:517-525`), but matching then compares minimal TypeIdentifiers (`ddsi_qosmatch.c:253-256`) and never reaches the union rule.
- G5#5's claim that absent optionals are delivered as defaults under prevent_type_widening: refuted by the reproduction verifier and by re-probe. The correct runtime behaviour is in PTW-2(b).
- Sm1, Sm3 (stale T2-loop comment): merged into PTW-1 Notes. Fm1, G5m0, G5m5: merged into PTW-1. G5m4: merged into PTW-2.
- REQUIRE_FULL_CONSUMPTION being enabled under prevent_type_widening: no observable deviation in the probes (writer-wider appendable and mutable data is still delivered in XCDR1 and XCDR2). Mentioned in PTW-1 and PTW-2 Notes only.

### A.3.3 Structures and general rules

- Sm2 (verifier noticed: strong assignability of non-delimited final member types compares Minimal TypeIdentifiers, so any difference in T1/T2/X/M member flags breaks assignability): conforms to 1.3, which defines MINIMAL equivalence over those flags. It is an interoperability hazard when peers emit flags differently; see REP-6 (must_understand on keys), REP-9 (MemberFlagMinimalMask) and TCE-8 (strong assignability ignores ignore_member_names).
- S#16 (delimitedness ignores the encoding, classified as an ambiguity): same deviation as F#2/C#5; merged into AGG-7.
- C#5 (appendable collection elements under XCDR1): merged into AGG-7 with the corrected explanation (XCDR1 is withdrawn only for appendable types outside an XCDR1-delimited scope, not for all types containing appendable or mutable types).
- U#14: split. The delimitedness part is merged into AGG-7 (it covers all appendable aggregated types); the XCDR1 runtime defaulting part is UNION-11 (formerly also AGG-4).
- Cm1 (verifier noticed: appendable direct members under `@optional` keep XCDR1): merged into AGG-7, where it is the observable case.
- G2m0 (verifier noticed: idlc default extensibility, including enums and bitmasks): merged into AGG-1.
- S#13: same deviation as F#0; merged into AGG-3.

### A.3.4 Key members: Table 19 key rules, KeyErased, KeyHolder

- Um4 claim: "the case-arm check outside the topic key goes beyond 1.3". Wrong: it is the per-value union key bullet of Table 19, which applies to the union type itself, not to its KeyHolder. The inconsistency with the topic key is kept in KEY-10 and KEY-11.
- F#6 observation that writing k=5 "times out at the reader": not reproducible, because xmltype refuses to build the sample. It does not affect the claim about the match in KEY-6.
- C#2 example (sequence of S{@key k} against S{k} rejected as a consequence of KeyErased not reaching elements): wrong cause. 1.3 accepts that pair under either reading, and Cyclone rejects it only through the count check, so the example moved to KEY-5. The rest of C#2 is in KEY-7.
- S#5 example (keys {a} against {a,b} in an appendable outer type): same correction, moved to KEY-5. KEY-7 uses the f6b.xml and kepos.xml examples instead.
- U#11 framing ("more strict only under the KeyErased-by-analogy reading"): corrected. The rejection of case structs keyed on one side only is the count check (KEY-5), which is stricter than 1.3 under both readings. The rest is split between KEY-6 and KEY-7.
- E#11 example (b) (bitmask key with an extra writer flag, classified as more strict): reclassified as an ambiguity in KEY-9.
- Direct enum key members of the topic type: Cyclone's value-based check gives the same result as the Table 19 literal rule (the ordinary enum rule keeps names and values consistent). Not a deviation.
- Key members of a nested key struct inside the topic key: the key path (xt_key_faithful_struct) gives the same result as the KeyHolder rule for the cases examined (presence, keyless key structs, base-expanded keys). Not a deviation.

### A.3.5 Enumerated types (enum and bitmask)

- Em3 (bitmask extensibility and flag names not compared): conforms. The Table 18 BITMASK row requires only equal bounds, and Cyclone checks exactly that. Treating a final bitmask as assignable to an appendable one while enums require equal extensibility follows from Table 18.
- Em4 (bitmask to and from UINT8/16/32/64): conforms. `xt_is_assignable_from_bitmask` applies the bound ranges of Table 15 (unsigned reader) and Table 18 (bitmask reader) symmetrically.
- G1m5 (idlc normalises literal and bitflag order, so differently ordered declarations match): not a deviation. It is used as contrast in ENUM-2, and its point about the implicit default changing the minimal hash is noted in ENUM-5 Notes.
- Qm0, Fm3, Um1: merged into ENUM-1 (Qm0) and ENUM-3 (all three).
- F#7, U#13: merged into ENUM-4. U#15 merged into ENUM-5. Um0 merged into ENUM-6.

### A.3.6 Union assignability (non-key members)

- Um2 (0cdf6ac69 removed the exemption for reader default members from the rule about T1 labels that select the T2 default): no observable effect. When the reader member is the default and the writer has a default, the rule "both have default labels" already requires exactly the same assignability (`ddsi_typewrap.c:4264-4275`). The extra check is therefore redundant. The underlying question of whether explicit labels on the default member count is UNION-6.
- Um5 (TRIM on final unions with identical labels): merged into UNION-4.
- G2m7 (final unions paired by member ID): merged into UNION-2.
- G2m5 (Example 5 inconsistency): merged into UNION-9, where Cyclone's runtime choice is now verified.
- U#4 part (a) (USE_DEFAULT: an invalid writer label is checked against the member for the default value): not a clear deviation, because Example 5 supports it. It is reported as the ambiguity UNION-9.

### A.4.1 TypeObject representation and minimal equivalence

- G3m4 ("a peer applying TypeFlagMinimalMask is harmless to Cyclone, no deviation"): merged into REP-8 and corrected. Cyclone does ignore N and H in its assignability rules, but it keeps them in its own minimal hashes. A mask-applying peer therefore triggers the nested-final cascade and DISALLOW rejection, as the probes in REP-8 show.
- G1#4: split into REP-6 (key members) and REP-7 (discriminator). G2#5: split into REP-7 (discriminator M) and REP-8 (H on unions). G1#6: split into REP-10 (aliases) and REP-11 (SMALL/LARGE). G2#8: split into REP-13 (nested propagation) and REP-14 (XML-only mask).
- G1#5, G2#4, E#2, G4#6: merged into REP-1, with the extensibility consequences in REP-2. E#3, Em2, G1m3, G4m0: merged into REP-2.
- G2m3: merged into REP-3 (and contrasted in REP-4). Qm5: merged into REP-5. G1m1, G3m2, G2m1: merged into REP-8. Em7, G2m2: merged into REP-9. G1m2: became REP-12.

### A.4.2 TypeObject validation: which remote types are refused or wrongly accepted

- G3#14 (alias of a struct or union accepted as top-level topic type): not a deviation. The spec verifier refuted it and the repro verifier corrected it: under 7.2.2.4.2 Table 6 an alias does not introduce a distinct type, so an alias of a struct is a Structure type for 7.6.2. `valid_top_level_type` (`ddsi_typelib.c:2309-2318`) accepts only aliases that resolve to a struct or union.
- G3m8 (dependencies already RESOLVED are skipped during validation): no reachable path changes the outcome; SCC members are validated together while still partial (`validate_component`). Noted only as context for VAL-6.
- G1m0: merged into VAL-7. G2m6: merged into VAL-15. G3m0, G3m5: merged into VAL-11. G3m1, G3m6, G5m3: merged into VAL-8 (and REP-7). G3m7: merged into VAL-17. Em0, Em5: merged into VAL-10.
- G3#9, reserved-ID part (0x0FFFC000..0x0FFFFFFF accepted): not a validation deviation (see VAL-15; the idlc side is REP-16).
- G3#11, swapped-colliding-names assignability: conforms by 7.2.4.4.1 (see VAL-13).

### A.5.1 Type resolution: TypeLookup, recursive types (SCCs), hash verification and resolution options

- G4m1 (unresolvable TypeInformation never falls back to Step 2 and raises no status): a real ambiguity, but it belongs to the TCE section and is covered by TCE-2; RES-7 and RES-8 are two of its causes.
- G4m2 (effective SCC limit about 49): merged into RES-12.
- G4m3 (Cyclone never sends getTypeDependencies): merged into RES-8.
- G4m4 (stack overflow on domain deletion with 150- or 400-level nested types, ASAN build): a robustness defect, not an XTypes deviation; mentioned in RES-12 Notes for follow-up.
- G4m5 (IgnoreTypeInformation documentation contradicts itself, and 1.1 is silently accepted): merged into RES-11.
- G4#7 side remark (nested topic-type occurrences inherit topic-key rules via the memo): corrected (pointer identity, not the memo) and conformant with 1.3; see RES-14 Notes.

### A.6.1 Object construction that the match decision relies on

- E#6 and G5#1 (bitmask construction): duplicates, merged into CON-1.
- C#6 and G5#0 (nested failure containment): merged into CON-2. The TRIM part of G5#0 is an ambiguity, not a deviation, and is in CON-5.
- Cm2 (verifier noticed: arrays and nested aggregates also propagate DISCARD): merged into CON-2, and re-probed with an array of structs.
- Cm3 (verifier noticed: arrays ignore element_flags): merged into CON-4. Its observation that xmltype cannot express array element TryConstruct is a tool limitation, not a deviation.
- G5m2 (verifier noticed: idlc copies the member annotation into array element flags): merged into CON-3.
- G2m8 (verifier noticed: Table 21 lists no collection elements under `@try_construct`): merged into CON-3 as part of the same IDL-syntax ambiguity.
- G5#6 sub-claim "map bound never compared": already covered by AGG-10 (map bounds) and KEY-15 (map key members); omitted from CON-6.
- G5#4 sub-claim "idlc accepts TRIM on any type": refuted by code and probe (`annotation.c:1117-1124`, `$XT13/synth/con-probe/trim.idl`); corrected in CON-5.
