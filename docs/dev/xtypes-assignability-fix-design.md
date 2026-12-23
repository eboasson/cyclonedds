# Cyclone DDS type assignability: response to the annotations and design of the fixes

This document follows on from `xtypes-1.3-assignability-deviations.md`, the report you annotated. It has four parts:

1. Your annotations, checked against XTypes 1.3, 1.4 Beta 1 and the code, with answers to your questions, your comments on those answers ("EB:") and my replies ("**Reply.**").
2. Scope: every Cyclone defect from §2.1 of the report with its outcome (fix, later, leave), the work package it belongs to, and what the fix does to matching with deployed versions.
3. The cross-cutting design: conflicts between packages, shared infrastructure, landing order, compatibility, decisions and test strategy.
4. The detailed designs of the nine work packages.

**How this was produced.** Each annotation that needed a check was examined by one agent against both spec versions and the code, then verified independently by a second agent. Each work package was designed by one agent, criticised adversarially by another, and revised. Several designers built prototypes and probes in scratch space, at `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/design/` (wpk, wpp, u23 and others). That space is temporary. A completeness pass and two consistency passes then aligned the packages with each other and with your annotations. On 2026-12-11 the designs were revised to your comments in section 1 and checked again. The 1.4 union rules (WP-U) were prototyped in that revision, in `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/proto-u14`. So was the support for derived keys (WP-V 18 to 21), in `dk14` next to it. Not prototyped are the strict-assignability option, its SPDP flag and the idlc changes (WP-EQ), the reader side of CON-1 (WP-E), and the array and construction designs (WP-C). Later that day, after your remark on keys and must-understand, every passage about the two was checked again against both spec versions, the code and test runs, and revised (definition in K.1).

Code references are at edc118d97. Nothing in the repository was changed.

**Conventions.**
- **Decisions.** Anything that was your call is presented as a decision with a recommendation. On 2026-12-11 you accepted every recommendation that was still open (§3, section 5.2). The design sections still argue for them as recommendations; read "recommended" there as "decided". Where a design departs from your annotation or from the check, it says so explicitly.
- **Your comments.** Lines starting with "EB:" are yours and are unchanged. The text above them is what you commented on, so I left it as it was, also where it turned out to be wrong; the reply then says so. Where section 1 and the later sections differ, the later sections hold.
- **One release.** "The update" means the single release that carries every change affecting matching or emitted identifiers. An earlier version of this document split the work over two releases; you rejected that (§3, X2).
- **"≤11.1"** means deployed Cyclone versions without the update.
- **`$XT13`** stands for `/private/tmp/claude-501/s/176248971125/scratchpad/xt13`, the temporary space with the probes and prototypes.
- **Package names.** In the design sections, the packages are called WP-U, WP-K, WP-E, WP-C, WP-P, WP-EQ, WP-R, WP-V and WP-D (see §2).
- **Keys.** A member *acts as a key* if it is part of the topic key; K.1 has the full definition. "Key member", "key enum", "in the key" and "non-key" mean this role, not the annotation. A member marked `@key` outside the topic key does not act as a key and is ordinary data. Where the annotation or flag itself is meant, the text says `@key` or IS_KEY.

## 1. Your annotations, checked

Each annotation that asks a question or disagrees with an entry was checked against 1.3, 1.4 Beta 1 and the code. One agent checked it, and a second agent verified the result independently. Annotations that just say "Fix" and need no check are not repeated here. Section 2 says which entries are fixed, postponed or left alone.

### 1.1 Where I disagree with your annotation

**CON-1 (unknown bitmask bits).**
- **The spec.** Table 18 is the normative assignability table, not a comment or an example. Its bitmask row says to preserve the bits "identified in both T1 and T2" and has no failure case. The enum row next to it does have one. 7.2.4.4.7 introduces both rows as conversions "designed to preserve the data". Table 15 (bitmask to uint) also counts only the named flags.

EB: I agree this is the spec. We'll have to follow it, no matter what I think of it.

- **The model.** Each flag is a Boolean in a set (7.2.2.4.1.2, 7.5.2.6). An unknown flag therefore behaves like an unknown member, which an old reader ignores (7.2.3).
- **Why DISCARD is not more consistent.** It is silent. The reader keeps the previous sample, with every member stale. Masking gives the current state as seen through the reader's type.

EB: That's a criticism that can be levelled at the entirety of XTypes ...

- **Opting out.** A reader that wants no projection at all can use DISALLOW_TYPE_COERCION; the footnote in 7.2.4.1 points there.
- **Where your concern holds.** For key members and discriminators, masking would merge instances or select a different case. There Cyclone must stay strict, and the design keeps it strict.
- **Recommendation.** Follow Table 18 for non-key data. The design (§3, WP-E) gives both variants. Yours (DISCARD by default, TRIM meaning "mask") is cheap to build, but it differs from Table 18 by default.

EB: We best follow Table 18 for non-key data.

**Reply.** Decided: the reader keeps the bits both types name (WP-E, variant A). Keys and discriminators stay strict. This also settles TRIM on bitmasks: there is none.

**VAL-2 (labels of unsigned discriminators).** The entry is about `unsigned long` discriminators, not `long`. The TypeObject stores every case label as an int32 (UnionCaseLabelSeq is a sequence of `long`). So `case 0x80000000` on an `unsigned long` discriminator can only be stored as the int32 bit pattern.
- **Such a union is legal.** UInt32 is an allowed discriminator type, and every label is a discriminator value (7.2.2.4.4.3).
- **Every type must have a TypeIdentifier** (7.3.4). The bit pattern loses nothing.
- **Cyclone already reads labels that way.** The typebuilder does (`ddsi_typebuilder.c:170-187`). `idlc -t` already emits 2147483648 as a label. Without `-t`, idlc refuses the IDL.
- **Your point is right for 64-bit discriminators.** 1.3 cannot carry their labels; 1.4 Beta 1 adds TK_UNION64 for that. Keep refusing those.
- **If you agree,** the fix has to be designed with UNION-1, because labels are ordered as signed int32 values.

EB: I misunderstood originally. This is agreed.

**Reply.** Decided: 32-bit labels are read as bit patterns, and idlc accepts them (WP-U D5(a)). 64-bit discriminators stay refused.

**PTW-3 (more reader cases than writer cases).** Your principle is that widening means the reader has to invent data. Read that way, PTW-3 is widening in one situation:
- A union may hold a discriminator value that selects no member (7.2.2.4.4.3, p.58).
- So a writer union without a default member can legally send a value for which only the reader has a case.
- Table 19, and your commit c876fc512, then give the reader's member its default value. That is invented data, exactly as in PTW-4.

The refined rule works per discriminator value: reject only when a value that is valid on both sides selects a reader member but no writer member. Results:

| Case | Result |
|---|---|
| Reader-only cases, writer has a default member | accepted |
| Writer-only cases (truncation) | accepted |
| Reader adds a case, writer has no default member | rejected under prevent_type_widening |

EB: Agreed, but there is, I believe a minor detail worth stating: if the reader has a case with the contents marked `@optional` it wouldn't count as widening under my interpretation.

**Reply.** You are right in principle: an optional member can say that it was not sent, so nothing is invented. It cannot occur yet, though.
- 1.3 says union members are never optional (7.2.2.4.4.4.7). idlc rejects `@optional` on a case, and Cyclone's validation rejects the flag in received types.
- 1.4 Beta 1 allows it for every union member except the discriminator.
- WP-P therefore states the exception as part of 1.4 support, without code now.

**TCE-8 (ignore_member_names and strong assignability).** You are right about the literal text. Strong assignability (7.2.4.3) for a type that is not delimited means equal Minimal TypeIdentifiers, and those contain member name hashes. But 1.3 read as a whole says otherwise:
- 7.6.3.4.2 Step 1 says that with the flag set, names are ignored and only member IDs count.
- 7.3.4.4 says the Minimal TypeObject contains only what affects assignability.
- Names never change the serialized form, and strong assignability exists only so the reader can find where a value ends.

EB: The definition of assignability is one of the biggest hurdles in interoperability. So playing fast and loose with a very clear definition is just bad form. However, it seems the other vendors have being doing so already.

Let's add a configuration option to enable the strict interpretation of strong assignability, default to relaxing, and add a flag to SPDP that says whether strict mode is disabled. Then that can be used to ensure no interoperability problems between Cyclone versions.

1.4 Beta 1 7.2.5.4.6 says the flag removes member names from assignability of aggregated types, but leaves 7.2.5.3 unchanged. So this is a spec gap, not a requirement to compare names.

**Reply.** Decided as you propose, and it is better than what I had: I wrote in X1 that gating on the peer's version is not practical, but for this one rule it is. WP-EQ has the design. The details I added:
- **The polarity is right.** Older Cyclone sends no flag, so it counts as strict.
- **Relaxed only if both sides are relaxed.** Otherwise both use the strict rule.
- **Strict means what Cyclone does today:** resolve the outermost alias on each side, then compare the published Minimal identifiers. Anything more literal would disagree with the older versions.
- **Other vendors** send no flag, so the local option decides. I have no evidence that they already relax this rule: the interop suite has no typedefs.
- **DISALLOW_TYPE_COERCION stays exact.** It asks for equivalent types, not for strong assignability.
- **The flag covers only this rule.** Other changed match decisions can still be one-sided (X1, which you postponed).

### 1.2 Answers to your questions

**ENUM-1 (spec text).**
- 1.3 Table 18, enum row (p.81). Assignable only if:
  - the extensibility is the same;
  - literals with the same name have the same value;
  - literals with the same value have the same name;
  - final enums have the same literals.

  Construction fails if the T2 literal's name or value does not exist in T1. @ignore_literal_names (7.3.1.2.1.11) relaxes the name/value rule only when both types carry it.
- 1.4 Beta 1 (Table 18, p.109-110) keeps the name/value bullet word for word, adds a bit_bound bullet, and turns the annotation into a reader-side QoS option.
- Cyclone compares names only where the values are equal (`ddsi_typewrap.c:4135-4170`). So it accepts appendable `{A=0,B=1}` against `{A=0,B=2}`.
- The entry was wrong to say "mutable enums". Neither version of the spec has them.

EB: Thank you. That's a straightforward fix then.

**ENUM-2 (sorted literals).** Yes, they must be sorted. 7.3.4.5 (p.126-127) requires enum literals in increasing value order and bitflags in increasing position order, in both Complete and Minimal, so that TypeObject bytes and hashes are the same across vendors. So: sort in the dynamic type API and validate the order on receipt, as your annotation proposed for that case.
- **Bitmasks have the same problem**, which the entry left out.
- **Cost:** dynamic-API or XML types from 11.0.0 or later whose literals or flags were added out of order will be rejected. idlc and Python have sorted since 0.9.0.
- **Default literal:** declaration order is kept through the IS_DEFAULT flag. Sorting must therefore keep the declared default, which is the first literal unless another is marked.

EB: Thank you. That's a straightforward fix then.

**UNION-2 and UNION-3 (1.4 Beta 1).**
- **UNION-2.** 1.4 still requires identical label sets for final unions and still has no rule on member count or ID pairing, so the fix holds. 1.4 does add a rule for every extensibility: the members selected by the same label must have the same name (waived by ignore_member_names) and the same ID. Example 7.2.5.5.9.2 therefore rejects renaming or re-IDing a case, which 1.3 allows and which Cyclone already allows for appendable unions. Adopting that rule is a separate decision, listed in §4.
- **UNION-3.** 1.4 keeps everything the entry relies on, and 7.2.2.8 now says outright that try_construct applies to the discriminator. The skip should be conditioned on DISCARD, not on "not USE_DEFAULT".

EB: I suspect the 1.4 reading will be accepted, and it merely restricts the 1.3 text, it doesn't contradict it. So lets follow 1.4 here.

**Reply.** Decided: WP-U follows the 1.4 rules, as a whole. But 1.4 does more than restrict 1.3. For final and appendable unions it changes decisions both ways:

| Pair | 1.3 | 1.4 Beta 1 |
|---|---|---|
| Cases reordered, automatic IDs (Example 7.2.5.5.9.1) | rejected | accepted |
| Same label, `y` with ID 20 becomes `weight` with ID 30 | accepted | rejected |

- **Correction.** My text above says 1.3 allows re-IDing a case. That holds only if the name changes too. `y`/20 to `y`/30 is already rejected by 1.3, unless ignore_member_names is set.
- **1.4 is not finished here.** It names an option `use_xtypes_1_3_union_assignability`, but the description is empty (7.2.5.4.11) and the reference to it in 7.6.3.4 is broken. Expect changes before it is final; WP-U keeps these rules in one place for that reason. The option is implemented in the obvious way: set means the 1.3 rules, otherwise the 1.4 rules (WP-U 4c, added 2026-12-11).

**REP-8 (IS_NESTED and IS_AUTOID_HASH in Minimal).** They should be left out, so this is a fix.
- 7.3.4.4 (body text) says Minimal omits whatever does not affect assignability, and no assignability rule uses N or H.
- 7.3.1.2.1.7 requires a compiler switch for the default nestedness. If N were part of Minimal identity, that switch alone would change type identity.
- What is missing in both versions is a sentence saying the masks must be applied.
- **Caution:** MemberFlagMinimalMask (0x003f) would also clear IS_DEFAULT on union members. That cannot be intended, so it should not be applied blindly. The Python binding copies N and H too.
- **Compatibility:** changing the emitted hashes breaks matching with older Cyclone for final types nested in final types, and under DISALLOW. The design therefore makes the receiving side tolerant first (§3, WP-EQ).

EB: I think it may be better to bite the bullet and fix it. Then we do *one* update that breaks backwards compatibility in restricted ways.

**Reply.** Decided: one update (X2 rejected), with N and H left out of Minimal by idlc, the library and the Python binding. You should know that this break is wider than "restricted":
- `@nested` alone changes the Minimal ID of the struct and of every type containing it. I checked this with idlc on `module M { @nested struct P {long x;}; struct T {P p;}; };`.
- Once its code is regenerated, a topic that holds a final `@nested` type as a member or element no longer matches ≤11.1. That is ordinary IDL, unlike recursive types.
- I therefore propose an idlc option that keeps the old IDs, like `-f legacy-union-member-ids`. You have since agreed to it: `-f legacy-minimal-type-flags` (WP-EQ D7).

**RES-1 and RES-3 (SCC).** Both hold up.
- **RES-1.** 7.3.4.9.2 steps 4.c-4.e hash the XCDR2 serialization of a TypeObject sequence. TypeObject is an appendable union, so rule (12) applies: DHEADER, then length, then elements. 1.4 Beta 1 says the same.
- **The bytes confirm it.** Python's serialization, with only the DHEADER removed, gives exactly C's hash for the two-type SCC A/B (0ccaad39…). With the DHEADER it gives 4b686c98…. So C and Python disagree today.
- **RES-3.** 7.6.3.2.1, 7.6.3.3.4.1 and 7.6.3.3.4.2 consistently use the SCCIdentifier (scc_index 0) in TypeInformation, getTypes and getTypeDependencies, with all-or-nothing replies.
- **The catch is compatibility** with older Cyclone, which neither answers nor accepts SCCIdentifiers. §3, WP-R gives the migration.

EB: I think it may be better to bite the bullet and fix it. Then we do *one* update that breaks backwards compatibility in restricted ways. (Nobody really uses SCCs anyway.)

**Reply.** Decided: a clean break (WP-R D1(a)). Old and new nodes fail to match on both sides for recursive types. (One exception: an 11.1.0 endpoint without type information drops the new node, which still matches it by type name.) Neither side reports a status, so the release notes have to say it. Code that the 11.1.0 idlc generated for a recursive topic type must be regenerated. Supporting both hash schemes is no longer needed.

**TCE-5 (-1 for dependent_typeid_count).** Yes, it is legal.
- 7.6.3.2.1 (1.3 p.235, 1.4 Beta 1 p.284) says the count "may be set to -1" when it is not provided.
- The list may contain some of the dependencies, and its length is limited only when the count is not -1.
- 7.6.3.3.4.1 expects partial lists and says the rest can be fetched with getTypeDependencies.
- Cyclone drops the whole SEDP sample when -1 comes with a non-empty list.

EB: Thank you, that settles it. Needs to be fixed.

**UNION-8 (are default-only unions legal?).** Yes. `union U switch(long) { default: long x; };` is legal for every extensibility. The model, dynamic types, XML, IDL and the TypeObject (an empty label_seq with IS_DEFAULT) all allow it. Figure 18 alone, read literally, does not, and that is a spec defect. idlc, validation and the dynamic type builder all accept it; only assignability rejects it. Unions with no members at all (VAL-12) are a different case, and you said to leave that one.

EB: Thank you.

**REP-15 (where does it say to hash the member name?).** 1.3 7.3.1.2.1.1 says it twice:
- p.92: @hashid "without any parameter or with the empty string as a parameter" derives the ID from the name;
- p.93: in that case the ID "shall be the hash of the member name".

The annotation is declared with `string value default ""`, so `@hashid` and `@hashid("")` are the same annotation. 1.4 Beta 1 is unchanged. Cyclone treats the two differently, and XML types reach the same bug through dyntypelib.

EB: Thank you. Let's fix it.

**VAL-11 (are empty bitmasks explicitly allowed?).** Yes, in two normative places, though no prose sentence says it:
- Figure 13 (p.50) gives 0..bit_bound flags, while an enum needs 1..* literals;
- the XSD bitmaskDecl (Annex A, p.274) has `minOccurs="0"` for `flag`, while enumerations and union cases need at least one.

IDL needs at least one flag, but that is a limit of IDL as a representation. Cyclone's own XML tool accepts an empty bitmask and then fails to register it.

EB: Thank you. Let's make it work consistently in Cyclone.

**REP-10 (aliases and strong assignability).** You read the rule correctly: 1.3 and 1.4 Beta 1 both define strong assignability through equal Minimal identifiers. Cyclone already departs from that one level deep, because it unaliases the immediate pair.
- **I would not fix it in the identifiers.** MinimalAliasType is in Annex B, and 1.4 lets aliases carry units and ranges that take part in assignability. Removing aliases from Minimal would change hashes for every vendor.
- **No evidence that other vendors changed the rule.** The interop test suite in `~/AI/dds-xtypes` has no typedefs, so this is unverified either way.
- **The problem is wider than the entry says.** It hits any non-delimited writer type reached through a typedef, as a member of a final or appendable struct, or as a collection element. Mutable containers are not affected.
- **Recommendation:** keep the emitted identifiers. Make the strong-assignability test transparent to aliases that carry no units or ranges, at every depth, using the same mechanism as TCE-8 and REP-8. This is a proposal; §4 lists it.

EB: Agree, see also above on the relaxing of strong assignability.

**Reply.** Decided: part of the relaxed mode described under TCE-8.

**CON-3 and CON-4.**
- **Sequences.** The member's and the element's try_construct are already separate everywhere: TypeObject, ops, typebuilder, dynamic types, XML and cdrstream. The real coupling is at run time. `normalize_seq` applies the element's mode to elements that the sequence's own TRIM cuts off. Example: reader TRIM, bound 3, element DISCARD, sample `[a,b,c,d,"toolong"]`. Cyclone drops the sample; Table 17 gives `[a,b,c]`.
- **Arrays.** The check concluded that 1.3 treats member flags and element flags as separate targets. On that reading a member annotation would set only the member flags, and element flags would use the @external-style form `T a @try_construct(X) [N]`. But that changes the TypeIdentifiers of existing IDL. The design therefore recommends keeping today's copying into the element flags, with the declarator form taking precedence. You said you don't mind either way for arrays, so this is listed as a decision (WP-C D3).

EB: Well, I don't read Table 17 that way. The "toolong" element goes to DISCARD, why would the TRIM take precendence over it. There are also scenario's in which it causes interesting behaviour, for example when the writer rotates the sequence. In my interpretation the sample would consistently be dropped, otherwise it would only be dropped the times that the "toolong" element happens to be in the visible part. I don't like such inconsistent behaviour ... (but then DDS and XTypes especially are full of those nasty bits ...)

**Reply.** You are right, and the text above is wrong.
- Table 17 speaks of "an element of O2", the received sequence, not only of the elements that remain after trimming.
- Table 11 limits TRIM to failures caused by length, so it cannot absorb a failing element.
- Cyclone already drops the sample. The planned change to `normalize_seq` is gone, and a test will pin the behaviour, including your rotated sequence.
- The same argument changes WP-C D5. If an element with DISCARD fails inside a TRIM sequence, the failure propagates out of the sequence. The design used to make the sequence empty.

**UNION-4.** The only setting 1.3 disallows is TRIM on something other than a string, sequence or map. Table 11 says it "may be treated as an error"; on a discriminator it is plainly wrong. Two cautions:
- idlc itself accepts `@try_construct(TRIM) string<4> a[2]` and writes TRIM into the flags of the array member. The rule must accept TRIM on arrays whose innermost element type can be trimmed, or it rejects Cyclone's own topics and those of every deployed peer.
- TRIM on bitmasks depends on the CON-1 decision.

EB: TRIM on bitmasks: see CON-1, we're not doing it. The example I see as specifying an array of bounded strings where the bounded string may be trimmed. I think that's completely legit. IDLC should not be setting TRIM more often than necessary. The verifier could reasonably continue to accept try_construct on arrays, but perhaps it should then require that it is consistent with the member.

**Reply.** Decided: no TRIM on bitmasks, and idlc sets TRIM only on the array's element, not on the member as well. That changes the type IDs of such types, so it is part of the update.

The verifier cannot require the array's flags to agree with the member's. For `typedef string<4> SA[2]; @try_construct(TRIM) SA x;` today's idlc writes TRIM on the member and DISCARD on the element, so that rule would reject types that are already deployed. The verifier accepts TRIM on an array whenever its innermost element can be trimmed. What idlc should do with TRIM on a typedef'd array is a small open decision (WP-C).

**KEY-13.** Expanding the base chain is right in principle, but after KEY-7 nothing outside the topic key calls KeyHolder. Inside the topic key, `xt_key_faithful_struct` already expands the bases (`ddsi_typewrap.c:4473`). So KEY-13 is fixed by deleting `xt_type_keyholder` and `xt_struct_has_key_in_chain`, not by patching them.

EB: Nice.

**MAPS (AGG-10, AGG-13).** Postponing is fine. "No map support" holds for all of Cyclone's front ends. An application with a custom sertype can still register a map type, but these entries also need non-default settings. VAL-6 (cycles through maps) is live today, because it concerns remote types, so it stays in scope.

EB: Agreed.

**PTW-1, KEY-14, KEY-15, RES-7.** Agreed, left as they are. On PTW-1: your reading is defensible, but not obvious. The rationale and the option's name support it. The bullet, the inheritance example and the sibling bounds options (whose strict setting requires L1 ≥ L2) do not, and 1.4 Beta 1 takes the opposite direction. Peers that follow 1.4 will therefore match one-sidedly when the flag is set.

EB: So let's see what happens with 1.4. If my reading is consistent with 1.3, we go with it and take the compatibility pain later. We can't just always follow the bad specs and the sloppy people writing them.

**Reply.** Your reading stays. Is it consistent with 1.3? With its rationale, yes; with its rule, no.
- The rationale in 7.6.3.4.1 describes building the wider object from the narrower one and filling in defaults. That is your reading.
- The bullet that defines the option says that a wider type must not be assignable to a narrower one. That is the opposite.
- 1.3 contradicts itself here, so your reading is defensible. 1.4 Beta 1 (7.2.5.4.3) clearly chooses the other direction.

**VAL-10.** Agreed, no change. At 8, 16 and 32 bits the spec's signed Int32 literals and signed holders already exclude everything except signed n-bit values or the full holder range. Your reading, that bit_bound is a bit count, settles the remaining choice, and 1.4 Beta 1 7.2.3.2.1.3 says the same. Ada does not decide it, though. An Ada enum with only non-negative codes and Size 5 accepts 20, which Cyclone rejects.

EB: Ok.

### 1.3 New defects found while designing

- **R-1 (WP-K).** For a union topic, normalization treats the union's cases as part of the topic key. Example (`opt.xml`): reader case struct `E {@key a; @key b; c}`, writer case struct `E {@key a; @optional b; @key c}`. Cyclone matches them and then drops every sample. Once KEY-5 and KEY-7 accept more pairs, this will hit more often, so R-1 has to land first. The fix is three lines in `dds_cdrstream.c`.

EB: Good catch.

- **One-sided matches against older Cyclone (integration X1).** Every change to a match decision means a new node and an old node can decide differently for the same pair. When only the new side matches, a reliable new writer keeps its history for a reader that never acknowledges. Nothing handles that case today. The design proposes handling unresponsive readers as a separate, opt-in work item.

EB: Agreed, and we postpone it.

**Reply.** Postponed. Changed match decisions are listed in the release notes. Strong assignability is the exception: there the SPDP flag keeps both sides in agreement.

- The designs also list some smaller findings without an owner (integration §5.3), for example `union_case_label_to_disc_value` truncating labels of 64-bit discriminators.

EB: Oops. Good catch.

- **MU-1, found 2026-12-11.** An appendable writer type with `@optional @must_understand b` matches a reader type without b, and b is then lost silently although the writer sent it (XCDR1 and XCDR2). An appendable type has no member headers in XCDR2, so only the type check can catch this, and it skips optional members. For a mutable type the flag on the wire makes the reader drop the sample, as it should. It is not related to keys. See K-D4. Decided 2026-12-11: such an appendable pair becomes non-assignable; a mutable one stays assignable.

- **Recursive types, found 2026-12-11.** A debug build aborts on a legal recursive type loaded from XML: `@final struct Node {long a; sequence<Node> kids;}` in a `sequence<Node>` member (WP-R §8).

### 1.4 Corrections to the report found along the way

- **ENUM-1:** "mutable enums" do not exist, and the reason code it reuses prints a message about member IDs.
- **CON-1:** the bitmask-to-uint masking rule is already in 1.3 Table 15, so 1.4 did not add it. The same-type case is not irrelevant: DynamicData may set any bit within the bound.
- **UNION-8:** "(empty)" should read {default}.
- **REP-14:** the parse-time check at `annotation.c:327` depends on the order of annotations and ignores module-level masks.
- **C++ crash:** separately, `TTopicImpl.hpp:186` calls `ddsi_sertype_unref(nullptr)` for an XML-only type. This was found by reading the code and has not been reproduced.
- **REP-15:** the dynamic type API accepts @hashid only on @autoid(HASH) types, but the spec also allows it under SEQUENTIAL. This is a new item.
- **REP-6:** the triage names as the eventual fix to set must_understand on every `@key` member in the TypeObject. 1.4 Beta 1 (7.3.3.4) indeed asks for it. But a TypeObject cannot say whether a member acts as a key, so Cyclone could then no longer tell this must_understand from one you wrote, and would reject nested types that differ only in a `@key` member that identifies nothing (K.8). The entry's last note is the better direction: ignore the flag when comparing. K-D2(b) does that. The interop severity "low" is also too low for 0.10.x: identical IDL with a nested final keyed struct does not match between 0.10.5 and 11.x (K.4).
- **RES-11:** the option is declared as a Boolean, so the generated XSD rejects `"1.1,1.16"`.
- **RES-1/RES-3:** the entry cites the wrong lines; the member listing is at `ddsi_typelib.c:3142-3195`.
- **VAL-6** cites p.65; it is p.69.
- **AGG-10:** "arise only with remote types" is wrong. Two remote types are never compared; the exception is a custom sertype.

## 2. Scope

### 2.1 Work packages

| Package | Title | Items |
|---|---|---|
| WP-U | Union assignability and labels, with the 1.4 Beta 1 union rules | UNION-1, UNION-2, UNION-3, UNION-5, UNION-6, UNION-8, VAL-2 |
| WP-K | Key rules outside the topic key | KEY-5, KEY-7, KEY-11, KEY-12, KEY-13, and the new runtime bug R-1 |
| WP-E | Enums and bitmasks | ENUM-1, ENUM-2, VAL-11, VAL-17, CON-1 |
| WP-C | try_construct and object construction | CON-2, CON-3, CON-4, UNION-4, UNION-11, and O1 (defaulted or trimmed values stored in a topic key) |
| WP-P | prevent_type_widening | PTW-2(a), PTW-3, PTW-4 (REQUIRE_FULL_CONSUMPTION in outline only) |
| WP-EQ | Strong assignability, its strict option and SPDP flag, and minimal identifiers | REP-8, REP-10, TCE-8 |
| WP-R | Recursive types, SCC identifiers, TypeLookup | RES-1, RES-3, RES-5, RES-6, TCE-5 (RES-9 and TCE-2 outlined) |
| WP-V | TypeObject validation and idlc type mapping | AGG-5, AGG-8, AGG-12, VAL-6, VAL-7, VAL-15, VAL-16, REP-13, REP-14, REP-15, REP-16 |
| WP-D | Discovery parameters and options | TCE-13, RES-11 |
| WP-A | XCDR2 nesting of arrays of typedef'd arrays, added 2026-12-14 | none from the report: found by the vendor check of §5.3 |

### 2.2 Every Cyclone defect from the report

All fixes land in one release, the update (§3, section 3). The table shows what each fix does to communication with deployed versions.

Column meanings:
- **Outcome:**
  - *fix*: as you annotated or decided.
  - *fix (refined)*: the check or the design changes how it is fixed.
  - *later*, *postpone* and *leave*: as you annotated.
- **Effect on ≤11.1 peers** uses these terms. A fix can have more than one.
  - **none**: a ≤11.1 peer sees no difference, and no decision about a pair with it changes.
  - **local**: changes only what the updated node itself accepts (IDL, local types, samples it writes) or what its readers make of a received sample. Matching and the wire stay the same.
  - **match decisions**: nothing emitted changes, but the updated node decides some pairs differently. The peer keeps its old decision, so such a match can be one-sided (X1).
  - **emitted ids**: the TypeObjects, TypeIdentifiers or TypeInformation of the named types change. Pairs with ≤11.1 can stop matching, on one side or both.
  - **data on the wire**: other bytes change, in discovery data or in samples.
- **Decisions** in the last column are listed in §3, section 5.2, and are all closed. "—" means there are none.

| ID | Your note (short) | Outcome | Package | Effect on ≤11.1 peers | Decisions |
|---|---|---|---|---|---|
| AGG-1 | leave for now | leave | — | — | — |
| UNION-1 | fix | fix: order-independent comparison; idlc sorts | WP-U | emitted ids (unions with a multi-label case out of order; none of these change with `-f legacy-union-label-order`); match decisions | WP-U D1, D2, D3 |
| CON-1 | per Table 18 | fix: mask to the common bits outside keys and discriminators | WP-E | local (readers keep the common bits; `dds_write` refuses unnamed bits) | — |
| TCE-2 | fix eventually | later (outlined) | WP-R | — | — |
| PTW-2 | reconsider REQUIRE_FULL_CONSUMPTION later | (a) fix now; the rest later | WP-P | local | WP-P D4 |
| AGG-5 | fix | fix | WP-V | none | — |
| ENUM-1 | fix; show spec text | fix (spec text in §1.2) | WP-E | match decisions | — |
| ENUM-2 | sorted required? | fix: sort and validate (sorting is required); bitmasks too | WP-E | emitted ids (dynamic and XML enums and bitmasks built out of order); match decisions (such types from a peer are refused) | WP-E D2, D3 |
| UNION-2 | follow 1.4 | fix, with the 1.4 Beta 1 union rules as a whole | WP-U | match decisions | WP-U D6 |
| UNION-3 | check 1.4 beta first | fix (refined: DISCARD only) | WP-U | match decisions | — |
| UNION-5 | fix | fix (appendable part after UNION-11) | WP-U | match decisions | — |
| UNION-11 | fix | fix | WP-C | local | WP-C D4 |
| REP-8 | fix | fix: N and H left out of Minimal; ignored in relaxed strong assignability | WP-EQ | emitted ids (every type with a `@nested` or `@autoid(HASH)` struct or union in it: ordinary IDL) | WP-EQ D5, D6, D8 (D7 decided) |
| RES-1 | double-check | fix (confirmed), clean break | WP-R | emitted ids (recursive types and types containing one; only 11.1.0 has them) | — |
| RES-3 | double-check | fix (confirmed) | WP-R | emitted ids (TypeInformation of the same types); TypeLookup requests use SCCIdentifiers | WP-R D2 |
| RES-5 | fix | fix | WP-R | none (Cyclone ≤11.1 never announces an SCCIdentifier; Python does, but its recursive types never matched) | WP-R D3 |
| CON-2 | fix | fix | WP-C | local | WP-C D1, D6, D7 |
| TCE-3 | leave | leave | — | — | — |
| TCE-5 | is -1 legal? | fix (yes, -1 is legal) | WP-R | none (Cyclone sends the actual count, never −1) | — |
| TCE-8 | relaxed by default, with a strict option | fix in relaxed strong assignability | WP-EQ | none: towards ≤11.1 the strict relation applies. One new SPDP flag bit, which ≤11.1 ignores | — |
| TCE-13 | strange, fix | fix | WP-D | data on the wire (SEDP of readers that favour SSM: 0x801e instead of 0x0072) | none (D1, D2 decided) |
| PTW-3 | more reader cases is not widening | fix, per discriminator value | WP-P | match decisions (only with prevent_type_widening) | WP-P D2, D3 |
| PTW-4 | widening: make matching stricter | fix | WP-P | match decisions (only with prevent_type_widening) | — |
| AGG-8 | fix | fix: reject the extensibility mismatch; refuse topics of types with derived keys unless `Compatibility/AllowDerivedKeys` is set | WP-V | emitted ids (dynamic derived structs without an explicit extensibility over a non-final base); match decisions; topics of types with derived keys are refused by default; the key hash of some of those types (WP-V §4) | WP-V D5 (D6 and D8 decided) |
| AGG-10 | maps unsupported, postpone | postpone | — | — | — |
| AGG-12 | fix | fix | WP-V | none (refuses malformed TypeIdentifiers that Cyclone never sends) | — |
| AGG-13 | maps unsupported, postpone | postpone | — | — | — |
| KEY-5 | fix | fix | WP-K | match decisions | — |
| KEY-7 | fix | fix | WP-K | match decisions | K-D1, K-D2 (K-D3 decided) |
| KEY-11 | fix | fix | WP-K | match decisions | — |
| KEY-12 | fix | fixed by KEY-7 | WP-K | match decisions | — |
| KEY-13 | fix, expand base chain | fix by deletion (dead after KEY-7) | WP-K | with KEY-7 | — |
| UNION-4 | reject disallowed, handle allowed; no TRIM on bitmasks | fix | WP-C | match decisions (a received type with a TRIM discriminator is invalid); local (XML and dynamic types with invalid TRIM fail to build) | WP-C D2 |
| UNION-6 | fix | fix | WP-U | match decisions | — |
| UNION-8 | legal? | fix (they are legal) | WP-U | match decisions | — |
| REP-6 | leave | leave | — | — | — |
| REP-10 | relaxed by default, with a strict option | fix in relaxed strong assignability | WP-EQ | none, as TCE-8 | — |
| REP-13 | fix | fix | WP-V | match decisions, on both sides (the DataRepresentation QoS of rebuilt endpoints narrows; TypeObjects do not change) | WP-V D7 |
| REP-14 | warn and mark unusable | fix (refined error/warning line) | WP-V | local (topics of types that C cannot encode can no longer be created) | WP-V D3 |
| REP-15 | where does it say so? | fix (1.3 says so twice) | WP-V | emitted ids and data on the wire (the member id of `@hashid("")` members) | WP-V D4 |
| REP-16 | fix | fix | WP-V | local (IDL that overflows is refused) | — |
| VAL-2 | "Well, no", later agreed | fix: labels are read as bit patterns | WP-U | none (such types could not be built before) | — |
| VAL-6 | fix | fix | WP-V | match decisions (only with a local map type from a custom sertype) | — |
| VAL-7 | fix | fix | WP-V | emitted ids (dynamic types that were given two extensibilities in turn); match decisions (such types from a peer are refused) | — |
| VAL-11 | explicitly allowed? | fix (yes: Figure 13, XSD) | WP-E | none (empty bitmasks could not be built before) | — |
| VAL-15 | fix | fix | WP-V | match decisions (practically unreachable) | — |
| VAL-16 | fix | fix: reject | WP-V | local (topics of such types can no longer be created; peers' types keep matching) | WP-V D2 (D1 decided) |
| VAL-17 | fix | fix | WP-E | none (no Cyclone version sends several defaults) | — |
| RES-6 | fix | fix | WP-R | match decisions (only with AllowMismatchingTypeId) | — |
| RES-9 | fix later | later (outlined) | WP-R | — | — |
| RES-11 | fix | fix (also: option type must be string) | WP-D | none (concerns a configuration that lists vendor 1.1) | — |
| CON-3 | a bad element beyond the bound fails the sequence | no code change; a regression test pins today's behaviour | WP-C | none | — |
| CON-4 | no more TRIM than needed | fix | WP-C | emitted ids (TRIM on an anonymous array); local (USE_DEFAULT on a typedef'd array defaults the whole array) | WP-C D8; WP-EQ D9 |
| R-1 (new) | — | fix (must land before KEY-5/KEY-7) | WP-K | local (samples of a union topic are no longer dropped) | — |
| MU-1 (new) | — | fix: non-assignable unless the types are mutable (K-D4, decided) | WP-K | match decisions | — |

Limitations (§2.2 of the report) and open questions (§2.3) are left as you annotated. Spec defects (§2.4) and the not-an-issue entries (§2.5) need no Cyclone change. The designs touch them only where noted: the permanent remap of 0x0072 (WP-D D2) constrains TCE-12. RES-7's strict verification is unchanged.

## 3. Cross-cutting design

In this part, section references written as §1 to §6 refer to its own subsections (Conflicts, Shared infrastructure, Dependencies and landing order, Compatibility, Decisions, Test strategy). In the package designs (part 4), an unqualified § refers to a section of that package's own design; "integration §N" refers to this part.

This part covers the interactions between WP-U, WP-K, WP-E, WP-C, WP-P, WP-EQ, WP-R, WP-V and WP-D. Code references are at edc118d97. Where two packages disagreed, I checked the code; such points are marked "(checked)". "≤11.1" means the deployed Cyclone versions, without the update.

### 1. Conflicts between packages and how to resolve them

**C1. `xt_is_assignable_from_union` (`src/core/ddsi/src/ddsi_typewrap.c:4188-4350`): WP-K, WP-U and WP-P**
- What each package does:
  - WP-K deletes the discriminator key rule (`:4219-4227`), the KeyHolder shortcut (`:5003-5009`), and the `view` parameter of `xt_union_key_arm(s)_assignable` (`:4352`, `:4384`).
  - WP-U rewrites the function on a sorted, normalised label index (4a) and replaces the 1.3 name/ID rule for members by the 1.4 rules (4b). It keeps the `|| prevent_type_widening` term in step 5 and keeps Rule B (`:4334-4335`) for WP-P.
  - WP-P deletes that term and Rule B, then appends `xt_union_no_widening`. Its prototype uses the helpers that WP-U removes (`xt_union_explicit_member_for_label`, the `int32_t` `xt_union_disc_value_valid`) and an `int32_t` witness.
- Resolution:
  - Landing order: WP-K 2, then WP-U 1, 4a and 4b, then WP-P 3. WP-U 5 follows 4b. WP-U 5 and 6a can land before or after WP-P 3.
  - WP-P 3 is rebased onto WP-U's interface:
    - the reader-label loop iterates `uctx->l1.v[]` and looks values up with `xt_union_labels_explicit (&uctx->l2, v)`;
    - values are normalised `int64_t` values, and the uint32 domain is 0..UINT32_MAX (VAL-2);
    - the witness becomes `int64_t`. WP-P's int32-domain clamp may only be replaced by arithmetic that cannot overflow over the full `int64_t` range: no `v - range.min` and no `label + 1` without a bound check at the extremes. That clamp was WP-P's fix for a UBSan overflow, so WP-P's fatal-UBSan tests are kept and extended with int64-extreme labels;
    - `xt_union_writer_labels_cover_common_values` counts over `l2.v[]`, which is already deduplicated.
  - The final function is WP-U's skeleton:
    - step 5 tests only `final`;
    - step 6 is `xt_union_members_correspond`, the only place that compares the names and IDs of union members in ordinary code, and the only place that looks at `use_xtypes_1_3_union_assignability` (WP-U 4c). No other package adds such a test. This keeps the 1.4 rules in one function, in case they change before 1.4 is final;
    - the writer loop has no Rule B;
    - step 11 is NO_OVERLAP for non-final unions only;
    - step 12 is WP-P's per-value check, appended last as WP-P designed it (this departs from the checked result; see WP-P PTW-3). WP-P's reason-code expectations rely on that order (a pair without any common label reports NO_OVERLAP, not WIDENING); moving the check earlier would require re-deriving those tests.
  - `:4219-4227` stays deleted. K-D1(a) moves the "either discriminator is a key" test to `ddsi_xt_is_assignable_from` (`:5191`).

**C2. `xt_is_assignable_from_struct` member loops (`:4632-4851`): WP-K, WP-P and WP-V**
- What each package does:
  - WP-K removes the key-count pre-check (`:4656`), restricts `m1_k`/`m2_k` to the topic pair, deletes the non-topic branch, and makes a missing topic key member in the T2 loop (`:4848`) report KEY_DIFFERS.
  - WP-P splits `:4822-4827` and adds `m2_opt` and `DDSI_NONASSIGN_WIDENING`.
  - WP-V D6: a local topic whose type contains a derived struct with key members of its own needs `Compatibility/AllowDerivedKeys`. The matcher sees such types whatever the setting, because a remote type can always contain them. So D:B can have more keys than B, and the key rules of the topic pair have to keep the two apart.
- Checked:
  - After WP-K, the T1 presence bullet (`:4790`, `m1_k && !match` → KEY_DIFFERS) and the T2 loop (KEY_DIFFERS after WP-K) still reject `B{@key a}` against `D:B{@key b; c}` in both directions, for the topic pair only. These presence rules are what keeps D and B apart, so they must stay. Run on the WP-K prototype with the matcher change of WP-K 4: no such pair matches, as topic type or anywhere inside the topic key (WP-V D6).
  - Outside the topic key, such a `b` is a nested `@key` member present on one side only, and K-D3 applies: nested D and B are assignable both ways where the ordinary rules allow it (WP-V D8).
- Resolution:
  - Order: WP-K 1, 2 and 4, then WP-P 2.
  - The final T2 condition is `(MU && (!opt || !mutable)) || m2_k (topic only) || final`, with the widening check as a separate statement. `!mutable` is MU-1 (K-D4, WP-K 4); until that commit the first term is `!opt && MU`.
  - WP-V tests that topics with derived keys are refused by default and accepted with the setting (`derived_keys_setting`). D against B is tested as a topic type, inside the topic key and outside it (`derived_keys_assignability`).

**C3. Erased identifiers: one mechanism for WP-EQ, WP-U and WP-K**
- WP-EQ adds `uint32_t erase` bits to `xt_typeid_gen_context`, a per-check cache, and the SCC comparator of its D5(b). WP-U needs label order erased, and WP-K can use the same bits (C4).
- Erased ids are compared in one place only: the not-delimited branch of `xt_is_strongly_assignable_from`, when both sides are relaxed. They are never used for DISALLOW_TYPE_COERCION, nor in strict mode.
- Checked: `xt_is_equivalent_minimal` has three callers.
  - `:3807` is a literal shortcut before the delimited test.
  - `:4995` is a memo shortcut in `xt_is_assignable_from_view`.
  - `:5008` is the KeyHolder shortcut, which WP-K deletes.
  - A delimited writer type always reaches the structural rules, and after WP-U 1 those are order-independent. So WP-EQ's placement is sufficient.
- Resolution: there is one mechanism, and WP-EQ owns it.
  - WP-U 2 ("Add label-order erasure") lands after WP-EQ 1 and WP-U 1, and before WP-EQ 3. It adds `DDSI_XT_ERASE_UNION_LABEL_ORDER` (sort each `label_seq`) and `DDSI_XT_ERASE_DEFAULT_MEMBER_LABELS` (D2b). `ddsi_xt_relaxed_erasure (tce)` always sets both.
  - WP-U has no label-insensitive comparison of its own, and `xt_is_equivalent_minimal` stays as it is.
  - The `:5964` runtime-SCC guard is shared: `!context->erase`.
  - WP-U's recursive-union and complete-against-minimal tests are part of WP-EQ's `erased_id_complete_vs_minimal_kind` and `erased_scc_order`.
  - Erased ids never reuse stored SCC hashes; they are regenerated with the local function. WP-R therefore needs no extra hash form for them.

**C4. KeyErased/KeyHolder remnants, and K-D2(b)**
- WP-K deletes the projections, so no other package has to handle them: not the union flags at the KeyHolder shortcut (`:5007`), not the projection pointers (`:5011-5014`), and not a widening check in a KeyHolder view.
- K-D2(b) is a `DDSI_XT_ERASE_KEY_MU_FLAGS` bit in WP-EQ's relaxed relation. It ignores IS_KEY and IS_MUST_UNDERSTAND on struct members and union discriminators, in every position.
  - IS_KEY: the topic pair compares the key flags itself, and the KEY view (`xt_key_faithful_struct`) compares the key sets of everything below a key member. Ignoring the flag in the ordinary strong comparison loses nothing, inside or outside the topic key.
  - IS_MUST_UNDERSTAND: two identifiers that are equal apart from these flags mean that both sides have the same members at every depth. Nothing is left that a reader might not understand.
  - Only `xt_is_strongly_assignable_from` may use the erased identifiers. The equivalence shortcut in front of the KEY view keeps comparing the published ones; otherwise final `{@key a; b}` against `{a; b}` would match as a key member and merge instances.
  - It does not apply to DISALLOW or in strict mode, and so never towards ≤11.1.
- **Timing.** A node that sends the relaxed flag promises a fixed relation (WP-EQ §8). Once the update is out, a later release cannot erase more towards such a node without a second flag. So whatever you want in the relaxed relation has to be in the update: K-D2(b), and WP-EQ's D5(a), D6(b) and D9(b). K-D2(b) lands as WP-EQ 5a, between WP-EQ 5 and WP-EQ 6.

**C5. Union label helpers used by the key path**
- WP-K keeps `xt_union_key_arms_assignable` and `xt_key_faithful_union` (`:4527`) for the topic key only. WP-U converts them to the label index.
- Order: WP-K first, which removes `view`; then WP-U converts.
- The semantics must be kept exactly: every writer value is valid at the reader, and each reachable arm pair passes ORDINARY and then KEY. The 1.4 name and ID rules are not added there, because the ordinary rules run for the same pair. D2b (ignoring explicit labels on the default member) is irrelevant there, because such a label selects the same member anyway.

**C6. TryConstruct helpers in the matcher**
- WP-U replaces `xt_try_construct_is_use_default` (`:3919`) and `t1_disc_use_def` (`:4216`) with `xt_member_try_construct` and `t1_disc_tc`. WP-C says the matcher needs no change. WP-E relies on "the matcher treats TRIM as DISCARD".
- Resolution: WP-U owns the helper.
  - After WP-C 1, a TRIM discriminator never validates, so the TRIM branch of `xt_union_selected_reader_member` should be unreachable.
  - Treat it as DISCARD, without an assert. An `assert (0)` would turn any path that reaches assignability before validation into a debug abort on remote input, the failure class WP-V removes for `xt_expand_basetype` and VAL-7. A comment says that validation normally rejects this case. DISCARD agrees with WP-E's runtime rule (TRIM on a key or discriminator is read as DISCARD).
  - The 00 encoding maps to DISCARD (AGG-13/VAL-1 postponed; runtime TC_REJECT drops the sample, `ddsi_typebuilder.c:754-767`).

**C7. cdrstream normalize context: WP-K R-1, WP-E `normalize_in_topic_key` + `strict`, WP-C `construct_ctx` + `in_key` + `resumable`**
- All three decide "is this value in the topic key". WP-E adds a `strict` parameter, and WP-C adds a `resumable` parameter to the enum leaf functions at the same call sites: discriminator and key paths.
- Checked: the normalize state starts with `outside_key` unset (`dds_cdrstream.c:6806-6819`). Leaf ADRs inside a whole-union key carry FLAG_KEY (WP-E probe), but `ADR|UNI` and `JEQ4|STU` do not (WP-C probe). So a per-leaf flag test is right for leaves, and a path flag is needed for aggregates. The two do not conflict.
- Resolution (WP-C owns the abstraction; WP-E introduces the first part because it lands first):
  1. WP-K 0 (R-1) lands first: `outside_key` starts as true for a union topic whose discriminator is not a key (K.2, R-1).
  2. WP-E 8 introduces `enum normalize_leaf_role { LEAF_DATA, LEAF_TOPIC_KEY, LEAF_DISCRIMINATOR }` in place of `bool strict`.
     - The role comes from `normalize_leaf_role (st, insn)`: TOPIC_KEY if `cdr_kind != DATA || (!outside_key && (insn & FLAG_KEY))`. Discriminator call sites pass DISCRIMINATOR.
     - `bitmask_mask_unknown (role, tc)` replaces `(strict, tc)`.
  3. WP-C 4 adds `in_key` and the `construct_ctx_enter_*` helpers, which replace `:5642-5643` and `:6116-6124`. It stays a no-behaviour-change commit.
     - For a leaf with its own ADR the FLAG_KEY test stays as it is: the members of a keyless key struct carry the flag too. `in_key` must not be added there. In `@key S s` with `S {@key long a; E e;}` the state is `in_key` at `e`, but `e` does not act as a key. The extra term `(st->in_key && !st->outside_key)` is only for places without such a flag: the discriminator, and union cases without an ADR (JEQ4).
     - A discriminator can be in the topic key too, and 4a needs to know. The FLAG_KEY in its op does not tell: `@key` on a discriminator outside the topic key sets it as well. Test the state on entry to the union: in the topic key if `cdr_kind != DATA || (!outside_key && ((insn & FLAG_KEY) || in_key))`. `normalize_uni` switches to the state of the arm, with `outside_key` set, before it reads the discriminator, so the result has to be computed first and passed along.
     - It passes the same role to `read_normalize_enum*` and derives `resumable = role != LEAF_DISCRIMINATOR`.
     - Bitmask leaves never record a failure, so their functions need no `resumable`, and their signatures change only once, in WP-E 8.
  4. The read-side `construct_ctx` set up at the top of `dds_stream_read_impl` must reproduce R-1: `outside_key` true for a union topic whose discriminator is not a key, for data. Otherwise WP-C's check-only re-walk would disagree with normalize for union topics.
  5. WP-C's `check_only` guards also cover WP-E's masking store (`normalize_store_uint_value`, made alignment-safe by WP-E 6).
- One gap that nobody owns, resolved here: WP-E's O1 (USE_DEFAULT on a key enum or bitmask zeroes a key). WP-E had assigned it to WP-K; this moves it to WP-C, as its own commit **WP-C 4a** right after WP-C 4 (which changes no behaviour and so cannot carry it): in the topic key, any construction failure is DISCARD, whatever the TryConstruct: for enums, bitmasks, bounded strings and sequences alike, and for a discriminator in the topic key. A `@key` discriminator of a union outside the topic key keeps its TryConstruct. Its tests: a key enum and a key bitmask with USE_DEFAULT and an out-of-range value are dropped (XCDR1 and XCDR2), and outside the key the enum still defaults and the bitmask is masked. The same for a key string and a key sequence beyond the bound. WP-C and WP-E record the ownership change. Decided in §5 (X4).

**C8. `stream_normalize_delimited_members` / `appendable_required_tail` (`dds_cdrstream.c:6183-6266`): WP-C UNION-11, WP-P PTW-2(a), WP-K R-1**
- The conflict is textual only.
- The semantics compose:
  - UNION-11 changes `union_case_may_be_omitted` (`:1005-1008`), and detection stays at `:6240`.
  - PTW-2(a) adds `prevent_widening` to the `required` expression (`:6204-6206`).
  - R-1 relies on that function's existing `outside_key` term.
  - WP-K 4 (K-D4) removes FLAG_MU from the same `required` expression and changes the start value of `required_end` (`:6186`). It lands after WP-P 1.
- Order: WP-C 3, then WP-P 1 (either order works).
- Checked against WP-C's `normalize_flags` invariant ("flags only add ERROR exits"): PTW-2(a) and WP-P's private EXACT_TYPE bit (D4(b), §5.2) add only ERROR exits. WP-C's check-only re-walk with flags = 0 therefore stays valid, and the plumbing of the sertype flags that WP-C §8 keeps in reserve is not needed.

**C9. `dds_stream_get_ops_info*` and the optimiser: WP-V AGG-5, WP-E CON-1, WP-C UNION-4, WP-V REP-14**
- What each package does:
  - WP-V changes the `ops_end` accounting (`:1344-1366`) and bounds the metadata parsers.
  - WP-E excludes partial bitmasks from `opt_size` (`:1064`, `:1087`).
  - WP-C adds TC-placement validation and removes TC_TRIM from the discriminator representation rule (`:1265-1271`).
  - WP-V's `descriptor_supported_reprs` runs this analysis on generated ops.
- Order: WP-V 1-2, then WP-E 7, then WP-C 1-2, then WP-C 7, then WP-V 14.
- WP-V's xtests cross-check (`src/tools/idlc/xtests/main.c:90`) guards the WP-C changes to that analysis.

**C10. The set of types on which TRIM is valid (UNION-4 and CON-1)**
- TRIM is valid on strings, sequences and maps, and on arrays whose innermost element is one of those. It is not valid on bitmasks (your decision), nor on enums, primitives, aggregates and discriminators.
- WP-C owns the rule and its tests:
  - the dynamic API and dyntypelib refuse TRIM on a bitmask, as idlc already does;
  - the member flags of received types stay lenient under WP-C D2(0), and `typebuilder_tc_for` reads bitmask TRIM as DISCARD;
  - for an array, the member flags and the element flags need not agree, because deployed idlc emits TRIM on the member and DISCARD on the alias element for a typedef'd array.
- WP-E's runtime code still reads a strict TRIM (key or discriminator) as DISCARD, for descriptors generated earlier.
- `annotate_try_construct` (`libidl/src/annotation.c:1066-1130`) is owned by WP-C (declarator branch, unbounded TRIM).

**C11. idlc generator files**
- Edits by file:
  - `descriptor_type_meta.c`:
    - WP-U: `add_union_case` (label sort, and VAL-2);
    - WP-R: `get_scc_type_hash`, `seq_size_*`, and the dependencies at `:2196-2224`;
    - WP-C: `get_array_element_flags`, and the member flags in `get_struct_member_flags` and `get_union_case_flags`;
    - WP-EQ: the minimal type flags at `:1197-1198` and `:1229-1230`.
  - `libidlc__descriptor.c`: WP-C (`:568-622`, `:1330-1352`, `:1934-1994`), WP-V (`:1615`, `:2873-2877`, `:3402-3417`, `:3650-3698`).
- All hunks are disjoint.
- The commits that change emitted ids (WP-U 3, WP-R 6 and 8, WP-EQ 8, WP-C 11, WP-V 12) are all in the update. Whichever lands second re-derives the fixed vectors it affects. To keep that rare, WP-R's R.idl vectors contain no unions, and WP-EQ's pinned hashes use types without out-of-order unions or recursion.

**C12. idlc options and warnings** (`idl/processor.h:63-83`, `idlc.c:521-622`)
- These are append-only and do not conflict (list in §2).
- There are two new `-f` options, `legacy-union-label-order` (WP-U D2) and `legacy-minimal-type-flags` (WP-EQ D7), next to the existing `legacy-union-member-ids`. They are independent: a type that several changes affect needs each option to keep its old id.
- Derived keys: idlc refuses them unless it is given its own option `-f derived-keys` (changed by the user 2026-12-15: idlc must not depend on the Cyclone configuration). At run time the setting in ddsi decides, at topic creation (WP-V D8).
- There is no option that keeps the old ids of recursive types (WP-R D1), of types with TRIM on an anonymous array (WP-C D3), or of `@hashid("")` members (use `@id(0x098C1DD4)`).
- WP-E edits `xt_valid_enum_values` and `xt_valid_bitmask_positions`; only WP-V edits `xt_valid_type_flags`.

**C13. Non-assignability reason codes and the diagnostic path**
- New codes:
  - WP-E: `LITERAL_VALUE_DIFFERS`, `LITERAL_NAME_DIFFERS`;
  - WP-U 4b: `CASE_MEMBER_DIFFERS`;
  - WP-P: `WIDENING`.
- Placement: all go before `DDSI_NONASSIGN_UNKNOWN` (`ddsi__typewrap.h:98-116`), with a string in `ddsi_typelib.c:3660-3683` and a case in `xt_nonassign_format_detail`.
- Checked: the enum is internal; only tests use it.
- `struct xt_nonassign_path.label` is `int32_t` (`ddsi_typewrap.c:127`). WP-U widens the argument (`:3445`) to `int64_t`, and WP-P adds `label_valid`.
- Resolution: WP-U 1 widens the field and also adds `label_valid`, so that its MISSING_CASE paths can print the label. WP-P reuses both.
- WP-EQ extends the existing WR_TYPE_NOT_DELIMITED detail text for strict mode; it adds no code.

**C14. Validation-function policy: unsorted union labels are accepted (WP-U D1), unsorted enum literals are rejected (WP-E ENUM-2b)**
- The difference is justified by what has been deployed:
  - every Cyclone idlc emits unsorted union labels;
  - idlc, Python and C++ have always sorted enum literals; only the dynamic API (11.0.0+) and XML (11.1.0+) do not.
- Both stay as designed.
- Logging:
  - ENUM-2b rejection: GVWARNING naming 7.3.4.5 (WP-E D2);
  - unsorted labels: GVTRACE, because they are ubiquitous.
- ENUM-2b rejects outright and lands together with ENUM-2a, ENUM-1 and VAL-17 (§3.3). A mode that warns but still accepts unsorted literals would need an order-independent comparison, which WP-E does not design (WP-E D3).

**C15. Dynamic type API (`src/core/ddsi/src/ddsi_dynamic_type.c`): WP-E, WP-V, WP-C**
- Edits:
  - WP-E: sort at completion (`:266-284`);
  - WP-V: the extensibility mark pass (`:68-73`), `set_extensibility` (`:707`), the IDs (`:785`, `:899-903`), names, and `set_hashid` (`:1238`);
  - WP-C: `set_try_construct` with TK_ARRAY (`:1272-1322`) and sticky errors.
- The edits are textual only, with one semantic link. WP-C makes the public wrappers' errors sticky (`dds_dynamic_type.c:457-471`). That fits WP-V's refusals, which return BAD_PARAMETER. Only WP-V's optional warning commit 11a must return OK with a GVWARNING and must never set `type->ret`.

**C16. `ddsi_qosmatch.c`**
- WP-EQ 2 adds a parameter for the strong-assignability mode to `ddsi_qos_match_p` and `ddsi_qos_match_mask_p`, and passes it on at `:268`. WP-R's S6 adds a failure-state test before `type_pair_has_id` (`:125-128`, `:223`). WP-U 4c copies the reader's setting for the 1.3 union rules into the `tce` at `:242-251`. The hunks are disjoint.
- The DISALLOW branch (`:253-259`) does not change. It compares published ids and never waits for TypeLookup.

**C17. Detecting older Cyclone peers**
- Only WP-EQ needs it, and it uses one bit: `DDSI_CYCLONE_FL_RELAXED_ASSIGNABILITY`, bit 7 of the flags in the Cyclone version-info PID. Checked: bit 6 is the only Cyclone flag in use (`ddsi__plist.h:93`), so bit 7 is free.
- WP-R needs no flag (clean break) and WP-D needs none (TCE-13 uses the vendor id).
- Four packages edit `ddsi__cfgelems.h`: WP-EQ 2, WP-R 2, WP-D 3 and WP-V 20. Regenerate the outputs after each rebase; never merge them by hand.

**C18. DISALLOW_TYPE_COERCION stays exact**
- A reader with DISALLOW matches a writer only if the published Minimal ids are equal, as today. Every change of emitted ids therefore also separates code generated before and after the update under DISALLOW, until both are regenerated. This concerns N/H types, resorted labels, recursive types, TRIM on anonymous arrays, `@hashid("")` members, and dynamic and XML types whose malformed TypeObjects are corrected (§3.2, items 1 to 6).
- WP-P's argument for D4(b) (a DISALLOW writer never omits an appendable tail, because its type is identical) holds literally.
- The CHANGELOG entry states this once, for all packages.

**C19. Order of WP-U 6b relative to WP-C 3 (UNION-5 and UNION-11)**
- This is a hard order: 6b may land only with or after WP-C 3. Checked: `union_case_may_be_omitted` is XCDR2-only (`dds_cdrstream.c:1005-1008`).

**C20. Shared test files**
- Conflicting edits:
  - `src/core/ddsc/tests/typewrap.c`: seven packages add tests (WP-U, WP-K, WP-E, WP-P, WP-EQ, WP-V, WP-C), and WP-R changes some;
  - `cdrstream.c` and `CdrStreamTryconstruct.idl`: WP-E's t8/t9 rows against WP-C's `TC2` module and its changed `tryconstruct` rows (6b, 6e and 6f, `:6190-6198`) and `tryconstruct_nested_seq` f7 (`:6480`);
  - `dynamic_type.c`: WP-C (`:715`), WP-E (`:379-455`), WP-V (extensibility, IDs, names);
  - `src/core/ddsi/tests/plist_leasedur.c`: WP-EQ's SPDP tests and WP-R's injected participant;
  - the xmltype `CMakeLists.txt` `add_subdirectory` lines.
- Semantic effects of WP-EQ 2 on other packages' tests:
  - direct calls of `ddsi_xt_is_assignable_from` gain the mode argument;
  - a test that injects a remote Cyclone participant gets the strict relation unless it sends the flag.
- Resolution is in §6: each IDL change gets its own module, and existing expectations are edited only by the package that owns the behaviour. Moving new typewrap tests into per-area files departs from every package's test plan, so it is a decision (X7, §5.2); without it, packages add to `typewrap.c` as planned and the conflicts are textual.

**C21. Release notes in `CHANGELOG.rst`**
- All packages have something to report under "Limitations on backwards compatibility" (`CHANGELOG.rst:9`).
- Resolution: one consolidated entry for the update, drafted from §3.2 and the table in §4. Each commit adds its own line. The changed match decisions form one list (X1).

**C22. Python and C++ runtime scope**
- Several packages assume that every reader normalizes through cdrstream. Per WP-E §3, cyclonedds-cxx readers do not call `dds_stream_normalize`. Python readers do (`clayer/pysertype.c:195`), but then deserialize in Python.
- Consequences:
  - CON-1, CON-2, UNION-11, R-1, PTW-2(a) and UNION-5 do not apply to C++ readers.
  - C++ readers do have a completeness check of their own, and it goes by the annotation instead of the role. `cdr_stream::check_struct_completeness` (cxx `cdr_stream.cpp:140-155`) fails the read if a member with `must_understand || is_key` is missing, and for a nested type outside the topic key `is_key` is the annotation. So a C++ reader with a `@key` member outside the topic key that the writer lacks matches and then loses every sample. That happens today for mutable members, and K-D3 extends it to all positions. K-D4 does the same for a reader-only `@must_understand` member. (Run against the existing cxx build, mutable and appendable, XCDR1 and XCDR2.) With `Compatibility/AllowDerivedKeys`, a nested derived struct with its own key is one more such case: a C++ reader of nested D matches a writer of nested B and loses every sample, where a C reader gets them (run on the WP-K prototype).
  - cyclonedds-cxx therefore needs a change together with WP-K 2, so that the check requires only members that act as a key, and with WP-K 4, so that must_understand alone does not make a member required. `Regression.cpp` (`mutable_tests`) pins the must_understand half.
  - **Done 2026-12-14** (cxx branch `key-completeness`, two commits: "Require only members that act as a key when reading", "Do not require the reader's must-understand members"). Design: static `is_key` flags are a role only when every ancestor is a key, and structs reached through a union case, a typedef or recursion are read with their own root, so the role is tracked in `cdr_stream` while reading (struct depth, key depth and the role of the current member; no stack, so no new recursion limit). The outermost struct is on the key path; a nested struct is on it if its parent is and the member it came through is a key; below the outermost level all members of a keyless struct count, except in key-only reads, which visit only the key members. A union case is outside the key, unless the union is a key member and its discriminator is not a key: idlcxx emits a call to `cdr_stream::union_case_in_key()` in the read function of such unions (code from older idlcxx treats all cases as outside the key, which cannot lose a matched sample because the core refuses those writers). Changes the libddscxx ABI (new members of `cdr_stream`). Side effect: an absent `@optional @must_understand` member no longer fails the read.
  - Derived keys need two more changes in the bindings: `isKeyless()` in C++ and the merging of annotations in Python (WP-V 22 and 24).
  - The Python deserializer must cope with the inputs that newly pass normalize:
    - an omitted appendable case under XCDR1 (UNION-11);
    - an absent key member in a union-topic case (R-1);
    - a defaulted or truncated case (UNION-5).
- Owner: WP-C. Before WP-K 0 (R-1), WP-C 3 and WP-U 6a/6b are merged, WP-C probes the Python deserializer with these three inputs. They are built by a C writer on a core that has the change (for UNION-11, a hand-built XCDR1 sample) and read by a cdds-py reader on the same core.
  - If any of them fails, a cdds-py commit "Deserialize union and key inputs that normalize now accepts" ships in the update, with these cases as its tests.
  - If all pass, the probe becomes the cdds-py test listed in §6 and no code change is needed.
- Tracked in §6, and as a C++ follow-up in §5.3.

### 2. Shared infrastructure

| Item | Kind | Owner (introducing commit) | Users |
|---|---|---|---|
| `struct xt_union_labels` + `xt_union_label_value`, `_labels_init/fini/explicit/select/same_set/common`; `xt_union_disc_value_valid (int64_t)`, with the uint32 domain 0..UINT32_MAX | typewrap helpers | WP-U 1 (the uint32 domain with WP-U 7) | WP-U; WP-K key path (`xt_union_key_arms_assignable`, `xt_key_faithful_union`); WP-P 3 (cover counting, witness) |
| `enum xt_try_construct` + `xt_member_try_construct` | typewrap helper | WP-U 1 | WP-U, WP-P (D2), WP-C (CON-2 matcher side if needed) |
| `xt_nonassign_path.label` widened to `int64_t`, plus `label_valid` | diagnostics | WP-U 1 | WP-U (MISSING_CASE), WP-P (witness) |
| `xt_union_members_correspond`, `xt_union_member_id_is_index`; reason code `DDSI_NONASSIGN_CASE_MEMBER_DIFFERS` | typewrap, reason code | WP-U 4b | WP-U only (C1) |
| Reason codes `DDSI_NONASSIGN_LITERAL_VALUE_DIFFERS`, `_LITERAL_NAME_DIFFERS` | reason codes | WP-E 5 | WP-E |
| Reason code `DDSI_NONASSIGN_WIDENING` | reason code | WP-P 2 | WP-P 2/3 |
| `DDSI_NONASSIGN_DIFFERENT_EXTENSIBILITY` from `xt_expand_basetype` instead of an assert | reuse | WP-V 10a | WP-K (topic-key base expansion) |
| `erase` bits in `xt_typeid_gen_context`, `xt_erased_minimal_id`, cache, `xt_typeid_gen_node_stored_scc_cmp`; `ddsi_xt_relaxed_erasure (tce)` | strong assignability | WP-EQ 1; WP-EQ 3 (`ddsi_xt_relaxed_erasure`) | REP-8, REP-10, TCE-8; `DDSI_XT_ERASE_UNION_LABEL_ORDER` / `_DEFAULT_MEMBER_LABELS` (WP-U 2); `DDSI_XT_ERASE_KEY_MU_FLAGS` (WP-EQ 5a, K-D2(b)) |
| `enum ddsi_strong_assignability`, as a parameter from `topickind_qos_match_p_lock` to the assignability context; `proxypp->relaxed_assignability` | matching | WP-EQ 2 | WP-EQ; the tests of every package that call the matcher directly (C20) |
| `DDSI_CYCLONE_FL_RELAXED_ASSIGNABILITY (1u << 7)` | version-info flag in SPDP | WP-EQ 2 (definition), WP-EQ 6 (sent) | WP-EQ |
| `enum normalize_leaf_role`, `normalize_leaf_role()`, `bitmask_mask_unknown()` | cdrstream | WP-E 8 | WP-C 4 (`resumable`, enum leaves), WP-C 4a (O1) |
| `struct construct_ctx` (`in_key`, `outside_key`), `construct_ctx_enter_adr/_arm/_may_contain`; `normalize_state.{in_key, tc_failed, check_only}`; `dds_stream_value_construct_fails` | cdrstream | WP-C 4/6/7 | WP-C; must keep R-1's initial state (WP-K 0) on both the normalize and read sides |
| Initial `outside_key` for union topics (`union_value_adr`) | cdrstream | WP-K 0 (R-1) | WP-E (role), WP-C (ctx) |
| `bitmask_covers_holder()` + the BMK rule in `dds_stream_check_optimize1` | cdrstream | WP-E 7 | a possible enum pre-pass (O7, unowned) |
| Alignment-safe 8-byte store in `normalize_store_uint_value` | cdrstream | WP-E 6 | WP-E masking, WP-C USE_DEFAULT |
| `appendable_required_tail (…, prevent_widening, …)`; under D4(b), `DDS_STREAM_NORMALIZE_PRIVATE_FLAG_EXACT_TYPE (1u << 31)` in the new non-installed `src/core/cdr/src/dds__cdrstream.h`, derived by the default sertype for DISALLOW readers (§5.2, WP-P D4) | cdrstream, private | WP-P 1 | WP-P; a later REQUIRE_FULL_CONSUMPTION change |
| `typebuilder_tc_for (flags, type, role)`, `xt_tc_valid_for (t, flags, role)` | typebuilder / typewrap | WP-C 1-2 | WP-C, dynamic API, dyntypelib |
| `ddsi_typeobj_seq_serializeLE` (DDS_EXPORT) | typewrap, exported | WP-R 6 | library and idlc (libidl links ddsc) |
| SCC predicates (member / identifier / either) | typewrap | WP-R 3 | WP-R; WP-V keeps member-only at `:5780` |
| `enum ddsi_type_pair_failure` in `ddsi_type_pair` (installed header) | ddsi structs | WP-R 4 | WP-R; TCE-2 later |
| `ddsi_type_walk_hash_deps_locked` | typelib | WP-R 8 | RES-9 |
| `XT_MEMBERID_MAX`, `xt_typeid_disc_is_primitive`, `xt_valid_struct_members`/`_union_members`, `xt_valid_struct_inheritance` | typewrap validation | WP-V 4-11 (`xt_valid_struct_inheritance`: WP-V 10b) | WP-V; WP-R may reuse the primitive test |
| `ddsi_vendor_mask_bit`, `ddsi_vendor_in_mask`, `DDSI_VENDORID_MASK_BIT/_MAX_MINOR` | ddsi vendor | WP-D 2/3 | WP-D |
| PID `DDSI_PID_CYCLONE_READER_FAVOURS_SSM` (0x801e); `DDSI_PID_TYPE_OBJECT_V1` (0x72, never sent by Cyclone, which constrains TCE-12) | PIDs | WP-D 1 | WP-D; any future TCE-12 |
| Local QoS entry for the 1.3 union rules, `dds_qset_`/`dds_qget_xtypes_1_3_union_assignability` | QoS, API | WP-U 4c | WP-U |
| idlc: `-f legacy-union-label-order` (`idl_config.legacy_union_label_order`), `IDL_WARN_UNION_LABEL_ORDER` / `-Wno-union-label-order` | idlc options | WP-U 3 | C and C++ (through libidl) |
| idlc: `-f legacy-minimal-type-flags` (`idl_config.legacy_minimal_type_flags`, WP-EQ D7(a)) | idlc option | WP-EQ 8 | C and C++ (through libidl) |
| idlc: `IDL_WARN_TRIM_TYPEDEF_ARRAY` / `-Wno-trim-typedef-array` (WP-C D8(a)) | idlc warning | WP-C 11 | C and C++ |
| idlc: `IDL_WARN_UNSUPPORTED_DATA_REPRESENTATION`, `IDL_WARN_HASHID_EMPTY` (WP-V D4), `IDL_WARN_NESTED_DATA_REPRESENTATION` (WP-V D7); `IDL_WARN_ILL_FORMED_NAME` only if WP-V 11a ships first | idlc warnings | WP-V 11a, 12-14 | C and C++ |
| idlc: `-f derived-keys` (WP-V D8, changed 2026-12-15) | idlc option | WP-V 21 | C, C++ and idlpy (checked by libidl) |
| `DDS_PLM_FLAG_BASE_NOT_KEY` in `dds_opcodes.h` | descriptor ops | WP-V 19 | libidlc, typebuilder, cdrstream, disassembler |
| `ddsi_type_check_local_use`, called once in `dds_create_topic_impl` | typelib, ddsc | WP-V 20 | topic creation |
| libidl `idl_effective_data_representations` (IDL_EXPORT); `dds_stream_supported_data_representations` gets DDS_EXPORT | exports | WP-V 13/14 | libidlc, idlcxx, optionally idlpy |
| libidl grammar `T a @try_construct(X) [N]`, `idl_declarator.elem_try_construct` (appended field), and the shared helper for the try_construct modes of an array | libidl | WP-C 9 | `descriptor_type_meta.c`, libidlc, idlcxx |
| dyntypelib attribute `arrayElementTryConstruct` | XML | WP-C 10 | xmltype |
| Configuration: `Compatibility/StrictAssignability` and `Compatibility/AllowDerivedKeys` are new; `IgnoreTypeInformation` becomes STRING; RES-6 description text | cfgelems plus regenerated docs | WP-EQ 2, WP-V 20, WP-D 3, WP-R 2 | — (regenerate after every rebase) |

`StrictAssignability` and `AllowDerivedKeys` are the only new configuration options. The further options considered under WP-V D1(c) and WP-EQ D7(b) are rejected.

### 3. Dependencies and landing order

**3.1 Hard dependencies** ("A → B" means A must land before B)
- WP-K 0 (R-1) → WP-K 1 → WP-K 2. R-1 also comes before any WP-C cdrstream commit.
- WP-V 1-2 (AGG-5) → WP-E 7 → WP-C 1/2/7 → WP-V 14.
- WP-E 6 → WP-E 8 → WP-C 4 → WP-C 4a (O1); WP-C 4 → WP-C 6 → WP-C 7 → WP-C 8 → WP-C 10; WP-C 9 → WP-C 10.
- WP-C 1 → WP-C 2 → WP-C 10. WP-C 9 and 10 → WP-C 11.
- WP-C 3 (UNION-11) → WP-U 6b.
- WP-K 2 → WP-U 1 → WP-U 4a → WP-U 4b → WP-U 5. WP-U 4b → WP-U 4c. WP-C 1 → WP-U 5. WP-U 1 → WP-U 6a and WP-U 7.
- WP-U 4b and WP-P 2 → WP-P 3. WP-K 1/2 → WP-P 2. WP-K 2 and WP-P 1 → WP-K 4 → WP-P 2.
- The cxx completeness change (C22) → WP-K 2 and WP-K 4. Its `@key` half can land at any time; it fixes lost samples that occur today.
- WP-E 2 → WP-E 3 → WP-E 5, and WP-E 3 → WP-E 4 (VAL-17 sits in the loop that WP-E 3 rewrites). ENUM-1 is correct only on sorted literals, so all four go together.
- WP-EQ 1 and WP-U 1 → WP-U 2 (label-order erasure). WP-EQ 1, WP-EQ 2 and WP-U 2 → WP-EQ 3 → WP-EQ 4 and 5 → WP-EQ 6 → WP-EQ 8. WP-EQ 5a (K-D2(b)): after WP-EQ 3 and WP-K 2, before WP-EQ 6 (C4).
- WP-EQ 6 → WP-U 3, so that code generated with and without sorted labels matches between updated nodes from the moment the sort lands.
- WP-R 2 → WP-R 6; WP-R 3 → WP-R 4; WP-R 3 → WP-R 7; WP-R 3 and 6 → WP-R 8. WP-R 7 must not be released without WP-R 6.
- WP-V 3 → 4; WP-V 9 and 10a → 10b; WP-V 13 → 14. WP-V 18 → 19 → 20 → 21. 18 and 10b change the same condition in `xt_validate_impl` (keep both changes). WP-K 1, 2 and 4 → the D-against-B tests of WP-V 20, which pin the final rules. cxx 22 and cdds-py 24 → the release that contains WP-V 20. cxx 15 → WP-V 14; WP-V 13 → cxx 16. WP-V 11b is rebased over WP-U's union validation (WP-U 7).
- WP-D 1 → 2 → 3.
- cdds-py ships its side in the same release as the C side: WP-U 8 with WP-U 3 and 7; WP-EQ 9 with WP-EQ 8; cdds-py 17 with WP-V 13; cdds-py 24 no later than WP-V 20; the cdds-py serializer fix for arrays of typedef'd arrays with WP-A 4.

**3.2 One release**

All changes that affect matching or the wire land in one release, the update. Staging them over two releases, a tolerant R1 and an emitting R2 (decision X2), is rejected: users would face two rounds of changes, and the first would need transitional code (two SCC hash schemes, refusal rules) that the second removes.

- Commits still land one by one, in the order of 3.1 and 3.3.
- Commits that change neither match decisions nor the wire may land on master at any time, also in an 11.x minor before the update. The packages name these:
  - WP-K 0, WP-P 1, WP-E 6, WP-C 4 (after WP-E 8), WP-C 6 (after WP-C 4), WP-C 9, WP-EQ 1 and 7, WP-V 1 and 2, cxx 15 and 23, cdds-py 24;
  - WP-V 11a (warnings for VAL-16), which is only useful in such a minor.
- Two more groups qualify by that rule, but the packages place them in the update, so that all changes in behaviour are announced together: commits that change what a writer accepts or a reader gets (WP-E 7 and 8, WP-C 3, 4a, 7, 8, 10), and commits that refuse IDL or local types that worked before (WP-C 2, WP-V 7, 11b, 14). The fixes for lost samples (WP-K 0, WP-P 1) need not wait.
- Once the first commit that affects compatibility is on master, the next release from master is the update. If you want an 11.x minor after that point, it needs its own branch.

**What breaks against ≤11.1.** "Strong position" means a final type used as a member of a final or appendable struct, or as a collection element.

1. **`@nested` and `@autoid(HASH)` (REP-8). This is the widest break.** Regenerated code stops matching for every topic that has a final struct or union with one of these annotations in a strong position. That is ordinary IDL: `@nested` on a helper struct is common, and final is idlc's default extensibility.
   - No match on either side, with incompatible-QoS policy 24 on both.
   - Code that is not regenerated keeps its ids and keeps matching.
   - `-f legacy-minimal-type-flags` keeps the old ids in generated C and C++ code (WP-EQ D7, decided). Dynamic, XML and Python types, and topics made with `dds_create_topic_descriptor`, change as soon as the library or package is upgraded, and have no such option.
2. **Recursive types (RES-1, RES-3).** No match on either side and no status. Only 11.1.0 has them. C and C++ code generated by 11.1.0 must be regenerated before it can create such a topic on the update.
3. **Final unions with a multi-label case declared out of value order (UNION-1).** As a topic type or in a mutable struct the match is one-sided; in a strong position there is none on either side. `-f legacy-union-label-order` keeps the old ids (WP-U D2).
4. **TRIM on an anonymous array (CON-4),** if the struct or union with that member is in a strong position: no match on either side. No option keeps the old ids. Expected to be rare.
5. **`@hashid("")` members (REP-15).** No match on either side. `@id(0x098C1DD4)` keeps the old member id.
6. **Dynamic and XML types with malformed TypeObjects:** enums and bitmasks built out of order (ENUM-2), and structs with conflicting extensibilities (AGG-8, VAL-7). The update refuses the old form and emits a correct one.
7. **A topic type that nests a type with `@data_representation` (REP-13).** Rebuilt readers no longer match old writers that use an excluded representation.
8. **Changed match decisions without changed ids.** The 1.4 union rules, the key rules, prevent_type_widening, ENUM-1 and the others in the match-decision rows of §4. The match is one-sided for the pairs concerned (X1). Strong assignability is the exception: it is strict towards ≤11.1, so both sides agree.
9. **DISALLOW_TYPE_COERCION.** Any difference in Minimal ids (1 to 6) anywhere in the topic type prevents the match, not only in a strong position.
10. **At home, without a peer:** types with duplicate or reserved member names (VAL-16), invalid TRIM in XML and dynamic types (UNION-4), types that the C binding cannot encode (REP-14), and derived structs with key members of their own (AGG-8) can no longer be used to create a topic. For derived keys, `Compatibility/AllowDerivedKeys` brings them back. A few of those types then have another key than before (WP-V §4).
11. **Arrays of typedef'd arrays in XCDR2 (WP-A).** Regenerated C code and all dynamic types nest them, and ≤11.1, C++ and older Python flatten them. TypeIds do not change, so the endpoints match, and the reader drops the samples or delivers wrong values. XCDR1 sample bytes do not change. `-f legacy-flat-typedef-arrays` keeps the old encoding in generated C code, and the flag `DDS_TOPIC_DESCRIPTOR_LEGACY_FLAT_TYPEDEF_ARRAYS` of `dds_create_topic_descriptor_with_flags` in descriptors built from type information (added by the user 2026-12-15). Code that is not regenerated also keeps it.

One change loses efficiency, not data: an old writer does not recognise the new SSM flag and serves an updated reader without SSM where the SSM address comes from a network partition (TCE-13).

One existing break deserves a line in the release notes, because identical IDL is affected: a final struct with a `@key` member, nested in a strong position, does not match between 0.10.x and 11.x, in either direction. The update does not change that (K.4).

Everything else keeps its ids and its match decisions, and works in a mixed system as before.

**3.3 Commit and PR series**

One ordered series. Commits within a PR are in landing order unless stated otherwise. "(any time)" marks commits that can also go to master earlier (3.2). The other commits are part of the update.

1. **PR "independent fixes"**, any order between packages:
   - WP-V 1, 2 (AGG-5; any time), 5 (AGG-12), 6 (VAL-15), 7 (REP-16), 8 (VAL-6), 3 then 4 (VAL-7), 9 and 10a then 10b (AGG-8);
   - WP-R 1 (TCE-5), 2 (RES-6);
   - WP-D 1 (TCE-13), 2, 3 (RES-11). WP-D 1 must be built in SSM and non-SSM configurations before review;
   - WP-E 1 (VAL-11);
   - WP-EQ 7 (`-n` help text; any time);
   - cxx 15 (null guards; any time).
2. **PR "construction runtime"** (cdrstream, strictly in this order):
   - WP-K 0 (R-1; any time);
   - WP-E 6 (any time), 7, 8;
   - WP-C 1, 2, 3;
   - WP-P 1 (any time);
   - WP-C 4 (any time after WP-E 8), 4a (O1), 6 (any time after WP-C 4), 7;
   - then the idlc side: WP-C 9 (any time), 8, 10;
   - the cdds-py deserializer commit from C22, if WP-C's probe shows it is needed.
3. **PR "enums"**: WP-E 2, 3, 4, 5 (ENUM-2a, ENUM-2b, VAL-17, ENUM-1).
4. **PR "key and union matching"**:
   - the cxx completeness change (C22);
   - WP-K 1, 2, 4 (MU-1 and K-D4);
   - WP-U 1, 4a, 4b, 4c (the reader setting for the 1.3 union rules), 5, 6a, 6b (6b after WP-C 3 from PR 2), 7 (VAL-2);
   - WP-P 2, 3;
   - WP-V 11b (VAL-16).
5. **PR "strong assignability"**: WP-EQ 1, 2; WP-U 2; WP-EQ 3, 4, 5; 5a (K-D2(b)); WP-EQ 6, which starts sending the flag.
6. **PR "recursive types"**: WP-R 3, 4, 6, 7, 8.
7. **PR "changed identifiers"**, with the cdds-py PRs:
   - WP-U 3 (label sort, option, warning) with WP-U 8;
   - WP-EQ 8 (N and H out of Minimal, option) with WP-EQ 9;
   - WP-C 11 (TRIM on arrays);
   - WP-V 12 (REP-15).
   - Re-derive the fixed vectors that each affects, also those of PR 6.
8. **PR "data representations"**: WP-V 13, 14 with cxx 16 and cdds-py 17.
9. **PR "derived keys"**: WP-V 18, 19, 20, 21, with cxx 22, 23 (any time) and cdds-py 24 (any time). After PR 4. It belongs in the update: refusing such topics in a later release would be a second break (X3).

PR 3 does not depend on the others. PR 4 needs PR 2 (WP-C 1 and 3, R-1), PR 5 needs PR 4, PR 6 needs WP-R 2 from PR 1, PR 7 needs PR 2 (WP-C 10) and PR 5, PR 8 needs PR 2 and cxx 15, and PR 9 needs PR 4.

10. **PR "arrays of typedef'd arrays"**: WP-A 1 to 7, with the cdds-py serializer fix and the cxx generator fix. After PR 2 (WP-C 10), and before PR 7, so that WP-C 11's array TRIM tests see the final ops. WP-A 2 and 3 can land at any time.

Later: RES-9 (WP-R 9, after 8), TCE-2 (on WP-R's S6), REQUIRE_FULL_CONSUMPTION (WP-P 4).

**Found while implementing PR 4 stage 1 (2026-12-14).** All pre-existing; each needs its own fix and test. F1 to F4 and F6 are done in PR 4 stage 3; F5 waits for PR 6:
- F1 (cxx, idlcxx): `generate_member_properties` (`src/idlcxx/src/streamers.c`) evaluates `must_understand(type_spec)`, which is false for members of a named type (struct, typedef, `sequence<struct>`), so C++ writers never set the must-understand flag on the wire for them. Likely `must_understand(decl)`.
  - Done (cxx 437ec4e): `must_understand(decl)`. Key members still get the flag only from an explicit annotation, as in C (left off because RTI rejects it on keys) and cdds-py.
- F2 (cxx): in key mode the writer serialises no members of a keyless struct reached through a typedef, a union case or recursion, so the key and key hash of such topics are wrong (16 instead of 40 bytes in the probe). Fixing it changes C++ key hashes for those types: release note.
  - Done (cxx bd4223d, with 5f48c9d first: writing any topic with a union key member threw in the maximum-size pass, and that pass also mishandled bounded sequences, optional, external and recursive members; it now uses the type alone). The release note is in the commit body: cxx has no changelog file.
- F3 (cxx): in XCDR1 the reader treats an empty mutable member as absent; a key-mode round trip of a mutable struct holding an appendable keyless typedef'd struct fails.
  - Done (cxx 59aee1b). The same bug was in XCDR2. The reproduction above no longer applies after F2; the lasting test uses an empty final struct.
- F4 (core): `dds_lookup_instance` on a reader whose data representation is XCDR1 only returns 0 even for identical types; `dds_instance.c` (~:226, FIXME) uses the topic's sertype instead of the one derived for the representation.
  - Done (0b17b0729): also `dds_instance_get_key` and `dds_unregister_instance_ih`, which tripped the assertion at `dds_serdata_default.c:828` in debug builds. Same defect as the 5.3 item on `dds_lookup_instance`.
- F5 (core, PR 6, done in PR 6; see the PR 6 note): a final recursive type loaded from XML hits the assertion in `update_type_state_locked` (`ddsi_typelib.c:1442`). When PR 6 fixes it, add the recursive final pair to the xmltype group `key_mapping_final_key_member_set` (the C test `ddsc_typewrap.recursive_key_member_set` covers it meanwhile).
- F6 (core, test): `ddsc_psmx_local_zero_copy` once reported a 2080-byte LeakSanitizer leak of the thread-local storage behind `ddsi_lookup_thread_state`; not reproduced alone.
  - Done (54489de68): not a Cyclone leak. The test PSMX plugin never joined its receive thread, so the process could exit while that thread still held its thread-local block (2080 bytes), which LSan on arm64 macOS does not scan for running threads. The plugin now joins the thread. Reproduced with a delay before the fix.

**Found while implementing PR 4 stage 3 (2026-12-14), not yet scheduled.** Pre-existing unless stated; each needs its own fix and test:
- F7 (cxx, needs a decision): C++ key hashes differ from C's, and from 7.6.8, in four ways, all confirmed against the C library by `KeyHash.keyless_types_in_key_as_c`:
  - C++ serialises the key with basic CDR and 8-byte maximum alignment, so a uint8 key followed by a uint64 key gets 7 padding bytes where C uses 3;
  - C++ leaves out the XCDR2 DHEADER of sequences and arrays of non-primitive elements;
  - `force_md5` hashes the 16-byte hash in C++ (`datatopic.hpp`) and the key bytes in C;
  - for a key whose maximum size exceeds 16 bytes but whose actual size is less, C++ pads to 16 bytes before hashing, C hashes the bytes (`dds_serdata_default.c:896`).

  The existing `KeyHash` tests pin the C++ behaviour. Recommendation: fix in the update (one break, X2), with a release note, after checking where a C++ key hash meets another implementation's (key hash in DATA, instance lookup across languages).

  **Decided by the user 2026-12-14: fix it in the update.** C++ computes key hashes as 7.6.8 and the C library do; the `KeyHash` tests change with it. Done (cxx 3ba3c77, plus 372caec, which computes the hash once per serdata): also keyless topics, which now get the MD5 of the empty key as in C. Applications must be recompiled to send the new hash (it is computed in the headers).
- F8 (core): `dds_stream_read_xcdr1_pl` (`dds_cdrstream.c`, ~4905) skips zero-length parameters, so an optional empty-struct member in XCDR1 is read as absent while normalize accepts it as present. Confirmed with a probe; XCDR2 reads it as present. The core counterpart of F3.
- F9 (cxx, unconfirmed): the XCDR1 writer pads the length of a member of a mutable struct to a multiple of 4, also for appendable values. C does not, because the padding can make an omitted trailing member look present to the reader.
- F10 (core): the older validation warnings (extensibility differs from the base, unsorted enum literals and bitflags, "invalid type object") repeat on every attempt; apply `XT_WARN_INVALID_TYPE` and check their tests.
- F11 (core): `ddsi_fini` never destroys `typelib_resolved_cond`; only the error path of `ddsi_init` does.
- F12 (core, unconfirmed): dyntypelib seems to refuse enum-literal labels when the discriminator is a typedef of an enum ("Non enum type for literal values").
- F13 (core): instance handles are not checked against the entity: `dds_instance_get_key` and `dds_unregister_instance_ih` with a handle created by an entity of the same topic in another representation still trip the assertion at `dds_serdata_default.c:828` in debug builds (release builds are fine: key bytes are always XCDR2), and the tkmap is shared by all topics of a domain, so a handle of another topic is converted with the wrong type.
- F14 (cxx, question): whether a key may contain an optional member (through a keyless nested struct) is not settled. The old maximum-size pass threw on an unset one; the new one does not.
- F15 (cxx, found while fixing F7): C++ writes a `@mutable` union in XCDR2 as DHEADER, discriminator and case, without EMHEADERs; C rejects such a sample (`from_ser` returns NULL). A data interop defect between C++ and every other implementation for mutable unions.
- F16 (cdds-py, found while fixing F7): the key hash differs from C's. The bytes agree, but the MD5-or-not decision uses `DDS_TOPIC_FIXED_KEY` (XCDR1 data) or `DDS_TOPIC_FIXED_KEY_XCDR2` instead of `DDS_TOPIC_FIXED_KEY_XCDR2_KEYHASH`, so it depends on the data representation; keys under 16 bytes are padded before MD5 (also with force_md5); keyless topics give zeros instead of the MD5 of the empty key. Recommendation: fix as F7, in the update.
- F17 (to check): what the correct key hash of a keyless topic is. Implementations disagree:
  - C gives the MD5 of the empty key (`d41d8cd98f00b204e9800998ecf8427e`), because `DDS_TOPIC_FIXED_KEY_XCDR2_KEYHASH` is set only for keyed types (`dds_cdrstream.c`, near the key-size computation);
  - C++ gave 16 zero bytes until cxx 3ba3c77, which now follows C;
  - cdds-py gives 16 zero bytes (part of F16).

  7.6.8 is titled for keyed topics, yet its step 1 says to keep all members when there are no key members, which read literally hashes the whole sample. RTPS 9.6.3.8 has its own text on PID_KEY_HASH. Check both texts, what RTI Connext and CoreDX send for a keyless topic (in the VM), and whether Cyclone should send PID_KEY_HASH for keyless topics at all. Then align C, C++ and cdds-py on the answer. Until then C++ follows C.

  **Decided by the user 2026-12-14: 16 zero bytes**, also with force_md5. Done in C (dc754e0d2, which also fixes a debug-build abort in `get_keyhash` on a keyless serdata made from a key hash) and C++ (cxx b17afb9 keeps the zeros it always gave; its `KeyHash.keyless_as_c` needs the C commit). cdds-py already gives zeros; keep them in the F16 fix.
- Fixed on the way in stage 3: negative labels of 64-bit discriminators in the type builder (refused, consistent with idlc; 26a7a92f7); a mutable union with a USE_DEFAULT discriminator could not be a non-final member or a sequence element (250a40ec3); libidl read hexadecimal escapes with the digits a to f wrongly (9ac27c81c); idlc compared inherited member names case-sensitively (0dfe4d7ac).
- Plan correction: idlc used to emit uint64 labels as negative labels only from 2^64-2^31 up, not from 2^63.

**PR 5 done (2026-12-14)**: WP-EQ 1 to 6, 5a and WP-U 2 as eight commits, from "Add erased minimal identifiers to the typeid generator" to "Advertise relaxed strong assignability in SPDP". One CHANGELOG bullet per behaviour-changing commit instead of one in WP-EQ 6. What differs from the plan:
- `Equiv::ExplicitHash` in xmltype uses the explicit id 31773853: dyntypelib refuses `hashid=""` on a struct without `autoid="hash"` (as the WP-V 12 tests found too).
- `MEFlags::N1` is `@nested`, so the DISALLOW_TYPE_COERCION test uses the outer ON1/ON2.
- The pinned minimal ids use a new non-recursive `MEMixed::Flat`; its id equals the 11.0.1 idlc output.
- In strict mode, topic-key sequences and arrays whose element types differ only in nested key flags are rejected by the ordinary rules (WR_TYPE_NOT_DELIMITED) before the key rules see them. Harmless.
- An erased id is unavailable through `ddsi_xt_is_assignable_from` only via a definition the ordinary walk skips (a writer-only member of a mutable struct inside a final one); the detail text then says so.
- Proxy readers are not injected in the per-peer test: one without a TCE policy falls under the omitted-policy DISALLOW default.

**PR 6 done (2026-12-15)**: F5, WP-R 3, 4, 6, 7 and 8 as six commits, from "Register dependencies of a recursive dynamic type first" to "Announce SCC identifiers in TypeInformation", plus two fixes for older defects found on the way: "Free the QoS of a refused topic definition" (`new_topic_definition` leaked the duplicated QoS on both failure paths) and "Print SCC identifiers with their hash" (traces and idlc's "Type Information" comment printed every SCC id as zeros). Fixed vectors confirmed in library and idlc; M2::Holder minimal af918d76…, complete 15aa38db…. What differs from the plan:
- F5's cause is broader than two records for one sequence: depth-first finishing broke SCC suffix attachment for nested shared collections (seq<seq<Node>>, arrays of sequences) and for one dynamic type handle used for two collections, which already failed before. Dynamic types are now identified and inserted first, then dependencies are registered (SCC members last), then definitions installed. New xmltype cases `recursive_shared_*` and `key_mapping_final_key_member_set_recursive*`.
- `dds_get_typeobj` with an SCCIdentifier returned PRECONDITION_NOT_MET, not BAD_PARAMETER; it returns BAD_PARAMETER now.
- The failure enum has OK and ROOT_SCC_IDENTIFIER only; UNOBTAINABLE waits for its first user. A failed pair is checked before the type-name fallback, else equal names would match. `ddsi_endpoint.c` and `ddsi_topic.c` allocate the pair without zeroing and now set the field. Remote topics with an index-0 root are still refused with a warning.
- The SCCIdentifier dependency entry is a fuzz mutation (`MUTATION_SCC_IDENTIFIER_DEP`), not produced inside `append_typeinfo_dep`. idlc now removes duplicates from both TypeInformation halves.
- `ddsi_tl_build_getTypes_reply` and `ddsi_tl_build_getTypes_request` are split out (internal) so tests can inspect them.
- The "no status for 11.1.0 peers" and AllowMismatchingTypeId minimal-id notes are in the release notes.
- **§8 Python A/B minimal: Python was wrong.** Two cdds-py bugs: the NameHash used the escaped Python name ("_as"), and idlpy never emitted `annotate.member_name` for keywords; and a recursive component hashed for one topic type was rehashed from cached final ids for another. Fixed in cdds-py 1ca4245 and be5f397; with them Python's ids and TypeInformation for TreeNode, A/B and Holder equal C's. Python recursive topics never worked with the 11.1.0 library. C++ (cxx f8ca93c) and Python (cdds-py 7ece32c) gained interop tests against the C library's Dynamic Type API. The §4 matrix row "byte-identical to Python" needs these two cdds-py commits.
- Fuzzers built with `fuzz/local.sh`: fuzz_type_graph 421 s, fuzz_handle_rtps_message 180 s, no crash. fuzz_type_graph needs `ASAN_OPTIONS=detect_container_overflow=0` (a libFuzzer false positive, already at f9d8a5fd9).
- Still open: the RTPS fuzzer cannot reach the TypeLookup server; no fuzzer covers the dynamic-type fix, proxy endpoints with a failed type pair, or request building. In cdds-py: enum literals and bitmask flags named after keywords go into type objects as `_as`; `serdata_eqkey` asserts (`pysertype.c:279`) in `test_xcdr1_omitted_appendable_union_case` when built without -DNDEBUG; `gather_types` puts member-path nodes into the SCC vertex set.

**PR 7 done (2026-12-15)**: WP-U 3, WP-V 12, WP-EQ 8 and WP-C 11 as four commits, "Sort union case labels in idlc type information", "Hash the member name for an empty @hashid", "Leave nestedness and autoid kind out of minimal types" and "Publish TRIM on an array only on its elements", plus "Refuse wchar union labels in idlc type information" (idlc asserted on wchar discriminators whenever it generated type information), "Record @hashid in complete dynamic types" (the Dynamic Type API and XML types left `hash_id` out of the complete member detail, so their complete ids differed from idlc's) and a help-text fix. cdds-py: f17d58e (WP-U 8, switch `CYCLONEDDS_PYTHON_LEGACY_UNION_LABEL_ORDER` or `XTBuilder.legacy_union_label_order`), 7712f9e (WP-EQ 9, no switch), e307e94 (the `md5(str)` TypeError of §6), a351c37 (idlpy dropped `@autoid` on unions and `@id`/`@hashid` on union cases, so Python union ids differed from C's; outside the plan, changes Python ids of such unions) and f9bfbf0 (C/Python parity tests). cxx: ab82ec3 (pins the ids of `-f legacy-union-label-order` and `-f legacy-minimal-type-flags` through idlcxx; C++ type information equals C's with and without them). What differs from the plan:
- **Strict mode and complete-only resolution.** Matching used a proxy's complete type when its minimal type was unresolved, which is the normal case when both sides have the same complete type, not the rare case the plan assumed. With masked derived minimal ids, a strict node accepted an older peer's @nested/@autoid(HASH) type that the peer refused: one-sided matches against 11.1 and between strict nodes with old and new code, also for recursive types. In strict mode matching now uses a complete type only if the minimal id derived from it is the announced one; otherwise it requests the minimal type and decides on that (`ddsi_type_minimal_id_derives_from_locked`). A strict node therefore depends on the peer serving its minimal type. Relaxed mode is unchanged.
- idlc now also emits the union JEQ4 ops in sorted label order, as the type builder does; the checked-in `ddsi_xt_typeinfo.c`, `ddsi_xt_typelookup.c` and `ddsi_xt_typemap.c` were regenerated (EK_COMPLETE and EK_MINIMAL swap).
- The label-order, hashid-empty and TRIM-typedef-array warnings are off with `-t`; they also fire for `-l py` and say they concern C and C++. The TRIM warning says when the typedef already sets TRIM for the elements.
- XML `tryConstruct="TRIM"` on a member with `arrayDimensions` stays TRIM on the member and DISCARD on the elements, matching neither old nor new idlc; documented (`arrayElementTryConstruct="TRIM"` gives idlc's ids).
- `@id(0x098c1dd4)` restores the member id and minimal id of an old `@hashid("")`, not the complete id. The plan's xmltype value 267181424 was a typo for 262528368 (0x0fa5dd70, NameHash of "color").
- PR 6's recursive vectors have no unions, N/H types, TRIM arrays or `@hashid`, so none changed. The pinned ids of the new tests were checked against idlc built at the base.
- Still open: Python marks every union topic as keyed (entity kinds 07/02 against C's 04/03, so union topics do not match C); Python lists a complete dependency once per member path, so TypeInformation with dependencies differs from C's for such types; a Python struct inherits its base's @nested and @autoid class annotations; `dds_create_topic_descriptor` returned PRECONDITION_NOT_MET for a dynamic type unreffed before topic creation whose complete type differed from the remote one (not investigated).

**PR 8 done (2026-12-15)**: WP-V 13 and 14 as "Restrict topics by data representations of nested types" and "Check C encodability with the serializer's own analysis", preceded by "Tell default sertypes apart by data representations" (two descriptors of one type differing only in their restriction gave equal sertypes: debug builds aborted on the opt_size assertion, release builds applied the first topic's restriction to the other; commit 13 makes such descriptor pairs ordinary). cxx: e2f24e4 (cxx 16). cdds-py: c392daf (cdds-py 17). What differs from the plan:
- The narrowing warning (`-Wno-nested-data-representation`) lives in libidl, so every backend gives it. It looks at XCDR1 and XCDR2 only (losing XML changes no match), names the first reachable type that removes a lost bit, is given for topic types of the main file only and honours `-f keylist` (idlc now sets `IDL_FLAG_KEYLIST` before parsing). The plan's "effective narrower than own" over all bits gave false positives.
- A type whose own mask has no known bit (`@data_representation(8)`) is now an error; it compiled unrestricted before.
- An alias contributes what the type it names allows, not its module's annotation (the plan's walk covers struct, union, enum and bitmask masks only; 1.3 says the annotation applies to type and module declarations). Documented in `tree.h`; a small change in `walk_reachable_type` if typedefs in an annotated module should carry the module's mask.
- The encodability cross-check is in the libidlc tests (`supported_reprs_compiled`, 526 compiled topic types of a dozen ddsc test IDL files), not in the xtests. `dds_stream_supported_data_representations` was already exported.
- UNSUPPORTED is also returned by `dds_create_topic_impl`, so `dds_create_topic_sertype` gives it too. xmltype's checking mode treats UNSUPPORTED as "representation unavailable" (exit 77).
- Not foreseen: a try-construct (USE_DEFAULT enum discriminator) final union is also unencodable as a member of a final or appendable struct that another member follows; `CdrStreamTryconstruct.idl` has one and is built with `-Wno-unsupported-data-representation`.
- C++: `idl_requires_xcdr2` is sticky across types, so an appendable topic type lost XCDR1 whenever another type held it. idlcxx now applies that rule to the topic type alone (`topic_requires_xcdr2`); `Topic.data_representation` now expects `td_1` to allow all representations. HoldMU (XCDR1-only struct with a mutable union) stays refused in C++ because of F15.
- Python: idlpy maps the effective mask (so `_idlpy` needs the new libidl), warns for unencodable topic types, and `cdrv0` and `xcdrv2` now add up, so a type with both allows neither and Python refuses its topic.
- Results: core 2901/2901 (4 usual skips), cxx 597/597, cdds-py 224 passed with the usual 36 failures and 1 error.
- Still open: F15 (C++ mutable unions in XCDR2 without EMHEADERs); in Python, a discriminator enum from another module gives a NameError and a final struct holding a mutable union crashes on take (plus the union-topic keyedness of the PR 7 note).

**PR 9 done (2026-12-15)**: WP-V 18-21 as "Leave a keyless base out of the key of a keyed derived struct", "Mark a base outside the key in mutable descriptors", "Require a setting to create topics with derived keys" and "Accept key members in derived structs with -f derived-keys". cxx: a5cfe4a (cxx 22) and c1a7ca8 (cxx 23, retitled "Take keylist keys from libidl's member key flags"). cdds-py: 9cb1f8d (cdds-py 24) and an extra commit, 696f818 "Mark the members a #pragma keylist makes keys". What differs from the plan:
- idlc: `-f derived-keys` (D8 as changed by the user) is a bit in `config.flags` (`IDL_FLAG_DERIVED_KEYS`), not a new `idl_pstate` field, so backend plugins built against older libidl headers keep working. The check runs after keylists are applied, reports every offending declarator in every struct, and also catches `#pragma keylist TO o.k` where `k` is declared by the derived struct. No idlc manual page lists `-f` options; the option is described in the CHANGELOG and `xtypes_relnotes.md`. The `cunit_idlc_compiled` build in the libidlc tests needed it too.
- Commit 18's CHANGELOG: before the fix only final types got a wrong key; appendable ones failed an assertion in debug builds and had correct instances (checked with a release build of the old tree). The spurious key flag on the base instruction of a keyless-derived final or appendable struct is gone; no tracked IDL file's generated code changes.
- Commit 20 warns once per type id (SCC ids included), naming 7.2.2.4.5 and the setting. Types without type information (`idlc -t`, custom sertypes, builds without the type library) are not checked, as "Not covered" says; detecting them from the instructions is ambiguous without a new descriptor flag. The two-node tests are in `ddsc_xtypes_assignability`, not `ddsc_typewrap`.
- cxx 22 and core 21 must land together (`RegressionModels_pragma.idl` needs `-f derived-keys`; it moved to its own target). The plan had the cxx commit independent.
- cxx 23 replaces `resolve_member` with libidl's member key flags: C++ took keylist keys from the keylist text, so it crashed on a base member and made a struct shared through a keylist path keyless where C makes it keyed. `EntityTesting.entity_properties_pragma` now expects C's keys; such C++ code must be regenerated.
- cdds-py's extra commit: Python's type objects for keylists naming base members, paths or co-declared members now equal C's (their type ids change).
- Pre-existing, documented in the relnotes, deferred because fixing them changes type ids in C and Python: `#pragma keylist` sets the key per member, so `long x, y` with keylist `x` keys both; naming a base member keys the shared base.
- Pre-existing, seen in the tests: for "key union case" pairs the incompatible-QoS count is 2, not 1; the test waits for at least 1.
- Results: core 2974/2974 (4 usual skips), cxx 608/608, cdds-py 230 passed with the usual 36 failures and 1 error.
- Still open: F15 and the Python items of the PR 8 note.

**PR 10 done (2026-12-15)**: WP-A 1-7 with 5b, plus "Record the element size of external array union cases" before commit 4 and "Lay out wchar members as wchar_t in the type builder" at the end. cxx: 3aab03d, 6e0db93 (`-f legacy-flat-typedef-arrays`) and f27f766 "Generate streamers for typedefs of bitmasks". cdds-py: 4d9da9a "Compute key hashes from the XCDR2 key as C does", 2cf4390, b50d920 "Keep anonymous arrays of arrays from type objects", e799376 "Refuse a C library that flattens typedef'd arrays" and 3a49921 "Print typedefs with their dimensions in IDL output". What differs from the plan:
- JEQ4 word 3 of `@external` array union cases: idlc now records the size of the outer array's elements, as the typebuilder does, in both modes (new commit before 4, module `TypeBuilderExternalArrayCases`). Legacy idlc output therefore differs from 11.1 idlc in that word only; the runtime ignores it for ARR. This exposed an off-by-one in `stash_member_size` for bounded strings (now `char[max+1]`), fixed in the same commit.
- Commit 1 has a CHANGELOG bullet: the verifier now rejects SUBTYPE_TC bits on an ARR subtype and a key ARR|SUBTYPE_ARR whose inner op is not a key (only hand-written descriptors had them). Commit 2 has none: no descriptor flags or keys change. Commit 3: `TypeBuilderTypes` t6 compiled only because another member happened to declare the type idlc named.
- Commit 6 also copies inner enum arrays (4-byte, no try-construct) and bitmask arrays that fill their holder; commit 6 as first written had silently dropped them.
- 5b: the xmltype option is `-L`, and `tests/typedef_arrays` starts in 5b. `TypeBuilderTypes.idl` is compiled a second time as `TypeBuilderTypesLegacy` with the legacy features, so every module in it must also be listed in `_tb_modules`. That the typebuilder with the flag equals the typebuilder before PR 10 was checked outside the tree (`xmltype -CC`, 11 types). With `-L`, Connext's aoa_i payload decodes to wrong values; that cannot be detected.
- cdds-py: nesting exposed a stack overflow in `pysertype` key hashing (XCDR1 key of 16 bytes, XCDR2 key of 20) and a forced-MD5 padding mismatch with C, both fixed in 4d9da9a. Python has a new public `types.array_of_arrays` (an `array` no longer equals one). The libddsc check is at run time on `dds_create_topic_descriptor_with_flags`, because the version number is 11.1.0 on both sides.
- cxx: a new virtual `cdr_stream::start_array` (vtable change). Generated code decides each array's DHEADER where the typedef is defined, so the option must be the same for an IDL file and the files it includes; the manual and help text say so.
- Pre-existing, not fixed: idlc's C header for `typedef sequence<T> X[n]` is not valid C++ (the cxx test avoids it); C refuses XCDR1 for arrays of appendable structs (documented); C++ uses other mutable EMHEADER and XCDR1 PL headers than C, and an 8-byte SDK key for keyless appendable/mutable types; Python pads PL lengths in XCDR1 mutable types. The minimal TypeId of `aoa_i` differs from Connext's (not investigated).
- Results: core 3045/3045 (4 usual skips), cxx 620/620, cdds-py 241 passed with the usual 36 failures and 1 error.
- Vendor re-run (2026-12-15, qubuntu24, the branch at 4c5c3fa49 under the dds-xtypes Cyclone test program, so the typebuilder; `AllowMismatchingTypeId`): types `aoa_i`, `aoa_s` and `md_i`, `md_s` of §5.3, plus final keyed `key_i` (`@key I2 k[2]; long v`), and appendable `app_s` and mutable `mut_s` (`S2 x1[3]; long y`).
  - Connext 7.7.0, both directions, XCDR2 and XCDR1: every sample arrives and equals the one sent.
  - CoreDX 6.14.1 (it cannot publish arrays of arrays): it accepts every Cyclone sample in XCDR2 and XCDR1, and decodes the members after the arrays correctly. Its test program still cannot print an array of arrays; it rejected the flattened XCDR2 before.
  - Probe files: scratchpad `pr10probe/`.
- Still open: a fuzzer for the typebuilder, F15 and the Python items of the PR 8 note.

**Full dds-xtypes interop suite (2026-12-15)**: the branch at 7132dd211 against Connext 7.7.0 (with `AllowMismatchingTypeId`), CoreDX 6.14.1 (with `AllowInvalidExtensibility` and `AllowUnsortedLiterals`) and master 2ce813808 (no options), both directions, plus branch-branch and the five master baselines.
- Results (OK/errors): with Connext 300/7 each way (master 302/5); with CoreDX 325/10 and 322/13 (master 328/7 and 325/10); with master 326/9 each way; branch-branch 328/7; master-master 330/5.
- No regressions. Each failure was analysed and adversarially checked against the spec, this plan and the code.
- Newly passing: `SFinal[10]…SFinalAlt` and `seq(SFinal,10)…` with Connext and between branch nodes (WP-EQ relaxed strong assignability). Connext evidently relaxes the name check; CoreDX applies 7.2.4.3 literally and refuses, so with CoreDX the match is one-sided (`StrictAssignability` gives a two-sided decision). This is the first evidence on other vendors; §1.1 (TCE-8) and the WP-EQ truth tables still say there is none. Between the branch and 11.1 the refusal is symmetric, as designed.
- Newly refused, correctly by 1.3 Table 19: `struct_key_enum_2` (writer enum key with a literal the reader lacks) and `struct_key_union_2` (writer union key with a label the reader lacks). 11.1 accepted both only because of loop bugs in its key checks; the suite's own comment on the first expects INCONSISTENT_TOPIC.
- Newly matched, by the 1.4 Beta 1 rules this plan adopts: `struct_mustUnderstand_2` (K-D4(b): a must-understand member of the reader need not exist in the writer) and `union_different_ids_2` (WP-U D4). Against 1.3 peers both are one-sided, as the release notes say.
- Unchanged from 11.1:
  - `struct_key_string_3`, `struct_key_seq_2` and `struct_key_struct_2`: key bounds are checked whatever `ignore_*_bounds` says (KEY-1). The suite's comments expect INCONSISTENT_TOPIC while its expected codes say OK.
  - CoreDX defects: `union_different_ids_1` (it seems to pair union members by id) and `primitives_struct_*` when CoreDX publishes (its float128 keeps only 64 significant bits).
- With the 1.3 union rules: the 50 union tests ran again with a branch reader that sets `dds_qset_xtypes_1_3_union_assignability`, using a patched copy of the test program, against Connext, CoreDX, master and an unmodified branch writer.
  - `union_different_ids_2` now passes against Connext, CoreDX and master: both sides refuse, as the suite expects.
  - Against a branch writer it stays one-sided: the writer's node applies the 1.4 rules, because the setting is not sent.
  - Nothing else changes. `struct_key_union_2` is refused by the 1.3 key rule, which this setting does not touch, and CoreDX's `union_different_ids_1` is unchanged.
  - Reports `xtsuite/u13-*`.
- Reports: scratchpad `xtsuite/`.

**PR 11 (added 2026-12-15, decided by the user): the XTypes 1.3 rules by default.** The interop suite showed that Connext 7.7.0, CoreDX 6.14.1 and Cyclone 11.1 all apply the 1.3 union rules and the 1.3 must-understand rule, so following 1.4 Beta 1 by default gives one-sided matches with every known peer, while a branch reader set to the 1.3 union rules agrees with all three on every union test. The user decided: the 1.3 rules by default, the 1.4 Beta 1 rules with a simple configuration setting, and no QoS and no discovery bit until the spec is clearer.
- The setting: `Compatibility/AssignabilityRules`, one of `xtypes-1.3` (default) and `xtypes-1.4-beta1`. It applies to every reader and writer of the domain instance, so two nodes with the same setting decide symmetrically; nodes with different settings can match one-sidedly, and the documentation says to use one setting across a system.
- It selects the union member correspondence of WP-U D4 (rules 1 to 4 against the 1.3 name/id rule, the switch of 4c) and the reader half of K-D4 (1.3: a non-optional must_understand member of the reader must exist in the writer). The union fixes (UNION-1, 2, 3, 5, 6, 8) and the MU-1 fix (optional must_understand members count unless the types are mutable) stay in both modes. The runtime changes of K-D4 stay: with the 1.3 rules the pairs they serve do not match.
- Removed before release: `dds_qset/qget_xtypes_1_3_union_assignability`, its QoS entry and plist entry, the QoS provider and sysdef elements, the field in the matcher's type consistency policy, and the entries in `symbol_export.c`.
- Commits: 1 "Select the XTypes assignability rules with a setting" (the setting, the union switch, the removal of the QoS); 2 "Follow the 1.3 must-understand rule by default" (the reader half). The CHANGELOG and release-note text for WP-U and K-D4 is rewritten rather than contradicted. No change in cxx or cdds-py is expected; their suites are run against the new core.

**PR 11 done (2026-12-16).** Landed as 971c0e6ff "Select union assignability rules with a setting", 2d346f4e6 "Follow the 1.3 must-understand rule by default" and 3da3f39a4 "Describe a missing must-understand member accurately" (the reason text said "non-optional" also for the optional writer members of the MU-1 fix).
- The setting is `Compatibility/AssignabilityRules`, `xtypes-1.3` (default) or `xtypes-1.4-beta1`, read from `gv->config` in `xt_union_members_correspond` and in the struct member rules; the type library is per domain instance, so memoised results cannot mix the modes. The QoS, its plist entry, the sysdef/QoS provider elements and their tests are gone; `fuzz_type_graph` flag bit 0x400 now selects the 1.4 rules.
- Tests cover both modes for each rule, including all four combinations of settings across two domain instances for the union rules and for the reader half of must-understand (one-sided matches only where the settings differ). xmltype cases that pinned 1.4 outcomes now run with the setting, with 1.3 cases added. The widening test type `UBD` gave its default member id 2 and relied on the 1.4 rules by accident; it now has id 3.
- Results: core 3135/3135 (4 usual skips), check_generated_sources clean, `fuzz_type_graph` and `fuzz_config_init` 4 minutes each from their seed corpora without findings. Bindings reviewer: cxx 620/620 and cdds-py unchanged against the new core, no findings.
- Full interop suite in the VM (same options as before): Connext both ways 302/5, CoreDX → branch 324/11, branch → CoreDX 327/8, with master both ways 328/7, branch with itself 330/5. `struct_mustUnderstand_2` and `union_different_ids_2` now pass everywhere; Connext and branch-with-itself equal master's counts, with the `SFinal` gains offset by the two key tests that 1.3 refuses. All remaining failures are the classified ones (key bounds, key enum/union under 1.3, CoreDX defects, `SFinal` with CoreDX and with master). Reports `xtsuite/*pr11*`.
- The XCDR1 appendable-collection tests are now `xmltype_expect_unavailable` checks instead of skips (e32c44277).

**Type builder fuzzer (added and done 2026-12-17, at the user's request).** `fuzz_type_graph` gained a type builder action (`e32c44277..9d6e3e8cc`, landed on `various-xtypes-fixes`): it builds a descriptor from each generated type, checks it against itself and against the legacy flat-array build, and runs the input's sample bytes through normalize, read, write, keys, key hashes, both representations and re-normalization. 28 seeds with valid samples (`make_typebuilder_seeds.py`), `max_len` 65536. The fuzzing and four review rounds found these, fixed in 14 commits before the fuzzer commits, each with tests and a CHANGELOG bullet:
- The memcpy fast path copied a prefix only when a nested struct was reached by a backward jump (idlc output too, since 2021), and copied a sample starting with an empty appendable struct.
- Recursion through the base of a mutable type overflowed the stack in ops inspection (idlc too); reading such data is now bounded by the nesting limit, which every backward member-list reference counts towards.
- Exponential time on shared nested structs in ops inspection, the copy check, key collection in the type builder and the key size computation at topic creation (a remote type could stall topic creation).
- Key strings with an embedded NUL: refused (key only; decided by the user 2026-12-16), because reading truncated them while keys and key hashes did not. Non-key strings unchanged.
- Keys with sequences of empty structs promised a key hash that could not be turned back into a key; recursive keys through `@external` members gave a descriptor that dropped part of the key (now BAD_PARAMETER).
- The type builder: wchar discriminators (aborted the serializer; idlc's C backend now refuses them too), unchecked 16-bit references in large types (now checked where set, UNSUPPORTED when they do not fit), recursion through external array elements (UNSUPPORTED), double frees and leaks on error paths.
- idlc: asserts on references beyond 16 bits became errors with locations, member id entries may use the full unsigned 16 bits, key instructions up to 65535 as at run time, a double free and a leak on the key error path.
- Results: core 3156/3156, check_generated_sources clean, all 917 collected reproducers pass, 15-minute runs on the final code clean (about 35-60 exec/s, leak checking on).
- Not fixed, older than this work: reading or writing a sample is still exponential for a type that reuses an empty nested struct many times (a 4-byte sample takes 1.26 s at 22 levels; matters for subscribers that take a remote type); freeing a type with a very long inheritance chain overflows the gc thread's stack; idlc overflows its stack on a key that holds itself through `@external`; idlc and the type builder disagree on the offset of an empty external key struct in one case; `dds_create_topic` refuses mutable structs with 5000 or more members that the type builder builds, and accepts a hand-written descriptor with an inline struct cycle; the type builder does not support `@key wstring`; idlc is very slow on large or deeply nested IDL. The RTPS/TypeLookup fuzzing gaps of the PR 6 note remain.

**Wide characters and inheritance depth (decided by the user 2026-12-17, done 2026-12-18).** The user asked for wchar union discriminators and wstring keys to be supported rather than refused, and for a limit of about 30 on inheritance chains. Landed as `0e26a055b..6771a706a`:
- wchar discriminators work end to end: libidl accepts wide character literals (`L'x'`, escapes, UTF-8) as case labels, `@default` values, constants (`const wchar` now parses) and annotation members, and refuses integers there (11.1 gave every such label the value 0); the serializer handles a 2-byte UTF-16 discriminator on every path and refuses surrogates; the type builder, idlc and type objects agree. 11.1 readers abort on such samples (noted under the compatibility limitations; a backport to 11.1.x was offered to the user, not decided).
- The type builder accepts `@key` wstring, bounded wstring, wchar and collections of them, with the same descriptor and key hash as idlc. Reading or sizing a wchar array key of a final type aborted, also with idlc types in 11.1; fixed first.
- `DDS_MAX_INHERITANCE_DEPTH` = 32, enforced in type validation, `dds_dynamic_type_create` and libidl; since replaced by `DDS_MAX_TYPE_NESTING_DEPTH` = 100, which bounds all nesting, inheritance included, in the same places. Freeing type dependencies is iterative, because refused remote chains are still built in the type library.
- Side fixes: float constants with non-numeric values, narrow character literals over 4 bytes (both aborted debug idlc), `dds_stream_getsize_key` returning 0 on error.
- Bindings: cdds-py `types.wchar` is now unsigned (bdd476c on `xtypes-update`). Neither idlcxx nor idlpy supports wchar or wstring in IDL; idlcxx aborts on wide literals (it already aborted on every wchar union).
- Results: core 3177/3177, check_generated_sources clean, cxx 620/620, cdds-py unchanged, 919 reproducers pass, idlc output identical for all 134 IDL files in cdds, cxx and cdds-py apart from the one test file using `L''`.
- Not fixed, older than this work: deep member nesting still recurses in type validation (bounded at 100) and type-identifier generation (unbounded; both now bounded by `DDS_MAX_TYPE_NESTING_DEPTH`); validating nested types that arrive outer type first is quadratic in depth under the type library lock (since made linear: only what a new definition affects is revalidated).

**Data-free values, nesting and storage limits (asked by the user 2026-12-18, decided 2026-12-19 and 2026-12-20, done 2026-12-20).** The user asked:
- to skip data-free structs in the serializer;
- for one generous depth limit across the type library;
- to remove the quadratic validation of nested types.

Then the user decided:
- a flat limit of 200 on sample nesting;
- a per-sample storage budget;
- that writers refuse samples readers would drop;
- that refusing received data in a representation the type does not allow stays;
- that writers need not use exactly the readers' limits, as long as nothing runs out of memory or stack.

Landed as `6fb4d3641..b2b396420` (29 commits) and cxx `f27f766..33039e9` on `xtypes-update` (9 commits):
- The serializer skips data-free values, using flags computed once at descriptor initialization. Reading and writing a type that reuses an empty nested struct is no longer exponential.
- One nesting limit for the type library, `DDS_MAX_TYPE_NESTING_DEPTH` = 100, covers inheritance, members and type-identifier generation; `DDS_MAX_INHERITANCE_DEPTH` is gone.
  - Samples of recursive types nest at most `DDS_MAX_SAMPLE_NESTING_DEPTH` = 200 values, both on reading and on `dds_write` (BAD_PARAMETER).
  - The deepest sample of a non-recursive type stays within 100.
- Reading a sample may allocate at most 16 MiB + 64 × its serialized size.
  - Default values, external objects (at most 65536) and the storage needed to construct a value (at most 4 GiB) are all counted.
  - C writes refuse over-budget samples. Writers may accept what readers drop: the 4 GiB buffer limit and keys passed to writecdr. This is documented.
  - `struct dds_cdrstream_desc_mid_table` grew, so cdds-py must be rebuilt against the new library.
- Validating nested types that arrive outer type first is linear (n = 8000: 9.28 s → 0.05 s).
  - Recursive types are found and left in constant time, and idlc decides XCDR2 for all types in one pass.
  - Union labels are looked up by binary search (16 unions × 16000 cases: 2.7 s → 0.19 s).
- Cyclone's threads get at least 1 MiB of stack, or 8 MiB with sanitizers.
  - Reading at depth 200 needs about 650 KiB in Debug and 400 KiB in Release. That is more than the default stack of non-main threads on macOS and musl; documented.
- Side fixes:
  - a heap overflow on XCDR1 reserved parameter ids (older than this work);
  - leaks in error paths of dynamic types and topic creation;
  - idlc refusing arrays of the type that contains them;
  - the type builder refusing what creating a topic refuses.
- C++:
  - Data nesting deeper than 200 is refused instead of asserting.
  - Every member and case is streamed in a function of its own, so the stack per level no longer grows with width.
  - Union cases and optional members are read in place.
  - Allocations driven by lengths in the data are bounded. On the same input the old library reached 10 GiB; the new one stays under 90 MiB.
  - Exceptions no longer escape the C callbacks.
  - Samples nesting deeper than 16 are read again from their serialized form instead of copied.
  - `dds::sub::Sample` and `dds::core::Value` really move (the user accepted this 2026-12-20).
  - Left as documented (user 2026-12-20, the types are the application's own): destroying deep samples through a union takes about 1 KiB + 8 B per case per level without optimization.
  - Also left: C++ accepts XCDR1 data for an XCDR2-only type, until the encoding checks move into the core (user 2026-12-20).
- Cost, Release microbenchmarks on a loaded machine: write_sample +4–10%, getsize +9–16%, normalize about +3–5%; `dds_write` end to end shows no difference above the noise.
- Results:
  - core 3269/3269, check_generated_sources clean, every commit builds with WERROR;
  - fuzz_type_graph 31 min and the RTPS fuzzer 10 min clean, all corpora and earlier reproducers replay clean;
  - cxx 641/641;
  - cdds-py 282 passed, 1 skipped, 1 xfailed, as before.
- Not fixed, older than this work:
  - In XCDR1, normalize and read take a nested appendable value as running to the end of the data, so later members get default values. This is unreachable through Cyclone's own writers and readers, which use XCDR2 for such types. It dates from `0e5019350` on this branch.
  - idlc's C for a sequence of an empty struct does not compile.
  - C++ writes XCDR2 appendable and mutable unions without the DHEADER or EMHEADER that C writes.
  - C++ truncates the parameter header of an XCDR1 mutable member over 64 KiB.
  - libidl and idlc are exponential on nested anonymous sequences.

**XCDR1 delimiting, idlc empty structs and C++ union serialization (asked and decided by the user 2026-12-20, done 2026-12-20).** The user decided on the items left open above:
- An appendable value that nothing delimits is not supposed to work in XCDR1, so the checks must refuse such readers and writers, and normalize may refuse such data. How such data are read if they get through, compared with master, does not matter.
- idlc generating valid C for a sequence of an empty struct is nice, but not worth a big change.
- C++ unions must be serialized as C serializes them; only the length encoding in the member headers of mutable types may differ.
- C++ must not silently corrupt XCDR1 mutable members over 64 KiB.
- idlc being exponential on nested anonymous sequences is to be fixed only if the fix is small.
- Later the same day: a present `@optional` member without data (an empty struct) that XCDR1 reads back as absent stays as it is and is documented. In final and appendable structs XCDR1 cannot tell it from an absent member; in mutable structs the reader skips zero-length parameters on purpose (`158970568e`).

Landed, not pushed:
- core `31ac8fe1f..e41d1aac0` on `various-xtypes-fixes`:
  - `5508c5963`, `8b703abe1`: normalize, write and getsize refuse XCDR1 for types with an appendable value that nothing delimits (a final struct member, a sequence or array element, a union case), through a bit in the member ID table so the descriptor keeps its size. Creating topics, readers and writers already refused XCDR1 for such types.
  - `8ed256bbc`: working out the supported representations looks at a type in full in each context it is used in. A final union with a `USE_DEFAULT` discriminator of an appendable enum, used both where something delimits it and where nothing does, was accepted; such types now have no representation, as types that only use it where nothing delimits it already had.
  - `1dd24c014`, `131b0191c`: two flaky tests from the storage budget work. The write storage tests did not wait for the writer to match the remote reader (the local reader satisfied the wait), and the PSMX budget test wrote two large samples back to back through a PSMX instance that keeps only the latest sample.
  - `02dfd59c1`, `00e3e2681`: idlc generates valid C for empty structs in sequences, arrays, unions, bases and as topics, with the type builder's layout (the offset of a member without storage is the end of the previous member, also in the checked-in XTypes descriptors). Type information and key hashes are unchanged.
  - `e41d1aac0`: libidl prints the names of nested anonymous sequences once per level; depth 22 went from 15.6 s to 0.05 s, with byte-identical output.
- cxx `33039e9..1b981e1` on `xtypes-update`:
  - unions are serialized as C does: DHEADER and EMHEADERs for mutable unions in XCDR2, PL headers in XCDR1, wherever a union appears; forward-declared unions take their extensibility from the definition; XCDR1 lengths of appendable members of mutable structs are no longer padded;
  - XCDR1 members over 64 KiB get the extended parameter header;
  - optional members of a named type are not taken as of constant serialized size (later samples were sent with stale bytes, or failed);
  - the stream realigns after XCDR1 parameter headers of optional members, as C does.
  - Older C++ cannot interoperate for mutable unions, forward-declared appendable or mutable unions, and appendable members of mutable structs in XCDR1: new C++ refuses the old data, but old C++ readers silently misread new data. The C++ release notes must say to upgrade all C++ applications that use such types together.
- cdds-py `44788f5` on `xtypes-update`: the sertype allows XCDR1 only where the core does, so Python readers and writers that ask for XCDR1 for such types are refused as in C.

Results:
- core: suite 3273/3273 (XCDR1 work) and 3300/3300 (idlc work), check_generated_sources clean, every commit builds with WERROR; fuzz_type_graph 15 min and the RTPS fuzzer 5 min clean, corpora replay clean; normalize within noise (+0.4–1.5%).
- idlc output is unchanged for all 144 tracked IDL files in cdds, cxx and cdds-py except the intended empty-struct cases.
- cxx 659/659; a probe of 4534 checks shows identical bytes to C, apart from the permitted header length encoding, and data exchanged both ways in XCDR1 and XCDR2.
- cdds-py 285 passed, 1 skipped, 1 xfailed.

Not done, small follow-ups:
- cxx and Python have no rule for the `USE_DEFAULT` union case of `8ed256bbc` (older than this branch).
- idlpy could warn at compile time about an XCDR1-only type that XCDR1 cannot encode; Python refuses the topic at run time.
- idlcxx generates code that triggers `-Wswitch-bool` for boolean discriminators (older).
- XCDR1 normalize fails for types with an optional member when the member ID table is zeroed (descriptors that are not initialized; older, not reachable in-tree with XCDR1).

Every step carries its own tests and keeps the tree buildable. The intentionally inert commits are WP-C's plumbing commits 4 and 6 (idempotence and debug-assert tests), WP-EQ 1 (tested through a hook), WP-EQ 2 (the mode is plumbed through, but erases nothing yet) and WP-U 2 (its bits take effect in WP-EQ 3).

### 4. Consolidated compatibility table

Section 3.2 has the short list of what breaks. This table has the details per change. "Asymmetric" means each node decides with its own code (`ddsi_endpoint_match.c:206`, `:225`), so one side matches and the other does not. That is never a misinterpretation, but a new reliable writer then retains data for a reader that never acknowledges (by reading: `min_seq` includes such a reader, `ddsi_endpoint.c:540`, seq set at `ddsi_endpoint_match.c:814`; `non_responsive_count` is only ever initialised, `:777`). See X1. "Other vendors" means an implementation that follows the coherent reading of 1.3, unless stated otherwise.

"Between updated nodes" distinguishes relaxed and strict strong assignability (WP-EQ) and DISALLOW_TYPE_COERCION only where they differ.

| Change (commits) | What changes on the wire | Against ≤11.1 | Between updated nodes | Python and C++ | Other vendors | Mitigation |
|---|---|---|---|---|---|---|
| **Emitted ids** | | | | | | |
| REP-8: N and H out of Minimal (WP-EQ 8, 9) | Minimal TypeIds of `@nested` and `@autoid(HASH)` structs and unions and of everything containing them | In a strong position, and anywhere under DISALLOW: no match on either side, policy 24 on both | Code with old and new ids: match if both nodes are relaxed; no match under strict or DISALLOW | C++ as C, through libidl. cdds-py changes in the same release and has no option for the old ids | Starts to work with vendors that apply the mask. Asymmetric with vendors that copy the complete flags into Minimal, as Cyclone and Python do today. Which vendors do what is not known | `-f legacy-minimal-type-flags` (WP-EQ D7); leave code unregenerated; an optional check of vendors before the release |
| RES-1: SCC hash (WP-R 6) | Every recursive TypeId and every type containing one | 11.1.0: no match on either side, no status. Exception: an 11.1.0 endpoint without TypeInformation drops the new one, which still matches it by name | Full. Code generated by 11.1.0 fails in `dds_create_topic` with BAD_PARAMETER until it is regenerated | Python already uses the 1.3 hash: recursive Python topics start to work. Python A/B minimal mismatch is open (WP-R §8) | Equal ids if the vertex set matches (RES-2) | Upgrade all participants that use these topics together; regenerate |
| RES-3: dependencies and requests as SCCIdentifiers (WP-R 7, 8) | TypeInformation of the same types; getTypes requests | Covered by the row above | Full | TypeInformation byte-identical to Python (WP-R D2) | Conformant | — |
| UNION-1: label sort (WP-U 3, 8) | Minimal and complete TypeObjects and TypeIds of unions with an out-of-order multi-label case, and of everything containing them | Final unions: asymmetric as a topic type or in a mutable struct; no match on either side in a strong position. Appendable: unreliable on the old side | Match with and without the option. In a strong position only if both nodes are relaxed; never under DISALLOW | Old cdds-py emits declaration order. cdds-py sorts in the update (the byte-equality fuzz cross-check requires it) and offers an equivalent switch | Conforming emitters sort: ids now equal | `-f legacy-union-label-order`; `IDL_WARN_UNION_LABEL_ORDER` |
| CON-4: TRIM on an anonymous array only on the element (WP-C 11) | TypeIds of structs and unions with such a member or case, and of everything containing them | In a strong position, and anywhere under DISALLOW: no match on either side. Otherwise as before | The same between code generated before and after, also when both are relaxed (WP-EQ D9) | C++ as C. Python never emits TRIM | Conformant | Regenerate both sides; no option keeps the old ids |
| REP-15: `@hashid("")` (WP-V 12) | Member id, so TypeIds, and EMHEADER/PL ids in the data | Same IDL does not match, on either side | Full once both are regenerated | C now agrees with Python | Conformant | `@id(0x098C1DD4)`; `IDL_WARN_HASHID_EMPTY` |
| ENUM-2a: dynamic/XML sort (WP-E 2) | TypeIds of out-of-order dynamic/XML enums and bitmasks change to the idlc/Python ids | Pairs with the same out-of-order dynamic type no longer have equal ids, and the updated side refuses the old form (next row) | Full | Unaffected (sorted since 0.10) | Improvement | Build literals and flags in ascending order (works on every version) |
| ENUM-2b: order validation (WP-E 3, with ENUM-1 and VAL-17) | None (a refusal) | Unsorted dynamic types from 11.0+ / XML from 11.1+ are not matched by the updated side | — | — | Risk if a vendor emits declaration order for out-of-order `@value`/`@position` | Interop test before the release; GVWARNING naming 7.3.4.5 |
| AGG-8 / VAL-7: extensibility of dynamic types (WP-V 3, 4, 9, 10a, 10b) | TypeIds of dynamic types that are malformed today | Old F-over-M and F\|M types are refused; the corrected types have another extensibility, so the old side refuses the pair as well. Release builds of ≤11.1 used the root's flags; debug builds asserted | Full | Only if the user sets a conflicting extensibility explicitly | Malformed anyway | Upgrade both sides; release note |
| AGG-8: derived keys (WP-V 18-24) | None in type ids and sample bytes. The key, and so the key hash, of two kinds of types changes (WP-V §4) | Matches as before, whatever the setting: the matcher does not look at it. For the types in the previous column, old and new nodes match but group instances differently. Nested D against nested B is one-sided, like the other pairs that K-D3 accepts | Match, whatever the setting | Topic creation follows the setting in all languages. C++ needs the `isKeyless()` fix and then no longer matches C++ code generated earlier for a key over a keyless base; Python needs the annotation fix | Accepted by 1.4 Beta 1, ill-formed in 1.3 | `Compatibility/AllowDerivedKeys` on every node that creates a topic with such a type |
| VAL-2: unsigned labels (WP-U 7, 8) | New TypeObjects only for IDL that used to be refused | Invalid there (such types were impossible) | Full | cdds-py emits int32 bit patterns | Encoding not in the spec | OMG issue |
| **Sample bytes** | | | | | | |
| Arrays of typedef'd arrays nested in XCDR2 (WP-A 4, 5) | XCDR2 data of types with such arrays: DHEADERs for the outer and non-primitive inner arrays; the key hash of such keys, also for XCDR1 samples | Match as before; XCDR2 data is dropped or misread in both directions. XCDR1 works | Full, except with C code generated with the option, which only interoperates with ≤11.1 | C++ flattens until fixed for the same release; Python must be fixed in lockstep | Now conformant: Connext writes and CoreDX reads only the nested form | `-f legacy-flat-typedef-arrays` (C, and C++ with the matching idlcxx option); `DDS_TOPIC_DESCRIPTOR_LEGACY_FLAT_TYPEDEF_ARRAYS` for descriptors built from type information |
| **Discovery data other than types** | | | | | | |
| Relaxed strong assignability: REP-8, REP-10, TCE-8, label order, D2b and key and must-understand flags (K-D2(b)) (WP-EQ 1-6, WP-U 2) | One bit in the flags of the version-info PID in SPDP | Strict on both sides, so the decision of this rule is the same as today and the same on both sides. The bit is ignored | Relaxed if both nodes are relaxed, else strict. DISALLOW: exact | Matching runs in C, so this applies to both bindings | The local option decides. Asymmetric where the vendor follows the 7.2.4.3 letter | `Compatibility/StrictAssignability` |
| TCE-13: PID move (WP-D 1) | SEDP reader data: 0x801e instead of 0x0072 | Old reader with updated writer: SSM as today. Updated reader with old writer: no SSM if the SSM address comes from a network partition; delivery continues. An SSM default multicast address should keep working (by reading) | Full | n/a | Stops misusing 0x72; foreign 0x72 ignored | Upgrade the writers of high-volume topics first |
| REP-13: effective data representations (WP-V 13, cxx 16, cdds-py 17) | Endpoint DataRepresentation QoS (no TypeObject change) | Old XCDR1 writers of nested-annotated types do not match rebuilt readers | Same between rebuilt and older generated code | idlpy must map `@data_representation` in the same release | Conformant | `IDL_WARN_NESTED_DATA_REPRESENTATION` (WP-V D7) |
| **Match decisions only** | | | | | | |
| 1.4 union rules (WP-U 4b) | None | Asymmetric in both directions. The update accepts reordered or inserted cases with automatic ids. It rejects a case that was renamed and got a new id under the same label, and labels swapped or split between members | Full | Matching runs in C. 0-based ids from older code generators (or `-f legacy-union-member-ids`) count as explicit and never profit from the index rule | Asymmetric in the same way with a vendor that follows 1.3; agrees with the 1.4 Beta 1 text | Release note with the table in WP-U §4. An updated reader can set the 1.3 option (WP-U 4c) to agree with ≤11.1 writers on names and ids |
| Other union, key, enum, widening and validation rules (WP-K 1, 2, 4; WP-U 1, 4a, 5, 6a, 6b; WP-P 2, 3; WP-E 4, 5; WP-V 4-6, 8, 10; WP-C 1; WP-R 1-3) | None | Asymmetric. Stricter: one-sided overlap (UNION-6), PTW-4, ENUM-1, MU-1, validation refusals. Looser: the rest | Full | Matching runs in C | Mostly converges | List of changed decisions in the release notes (X1) |
| **Local effects** | | | | | | |
| UNION-4: TRIM refusals (WP-C 1, 2) | None (refusals and local API errors) | Received types with a TRIM discriminator are no longer matched | XML and dynamic types with TRIM on a discriminator, enum, bitmask, primitive or aggregate fail at load or build time (sticky errors). Under WP-C D2(0) the typebuilder reads invalid member TRIM in received types as DISCARD | Not emitted by either | Conformant (1.3 Table 11 allows treating it as an error) | Release note |
| VAL-16: duplicate and reserved member names (WP-V 11b) | None | None: the peer's minimal types stay valid | Topics of such types cannot be created, also from code that is not regenerated | C++ as C; Python only with clashing names written by hand | Conformant | Rename the member, with `ignore_member_names` on the readers during the transition; warnings beforehand (WP-V 11a) |
| REP-14: types C cannot encode (WP-V 14) | None; topic creation fails with UNSUPPORTED | None | — | C++ throws instead of crashing (cxx 15); Python raises its own error | — | Warning at idlc time |
| Generated descriptor ops (WP-C 8, 10; WP-V 13, 18, 19) | Ops bits (TC on EXT/JEQ4/SEQ/ARR), RESTRICT masks, the base flag for derived keys (WP-V 19); not visible to peers | None | New descriptors on an old library: containment degrades to "drop"; typedef'd-array USE_DEFAULT drops the sample instead of defaulting one element; RESTRICT XML gives BAD_PARAMETER; the base flag is ignored, so a mutable type that needs it keeps the wrong key | Typebuilder ops are built at run time: always consistent | — | Release note |
| Runtime construction (CON-1, CON-2, UNION-11, R-1, O1, PTW-2(a), K-D4) | None (except that `dds_write` refuses unnamed bits) | None on matching; readers on the two versions can differ in which samples they deliver | Full | Python readers inherit it through C normalize; the Python deserializer must handle the newly accepted inputs (C22). C++ readers do not normalize: follow-up. Their own completeness check must change with WP-K 2 and 4 (C22) | — | Release note |

TypeLookup invariants that every package must keep:
- Received TypeObjects are stored and re-emitted byte-for-byte (`ddsi_typelookup.c:466`). This covers label order (WP-U), minimal flags (WP-EQ 8 masks only `kind == COMPLETE` derivations) and SCC hashes (WP-R).
- Hash verification hashes the received object itself (`ddsi_typelib.c:1564`, `:1662`).

### 5. Decisions for the maintainer

**5.1 Closed decisions**

| Id | Decision | Reason |
|---|---|---|
| X1 | **Postponed.** One-sided matches with ≤11.1 are accepted, and the release notes list the changed decisions. Handling of unresponsive readers (a matched reliable reader that never answers a heartbeat stops holding back `min_seq`) is separate later work, not scheduled in §3. | It needs its own design. One rule is an exception and is gated on the peer: strong assignability, through the SPDP flag (WP-EQ). |
| X2 | **Rejected:** no staging over two releases. Everything that breaks lands in the update (§3.2). | One round of changes for users, and no transitional code. |
| X3 | **Closed with X2:** refusals land in the update, without a release that only warns. They use one diagnostic style: GVWARNING naming the clause, once per type id. This includes VAL-16 (WP-V D1) and derived keys (WP-V D6); for derived keys the warning also names the setting that allows them. | A later refusal would be a second break. |
| X5 | **Dropped.** | DISALLOW compares published ids and never waits for TypeLookup. |
| CON-1 (WP-E D1) | Variant A: mask to the common bits outside keys and discriminators. Variant B (DISCARD by default, TRIM masks) is rejected. | Table 18 has no failure case for bitmasks. |
| CON-3 | An element that cannot be constructed and has DISCARD fails the sequence, also beyond the bound. No code change. | Table 17 speaks of the received sequence, and the code already does this. |
| WP-C D3 | USE_DEFAULT on an anonymous array is copied to the element; TRIM goes on the element only. | TypeIds stay stable where the setting has a meaning, and TRIM is not set more often than needed. |
| WP-C D5 | A bad element in a TRIM sequence propagates out of the sequence. | TRIM contains only failures caused by length (Table 11). |
| UNION-4, bitmasks | No TRIM on bitmasks anywhere. | It has no meaning under Variant A. |
| UNION-2 (WP-U D4) | The 1.4 Beta 1 union rules, as a whole, in the update. A reader can select the 1.3 rules with `use_xtypes_1_3_union_assignability` (WP-U 4c). **Changed by the user 2026-12-15 (PR 11):** the 1.3 rules by default, the 1.4 Beta 1 rules with `Compatibility/AssignabilityRules`; the QoS is removed. | 1.4 is expected to be accepted; a single rule out of context would be stricter than both versions. Changed because Connext, CoreDX and 11.1 all use the 1.3 rules, so 1.4 by default gives one-sided matches with every known peer. |
| UNION-6 | A shared label value that is explicit on one side only does not count when it sits on a default member, so some pairs that ≤11.1 accepts give NO_OVERLAP. | You decided "Fix", and the decision then depends only on which value selects which member. |
| WP-U D2b | Labels on the default member are ignored in relaxed strong assignability. | Such a label selects the same member anyway. |
| VAL-2 (WP-U D5) | Labels are read as bit patterns, (a) without D5b. | Legal IDL must have a TypeIdentifier; no peer is known to sign-extend. |
| PTW-3 (WP-P D1) | Per discriminator value, (a). The check runs after NO_OVERLAP and has its own reason code, which departs from the checked result; a WIDENING code then always means that clearing the flag would match. | "No data invented", applied per value. |
| R10 (WP-C) | An optional member with USE_DEFAULT whose value cannot be constructed is absent, whatever its type, not present with the default value of its type. | Decided 2026-12-12. XTypes 1.3 7.2.2.4.4.4.9 initialises an optional member whose value is not provided as not present. |
| PTW-1 | The reader is the wider type, as today. | It fits the rationale in 7.6.3.4.1. The bullet says the opposite, and 1.4 Beta 1 chooses the other direction, so this is an accepted incompatibility. |
| REP-8 (WP-EQ D1) | N and H are left out of Minimal in the update, not after a survey of vendors. MemberFlagMinimalMask is never applied (IS_DEFAULT must stay: WP-P, WP-U). | They do not belong there, and there is one release that breaks. |
| REP-10, TCE-8 (WP-EQ D2, D4) | Aliases, and member names under ignore_member_names, are ignored in relaxed strong assignability, which is the default. Strict on request; relaxed only if both sides are. | Same serialized data. ≤11.1 counts as strict, so both sides decide alike. |
| WP-EQ D3 | DISALLOW stays exact. | It asks for equivalent types, not for strong assignability. |
| RES-1 (WP-R D1, D4) | Clean break, (a). No second hash scheme, no refusal rule, no option. | Only 11.1.0 has recursive types, and they are hardly used. |
| TCE-13 (WP-D D3) | Stop sending 0x72 in the update. | One release. |
| TCE-13 (WP-D D1, D2) | The SSM flag moves to the vendor-specific PID 0x801e. 0x72 is still recognised as that flag, permanently, when it comes from Cyclone (vendor Eclipse), and from nobody else. Cyclone never sends 0x72 again, so TCE-12 could only ever be receive-only. | Decided 2026-12-11: the flag is rarely used. |
| VAL-16 (WP-V D1) | (a) The update rejects types with duplicate or reserved member names. | Decided 2026-12-11. Rejecting later would be a second break. |
| REP-8 (WP-EQ D7) | (a) The idlc option `-f legacy-minimal-type-flags` keeps the old Minimal ids, for generated C and C++ code only. | Decided 2026-12-11. It follows `-f legacy-union-member-ids`. |
| AGG-8 derived keys (WP-V D6) | (c) Supported, but only if a setting allows it. Otherwise no topic can be created with such a type. `#pragma keylist` and `@key` are treated alike. | Changed at your suggestion, 2026-12-11: silly or not, the 1.4 rule is probably here to stay. Instances cannot collapse through matching: such a type never matches its base as a topic type or inside the topic key. Outside the key it can (K-D3), but there no instance is at stake. The details of the setting are WP-V D8. |
| The setting for derived keys (WP-V D8) | `Compatibility/AllowDerivedKeys`, off by default. It applies only to topics that the application creates, also if the struct is nested in the topic type. Matching and remote types do not depend on it. idlc refuses key members of a derived struct, through `@key` and `#pragma keylist` alike, unless it is given its own option `-f derived-keys`. | Decided 2026-12-11; the idlc part changed by the user 2026-12-15: idlc must not depend on the Cyclone configuration. In validation it would also refuse remote types, and break matches of applications that do not use derived keys. |
| K-D3 (WP-K, KEY-7) | (a) Outside the topic key a `@key` member may be missing on one side, in every position. Only must_understand makes it required there. C++ readers need a matching change (C22). | Follows from your remark of 2026-12-11, as I read it: the member does not act as a key there, so `@key` does not imply that it must be understood. |
| K-D4 (WP-K), with MU-1 | (b) Follow 1.4 Beta 1. The reader must know the must_understand members of the writer; what only the reader marks may be missing in the writer. Optional ones count too, unless the types are mutable. **Changed by the user 2026-12-15 (PR 11):** the reader half follows 1.3 by default (a non-optional must_understand member of the reader must exist in the writer) and 1.4 Beta 1 with `Compatibility/AssignabilityRules`; optional ones count in both modes unless the types are mutable (MU-1 stays fixed). | Decided 2026-12-11. Must-understand is about a reader that meets a member it does not know. C++ readers need a matching change (C22). Changed for the same reason as UNION-2. MU-1 is a repair of 1.3 as a whole (the optional exemption contradicts the other column of the same table), as the union fixes are under the union option. |
| Unsorted literals and flags (WP-E D3) | Refused by default; `Compatibility/AllowUnsortedLiterals` accepts them by sorting the internal representation, while served type objects and ids stay as received. | Decided 2026-12-14, after CoreDX was found to send declaration order (WP-E §4). Same pattern as `AllowInvalidExtensibility`. |
| Arrays of typedef'd arrays (WP-A) | XCDR2 nests them: the outer array has a DHEADER, and so has every inner array whose elements are not primitive. The typebuilder always does this; idlc does it by default and keeps the old flattened ops with `-f legacy-flat-typedef-arrays`. | Decided 2026-12-14. §7.4.3.5 rules 7-9 applied as written, Table 7 and its footnote; Connext writes this and CoreDX reads only this (§5.3). |

**5.2 Recommendations accepted on 2026-12-11**

You accepted all recommendations in this section, so they are decisions now. One question inside X4 had no recommendation: whether bounded key strings with TRIM or USE_DEFAULT are treated like key enums and bitmasks. You decided later that day that they are: TRIM and USE_DEFAULT do not work for keys, without exceptions.

Latest additions:

| Id | Question | Decision |
|---|---|---|
| WP-U D6 | 1.4's rule 4 (a label selects members with the same name) and explicit labels on a default member | **(a)** skip such labels, on either side. Consistent with UNION-6 and D2b: removing a redundant label does not change the decision. |
| WP-C D8 | TRIM on a member whose type is a typedef'd array. There is no element flag to move it to | **(a)** keep it on the member, with a warning that points to TRIM inside the typedef. Existing IDL keeps compiling and keeps its ids. |
| WP-EQ D9 | Should relaxed strong assignability ignore TRIM on an array member | **(a)** no. The IDL is rare, and regenerating both sides fixes it. |
| WP-EQ D8 | Names: `Compatibility/StrictAssignability`, `DDSI_CYCLONE_FL_RELAXED_ASSIGNABILITY` | As proposed. |
| K-D2 (WP-K) | Final nested types that differ only in key or must-understand flags | Changed: now **(b)**, ignore both flags in relaxed strong assignability. Such types have the same members on both sides, so must_understand has nothing left to protect, and the key is checked separately. It also makes `@key a` and `@key @must_understand a` equal, which today do not match in a nested final type, even as part of the topic key. Cost: one more erasure bit, in two places. It must be in the update or wait for a second flag (C4); the same holds for WP-EQ D5(a), D6(b) and D9(b). |

Cross-cutting:

- **X4. O1: TRIM and USE_DEFAULT do not apply to the topic key** (WP-C D7). Today they change the key: USE_DEFAULT zeroes a key enum or bitmask, and both shorten a bounded key string. A dedicated commit WP-C 4a (after WP-C 4, with its own tests; C7) makes any construction failure in the topic key a DISCARD (instance identity first). This covers enums, bitmasks, bounded strings and wide strings, bounded sequences, and a discriminator in the topic key. This changes semantics only for invalid values from foreign or raw sources, because the matcher already prevents the other cases. WP-E had assigned O1 to WP-K.
- **X6. Sanitizer setting.** `UBSAN_OPTIONS=halt_on_error=1` goes into the AGENTS.md test command. (The alternative was `-fno-sanitize-recover=undefined` in the SANITIZER CMake setup.) WP-P found an overflow that a non-fatal UBSan report had hidden. Every test run of this series uses it.
- **X7. Test-file layout.** Every package plans its new typewrap tests in `src/core/ddsc/tests/typewrap.c` (C20).
  - (a) Keep the package plans: everything goes into `typewrap.c`, and each package that lands second resolves textual conflicts.
  - (b) New typewrap tests go into per-area files (§6), with a shared test-support header for `init_assignability_*`. This departs from every package's test plan.
  - Decided: **(b)**. The series is long and touches the same file from many packages, and per-area files keep later rebases cheap. It costs one preparatory commit (the support header and CMake registration) before the first package lands.

Per item:

| Id | Question | Decision |
|---|---|---|
| UNION-1 (WP-U D1, D2, D3) | Accept received unsorted labels; idlc default; canonical order | D1(a) accept. D2(i) sort by default with `-f legacy-union-label-order`. D3(A) signed int32 order, and raise an OMG issue (this departs from the checked result). |
| ENUM-2 (WP-E D2, D3) | Log level and a tolerance option | D2 GVWARNING. D3 no option, unless the interop test shows a vendor emitting declaration order. |
| K-D1 (WP-K) | Where the discriminator key rule lives | (a): KEY view at `:5191` |
| WP-EQ D5 | SCC order under erasure: discovery order or stored order | (b) stored order |
| WP-EQ D6 | Ignore IS_EXTERNAL | (a) no |
| PTW (WP-P D2, D3) | Reader USE_DEFAULT discriminator; union runtime check | D2(a) exclude; D3(a) none |
| PTW-2 (WP-P D4) | DISALLOW reader and a missing optional appendable tail | (b): private derived bit `DDS_STREAM_NORMALIZE_PRIVATE_FLAG_EXACT_TYPE` in the non-installed `dds__cdrstream.h`, not in the public enum; **recommended**. Your deferred REQUIRE_FULL_CONSUMPTION decision stays open. If that flag is later set for DISALLOW only (RFC-1 in WP-P §7), the bit coincides with it and is deleted. Alternative: (c), deciding that question now. |
| RES-3, RES-5 (WP-R D2, D3) | Announce a type's own SCCIdentifier; an index-0 root from a peer | D2 announce. D3(ii) keep the proxy and report policy 24. |
| UNION-4 (WP-C D2) | Member TRIM on received types | (0): lenient validation, no matcher refusal, rejected in the local APIs, typebuilder maps it to DISCARD. TRIM discriminators are rejected everywhere (decided). (0) departs from the checked result, which prefers 2(b): lenient validation, but refuse at matching any reader type that contains invalid TRIM, and refuse it in the typebuilder. WP-C's reason: a matcher refusal protects nothing locally (the local APIs already reject it, and the typebuilder reads it as DISCARD), and the equivalence early-outs skip it anyway. |
| CON-2 (WP-C D1, D6) | How the read side learns that a value was defaulted; an invalid discriminator inside a contained value | D1: read repeats normalize's checks without changing the buffer (R3). D6: propagate. |
| UNION-11 (WP-C D4) | Padding tolerance | Exact lengths |
| REP-14 (WP-V D3) | C-unencodable but spec-valid types | (b) warning plus RESTRICT plus UNSUPPORTED at topic creation; `-Werror` makes it an error |
| WP-V D2, D4, D5, D7 | Name checks for minimal objects; `@hashid("")` warning; derived extensibility; REP-13 aid | D2(a) complete objects only; D4(b) warn; D5(a) inherit; D7(b) warn |

**5.3 Found while designing, with no owner yet**
- `union_case_label_to_disc_value` truncates labels of 64-bit discriminators (`ddsi_typebuilder.c:170-187`; WP-U §8).
- `#pragma keylist D a` with a base member puts FLAG_KEY on the base's ops (WP-V `pk2.idl`).
- `#pragma keylist` sets the key flag on the member itself, which all types that share the base then have. With `#pragma keylist LD a k` and `#pragma keylist LE e` on two structs derived from the same base, LE gets the keys a and e. idlc says nothing. `@key` is not affected.
- `#pragma keylist D b` with `long b, c;` makes c a key as well, because the flag sits on the member that both declarators share. And `-f keylist`, documented as ignoring annotations, still counts `@key`.
- A remote type that turns out to be invalid stops the match without any incompatible-QoS status, because endpoints are only evaluated again when a type becomes resolved (`update_type_state_locked`). The other side may see a match, and a reliable keep-all writer then blocks. Reporting TYPE_CONSISTENCY there would help with every type that WP-V refuses.
- `dds_lookup_instance` fails, and a debug build then aborts in `dds_instance_get_key`, if only the endpoint QoS sets a data representation that differs from the topic's (`dds_serdata_default.c:828`, `dds_instance.c:287`). Found by a probe with flat types; cause not investigated. **Same defect as F4, fixed in PR 4 stage 3.**
- `processor.c:505-508` precedence bug.
- cdds-py: its type builder sets USE_DEFAULT for a field annotation named `default` (`_xt_builder.py`, `_xt_member_flag`), but nothing public sets that annotation and idlpy does not emit `@try_construct`. If it is ever exposed, the Python deserializer has to construct contained values itself: it reads the normalized data, which keeps a value that the C reader replaces by its default or leaves absent as received (found 2026-12-12).
- cdds-py: `md5(str)` TypeError (`_main.py:107`), no range check on sequential IDs, TK_STRING8 accepted, the A/B minimal hash mismatch.
- C++ readers do not normalize (C22). Their completeness check does have an owner: it goes with WP-K 2 and 4.
- **To check, asked 2026-12-12: arrays of typedef'd arrays at other vendors.** Cyclone flattens them into one array, in idlc (`libidlc__descriptor.c`) and in the typebuilder alike (WP-C §2.2, Typebuilder bullet), so a change has to cover both and the test that compares their ops. Your view is that with different try-construct settings for the outer and inner elements they should no longer be flattened. Before changing that, find out what other implementations (RTI Connext, eProsima Fast DDS, OpenDDS, and any other with XTypes support) do: whether they write a DHEADER for each inner array in XCDR2, and whether a failing inner element gives the whole inner array its default value when the outer elements have USE_DEFAULT and the inner ones DISCARD. Keeping the inner arrays separate changes the XCDR2 bytes, so the answer decides interoperability, not only construction.
  - **Answered for RTI Connext 7.7.0, 2026-12-14: Cyclone's XCDR2 for these types is wrong, whatever the try-construct settings.** Probe: `typedef long I2[2]; @final struct aoa_i { I2 x1[3]; };`, `aoa_s` the same with `typedef string<4> S2[2]`, and `long x1[3][2]` (`md_i`, `md_s`) for comparison. The setup was the Connext test program from dds-xtypes in the qubuntu24 VM, a Cyclone 11.1.0 reader and writer with `AllowMismatchingTypeId`, and the payloads taken from a Cyclone packet capture and decoded again with xmltype from this branch.
    - The spec's serialization rules (§7.4.3.5, rules 7–9) give an array whose element is not primitive a DHEADER, and an alias is serialized as its base type. So `aoa_i` is a DHEADER followed by six ints, and `aoa_s` an outer DHEADER, then for each inner array a DHEADER and its two strings. A real multi-dimensional array is one array: `md_i` has no DHEADER, `md_s` one.
    - Connext writes exactly that: `aoa_i` is `18000000` followed by 1..6, and `aoa_s` has the inner DHEADERs 15, 17 and 14. Its TypeObjects keep the alias as well: `aoa_i` and `md_i` have different minimal and complete hashes. Cyclone's TypeObject also keeps the alias, and Cyclone does not match `aoa_i` with `md_i`.
    - Cyclone writes `aoa_*` exactly like `md_*`: idlc emits one `ARR` of 6 for `aoa_i`, `md_i` and `aoa_s` alike, and the typebuilder does the same. So with Connext in XCDR2: Cyclone reads Connext's `aoa_i` as `[[24,1],[2,3],[4,5]]` without any error, and drops every `aoa_s` sample without saying why. Connext rejects both of Cyclone's (`RTIXCdrInterpreter_fastDeserializeSample:Probe::I2:unknown deserialization error`). XCDR1 has no DHEADERs and works both ways.
    - Not tested: the try-construct half. RTI's XML type format has no way to set an array's element flags (`arrayElementTryConstruct` is a Cyclone extension; a `tryConstruct` on a typedef is ignored by both). Since the inner arrays must stay separate in XCDR2 anyway, the question whether to flatten when the settings differ no longer arises.
    - **TwinOaks CoreDX 6.14.1, same day: reads the nested form too.** Its TypeObjects keep the alias, and its minimal and complete hashes equal Cyclone's for all four types. In XCDR2 it accepts Connext's nested `aoa_i` and `aoa_s` and rejects Cyclone's flattened ones ("unmarshal array failed to parse element [0]"), also when the types match. Its controls work: Cyclone's and Connext's `md_i`/`md_s`, and Cyclone's `aoa_*` in XCDR1. What CoreDX itself writes could not be observed: its test program cannot load a sample with an array of arrays from XML (`failed to set STRUCT element 'x1': NO_DATA`) and cannot print one (`error printing array: BAD_PARAMETER`), so it never publishes these types. As a direct check, Cyclone wrote the nested bytes itself, using stand-in types named `Probe::aoa_i` (`long x1[7]` holding 24, 1..6) and `Probe::aoa_s` (uint32s and strings laid out as Connext's payload), sent without type information (dds-xtypes' Cyclone test program with `--disable-type-info`, which now strips it from the topic descriptor). CoreDX accepted both, and still rejected Cyclone's real, flattened `aoa_i` sent the same way.
    - Also not tested here: Fast DDS, OpenDDS; sequences of typedef'd arrays, typedef'd arrays as union cases, and typedefs of typedefs. Fixing the encoding changes the XCDR2 bytes of these types between Cyclone versions.
  - **Decided 2026-12-14: nested, as the spec's rules give it (reading A of WP-A §1).** idlc nests by default, and `-f legacy-flat-typedef-arrays` keeps the old flattened ops for XCDR2 compatibility with ≤11.1. The typebuilder nests by default, and the API flag `DDS_TOPIC_DESCRIPTOR_LEGACY_FLAT_TYPEDEF_ARRAYS` keeps the old flattened ops (added by the user 2026-12-15; originally the typebuilder had no option). Design, consequences and commits: WP-A.
- O7: the writer's enum check is bypassed for memcpy-optimised types, so out-of-range enum values are written without a check (`dds_stream_write_sampleLE`, `dds_cdrstream.c:2363-2379`). WP-E fixes the bitmask analogue (WP-E 7) and assigned the enum case to WP-C, which did not take it. WP-E suggests a value-check pre-pass before the memcpy, because excluding enums from the fast path is costly.

### 6. Test strategy

**Test files and suites**
- X7(b): new typewrap tests go into per-area files instead of all into `src/core/ddsc/tests/typewrap.c`:
  - `typewrap_union.c` (WP-U, WP-P union);
  - `typewrap_keys.c` (WP-K);
  - `typewrap_equivalence.c` (WP-EQ, label-order erasure);
  - `typewrap_scc.c` (WP-R);
  - `typewrap_validation.c` (WP-V, WP-E, WP-C, and VAL-2).
  
  Register them in `src/core/ddsc/tests/CMakeLists.txt`. They share `init_assignability_*`, which should move to a small test-support header. Under X7(a), each package adds its tests to `typewrap.c` as its own test plan says.
- Changes to existing expectations are made only by the package that owns the behaviour:
  - `cdrstream.c` t8 rows: WP-E;
  - `cdrstream.c` `tryconstruct` rows 6b, 6e and 6f (`:6190-6198`), `tryconstruct_nested_seq` f7 (`:6480`), and `dynamic_type.c:715`: WP-C;
  - `dynamic_type.c` `bitmask`/`enum_type`: WP-E;
  - `cdrstream.c` `check_appendable_prevent_type_widening_normalize`: WP-P; its `nested-mu-missing` rows: WP-K 4;
  - the other rows in `cdrstream.c` with a missing must_understand member (`check_mutable_required_members_normalize`, `check_xcdr1_appendable_normalize`, `check_xcdr2_appendable_normalize`), `nested_key` and `declared_key_matching_controls`: WP-K 4 (K-D4);
  - `typewrap.c:634-636`, `:719-720` comments: WP-K;
  - the mode argument in direct calls of `ddsi_xt_is_assignable_from`: WP-EQ 2, for every test that exists by then.
- IDL changes go into separate modules: `TC2` (WP-C) and the t9 types (WP-E) in `CdrStreamTryconstruct.idl`. New files: `XSpaceUnionLabels.idl` (WP-U), `XSpaceMinimalEquivalence.idl` (WP-EQ), `RecursiveVectors.idl` (WP-R), `data_representation_cases.idl` (WP-V).
- ddsi tests:
  - new `src/core/ddsi/tests/plist_vendor.c` (WP-D, full `ddsi_init` fixture);
  - additions to `plist_leasedur.c`: the SPDP flag and an injected strict or relaxed participant (WP-EQ), and an injected 11.1.0 participant with a recursive type (WP-R).
- idl tests: `libidl/tests` (annotation, inheritance, union, parser), `libidlc/tests` (`type_meta.c`, `descriptor.c`), idlc `xtests` (the supported-representation cross-check).

**xmltype**
- One new directory per package, each added with its own `add_subdirectory` line:
  - `union_labels/` (WP-U);
  - `enum_bitmask/` (WP-E);
  - `widening/` (WP-P);
  - `minimal_equivalence/` (WP-EQ).
- Additions to existing directories: `key_mapping/outside-key.xml` (WP-K), `inheritance/` (WP-V AGG-5 and derived keys), `collections/rename.xml` (WP-EQ).
- Appendable-union cases use `XCDR 2` only (XCDR1 returns 77). The XCDR1 cases of WP-U 6b land with or after UNION-11.

**Cross-package regression tests**, to add in the later of the two packages:
- WP-K and WP-V: creating a topic of a type that contains a derived struct with its own key members fails by default, also if the struct is nested. With `Compatibility/AllowDerivedKeys`: it matches itself and, as a topic type, its flattened equivalent (not under DISALLOW_TYPE_COERCION; nested only if it is appendable or mutable, because the ids differ); it does not match its base in either direction (keyed and keyless base), as a topic type, key member, element of a key sequence or case of a key union; outside the topic key, nested D and B match both ways where the ordinary rules allow it, and the samples arrive, in C and in C++. A node with the setting off matches the same remote types as one with it on: reader `O{w}` against writer `O{w; D n}`, a flattened equivalent, and nested B against nested D. `D : B` without own keys stays assignable to and from a keyed B, where the other rules allow it.
- WP-K and WP-C: a `@key` member outside the topic key that exists on one side only is accepted in the sequence and union-topic positions, and a writer-only `@must_understand` member is still rejected.
- WP-U and WP-EQ: an out-of-order final union nested in a final struct and in a sequence, between sorted and `-f legacy-union-label-order` builds:
  - matches on both sides if both nodes are relaxed;
  - does not match, on either side, if one of them is strict, or under DISALLOW;
  - as a topic type it matches in both modes, and not under DISALLOW;
  - when relaxed, matches with both operands minimal, and with one complete and one minimal;
  - a recursive union variant.
- WP-C and WP-EQ: a final struct with `@try_construct(TRIM) string<4> a[2]` in a strong position, one side with the member flags of older code: no match on either side, also when both are relaxed (under WP-EQ D9(a)).
- WP-K, WP-C and WP-E:
  - union topic with a case struct carrying key members (R-1): delivered under XCDR1 and XCDR2 with USE_DEFAULT containment inside the case;
  - whole-union key: still DISCARD;
  - bitmask leaf in a union-topic case: masked;
  - bitmask leaf in a whole-union key: DISCARD.
- WP-C and WP-P: an appendable struct with a missing optional tail and a USE_DEFAULT nested member, under `PREVENT_TYPE_WIDENING` and `EXACT_TYPE`, normalized and then read through WP-C's check-only re-walk. Normalize and read must agree.
- WP-P and WP-EQ: `t7_4 ← t7_3` and xmltype `SD/SDX`, `SE3/SE2D`. These are IS_DEFAULT regressions, and they must keep passing after WP-EQ 8, which leaves IS_DEFAULT in Minimal.
- WP-P and WP-U: PTW-3's accepted union pairs still match under the 1.4 member rules.
- WP-R and WP-EQ: an 11.1.0 fixture descriptor of a recursive type and the new one, with `AllowMismatchingTypeId=true` on both sides: no match under DISALLOW.
- WP-R's legacy fixtures and WP-EQ's `minimal_ids_pinned` use types that contain neither out-of-order unions nor recursion, unless the test is about them.

**Generated sources**
- `check_generated_sources` covers the `_confgen` outputs and `ddsi_xtypes_generated_check`. The latter is idlc output with `-t` (no type information) for `src/core/ddsi/idl/*.idl`, which use no `@try_construct`, `@data_representation` or `@hashid("")` (checked).
- So the type-system packages must leave it unchanged. Run it after:
  - every libidlc or type-information change (WP-C 8/10/11, WP-V 12/13/14/18/19, WP-U 3, WP-R 6/8, WP-EQ 8);
  - every edit to `ddsi__cfgelems.h` or `ddsi_config.c` (WP-EQ 2, WP-V 20, WP-D 3, WP-R 2). Regenerate after each rebase; never merge the hashes by hand.

**Sanitizer and leak runs**
- Every commit runs the full suite with the AGENTS.md command. With X6 that command gains `UBSAN_OPTIONS=halt_on_error=1`:
  ```sh
  LSAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 \
  CYCLONEDDS_URI="<General><Transport>fakeudp</Transport></General>" \
  ctest --test-dir build -j2 --output-on-failure
  ```
  Independently of X6, WP-P's union-witness tests and the C1 int64-extreme cases are verified manually with `UBSAN_OPTIONS=halt_on_error=1`, and the run is listed in the PR (WP-P §6).
- The build uses Homebrew LLVM with `-DSANITIZER=address,undefined`.
- Additional configurations:
  - WP-D: an SSM-off build (the `ddsi_plist.c:2283` table assert).
  - WP-EQ: a build without `DDS_HAS_TYPELIB` does not set the relaxed flag (bit 7). Run the matching tests with `StrictAssignability` true as well.
  - WP-V: run the derived-key tests with `AllowDerivedKeys` true and false.
  - WP-C, WP-E: big-endian normalization paths (write LE/BE, normalize in place).
  - WP-U, WP-K, WP-P: prototypes verified with `-DSANITIZER` and fatal UBSan.
- Fuzzing: build `fuzz/` with `bash fuzz/local.sh` (Homebrew LLVM; `CYCLONEDDS_HOME=/Users/erik/C/cdds/CC/install`; `CYCLONEDDS_PYTHON=/Users/erik/C/cdds-py`). Run `fuzz_type_graph` and the RTPS-message fuzzer for a fixed time after every validation change (WP-V, WP-E, WP-C 1, VAL-2) and before merging WP-R 3 and 6. WP-R extends `fuzz_type_graph.cc` with index-0 dependencies, count −1, and index-0 TypeMap pairs.

**Bindings**
- cdds-py:
  - `tests/test_xt_union_labels.py` (sort and legacy switch; VAL-2);
  - minimal ids of nested and `@autoid(HASH)` types equal to idlc's (WP-EQ 9);
  - a C↔Python TreeNode round trip (WP-R);
  - idlpy `@data_representation` mapping (WP-V 17);
  - keys of rebuilt derived classes (WP-V 24);
  - Python reader cases for an omitted XCDR1 appendable case, an absent union-topic key member and a USE_DEFAULT-defaulted case (WP-C's C22 probe, kept as tests);
  - the fuzz byte-equality check against the matching idlc.
- cyclonedds-cxx:
  - XML-only topic throws without crashing under ASan;
  - `idlc -l cxx` honours `-f legacy-union-label-order` and `-f legacy-minimal-type-flags`;
  - REP-13 traits;
  - `isKeyless()` and the key hash of a derived key over a keyless base (WP-V 22), and `#pragma keylist` with an inherited member (WP-V 23);
  - the completeness check of C22.

**Manual mixed-version checklist** (release gate for the update)
- Setup:
  - Build three nodes into separate trees: **11.1** (release 11.1.0), **relaxed** (the update with its default configuration) and **strict** (the update with `Compatibility/StrictAssignability` true). Relaxed and strict can share one tree.
  - Each tree generates its own code with its own idlc. "Legacy" means the update's idlc with the option named.
  - Use the 11.1.0 release as the old node, not a development version after it: those send bit 6 and already decide some pairs differently. (They count as strict too.)
  - Run two processes over loopback with unicast peers; lo0 multicast does not work on the development machine.
- Run every row in both directions, as writer and as reader, with reliable endpoints. Check the data, and check `dds_get_publication_matched_status`, `dds_get_subscription_matched_status` and the incompatible-QoS statuses on both sides, so that one-sided matches show up (X1).
- "Match" means that both sides match and data arrives. "None" means that neither side matches.

| # | Topic | relaxed or strict with 11.1 | relaxed with relaxed | strict with relaxed or strict |
|---|---|---|---|---|
| 1 | Control: types without any of the features below | match | match | match |
| 2 | Final `@nested` struct in a final struct, same IDL | none, policy 24 on both sides | match | match |
| 3 | As 2, one side with `-f legacy-minimal-type-flags` or with code from 11.1 | match if the updated side has the old ids | match | none |
| 4 | As 2 without `@nested`, one side with a typedef for the inner member's type | none | match | none |
| 5 | Final union with `case 3: case 1:` as the topic type | one-sided (updated side); match with `-f legacy-union-label-order` | match, sorted or legacy | match, sorted or legacy |
| 6 | The union of 5 nested in a final struct | none; match with the option | match, sorted or legacy | match only if both are sorted or both legacy |
| 7 | Final union with two cases reordered, automatic ids (1.4 rules) | one-sided (updated side) | match | match |
| 8 | Mutable union with a case renamed and given a new id | one-sided (11.1 side) | none | none |
| 9 | Recursive `M::TreeNode` and `M::A/B` | none, no status | match | match |
| 10 | Final struct with `@try_construct(TRIM) string<4> a[2]`, nested in a final struct | none | match; none if one side uses code from 11.1 | as relaxed |
| 11 | A `@hashid("")` member | none; match if the updated side uses `@id(0x098C1DD4)` | match | match |
| 12 | Final struct nesting a `@data_representation(XCDR2)` struct | updated reader with an 11.1 XCDR1 writer: none. Updated writer with an 11.1 reader: match | match | match |
| 13 | Rows 2, 5, 9 and 10 with a DISALLOW_TYPE_COERCION reader | none | match if both use new ids, else none | as relaxed |
| 14 | A dynamic enum `{B=1, A=0}` | the updated side does not match | match | match |
| 15 | An SSM-favouring reader, once with the SSM address from a network partition and once as the default multicast address | delivery in all cases. Updated reader with an 11.1 writer: no SSM with the partition | SSM | SSM |
| 16 | A type with a derived key (through `#pragma keylist`) against its flattened equivalent; on the update, `AllowDerivedKeys` on at the node with the derived type only | match | match | match |
| 17 | Row 8 with `dds_qset_xtypes_1_3_union_assignability` set on the updated reader | match with an 11.1 writer | one-sided (reader side); match within one process | as relaxed |

- Also check, on the update alone:
  - code generated by 11.1 for a recursive topic type: `dds_create_topic` fails with BAD_PARAMETER and the warning says that it must be regenerated;
  - code generated by 11.1 for a type with a `discriminator` case: `dds_create_topic` fails and names the member (under WP-V D1(a)).
- Record the trace of the strong-assignability mode per peer (WP-EQ 2.2), to confirm that 11.1 is taken as strict.
- Repeat rows 2, 5 and 9 with a cdds-py node on each side.
- Optional, before the release: the enum order exchange of WP-E §4, and minimal type flags (WP-EQ §4), with other vendors.

**Files consulted for checks:** `/Users/erik/AI/cdds/src/core/ddsi/src/ddsi_typewrap.c`, `/Users/erik/AI/cdds/src/core/ddsi/src/ddsi__typewrap.h`, `/Users/erik/AI/cdds/src/core/cdr/src/dds_cdrstream.c`, `/Users/erik/AI/cdds/src/core/ddsi/src/ddsi_endpoint.c`, `/Users/erik/AI/cdds/src/core/ddsi/src/ddsi_endpoint_match.c`, `/Users/erik/AI/cdds/src/core/ddsi/src/ddsi__plist.h`, `/Users/erik/AI/cdds/src/core/ddsi/CMakeLists.txt`, `/Users/erik/AI/cdds/CMakeLists.txt`, `/Users/erik/AI/xtypes-1.3-assignability-deviations.md`, `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/annot/checked.json`.

## 4. Package designs

### WP-U: Union assignability and labels (design, revised after review)

#### 1. Overview

This package changes how Cyclone stores, compares and emits union case labels. It replaces the 1.3 rules that say which members of two unions belong together with those of 1.4 Beta 1 (D4). And it reorganises `xt_is_assignable_from_union` (`src/core/ddsi/src/ddsi_typewrap.c:4188-4350`) so that the Table 19 UNION_TYPE rules are applied per discriminator value instead of per member pair. Everything here lands in the update.

- **Comparison (receive side).** Assignability no longer depends on the order of a member's `label_seq`. For each union, a per-evaluation index holds the normalised label values, sorted, each with the member it selects. Every label helper looks values up in that index (UNION-1, receive side).
- **1.4 Beta 1 union rules.** The 1.3 bullet "same name if and only if same ID" now applies only to mutable unions. Final and appendable unions may also pair members whose IDs both equal their member index, so reordering cases with automatic IDs no longer prevents a match. In return, a label that both sides assign to a non-default member must select members with the same name. The rules sit in one function, so they can be changed if 1.4 changes before it is final.
- **Emission.** idlc sorts each case's labels in `add_union_case` (UNION-1, emit side). This changes TypeIdentifiers for affected IDL.
  - Nodes running 11.1 or older decide matches with their own order-dependent code, so no receive-side change on new nodes can keep them matching. The migration mechanism is an idlc option that keeps declaration order (`-f legacy-union-label-order`, decision D2), plus an idlc warning on every union whose labels get reordered.
  - Label order is one of the things erased in the relaxed mode of strong assignability (WP-EQ). That lets applications built with and without the option, or with old and new cdds-py, match each other where the rule requires equal identifiers. It applies only if both sides are relaxed, never to DISALLOW_TYPE_COERCION, and never to 11.1 or older.
- **Final unions.** They are compared by value-to-member label sets: the explicit labels of non-default members, plus whether a default exists. The member-count check, the same-ID pairing and the per-member label comparison go away (UNION-2); the 1.4 rules decide which members belong together. Explicit labels on the default member are ignored, both in that comparison and in the common-label test (UNION-6). The common-label (NO_OVERLAP) test applies only to non-final unions (UNION-8).
- **Writer labels the reader cannot hold.** When the reader discriminator's TryConstruct is DISCARD, a writer label that the reader discriminator cannot represent selects nothing and is skipped (UNION-3).
- **USE_DEFAULT reader discriminator.** The "defaulted reader member" (b) and "truncated writer member" (c) rejections apply only to final unions (UNION-5). The mutable relaxation has no dependency. The appendable relaxation lands with or after UNION-11 (WP-C 3), because XCDR1 otherwise drops the (b) samples.
- **VAL-2.** Labels of unsigned discriminators up to 32 bits are read as int32 bit patterns of the discriminator value, and idlc emits uint32 labels at or above 2^31 that way. 64-bit labels outside the int32 range stay refused, and so do sign-extended 8/16-bit labels (D5).

Items covered: UNION-1, UNION-2, UNION-3, UNION-5, UNION-6, UNION-8, VAL-2, and the adoption of the 1.4 Beta 1 union rules (D4).

#### 2. Per item

##### Shared rework of the label helpers (the base for every item)

**Root cause.** Three helpers assume that each member's `label_seq` is sorted by signed int32 value:
- `xt_union_label_selects` (`ddsi_typewrap.c:3836`) does a merge walk;
- `xt_union_labels_match` (`:3853`) compares element by element;
- `xt_union_label_seq_contains` (`:3865`) does a binary search. `xt_union_explicit_member_for_label` (`:3892`) and `xt_union_selected_member` (`:3902`) use it.

Validation (`xt_valid_union_case_labels`, `:1270-1366`) sorts a private copy for the duplicate check (`:1343`). It neither rejects nor normalises an unsorted sequence.

The `xt_type` keeps the received `label_seq` (`:2090-2098`, `:2268-2276`), and `xt_typeid_gen_emit_typeobject` re-emits it unchanged (`:6267-6276` minimal, `:6421-6430` complete). The stored sequence must stay as received for two reasons:
- TypeLookup replies are rebuilt from the `xt_type` (`ddsi_typelookup.c:466`, `ddsi_xt_get_typeobject_impl`).
- Minimal ids are derived from received complete types.

Both must stay byte-identical to what the peer hashed. Hash verification of a received TypeObject is not one of the reasons: it hashes the received object itself (`ddsi_typelib.c:1564`, `:1662`).

**Change.** Add a per-evaluation label index to `ddsi_typewrap.c`. It is built from the stored labels and never stored in the type.

```c
struct xt_union_label { int64_t value; uint32_t member; };   /* member: index in members.seq */
struct xt_union_labels {
  const struct xt_type *u, *disc;      /* union and its unaliased discriminator */
  uint32_t n;                          /* explicit labels of all members, incl. the default member's */
  struct xt_union_label *v;            /* sorted by value; unique (validation refuses duplicates) */
  uint32_t def;                        /* index of IS_DEFAULT member, or UINT32_MAX */
};
static bool xt_union_label_value (const struct xt_type *disc, int32_t label, int64_t *value);  /* VAL-2 normalisation */
static bool xt_union_labels_init (struct xt_assignability_context *ctx, struct xt_union_labels *ul, const struct xt_type *u);
static void xt_union_labels_fini (struct xt_union_labels *ul);
static const struct xt_union_member *xt_union_labels_explicit (const struct xt_union_labels *ul, int64_t v); /* bsearch; NULL if none */
static const struct xt_union_member *xt_union_labels_select (const struct xt_union_labels *ul, int64_t v);   /* explicit, else default, else NULL */
static bool xt_union_labels_same_set (const struct xt_union_labels *l1, const struct xt_union_labels *l2, int64_t *first_diff); /* final rule */
static bool xt_union_labels_common (const struct xt_union_labels *l1, const struct xt_union_labels *l2);  /* non-final rule */
static bool xt_union_disc_value_valid (const struct xt_type *disc, int64_t v);   /* signature: int32_t -> int64_t */
```

- **Allocation.** `xt_union_labels_init` allocates with `ddsrt_malloc`, which aborts on OOM. That matches `xt_expand_basetype` (`:3469-3494`) and `xt_dup`, so no new reason code is needed.
- **Cost.** O(L log L) per union pair, and pairs are memoised per context. A linear scan would avoid the allocation but costs O(L1·L2). A received union with a uint16 discriminator can carry 65,536 labels, which makes the scan a denial-of-service risk on the matching thread.
- **Names.** `xt_union_label_cmp` already exists (`:1052`, an int32 comparison used by validation), so the index needs its own comparator name.
- **Normalisation.** Each side's labels are normalised with that side's own discriminator. Strongly assignable discriminators are of the same kind, except bitmask↔uint (`xt_writer_invalid_value_count`, `:4017-4066`). Until commit 7 (VAL-2), `xt_union_label_value` is the identity, except that bitmask labels become `(uint32_t) label`, as `xt_union_disc_value_valid` already treats them (`:3943`).
- **Replaced helpers:** `xt_union_label_selects`, `xt_union_labels_match`, `xt_union_label_seq_contains`, `xt_union_explicit_member_for_label` and `xt_union_selected_member`.
- **Callers converted:**
  - `:3892`, `:3935`, `:4005-4012`, `:4068-4095` and `:4175-4186` (the ordinary path);
  - `xt_union_key_arm_assignable` and `xt_union_key_arms_assignable` (`:4352-4440`; uses at `:4399` and `:4419`);
  - `xt_key_faithful_union` (`:4527`).
- **Label type in diagnostics.** The label argument of `xt_non_assignable_union_member` (`:3445`) and the `label` field of `struct xt_nonassign_path` (`:122-128`) are widened to `int64_t`. A new `bool label_valid` says whether the entry carries a label at all; today callers without one pass 0. WP-P uses the same field (integration C13).
- **`struct xt_union_assignability_ctx`** (`:3925-3933`) gains:
  - `struct xt_union_labels l1, l2;`
  - `enum xt_try_construct t1_disc_tc;`, which replaces `t1_disc_use_def`;
  - `bool final;`
  - `t1_disc_def_v` becomes `int64_t`.
- **TryConstruct helper.** Add `enum xt_try_construct { XT_TC_DISCARD, XT_TC_USE_DEFAULT, XT_TC_TRIM }` and `static enum xt_try_construct xt_member_try_construct (uint16_t flags)`, replacing `xt_try_construct_is_use_default` (`:3919-3923`). It maps both 01 and the invalid 00 to DISCARD. 00 is accepted only with AllowInvalidTryConstruct, and at run time it is TC_REJECT (`ddsi_typebuilder.c:754-767`), which drops the sample like DISCARD.

**Function structure after WP-U.** WP-K and WP-P build on this interface.

```c
static bool xt_is_assignable_from_union (gv, context, t1, t2, tce)
{
  /* 1 */ extensibility equal                                    (unchanged, :4194)
  /* 2 */ discriminator strongly assignable                      (unchanged, :4196-4203)
  /* 3 */ uctx init, incl. xt_union_labels_init (l1, l2)
  /* 4 */ discriminator key rule (:4219-4227)                    -> WP-K limits it to the topic pair
  /* 5 */ final (or, until WP-P 3 lands, prevent_type_widening): xt_union_labels_same_set + has-default equal -> MISSING_CASE
  /* 6 */ xt_union_members_correspond: the 1.4 Beta 1 member rules 1-4 (replaces the 1.3 name/ID bullet, :4244-4256)
  /* 7 */ default/default assignability (moved out of the T1xT2 loop, one check)
  /* 8 */ per T1 explicit label reaching the writer default (xt_union_member_reaches_writer_default via l2)
  /* 9 */ writer-label loop over l2.v[]: m1 = xt_union_selected_reader_member (&uctx, v, &dropped)
          (UNION-3 skip, UNION-9 substitution; PTW "Rule B" kept verbatim for WP-P to delete);
          types only, names and IDs are done in step 6
  /*10 */ USE_DEFAULT unlabeled invalid writer values (UNION-5)
  /*11 */ non-final: xt_union_labels_common (l1, l2) else NO_OVERLAP
  /*12 */ hook for WP-P, last: if (tce->prevent_type_widening && !xt_union_no_widening (...)) return false;
  fini l1, l2
}
```

The checks keep their current order: extensibility, discriminator, key, final identity (as early as `:4234` is now), member names and IDs, member types, USE_DEFAULT, NO_OVERLAP. No expected reason code in the existing tests changes (prototype, see the 1.4 section).

##### UNION-1: label order

**Root cause (emit).** `add_union_case` (`src/tools/idlc/libidl/src/descriptor_type_meta.c:952-1002`) copies labels in declaration order (`:984-999`). Enum literals and bitflags are already sorted (`:1382-1383`, `:1482-1483`).

**Root cause (receive).** The helpers above rely on order. As a result, `case 3: case 1:` gives MISSING_CASE between identical final unions, and an appendable pair that will be misread is accepted (`$XT13/minequiv/t1.out`).

**Change (receive).** Assignability uses only the label index, so order no longer matters. Validation keeps accepting unsorted sequences, because every deployed Cyclone emits them (D1). Add a GVTRACE note when a member's labels are not in canonical order, and a comment at `:1343` saying that order is not relied on.

**Change (emit); the default and the option name are subject to D2:**
- **Sorting.** After filling `m.common.label_seq` and `c.common.label_seq` in `add_union_case`, `qsort` both buffers with the canonical comparator: signed int32 order of the stored value (D3). That is the order `ddsi_dynamic_type.c:881` already uses, so dynamic and XML types are unchanged.
- **New option `-f legacy-union-label-order`.**
  - Add `bool legacy_union_label_order` to `idl_config` (`libidl/include/idl/processor.h:83`, next to `legacy_union_member_ids`), default it in `processor.c:205`, and add an option entry in `idlc/src/idlc.c:588`.
  - With the option set, `add_union_case` keeps declaration order (today's bytes).
  - Under D2(ii) the option's sense flips: it is spelled `-f sorted-union-labels`, and the default keeps declaration order.
  - It is a separate option from `-f legacy-union-member-ids` and from WP-EQ's `-f legacy-minimal-type-flags`. A type affected by more than one needs each of them to keep its old identifier.
- **New warning `IDL_WARN_UNION_LABEL_ORDER`**, added to `processor.h:64-70`, with `-Wno-union-label-order` in the `-W` handling at `idlc.c:620`.
  - It is raised once per case from `idl_finalize_union` (`libidl/src/tree.c:2320`), not from `add_union_case`, which may run once per topic.
  - It fires when a case has at least two labels not in canonical order and the emitted order differs from the declared order.
  - Text, roughly: "case labels of U reordered in type information; TypeIdentifier differs from Cyclone before <version>; use -f legacy-union-label-order while such peers remain".
  - Under D2(ii) it instead reports that the type information is non-canonical.
- **No ops change.** The C backend's JEQ order comes from `libidlc__descriptor.c`, which is untouched. Only the type-information blobs embedded in generated sources change. That includes C++: idlcxx embeds them through `generate_typeinfo_typemap` (`/Users/erik/AI/cxx/src/idlcxx/src/traits.c:191-206`), which runs libidl's `descriptor_type_meta.c` with the same `pstate`, so the option and the warning apply to `idlc -l cxx` as well (by reading).

**Change (label-order erasure, section 3).** In relaxed strong assignability, a union whose only difference is label order is equivalent to its sorted form. Applications built with and without the legacy option, and old and new Python, then still match when the union is nested where strong assignability is required. In strict mode they do not.

**Before and after.**
- `@final union U switch(long){case 3: case 1: long a; case 2: short b;}` against the `case 1: case 3:` form.
  - Before: MISSING_CASE both ways, and `struct S {sequence<U> s;}` fails with WR_TYPE_NOT_DELIMITED.
  - After: idlc gives both spellings the same TypeIdentifier by default.
  - A TypeObject from an old build, or one built with the legacy option, is assignable to the sorted form directly. `S` also matches if both sides are relaxed; if either is strict, it stays WR_TYPE_NOT_DELIMITED.
- Reader `@appendable union R switch(long){case 3: case 1: @id(1) long a; case 2: @id(2) short b;}` against writer `W {case 2: @id(2) short b; case 1: @id(3) float c;}`.
  - Before: assignable, then misread.
  - After, on new nodes: rejected because label 1 selects `a` in one and `c` in the other (rule 4 of the 1.4 section). With ignore_member_names: INCOMPATIBLE_TYPE (long against float).

**Edge cases.**
- Labels are sorted only within a member: Annex B orders each member's `label_seq`, not the union as a whole.
- An enum-discriminated case `case B: case A:` is sorted by literal value.
- The discriminator may be an alias. Sorting needs no type information under D3(A), because it compares the stored int32 values. The conversion to int32 (VAL-2) does need the discriminator type.

##### UNION-2, UNION-6, UNION-8: the identity rule for final unions and the common-label rule

**Root cause:**
- `:4234` rejects final pairs whose member counts differ.
- `:4278-4283` compares `label_seq` and IS_DEFAULT per same-ID member pair.
- `:4303-4306` rejects final pairs, and any pair under prevent_type_widening, that lack such a pair.
- `:4284` and `:4346` count any label shared between any two members, default members included, on either side and for every extensibility.

**Change.**
- Delete `:4234` and the `m2_id_match` / `m2_labels_match` / `t1_selects_t2_member` bookkeeping (`:4239-4285`). The T1×T2 loop then reduces to the name/ID bullet, which commit 4b replaces (next section).
- New step 5: `if (final || tce->prevent_type_widening) { if ((l1.def == UINT32_MAX) != (l2.def == UINT32_MAX) || !xt_union_labels_same_set (&l1, &l2, &v)) return MISSING_CASE (label v); }`.
  - `xt_union_labels_same_set` merge-walks `l1.v` and `l2.v`, skips entries whose `member` is that side's default member (UNION-6), and requires equal value sequences.
  - The `|| prevent_type_widening` term is kept so that this commit changes prevent_type_widening behaviour only by the relaxed identity. WP-P removes it.
- Step 7 (default/default) becomes one check outside the loop, with the same path push (`:4264-4271`).
- Step 11: `if (!final && !xt_union_labels_common (&l1, &l2)) return NO_OVERLAP`.
  - `xt_union_labels_common` merge-walks the two indexes and counts an equal value only if it sits on a non-default member on both sides (UNION-6).
  - Final unions skip the test (UNION-8), because step 5 already establishes identity.
- The per-label type rules (steps 8 and 9) stay.
- The writer loop still visits labels on the writer's default member. That is load-bearing: such a label is explicit at the writer, so step 8 does not see it (`:4180`).

**Before and after:**
- `@final R {case 1: case 2: long a;}` against `W {case 1: long a; case 2: long b;}`: rejected (MISSING_CASE) → the label sets agree, but label 2 selects `a` in one and `b` in the other, so rule 4 of the 1.4 section rejects the pair. With ignore_member_names: assignable, both directions.
- REP-3 (case IDs 0/1 against 1/2, with the same names, labels and types): rejected → assignable with ignore_member_names. Without it: still MEMBER_ID_DIFFERS, because the 0-based IDs are not the member indices (rule 2).
- `@final R {case 1: default: long a; case 2: long b;}` against `W {default: long a; case 2: long b;}`: rejected both ways → assignable.
- **Stricter, both-sided.** Appendable unions whose only shared label 7 sits on both default members: accepted → NO_OVERLAP.
- **Stricter, one-sided.**
  - Appendable `R {case 7: long a; case 8: long b;}` against `W {case 7: default: long a;}`: accepted today, because `:4284` pairs R's case 7 with W's default member. After the change: NO_OVERLAP.
  - This is the value-to-member reading that UNION-6's action calls for: W maps every value to `a`, and has no non-default label. `W' {default: long a;}`, which has the same mapping, is already NO_OVERLAP against R today. The decision no longer depends on the redundant label.
- Final default-only unions with `string<10>` against `string<20>`:
  - with ignore_string_bounds: NO_OVERLAP → assignable;
  - with bounds enforced: BOUND;
  - `long` against `string`: INCOMPATIBLE_TYPE;
  - appendable and mutable versions: still NO_OVERLAP.

**Edge cases.**
- Final unions whose has-default flags differ: MISSING_CASE.
- A boolean discriminator whose explicit labels exhaust the domain, while the default member is reached only through its own label. For example, `{case TRUE: a; case FALSE: default: b}` against `{case TRUE: a; case FALSE: b2}`. The two map values to members identically but are rejected. This is conservative and follows the 1.3 wording, in which "default" counts as a label.
- Identical label sets alone do not make two final unions assignable: renamed or re-IDed cases are rejected by the 1.4 rules below.

##### The 1.4 Beta 1 union rules (D4, decided)

**What 1.4 changes.** 1.4 Beta 1, Table 19, UNION_TYPE row (DDS-XTypes-1.4-Beta1.md, lines 4930-5070), compared with 1.3. "T1" is the reader type, "T2" the writer type. The rule numbers are used in the rest of this package.

| Rule | 1.4 Beta 1 | 1.3 | Extensibility | ignore_member_names | Action |
|---|---|---|---|---|---|
| 1 | Same name if and only if same ID | The same rule, for every extensibility | mutable | waives it | Restrict the existing check (`ddsi_typewrap.c:4244-4256`) |
| 2 | Members with the same name have the same ID, or both IDs equal their member index | — (rule 1 applied) | final, appendable | waives it | New |
| 3 | A T2 member and a T1 member with the same ID, where neither ID equals its index: T1's type is assignable from T2's | — | all | no effect | New |
| 4 | A non-default T2 label that selects a non-default T1 member: (a) the two members have the same name, and (b) the same ID, unless at least one of the IDs equals its index | — | all | waives (a), not (b) | New |
| 5 | A non-default T2 label on a must_understand member selects a non-default T1 member | — | final, appendable | no effect | Not applicable, see below |
| 6 | Units and range limits of the selected members are compatible | — | all | no effect | Not applicable, see below |
| | Type rules per label, per reader label that reaches the writer default, and default against default | unchanged | all | | Steps 7-9 |
| | Identical labels for final unions, a common label otherwise | unchanged | | | Steps 5 and 11 |

1.4 does not merely restrict 1.3. For final and appendable unions, rule 2 accepts pairs that 1.3 rejects, and rules 3 and 4 reject pairs that 1.3 accepts.

**Member index.**
- A member's index is its position in declaration order. 1.4 7.2.3.2.4.3 makes the discriminator the first member, with ID 0, and indices start at 0 (7.2.3.2.4.4.3). So case `i` (0-based, in `members.seq`) has index `i + 1`. Example 7.2.5.5.9.1 confirms this: there the automatic IDs 1 and 2 are said to match the indices.
- `members.seq` keeps the order of the TypeObject (`:4229`), which 1.3 7.3.4.5 (1.4: 7.3.3.6) requires to be the index order. The index itself is not transmitted, so it cannot be checked.
- With automatic sequential IDs and no `@id`, every ID equals its index. That is what idlc (since 11.1.0), cdds-py (since 11.1.0), XML types and the dynamic type API (if members are appended) produce. An explicit `@id` that happens to equal the index cannot be told apart and counts as automatic.
- After an explicit `@id(n)`, the sequence continues at n + 1, so the following automatic IDs do not equal their index either.

**Two observations that simplify the rules.**
- If ignore_member_names is not set, rule 4(b) never decides anything: rule 4(a) makes the names equal, and then rule 1 or 2 has already established what (b) asks. Rule 4(b) matters only with ignore_member_names.
- Rules 2 to 4 are symmetric in the two types. Only the type checks have a direction.

**Readings the text leaves open:**
- *Explicit labels on the default member* (`case 7: default: d;`). Rule 4 speaks of non-default labels of T2. Read literally, label 7 of a writer's default member is one. The design skips it: rule 4 applies only if neither member is a default member. This is UNION-6's principle that such a label is redundant; otherwise removing it, which changes no value's meaning, would change the decision. Types are still checked for that label (step 9). See D6.
- *ignore_member_names* waives rules 1 and 2 completely. Rules 3 and 4(b) stay: their table cells do not mention the option, and 7.2.5.4.6 and 7.6.3.4.2 say that with the option set, matching rests on member IDs.
- *A reader with a USE_DEFAULT discriminator.* A writer label the reader cannot represent selects the member for the reader's default value. Rule 4 does not apply to that substitution; only the type is checked, as today (UNION-9).

**Not applicable now:**
- *Rule 5 (must_understand) and optional members.* `xt_valid_member_flags` rejects both flags on a union member (`:1601-1606`), and 1.3 does not allow optional union members. 1.4 does allow `@optional` there, but says that must_understand is false for every member except the discriminator (7.2.3.2.4.4.6), so rule 5 has no subject there either.
- *Rule 6 (units and ranges).* Cyclone supports neither annotation.
- *TK_UNION64.* Labels that do not fit an int32 stay refused (D5).

**Change.** All of rules 1 to 4 go into one function, called as step 6. It is the only place to edit if 1.4 changes before it is final, or if rule 5 or 6 becomes relevant.

```c
/* The discriminator is member 0, so the first case has member index 1. */
static bool xt_union_member_id_is_index (const struct xt_type *u, uint32_t i)
{
  return u->_u.union_type.members.seq[i].id == i + 1;
}

/* XTypes 1.4 Beta 1, Table 19: which members of two unions belong together. */
static bool xt_union_members_correspond (gv, context, uctx, tce)
{
  const bool is_mutable = xt_get_extensibility (t1) == DDS_XTypes_IS_MUTABLE;
  if (!tce->ignore_member_names)
    for each reader member i1, each writer member i2           /* loop order as at :4246 */
    {
      const bool same_id = m1->id == m2->id, same_name = xt_namehash_eq (m1, m2);
      const bool both_index = id_is_index (t1, i1) && id_is_index (t2, i2);
      if (is_mutable ? same_id != same_name                    /* rule 1 */
                     : same_name && !same_id && !both_index)   /* rule 2 */
        return non_assignable_union_member (same_id ? NAME_HASH_DIFFERS : MEMBER_ID_DIFFERS, m1, m2);
    }
  for each entry (v, i2) of uctx->l2.v[] with i2 != l2.def     /* rule 4 */
  {
    m1 = xt_union_labels_explicit (&uctx->l1, v);
    if (m1 == NULL || m1 is the default member of t1)
      continue;
    if ((!tce->ignore_member_names && !xt_namehash_eq (m1, m2)) ||                        /* 4(a) */
        (m1->id != m2->id && !id_is_index (t1, i1) && !id_is_index (t2, i2)))             /* 4(b) */
      return non_assignable_union_member (CASE_MEMBER_DIFFERS, m1, m2, label v);
  }
  for each writer member i2 with !id_is_index (t2, i2)         /* rule 3 */
    for each reader member i1 with m1->id == m2->id && !id_is_index (t1, i1)
      if (!assignable (m1->type, m2->type))                    /* path entry: m1, m2, no label */
        return false;
  return true;
}
```

- **What it replaces.** The 1.3 name/ID bullet at `:4244-4256`. Nothing else in the function looks at names or IDs after commit 4a.
- **Order.** Names and IDs (rules 1, 2, 4) come before rule 3, because rule 3 recurses into the member types. Within a pair that fails several rules, the reason is then the cheapest and most direct one.
- **Reason codes.**
  - Rules 1 and 2 use the existing `NAME_HASH_DIFFERS` and `MEMBER_ID_DIFFERS`, whose texts fit.
  - Rule 4 gets a new code, `DDSI_NONASSIGN_CASE_MEMBER_DIFFERS`, "same label selects different members", placed before `DDSI_NONASSIGN_UNKNOWN` (`ddsi__typewrap.h:98-116`), with its string in `ddsi_typelib.c:3660-3683` and a case in `xt_nonassign_format_detail` that adds the label. The existing texts would be wrong for it: in Example 7.2.5.5.9.2 neither the names nor the IDs agree. The detail already prints name and ID of both members.
  - Rule 3 reports whatever the type check reports, with both members in the path.
- **Cost.** Rules 1 and 2 keep today's loop over all member pairs. Rule 4 is one binary search per writer label. Rule 3 compares integers for each pair and recurses at most once per writer member, because IDs are unique within a union (`xt_valid_union_member_ids`, `:1203`). Type pairs are memoised, so a pair that rule 3 and step 9 both visit is evaluated once.

**The option `use_xtypes_1_3_union_assignability` (commit 4c).** 1.4 Beta 1 names this option of the type consistency policy but does not describe it (the text of 7.2.5.4.11 is missing, and no default is given). The name leaves one sensible meaning: if the reader sets it, the 1.3 rules apply, otherwise the 1.4 rules.
- *In the matcher* this is a switch in step 6 only, because the two versions' union tables differ nowhere else (apart from rules 5 and 6, which do not apply to Cyclone). 1.3 has rule 1 for every extensibility, and no rules 2 to 4:

  ```c
  const bool by_1_3 = tce->use_xtypes_1_3_union_assignability;
  const bool is_mutable = by_1_3 || xt_get_extensibility (t1) == DDS_XTypes_IS_MUTABLE;
  ... /* rules 1 and 2, unchanged */
  if (by_1_3)
    return true;
  ... /* rules 4 and 3 */
  ```
- *It means 1.3, not "as Cyclone 11.1".* The fixes of UNION-1, 2, 3, 5, 6 and 8 stay in force with the option set, because they are deviations from 1.3 too.
- *It brings back what 1.3 allows,* including the misreading: with swapped labels, a value written as `y` arrives as `x`. The documentation of the option must say so.
- *No effect* on DISALLOW_TYPE_COERCION, on strong assignability (which compares identifiers), or on structs. The other differences between 1.3 and 1.4, such as K-D4, do not depend on it.
- *The setting is local* (decided 2026-12-11): it is a reader QoS that is not sent in discovery, because 1.4 gives it no position on the wire. The policy in its discovery IDL still ends at `force_type_validation`, and the text lists the options in another order than the IDL. Cyclone must not guess a byte in PID 0x0074 either.
  - Each side evaluates the rules by itself, so the writer's node does not know that a remote reader has the option set. It uses 1.4:

    | Reader with the option set, writer is | Rules on the writer's side | For a pair on which 1.3 and 1.4 differ |
    |---|---|---|
    | in the same domain instance (same process) | the reader's setting | both sides agree |
    | remote, Cyclone ≤11.1 | 1.3 | both sides agree on names and IDs; only the fixes listed above can still differ |
    | remote, Cyclone with the update | 1.4 | one-sided match, so no communication |
    | remote, another vendor | whatever that vendor does | agrees if it uses 1.3 |

  - So between two processes the option only helps against writers that use the 1.3 rules, which makes it a migration aid. Two updated nodes cannot use it to keep a pair that 1.4 rejects. The documentation must say so.
  - When 1.4 is final and defines the field, Cyclone can send and read it there; the API stays.
- *Code* (read, not prototyped):
  - a QoS entry of its own in `dds_qos_t` with a present bit, in `piddesc_eclipse` with `DDSI_PID_PAD`, like `CYCLONE_IGNORELOCAL` (`ddsi_plist.c:2099`), so that copying, merging and comparing work and nothing is sent. The reader and topic QoS masks in `dds__qos.h` get the bit;
  - `ddsi_qosmatch.c:242-251` copies it into the `tce` it passes to the matcher, which gets a field for it. For a proxy reader the entry is absent, which means false;
  - API: `dds_qset_type_consistency` has a fixed parameter list, so there is a new pair, `dds_qset_xtypes_1_3_union_assignability (dds_qos_t *qos, bool value)` and the matching `dds_qget_`. The default is false. QoS provider XML gets `<use_xtypes_1_3_union_assignability>` under `<type_consistency>`. C++ and Python can follow later.
- *Prototype.* The matcher part was added to a copy of the prototype below (`$XT13/u13flag`), and the 68 rows of its probe were run in both directions, with and without ignore_member_names:
  - option off: identical to the 1.4 prototype;
  - option on: differs from edc118d97 only in rows affected by UNION-1, 2, 6 and 8;
  - `ddsc_typewrap` and `ddsc_xtypes_assignability` pass with the option off. The QoS entry and the API are not in the prototype.

**How it combines with the other steps:**
- *Final identity (step 5, UNION-2/6)* runs first. 1.4 keeps it, so a final pair must pass both.
- *Type rules (steps 7-9)* are still needed: rule 3 covers only equal, non-index IDs, and rule 4 checks no types.
- *UNION-3 and UNION-5* need nothing from step 6. A label that the reader discriminator cannot represent is not in `l1`, so rule 4 skips it.
- *UNION-8* (default-only unions): no explicit labels, so only rules 1 to 3 can apply.
- *WP-P's widening check (step 12)* runs last and only sees pairs that passed step 6. It decides per discriminator value and needs no names or IDs.
- *The topic-key path* (`xt_union_key_arms_assignable`, `xt_key_faithful_union`) gets no name or ID rules. The ordinary rules run for the same pair, so they are covered once.
- *Strong assignability (WP-EQ).* These rules are not under the strict/relaxed flag. Two unions whose identifiers are equal after relaxed erasure always pass step 6: IDs and member order are never erased, and names only if ignore_member_names is set.

**Before and after** (edc118d97 against the prototype described below; F, A, M = final, appendable, mutable; both directions give the same result unless noted):

| Pair | Before | After |
|---|---|---|
| Example 7.2.5.5.9.1: `{1: x; 2: y}` against `{2: y; 1: x}`, automatic IDs | all rejected | F, A **accepted**; M rejected |
| The same with `@autoid(HASH)` | accepted | accepted |
| A case inserted in the middle: `{1: x; 2: y}` against `{1: x; 3: z; 2: y}`, automatic IDs | A, M rejected | A **accepted**; M rejected |
| The last case replaced: `{1: x; 2: y}` against `{1: x; 3: z}`, automatic IDs, `y` and `z` of any type | A, M rejected | A **accepted**; M rejected |
| The same, both with ID 20 | A, M rejected | A **accepted** if `y` is assignable from `z`; M rejected |
| Example 7.2.5.5.9.2 (first): label 2 is `y`/20 or `weight`/30 | F rejected; A, M accepted | all **rejected** (CASE_MEMBER_DIFFERS) |
| Example 7.2.5.5.9.2 (second): `y`/20 or `y`/30 | rejected | rejected (MEMBER_ID_DIFFERS) |
| Renamed with the same ID: `y`/20 or `w`/20 | rejected | rejected (F, A: CASE_MEMBER_DIFFERS) |
| Labels swapped: `{1: x; 2: y}` against `{2: x; 1: y}`, same IDs and types | F rejected; A, M accepted | all **rejected** (CASE_MEMBER_DIFFERS) |
| A two-label case split: `{1, 2: a}` against `{1: a; 2: b}` | F rejected; A, M accepted | all **rejected** (CASE_MEMBER_DIFFERS) |
| `y`/20 moved from label 2 to label 3 with another type | A, M accepted | A, M **rejected** (rule 3, INCOMPATIBLE_TYPE) |
| Example 7.2.5.5.9.3: U1 against U21, U22, U23 | rejected | rejected |
| ignore_member_names, `x`/10 or `y`/20 under label 1 | F rejected; A, M accepted | all **rejected** (rule 4(b)) |
| ignore_member_names, `x`/1 or `x`/10 under label 1 | F rejected; A, M accepted | F **accepted**; A, M accepted |

Three points deserve attention:
- **Swapped labels** were a misreading that 1.3 permits: a value written as `y` was delivered as `x`.
- **Splitting a multi-label case** is an evolution that works today for appendable and mutable unions and stops working, unless ignore_member_names is set and at least one of the two member IDs equals its index, as with automatic IDs.
- **The gain for final unions is limited to places where ordinary assignability applies**: the topic type itself, or a member of a mutable struct. Elsewhere a final union must have an equal identifier, and reordering changes it.

**`-f legacy-union-member-ids` and other 0-based IDs.** With this option, final and appendable unions number their cases from 0 (`tree.c:1438`). idlc up to 11.0.1 and cdds-py before 11.1.0 did so for every union.
- An automatic 0-based ID is always index − 1, so it never equals its index. Rule 2's exemption never applies to it. Such unions are compared as if every ID had been written with `@id`.
- *Legacy against legacy, same cases in the same order:* unchanged, accepted.
- *Legacy against legacy, reordered or with a case inserted in the middle:* rejected, as today. The gain from rule 2 needs conforming IDs on both sides. With ignore_member_names, this pair is accepted today for appendable unions and is now rejected by rule 3 or rule 4(b).
- *Legacy against conforming, same case order:* rejected (MEMBER_ID_DIFFERS), as today. With ignore_member_names: accepted, because one side's ID equals its index; for final unions that is new.
- *A legacy ID equals a neighbour's index.* In `{1: a; 2: b}`, legacy `b` and conforming `a` both have ID 1. The 1.3 bullet rejected that coincidence (NAME_HASH_DIFFERS). The 1.4 rules ignore it: rule 3 skips a member whose ID equals its index, and rule 4 compares by label. The pair above is still rejected, but for `a`/0 against `a`/1.
- *A mixed declaration*, for example `{a; @id(2) b; c;}` under the option, gives 0, 2, 3: `b` and `c` equal their index, `a` does not. The rules handle each member by itself.
- The option still does its job: it makes new builds match peers that use 0-based IDs. Its help text needs one more sentence: reordering cases is only supported with the default numbering.

**Status.** The rules were prototyped in a scratch copy at edc118d97, together with the label index and UNION-1 (receive side), 2, 3, 6 and 8 (`$XT13/proto-u14/full.patch`).
- The table above is the output of a probe that builds the unions directly (`probe.c.inc`, `probe.base`, `probe.new`).
- Example 7.2.5.5.9.1 was also run with `xmltype` in both directions, with the unions as members of a mutable struct: data is delivered for final and appendable unions, and the mutable pair is rejected.
- Full test suite on the prototype (ASan/UBSan, fakeudp): 2260 tests including the probe, 8 skipped, 2 failed. The two, `ddssec_spdp_dispose_spoofed_secure_writer_discovery_{unprotected,protected}`, also fail on unpatched edc118d97 in this environment; the reported cause is a socket connect error in the test (`spdp_dispose.c:244`). No existing expectation had to change.
- WP-P's appendable and mutable pairs that its check must accept still match under the 1.4 rules and deliver (run with the flag off).
- Not in the prototype: UNION-5, VAL-2, int64 labels, WP-K's and WP-P's changes, the new detail text.

##### UNION-3: writer labels a DISCARD reader discriminator cannot represent

**Root cause.** `xt_union_selected_reader_member` (`:4005-4012`) substitutes only for USE_DEFAULT. Otherwise it falls back to `xt_union_selected_member` (`:3902`), which returns the reader's default member for a value the reader's enum or bitmask cannot hold. cdrstream discards such samples (`dds_cdrstream.c:4786-4801`), so the check guards a data flow that never happens.

**Change.**

```c
static const struct xt_union_member *xt_union_selected_reader_member (const struct xt_union_assignability_ctx *uctx, int64_t v, bool *dropped)
{
  *dropped = false;
  if (uctx->t1_disc != uctx->t2_disc && !xt_union_disc_value_valid (uctx->t1_disc, v))
    switch (uctx->t1_disc_tc) {
      case XT_TC_USE_DEFAULT: v = uctx->t1_disc_def_v; break;      /* UNION-9, unchanged */
      case XT_TC_DISCARD:                                           /* UNION-3 */
      case XT_TC_TRIM:        *dropped = true; return NULL;         /* TRIM treated as DISCARD, no assert */
    }
  return xt_union_labels_select (&uctx->l1, v);
}
```

**The TRIM branch.** It is treated as DISCARD, with no `assert`. Once WP-C 1 lands, validation rejects TRIM discriminators, so the branch should be unreachable. But assignability runs on types built from remote input, and a debug abort there is the failure class WP-V removes (VAL-7). Defensive code must therefore pick a safe behaviour rather than abort. DISCARD agrees with WP-E's runtime rule (strict TRIM is read as DISCARD). Integration C6 agrees. Before WP-C 1, cdrstream still treats a TRIM enum discriminator like USE_DEFAULT (`dds_cdrstream.c:4803-4808`). Commit 5 therefore lands with or after WP-C 1, or TRIM-discriminator pairs would match while samples arrive with the defaulted discriminator.

In the writer loop, `m1 == NULL` gets no type check. The prevent_type_widening "Rule B" at `:4334-4335` is kept verbatim, so it still fires for dropped labels; deleting it belongs to WP-P.

**Before and after.** E2 = {A, B} and E3 = {A, B, C}, both appendable.
- Reader `@appendable union R switch(E2){case A: long a; default: string d;}` against writer `W switch(E3){case A: long a; case C: long c;}`. Before: rejected. After: assignable, and samples with C are discarded. Two rules stood in the way: the type check on label C (string against long), and, with automatic IDs, the 1.3 name/ID bullet, because `d` and `c` both get ID 2. The 1.4 rules lift the second one for appendable unions.
- A USE_DEFAULT reader `switch(@try_construct(USE_DEFAULT) E2){case A: string a; case B: long b;}` against `W switch(E3){case B: long b; case C: long c;}` is still rejected: C becomes A, and `a` cannot hold `c` (the UNION-9 path).

**Edge cases.**
- Bitmask discriminator with a writer label that has a bit the reader lacks: skipped under DISCARD. This agrees with CON-1, which keeps discriminators strict.
- Identical discriminator types never skip.
- The 1.4 rules on names and IDs do not see a skipped label either: they compare a label only if both unions list it, and a union cannot list a label its discriminator does not have.
- Reader labels the writer cannot represent are already filtered by `:4180` (UNION-7), so the two rules are now symmetric.

##### UNION-5: USE_DEFAULT reader discriminator, defaulted (b) and truncated (c)

**Root cause.** `xt_union_writer_unlabeled_invalid_disc_values_assignable` (`:4097-4130`) rejects (b) at `:4113-4114` and (c) at `:4116-4117` for every extensibility.

**Change.**
- Gate both rejections on extensibility. For mutable unions, return true (commit 6a).
- For appendable unions, also return true, in commit 6b, which lands with or after UNION-11; see the XCDR1 point below.
- Keep the `m1 ← t2_def_m` assignability check (`:4119-4129`) for all extensibilities (UNION-9).
- Because of step 5, (c) cannot occur for final unions: equal has-default flags mean the reader's default value always selects a member. In practice only (b) stays rejected for final unions. That is intended: a final union is not delimited, and normalisation never accepts an omitted case there (`dds_cdrstream.c:1010-1018`).

**cdrstream verification (by reading; the new tests confirm it).**
- **Appendable XCDR2 (b).** `normalize_uni` (`:5634-5660`) accepts a DHEADER that ends after the discriminator (`case_may_be_absent && jeq_op && *off == st->size`). `dds_stream_read_uni` defaults the case (`:3896-3897`). The discriminator was already rewritten to the default value in place (`:4802-4806`).
- **Appendable XCDR2 (c).** `find_union_case` returns NULL for the substituted value, and `normalize_union_case_value (NULL)` succeeds (`:5562-5565`). The remaining bytes inside the DHEADER are skipped as appended data, the same path that DISCARD truncation already takes.
- **Appendable XCDR1.**
  - `union_case_may_be_omitted` (`:1005-1008`) is XCDR2-only.
  - `dds_stream_get_ops_info_uni` (`:1257-1270`) keeps XCDR1 for USE_DEFAULT/TRIM enum or bitmask discriminators wherever the union is bounded: as a PL member of a mutable struct, or at the tail.
  - In those representations every (b) sample of a newly matched pair is dropped without a status. That is the silent-loss class of PTW-2, CON-1, CON-2, UNION-4 and UNION-11.
  - Hence the hard ordering: the appendable relaxation lands with or after UNION-11.
- **Mutable XCDR2.** `normalize_mutable_uni_xcdr2` (`:5840-5893`) accepts discriminator-only input (`:5866-5870`). It skips a member that selects nothing unless the M flag is set (`:5885-5889`). The read side defaults (`:3840-3841`) or skips (`:3832-3838`).
- **Mutable XCDR1.** `normalize_mutable_uni_xcdr1` handles LIST_END for (b), and a NULL jeq without M for (c). The read side matches (`:3848-3880`).
- **The M flag.** Cyclone writes case members with M = false in both encodings (`dds_cdrstream_write.part.h:682`, `:688`). If a peer sets M on case members, its (c) samples are dropped, not misread.

**Before and after:**
- (b): reader `@appendable|@mutable union R switch(@try_construct(USE_DEFAULT) E2){case A: long a; case B: long b;}` against writer `W switch(E3){case A: long a; case B: long b;}`. Rejected → assignable, and C is delivered as A with `a = 0`. Mutable from commit 6a, appendable from commit 6b.
- (c): reader `{case B: long b;}` (default value A) against writer `{case B: long b; default: long d;}`. Rejected → assignable. C becomes A, which selects nothing, so `d` is truncated.
- The final versions stay rejected (MISSING_CASE).

**Edge case.** The bitmask↔uint path (`xt_writer_invalid_value_count`) behaves the same way.

##### VAL-2: labels of unsigned discriminators

Decided (D5): 32-bit labels are read as bit patterns, and idlc accepts them. 64-bit discriminators stay limited to labels that fit an int32.

**Root cause:**
- `xt_union_label_range` (`:1073-1131`) gives unsigned kinds a minimum of 0, and `:1322` range-checks the int32 as a signed value. A uint32 label of 2^31 or more, which can only be carried as a negative int32, is therefore invalid.
- Bitmask discriminators (a Cyclone extension) already get `min = INT64_MIN` (`:1122-1125`), so negative bitmask labels are valid today.
- idlc refuses anything outside INT32_MIN..INT32_MAX (`descriptor_type_meta.c:988-995`). It reads `val.value.llng` (`tree.c:2865`) regardless of signedness, so a uint64 label of 2^63 or more passes as a negative value (latent bug).
- The typebuilder already reads labels as bit patterns (`ddsi_typebuilder.c:170-187`).

**Change.**
- `xt_union_label_value`:
  - BOOLEAN: 0..1.
  - INT8/INT16: their signed range.
  - INT32 and INT64: identity.
  - BYTE/CHAR8/UINT8: 0..255; CHAR16/UINT16: 0..65535. Sign-extended negatives (-128..-1, -32768..-1) are refused (D5).
  - UINT32 and BITMASK: `(uint32_t) label`; every int32 is accepted.
  - UINT64: label ≥ 0.
  - ENUM: identity; membership is checked separately.
- `xt_valid_union_case_labels`:
  - When `disc_type != NULL`, normalise each label; a failed normalisation gives BAD_PARAMETER.
  - Collect the `int64_t` values and run the duplicate check and `xt_union_labels_cover_domain` on them.
  - With an unresolved discriminator, use the raw labels as now, and re-check on the final validation.
- idlc `add_union_case`:
  - Resolve the switch type with `idl_unalias (((const idl_union_t *) idl_parent (case_node))->switch_type_spec->type_spec)`.
  - Unsigned, octet and char types up to 32 bits, and bitmasks: read `ullng`, require ≤ UINT32_MAX, and emit `(int32_t)(uint32_t) v`.
  - Signed types up to 32 bits, and INT64: the INT32 range.
  - UINT64: `ullng` ≤ INT32_MAX, with an error message that names the 1.3 limitation. 1.4 Beta 1 has TK_UNION64 for such labels; it is not part of this package.
  - The `IDL_WARN_UNION_LABEL_ORDER` check in `idl_finalize_union` uses the same conversion.
- dyntypelib (`dyntypelib.c:596`): replace `(int32_t) strtol`, which wraps silently, with `strtoll` plus a range check against the discriminator kind, so out-of-range XML labels get an error.
- The dynamic type API keeps its int32 labels. Document in `dds_public_dynamic_type.h` that unsigned labels are passed as bit patterns.

**Before and after.** `union U switch (unsigned long) { case 1: long a; case 0x80000000: long b; };`
- Before: an idlc error unless `-t` is given, and a received `{-2147483648}` makes the type invalid.
- After: emitted as `{-2147483648}`, valid, and it round-trips.
- A uint64 label of -1 and a char8 label of -23 stay invalid.

#### 3. Shared infrastructure

**Label index.** `xt_union_labels`, `xt_union_label_value`, `xt_union_labels_select/explicit/same_set/common` and `xt_union_disc_value_valid (int64_t)` are used by:
- WP-U's ordinary union rules;
- the topic-key union path (`xt_union_key_arms_assignable`, `xt_key_faithful_union`), which WP-K keeps and edits;
- the 1.4 member rules (`xt_union_members_correspond`);
- WP-P's per-value widening check (PTW-3). It needs `l1`/`l2`, `uctx.t1_disc_tc` (values invalid at the reader are left to try_construct and not counted as widening) and the cover-domain counting.

**TryConstruct helper.** `xt_member_try_construct`. WP-C (CON-2) may use it too.

**1.4 member rules.** `xt_union_member_id_is_index`, `xt_union_members_correspond` and `DDSI_NONASSIGN_CASE_MEMBER_DIFFERS`. No other package uses them; no other code may compare union member names or IDs for assignability, so that a change in 1.4 stays a change in one function.

**Label-order option and warning.** `legacy_union_label_order` in `idl_config` and `IDL_WARN_UNION_LABEL_ORDER`. WP-EQ's `-f legacy-minimal-type-flags` follows the same pattern.

**Label-order erasure** (part of WP-EQ's relaxed strong assignability; WP-EQ owns the mechanism, integration C3).

- **What it is for.** Relaxed strong assignability compares erased Minimal identifiers instead of the published ones. Label order and explicit labels on the default member are among the things erased. So where the rule requires equal identifiers, these differences no longer prevent a match:
  - some applications are built with `-f legacy-union-label-order` and others are not;
  - old cdds-py versions (declaration order) run on a new core;
  - C and Python differ in explicit labels on the default member (D2b).
- **When it applies.** Only if both sides are relaxed:
  - *Two nodes with the update, default configuration:* yes, and both sides decide the same.
  - *`Compatibility/StrictAssignability` set on either side, or a peer at 11.1 or older:* no. The published identifiers are compared, exactly as 11.1 does.
  - *Another vendor's peer:* the local option decides. The peer decides for itself.
  - *DISALLOW_TYPE_COERCION:* never. It compares the published Minimal identifiers.
- **What it does not cover.** The comparison of two unions under the ordinary rules uses the label index and does not depend on the order in either mode.
- **Erase bits.** Commit 2 adds two bits to WP-EQ's erased emit in `xt_typeid_gen_emit_typeobject` (`:6211`):
  - `DDSI_XT_ERASE_UNION_LABEL_ORDER` sorts each member's `label_seq` in the canonical order (D3);
  - `DDSI_XT_ERASE_DEFAULT_MEMBER_LABELS` omits explicit labels on an IS_DEFAULT member (D2b).

  `ddsi_xt_relaxed_erasure` (WP-EQ) always sets both, because they are semantically exact.
- **Comparison.** WP-EQ compares erased ids only when the literal ids differ, in the not-delimited branch of `xt_is_strongly_assignable_from`. That is sufficient: the other callers of `xt_is_equivalent_minimal` (`:3807`, `:4995`, `:5008`) are shortcuts, and a delimited writer type reaches the structural rules, which are order-independent after commit 1. WP-U therefore adds no closure scan, no separate ids in `xt_assignability_context` and no edit to `xt_is_equivalent_minimal`.
- **Recursive types.** Erased ids never reuse stored SCC hashes (WP-EQ guards `:5964` with `!context->erase`), so a recursive union with unsorted labels is regenerated with the local function. No coordination with WP-R (RES-1) is needed.
- **Exactness.** The relation is semantically exact: a label sequence denotes a set, so the sorted form is the same type.

#### 4. Wire and compatibility analysis

**How matching decides across versions.**
- Each node evaluates the reader's TCE (`ddsi_qosmatch.c:243-269`) with its own code, for both of its own pairings: local writer with proxy reader, and local reader with proxy writer (`ddsi_endpoint_match.c:206`, `:225`).
- Nodes running the same code therefore agree. Nodes running different code can disagree. The result is then asymmetric: one side reports a match, the other does not, and no data is delivered. Nothing is misinterpreted. A reliable writer on the accepting side may hold samples for a reader that never acknowledges.
- Every matcher change has this property towards older versions, including the earlier commits on this branch. A receive-side fallback cannot remove it.
- One-sided matches with 11.1 and older are accepted for this package (X1 is postponed). The release notes list the changed decisions. Strong assignability is the one exception: it is gated on the peer, which here covers only the label-order erasure.

**UNION-1 emission.**
- **What changes.** With sorting on by default (D2(i)), the minimal and complete TypeObjects, and so the TypeIdentifiers, change for IDL in which some case has two or more labels declared out of order (numbers, enum literals, chars). This holds for:
  - C applications (idlc);
  - C++ applications (idlcxx embeds idlc type information, `traits.c:191-206`);
  - Python, once cdds-py sorts.
- **What does not change.** Dynamic and XML types (already sorted), ops, descriptors, PIDs and wire data. Generated C and C++ sources change only their embedded type information.
- **Old Cyclone against sorted types, whatever the new node does.**
  - The old node runs order-dependent code against the new node's sorted TypeObject.
  - **Final unions** (the idlc default, AGG-1): MISSING_CASE in both directions as a topic type or as a member of a mutable struct (`$XT13/minequiv/t1.out`). WR_TYPE_NOT_DELIMITED as a member of a final or appendable struct (`:4800-4816`), or as a sequence, array or map element (`:4939-4965`).
  - **Appendable unions:** the probe shows old code accepting the identical-IDL pair in both directions. For other combinations its decision is unreliable, because its helpers are order-dependent.
  - So in a mixed old/new fleet, rebuilding with sorting breaks every pairing that involves an affected final union. As a topic type or in a mutable struct the match is one-sided; where strong assignability applies, neither side matches, because both use the strict comparison. The only remedy is to emit the old bytes: `-f legacy-union-label-order` under D2(i), or the default under D2(ii).
- **Between nodes with the update.** Pairs built with and without the option match, on both sides: directly under the ordinary rules, and through label-order erasure where strong assignability applies and both are relaxed. With the strict option on either side, the second kind does not match, again on both sides.
- **DISALLOW_TYPE_COERCION** compares published Minimal ids (`ddsi_qosmatch.c:253-259`) and stays that way. Sorted and legacy builds of the same affected IDL do not match under it until both are built the same way.
- **Hashes.** Received TypeObjects are stored and re-emitted unchanged, so TypeLookup replies and derived minimal ids keep the peer's bytes. Hash verification (RES-7) is unaffected, because it hashes the received object itself.

**Python.**
- `_xt_union_case_label_seq` (`cdds-py/cyclonedds/idl/_xt_builder.py:1194-1197`) emits declaration order. If it sorts, its hashes change exactly as C's do. A Python application runs on whichever C core is installed:
  - On a new core, mixed Python and C builds match as described above.
  - Against old nodes, the same break applies.
- cdds-py must therefore follow D2: the same default and an equivalent switch (for example a module-level setting or an environment variable read in `_xt_builder`).
- From reading `idlpy/src/types.c:157` and `types.py:186-200` (not probed): Python drops explicit labels on the default case, so its hash already differs from C idlc for such IDL. D2b makes them equivalent in relaxed mode only.

**UNION-2/3/5/6/8.**
- These change matcher decisions only; nothing emitted changes. Against older nodes, any changed decision produces the asymmetric outcome described above.
- **Accepts more:** UNION-2, UNION-3, UNION-5 and UNION-8, within what the 1.4 rules allow.
- **Rejects more:** UNION-6's change to the common-label test. Non-final pairs in which every shared value is explicit on the default member of at least one side now fail with NO_OVERLAP. One example is R `{case 7: a; case 8: b}` against W `{case 7: default: a}`. A new reader node rejects such a pair; an old writer node still accepts it.
- No data is misinterpreted in any of these cases.

**The 1.4 union rules.**
- They change matcher decisions only; nothing emitted changes.
- **Against Cyclone 11.1 and older, and against vendors that follow 1.3,** the changed decisions are one-sided, in both directions:

  | Pair | Old node or 1.3 vendor | Node with the update |
  |---|---|---|
  | Final or appendable, cases reordered or inserted, automatic IDs | rejects | accepts |
  | Appendable, the same ID reused for a case with another label and name | rejects | accepts, subject to rule 3 |
  | Appendable or mutable, a case renamed and re-IDed under the same label | accepts | rejects |
  | Appendable or mutable, labels swapped between members, or a multi-label case split | accepts | rejects |
  | Appendable or mutable, the same name and explicit ID on another label with an incompatible type; with ignore_member_names, whatever the names | accepts | rejects |
  | ignore_member_names set, the same label with two different IDs, neither of them an index | accepts (Cyclone: not for final) | rejects |

  Cyclone 11.1.0 has the same name/ID bullet and no per-label rule (read in the 11.1.0 source). It also rejects every final pair whose same-ID members have different labels.
- A vendor that follows the final 1.4 decides like the node with the update, as far as the final text keeps the Beta 1 rules and reads the open points the same way (D6).
- No data is misinterpreted. The rules remove one case of it: swapped labels.
- **Users affected by the new rejections** are those who evolve an appendable or mutable union by renaming a case together with its ID, or by splitting a case. For a split, ignore_member_names restores the match if at least one of the two member IDs equals its index, as with automatic IDs; with explicit IDs rule 4(b) still rejects it. For a rename with a new ID it does not, because rule 4(b) still compares the IDs: the case must also get its old ID back (or rely on an automatic ID that equals its index).
- **0-based IDs** (`-f legacy-union-member-ids`, code generated by idlc up to 11.0.1 or used by cdds-py before 11.1.0): every ID counts as explicit, so these types get the new rejections but none of the matches that depend on automatic IDs. See the 1.4 section.

**VAL-2.**
- No existing bytes change (D3: neither ordering touches a valid uint32 type, see D3).
- idlc now emits TypeObjects for IDL it used to refuse. Old Cyclone considers them invalid and ignores those endpoints. Such types cannot match old Cyclone, which could not represent them anyway.
- Python must convert such labels to int32; it cannot put 2^31 in a `sequence<long>` today.

**Migration (under the D2 recommendation).**
- The update contains, together:
  - order-independent comparison;
  - idlc sorting with `-f legacy-union-label-order`, and the warning;
  - label-order erasure in relaxed strong assignability (with WP-EQ's commits);
  - the 1.4 union rules;
  - the local reader setting for the 1.3 union rules (4c);
  - a matching cdds-py switch.
- **Release note, labels:** "Unions with a case listing several labels out of value order get a new TypeIdentifier (idlc prints IDL_WARN_UNION_LABEL_ORDER for them). Until all peers run this version, build such IDL with -f legacy-union-label-order (C and C++) or set the equivalent cdds-py switch. Builds with and without the option interoperate on this version, except under DISALLOW_TYPE_COERCION, or, where nested in final types, if StrictAssignability is set."
- **Release note, union rules:** "Union assignability follows XTypes 1.4 Beta 1. Reordering or inserting cases of final and appendable unions with automatic member ids is now allowed. A case label must select a member with the same name in both types, unless ignore_member_names is set, and explicit member ids must agree. Readers that must match writers using the XTypes 1.3 rules, such as earlier Cyclone versions, can set dds_qset_xtypes_1_3_union_assignability. The setting is not sent to the writer." It is followed by the table above.
- Once no old nodes remain, applications drop the option one by one. They keep matching during that period, with the two exceptions in the release note.
- The option stays at least until the next major release.

#### 5. Decision points

- **D1. Received unsorted labels.**
  - (a) Accept them and compare through the sorted index.
  - (b) Reject them in validation.
  - Rejecting silently drops every deployed Cyclone peer whose IDL has out-of-order labels. **Recommend (a).**

- **D2. Emitted label order and migration.**
  - (i) Sort by default, with `-f legacy-union-label-order` to keep declaration order. This is the precedent of `-f legacy-union-member-ids` (REP-3, shipped in 11.1.0 with the conforming default).
    - Conforming emission immediately.
    - Users with affected IDL in mixed fleets must add the option; the warning tells them which IDL is affected.
  - (ii) Keep declaration order by default; make sorting opt-in (`-f sorted-union-labels`).
    - Nothing breaks on upgrade.
    - Cyclone keeps emitting TypeObjects that violate Annex B, so peers that rely on the order (old Cyclone included) keep misjudging them.
    - Changing the default later would be a second compatibility break, which the single update is meant to avoid.
  - (iii) Sort with no option, and accept the break.
    - Mixed fleets with affected final unions stop matching, and nothing in the update can fix that.
  - **Recommend (i)**, consistent with REP-3, with the warning so that the break is never silent at build time. Choose (ii) if an update without required build changes matters more than conforming output.
  - **D2b. Explicit labels on the default member are erased too** (the `DDSI_XT_ERASE_DEFAULT_MEMBER_LABELS` bit). **Decided**, as part of the relaxed mode of strong assignability (WP-EQ). It follows UNION-6 and makes C and Python builds equivalent in that mode.

- **D3. Canonical label order.**
  - (A) Signed int32 order of the stored value.
  - (B) Order of the normalised discriminator value, so that for uint32, 0x80000000 sorts last.
  - **Cost of each.** Neither changes the hash of any valid uint32 type, because none can carry such a label today (idlc refuses it, and `:1322` rejects it). (B) only reorders bit-31 labels of bitmask-discriminated dynamic or XML types, a Cyclone extension whose negative labels are valid today (`:1122-1125`). (B) also needs the discriminator kind in the `ddsi_dynamic_type.c:881` sort.
  - **The real question is how to read Annex B's "ordered by their values".**
    - (A) reads the values as those of the `sequence<long>` elements, which is all a TypeObject builder that knows nothing of the discriminator can sort on.
    - (B) reads them as discriminator values.
    - The bit-pattern encoding is itself not in the spec, so no reading follows from the text.
  - Receive-side matching is order-independent either way.
  - **Recommend (A)**, and raise an OMG issue. This departs from the checked result, which recommended (B).

- **D4. The 1.4 Beta 1 union rules. Decided: adopt them as a whole, in the update.** You expect 1.4 to be accepted.
  - The design is in section 2. The rules are kept in one function, because changes are likely before 1.4 is final.
  - `use_xtypes_1_3_union_assignability` selects the 1.3 rules per reader (your request of 2026-12-11, commit 4c, section 2). Beta 1 does not describe the option, so the meaning is inferred from the name. The setting is local: it is not sent until 1.4 defines how (decided 2026-12-11).
  - Rejected: staying with 1.3, or taking the per-label rule alone. The latter would make Cyclone stricter than both versions for reordered unions.

- **D5. VAL-2. Decided: (a).** uint32 and bitmask labels are read as bit patterns, and idlc accepts them. Refusing them would leave legal IDL (7.2.2.4.4.3) without a TypeIdentifier (7.3.4). Labels of 64-bit discriminators that do not fit an int32 stay refused.
  - D5b, also accepting sign-extended 8/16-bit labels (-128..-1 as uint8, -32768..-1 as uint16), is not adopted: no peer is known to emit them, every legal 8/16-bit value already fits as a non-negative int32, and a second encoding of the same value would add a duplicate case to validation. Such labels stay BAD_PARAMETER.

- **D6. Rule 4 of 1.4 and explicit labels on a default member** (new). Reader `{case 7: a/1; case 8: c}`, writer `{case 7: default: d/5; case 8: c}`.
  - (a) Skip labels that sit on a default member, on either side. Only the types are checked: `a` must be assignable from `d`. The decision is the same with and without the redundant label 7.
  - (b) Read the text literally: label 7 is a non-default label of the writer, so `a` and `d` must have the same name. Removing label 7 from the writer would then turn a rejection into a match, although no value changes meaning. The rule would also depend on the direction, because the text does exclude such a label when it is on the reader's side.
  - **Recommend (a)**, consistent with UNION-6, which you annotated "Fix", and with the erasure in D2b. If the final 1.4 says otherwise, it is one condition in `xt_union_members_correspond`. Report it to the OMG.

#### 6. Tests

**Unit tests in `src/core/ddsc/tests/typewrap.c`.** A new helper, `init_assignability_union (type, flags, disc, n, members)`, builds `xt_union_member`s with arbitrary `label_seq`.

- **`ddsc_typewrap/union_unsorted_labels`:**
  - Final {[3,1] long; [2] short} against {[1,3] long; [2] short}: assignable both ways.
  - The report's appendable R[3,1]/W pair: not assignable. CASE_MEMBER_DIFFERS once commit 4b is in; INCOMPATIBLE_TYPE before that, and with ignore_member_names.
  - A TypeObject with `{3,1}` validates OK; `{3,3}` gives BAD_PARAMETER.
- **`ddsc_typewrap/union_label_order_equivalence`** (label-order erasure):
  - A final struct and a `sequence<U>` built over unsorted U against sorted U: assignable in relaxed mode (was WR_TYPE_NOT_DELIMITED), and still WR_TYPE_NOT_DELIMITED in strict mode.
  - `{case 1: default: a; case 2: b}` is equivalent to `{default: a; case 2: b}` in relaxed mode (D2b), not in strict mode.
  - A negative case: label sets that really differ are not equivalent in either mode.
  - Under DISALLOW_TYPE_COERCION, sorted and unsorted U do not match in either mode (with WP-EQ's DISALLOW tests).
  - The complete-kind against minimal-kind runs and the recursive union with unsorted labels (`union U switch(long){case 3: case 1: sequence<U> s; case 2: long x;}`) against its sorted form move into WP-EQ's `erased_id_complete_vs_minimal_kind` and `erased_scc_order`, with the label-order bits in the erase mask (integration C3).
- **The 1.3 option end to end** (commit 4c): a reader with and without the option against a local writer whose last case is renamed and re-IDed (Example 7.2.5.5.9.2): match with the option, incompatible policy on both sides without. With the reader in another domain instance, the writer does not match. A plist test checks that nothing is sent for it; a QoS test covers set, get, merge and equality.
- **`ddsc_typewrap/final_union_label_sets`** (UNION-2/6):
  - Label split: assignable both ways with ignore_member_names; CASE_MEMBER_DIFFERS without (commit 4b).
  - Case IDs 0/1 against 1/2: assignable with ignore_member_names; MEMBER_ID_DIFFERS without.
  - Label sets {1,2} against {1,3}: MISSING_CASE.
  - Different has-default flags: MISSING_CASE.
  - Redundant label on the default member: assignable.
  - Appendable unions whose only shared label is on both default members: NO_OVERLAP.
  - Appendable R `{case 7: long a; case 8: long b}` against W `{case 7: default: long a}`: NO_OVERLAP, both directions (the one-sided UNION-6 case).
  - The same R against W `{case 7: default: long a; case 8: long b}`: assignable, through the shared label 8.
- **`CU_Theory (ddsc_typewrap, union_member_correspondence)`** (the 1.4 rules, commit 4b). Table-driven: name, ID, labels and type per member, extensibility, ignore_member_names on and off, both directions, with the expected result and reason code. The probe (`$XT13/proto-u14/probe.c.inc`) has the builder and most rows. Rows:
  - Every row of the before/after table in section 2, for each extensibility it names.
  - The same rows with `use_xtypes_1_3_union_assignability` set (commit 4c): reordered and inserted cases are rejected again (NAME_HASH_DIFFERS); `y`/20 against `weight`/30, swapped labels and a split case are assignable for every extensibility, final included.
  - Example 7.2.5.5.9.1, all three forms: automatic IDs (final and appendable accepted, mutable MEMBER_ID_DIFFERS or NAME_HASH_DIFFERS, whichever pair the loop meets first), and `@autoid(HASH)` with mutable (accepted).
  - Example 7.2.5.5.9.2, both forms: CASE_MEMBER_DIFFERS for `weight`/30, MEMBER_ID_DIFFERS for `y`/30. With ignore_member_names, both give CASE_MEMBER_DIFFERS through rule 4(b).
  - Example 7.2.5.5.9.3: U1 against U21, U22 and U23, rejected in both directions: INCOMPATIBLE_TYPE, except NAME_HASH_DIFFERS for the mutable pair U1/U21 without ignore_member_names.
  - Rule 2 needs both IDs to equal their index: `x`/1 (index 1) against `x`/10: MEMBER_ID_DIFFERS. Rule 4(b) needs only one: the same pair with ignore_member_names is assignable.
  - Rule 3 boundary: the same ID on both sides, where one of the two equals its index, and types that are not assignable, on labels that are not shared: assignable (appendable, final not possible).
  - Rule 3 on a default member: the same non-index ID on a reader default and a writer case.
  - Labels on a default member (D6(a)): R `{7: a/1; 8: c}` against W `{7: default: d/5; 8: c}` and against the same W without label 7: both assignable.
  - Index after an inserted case: `{x/1; z/2; y/3}` against `{x/1; y/2}`, appendable: assignable.
  - 0-based IDs: all rows of the legacy list in section 2, with and without ignore_member_names.
  - A `bool` and an enum discriminator, so that rule 4 runs on normalised values of another kind.
  - A recursive union whose rule 3 pair is the union itself: terminates, assignable.
- **`ddsc_typewrap/union_case_member_differs_reason`:** for Example 7.2.5.5.9.2, the detail text contains the label 2, `y` with ID 20 and `weight` with ID 30.
- **`ddsc_typewrap/final_default_only_union`** (UNION-8):
  - Final default-only `string<10>` against `string<20>` with ignore_string_bounds: assignable.
  - The same pair with bounds enforced: BOUND.
  - `long` against `string`: INCOMPATIBLE_TYPE.
  - Appendable and mutable versions: NO_OVERLAP.
  - Default-only against a union with an extra labelled case: MISSING_CASE.
- **`ddsc_typewrap/union_writer_label_discarded`** (UNION-3):
  - Enum E2/E3, DISCARD reader with a `string` default: assignable. With automatic IDs (`d` and `c` both 2, appendable) this also needs commit 4b; the row uses distinct IDs before that.
  - USE_DEFAULT reader, `case A: string a` against writer `case C: long c`: INCOMPATIBLE_TYPE.
  - TRIM reader, built directly (validation rejects it after WP-C 1): skipped as under DISCARD, assignable, and no abort in a debug build.
  - Bitmask variant: skipped under DISCARD.
- **`ddsc_typewrap/union_use_default_omitted_cases`** (UNION-5):
  - Mutable (b) and (c): assignable (commit 6a).
  - Appendable (b) and (c): assignable (commit 6b).
  - Final (b): MISSING_CASE.
- **`ddsc_typewrap/invalid_union_typeobject`**, VAL-2 rows appended:
  - uint32 labels {1, INT32_MIN}, in both orders: OK.
  - uint32 INT32_MIN that also appears on another member: duplicate, BAD_PARAMETER.
  - uint64 label -1: BAD_PARAMETER.
  - uint16 label -1: BAD_PARAMETER.
  - char8 label -23: BAD_PARAMETER.
  - char8 label 233: OK.
- **Assignability for VAL-2:** a uint32 member with labels [1, INT32_MIN] against [INT32_MIN, 1]: assignable.

**`src/tools/idlc/libidlc/tests/type_meta.c`.**
- **`idlc_type_meta/union_max_label_value`:**
  - Flip the row `{true,"uint32",INT32_MAX+1, OK, OUT_OF_RANGE}` to `OK, OK`, and assert that the emitted label is -2147483648.
  - Add `{true,"uint32",UINT32_MAX, OK, OK}`.
  - Add `{true,"uint64",INT32_MAX+1, OK, OUT_OF_RANGE}`.
- **New `idlc_type_meta/union_label_order`:**
  - `case 3: case 1:` emits {1,3} in both minimal and complete type information, and its TypeIdentifier equals that of the `case 1: case 3:` IDL.
  - With `legacy_union_label_order = true`, the emitted labels are {3,1}, byte-identical to edc118d97 (compare against a stored blob).
  - Enum `case B: case A:` with B=1, A=0 emits {0,1}.
  - A uint32 case {0x80000000, 1} emits {INT32_MIN, 1} under D3(A).
- **New `idlc_type_meta/union_member_index`:** for `{case 1: x; case 2: y;}` the emitted IDs are 1 and 2, equal to position + 1; with `legacy_union_member_ids` they are 0 and 1 for final and appendable unions. This pins the link between the default numbering and rule 2.
- **`src/tools/idlc/libidl/tests`:** `IDL_WARN_UNION_LABEL_ORDER` is raised exactly once for a union with an out-of-order case, even when two topics use that union. It is not raised for sorted IDL, nor under the legacy option, nor with `-Wno-union-label-order`.

**`src/core/ddsc/tests/xtypes_assignability.c`**, with a new `XSpaceUnionLabels.idl`:
- `ddsc_xtypes_assignability/union_label_order`: two IDL spellings of one final union inside a final struct match and deliver the sample in the default (relaxed) configuration, and do not match with `Compatibility/StrictAssignability` set.
- `ddsc_xtypes_assignability/union_case_reorder`: the types of Example 7.2.5.5.9.1 in IDL (`@final`, `@appendable`, `@mutable`, and `@mutable @autoid(HASH)`), as topic types, both directions. Final, appendable and hashed pairs match and deliver both cases; the mutable pair with sequential IDs does not match.
- `ddsc_xtypes_assignability/union_case_redefinition`: Example 7.2.5.5.9.2 in IDL: no match. A third pair that renames `y` and keeps ID 20 matches with ignore_member_names only.
- `ddsc_xtypes_assignability/enum_union_discriminator_discard_skips_labels`: add the reader `XSpaceEnumUnionRd_discard_default_string` to `XSpaceEnumUnion.idl`. It matches `Wr_extra_explicit_long`. Write C (dropped), then A (delivered).
- `union_uint32_high_label` round-trips discriminator 0x80000000 (VAL-2).

**xmltype: a new directory `src/tools/xmltype/tests/union_labels/`**, reusing `$XT13/unions/p.xml` S5/S6 and `d13.xml`:
- `union_labels_split_final` (`-e` with `-c 11101`, `-q type-consistency` with `-c 11001`). The unions are topic types or members of a mutable struct; inside a final struct they would need equal identifiers.
- `union_labels_default_redundant_final` (`-e`).
- `union_rules_reorder_{final,appendable}` (`-e`, both cases, both directions), `union_rules_reorder_mutable` (`-q type-consistency`).
- `union_rules_insert_case` (appendable, automatic IDs, `-e`), `union_rules_reuse_id` (appendable, `y` and `z` of different types, `-e` for the shared case).
- `union_rules_renamed_case`, `union_rules_swapped_labels` (appendable and mutable, `-q type-consistency`).
- `union_labels_default_only_overlap` (appendable, `-q type-consistency`).
- `union_labels_default_one_sided_overlap` (appendable R{7,8} against W{7 on default}; `-q type-consistency`).
- `union_labels_discard_unrepresentable` (appendable and mutable; `-d` C, with A as the control).
- `union_labels_use_default_defaulted` (b): mutable in both encodings in commit 6a. Appendable in commit 6b, in XCDR2, and in XCDR1 as a PL member of a mutable struct once UNION-11 lands. `-e` with `a = 0` and a guard field.
- `union_labels_use_default_truncated` (c): the same encodings and commits.
- `union_labels_use_default_final` (`-q type-consistency`).

**cdds-py, `tests/test_xt_union_labels.py`:**
- The TypeObject labels for `case[[3,1], int]` are sorted, and the bytes equal C idlc's.
- With the legacy switch set, they are in declaration order.
- A `uint32` case 2^31 serialises as -2^31.
- The member IDs of a union without explicit IDs are 1, 2, … in declaration order.

**cyclonedds-cxx.** A generator test, or at least a release-checklist item, confirming that `idlc -l cxx` honours `-f legacy-union-label-order` in the embedded type information.

**Mixed-version check (manual, release checklist).**
- Build edc118d97 and the update into separate trees, and run two processes on loopback with unicast peers. lo0 multicast does not work on the development machine.
- Use an IDL topic `struct S { U u; }` with a final `U` that has `case 3: case 1:`.
- Expected:
  - New build without the option: the old node does not match, and the new node reports a match without data (an asymmetric status; the topic type S is mutable or the union is the topic type itself). With a final S, neither side matches.
  - New build with `-f legacy-union-label-order`: both nodes match and data flows.
  - Two new nodes, one with the option and one without: both match and data flows.
- Repeat with an appendable union whose cases are reordered (Example 7.2.5.5.9.1): the new node reports a match, the old node does not, and no data flows. With a renamed and re-IDed case it is the other way round.

**Regression:** the full suite with LSAN and fakeudp, `check_generated_sources`, and `bash fuzz/local.sh` (the type fuzzers exercise validation). In the prototype, no existing test needed a change for the 1.4 rules (see the status note in the 1.4 section).

#### 7. Commit plan

All commits belong to the update. They land one by one in dependency order.

| Commit | Match decisions | Emitted ids |
|---|---|---|
| 1, 4a, 4b, 5, 6a, 6b | change | no change |
| 4c | change only for a reader that sets the option | no change |
| 2 | no change by itself: the bits take effect when WP-EQ uses them for relaxed strong assignability | no change |
| 3 and the sort in 8 | change only through the new ids | change |
| 7 and the bit patterns in 8 | change only for types that were refused before | new ids for those types only |

1. **Compare union labels independently of their order.** Adds the label index and the TryConstruct helper, and converts all helpers and callers, the key path included. Behaviour changes only in that order no longer matters. Adds the unsorted-label tests. It touches the same functions as WP-K, which lands first (integration C1).
2. **Add label-order erasure.** Part of WP-EQ's series (integration C3): lands after WP-EQ 1 (erased identifiers) and commit 1, and before WP-EQ's commit that uses erased identifiers in relaxed strong assignability (WP-EQ 3). Adds `DDSI_XT_ERASE_UNION_LABEL_ORDER` and `DDSI_XT_ERASE_DEFAULT_MEMBER_LABELS` to the erased emit, `union_label_order_equivalence`, and the label-order rows in WP-EQ's `erased_id_complete_vs_minimal_kind` and `erased_scc_order`.
3. **Sort union case labels in idlc type information.** Contains the sort in `add_union_case`, `-f legacy-union-label-order` (or the inverse, per D2), `IDL_WARN_UNION_LABEL_ORDER`, the type_meta and libidl tests, any checked-in sources that `check_generated_sources` reports, and the release-note text.
   - The option and the sort are in the same commit, so no intermediate state emits sorted labels without the opt-out.
   - It depends on D2, on commit 1, and on commit 2 with WP-EQ's relaxed mode in place, so that sorted and legacy builds match each other from the moment the sort lands.
4. **Union assignability, in three commits:**
   - 4a. **Compare final unions by their label sets.** UNION-2, UNION-6 and UNION-8: steps 5, 7 and 11, tests, and corrected comments at `:4229-4233` and `:4345`. Keeps the prevent_type_widening identity term and Rule B for WP-P to remove. The KeyHolder shortcut (`:5003-5009`) and the KEY-11 test updates belong to WP-K.
   - 4b. **Follow the XTypes 1.4 rules for matching union members.** Step 6: `xt_union_members_correspond` replaces the 1.3 name/ID bullet; the new reason code; `union_member_correspondence`, the IDL and xmltype tests for the 1.4 examples; the help text of `-f legacy-union-member-ids`; the release note. Directly after 4a: in between, final unions with a renamed and re-IDed case would match. The commit body names the spec version, because 1.3 says otherwise.
   - 4c. **Add a QoS setting for the XTypes 1.3 union rules.** The switch in step 6, the local QoS entry, the C API, the QoS provider element, documentation and tests. Directly after 4b, in the same release. No effect on the wire.
5. **Skip writer labels a discarding reader discriminator cannot hold.** UNION-3 and its tests. It treats a TRIM discriminator as DISCARD, so it lands with or after WP-C 1, which rejects TRIM discriminators (UNION-4). After 4b, so that its examples with automatic IDs match.
6. **USE_DEFAULT discriminators (UNION-5), in two commits:**
   - 6a. **Accept omitted and truncated cases of mutable unions with USE_DEFAULT discriminators.** The matcher change for mutable unions, plus xmltype tests in both encodings.
   - 6b. **Accept omitted and truncated cases of appendable unions with USE_DEFAULT discriminators.** Hard dependency: lands with or after UNION-11 (WP-C 3). It adds the XCDR1 tests.
7. **Read unsigned union labels as bit patterns.** Depends on commit 1. Validation, idlc, the dyntypelib range check, documentation and tests.
8. **cdds-py: sort union labels and encode unsigned labels as bit patterns.** A separate repository and PR. It follows the D2 default and adds the matching legacy switch. Same release as commits 3 and 7.

WP-P (PTW-3) follows commit 4b. WP-K (KEY-7/11) lands before commit 1: both packages edit `:4219-4227` and the key-arm functions, and WP-K mostly deletes code.

#### 8. Risks and open points

- **Mixed old/new fleets (UNION-1).**
  - Under D2(i), any application rebuilt without the option breaks against old nodes for affected final unions. This happens in C, C++ and, once cdds-py follows, Python. Where the ordinary rules apply, the new side's status reports a match while no data flows; where strong assignability applies, neither side matches.
  - Mitigations: the build-time warning and the release note.
  - DISALLOW_TYPE_COERCION stays exact: sorted and legacy builds do not match under it.
- **Asymmetric decisions in general.** Every matcher change in this package, in either direction, makes new nodes decide differently from old ones for the affected pairs. Matching is then one-sided and no data flows. This is accepted (X1 is postponed); the release notes list the changed decisions.
- **Other vendors' label order and encoding are unknown** (D3). Receive-side matching is order-independent, but only identical emission gives equal hashes. Raise an OMG issue covering what "ordered by their values" means for unsigned labels, and the bit-pattern encoding. 1.4's TK_UNION64 does not settle uint32.
- **Erasure cost.** Covered by WP-EQ's cost analysis: erased ids are generated only in relaxed mode and only when the literal ids differ, with a per-check cache. The label-order bits add one sort per union member `label_seq` in the erased emit.
- **The UNION-6 change rejects more.** Non-final pairs whose only shared values are explicit labels on the default member of either side now fail with NO_OVERLAP. One-sided example: R `{case 7: a; case 8: b}` against W `{case 7: default: a}`. This follows the action you annotated "Fix" for UNION-6: it makes the decision depend only on the value-to-member mapping. W without the redundant label is already rejected today. Deployed fleets with such IDL get one-sided matches against new nodes. A narrower variant is listed in the review notes. If you prefer it, `xt_union_labels_common` changes in one line.
- **Final-union edge case** (boolean domain exhausted, default reachable only through its own label): rejected although the mapping is identical. Acceptable under the 1.3 wording; revisit only on request.
- **UNION-5 for appendable unions** lands with or after UNION-11. Until that commit those pairs stay rejected, which is the current behaviour, rather than matching and then silently dropping (b) samples in XCDR1.
- **The cdrstream conclusions for UNION-5 rest on reading the code.** The xmltype cases in section 6 are the confirmation.
- **Found while designing; pre-existing and outside this package (not probed):**
  - `union_case_label_to_disc_value` (`ddsi_typebuilder.c:170-187`) truncates labels of 8-byte discriminators to uint32, and `find_union_case` (`dds_cdrstream.c:1845`) compares the result against the full 64-bit discriminator.
  - So a reader built from a received TypeObject with an int64 discriminator and a negative label never selects that case, and may decode the payload as the default member.
  - idlc's C backend refuses such labels (`libidlc__descriptor.c:507-516`), so only typebuilder readers are affected.
  - Suggested fix: reject them in the typebuilder, or sign-extend in the JEQ comparison.
- **TRIM on discriminators** is treated as DISCARD in the matcher, without an `assert`, because the branch can be reached from remote input if any path skips validation. The behaviour is exact only once WP-C 1 rejects TRIM discriminators, hence the ordering of commit 5. Mapping the invalid 00 to DISCARD agrees with the runtime, which drops such a sample (TC_REJECT, `ddsi_typebuilder.c:754-767`); AGG-13 is postponed.
- **1.4 is a Beta.**
  - The rules may change before 1.4 is final. If they do after the update is released, match decisions change a second time. `xt_union_members_correspond` limits the code change, not that effect.
  - Beta 1 has loose ends in this area: the empty option description, a wrong reference in rule 2 (it points to the string-bounds option for ignore_member_names), example types whose names do not agree with the text, and the open points listed in section 2. Report them to the OMG together with D6.
  - The member index is taken from the position in the peer's TypeObject. 7.3.3.6 (7.3.4.5 in 1.3) requires index order there, but 7.3.3.5 says that the order of the members of mutable types is not part of the Minimal TypeObject. A peer that lists the cases of a mutable union in another order would give wrong indices. That can only affect rule 3, and rule 4(b) with ignore_member_names.
- **Renamed, re-IDed and split cases of appendable and mutable unions** match today and are rejected after the update. A fleet that uses such an evolution notices only at matching time: there is no build-time warning, because idlc sees one version of the type. The release note is the only mitigation.
- **Possible follow-up: an idlc warning for mutable unions with sequential IDs.** 1.4 (7.3.1.13.2) encourages one, because reordering such a union breaks matching. It is not part of this package.
- **Future 1.4 support** would add `@optional` union members, units and ranges (rule 6), TK_UNION64 and `@union_autoid`. None is needed for these rules.

#### Review notes

1. **Canonical fallback as the migration path (blocker): accepted.** Each node decides with its own code (`ddsi_qosmatch.c:243-269`; `ddsi_endpoint_match.c:206`, `:225`), and old code rejects the sorted form of a final union (`t1.out`). The fallback therefore cannot bridge old nodes. Changes:
   - section 4 is rewritten;
   - D2 is now a real choice between (i), (ii) and (iii), with the option and the warning in commit 3;
   - the fallback's stated purpose is narrowed to symmetric matching within new cores;
   - the "older, stricter side prevails" wording is replaced by the asymmetric-match description;
   - a manual mixed-version check is added.

   (superseded: label-order erasure is part of relaxed strong assignability only, gated on both sides, and no longer applies to DISALLOW.)

   The new-node status in a mixed fleet is not testable in-tree, so it is covered by that check rather than by a unit test.
2. **Fallback implementation gaps: accepted.**
   - `xt_is_equivalent_minimal` has two failure points (`:3765-3766`, `:3771`), and the fallback now applies after either.
   - `:5964` takes the runtime-SCC shortcut whenever `reuse_minimal_ids` is false, so the canonical context disables it explicitly.
   - Tests for a complete-kind against a minimal-kind side and for a recursive union are added.
   - WP-R is named for RES-1.

   Superseded by integration C3: the fallback is replaced by WP-EQ erase bits (section 3), and the RES-1 coordination is moot.
3. **Reason to keep the received `label_seq`: accepted.** Hashes are verified on the received object (`ddsi_typelib.c:1564`, `:1662`). The justification now cites TypeLookup replies (`ddsi_typelookup.c:466`) and derived minimal ids.
4. **One-sided UNION-6 strictness: accepted as a documentation and test gap.** The scope is now stated in sections 2, 4 and 8, and there are typewrap and xmltype tests for it.

   The suggested alternative is not adopted: excluding a label only when it is on the default member of both sides. The UNION-6 action you annotated "Fix" says to exclude such labels from the common-label test. Only the full exclusion makes the decision independent of labels that 7.5.2.7.2 calls "semantically irrelevant": W with and without the redundant label 7 would otherwise decide differently. The alternative remains available as a one-line change, and section 8 says so.

   It is not raised as a new decision point, because you already made this decision. Section 8 flags it as an accepted consequence.
5. **UNION-5 ordering against UNION-11: accepted.** The claim checks out: `union_case_may_be_omitted` is XCDR2-only (`dds_cdrstream.c:1005-1008`), and XCDR1 stays enabled for bounded unions (`:1257-1270`). Commit 6 is split: 6a for mutable unions has no such dependency, and 6b for appendable unions is hard-ordered with or after UNION-11.
6. **D3 cost statement: accepted.** No valid uint32 type can carry such a label today (`:1322`, `descriptor_type_meta.c:988-995`). (B) affects only bit-31 labels of bitmask-discriminated dynamic types (`:1122-1125`). The recommendation stays (A), but it now rests on the reading of Annex B, and it is marked as differing from the checked result. (D5(a) is decided since; D3 stays open.)
7. **C++ emitter: accepted.** idlcxx embeds libidl type information (`traits.c:191-206`). Because it uses the same `pstate`, the option is reachable from `idlc -l cxx` (by reading). C++ is named in section 4, in the release note and in the tests.
8. **D4 incompleteness: accepted.** D4 now lists all seven 1.4 Beta 1 changes, each with Cyclone's behaviour after WP-U, plus the note on the member index (case index + 1). The recommendation is (a) now and (c) later, not rule 4 alone, because rule 4 without rules 1 and 2 would be stricter than both versions for reordered unions. (superseded: D4 is decided; the 1.4 rules are adopted as a whole in the update, see section 2.)

**Cross-package notes:**
- **WP-EQ:** owns the relaxed mode and the SPDP flag; commit 2 adds its two bits there. Its `-f legacy-minimal-type-flags` follows the pattern of the label-order option.
- **WP-K:** lands first; commits 1 and 4 rebase on it (`:4219-4227`, `:4352-4440`, `:4527`). The KeyHolder shortcut (`:5003-5009`) and NO_OVERLAP for empty non-final KeyHolder projections stay with KEY-11.
- **WP-P:** removes the step-5 prevent_type_widening term and Rule B (`:4334-4335`), and uses the label index, `t1_disc_tc` and the cover-domain counting. Its accepted union pairs still match under the 1.4 rules (run on the prototype).
- **WP-C / UNION-11:** hard prerequisite for commit 6b. CON-2 decides whether a label skipped under UNION-3 drops the sample or defaults the containing member. Both outcomes are safe.
- **UNION-4 (TRIM, WP-C) and AGG-13 (the 00 encoding, postponed)** determine the remaining branches of `xt_union_selected_reader_member`.
- **cdds-py:** sort in `_xt_union_case_label_seq` (`_xt_builder.py:1194-1197`) by the D3 order, follow the D2 default with a legacy switch, and emit uint32 labels as int32 bit patterns.
- **cyclonedds-cxx:** the D2 option and warning apply through libidl. Add a test or a checklist item.

Relevant files:
- /Users/erik/AI/cdds/src/core/ddsi/src/ddsi_typewrap.c
- /Users/erik/AI/cdds/src/core/ddsi/src/ddsi__typewrap.h
- /Users/erik/AI/cdds/src/core/ddsi/src/ddsi_typelib.c
- /Users/erik/AI/cdds/src/tools/idlc/libidl/src/descriptor_type_meta.c
- /Users/erik/AI/cdds/src/tools/idlc/libidl/src/tree.c
- /Users/erik/AI/cdds/src/tools/idlc/libidl/include/idl/processor.h
- /Users/erik/AI/cdds/src/tools/idlc/idlc/src/idlc.c
- /Users/erik/AI/cdds/src/core/cdr/src/dds_cdrstream.c
- /Users/erik/AI/cdds/src/core/ddsi/src/ddsi_qosmatch.c
- /Users/erik/AI/cxx/src/idlcxx/src/traits.c
- /Users/erik/AI/cdds-py/cyclonedds/idl/_xt_builder.py
- /private/tmp/claude-501/s/176248971125/scratchpad/xt13/minequiv/t1.out
- /private/tmp/claude-501/s/176248971125/scratchpad/xt13/proto-u14 (full.patch, probe.c.inc, probe.base, probe.new, full.txt)

### WP-K: Key rules outside the topic key

#### K.1 Overview

**Items:** KEY-5, KEY-7, KEY-11, KEY-12 and KEY-13. WP-K also covers the union discriminator key-designation rule, which the check found firing outside the topic key (dk.xml probe). Since review it also covers one runtime fix, R-1: the cases of a union topic were still treated as part of the topic key during normalization.

The design follows the checked result (consequence "fix-differently"). Cyclone stops projecting types with KeyErased and KeyHolder. How keys are handled depends on where a type sits:

- **The topic pair** (`t1 == context->rd_topic && t2 == context->wr_topic`) keeps every key rule: the Table 19 key-presence bullet, KEY-4 key-designation agreement, and the faithful-key path from c7c804486 for each key member (`XT_ASSIGN_KEY`, `xt_key_faithful_*`).
- **Every other comparison** uses the ordinary rules, which ignore IS_KEY. That covers collection elements, union cases, appendable/final member strong assignability, mutable members, base members and union arms. In effect this is the KeyErased view, applied wherever a type is compared outside the topic key. The report's KEY-7 triage calls that reading coherent.

The rest follows from that:
- The key-count pre-check goes (KEY-5).
- The non-topic branch goes, and with it the flag-independent key bounds and the KeyHolder rules (KEY-7, KEY-11).
- Inherited key flags stop mattering outside the topic key, because nothing there reads IS_KEY (KEY-12).
- `xt_type_keyholder` and `xt_struct_has_key_in_chain` lose their last caller and are deleted (KEY-13).
- **R-1 (runtime).** Normalization must treat the cases of a union topic as outside the key, as it already does for every other outside-key position. Without R-1, WP-K would match pairs whose samples are then dropped.

Instance identity is protected exactly as before: every rule that guards the topic key stays. WP-K does accept some more pairs inside the topic key, where the key-count check was wrong: a keyless `{a}` against `{@key a}` as key member of an appendable or final topic, for example. Both keys are {a} (K.2). Two source files change: `src/core/ddsi/src/ddsi_typewrap.c` (assignability) and `src/core/cdr/src/dds_cdrstream.c` (one initializer, and the two functions that decide which members are required, K-D4), plus tests and comments. cyclonedds-cxx needs a matching change in its reader (C22).

**Key and must-understand.** A member that acts as a key must be understood. So must_understand next to `@key` adds next to nothing where the member acts as a key, and the two differ only where the annotation and the role differ.

*Which members act as a key:*
- the `@key` members of the topic type, inherited ones included, or the `@key` discriminator of a union topic;
- below such a member, if it is a struct: its `@key` members (inherited ones included) if it has any, otherwise all its members;
- if it is a union: the discriminator, and also the selected case if the discriminator is not marked `@key`;
- if it is an array or a sequence: the elements, by the same rules, and the length of the sequence.

In a topic without a key no member acts as a key, whatever is marked deeper down. (Maps and optional members in a keyless struct: 1.4 Beta 1 leaves maps out of the key and keeps optional members in; Cyclone refuses both there, KEY-15 and KEY-14.)

*What follows:*

| Member | Acts as a key | What the matcher requires |
|---|---|---|
| marked `@key`, on the topic key | yes | It acts as a key on both sides and its value maps faithfully. That is more than must_understand asks for, so must_understand next to it changes nothing. |
| not marked, in a keyless struct used as a key, or in a case of a key union without `@key` discriminator | yes | The same. No flag says so, in the TypeObject or on the wire; 1.4 Beta 1 (7.2.3.2.4.4.8, p.86) states it explicitly. |
| marked `@key`, not on the topic key | no | Nothing on account of `@key`. Only must_understand counts, as for any other member. |

- **The third row is an interpretation.** By the letter, 1.3 (p.61) and 1.4 Beta 1 (p.85) give every `@key` member must_understand, wherever the type is used. But a key that identifies nothing gives a reader no reason to refuse a sample, and KeyErased exists to take such keys out of the comparison, which is pointless if the must_understand they imply stays behind. The unconditional sentence is the defect, and it goes on the OMG list (K.8).
- **A TypeObject has no positions.** It cannot show which members act as a key, nor whether a must_understand was written or only implied by `@key`. Cyclone sets it only where it was written (REP-6), so the third row works for types that Cyclone generates. A peer that sets it on every `@key` member (Cyclone 0.10.x, the letter of the spec) is taken at its word, also where the member identifies nothing. For a writer-only member that is necessary: for mutable types such a peer sets the flag on the wire too and the reader would drop every sample; for appendable types only the type check can enforce it.
- **Without type information** the check above does not exist. A writer's key member that the reader does not know is then skipped, and different writer instances merge into one; disposing one of them can dispose the merged instance. A must_understand flag on the wire would prevent that for mutable types only, and Cyclone does not set it on keys because RTI rejects it there (441678ad7, a1a9cb530). `force_type_validation` refuses such matches. WP-K does not change this.

Commit 90d0e69d5 (the `nested_key` xmltype tests and `declared_key_in_ordinary_member`) already established the third row for mutable members. WP-K extends it to every position outside the topic key (K-D3, K.5).

**Prototype.** Built and tested without touching the repository:
- Patched tree: `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/design/wpk/src-wpk`. It contains the assignability change and R-1.
- Diffs:
  - `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/design/wpk/wpk.diff`: ddsi_typewrap.c, 41 insertions and 239 deletions.
  - `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/design/wpk/wpk-cdr.diff`: R-1, dds_cdrstream.c, 3 insertions.
  - `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/design/wpk/wpk-kd3a.diff`: the reviewer's "key implies must-understand" variant. I tried it and rejected it (Review notes). It has nothing to do with the present K-D3(a), despite its name.
- Build: `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/design/wpk/build-wpk`.
- Probes: `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/design/wpk/probes` (`runall*.sh` and their `.out` files), plus the reviewer's union-topic files in `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/design/review`.

**Test results on the prototype (WP-K plus R-1):**
- All `ddsc_*` and `xmltype_*` ctests, excluding `ddsc_psmx*`: 1489 run with LSAN and fakeudp, 1489 passed, 0 failed. Four `xmltype_collection_*_xcdr1` cases are skipped by design. Log: `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/design/wpk/ctest-cdr.out`.
- `ddsc_psmx*` is excluded because the `psmx_cdds` plugin is not built in the scratch tree.
- The rest of the repository suite (cunit_ddsi, idl and others) was not run.

#### K.2 Per item

##### KEY-7 (core): every comparison outside the topic key ignores key designations

**Root cause, at edc118d97:**
- `enum xt_assignability_view` has four views (`ddsi_typewrap.c:91-96`).
- KeyErased is applied only in the general member check (`:4704`, `XT_ASSIGN_KEY_ERASED`). Its projection `xt_type_key_erased` (`:3497-3519`) clears IS_KEY only on the type's own members.
- Every other position uses `XT_ASSIGN_ORDINARY` on the raw types:
  - strong assignability of appendable/final members (`:4816`), through `xt_is_strongly_assignable_from` (`:3804`), which calls `xt_is_assignable_from_impl` (ORDINARY);
  - collection elements;
  - union cases (`:4266-4346`).
- In those positions, `xt_is_assignable_from_struct` (`:4606`) applies:
  - the count check (`:4632-4660`);
  - the non-topic branch (`:4734-4777`): key string bounds `:4741-4745`, sequence/map key bounds `:4752-4761`, KeyHolder plus per-value arms `:4764-4775`;
  - the T1/T2 key-presence rules (`:4788-4793`, `:4841`).
- `xt_is_assignable_from_union` applies the discriminator key-designation rule (`:4219-4227`) to every union pair.

**Change:**
1. **`enum xt_assignability_view`** (`:91-96`): keep only `XT_ASSIGN_ORDINARY` and `XT_ASSIGN_KEY`. Add a comment that IS_KEY means something only on the topic pair. The memo node `struct xt_assignability_node` (`:98-102`) is unchanged.
2. **`xt_is_assignable_from_view`** (`:4979-5020`) becomes:
   ```c
   unalias; check definitions;
   if (!ddsrt_ehh_add (visited, &node) || xt_is_equivalent_minimal (context, t1, t2)) return true;
   return view == XT_ASSIGN_KEY ? xt_key_faithful_body (...) : xt_is_assignable_from_impl_body (...);
   ```
   This removes the view downgrade (`:4985-4988`), the KeyHolder minimal-equivalence shortcut (`:5003-5009`) and the projection/dup/fini (`:5011-5019`).
3. **Delete** `xt_type_key_erased` (`:3497-3519`), `xt_struct_has_key_in_chain` (comment `:3530`, definition `:3533-3545`) and `xt_type_keyholder` (`:3552-3619`). Keep `xt_struct_has_key` (`:3522`, used by `xt_key_faithful_struct`) and `xt_check_bound` (`:3547`, used by the key path).
4. **In `xt_is_assignable_from_struct`:**
   - Comment `:4626-4629`: replace it with "key members of any struct other than the topic type identify nothing; it is compared as if key-erased (7.2.2.4.6), wherever it occurs". Keep `topic_key` (`:4630`).
   - Pre-processing `:4632-4660`: keep only the definition checks (see KEY-5).
   - `:4697-4707`: the member check `xt_is_assignable_from_view (…, XT_ASSIGN_KEY_ERASED)` becomes `xt_is_assignable_from_impl (gv, context, m1t, m2t, tce)` (ORDINARY). Rename the path variable. Keep the KeyErased rule text in the comment and note that outside the topic pair the ordinary rules ignore IS_KEY, inherited keys included.
   - `m1_k` (`:4670`) and `m2_k` (`:4693`) become `topic_key && (flags & DDS_XTypes_IS_KEY)`. The `if (topic_key)` block (`:4709-4733`) is unchanged.
   - Delete the `else` branch `:4734-4777`. That removes the flag-independent string/sequence/map key bounds outside the topic key (the non-topic half of KEY-1), the stale KEY-6 note, and the KeyHolder/arm check.
   - T1 key presence `:4788-4793`: through `m1_k` it now applies only to the topic. Move it before the must-understand test (`:4783`), so that a missing topic key member is reported as KEY_DIFFERS whether or not it is also marked `@must_understand`.
   - T2 loop `:4836-4851`: the IS_KEY term at `:4841` becomes `m2_k = topic_key && (m2->flags & DDS_XTypes_IS_KEY)`. A missing topic key member reports `DDSI_NONASSIGN_KEY_DIFFERS` instead of `STRUCT_MEMBER_MISMATCH`, also if it is marked `@must_understand`. That keeps the code the count check used to produce and adds a member path.
   - The must-understand terms (`m1_mu`, and the IS_MUST_UNDERSTAND term of the T2 loop) are unchanged in this commit. K-D4 changes them in a commit of its own.
5. **In `xt_is_assignable_from_union`:** delete the discriminator key-designation rule `:4219-4227` and leave a comment that the key path checks it (KEY-11 and decision K-D1).
6. **Comment `:4437-4444`:** "Data compatibility is checked separately, through the KeyErased view and the ordinary rules" becomes "…through the ordinary rules".

**Before and after.** Probes use the default TCE `-c 11001` and XCDR2 unless noted.

*Key sets differ but every member exists on both sides.* `W::EA {@key a; b}` reader against `W::EAB {@key a; @key b}` writer, all mutable, in these positions:
- sequence element (QW/QR);
- case of a union that is a struct member (CW/CR);
- case of a union topic (UW/UR, with R-1);
- direct member of a mutable, appendable or final outer struct (DW/DR).

| | Mutable member | Other positions |
|---|---|---|
| Before | matched | rejected ("key annotation or key member set differs"), including the union topic |
| After | matched and delivered unchanged | matched and delivered unchanged |

The same holds for {a,b}→{a}, {a}↔{b} and keyless↔{a,b}.

*Inside the topic key: the same key, marked in one type and implicit in the other.* `P {a}` against `P {@key a}`, and `{a, b}` against `{@key a, @key b}`, mutable or appendable, as key member of the topic. Both sides have the same key.
- Before: matched under a mutable topic, rejected by the key-count check under an appendable or final one, in a key array and in a case of a key union.
- After: matched, with the same instances on both sides.
- Final P: still rejected in those positions until K-D2(b); only in a case of a key union does WP-K already accept it.
- Pairs with different keys, such as `{a, b}` against `{a, @key b}`, are rejected before and after.

*A `@key` member outside the topic key, on one side only* (reader `EAB`, writer `EAO {@key a}`, and the reverse). Without `@must_understand`:
- Before: accepted in the mutable-member position, which is what the `nested_key` tests from 90d0e69d5 pin. Rejected elsewhere.
- After (K-D3): accepted in every position. Reader-only b is defaulted to 0; writer-only b is dropped.
- The reason is the role: b does not act as a key here (K.1).
- With `mustUnderstand="true"` on b (EAOB): rejected before and after, by the must-understand presence bullet. WP-K 4 then accepts the reader-only direction (K-D4).

*Other probes:*
- kepos (`P::DW/P::DR` with OX appendable/final, `P::QW/QR`, `P::CW/CR`, where KeyHolder(PR) ≠ KeyHolder(PW)): rejected before, matched after.
- f6b (a nested `@key string<5>` against `string<10>` in an appendable outer struct): rejected before with the default TCE; matched and delivered after. With `-c 10001` (string bounds enforced) it is still rejected, now by the ordinary bound rule.
- As topic types, the same pairs are still rejected with KEY_DIFFERS (`W::EAB/W::EA`, `W::EB/W::EA`, `P::SW/P::SR`).

**Runtime agreement (after R-1).** `dds_cdrstream.c` treats key fields as ordinary data outside the topic key, in three places:
1. It sets `outside_key` for non-key EXT/SEQ/BSQ/ARR members (`stream_normalize_adr`, `:6116-6123`).
2. It sets `outside_key` for the arms of a key-discriminator union (`normalize_uni`, `:5642-5643`).
3. R-1 adds the cases of a union topic.

The KEY flag in the ops is not the role either. idlc and the typebuilder set it on every `@key` member and also on the members of a keyless struct that is used as a key somewhere, and the ops are shared by all uses of the type. Only the path, through `outside_key`, makes it a role.
- A reader member that acts as a key is always required in the data, whether `@key` or must_understand is written or not.
- Once `outside_key` is set, `@key` no longer makes a member required. What remains is: non-optional must-understand members, the first member of an appendable struct, and prevent_type_widening (`mutable_member_is_required` `:6321-6327`, `appendable_required_tail` `:6183-6211`).
- The writer sets the must-understand flag on the wire only for an explicit `@must_understand`, never for a key (`dds_cdrstream_write.part.h:787-792, 901-904, 937-941`).

The probes delivered in every position (sequence, union case in a struct, union topic, and direct mutable/appendable/final member), under XCDR1 and XCDR2 wherever the type allows XCDR1:
- reader-only nested key member: delivered, with the member defaulted;
- writer-only nested key member: delivered, with the member dropped.

Without R-1, the union-topic reader-only case matched and then every sample failed ("deserialization … failed in type conversion"). See R-1.

**Edge cases:**
- **Recursion.** The topic-pair node `(rd_topic, wr_topic, ORDINARY)` is always entered first. If the topic type recurs inside itself (for example `sequence<T>` in T), the recurrence hits the memo. That cannot weaken the result, because the full topic check is part of it.
- **Shared types.** A type used both in the key and in ordinary data is checked twice: with the KEY view where it is in the key, and with ORDINARY elsewhere. The existing `declared_key_in_ordinary_member*` tests pass.
- **Must-understand.** WP-K 1 and 2 leave the rules alone; K-D4 is about them. In the topic key they add nothing, because the key path already requires every member that acts as a key. Outside it they apply to every member alike, `@key` or not. For a peer that sets must_understand on every `@key` member in its TypeObject (K.4):
  - writer-only member, the peer is the writer: rejected by the T2 loop (`:4840`), in every position. Cyclone cannot tell this must_understand from an explicit one and has to honour it (K.1);
  - reader-only member, the peer is the reader: rejected by the T1 rule (`:4783`). Only the 1.3 bullet asks for that, and WP-K 4 removes the rule (K-D4);
  - a Cyclone reader with an extra `@key` member against such a writer: accepted, with the member defaulted.
  - Probe: EAOB with MU=true against EAO is rejected.
  - This works only if the flag is in the TypeObject. A flag that is only on the wire does not reach the type check (K.4).
- **Performance.** There are no more projection copies: no `xt_dup`, and no `ddsi_type_ref`/`unref` per visited aggregate. The allocation-count test `shared_key_member_assignability` (`typewrap.c:681`) passes.

##### R-1 (runtime): the cases of a union topic are outside the topic key

**Root cause.** Normalization starts with `outside_key = false`. The initializer in `dds_stream_normalize_with_flags` (`dds_cdrstream.c:6792`, state at `:6806-6819`) does not set it.

The ops of a union topic begin with `[DLC|PLC] ADR UNI`. The cases are reached through `JEQ4 … STU/UNI` (`normalize_union_case_value`), not through an ADR member, so `stream_normalize_adr` (`:6116-6123`) never sets `outside_key` for them. `normalize_uni` (`:5634-5664`) sets it only when the discriminator is a key (`:5642-5643`).

So in a union topic with a non-key discriminator, the key members of a case struct are treated as topic-key members:
- required in a mutable case by `mutable_member_is_required` (`:6323`);
- required in an appendable case by `appendable_required_tail` (`:6204`), and through the DLC required prefix (`:6186`).

The existing test `key_mapping_outside_key_union_topic` (`key_mapping/CMakeLists.txt:81`) already treats this position as outside the key at the type level. Only the runtime disagreed.

**Evidence** (`wpk.xml` `W::UW/W::UR` as the topic, union mutable, case struct E mutable or appendable):

| Pair | edc118d97 | WP-K without R-1 | WP-K with R-1 |
|---|---|---|---|
| reader EAB, writer EAO (reader-only key b) | rejected, policy 24 | matched, then every sample fails normalization, no status reported | matched, b = 0 |
| writer-only key b | rejected | delivered | delivered |
| key set differs (EA/EAB) | rejected | delivered | delivered |

These rows were checked under XCDR1 and XCDR2 (XCDR2 only for appendable E).

The gap already exists at edc118d97 in a corner case. In `review/opt.xml`, the reader has `E {@key a; @key b; c}` and the writer `E {@key a; @optional b; @key c}`, inside a union topic. The pair is accepted, then the sample is dropped, under XCDR1 and XCDR2. With R-1 it is delivered.

**Change** (`wpk-cdr.diff`): in the `struct normalize_state` initializer of `dds_stream_normalize_with_flags` (`:6806-6819`), add:
```c
/* If the discriminator of a union topic is not a key, the topic has no key
   and nothing in it is part of one. If it is, normalize_uni excludes the
   cases, and the discriminator itself is the topic key. */
.outside_key = !just_key && topic_uni != NULL && !(*topic_uni & DDS_OP_FLAG_KEY),
```
`union_value_adr` (`:972-976`) already recognizes `[DLC|PLC] ADR UNI … RTS` as the body of a union value.
Here `topic_uni` is `union_value_adr (desc->ops.ops)`. The prototype and `wpk-cdr.diff` lack the discriminator test and set the state for every union topic. That makes no difference until WP-C 4a, which has to see that a key discriminator is in the topic key.

**Why this detects union topics and nothing else:**
- idlc emits struct members of union or struct type as `ADR EXT` (`libidlc__descriptor.c:711`, `struct_union_ext`), never as an inline `ADR UNI`.
- The typebuilder does the same for dynamic types (`ddsi_typebuilder.c:957-962`, `use_ext_type`).
- So top-level ops start with `ADR UNI` only for a union topic.
- Before implementation, also check that the typebuilder sets `use_ext_type` for every struct member of aggregated type.

**Edge cases:**
- **A union that is itself a key member** of a struct topic, with a non-key discriminator. It is reached through `ADR EXT | FLAG_KEY`, so `outside_key` stays false and its arms remain in the key, as c7c804486 requires. The initial state applies only at the top level.
- **A union topic with a key discriminator.** Unchanged: its arms were already outside the key (`:5642-5643`). The discriminator does not depend on `outside_key` (`read_normalize_uni_disc`, `:5482`) until WP-C 4a, which is why the initializer tests the flag of the discriminator.
- **`CDR_KIND_KEY` / KeyHash paths.** Untouched: the initializer is false when `just_key`, and the keyhash entry (`:7894`) is separate.
- **`dds_stream_normalize_xcdr2_data`** (`:6688`). Used for built-in struct types (TypeInformation, TypeMapping, plist). Unchanged.
- **Must-understand.** Case members with FLAG_MU stay required, because `mutable_member_is_required` and `appendable_required_tail` keep their MU terms. For a writer-only member this works only in a mutable case; in an appendable one only the type check protects (K-D4).

##### KEY-5: remove the key-count test

**Root cause:** `ddsi_typewrap.c:4632-4660` counts IS_KEY members after base expansion and rejects every pair whose counts differ (`if (t1_nkeys != t2_nkeys)`, `:4656`). That is stricter than the presence bullet (p.84) and not equivalent to it. The comment at `:4652-4655` calls it a shortcut, which it is not.

**Change:**
- Remove the counters and the test; keep the two definition loops.
- For the topic pair, the presence bullet and KEY-4 still apply (`:4709-4716`, `:4788-4793`, and the T2 loop).
- The T2 loop now reports KEY_DIFFERS for key members, so the topic's reason code stays the same.

**Before/after:**
- kseq-style `ER {@key a; b}` against `EW {@key a; @key b}` as a sequence element: rejected before at path `.[id=2][]`; matched and delivered after.
- The same pair as topic types: rejected before and after (KEY_DIFFERS, now with a member path).
- The count check also used to reject reader `{@key a; @key b}` against writer `{@key a; @optional b}`. Without it, that pair is accepted. In a union-topic case it then hits the R-1 gap, so R-1 must land first (K.7).

Outside the topic key, the presence bullet stays until commit 2.

##### KEY-12: KeyErased does not erase inherited key flags

**Root cause:** `xt_type_key_erased` (`:3497-3519`) clears IS_KEY only on the struct's own members. `xt_expand_basetype` (`:3469-3495`) then copies base members, flags included, from the original graph. So the count check and the non-topic rules see the inherited keys.

**Change:** none of its own. Once the projection is gone and the ordinary struct body ignores IS_KEY outside the topic pair, inherited and own key flags are treated the same.

**Before/after (kebase.xml):**
- `TopW/TopR`, with a non-key member `d` of `DerW : BaseW {@key a; @key b}` read as `DerR : BaseR {@key a}` (both have a and b): rejected before; matched and delivered after.
- The flattened form `TopFW/TopFR`: matched before and after.
- As topic types, `DerW/DerR` and `FlatW/FlatR` are still rejected, because the topic struct expands its bases before the key checks (`:4616-4621`).

##### KEY-11: a key-discriminator union outside the topic key

**Root cause:**
- Outside the topic key, a union key member of a non-topic struct went through `XT_ASSIGN_KEY_HOLDER`:
  - the KeyHolder shortcut required minimally equivalent discriminators (`:5003-5009`);
  - otherwise the empty projected unions failed with NO_OVERLAP at `:4346`, final unions included;
  - then the per-value arm check ran with view KEY_HOLDER (`:4771`).
- Separately, the discriminator key-designation rule (`:4219-4227`) rejected `sequence<U>` when the only difference was the IS_KEY flag on the discriminator (dk.xml).

**Change:**
- The KEY-7 deletions cover this: no KeyHolder, no non-topic arm check, and the union rule `:4219-4227` is gone.
- `xt_union_key_arm_assignable` (`:4352`) and `xt_union_key_arms_assignable` (`:4384`) lose their `view` parameter. Their only remaining caller is `xt_key_faithful_union` (`:4549`).
  - In `xt_union_key_arm_assignable`, the `view != XT_ASSIGN_KEY ||` term at `:4369` goes, so the arm pair is always checked with ORDINARY and then KEY.
  - Update the comment at `:4365-4368`.
- **Topic unions.** In `ddsi_xt_is_assignable_from` (`:5191`), run the top-level KEY view for a union topic when either discriminator is a key, not only the writer's:
  ```c
  (t1->_u.union_type.disc_flags | t2->_u.union_type.disc_flags) & DDS_XTypes_IS_KEY
  ```
  `xt_key_faithful_union` (`:4532-4534`) then rejects a disagreement with KEY_DIFFERS. This replaces the only topic-relevant effect `:4219-4227` had: rejecting a reader key discriminator against a writer non-key discriminator. See decision K-D1.

**Before/after:**
- uk.xml `K::TS2/K::TS3`: `sequence<KS>` with `KS {@key KU k}` and `KU switch(@key E2)` against `E3`. Rejected before for final, appendable and mutable unions ("no common members/labels" for final). Matched and delivered after, under XCDR1 and XCDR2.
- `K::TS3C/K::TS3` (writer-only case): "missing case/enum label" before; matched after.
- KEY-10 topic behaviour is unchanged: `K::KS3/K::KS2` is still rejected for all three extensibilities.
- dk.xml `D::SW/D::SR` (`sequence<U>`, all four combinations of discriminator key flags): rejected before whenever the flags differ; matched after.
- dk.xml `D::UW/D::UR` as union topics says nothing about K-D1. When the flags differ, one endpoint is WITH_KEY and the other NO_KEY. `topickind_qos_match_p_lock` (`ddsi_endpoint_match.c:176`) rejects that pair with policy 24 before assignability runs, and the probe trace has no "assignability check failed" line. Only unit test 4 (K.6) covers the `:5191` change.
- UNION-8 is not needed for KEY-11. Empty unions came only from KeyHolder, and validation still rejects unions without members (VAL-12, `ddsi_typewrap.c:1209-1214`, "union has no members"). If VAL-12 is ever relaxed, empty final unions reach `:4346` again, and UNION-8 (WP-U) handles them.

##### KEY-13: becomes a deletion. Why, and the check that the topic key expands base chains

You annotated: "Fix, expanding the base chain first seems correct". That is the right reading of 7.2.2.4.7 together with the base-member paragraph (Table 19, p.85). It still becomes a deletion, for these reasons:

1. **KeyHolder serves exactly one purpose:** comparing key members. It exists for two Table 19 bullets: the one saying KeyHolder(m1.type) must be assignable from KeyHolder(m2.type) for a structure or union key member m2 (p.84), and the per-value union bullet (p.84-85).
2. **After c7c804486, Cyclone compares key members in exactly two places:**
   - (a) In the topic key, where the faithful-key path (`XT_ASSIGN_KEY`, `xt_key_faithful_struct` `:4469`, `xt_key_faithful_union` `:4527`) replaces KeyHolder and never calls it.
   - (b) In key members of structs that are not the topic type: the non-topic branch at `:4764-4775`, which is the only use of `XT_ASSIGN_KEY_HOLDER` (`:4770-4771`).
   - `xt_struct_has_key_in_chain` (`:3533`) has a single caller, `xt_type_keyholder` (`:3561`).
3. **KEY-7, which you accepted, removes (b),** because keys outside the topic key identify nothing. After that, `xt_type_keyholder` has no caller, and fixing base expansion in a function nobody calls changes nothing.
4. **Keeping KeyHolder alive in order to fix it** would mean keeping key rules outside the topic key, which undoes KEY-7. It would also start rejecting the khbase pair, where no instance is at risk.
5. **Your principle already holds where keys identify instances:**
   - `xt_key_faithful_struct` expands both sides first (`:4473`, `xt_expand_basetype`, which copies base members with their flags).
   - It decides "has key" over the expanded member list (`xt_struct_has_key (te1)`, `:4475`).
   - For a keyless chain, `xt_struct_member_in_key (m, false)` puts every member into the key, inherited ones included (`:4462-4466`, `:4479-4500`).
   - The topic struct itself expands its bases before its key checks (`:4616-4621`).
   - **Probe evidence:** khbase.xml with `-E RK=SR WK=SW`, `H::EW/H::ER` as topic types (`ER {@key SR k}`, `SR : SBR {p}` against `SW : SBW {p; extra}`). Rejected on both builds with "key annotation differs … reader member <missing>, writer member id=3", i.e. the inherited `extra`. The flattened form (`RK=FR WK=FW`) is rejected the same way.
   - **Existing tests:** `key_mapping_base_member` (`src/tools/xmltype/tests/key_mapping/CMakeLists.txt:61-62`) covers a keyless base inside the topic key. kebase `DerW/DerR` covers inherited keys of the topic struct itself.
   - **Outside the topic key,** khbase `H::TW/H::TR` is matched and delivered in both forms. Before, the flattened form was rejected and the derived form accepted, which was inconsistent.

**Change:** delete `xt_type_keyholder` (`:3552-3619`) and `xt_struct_has_key_in_chain` (`:3530-3545`). Add a regression test (K.6 test 3) that pins "a keyless base chain inside the topic key is part of the key". Its shapes are chosen so that only the base-expanding key path can produce the rejection.

#### K.3 Shared infrastructure

- **No new infrastructure.** WP-K removes infrastructure:
  - `XT_ASSIGN_KEY_ERASED` and `XT_ASSIGN_KEY_HOLDER`;
  - the three projection functions;
  - the view parameter of `xt_union_key_arm(s)_assignable`.

  R-1 reuses `union_value_adr` and adds no state field.
- **Contract for other packages.**
  - After WP-K, `xt_is_assignable_from_impl_body` and the ORDINARY view never look at IS_KEY, except through `topic_key` in `xt_is_assignable_from_struct`.
  - All key-dependent logic lives in `xt_key_faithful_*` and the `topic_key` block.
  - Packages that touch struct or union rules (WP-U, WP-P, WP-EQ, WP-V) must not add IS_KEY tests to ordinary code. A rule that needs key semantics belongs in the key path.
  - On the runtime side, `outside_key` must stay true for every position the type level treats as outside the topic key: non-key aggregate members, arms of key-discriminator unions, and cases of a union topic.
- **WP-U:**
  - WP-K deletes `:4219-4227` from `xt_is_assignable_from_union`; WP-U must not reintroduce it.
  - After WP-K, `xt_union_key_arms_assignable` serves only the key path. It uses `xt_union_selected_member`, `xt_union_disc_value_valid`, `xt_union_explicit_member_for_label`, `xt_union_label_range` and `xt_union_labels_cover_domain`, and counts `nlabels` on the assumption that there are no duplicates.
  - If UNION-1 (label sorting, or rejecting unsorted labels) or UNION-6 (ignoring explicit labels on the default member) changes those helpers, the topic-key union check must keep its semantics: every writer value is valid at the reader, and each reachable arm pair passes ORDINARY and KEY.
  - Try-construct on the discriminator (UNION-3, UNION-4) does not affect keys, because the key path already forbids substitution.
  - Empty unions (UNION-8) stay unreachable while VAL-12 (`:1211`) rejects them.
  - WP-U adopts the 1.4 Beta 1 union rules. Their discriminator-key bullet is the 1.3 one, unchanged (1.4 Table 19, p.110), so WP-K limits it to the topic pair in the same way.
  - The 1.4 name, ID and label rules are ordinary rules. They also apply to a union in the topic key, because each pair there passes ORDINARY before KEY; the key path needs no copy of them. In the WP-K probes, matching cases have the same name and ID on both sides, so by reading their results do not change.
- **WP-C (cdrstream try_construct):**
  - CON-2 changes `normalize_uni` and the `normalize_state` handling, the same code R-1 relies on.
  - Land R-1 first.
  - CON-2's nested DISCARD/USE_DEFAULT mapping must respect `outside_key` for union-topic cases: a key member of a case struct is not a topic key.
- **WP-EQ:** its relaxed strong assignability compares erased identifiers, and K-D2(b) is one more erasure there: IS_KEY and IS_MUST_UNDERSTAND, in every position, in relaxed mode only. The strict relation has to stay what ≤11.1 uses, and DISALLOW_TYPE_COERCION stays exact. The KEY view and the equivalence shortcut in front of it must keep using the published identifiers. K-D2(b) has to be in the update, because the meaning of WP-EQ's SPDP flag is fixed once the update is released (integration C4).
- **WP-P:**
  - PTW-4, and the comment that records PTW-1, edit the same T1/T2 loops (`:4788-4851`).
  - After WP-K the T2 condition is `MU-required || m2_k(topic-only) || final`, where K-D4 redefines MU-required. Rebase onto WP-K.
- **WP-V:** any struct in a base chain may declare key members (WP-V D6), so WP-K must not assume that all explicit keys sit in the root. The key path already expands the whole chain before it looks for keys, so it needs no change. VAL-12 must stay, so that KEY-11 does not depend on UNION-8.
- **REP-6:** stays as it is. Where a member acts as a key, must_understand is redundant; elsewhere, a must_understand that is there only because of `@key` would reject pairs for no reason. Setting it on every `@key` member would undo K-D3 between Cyclone nodes (K.8).
- **`ddsi_endpoint_match.c:176` (TCE-3/TCE-6):** the keyed/keyless entity-kind pre-check decides every union-topic pair where one discriminator is a key and the other is not. If TCE-3 moves that pre-check, re-check the union-topic expectations.

#### K.4 Wire and compatibility analysis

The changed match decisions are part of the update and go in the release notes. They are not gated on the peer's version: WP-EQ's flag covers only strong assignability.

- **Emitted bytes:** none change. No TypeObject, TypeIdentifier, hash, TypeInformation or PID changes, and the serializer is untouched. R-1 and K-D4 change only what the receiving side's normalizer accepts.
- **Unaffected tools:** idlc, typebuilder, dyntypelib and the Python binding. `cdds-py` `_xt_builder.py` has no assignability logic. `_machinery.py` sets MU and the EMHEADER M flag only for an explicit `@must_understand`, as C does. No migration is needed for type data. The C++ binding is affected: its readers check completeness themselves (C22).
- **Matching:** commits 1 and 2 only widen. (Commit 4 also refuses one kind of pair that was accepted: an appendable writer type with an `@optional @must_understand` member that the reader lacks, MU-1.) Every pair accepted before commits 1 and 2 is still accepted:
  - every removed rule either fires only outside the topic pair, or (for the discriminator flags) duplicates a topic-level KEY-view check;
  - the T2-loop reason-code change affects only the diagnostic;
  - the only new rejection path is the top-level KEY view running when only the reader's discriminator is a key. `:4219-4227` already rejected that pair, and between Cyclone nodes the entity-kind check rejects it even earlier.
- **Delivery:** R-1 also only widens, and only for union topics. Samples that used to fail normalization after a successful match are now delivered. That matters already for the opt.xml corner case at edc118d97.
- **Mixed with Cyclone ≤11.1:**
  - Each node evaluates "reader assignable from writer" locally (`ddsi_is_assignable_from`, `ddsi_typelib.c:3687-3696`).
  - For the newly accepted pairs (nested key evolution outside the topic key, the same key written explicitly on one side and implicitly on the other inside it, inherited nested keys, key-discriminator unions, discriminator key-flag changes in nested positions), the new node accepts and the old node still rejects (policy 24). The match is one-sided and no data flows: an old reader does not match, and an old writer does not send to a reader it rejected. A reliable new writer then keeps history for an old reader that never acknowledges. Handling that is postponed (X1).
  - K-D4 adds one kind of one-sided pair in each direction: the new node accepts a reader-only must_understand member and ≤11.1 refuses it; the new node refuses an MU-1 pair and ≤11.1 accepts it.
  - A nested struct D with its own key against its base B is one more of the newly accepted pairs (WP-V D6).
  - An old reader that matches a union-topic pair of the opt.xml kind still drops samples. That is pre-existing, and the fix is to upgrade the reader.
  - **Migration:** none beyond upgrading. Release note: "accepts more evolutions of keyed types used outside the topic key; accepts a keyless struct against one with `@key` on all members as part of the key; samples of a union topic whose case types contain key members are no longer dropped". K-D4 needs its own line: "a must-understand member of the writer must exist in the reader, also if it is optional, except that a mutable type with an optional one still matches and only samples that contain it are dropped; a must-understand member of the reader need not exist in the writer".
- **Cyclone 0.10.x** (run with a real 0.10.5 node over loopback):
  - Its TypeObjects set IS_MUST_UNDERSTAND on every `@key` member (`descriptor_type_meta.c:417-419` at 0.10.5). Its writer sets the flag on the wire for every member with FLAG_KEY (`ddsi_cdrstream_write.part.c:530`), and its idlc gives that flag also to the members of a keyless struct used as a key.
  - **Identical IDL does not match if a final struct with a `@key` member is nested in a strong position.** Example: `@final struct N {@key long a; long b;}` in `@final struct T {@key N n; long v;}`. Both sides report policy 24, in both directions. The must_understand flag alone makes the minimal identifiers differ. Final is idlc's default, so this is ordinary IDL. It is so with every 11.x release that omits the flag (441678ad7, first in 11.0.0), and the update does not change it: 0.10.x counts as strict and rejects the pair itself as well.
  - Workaround: write `@key @must_understand` on the new side. The identifiers are then equal, and it matches and delivers. Cyclone then also sets the flag on the wire for mutable types, which RTI may refuse.
  - A `@key` member that exists on one side only, outside the topic key, stays rejected if the 0.10.x type has it, because it carries must_understand there (since K-D4, a reader-only one only by the 0.10.x side). Types that have the same members and are not final in a strong position are accepted with different key sets.
  - **A keyless struct used both as a key and as ordinary data.** 0.10.5 sets the flag on the wire in both places but has none in its TypeObject. If the ordinary use on the reader side lacks one of its members, the pair matches and the reader drops every sample (0.10.5 readers do the same). No `@key` is involved outside the key, so WP-K does not change it.
- **Foreign peers:**
  - A peer that follows the letter of 1.3 or 1.4 Beta 1 and sets must_understand on every `@key` member in its TypeObject: outside the topic key, a writer-only member of such a peer stays rejected (K.2, edge cases). A reader-only one is accepted by Cyclone (K-D4), and refused by the peer if it follows the 1.3 bullet. With K-D2(b), final nested types match on Cyclone's side.
  - A peer that sets the flag for `@key` on the wire but not in its TypeObject matches, and the reader then drops every sample with a member it does not know (`dds_cdrstream.c:6427`, `:6565`). K-D3 makes this possible in all positions instead of only in mutable members. No Cyclone release does this for `@key` members; master builds between 441678ad7 (2025-09-05) and a1a9cb530 (2026-02-18) did under XCDR2. Other vendors were not checked.

#### K.5 Decision points

**K-D1. Where the "both discriminators are keys or neither" rule lives for a union topic.**
- (a) Delete it from the ordinary union rules, and run the top-level KEY view when either discriminator is a key (`:5191`). All key logic is then in the key path. For a union topic with a reader key and a writer non-key discriminator, the reason is KEY_DIFFERS at the discriminator, reported after the ordinary union rules pass.
- (b) Keep `:4219-4227`, guarded by `t1 == context->rd_topic && t2 == context->wr_topic`. The diagnostic order stays as today, but a key rule remains in ordinary code.
- Between Cyclone nodes neither option is observable: the entity-kind check (`ddsi_endpoint_match.c:176`) rejects such pairs first. The choice matters only for direct calls to `ddsi_xt_is_assignable_from`, and for the code's structure.
- **Recommendation: (a).** It is what the prototype implements, and unit test 4 guards it.

**K-D2. Final (non-delimited) nested types whose minimal TypeObjects differ only in IS_KEY or IS_MUST_UNDERSTAND.**
- Strong assignability (`xt_is_strongly_assignable_from`, `:3804-3818`) accepts a non-delimited writer type only if it is minimally equivalent, and the minimal member flags include both.
- So these pairs of final structs are rejected in a strong position, before and after WP-K ("minimal identifiers differ and writer type is not delimited"), although both sides have the same members:
  - outside the topic key: `{@key a; b}` against `{a; b}`;
  - inside and outside it: `{@key a}` against `{@key @must_understand a}`, which by the spec are the same type, since a key member always has must_understand;
  - as a key member: `{a}` against `{@key a}`, whose keys are equal.
- As a union case or a mutable member they are accepted.
- Options:
  - (a) Leave it. It only refuses pairs that could match. For a difference in IS_KEY alone, the letter of 1.3 refuses them too.
  - (b) Ignore both flags, on struct members and discriminators, in relaxed strong assignability: `DDSI_XT_ERASE_KEY_MU_FLAGS` in WP-EQ's erased identifiers, in every position.
- Why (b) is safe: if two types are equal apart from these flags, every member exists on both sides at every depth. Then must_understand constrains nothing, and the key is judged by the topic pair and the KEY view, which do not use the erased identifiers (C4).
- Ignoring only IS_KEY is not enough: against a peer that sets must_understand on its keys, every final keyed struct in a strong position would still be refused.
- Checked by running 2304 reader/writer pairs, inside and outside the topic key, against the rules in K.1. WP-K alone rejects 168 that should match, all with a final inner type. Ignoring only IS_KEY leaves 120, ignoring only must_understand leaves 96, ignoring both leaves none. No variant accepted a pair that should be rejected. Samples and disposes reached the right instances in the pairs sent.
- Towards ≤11.1, in strict mode and under DISALLOW today's outcome stays. Towards another vendor only Cyclone's side becomes more tolerant.
- **Recommendation: (b)**, as WP-EQ 5a. This document used to recommend (a); that looked only at IS_KEY outside the topic key. It has to be in the update, because the SPDP flag promises a fixed relation from that release on. Nothing in WP-K depends on it.

**K-D3. A `@key` member outside the topic key that exists on one side only, in positions other than a mutable member. Decided: (a), accept it in every position.**
- edc118d97 accepts it only in the mutable-member position (90d0e69d5; the `nested_key` tests, `declared_key_in_ordinary_member*`), and rejects it elsewhere through the key-presence rule.
- The reason for (a) is the role. Outside the topic key the member does not act as a key, so `@key` does not imply that it must be understood, and only must_understand counts (K.1). I take this from your remark of 2026-12-11; tell me if I read it wrongly. An earlier version of this text gave REP-6 as the reason. REP-6 only means that Cyclone's own TypeObjects do not contain a must_understand that nobody wrote.
- (a) is what the prototype does: `m1_k`/`m2_k` become topic-only, so nothing outside the topic key reads IS_KEY. It matches the runtime's `outside_key` handling.
- The checked KEY-13+KEY-7 answer expected writer-only nested key members to stay rejected through the must-understand rule. That applied a rule for members that act as a key to members that do not.
- Rejected: (b), keep rejecting it outside the mutable-member position. Key handling would keep depending on the position, and a key-erasing view would have to stay for that one position.
- Risk under (a): a peer that sets the flag on the wire but not in its TypeObject (K.4).
- Needed with (a): a change in cyclonedds-cxx, whose readers still go by the annotation (C22).

**K-D4. Whose must_understand members must exist on the other side? Decided: (b), follow 1.4 Beta 1.**

Must-understand is about a reader that meets a member it does not know: it may not ignore it (1.3 p.60). That concerns the writer's members. The matching rule of 1.3 (Table 19, p.84) is different in two ways:
- It also requires the *reader's* must_understand members in the writer's type. Nothing arrives for such a member, so there is nothing to misunderstand. 1.4 Beta 1 (p.113) drops this half.
- It exempts *optional* members. For a mutable type that is fine, because the flag is on the wire. For an appendable type the reader cannot see that the member was sent, and it is lost silently (MU-1). That contradicts the other column of the same table, which says that such an object cannot be constructed. 1.4 Beta 1 requires optional ones too, unless the types are mutable.

The reader's half does not matter for keys: the key-presence rule requires a member that acts as a key on both sides, whatever happens to this rule.

What MU-1 becomes: a writer type has `@optional @must_understand b` and the reader type lacks b.
- **Final:** non-assignable, as today, because final types need the same members anyway.
- **Appendable:** non-assignable. This is the change.
- **Mutable:** still assignable, as in both spec versions. The flag travels with the member, so the reader drops exactly the samples that contain b and receives the others (checked by running, XCDR1 and XCDR2). What counts is the extensibility of the struct that declares b, at whatever depth.
  Discovery needs this rule, as you pointed out (2026-12-11). XTypes 1.3 defines the discovery data as mutable types (Annex D) and equates the must_understand attribute with the 0x4000 bit of the parameter id (7.4.1.2.1), so discovery between different versions of DDSI is a case of mutable types evolving. The domain tag (0x4014) is the case of MU-1: it has the bit, older versions do not know it, and Cyclone sends it only if it is not the default, so it behaves as `@optional @must_understand` (our reading: Annex D does not list it, and the text of DDSI 2.5 was not checked). If such a member made mutable types non-assignable, a participant type with the domain tag would not be assignable to an older one, and discovery would break the type system's own rules. Cyclone does not run the check on discovery types, so nothing would fail in practice, but the rule would be inconsistent with the specs. You consider dropping some samples the wrong model, but it stays.

Options:
- (a) Keep the rule of 1.3. MU-1 stays. Rejected.
- (b) Follow 1.4 Beta 1 in both respects. **Decided.**
  - Matcher: drop the T1 rule (`:4783`); in the T2 loop, must_understand counts for optional members too unless the types are mutable.
  - Runtime: `mutable_member_is_required` and the scan in `appendable_required_tail` must stop requiring a member because of FLAG_MU. `appendable_required_tail` must also start `required_end` at `op` instead of at the end of the DLC required prefix (`:6186`), because idlc and the typebuilder count must_understand members in that prefix. The scan finds the first member and the key members by itself, and generated code need not be regenerated. Without these changes the pair matches and the reader drops every sample.
  - C++: the same for the completeness check of C++ readers (C22).
  - Tests that change: `nested_key_*_omitted_to_explicit` becomes positive, and so does one direction of two rows of `declared_key_matching_controls`; `wrong_policy` and `unexpected_rejection` need another pair. You pinned these outcomes in 90d0e69d5 and its companion tests, with 1.3 as the stated reason. Further, the rows with a missing must_understand member in four `ddsc_cdrstream` tests: `check_mutable_required_members_normalize`, `check_xcdr1_appendable_normalize`, `check_xcdr2_appendable_normalize`, `check_appendable_prevent_type_widening_normalize`. The xmltype README (`:55-61`) and the comments in `nested_key/CMakeLists.txt` also state the two-sided rule.
  - Tried in scratch: with these C changes, the ddsc type and cdrstream tests, xmltype and idlc tests fail only in those places (psmx and the rest of the suite were not run). A new unit test must use an appendable *topic* type with a reader-only must_understand tail; that is the case the DLC prefix breaks.
  - A reader marked `@must_understand` no longer refuses writers that lack the member; it gets the default.
- (c) Only close MU-1: the T2 half of (b), without the runtime change. Not needed.

Both halves change match decisions, so they belong in the update.

There are no other real choices:
- Dropping the non-topic key bounds (the non-topic half of KEY-1) and KeyHolder is what you approved under KEY-7.
- Leaving REP-6 alone is your decision.
- R-1 is required for any of this to be safe.

#### K.6 Tests

**C unit tests in `src/core/ddsc/tests/typewrap.c`.** They build synthetic `ddsi_type` graphs with the existing helpers `init_assignability_struct` / `init_assignability_sequence`. TCE is ALLOW_TYPE_COERCION with string and sequence bounds ignored. Each test also runs with minimal ids via `refresh_minimal_struct_id`, as the existing tests do. Tests that check `reason.path` pass `DDSI_NONASSIGN_REASON_DETAIL_PATH` (only then is the path collected, `ddsi_typewrap.c:5181`).

1. **`CU_Test(ddsc_typewrap, key_set_outside_topic_key)`** (KEY-5/KEY-7).
   - Types: mutable `ER {@key a:int32; b:int32}` against `EW {@key a; @key b}`, and keys {a} against {b}.
   - Positions: `sequence<E>` member of a mutable topic struct; member of mutable, appendable and final topic structs.
   - Expected: assignable in both directions.
   - Control: ER/EW as the topic gives `!assignable`, `reason.code == DDSI_NONASSIGN_KEY_DIFFERS`, and `reason.path` names member id 2, also with `@must_understand` on b.
2. **`CU_Test(ddsc_typewrap, inherited_key_outside_topic_key)`** (KEY-12).
   - Types: kebase shapes `DerR : BaseR {@key a; b}` and `DerW : BaseW {@key a; @key b}`, each adding c.
   - As a non-key member of a mutable topic struct and as a sequence element: assignable.
   - DerR/DerW as the topic: KEY_DIFFERS.
3. **`CU_Test(ddsc_typewrap, keyless_base_chain_in_topic_key)`** (KEY-13 guard).
   - Types: `SR : SBR {p}` plus q, against `SW : SBW {p; extra}` plus q. All four are **mutable**, so the ORDINARY member check accepts `extra`, and only the base-expanding KEY path (`xt_key_faithful_struct`, `:4473`) can reject.
   - `ER {@key SR k; v}`, `EW {@key SW k; v}`, mutable.
   - ER/EW as the topic, with DETAIL_PATH: `!assignable`, KEY_DIFFERS, and the path contains member `k` and writer id 3. If base expansion is ever lost, this test fails.
   - `sequence<ER>` against `sequence<EW>` in a topic struct: assignable.
   - The same without bases and without any flag on the inner struct: mutable `{a; b}` against `{a; b; extra}` as `@key` member gives KEY_DIFFERS in both directions, and is assignable as a sequence element.
   - Mutable `{@key a; @key b}` against `{a; b}` as `@key` member, under mutable, appendable and final topics: assignable in both directions, because both keys are a and b.
4. **`CU_Test(ddsc_typewrap, discriminator_key_flag_outside_topic_key)`** (KEY-11, K-D1).
   - Type: union `U switch(int32 [key=x]) {case 1: int32 a;}`, built inline as in `strong_assignability_minimal_equivalence` (`typewrap.c:552`).
   - `sequence<U>` with differing discriminator key flags: assignable in both directions.
   - U as the topic with differing flags: `!assignable` and KEY_DIFFERS in both directions. The reader-key direction exercises the `:5191` "either" change.
   - This is the only guard for K-D1; integration tests cannot reach it (K.2, KEY-11).
5. **Stale comments.** `typewrap.c:634-636` ("KeyHolder drops every union case"): the topic-key path compares only the discriminator. `:719-720` ("passes KeyErased"): becomes "passes the ordinary rules".

**Runtime tests for R-1, in `src/core/ddsc/tests/xtypes_assignability.c`.** They reuse `nested_key_delivery` (`:645`), with new types in `XSpaceNestedKey.idl`:
- Module `MutableUnionTopic`: `@mutable union Full switch(long) { case 1: E e; }` with `@mutable struct E {@key long a; @key long b;}`, and `ShortCase` whose E has only a. Module `AppendableUnionTopic`: the same with `@appendable`.
- 6. **`CU_Test(ddsc_xtypes_assignability, key_in_union_topic_case)`.** Under XCDR1 (mutable only) and XCDR2, in both directions, and with `rebuild` false and true (from TypeObject):
  - reader Full, writer ShortCase: b == 0;
  - reader ShortCase, writer Full: b dropped.
  - Fails without R-1 ("deserialization … failed in type conversion").
- 7. **`CU_Test(ddsc_cdrstream, key_union_member_arms_stay_in_key)`** (R-1 control).
  - Types: a struct topic `S {@key U u}` with `U switch(long)` (non-key discriminator), and case `E {@key a; @key b}`.
  - Serialize a writer sample in which the case lacks b (write with the ShortCase descriptor, normalize with the Full descriptor of S).
  - Expect `dds_stream_normalize` to fail. The arms of a key-member union stay in the key; R-1 must not leak into the key path.
- 8. **The opt.xml corner case as a unit test**, with reader `E {@key a; @key b; c}` and writer `E {@key a; @optional b; @key c}` in a union topic: assignable, and delivered with b default. Run under XCDR1 and XCDR2.

**xmltype integration tests in `src/tools/xmltype/tests/key_mapping/`.** A new type file `outside-key.xml` (module `OutsideKey`) holds the probe shapes:
- the wpk.xml shapes: EA, EAB, EB, EN, EAO, and EAOB with a `mustUnderstand` variable; QR/QW; UR/UW and CR/CW; DR/DW with an OX variable;
- the kebase, khbase, uk (KU2, KU3, KU3C, KS*, TS*) and dk shapes;
- data files as in the probe directory and `review/`.

Cases are added to `key_mapping/CMakeLists.txt` with `xmltype_case`. All `-e` cases run under XCDR1 and XCDR2 unless noted.
- `key_mapping_outside_key_key_set_{sequence,union_case,union_topic,mutable_member}` and `…_{appendable,final}_member` (XCDR 2 only): `-e`, delivered unchanged; writer EAB / reader EA, both directions. `union_topic` uses UW/UR as the topic pair.
- `key_mapping_outside_key_reader_only_key`: writer EAO / reader EAB in the sequence, union case, **union topic** and direct positions; expected b = 0.
  - The comment says that b does not act as a key here, so only must_understand would make it required, as in `nested_key`.
  - The union-topic variant also runs with E appendable (XCDR 2).
- `key_mapping_outside_key_writer_only_key`: writer EAB / reader EAO, same positions; b is dropped.
- `key_mapping_keyless_struct_both_positions`: one mutable keyless struct used as a `@key` member and as an ordinary member; only the ordinary use differs between reader and writer. Delivered, and a dispose reaches the right instance.
- `key_mapping_outside_key_must_understand` (negative): writer EAOB with MU=true / reader EAO (writer-only), in the sequence and union-topic positions, `-q type-consistency`.
- `key_mapping_key_set_topic` and `…_reverse` (negative): EAB/EA as topic types, `-q type-consistency`.
- `key_mapping_outside_key_inherited` (KEY-12): `-e`. `key_mapping_inherited_key_topic` (negative): DerW/DerR as the topic.
- `key_mapping_outside_key_keyless_base` (KEY-13): khbase TW/TR, derived and flattened forms, `-e`. `key_mapping_keyless_base_topic` (negative): EW/ER as the topic.
- `key_mapping_outside_key_key_discriminator_{final,appendable,mutable}` (KEY-11): TS2→TS3 `-e` (appendable XCDR 2 only), and TS3C→TS3.
- `key_mapping_outside_key_discriminator_flag`: dk SW/SR with RK≠WK, `-e`.
- `key_mapping_outside_key_string_bound`: appendable outer struct with a nested `@key string<5>` against `string<10>`. With TCE 11001, `-e` with a 3-character value. `…_enforced` with TCE 10001: `-q type-consistency` (negative, ordinary bound rule).
- `key_mapping_outside_key_final_element` (K-D2): final EA/EAB as a sequence element, and final `{@key a}` against `{@key @must_understand a}`. `-q type-consistency` until WP-EQ 5a; after it `-e`, and still `-q type-consistency` with `Compatibility/StrictAssignability`.
- `key_mapping_final_key_member_set` (negative, also after WP-EQ 5a): final `{@key a; b}` against `{a; b}` as `@key` member, a recursive final pair with different key sets, and a final union with and without a `@key` discriminator. These protect the KEY view against the erased identifiers.

**Existing tests and docs to update** (wording only; all these tests pass unchanged on the prototype):
- `key_mapping/CMakeLists.txt:76-79` ("Structs with keys outside the topic key follow XTypes as written") and `:90-92` ("not part of its KeyHolder").
- Add a comment there that the union-topic discriminator-flag control is decided by the keyed/keyless entity-kind check, not by assignability.
- `src/tools/xmltype/tests/README.md:160-164`: the discriminator key annotation is now ignored in every ordinary position, not just a mutable struct field.
- `README.md:216-221`: outside the topic key no key rule applies, and only an explicit must-understand makes a member required (after WP-K 4: one of the writer).
- `nested_key/CMakeLists.txt`: no change from WP-K 1 and 2. Its "bare key can be absent" and "explicit must-understand" cases are the mutable-member instance of what WP-K generalizes. WP-K 4 changes the reader-only must-understand case.
- `xtypes_assignability.c:688-689`: correct the table number, the rule is in Table 19. The rest still holds: an explicit must_understand survives KeyErased. WP-K 4 rewrites its last sentence, because the member is then no longer required on both sides.

**Full verification for the real change:** the AGENTS.md full suite with LSAN and fakeudp, including `ddsc_cdrstream*`, `ddsc_xtypes_assignability*`, `xmltype_*`, the psmx tests, cunit_ddsi and the idl tests.

#### K.7 Commit plan

Commit 0 changes neither matching nor the wire, so it may land on master at any time; it goes first. Commits 1, 2 and 4 change match decisions and are part of the update.

0. **"Treat union topic cases as outside the key in normalization"** (R-1).
   - Content: the `outside_key` initializer in `dds_stream_normalize_with_flags`, unit tests 6-8, and the opt.xml-shaped xmltype case.
   - Commit body: the topic key of a union is at most its discriminator; today a key member of a case struct is required as if it were a topic key, so assignable pairs lose every sample; key-member unions keep their arms in the key.
   - Dependencies: none. Coordinate with WP-C (CON-2 touches `normalize_uni`); land this first.
1. **"Drop the key-count check from struct assignability"** (KEY-5).
   - Remove `:4632-4660` except the definition loops; correct the comment. The T2 loop reports KEY_DIFFERS for unmatched topic key members.
   - Add test 1, sequence position with a mutable element only. At this point the presence rule still applies outside the topic key, so use key sets whose members exist on both sides.
   - Body: the count test was not equivalent to the presence bullet, and it rejected evolving key sets of nested structs that carry no data hazard.
   - Depends on commit 0: without it, the `{@key a; @key b}` against `{@key a; @optional b}` pair in a union-topic case would match and lose samples.
2. **"Compare types outside the topic key without key rules"** (KEY-7, KEY-11, KEY-12, KEY-13).
   - Everything else in K.2: the view enum, view dispatch, deleted projections, ordinary member check, topic-only `m1_k`/`m2_k`, the deleted non-topic branch, the deleted union discriminator rule, the `:5191` "either" condition, `xt_union_key_arm(s)_assignable` without view, and comments.
   - Tests 2-5 and the xmltype cases; README and CMake comment updates.
   - Body:
     - why KeyErased is applied everywhere outside the topic key;
     - that a `@key` member outside the topic key may be missing on one side, because it does not act as a key there and only must_understand counts, as `nested_key` already pins for mutable members (K-D3);
     - that KeyHolder had no remaining caller, which is why KEY-13 is a deletion;
     - that the topic-key path expands base chains;
     - that normalization treats these fields as ordinary data (commit 0).
   - Dependencies: commit 0, and the cxx completeness change (C22), without which a C++ reader drops every sample of some newly accepted pairs. It conflicts textually with WP-P (the struct T1/T2 loops) and WP-U (`xt_is_assignable_from_union` around `:4219-4234`). Land WP-K first: it deletes code and rebases cleanly. UNION-8 (WP-U) is independent. The K-D2(b) commit is WP-EQ 5a.
3. Optional: **"Document key handling outside the topic key"**, if you want the README and test comment edits separate from commit 2.
4. **"Require the reader to know the writer's must-understand members"** (MU-1, K-D4).
   - Content as in K-D4(b): matcher, the two functions in the normalizer, and the existing tests and texts listed there.
   - New tests for `@optional @must_understand b` in the writer only: appendable does not match; mutable matches, delivers samples without b and drops those with b; the same for a nested struct and a union case. For a reader-only `@must_understand` member, appendable (also as the topic type itself) and mutable: matches, and b has its default.
   - Changes match decisions. Depends on 2 (same loops), WP-P 1 and the cxx completeness change (C22).

#### K.8 Risks and open points

- **Diagnostic order.** Some failing pairs now report a different first reason:
  - a union topic where only the reader's discriminator is a key: the ordinary union rules run before KEY_DIFFERS (unobservable between Cyclone nodes, K-D1);
  - topic structs: no more count-based KEY_DIFFERS without a path.
  - Every test that asserts a reason code passed; `reason.path` strings could differ in cases no test covers.
- **REP-6 (K-D3).** K-D3 follows from the role of the member, not from REP-6. But if Cyclone ever set must_understand on every `@key` member in its TypeObjects, as 1.4 Beta 1 (7.3.3.4, p.165-166) asks, it could no longer be told from an explicit one. One-sided `@key` members outside the topic key would then be rejected again, also in the existing `nested_key` tests. Setting it only where a member acts as a key is not possible: a TypeObject does not depend on where the type is used, and one struct can be a topic type, a key member and an ordinary member at once. (On the wire the writer does know the role, but the flag helps there only for mutable types matched without type information, and RTI refuses it on keys.)
- **Peers with the flag on the wire but not in the TypeObject** (K.4): matched, then samples dropped. Known for Cyclone 0.10.x with keyless key structs, where WP-K changes nothing, and for master builds of late 2025 with `@key` members.
- **R-1 detection** relies on no generator emitting a top-level struct whose ops begin with `ADR UNI`. That holds for idlc and the typebuilder at edc118d97. A debug-build assertion could guard it: if `union_value_adr (desc->ops.ops)` holds, then `desc->keys.nkeys <= 1`.
- **1.4 Beta 1.** Cyclone follows its rewrite of the must-understand bullet (p.113), K-D4.
- **K-D2.** In strict mode, towards ≤11.1 and under DISALLOW, final nested types that differ only in key or must-understand flags still do not match in a strong position.
- **One-sided matches with older Cyclone** for the newly accepted pairs (K.4). No data is misread, but a reliable new writer retains history for the old reader (X1, postponed). Mention it in the release notes.
- **OMG issues** (the spec text should also be fixed, per the daggers on KEY-7 and KEY-11):
  - KeyErased should apply wherever a type is compared outside the topic key (Table 19 general and appendable/final bullets; 7.2.4.3);
  - KeyHolder of a key-discriminator union should compare only the discriminators (shared with KEY-10);
  - a key member should have must_understand only where it acts as a key, or at least KeyErased should remove it together with the key designation;
  - a must_understand that follows from `@key` should not influence the minimal hash. 1.4 Beta 1 puts it into the TypeObject (7.3.3.4), so types that differ only in how they spell it get different identifiers;
  - 1.3's must-understand bullet is corrected in 1.4 Beta 1 (K-D4).
  - 1.4 Beta 1 7.2.3.2.5 says that a derived struct with its own keys is never assignable to or from its base. The structure table gives that result where keys are not erased. Outside the topic key they are erased, and it then refuses only writer D against reader B, and only because every key member has must_understand (see above). The text on inheritance (7.2.1.2) still promises substitution without an exception;
  - KeyHolder does not say that the members of base types count. Only the conditions of the structure table do.
- **Not verified:** the full repository suite. Only `ddsc_*` (without psmx) and `xmltype_*` ran on the prototype. Also not verified: whether the Python binding's own deserializer accepts an absent nested key member in a mutable case. That question already arises since 90d0e69d5 and is unchanged by WP-K.

#### Review notes

1. **Blocker: union-topic runtime gap. Accepted and fixed.**
   - Reproduced with the reviewer's files: on the WP-K prototype, reader EAB / writer EAO in a union topic matched and then failed normalization, under XCDR1 and XCDR2, for mutable and for appendable E. opt.xml fails the same way at edc118d97.
   - Added R-1 (commit 0) with the initializer change, and verified it: all union-topic probes and opt.xml deliver, and 1489/1489 `ddsc_*`/`xmltype_*` tests pass.
   - I put the fix in the initial normalization state rather than in `normalize_uni`. `normalize_uni` cannot tell a top-level union from a union reached through a key member, and the arms of the latter must stay in the key (unit test 7).
   - The "Runtime agreement" paragraph and K.4 are corrected.
2. **Major: one-sided nested key members. Partly accepted.**
   - Accepted: the outcome depends on REP-6 and not on KeyErased. (Superseded on 2026-12-11, see 9: the reason is the role of the member.)
   - Rejected: the reviewer's proposed decision (then labelled K-D3) recommending "key implies must-understand outside the topic key". Commit 90d0e69d5 (2026-12-09, on this branch) deliberately pins that a key in a type used by an ordinary member "can be omitted in either direction", and that only an explicit must-understand makes the omission incompatible. `nested_key/CMakeLists.txt` and `declared_key_in_ordinary_member*` encode this.
   - I prototyped the variant (`wpk-kd3a.diff`). It broke 11 existing tests: `xmltype_nested_key_{mutable,appendable}_{bare_to_omitted,omitted_to_bare}_xcdr{1,2}`, `xmltype_check_wrong_sample`, and `ddsc_xtypes_assignability_declared_key_in_ordinary_member[_from_typeobject]`. Log: `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/design/wpk/ctest-opta.full`. It would also narrow matching relative to 11.1.0 and edc118d97 in the mutable-member position.
   - The 441678ad7 remark the reviewer cites (2025) predates that decision and concerns key fields of the topic. Those are still required on both sides.
   - The foreign-peer M-flag risk is recorded in K.4 and K.8.
   - Revised after the completeness check: 90d0e69d5 settles only the mutable-member position. Whether to extend it to every position is your choice, not a consequence of KEY-7, and it departs from the checked result's expectation for writer-only key members. It became decision K-D3 (K.5), which reuses the label for this narrower question and is now decided.
3. **Minor: dk.xml evidence for union topics. Accepted.** Verified that `topickind_qos_match_p_lock` (`ddsi_endpoint_match.c:176`) decides those rows: there is no assignability trace line for `D::UW/D::UR` in `runall2.out`. K.2 and K-D1 now say that only unit test 4 guards K-D1, and that K-D1 is unobservable between Cyclone nodes.
4. **Minor: 0.10.x and foreign peers in K.4. Accepted.** Checked against 0.10.5: `descriptor_type_meta.c:417-419` and `ddsi_cdrstream_write.part.c:530`.
5. **Minor: test details. Accepted.**
   - Added union-topic cases: unit tests 6-8 and xmltype `…_union_topic` variants.
   - `DDSI_NONASSIGN_REASON_DETAIL_PATH` is now passed wherever a path is checked.
   - Test 3 now specifies mutable types, so that only the key path can produce the rejection.
6. **Minor: citations. Accepted.** `m1_k` `:4670`, `m2_k` `:4693`, `xt_struct_has_key_in_chain` `:3533`, VAL-12 `:1211`. Stale-comment lines in typewrap.c corrected to `:634-636` and `:719-720`.
7. **Minor: commit order. Accepted.** R-1 is commit 0, and commit 1 depends on it.
8. **Cross-package notes.** Folded into K.3: WP-C ordering, REP-6, WP-U, WP-P, WP-EQ, WP-V, the entity-kind pre-check, and the Python binding.
9. **Key and must-understand, 2026-12-11.** You pointed out that a member acting as a key must be understood, so that the two flags differ only where the annotation and the role differ. K.1 now starts from that. Consequences: K-D3 is decided and rests on the role; K-D2 now recommends ignoring both flags; K.4 states what 0.10.5 really does; the suggestion in K.8 to set must_understand only on keys of the topic type is gone, because a TypeObject cannot express it; the R-1 initializer has a discriminator test for WP-C 4a; MU-1 and K-D4 are new. Probes: `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/km/` (`typecheck-probe`, `adv-verify`, `verify`, `runtime`, `spec`). With both flags ignored, 571 ctests ran and passed, not the full suite; WP-C 4a's discriminator test, the changed R-1 initializer and the cxx change exist only on paper. A separate check of this revision tried K-D4(b) and found the DLC prefix, the completeness check of C++ readers and the affected cdrstream tests; these are included. You then decided K-D4: (b).

### WP-E: Enums and bitmasks

#### 1. Overview

This package covers five Cyclone defects in how enumerations and bitmasks are validated, built, written and constructed:

- **VAL-11:** accept bitmasks that have no bitflags.
- **VAL-17:** reject enumerations that have more than one IS_DEFAULT literal.
- **ENUM-2:** keep literals and bitflags in the canonical order required by XTypes 1.3 7.3.4.5. The dynamic type API sorts them at completion, and validation rejects unsorted received sequences.
- **ENUM-1:** check name-to-value consistency of common literals for every extensibility, with new reason codes.
- **CON-1:** make a reader keep the bits its bitmask names and drop the others, as Table 18 says, and make sure a Cyclone writer cannot put unnamed bits on the wire or into local readers in the first place. This has two parts:
  - **Writer side:** today the writer's unnamed-bit refusal is bypassed for memcpy-optimised types. Closing that bypass makes local same-type readers and remote or converted readers see the same thing.
  - **Reader side:** mask the unknown bits in non-key data, whatever the TryConstruct. Keys and discriminators stay strict.

TRIM does not apply to bitmasks. WP-C (UNION-4) removes BITMASK from the trimmable types: the local APIs refuse TRIM on a bitmask, while member flags in received TypeObjects stay lenient.

The order matters. ENUM-1's check and the existing merge walk in `xt_is_assignable_from_enum` assume value-sorted literals, so ENUM-2 lands first. ENUM-2a, ENUM-2b, VAL-17 and ENUM-1 land together, in that order (section 7). Everything in this package is part of the update.

No item changes wire bytes for idlc, Python or C++ types. Only ENUM-2 changes the TypeObjects, and so the TypeIdentifiers, of dynamic-API or XML types whose literals or flags were added out of order (see section 4).

#### 2. Items

##### VAL-11: Bitmasks with no bitflags

- **Root cause:** `xt_valid_bitmask_positions` (`src/core/ddsi/src/ddsi_typewrap.c:1452-1515`) returns BAD_PARAMETER when `cnt == 0` (`:1457-1462`). Without that early return, `for (n = 0; n < cnt - 1; n++)` (`:1493`) would wrap to UINT32_MAX and read past a 1-byte buffer, because `ddsrt_malloc_s(0)` allocates 1 byte (`src/ddsrt/src/heap/posix/heap.c:37`).
- **Spec basis (from the check):**
  - Figure 13 gives Bitflag multiplicity 0..@bit_bound.
  - Annex A bitmaskDecl has `flag minOccurs="0"`.
  - The XML prose requires "one or more" for struct members and union cases, but not for flags.
  - The at-least-one rule comes only from the IDL 4.2 grammar.
- **Change:**
  - In `xt_valid_bitmask_positions`, replace the `cnt == 0` failure with `return DDS_RETCODE_OK;`, placed before any allocation.
  - The bit_bound range check in `xt_validate_impl` (`:1922-1924`) stays.
  - Nothing else changes. These already handle zero flags:
    - typebuilder gives `bits = 0` (`ddsi_typebuilder.c:887-898`);
    - union label checks give allowed mask 0, so only label 0 is valid, and coverage of `1 << 0` values works (`ddsi_typewrap.c:~1114-1130`, `:1257ff`);
    - bitmask assignability compares only the bound (`:4876ff`);
    - `ddsrt_calloc_s(0, …)` allocates 1 element;
    - dyntypelib accepts a `<bitmask>` element with no children (`src/tools/dyntypelib/dyntypelib.c:807-828`);
    - the dynamic API imposes no minimum (`ddsi_dynamic_type.c:266-284`).
- **Before/after:** XML `<bitmask name="Reserved" bitBound="16"/>` inside a struct.
  - Before: `dds_dynamic_type_register` fails with "Bad Parameter" at `ddsi_dynamic_type.c:483`.
  - After: it registers. A sample with value 0 round-trips.
  - Writing a nonzero value:
    - Today, with an empty bitmask in a flat struct, that would succeed, because the type is memcpy-optimised and the writer check is skipped (see CON-1, writer side).
    - After the CON-1 writer fix, `dds_write` fails for any nonzero value, because `bits == 0` never covers the holder. The type therefore leaves the memcpy path, and `dds_stream_write_bitmask_valueBO` (`dds_cdrstream_write.part.h:48-80`) refuses the value.
  - A nonzero value received from a foreign same-type peer follows the CON-1 reader rule.
- **Edge cases:**
  - An empty bitmask with bit_bound 64.
  - An empty bitmask as a union discriminator: only label 0 is valid, so a default member is rejected by the existing coverage rule (VAL-3).
  - Empty enums stay invalid. That conforms to the spec.

##### VAL-17: Several IS_DEFAULT literals

- **Root cause:** `xt_valid_member_flags` checks each literal's flags on its own, in case `MEMBER_FLAG_ENUM_LITERAL` (`ddsi_typewrap.c:1616-1619`, called from `:1919-1921`). Nothing counts the D flags.
- **When several literals carry D, the two consumers pick different ones:**
  - `xt_enum_default_value` (`:3909-3917`) takes the first D literal.
  - typebuilder (`ddsi_typebuilder.c:868`, `if (n == 0 || D) default_value = value`) takes the **last** D literal.

  So with two D literals, the matcher and the deserializer use different defaults.
- **Change:** in `xt_valid_enum_values` (rewritten for ENUM-2 below), count `seq[n].flags & DDS_XTypes_IS_DEFAULT` in the existing per-literal loop.
  - If the count is greater than 1, return BAD_PARAMETER with `GVTRACE ("enum has %u default literals\n")`.
  - Zero D literals stays valid. The fallback is `seq[0]`, which is the lowest value once ENUM-2 holds (ENUM-6).
- **Before/after:** remote `enum {A=0 [D], B=1 [D]}`.
  - Before: the type validates; the matcher uses A and the deserializer uses B.
  - After: the type is INVALID and the endpoint stays unmatched.
  - No local type is affected: idlc, dyntypelib (`dyntypelib.c:770`) and the dynamic API (`ddsi_dynamic_type.c:1032`) already refuse a second default.

##### ENUM-2: Canonical order of literals and bitflags

- **Root cause:** 7.3.4.5 (1.3 p.126-127; 1.4 Beta 1 7.3.3.6) requires:
  - Complete/MinimalEnumeratedLiteralSeq in increasing numeric value;
  - Complete/MinimalBitflagSeq in increasing position.

  Cyclone breaks this in three places:
  - The dynamic API appends in call order: `ddsi_dynamic_type_add_enum_literal` (`ddsi_dynamic_type.c:990-1053`) and `ddsi_dynamic_type_add_bitmask_field` (`:1056-1100`). The XML path uses the same functions (`dyntypelib.c:774`, `:825`).
  - Nothing sorts at completion (`dynamic_type_complete_type_specific`, `:266-284`).
  - Validation sorts private copies to detect duplicates, but never checks the order of the sequence itself (`ddsi_typewrap.c:1378-1446`, `1452-1515`). The merge walk (`:4147-4169`) assumes that order.
- **Who already sorts:**
  - idlc (`descriptor_type_meta.c:1346-1359`, `:1382-1383`; bitflags `:1478-1483`, using signed comparison);
  - Python (`cdds-py cyclonedds/idl/_xt_builder.py:1350-1363`, `:1403-1415`; since 0.10.x, commit 5814300);
  - C++, which uses libidl.
- **Change part a: sort at completion.** In `dynamic_type_complete_type_specific`:
  ```c
  case DDS_XTypes_TK_ENUM:
    /* existing: reject empty, set IS_DEFAULT on seq[0] (first declared) if none */
    qsort (lits.seq, lits.length, sizeof (*lits.seq), dynamic_type_enum_literal_cmp);   /* signed int32 */
    break;
  case DDS_XTypes_TK_BITMASK:
    if (flags.length > 1)
      qsort (flags.seq, flags.length, sizeof (*flags.seq), dynamic_type_bitflag_cmp);   /* uint16 */
    break;
  ```
  - Values and positions are unique, because the add functions reject duplicates. So qsort's instability does not matter.
  - The sort runs after the implicit D is set. D travels with its literal, so the declared default is kept.
  - Completion runs before `ddsi_xt_validate` (`:483`) and before identifier computation. The TypeObjects regenerated from xt (`ddsi_typewrap.c:6324-6347`, `6487-6511`) are therefore canonical. A dynamic type identical to an idlc type gets the idlc TypeIdentifier, and `dynamic_type_finalize_locked` can unify the two.
  - Do not sort in the add functions. NEXT_AVAIL (max+1, `:1005-1018`) and AUTO position do not depend on order.
  - **Existing tests change.** The `get_ddsi_type` helper (`src/core/ddsc/tests/dynamic_type.c:118-123`) calls `dds_dynamic_type_register`, which completes the type, so `ddsc_dynamic_type/bitmask` and `enum_type` inspect the sorted type:
    - `bitmask` (`:379-397`) currently asserts positions [0,1,10,5]. It must assert [0,1,5,10].
    - `enum_type` (`:427-455`) currently asserts values [0,1,INT32_MIN,2] with D on seq[1]. It must assert [INT32_MIN,0,1,2], with D on seq[2] (the value-1 literal, `e_auto1`) and on no other literal.
    - Both are updated in the same commit and then double as sort-at-completion tests.
- **Change part b: validate order.**
  - Rewrite `xt_valid_enum_values`:
    - drop the `values` copy and its qsort;
    - in the loop, after the range check, add `if (n > 0 && seq[n].value <= seq[n-1].value) → BAD_PARAMETER`. The strict `<=` also covers duplicate values;
    - add the VAL-17 count;
    - keep the sorted name-hash copy for the duplicate-name check.
  - Make the same change in `xt_valid_bitmask_positions`, comparing `position`.
  - Both minimal and complete imports go through these checks, because `ddsi_xt_type_add_typeobj` keeps wire order (`:2146-2170`, `:2332-2357`).
  - Log the order violation with the type id/name and a reference to 7.3.4.5. The log level is decision D2.
- **Comparison:**
  - Keep the merge walk. Update the comment at `:4146` to say validation guarantees the order.
  - Update the comments in `xt_enum_default_value` and typebuilder `:862-876` to say the `seq[0]` fallback is "lowest value".
- **Before/after (`$XT13/enum/order.xml`):**
  - Final `Rev{B=1,A=0}` against `Fwd{A=0,B=1}`:
    - Before: rejected in both directions.
    - After: accepted in both directions. The default literals differ (B against A), but Table 18 does not compare defaults (ENUM-5).
  - Appendable `RevApp{Y=1,W=0}` against `FwdApp{X=0,Y=1}`:
    - Before: accepted.
    - After: rejected, because the name differs at value 0.
  - A received unsorted TypeObject: before, valid; after, INVALID.
- **Edge cases:**
  - Negative values: dynamic `{X=0, Y=-1}` sorts to `{Y=-1, X=0}`.
  - An explicit default on a later literal survives the sort.
  - A bitmask with flags at 63 and 0, added in that order.
  - `print_type` output from xmltype now lists enumerators in value order. This is cosmetic.

##### ENUM-1: Name-to-value consistency for non-final enums

- **Root cause:** `xt_is_assignable_from_enum` (`ddsi_typewrap.c:4135-4172`) compares name hashes only where values are equal. When values differ, an appendable enum advances the lower side (`:4163-4166`). A common name with different values is therefore never noticed.
  - Spec: the 1.3 Table 18 enum row (p.81) requires both "same name ⇒ same value" and "same value ⇒ same name". 1.4 Beta 1 keeps this (Table 18, p.109-110).
  - Mutable enums are already rejected (`:1544-1547`), so only appendable enums are affected. That includes peers' flags-0 enums under AllowInvalidExtensibility (`:3689-3692`).
- **Change:** no allocation and no full second pass.
  - With both sequences sorted and names unique within each type, a literal name shared at different values must show up as an **unmatched** T1 literal.
  - Proof: suppose T1 literal l1 matched some l2′ (same value and same name). Then a different l2 with the same name would duplicate a name within T2, which validation forbids.
  - So only the T1 literals the walk skips need a lookup:
  ```c
  static const struct xt_enum_literal *xt_enum_literal_by_namehash (const struct xt_type *t, const DDS_XTypes_NameHash *nh);

  else if (l1->value < l2->value) {
    if (xt_enum_literal_by_namehash (t2, &l1->detail.name_hash))
      return xt_non_assignable (context, DDSI_NONASSIGN_LITERAL_VALUE_DIFFERS, t1, t2, (uint32_t) l1->value);
    i1++;
  }
  ...
  /* after the existing final-extensibility NUMBER_OF_MEMBERS check: */
  for (; i1 < i1_max; i1++)
    if (xt_enum_literal_by_namehash (t2, &t1->_u.enum_type.literals.seq[i1].detail.name_hash))
      return xt_non_assignable (context, DDSI_NONASSIGN_LITERAL_VALUE_DIFFERS, ...);
  ```
  - The cost is O(unmatched₁ × |T2|). Final enums return at the first value mismatch, so they are unchanged.
- **New reason codes:**
  - Add `DDSI_NONASSIGN_LITERAL_VALUE_DIFFERS` and `DDSI_NONASSIGN_LITERAL_NAME_DIFFERS` to `enum ddsi_non_assignability_code` (`ddsi__typewrap.h:98-116`), before `DDSI_NONASSIGN_UNKNOWN`.
    - The enum is internal to ddsi.
    - Its uses outside ddsi are all in `src/core/ddsc/tests/typewrap.c` (`:616-625`, `:739`, `:782-784`, `:920`). None of them depends on the numeric values.
  - Use `LITERAL_NAME_DIFFERS` for the existing equal-value check at `:4155-4156`. Today that check reports `NAME_HASH_DIFFERS` ("same member id has different name hashes").
  - Add both codes to `xt_nonassign_format_detail` (`:3335ff`), as "same literal name has different values" and "same literal value has different names".
  - Add both to the exhaustive switch `ddsi_non_assignability_code_str` (`ddsi_typelib.c:3660-3683`).
  - Replace the FIXME at `:4154` with a comment: a future 1.4 `ignore_literal_names` TCE option would skip both name checks. ENUM-3 says no 1.3 change is needed.
- **Before/after:** appendable `{A=0,B=1}` against `{A=0,B=2}`.
  - Before: accepted in both directions, and samples carrying B=2 are silently dropped.
  - After: rejected in both directions with LITERAL_VALUE_DIFFERS (id 1 in one direction, id 2 in the other).
  - `{A=0,B=1}` against `{A=0,B=1,C=2}` is still accepted.
  - `{A=0,X=1,B=2}` against `{A=0,B=1}` was already rejected. It now reports LITERAL_NAME_DIFFERS.
- **Edge cases:**
  - Discriminator enums use the same function, so union pairs get the same rule.
  - Key enums too, before the KEY-2 value check.
  - ignore_member_names does not relax literal names. That remains TCE-9's question.

##### CON-1: Writer bits the reader bitmask does not name

- **Root cause, reader side:** the reader's ops carry the named-bit mask. Any value with a bit outside it is treated as a construction failure, and the reader's TryConstruct is applied (`dds_cdrstream.c:4856-4876`; arrays `:5155-5225`):
  - DISCARD drops the sample;
  - USE_DEFAULT and TRIM zero the whole value.
- **Root cause, writer side (from review, verified):** the writer refuses unnamed bits only on the op-driven path, `dds_stream_write_bitmask_valueBO` and `_arrBO` (`dds_cdrstream_write.part.h:48-80`, `:225-270`).
  - `dds_stream_write_sampleLE` (`dds_cdrstream.c:2363-2379`) memcpys the sample whenever `opt_size != 0`.
  - `dds_stream_check_optimize1` accepts BMK members (`:1064-1068`) and, in XCDR1, BMK arrays (`:1087-1093`) without looking at the bits. Only enum value sets disable the optimisation (`:1125`).
  - Probe (`$XT13/design/wpe/probe.c`, `bm.idl`, types `@final @bit_bound(8) bitmask F {F0,F1}; @final struct S {F f; uint32 g;}`): `dds_write` of `f=5` returns 0. A same-sertype local reader would get `f=5`, since local same-sertype delivery never normalizes. The structurally identical `Q::S` reader on the same topic goes through `ddsi_serdata_ref_as_type` and normalize, drops `f=5`, and receives only the later `f=1`.
  - So today one Cyclone writer gives different readers different views. The reader-side change does not fix that by itself.
- **Spec position:**
  - Table 18 BITMASK (1.3 p.81, unchanged in 1.4 Beta 1) keeps the bits named in both types and has no failure case.
  - 7.4.1.1.3.2 (p.139): bits above the bound are not part of the bitmask.
  - DynamicData may set any bit within the bound (7.5.2.11.1), so a foreign same-type peer can send unnamed bits.
  - For keys and discriminators, masking would merge instances or switch the selected case. Instance identity requires strictness there, and the matcher already enforces it: `xt_writer_invalid_value_count` (`ddsi_typewrap.c:4015-4064`), the key-faithful check (`:4566`), and union label validation.

**Writer-side fix, `src/core/cdr/src/dds_cdrstream.c`:**

1. New helper near `bitmask_value_valid` (`:917`):
   ```c
   /* Whether every value of the holder is a valid bitmask value, i.e., memcpy cannot produce unnamed bits */
   static inline bool bitmask_covers_holder (uint32_t sz, uint64_t bits)
   { return bits == (sz == 8 ? UINT64_MAX : ((UINT64_C (1) << (8 * sz)) - 1)); }
   ```
2. In `dds_stream_check_optimize1`:
   - BMK case (`:1064`): `if (!bitmask_covers_holder (DDS_OP_TYPE_SZ (insn), bitmask_bits_hl (ops[2], ops[3])) || !check_optimize_impl (…)) return 0;`
   - ARR/BMK case (`:1087`): the same with `bitmask_bits_hl (ops[3], ops[4])`.
   - A type with a bitmask that leaves any holder bit unnamed is then written through the ops, and the existing refusal applies everywhere, local delivery included. A full bitmask, for example 8 flags in a uint8 holder, stays optimised.
3. Side effects:
   - `type_may_contain_ptr` (`src/core/ddsc/src/dds_sertype_default.c:180-188`) becomes true for such types, so `free_samples` takes the full walk. This is correct, and only slightly slower.
   - The memcpy fast path is lost for flat types that contain a non-full bitmask. The cost is one op walk per write.
4. Not covered, and pre-existing for enums too (see O7):
   - PSMX raw-sample delivery (`DDS_DATA_TYPE_IS_MEMCPY_SAFE`, which ignores BMK and ENU, `:1183-1186`, `:1414-1421`);
   - `dds_writecdr`/`dds_forwardcdr` with application-supplied CDR to same-sertype local readers.

**Reader-side change (decided: Table 18 for non-key data)** in `src/core/cdr/src/dds_cdrstream.c`. This part is not prototyped.

1. New helper near `:957`:
   ```c
   /* Whether the value addressed by ADR instruction INSN belongs to the topic key */
   static inline bool normalize_in_topic_key (const struct normalize_state *st, uint32_t insn)
   { return st->cdr_kind != CDR_KIND_DATA || (!st->outside_key && (insn & DDS_OP_FLAG_KEY)); }
   ```
   This is correct for both idlc and typebuilder ops:
   - Key copies carry KEY on nested members, union arms and collection-element ADRs. Verified with idlc: the arm ADR is `DDS_OP_FLAG_KEY | DDS_OP_TYPE_BMK` in the key copy of a union, and KEY is on the inner `SEQ BMK` of a key `sequence<sequence<F>>`.
   - For an implicit-key union, the UNI ADR has no KEY and its arm ADRs do. For a keyed discriminator, the UNI ADR has KEY and the arms do not. idlc and typebuilder agree on this (`$XT13/design/wpe/u.idl`).
   - Typebuilder shares aggregates between key and non-key uses. `outside_key` (`:6116-6123`, `:5642-5643`) handles that.
2. New predicate:
   ```c
   static inline bool bitmask_mask_unknown (bool strict, enum tryconstruct tc)
   {
     return !strict && tc != TC_REJECT;
   }
   ```
   `TC_REJECT` (both TC op flags set, `tryconstruct_mode` `:1733-1755`) marks malformed ops. It stays an error.

   Integration C7 replaces the `bool strict` used here and below by `enum normalize_leaf_role`: `strict` is every role except `LEAF_DATA`. The signatures then change only once, in this package's commit 8.
3. TRIM in strict positions. When `strict` is true and `tc == TC_TRIM`, use `TC_DISCARD`. This matches the matcher, which treats TRIM as DISCARD (`ddsi_typewrap.c:3919-3923`, `:4216`), and it stops TRIM from zeroing a key or discriminator:
   - Today TRIM reaches a key bitmask only through the dynamic API, XML and discovered types, because idlc rejects TRIM on bitmasks.
   - Once WP-C 2 has landed, the local APIs refuse it and the typebuilder maps it to DISCARD, so only hand-made ops can still carry it. The rule then stays as a safe default. It also covers the commits between WP-E 8 and WP-C 2.
4. Signatures gain `const bool strict`:
   - `read_normalize_bitmask_tryconstruct (insn, bits, post_data, for_subtype, strict, val)` (`:4856`):
     - if the value is valid, success;
     - otherwise compute `tc = tryconstruct_mode (insn, for_subtype)`;
     - if `bitmask_mask_unknown (strict, tc)`: `*val &= bits; normalize_store_uint_value (post_data - sz, sz, *val); return success`;
     - otherwise apply step 3, then run the existing switch.
   - `read_normalize_bitmask (…, strict, val)` (`:4878`) and `normalize_bitmask (…, strict)` (`:4919`) pass it through.
   - `normalize_bitmaskarray (st, off, sz, num, bits, tc, strict)` (`:5155`): on invalid elements, if `bitmask_mask_unknown (strict, tc)` then `xs[i] &= (uintN_t) bits`. For 8-byte elements, mask both 32-bit words, with low and high chosen by `DDSRT_ENDIAN` as in `:5212-5217`. Otherwise apply step 3 and the existing behaviour.
5. Call sites:
   - `stream_normalize_adr_impl` BMK (`:6066-6071`): `strict = normalize_in_topic_key (st, *op)`, computed from the ADR before `*ops += 4`.
   - `normalize_seq_arr_body` BMK (`:5317-5325`): `strict = normalize_in_topic_key (st1, **ops)`, computed before `*ops += 4 + x0`.
   - `read_normalize_uni_disc` BMK (`:5535-5547`, used for both final and mutable unions at `:5649`, `:5856`, `:5925`): `strict = true`.
   - `stream_normalize_key_impl` (`:6723`): `strict = true`.
6. `normalize_store_uint_value` case 8 (`:4779-4781`) writes `*(uint64_t *) data` at an offset that is only 4-aligned in XCDR2. Store through `union { uint32_t u32[2]; uint64_t u64; }`, as `read_and_normalize_uint64` does (`:4628-4644`). This is a latent bug today for USE_DEFAULT on 64-bit bitmasks; masking makes nonzero stores common.
7. Unchanged:
   - the writer refusal itself (`dds_cdrstream_write.part.h:48-80`), which is now reached for all non-full bitmasks;
   - the matcher: `xt_is_assignable_from_bitmask` (`:4876-4910`), `xt_writer_invalid_value_count`, union label validation;
   - typebuilder in this package: it keeps the bitmask `tc` in the ops (`ddsi_typebuilder.c:897`). WP-C 2 changes TRIM on a bitmask into DISCARD there, which makes no difference to non-key data;
   - the idlc descriptor's `set_try_construct` (`libidlc__descriptor.c:568-622`), which already handles `IDL_BITMASK`.

**Behaviour:**
- Non-key bitmask members, elements and union-case values are masked, whatever their TryConstruct.
- Key values and discriminators keep their TryConstruct, with TRIM read as DISCARD. USE_DEFAULT on a key still zeroes the value in this package; WP-C's O1 commit makes it DISCARD (section 8, O1).
- **No TRIM on bitmasks** (your decision; WP-C UNION-4 implements it):
  - the dynamic API, XML and idlc refuse it on members, elements and cases. idlc does so already (`annotation.c:1117-1124`);
  - validation and assignability still accept received TypeObjects whose bitmask members carry TRIM. A deployed peer's type keeps matching, and a reader built locally from such a type masks non-key data and discards in strict positions.

  TRIM on a bitmask discriminator is refused everywhere, received types included, as on any discriminator.
- **Example:** reader `@bit_bound(8) bitmask Flags2 {F0,F1}; struct R {Flags2 f; uint32 g;}`, writer `Flags3 {F0,F1,F2}`, sample `f=5, g=7`:
  - Before: dropped (DISCARD), or `f=0` (USE_DEFAULT/TRIM).
  - After: `{f:1, g:7}`, under DISCARD and USE_DEFAULT alike. A `uint8 f` writer gives the same result.
  - A foreign same-type DynamicData writer setting unnamed bit 5: masked.
  - A Cyclone same-type writer with bit 5: `dds_write` fails, so no reader sees anything (writer fix).
  - `@key Flags2 k` with the same value: the sample is dropped. The matcher also refuses Flags3→Flags2 in keys.

**Rejected: Variant B** (DISCARD by default, TRIM meaning "mask"). It departs from Table 18, which has no failure case for bitmasks, and an old reader would silently drop every sample that uses a newly added flag.

#### 3. Shared infrastructure

| Item | Introduced by | Used by |
|---|---|---|
| Strictly-increasing order check in `xt_valid_enum_values` / `xt_valid_bitmask_positions` | ENUM-2 | VAL-17 (same loop). WP-U's UNION-1 label-order check uses the same pattern if WP-U chooses "reject" (its D1 recommends accepting). A tiny shared helper is possible but not needed. |
| `dynamic_type_enum_literal_cmp`, `dynamic_type_bitflag_cmp` | ENUM-2 | none else |
| `DDSI_NONASSIGN_LITERAL_VALUE_DIFFERS` / `_NAME_DIFFERS` | ENUM-1 | Append-only. WP-P adds `DDSI_NONASSIGN_WIDENING`, and WP-U may add codes. All of them touch `ddsi__typewrap.h:98-116`, `xt_nonassign_format_detail` and `ddsi_non_assignability_code_str`; merge conflicts are trivial. |
| `bitmask_covers_holder()` and the BMK rule in `dds_stream_check_optimize1` | CON-1 (writer) | Whoever closes the analogous enum gap (O7, currently unowned) |
| `normalize_in_topic_key()` | CON-1 | WP-C (CON-2's USE_DEFAULT containment must not default topic-key values) and WP-K. WP-K must keep its invariant: a normalized value is in the topic key iff this predicate is true (for members and elements; for a discriminator the state on entry to its union counts, C7). If KEY-3/KEY-7/KEY-11 change how cdrstream marks keys, WP-K owns the predicate and WP-E calls it. |
| `strict` parameter on bitmask normalize functions; `bitmask_mask_unknown()`; strict TRIM→DISCARD | CON-1 | WP-C (4a builds on the strict test; CON-5's bitmask part is settled here) |
| Alignment-safe 8-byte store in `normalize_store_uint_value` | CON-1 | Any WP-C USE_DEFAULT path that stores 8-byte values |

**Interactions with other packages:**
- **WP-C (cdrstream):** WP-E edits only these functions:
  - `bitmask_covers_holder` (new) and `dds_stream_check_optimize1` (two BMK cases);
  - `normalize_store_uint_value`, `read_normalize_bitmask_tryconstruct`, `read_normalize_bitmask`, `normalize_bitmask`, `normalize_bitmaskarray`;
  - the BMK cases in `stream_normalize_adr_impl` and `normalize_seq_arr_body`;
  - the BMK case in `read_normalize_uni_disc`;
  - the BMK line in `stream_normalize_key_impl`.

  Possible overlaps:
  - WP-C's CON-4 (array element modes) may change where `tc` comes from in `normalize_seq_arr_body`. That is a one-line conflict, because WP-E only adds `strict` next to `tc`. CON-3 changes no code.
  - WP-C's CON-2 (EXT/STU/UNI TC) does not touch these functions. A non-key bitmask never produces DISCARD, so it never feeds CON-2 containment, and an unknown bit in an element never fails a sequence.
  - UNION-4's `read_normalize_enum_tryconstruct` change is in the enum functions only.
  - UNION-4 leaves BITMASK out of its trimmable types: `set_try_construct` and dyntypelib refuse TRIM on a bitmask, and `typebuilder_tc_for` maps it to DISCARD. Received member flags stay lenient, so no deployed TypeObject is refused for it. The refusals and their tests are WP-C's.

  Recommended order: WP-E's cdrstream commits first.
- **WP-K:** key strictness rests on the KEY flag in the ops, which idlc and the typebuilder also set on the implicit members of a key, and on `outside_key`, as above. KEY-8 (UINT writer key → bitmask reader key) is unchanged. O1 is no longer WP-K's: the integration (X4) moved it to WP-C as its own commit.
- **WP-U:** UNION-3/UNION-5 use `xt_writer_invalid_value_count` for bitmask discriminators. Discriminators stay strict, so nothing changes there, and the 1.4 union rules WP-U adopts do not touch values.
- **WP-EQ:** REP-8's emission masking removes only IS_NESTED and IS_AUTOID_HASH from struct and union flags. It never applies MemberFlagMinimalMask (0x003f), so enum literals keep IS_DEFAULT in Minimal:
  - VAL-17 counts D on minimal and complete types alike;
  - `xt_enum_default_value` gives the same default for a minimal and a complete type.
- **WP-V:** edits other cases of `xt_validate_impl`; textual proximity only.
- **C++ binding:** cyclonedds-cxx readers deserialize through generated streamers and do not call `dds_stream_normalize`. C++ readers neither mask nor drop unknown bits. A follow-up there is needed for data-space consistency (O5).

#### 4. Wire and compatibility analysis

Everything below lands in the update, and its changed match decisions go in the release notes. None of them is gated on the peer's version: the flag for strong assignability (WP-EQ) covers only that rule. So against ≤11.1, a pair that the new side alone refuses or accepts is matched one-sidedly.

- **ENUM-2a (sort at completion): emitted bytes change only for dynamic-API or XML types built out of order.**
  - Their Minimal and Complete TypeObjects become canonical, so the minimal and complete EquivalenceHashes change. The new identifiers propagate to every type that embeds them (structs, unions, SCCs) and into PID_TYPE_INFORMATION in SEDP.
  - Unchanged:
    - idlc, Python (since 0.10.x) and C++ types, because all three already sort;
    - types built in ascending order.
  - **New Cyclone against idlc/Python/C++ peers:** such dynamic types now get identical identifiers and match through the fast path. Before, they went through assignability with a wrong merge walk.
  - **Old Cyclone receiving the new canonical types:** valid. Its merge walk still mis-evaluates against its own unsorted local type, as it does today against idlc types.
  - Anyone storing TypeIdentifiers of such types (recording tools, caches) sees new ids.
- **ENUM-2b (validate order): no bytes; newly refuses unsorted received TypeObjects.**
  - **Cyclone peers:** releases that emit unsorted sequences are the dynamic API from 11.0.0 and XML type libraries (dyntypelib/xmltype) from 11.1.0. Commit 2ec0e14da is in 11.1.0 and not in 11.0.0.
    - Their out-of-order types fail validation. The type becomes INVALID, which is sticky and propagates to dependent types (`ddsi_typelib.c:1314`, `:1327-1337`). The endpoints stay unmatched without a status.
    - Before, they matched, sometimes wrongly.
  - **Foreign producers:**
    - No evidence was collected about the TypeObjects that Fast DDS, OpenDDS or Connext emit for enums declared with out-of-order `@value`s, or for bitmasks with out-of-order `@position`s.
    - Any vendor that emits declaration order is affected only for such declarations. IDL auto-numbering yields ascending values and positions, so for ordinary declarations declaration order is already canonical.
    - The risk is real but narrow. It is the reason for the warning in D2.
    - **Checked 2026-12-14** in the qubuntu24 VM, against a library built from the PR 3 commits (Cyclone test program from dds-xtypes as subscriber). The probe declares `enum E { B=1, A=0 }` and `bitmask M { P3@3, P0@0 }` (bit bound 16) in a final struct, from XML.
      - **RTI Connext 7.7.0 sorts both.** Cyclone fetched its TypeObjects (minimal ids differ from Cyclone's), validated them under the order rule and matched. With bit bound 8, Connext's XML `<bitset>` came out as a byte member; with 16 it is a bitmask.
      - **TwinOaks CoreDX 6.14.1 keeps declaration order for both.** Cyclone refuses its types (`enum literal value 0 after 1, not in increasing order`; with `AllowInvalidExtensibility` for CoreDX's bitmask extensibility flag, `bitmask flag position 0 after 3, …`) and does not match; CoreDX reports a match on its side. The control with both declared in order matches and delivers samples.
      - So D3 has to be revisited: as it stands the update stops matching CoreDX for every enum or bitmask declared out of value or position order.
    - Interop test before the update is released: exchange `enum E { @value(1) B, @value(0) A }` and `bitmask M { @position(3) P3, @position(0) P0 }` in a struct with each vendor, and check discovery and matching. If a vendor emits declaration order, revisit D3.
  - **Migration:**
    1. Release note naming the affected Cyclone versions: dynamic API from 11.0.0, XML type libraries from 11.1.0.
    2. Immediate workaround without upgrading: add enum literals in increasing value order and bitflags in increasing position order, or order the XML elements that way. Old and new Cyclone then emit identical canonical bytes.
    3. Upgrade all peers.
- **ENUM-1:** no bytes. Appendable enum pairs with a renumbered common literal are newly refused; conforming peers already refuse them. Plain IDL enums are final by default and unaffected. A ≤11.1 node still accepts such a pair.
- **VAL-11:** no bytes for existing types. Empty bitmasks become creatable and accepted. Older Cyclone still refuses them, as before.
- **VAL-17:** no bytes. Malformed foreign types are newly refused. No Cyclone, Python or C++ producer emits more than one D. Python sets D on the one value equal to `__idl_enum_default_value__` (`_xt_builder.py:1436`).
- **CON-1 writer fix:** no change to TypeObjects, TypeIdentifiers, PIDs or the serialized form of valid samples.
  - Behaviour change: `dds_write` of a sample with an unnamed bit in a flat type now returns an error.
    - Before, it succeeded. Local same-sertype readers got the raw value, while remote and converted readers dropped it or zeroed it (today's reader behaviour).
    - The change is visible only to applications that write invalid values. It is in line with the documented refusal for non-flat types.
  - Python writers serialize in Python and are unaffected. C++ writers use generated streamers and are unaffected.
- **CON-1 reader side:** no change to TypeObjects, TypeIdentifiers, PIDs or the writer side. Only reader-side construction changes. Mixed versions interoperate; an old reader still drops or zeroes where a new one masks.
  - **Python:** readers normalize through C cdrstream (`cdds-py clayer/pysertype.c:195`, `:857`) with typebuilder ops, so they get the new behaviour automatically.
    - Python emits DISCARD by default and USE_DEFAULT for members annotated `default` (`_xt_builder.py:1027-1033`). It never emits TRIM.
    - Python readers mask non-key data in both cases.
  - **C++:** see section 3; outside this package.
  - **TRIM on bitmasks:**
    - Existing dynamic and XML types with TRIM on a bitmask fail at build or load time after the update. That refusal is WP-C's (UNION-4) and is in its release note. Such types never got "trimming": today TRIM zeroes the whole value.
    - Received types with TRIM on a bitmask member still validate and match.

#### 5. Decision points

**D1. CON-1, reader side.** **Decided: Variant A**, Table 18 for non-key data: mask to the common bits. Keys and discriminators stay strict, and there is no TRIM on bitmasks. Variant B (DISCARD by default, TRIM masks) is rejected.
- A reader that wants no projection at all has DISALLOW_TYPE_COERCION, the spec's tool for exactly this (`ddsi_qosmatch.c:253`).
- Your concern about inconsistent views holds for keys and discriminators: masking a key would merge instances, and masking a discriminator would select another case. That is why both stay strict. The one concrete inconsistency in today's code is the writer's memcpy bypass, which the writer-side fix removes.

**D2. Log level for non-canonical order (ENUM-2).**
- Options: keep GVTRACE, like every other validation failure, or use GVWARNING.
- A failed type is INVALID and sticky, so a warning fires once per type id. **Wrong (found in PR 4 stage 3):** a refused type is removed from the type library and validated again on the next attempt. The member-name refusals use a per-domain set of warned type ids (`XT_WARN_INVALID_TYPE`); the older warnings still repeat (F10).
- **Recommendation:** GVWARNING, for the order violation only.
  - Its likely sources are a known Cyclone version range (dynamic API from 11.0.0, XML from 11.1.0) and possibly a foreign vendor (section 4). Users need to find it.
  - The message should name 7.3.4.5.
  - WP-U accepts unsorted union labels and only traces them, because every deployed idlc emits them (integration C14).

**D3. Lenience knob for unsorted literals.** *Reopened 2026-12-14: CoreDX emits declaration order (section 4).* **Decided 2026-12-14: an option, `Compatibility/AllowUnsortedLiterals`, off by default.** With it, the type library sorts its own representation of a received enum or bitmask before validation, sets the default flag on the first received literal if none had it, and keeps the received order so that served type objects and identifiers stay as received. Assignability derives minimal identifiers of such types, and of the types that use them, from the sorted form, so a final type using them is equivalent to the sorted local type. Without the option the refusal stays, and its warning names the option. The text below is the original analysis.
- A config option in the style of `AllowInvalidExtensibility` would need an order-independent comparison: sorted copies allocated inside `xt_is_assignable_from_enum`, plus an out-of-memory path in a bool function. The served TypeObjects would stay non-canonical.
- **Recommendation:** no knob for now. The ascending-order workaround fixes Cyclone peers at the source without an upgrade.
- Revisit only if the interop test in section 4 shows a major vendor emitting declaration order.

#### 6. Tests

All new or changed cases, with the expected result for each.

**`src/core/ddsc/tests/typewrap.c`**
- `ddsc_typewrap/invalid_bitmask_typeobject` (`:3245-3320`):
  - change "NoBitflags" (bit_bound 8, `:3308`) to `DDS_RETCODE_OK`;
  - add empty bitmasks with bit_bound 1, 16 and 64 → OK;
  - add `UnsortedBitflags {P2, P0}` → BAD_PARAMETER;
  - add a minimal-TypeObject variant through a new `check_bitmask_typeobject_minimal` → BAD_PARAMETER.
  - Rewrite the duplicate cases so each still tests the rule its name says:
    - "DuplicateUnsortedBitflag" and "DuplicateRunBitflag" become sorted duplicates, e.g. `{0,3,3,7}` and `{1,2,2,2,6}` → BAD (duplicate);
    - add "UnsortedUniqueBitflag" `{3,0,7}` → BAD (order);
    - "DuplicateNameUnsortedBitflag" becomes "DuplicateNameNonAdjacentBitflag", sorted positions with names `{A@1, B@2, A@3}` → BAD.
- `ddsc_typewrap/invalid_enum_typeobject` (`:3146-3245`):
  - Extend `struct enum_literal` (`:104-107`) with `uint16_t flags`.
  - Order cases:
    - "UnsortedUnique" `{A=1, B=0}` → BAD;
    - "UnsortedNegative" `{X=0, Y=-1}` → BAD;
    - the sorted `{Y=-1, X=0}` (exists as NegativeValues) → OK.
  - Duplicate-value cases with sorted values, so that they exercise the `<=` check through equal neighbours:
    - "DuplicateUnsorted" becomes "DuplicateMiddle" `{0,3,3,12}`;
    - "DuplicateAtMinAfterSort" becomes "DuplicateAtMin" `{0,0,5,7}`;
    - "DuplicateAtMaxAfterSort" becomes "DuplicateAtMax" `{0,1,7,7}`;
    - "DuplicateRunAfterSort" becomes "DuplicateRun" `{1,2,2,2,6}`;
    - all → BAD.
  - Keep the original unsorted arrays as explicit order cases ("UnsortedWithDuplicate…") → BAD.
  - Duplicate-name cases with strictly increasing values, so that only the name-hash check can reject them:
    - "DuplicateNameAdjacent" `{A=0, A=1, C=2}` (exists) → BAD;
    - "DuplicateNameUnsorted" becomes "DuplicateNameNonAdjacent" `{A=1, B=2, A=3, D=4}` → BAD;
    - "DuplicateNameRun" becomes `{B=0, D=2, B=3, A=4, B=5}` → BAD.
  - Default flags:
    - two D literals `{A=0 D, B=1 D}` → BAD;
    - one D → OK;
    - none → OK.
  - Minimal variants of "UnsortedUnique" and the two-D case → BAD.
- New `ddsc_typewrap/enum_literal_name_value_consistency`. Build xt enums as in `non_assignability_reason_member_path` (`:870-927`) and call `ddsi_xt_is_assignable_from` with reason detail:
  - appendable `{A=0,B=1}` ← `{A=0,B=2}`: false, code `LITERAL_VALUE_DIFFERS`, id 1;
  - the reverse: false, id 2;
  - `{A=0,B=1}` ← `{A=0,X=1}`: false, `LITERAL_NAME_DIFFERS`;
  - `{A=0,B=1}` ← `{A=0,B=1,C=5}`: true;
  - `{A=0,B=5}` ← `{A=0,C=3,B=5}`: true (B matched after skipping C);
  - final `{A=0,B=1}` ← `{A=0,B=2}`: false (MISSING_CASE, unchanged).
- New `ddsc_typewrap/empty_bitmask_assignability`:
  - empty bb16 ← empty bb16 → true;
  - empty bb16 ← empty bb8 → false, BOUND.

**`src/core/ddsc/tests/dynamic_type.c`** (types in `DynamicTypeTypes.idl`, checked with `assert_dynamic_type_matches_idlc` at `:1772`)
- Update `ddsc_dynamic_type/bitmask` (`:379-397`): positions [0,1,5,10].
- Update `ddsc_dynamic_type/enum_type` (`:427-455`): values [INT32_MIN,0,1,2]; D only on seq[2] (the value-1 literal).
- New `enum_sorted_at_completion`: dynamic `{B=1, A=0}` with no explicit default, as a member of struct `EnumRevHolder`. It must match idlc `enum EnumRev { @value(1) B, @value(0) A }; @final struct EnumRevHolder { EnumRev e; };`. After registration, `literals.seq[0].value == 0` and D is on the value-1 literal.
- New `enum_sorted_explicit_default`: dynamic `{B=1, A=0 (is_default)}` matches idlc `enum EnumFwd { A, B }`.
- New `enum_sorted_negative`: dynamic `{X=0, Y=-1}` matches idlc `{ @value(0) X, @value(-1) Y }`.
- New `bitmask_sorted_at_completion`: fields added at positions 3, 0, 1 match idlc `@bit_bound(8) bitmask BmRev { @position(3) P3, @position(0) P0, @position(1) P1 }` in a struct.
- New `bitmask_no_fields`: an empty bitmask with bit_bound 16 as a struct member; `dds_dynamic_type_register` returns OK.
- The refusal of TRIM on a bitmask member or element is tested by WP-C (UNION-4).

**`src/core/ddsc/tests/xtypes_assignability.c`, `XSpaceEnum.idl`, `XSpaceBitmask.idl`**
- New module `XSpaceEnumValue { @appendable enum enum_a_value { A1, @value(5) A2, A3 }; @final struct rd2_6 { enum_a_value f1; }; @final struct wr2_6 { enum_a_value f1; }; }`.
- Add datapoints to `enum_extensibility` (`:824-830`): rd2 ← wr2_6 false.
- Add a small `enum_value_changed` test: rd2_6 ← `XSpaceEnum_wr2_1` → false.
- New `bitmask_unknown_flag_construction` using `XSpaceBitmask`:
  - writer `wr_a_plus`, sample `f1 = BMAP0|BMAP2`, reader `rd_a`;
  - delivered with `f1 == BMA0`;
  - a reader with DISALLOW_TYPE_COERCION does not match `wr_a_plus`.
- New `bitmask_write_unnamed_bit_flat` (writer fix), with modules `XSpaceBmFlatP` and `XSpaceBmFlatQ`, each `@final @bit_bound(8) bitmask F {F0,F1}; @final struct S {F f; uint32 g;}`, on one topic:
  - a P writer, a P reader (same sertype, local) and a Q reader (converted path);
  - `dds_write` of `f=5` returns an error, and neither reader receives anything;
  - `f=1` is received by both;
  - this is the regression for the inconsistent-view probe.

**`src/core/ddsc/tests/cdrstream.c` and `CdrStreamTryconstruct.idl`**
- New `ddsc_cdrstream/bitmask_check_optimize`:
  - `@final struct flat_part { bma f; uint32 g; }`: `opt_size_xcdr1 == 0` and `opt_size_xcdr2 == 0`; `dds_stream_write_sample` with `f=5` returns false.
  - `@bit_bound(8) bitmask full8 { 8 flags }` in a flat struct: `opt_size != 0`.
  - `@final struct flat_arr { bma f[3]; }` in XCDR1: `opt_size == 0`.
  - An empty `@bit_bound(16)` bitmask: `opt_size == 0`, and writing 0 succeeds.
- `ddsc_cdrstream/tryconstruct`, existing t8 rows `:6211-6216`:
  - change input byte 4 to 5. Expected: 8b → success with f1=1; 8c → f2=1; 8d → f3=1; 8e → f4=1.
- New type t9: `@final struct t9 { bma f1; sequence<bma> f2; bma f3[2]; u9 f4; @key bma k; string f5; bm64 f6; }`, with `union u9 switch (short) { case 1: bma c; }` and `@bit_bound(64) bitmask bm64 { @position(0) L0, @position(40) H40 }`.
  - Inputs set an unknown bit: bit 2, and for bm64 bits 41 and 1.
  - f1, f2 elements, f3 elements, f4.c and f6 are masked. f6 keeps bits 0 and 40, and the check covers both words. An unknown bit in k → DISCARD.
  - Run XCDR1 and XCDR2, and byte-swapped.
- New `bitmask_discriminator_strict`: `union ud switch (bma) { case BMA0: long a; }` with discriminator 5 → DISCARD.
- New `bitmask_key_only_strict`: `dds_stream_normalize (…, just_key=true)` on a key bitmask with an unknown bit → DISCARD.
- New `bitmask_key_trim_discards`:
  - take the idlc descriptor of `struct { @key Fl k; uint32 g; }` and set `DDS_OP_FLAG_TYPE_TC_TRIM` on k's ADR in a copy of its ops. No front end produces these ops once WP-C 2 has landed;
  - normalize CDR with bit 5 set in k;
  - expected DISCARD (before: success with k=0).
  - Also an implicit-key case: the same patch on a bitmask member of a nested struct used as `@key` → DISCARD.
- New `bitmask_use_default_64bit_unaligned`: XCDR2, a 64-bit bitmask at a 4-aligned offset. Two cases: a key member with USE_DEFAULT (zeroed until WP-C 4a, then discarded) and a non-key member (masked). Neither may trip UBSan (regression for item 6 of the reader-side change).

**`src/tools/xmltype/tests`** (new directory `enum_bitmask`, added to the tests `CMakeLists.txt`)
- `order.xml` (from `$XT13/enum/order.xml`):
  - `xmltype_case(enum_order_final -e e.xml order.xml O::SRev/O::SFwd e.xml)` and the reverse → pass;
  - `-q type-consistency order.xml O::SRevApp/O::SFwdApp` and the reverse → refused.
- `value.xml`:
  - appendable `{A=0,B=1}`/`{A=0,B=2}`: `-q type-consistency` refused in both directions;
  - positive control `{A=0,B=1,C=2}`: matches.
- `bitmask.xml` (from `$XT13/synth/con-probe/types.xml`, `BmW/BmR/BmU`, `${TC}`):
  - `-E TC=discard|use_default -e f1g7.xml … P::BmW/P::BmR bm5.xml` → `{f:1,g:7}` for both modes. The same for `P::BmU`.
  - `TC=trim` is a load error, tested by WP-C.
  - Key variant `BmKR/BmKW` with `@key` flags: `-q type-consistency` refused (matcher, unchanged).
- `empty.xml`: `<bitmask name="Reserved" bitBound="16"/>` in a struct; the sample `<r>0</r>` round-trips (VAL-11).

Run the focused tests (`ctest -R 'typewrap|dynamic_type|xtypes_assignability|cdrstream|xmltype'`), then the full suite with the LSAN and fakeudp settings.

#### 7. Commit plan

Placement (integration §3.3): all commits are part of the update. Commit 6 changes neither matching nor the wire and may land on master at any time. Commits 2-5 go together, in the order 2, 3, 4, 5, in one PR:
- **ENUM-1 (5) is correct only on sorted literals.** Its unmatched-literal argument and the existing merge walk both assume value order in both types. Local dynamic and XML enums are sorted only by ENUM-2a (2), and received ones are guaranteed sorted only by ENUM-2b (3). On unsorted input ENUM-1 errs both ways: the walk can skip a literal whose equal-valued, same-named partner comes later, and the name lookup then reports a spurious LITERAL_VALUE_DIFFERS; or it misses a renumbered literal.
- **VAL-17 (4) sits in the loop that ENUM-2b (3) rewrites.** Landing it earlier would mean writing the D count twice.
- **ENUM-2a and ENUM-2b belong together.** 2a makes Cyclone's own types canonical (new TypeIdentifiers), and 2b refuses non-canonical ones. 2b without 2a would make Cyclone refuse its own out-of-order dynamic types from peers on the same version.

There is no warning mode that still accepts unsorted literals: it would need the order-independent comparison that D3 recommends against.

1. **Accept bitmasks without bitflags** (VAL-11): early return in `xt_valid_bitmask_positions`; the typewrap NoBitflags/empty cases and `empty_bitmask_assignability`, dynamic_type `bitmask_no_fields`, xmltype `empty`. No dependencies.
2. **Sort dynamic enum literals and bitflags at completion** (ENUM-2a): `dynamic_type_complete_type_specific`; update `ddsc_dynamic_type/bitmask` and `enum_type`; the new dynamic_type sort tests. Must precede 3.
   - **The commit message carries the TypeIdentifier-change paragraph**: out-of-order types from the dynamic API (11.0.0+) and XML type libraries (11.1.0+) get new canonical TypeObjects and identifiers; the effect on peers and recorded ids; the ascending-order workaround.
3. **Require enum literals and bitflags in canonical order** (ENUM-2b): order checks in both validators; the GVWARNING per D2; comment updates at `:4146`, `:3909` and `ddsi_typebuilder.c:862`; the typewrap order and duplicate-case rewrites; xmltype `order.xml`; release note.
   - The commit message covers the new refusal of unsorted remote types: affected Cyclone versions, the foreign-vendor risk and the workaround.
4. **Reject enumerations with several default literals** (VAL-17): D count in the loop of `xt_valid_enum_values` as rewritten by 3; typewrap tests. Depends on 3.
5. **Check that common enum literal names keep their values** (ENUM-1): the two reason codes in all three places; FIXME replaced; typewrap, xtypes_assignability and xmltype `value.xml` tests. Depends on 2 and 3, because correctness relies on sorted sequences on both sides.
6. **Store 8-byte normalized values without assuming alignment**: `normalize_store_uint_value`, plus the UBSan regression test. Lands before WP-C's cdrstream commits.
7. **Write flat samples with partial bitmasks through the ops** (CON-1, writer side): `bitmask_covers_holder` and the BMK rule in `dds_stream_check_optimize1`; `bitmask_check_optimize` and `bitmask_write_unnamed_bit_flat` tests. Independent of commit 8.
8. **Keep the common bits of non-key bitmask values** (CON-1, reader side): `normalize_in_topic_key`, `bitmask_mask_unknown`, strict TRIM→DISCARD, `strict` plumbing, test updates. Lands before WP-C's cdrstream commits.

Commits 1-5 are independent of other packages. Commits 6-8 should precede WP-C's CON-2/CON-4/UNION-4 cdrstream commits, and they assume WP-K keeps the key-marking invariant.

Not in this plan:
- **O1** is no longer a WP-E item. The integration (X4) moved it to WP-C as its own commit (WP-C 4a), after WP-C 4 and this package's commit 8, whose leaf predicate it uses.
- **O7** (enum memcpy write bypass) has no commit anywhere. WP-C did not take it, so it is unowned until you assign it.

#### 8. Risks and open points

- **O1 (now WP-C, own commit 4a):** USE_DEFAULT on a key bitmask or key enum still stores a default (0) in the key, which can merge instances.
  - TRIM on key bitmasks is now DISCARD (CON-1 step 3).
  - The matcher prevents the USE_DEFAULT case except for same-type values from foreign or raw sources.
  - Instance identity argues for DISCARD on any key construction failure, whatever the TryConstruct. That changes existing semantics for enums too. This package had assigned it to WP-K; the integration (X4) moved it to WP-C as its own commit (decided).
- **O2:** ENUM-1's fallback lookup is O(unmatched × n). A hostile TypeObject with very many literals could make it quadratic, as the struct-member and union-name loops already are. A general complexity bound belongs to validation (WP-V).
- **O3:** ENUM-2b refuses peers Cyclone matched before: 11.0.0+ dynamic types, 11.1.0+ XML types and possibly foreign vendors that emit declaration order for out-of-order `@value`/`@position`. Their silence after the upgrade is visible only in logs, hence D2 and the interop test in section 4.
- **O4:** OMG issues to raise:
  - Table 18 should say that masking does not apply to keys and discriminators;
  - define "identified in both" for a UINT writer;
  - whether a FINAL bitmask needs identical flags. Leave that until AGG-1 is settled; an AGG-1 rule would only narrow the cases that reach masking.
- **O5:** C++ (cyclonedds-cxx) readers use generated streamers and neither mask nor drop unknown bits. Needs a C++ follow-up.
- **O6:** `print_type`/xmltype output for dynamic enums changes to value order. This is cosmetic; check that no expected-output file depends on declaration order.
- **O7 (enums; unowned):** the same memcpy bypass exists for enums. This package proposed WP-C as owner, but WP-C did not take it, so no commit in any package closes it; the integration's list of unowned items should carry it.
  - `dds_stream_check_optimize1` accepts 4-byte ENU members (`:1059-1063`). Only non-contiguous value sets disable the optimisation (`:1125`).
  - So a contiguous enum with an out-of-range value is written without the `dds_stream_write_enum_valueBO` check, and local same-sertype readers see it.
  - Excluding all enums from the fast path would cost much more than excluding partial bitmasks, because enums are common. A value-check pre-pass before the memcpy is the better fix there; recommended owner: WP-C, as the cdrstream package.
  - Separately, PSMX raw-sample delivery (`DDS_DATA_TYPE_IS_MEMCPY_SAFE`, `:1183-1186`, `:1414-1421`) and `dds_writecdr` bypass all value checks for both enums and bitmasks. This is pre-existing, and none of this package's commits change it.
- **O8:** the writer fix costs the memcpy fast path for flat types that contain a bitmask that does not use every bit of its holder. Measure with a flat struct of primitives plus one such bitmask. If the cost matters, the O7 pre-pass approach can replace the opt-size exclusion later without any visible change in behaviour.

#### Review notes

All nine review issues hold. Three were adopted with modifications:

- **Writer bypass (major):** verified (probe: `dds_write` of `f=5` returns 0; the converted reader receives only `f=1`). Adopted as the CON-1 writer fix, through opt-size exclusion of partial bitmasks.
  - The reviewer's "mask on write under A" alternative is not adopted. The checked CON-1 outline keeps the writer refusal, and masking at write would silently hide application errors.
  - The VAL-11 text and the D1 row are corrected.
  - The analogous enum gap is recorded as O7 rather than fixed here, because excluding enums from memcpy is much more expensive. It was proposed for WP-C, which did not take it, so it is currently unowned.
- **TRIM under A:** adopted as "accepted no-op", which avoids any new API or TypeObject refusal. Because a key bitmask cannot mask, "no-op" needed a definition in strict positions. Both variants now read TRIM as DISCARD there, matching the matcher (`ddsi_typewrap.c:3919-3923`). (Superseded: the local APIs refuse TRIM on bitmasks; only the DISCARD reading in strict positions remains.)
- **TRIM on key bitmasks under B:** a declaration-level idlc check alone is insufficient. Implicit keys (a member of a struct used as a key) and `#pragma keylist` are not visible at the annotation. The runtime strict TRIM→DISCARD rule therefore covers all cases. The idlc and dynamic API refusals for direct `@key` remain as diagnostics. (Superseded: Variant B is rejected. The runtime rule remains.)
- **Foreign producers:** no vendor output could be inspected in this environment. The risk is stated explicitly and narrowed (only out-of-order `@value`/`@position` declarations), and an interop test is named. D3's "no knob" now depends on that test's outcome.

### WP-C: try_construct and object construction in cdrstream

#### 1. Overview

WP-C changes how the reader builds a sample when part of the writer's data can't be represented in the reader's type. It covers four items, plus O1, which the integration moved here from WP-E.

| Item | Problem at edc118d97 | Fix |
|---|---|---|
| CON-2 | A DISCARD inside a member unwinds straight to the top level. Normalize never consults the containing member's TryConstruct, so `@try_construct(USE_DEFAULT)` on a struct, union, array or sequence member never contains a nested failure. | Containment points in the ops. Normalize records leaf failures and continues. The read side repeats the same decision, with the same topic-key context. |
| CON-3/CON-4 | Sequences are right at edc118d97; nothing changes there (§2.2). Array element modes are taken from the member in the ops and the typebuilder, not from the TypeObject's element flags, and typedef'd arrays disagree between TypeObject and ops. idlc also publishes TRIM on an array member, where 1.3 gives it no meaning. | Array ops and typebuilder follow the TypeObject: the member's TC goes on the ARR op, `element_flags` go on the elements. New element syntax `T a @try_construct(X) [N]`. A member TRIM on an anonymous array is published on the elements only, which changes the TypeIds of such types (D3, decided). Other existing IDL keeps its TypeObjects. |
| UNION-4 | TRIM is accepted on discriminators and on member types where 1.3 leaves it unspecified, and the runtime then misreads data. | Reject TRIM discriminators everywhere. Reject other invalid TRIM, bitmasks included, in the local construction APIs (idlc, dynamic API, XML). Received types stay lenient for members, and the typebuilder maps invalid TRIM to DISCARD (D2, recommended (0); departs from the checked result's preferred 2(b)). |
| UNION-11 | An appendable union case that the writer omitted is accepted only under XCDR2. | Accept it under XCDR1 too. Every XCDR1 delimited scope is exactly bounded (top level, optional parameter, PL member, appendable base). |
| O1 (from WP-E, assigned here by integration X4) | USE_DEFAULT (or TRIM) on an enum, bitmask, bounded string or bounded sequence in the topic key stores a changed value in the key, which can merge instances. | Any construction failure in the topic key is DISCARD, whatever the TryConstruct (D7). Own commit 4a. |

Decisions already made, taken as given:
- Fix CON-2, UNION-11 and UNION-4.
- Sequence element TC and sequence TC stay separate. An element that cannot be constructed and has DISCARD fails the whole sequence, also when it lies beyond the elements that TRIM keeps (CON-3).
- TRIM contains only length failures. An element failure with DISCARD inside a TRIM sequence propagates out of the sequence (D5).
- Arrays follow the spec; the element syntax is `T a @try_construct(X) [N]`.
- idlc does not set TRIM more often than needed: on an anonymous array it goes on the elements only (D3).
- TRIM on discriminators is rejected everywhere.
- There is no TRIM on bitmasks.

Everything in this package ships in the update. The array and construction designs below are unprototyped, except where a probe is named.

Invariants that hold throughout:
- ERROR (malformed data, must-understand failures) is never contained. Table 19 says must-understand is not affected by the TryConstruct setting.
- No containment on the topic-key path, so instance identity is preserved. The predicate depends on the path, not only on op flags (§2.1).
- **New, to be stated in `dds_cdrstream.h`:** when normalize returns SUCCESS, every byte that a structural walk of the reader's ops reaches has been validated and byte-swapped. Contained values are still fully normalized; only their construction outcome changes. Print, skip and key extraction therefore stay correct without changes (D6).

Evidence from probes:
- `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/design/wpc/c2main.c`: TYPE_TC bits on EXT, JEQ4-STU, SEQ-of-STU and ARR-of-STU ops change nothing in the current library. An old library therefore degrades to "drop".
- `u11main.c` (same directory): the UNION-11 pair under XCDR1 gives `DDS_STREAM_NORMALIZE_ERROR` for a top-level union and for an optional member. With a patched `union_case_may_be_omitted` they succeed and read gives `c=0`.
- Reviewer probe `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/design/wpc-review/tmain.c` gives the representations: `U`=0x5, `@final FT{g; U u;}`=0x4, `@appendable AT{g; U u;}`=0x4, `FO{g; @optional U u;}`=0x5.
- idlc probe (idlc built from the current tree), try_construct bits in the published Minimal TypeObjects:

  | Declaration | Member flags | Element flags |
  |---|---|---|
  | `@try_construct(TRIM) string<4> a[2]` (also as a union case) | 0x0003 | 0x0003 |
  | `typedef string<4> SA[2]; @try_construct(TRIM) SA x` | 0x0003 | 0x0001 (alias `SA`) |
  | `@try_construct(TRIM) SA x[3]` | 0x0003 | 0x0003 outer, 0x0001 in `SA` |
  | `sequence<@try_construct(TRIM) SA, 2> x` | 0x0001 | 0x0003 sequence element, 0x0001 in `SA` |

  In all four cases the ops carry the mode only as `SUBTYPE_TC_TRIM` on the innermost ARR of strings.
- Reviewer probe `wpc-review/k.c:384-391`: with a whole-union key, `ADR|UNI` and its `JEQ4|STU` carry no KEY flag, while the members of the arm's struct do.

#### 2. Per-item design

##### 2.1 CON-2: contain nested failures at the member's TryConstruct

**Root cause**
- Every aggregate normalizer passes a child's DISCARD up unchanged:
  - `normalize_seq_arr_body` (`src/core/cdr/src/dds_cdrstream.c:5287`; the loop at :5376-5414);
  - the EXT case of `stream_normalize_adr_impl` (:5993, EXT at ~:6072-6105);
  - `normalize_union_case_value` (:5560);
  - `dds_stream_normalize_pl_member` (:6356), where DISCARD becomes NPMR_DISCARD.
- Leaves return DISCARD before advancing: `normalize_string` (:4926) returns before `*off += sz`, and `normalize_enumarray` (:5092) and `normalize_bitmaskarray` (:5155) return mid-loop. So normalize couldn't continue even if a caller wanted it to.
- idlc never puts TC on aggregates:
  - `set_try_construct` (`src/tools/idlc/libidlc/src/libidlc__descriptor.c:568-622`) returns early for everything except bounded strings, bounded sequences, enums and bitmasks;
  - union cases of struct or union type get no TC (:1330-1352).
- The typebuilder behaves the same way: `get_type_flags` (`src/core/ddsi/src/ddsi_typebuilder.c:1265-1297`).

**Op encoding.** No new opcodes or bits. The existing TC bits gain new legal positions.

| Op | Bits | Meaning |
|---|---|---|
| `ADR\|EXT` (also optional, PLM-reached) | TYPE_TC (21/22) | Member mode, 00 or DEF. TRIM is invalid. |
| `ADR\|BSQ`, any subtype | TYPE_TC | Sequence mode. DEF: the over-bound check and containment of element failures. TRIM: the over-bound check only; not a containment point. |
| `ADR\|SEQ`, any subtype | TYPE_TC | Sequence mode, 00 or DEF: containment of element failures. New. TRIM has no effect on an unbounded sequence, so it is never emitted. |
| `ADR\|ARR`, any subtype | TYPE_TC | Array member mode, 00 or DEF. New. |
| `ADR\|SEQ/BSQ/ARR`, subtype STU/UNI | SUBTYPE_TC (13/14) | Element mode for aggregate elements, 00 or DEF. New. Leaf subtypes keep today's meaning. For nested collections the inner ADR's TYPE_TC is authoritative (libidlc :1804-1828). |
| `JEQ4\|STU`, `JEQ4\|UNI` | TYPE_TC (`DDS_OP_TYPE_FLAGS_MASK`, shared with JEQ4) | Union case mode. These cases have no ADR, so the TC sits on the JEQ4. |

`DDS_OP_FLAG_EXT` (bit 23) is untouched; `op_type_external` (:927) tests only that bit.

**Topic-key context (path-dependent).** Add `bool in_key` to `struct normalize_state` (:236-254), next to `outside_key`. One helper set, used by both normalize and read:

```c
struct construct_ctx { bool in_key; bool outside_key; };
static inline struct construct_ctx construct_ctx_enter_adr (struct construct_ctx c, uint32_t insn);
static inline struct construct_ctx construct_ctx_enter_arm (struct construct_ctx c, uint32_t uni_insn);
static inline bool construct_ctx_may_contain (struct construct_ctx c, enum cdr_data_kind k, uint32_t insn);
```

- `enter_adr` replaces the logic at `stream_normalize_adr` :6116-6124:
  - a non-key EXT/SEQ/BSQ/ARR sets `outside_key` and clears `in_key`;
  - a KEY op with `!outside_key` sets `in_key`.
- `enter_arm` replaces `normalize_uni` :5642-5643: a keyed discriminator sets `outside_key` and clears `in_key` for the arm.
- `may_contain` returns false when any of these holds:
  - `k != CDR_KIND_DATA`;
  - `(insn & DDS_OP_FLAG_KEY) && !c.outside_key`;
  - `c.in_key && !c.outside_key`.
- For a member with its own ADR, `may_contain` is evaluated after `enter_adr`, so that a member without `@key` in a keyed struct on the topic key may contain.
- Example: in `struct T2 { @key U u; }` the EXT op sets `in_key`, the discriminator isn't a key, so at `JEQ4|STU` `in_key` is still true and the case is not a containment point. The sample is discarded, as it is in the CDR_KIND_KEY path.
- For a top-level union topic type, `in_key` is false and cases may contain.
- A struct with `@key` members outside the topic key needs no exception: `outside_key` is already set there, so its members may contain, `@key` or not.

**Topic-key leaves (O1, D7, commit 4a).** `may_contain` covers aggregates only. A topic-key enum or bitmask leaf with USE_DEFAULT (or TRIM, which acts like it for enums today) still patches a default into the key at edc118d97, so two instances can merge. A bounded key string is cut to its bound (TRIM) or emptied (USE_DEFAULT), with the same result: "abcdeX" and "abcdeY" become one instance in a reader with `@key @try_construct(TRIM) string<5>`.
- Change: in `read_normalize_enum_tryconstruct` (:4788), `read_normalize_bitmask_tryconstruct` (:4856), `normalize_enumarray` (:5092) and `normalize_bitmaskarray` (:5155), a failing value whose leaf is in the topic key returns DISCARD without consulting `tryconstruct_mode`.
- Strings and sequences follow the same rule, with the same predicate:
  - `normalize_string` and `normalize_wstring` beyond the bound: for a member (`:6034`, `:6040`), for an element of an array or sequence (`:5306-5362`, with the element's TryConstruct), and in the optimized key path (`:6728-6729`);
  - `normalize_seq` beyond the bound (`:5452-5464`), which today accepts the sequence and leaves it to read to cut or empty it.
  - Key extraction (`:7245`, `:7254`, `:7388`, `:7398`) shortens such strings once more, because their length in the CDR is left as it was. It only sees normalized keys, so these branches become dead. The commit replaces them by an assert that the length is within the bound.
- The bitmask half builds on WP-E's reader rule (CON-1, Table 18): a non-key bitmask is masked to the named bits and never fails, whatever its TryConstruct. Keys and discriminators stay strict, and only those can fail.
- "In the topic key" is WP-E's leaf predicate (`normalize_in_topic_key`, the LEAF_TOPIC_KEY role of integration C7), plus `in_key && !outside_key` from `construct_ctx` only where there is no ADR flag to look at: the discriminator and JEQ4 cases without an ADR. For other leaves that term would be wrong: a member without `@key` in a keyed struct on the topic key does not act as a key. Under `CDR_KIND_KEY`, including the optimized key path `stream_normalize_key_impl` (:6711), every leaf is a key leaf.
- Discriminators: a discriminator in the topic key gets the same rule in `read_normalize_uni_disc` (:5482). That is the `@key` discriminator of a union topic, and the discriminator, marked or not, of any union that is itself on the topic key (K.1). All others keep their TryConstruct, also a `@key` discriminator of a union outside the topic key, whose op carries FLAG_KEY as well. Take the role from the state on entry to the union, before `enter_arm` (C7).
- Read needs no change: a DISCARD never reaches read, non-key enum leaves keep today's patching (except the value of an optional member, which becomes absent: R10), and non-key bitmask leaves are masked in place (WP-E).
- This is a behaviour change, but only for invalid key values from foreign or raw sources (`dds_writecdr`, PSMX), because the matcher already refuses writer types that could send them.
- The annotations stay legal on key members, and idlc keeps accepting them: outside the topic key the same struct uses them as usual. They only have no effect inside the topic key.

**Normalize: record and continue (resumable leaves only)**

Add `bool *tc_failed` and `bool check_only` to `normalize_state`.

1. **Leaves.** With `st->tc_failed != NULL`, a member or element leaf that would return DISCARD sets `*st->tc_failed = true`, completes every ERROR check and byte swap for the value, advances, leaves the bytes unpatched, and returns SUCCESS.
   - Sites:
     - `normalize_string` and `normalize_wstring`: all checks already precede the decision, so move `*off += sz` before it;
     - `read_normalize_enum_tryconstruct` (:4788), but only on member and element paths;
     - `normalize_enumarray`: continue the loop;
     - the BSQ over-bound DISCARD in `normalize_seq` (:5429-5466): normalize all `num` elements and record.
   - Bitmask leaves need no recording. With WP-E's masking a non-key bitmask never fails. The strict positions are discriminators, which never record (2), and the topic key, where no containment point is active.
   - When `tc_failed == NULL`, the behaviour is unchanged.
2. **Discriminators never record.** `read_normalize_uni_disc` (:5482) calls `read_normalize_enum`/`read_normalize_bitmask` with `for_subtype=true` (:5521). Normalize can't continue after an invalid discriminator, because `find_union_case` (used in `normalize_uni` :5634-5660) would select a wrong case or none. Give `read_normalize_enum` an explicit `bool resumable` parameter: `false` from `read_normalize_uni_disc` and from the mutable-union discriminator path, `true` elsewhere. With `resumable == false` it returns DISCARD as today, whatever `tc_failed` is. `read_normalize_bitmask` never records, so it needs no such parameter; WP-E's `strict` covers it.
3. **Unresumable DISCARD propagates through containment points** (D6). A containment point never catches a DISCARD returned by its child, so there is no resume at a DHEADER or parameter length. This keeps the SUCCESS invariant from §1: the bytes after an invalid discriminator are never left unswapped behind a SUCCESS. Today the only unresumable construction failure is an invalid DISCARD discriminator.
4. **Containment points.** These are the ops in the encoding table that carry USE_DEFAULT, where `construct_ctx_may_contain` holds. A BSQ with TRIM is not one: what its elements record goes to the flag of the enclosing containment point, or ends as a top-level DISCARD if there is none. The point sits at value level: in `stream_normalize_adr_impl` after `stream_normalize_adr` has handled optional presence or parameter headers, in `normalize_union_case_value`, and per element in `normalize_seq_arr_body`.
   - Each point runs its child with `st1.tc_failed = &f` (local `bool f = false`) and returns SUCCESS.
   - If `f` is set, the value is defaulted at read time; nothing is patched.
   - Nested points contain first, so the outer point sees nothing.
   - Failures inside a value that has already failed are irrelevant, because the whole value is defaulted.
5. **ERROR is never contained.** Structural checks keep failing hard inside a contained value.

**Sequence semantics**
- All `num` received elements take part, also those beyond `bound` (CON-3, §2.2). Table 17 makes the result depend on whether "an element of O2" can be constructed, and O2 is the received sequence.
- BSQ/SEQ TYPE_TC USE_DEFAULT: over-bound, or an element failure the element doesn't contain, gives `[]`.
- BSQ TYPE_TC TRIM:
  - over-bound keeps the first `bound` elements;
  - an element failure the element doesn't contain propagates out of the sequence, as under DISCARD, wherever the element is (D5). Table 11 limits TRIM to failures caused by the length of the collection.
- SEQ (unbounded) TRIM: never over bound, so TRIM has no effect. An element failure propagates, as under DISCARD.
- "Propagates" means: to the containing member's mode, or to the enclosing sequence's element mode for a nested sequence. A USE_DEFAULT struct member that holds the TRIM sequence is defaulted; without any containment point the sample is dropped.
- Element TC USE_DEFAULT (SUBTYPE_TC for STU/UNI, the inner TYPE_TC for nested collections): only that element is defaulted.

**Array semantics**
- ARR TYPE_TC DEF (member mode): an element failure the element doesn't contain defaults the whole array.
- SUBTYPE_TC DEF (element mode): per-element containment.

**Read side: R3 (D1)**

Today read re-derives leaf decisions from patched CDR (for example `dds_stream_read_seq` :3487-3500). That can't work for aggregates. Add:

```c
static bool dds_stream_value_construct_fails (const dds_istream_t *is,
    const struct dds_cdrstream_desc_mid_table *mid_table,
    const uint32_t *ops, uint32_t insn, struct construct_ctx ctx);
```

- **Entry at value level.** The hook is called after the read side has consumed optional presence or parameter headers (`dds_stream_read_adr` :3934-3990), at the same level as the containment point in normalize. So `scope` isn't needed.
- **State it builds.** A `normalize_state` with:
  - `data` = `is->m_buffer` (no writes);
  - `size` = `is->m_size`;
  - `bswap = false`, `check_only = true`;
  - `cdr_kind = CDR_KIND_DATA` (containment exists only there);
  - `xcdr_version` and `max_align_lg2` from `is`;
  - `in_key` and `outside_key` from `ctx`;
  - `normalize_flags = 0`;
  - a local `tc_failed`;
  - dummy `sequence_element_size` and `empty_sequence_budget`, as `dds_stream_normalize_data` sets them.

  It then runs the same value normalizer that the containment point used: the EXT target, `normalize_union_case_value`, the element body, or the whole collection.
- **`size` may differ but the decision can't.** Under XCDR2 `is->m_size` can be looser than normalize's DHEADER-bounded `st->size`. Every check that compares against `size` is either a bounds check (already passed under the tighter bound) or belongs to a DLC scope that the value opens itself, where it re-reads the DHEADER. A debug build cross-checks this (§8 R1).
- **`normalize_flags`.** At edc118d97 they only turn SUCCESS into ERROR (:6229, :6326, :6832). For a sample that normalize accepted, a re-walk without them gives the same SUCCESS/DISCARD outcomes. Document this invariant next to `enum dds_stream_normalize_flags` (`dds_cdrstream.h:116`). If WP-P PTW-2 makes a flag produce DISCARD, pass `sertype->normalize_flags` (`dds__serdata_default.h:129`) through a new internal read entry used at `dds_serdata_default.c:816`.
- **Guarding writes.** `check_only` guards every write:
  - the TRIM and USE_DEFAULT stores in `normalize_string` and `normalize_wstring`;
  - the callers of `normalize_store_uint_value` at :4806 and :4869, which takes no state (assert there);
  - WP-E's bitmask masking.
- **Idempotence.** Leaf patches are idempotent (a TRIM'd string keeps its original length, so it takes the same branch again), and recorded failures are unpatched. So the re-walk sees exactly the failures normalize recorded.
- **Read-side key context.** Thread `struct construct_ctx` through `dds_stream_read_impl` (:4373), `dds_stream_read_adr` (:3934), `dds_stream_read_uni` (:3882), `dds_stream_read_union_case_value` (:3721), `dds_stream_read_seq` (:3468), `dds_stream_read_arr` (:3633), `dds_stream_read_pl_member` (:4244) and `dds_stream_read_xcdr1_pl` (:4274). These are internal statics, so there is no API change. Update it with the same `construct_ctx_enter_*` helpers.

| Caller | On failure |
|---|---|
| `dds_stream_read_adr`, EXT | Default the member (`dds_stream_skip_adr_insns_default` path) and skip with the structure-only skip functions. |
| `dds_stream_read_union_case_value` | `dds_stream_default_union_case` (:2054), keeping the discriminator, then skip. |
| `dds_stream_read_seq` | `initialize_sequence`, then `dds_stream_skip_sequence` (:7520). For an element-mode point, default that element. |
| `dds_stream_read_arr` | Default all elements (member mode) or the one element (element mode). |
| Optional member, any type | The member becomes absent (R10, decided 2026-12-12). This includes an optional bounded string, bounded wide string, bounded sequence or enum with its own USE_DEFAULT, which used to be present with the default value of its type: normalization records its failure in the member and leaves the value as received, and reading leaves the member absent. A bitmask is masked, not defaulted, so it stays present. |

The structure-only skip functions are valid because contained values are always fully normalized. Print (`prtf_*`) and `dds_stream_extract_key_from_data*` need no change: print shows the raw bytes, and key paths never contain.

**Before and after** (IDL in §6)

| Writer sample → reader type | Before | After |
|---|---|---|
| `OutW{in:{"abcdefg",5},g:7}` → `OutR` | dropped | `{in:{"",0},g:7}` |
| `["ab","abcdef"]` → `@try_construct(USE_DEFAULT) sequence<string<3>,4>` | dropped | `[]` |
| `["a","b","c","d","e"]` → `@try_construct(TRIM) sequence<string<3>,4>` | `["a","b","c","d"]` | unchanged |
| `["a","b","c","d","toolong"]` → same | dropped | dropped (unchanged, CON-3) |
| `["a","toolong","c"]` → same | dropped | dropped (unchanged, D5) |
| `["a","toolong"]` → `@try_construct(TRIM) sequence<string<3> >` (unbounded) | idlc error | dropped: TRIM has no effect here |
| `{["a","toolong"]}` → `@try_construct(USE_DEFAULT)` struct member holding a TRIM sequence | dropped | that struct member is defaulted |
| `sequence<@try_construct(USE_DEFAULT) InR>`, element 2 bad | dropped | element 2 becomes `{"",0}` |
| `UW{1:{"abcdefg",5}}` → `UR` (case USE_DEFAULT) | dropped | `{1:{"",0}}` |
| same inside `@key` EXT, or a case of a whole-union key `T2` | dropped | dropped (unchanged) |
| invalid DISCARD enum discriminator inside a USE_DEFAULT member, XCDR1 or XCDR2 | dropped | dropped (D6) |

**Ops validation.** In `dds_stream_get_ops_info*` (`ops_valid` at :218), mark these invalid:
- TYPE_TC TRIM or DEF\|TRIM on EXT, ARR, unbounded SEQ, `JEQ4|STU` or `JEQ4|UNI`;
- SUBTYPE_TC TRIM or DEF\|TRIM with STU/UNI subtype;
- ENU TYPE_TC_TRIM without DEF (ENU SUBTYPE likewise);
- a discriminator SUBTYPE_TC_TRIM without DEF.

BMK with TRIM is not marked invalid: WP-E's reader rule gives it a safe meaning (masked in non-key data, DISCARD in strict positions), and WP-E's tests build such ops by hand. No front end emits it.

DEF\|TRIM stays REJECT for final enums. idlc never emitted any of these. (11.1.0, the first release with these bits, neither: its `set_try_construct` has the same cases.) The typebuilder did emit ENU and BMK TRIM and TRIM discriminators for dynamic, XML or discovered types (`ddsi_typebuilder.c:880-898` copies the member TC to non-final enums and to bitmasks), but those ops are built at run time and no longer are after UNION-4 (§2.3).

##### 2.2 CON-3/CON-4: separate collection and element TryConstruct

**Sequences: no change.** CON-3 is decided for the behaviour that `normalize_seq` (:5429-5466) already has.
- TypeObject and ops are already separate (`elem_try_construct`, `tree.h:281`; `annotation.c:1097`; libidlc :1804-1828).
- The rule: an element of the received sequence that cannot be constructed and has DISCARD fails the sequence, also when it lies beyond what TRIM keeps.
  - Table 17 speaks of "an element of O2", and O2 is the received sequence, not the trimmed one.
  - Table 11 limits TRIM to failures caused by the length of the collection. A bad element is a different failure.
  - It also makes the result independent of element order. Reader `@try_construct(TRIM) sequence<string<3>,3>`: `["toolong",a,b,c]` and `[a,b,c,"toolong"]` are both dropped. Ignoring elements beyond the bound would deliver the second and drop the first. That alternative is rejected.
- How the code does it: `normalize_seq` passes the full `num` to `normalize_seq_arr_body` (:5287), so every element is checked with its own mode. An element that USE_DEFAULT or its own TRIM repairs does not fail the sequence, wherever it is.
- Existing tests already pin the rule: rows "5b" (enum) and "5f" (string) of `ddsc_cdrstream, tryconstruct` (`cdrstream.c:6166`, :6174) expect DISCARD for a bad element beyond the bound. The rotated pair is added (§6).
- No read change beyond the CON-2 hook: `dds_stream_read_seq` reads `bound` elements and skips the rest (:3487-3500).

**Arrays: root causes**
1. `parse_declarator` (`src/tools/idlc/libidl/src/parser_impl.c:1369-1401`) has no annotation slot before the dimensions.
2. `get_array_element_flags` (`src/tools/idlc/libidl/src/descriptor_type_meta.c:569-594`) copies the member or case TC into the element flags. Through a typedef, the alias element is DISCARD.
   - `get_struct_member_flags` (:469-494) and `get_union_case_flags` (:545-556) publish the same TC on the member, whether or not the declarator is an array. So TRIM ends up on an array member, where Table 11 leaves it unspecified.
3. libidlc array emission (:1934-1994) takes SUBTYPE_TC from the member, case or sequence-element TC (:1983-1993) and never sets TYPE_TC on ARR. For a typedef'd array that contradicts the published alias element flags: probe `typedef string<4> SA[2]; @try_construct(USE_DEFAULT) SA t;` publishes alias element DISCARD, yet the ops are `ARR|BST|SUBTYPE_TC_DEF`.
4. The typebuilder TK_ARRAY (`ddsi_typebuilder.c:937-955`) ignores `element_flags`, sets the ARR TC to DISCARD, and gives the elements the member TC.
5. Dynamic and XML arrays have `element_flags` fixed at DISCARD (`ddsi_dynamic_type.c:571`).

**Principle.** Ops follow the TypeObject:
- ARR TYPE_TC comes from the member, case or sequence-element mode at the array's position;
- SUBTYPE_TC (or the inner collection's TYPE_TC) comes from the array's `element_flags`.

One compatibility mapping, defined once and applied in libidlc and the typebuilder: **TRIM at an array position means element TRIM.** The array's own TC becomes DISCARD, and an element mode of DISCARD becomes TRIM (an explicit USE_DEFAULT element is kept).
- It covers:
  - types published by code that older idlc generated (member TRIM, element TRIM);
  - typedef'd array members and cases (`TypeBuilderTypes.idl:586`, :599) and sequence elements (`sequence<@try_construct(TRIM) t56_bstring_arr, 1>`, :678), where idlc has no element flag to set (D8);
  - dynamic and XML types (member TRIM, element DISCARD).
- In every one of these cases it keeps today's behaviour. 1.3 gives TRIM no meaning on an array, so this is the only reading that leaves deployed types working.
- For a nested array (an array whose element type is itself a typedef'd array) it applies again at the inner level, until it reaches the innermost element.

**IDL mapping of a member annotation on an anonymous array (D3, decided).**
- USE_DEFAULT and DISCARD: the annotation sets the member flags and, unless the declarator carries its own annotation, also the array element flags, exactly as today. This keeps those TypeObjects byte for byte.
- TRIM: the annotation sets the element flags only, and the member is published as DISCARD. TRIM is never more than "trim the bounded element", so the member flag adds nothing.
- The declarator form overrides the element mode. In `@try_construct(TRIM) T w @try_construct(X) [N]` the declarator's X wins for the elements and the member is DISCARD.
- With several declarators the rule applies to each one: in `@try_construct(TRIM) string<4> a, b[2];` member `a` keeps TRIM, and `b` gets DISCARD with element TRIM.
- Typedef'd arrays have no element flag at the point of use: the array's element flags belong to the alias. USE_DEFAULT then means the whole array. For TRIM see D8.

| Declaration | Member / element flags | Ops | One bad string |
|---|---|---|---|
| `@try_construct(USE_DEFAULT) string<4> a[2]` | UD / UD (unchanged) | `ARR\|TYPE_TC_DEF\|BST\|SUBTYPE_TC_DEF` | that element becomes "" (unchanged) |
| `string<4> e @try_construct(USE_DEFAULT) [2]` | DISCARD / UD | `ARR\|BST\|SUBTYPE_TC_DEF` | that element becomes "" |
| `@try_construct(USE_DEFAULT) string<4> w @try_construct(DISCARD) [2]` | UD / DISCARD | `ARR\|TYPE_TC_DEF\|BST` | whole array becomes `["",""]` |
| `@try_construct(USE_DEFAULT) InR b[2]` | UD / UD (unchanged) | `ARR\|TYPE_TC_DEF\|STU\|SUBTYPE_TC_DEF` | before: dropped; after: `b[i]={"",0}` |
| `typedef string<4> SA[2]; @try_construct(USE_DEFAULT) SA t` | UD / alias DISCARD (unchanged) | `ARR\|TYPE_TC_DEF\|BST` (was `SUBTYPE_TC_DEF`) | whole array (was one element) |
| `@try_construct(TRIM) string<4> a[2]` | DISCARD / TRIM (was TRIM / TRIM; TypeId changes) | `ARR\|BST\|SUBTYPE_TC_TRIM` (unchanged) | trimmed (unchanged) |
| `string<4> a @try_construct(TRIM) [2]` | DISCARD / TRIM, the same TypeObject as the row above | same | trimmed |
| `typedef string<4> SAT @try_construct(TRIM) [2]; SAT x` | DISCARD / alias TRIM | same | trimmed |
| `@try_construct(TRIM) t52_seq_array trimmed` (typedef'd array) | TRIM / alias DISCARD (unchanged), with a warning (D8) | inner BSQ TYPE_TC_TRIM by the mapping (unchanged) | trimmed (unchanged) |

For existing IDL this gives:
- One change at run time: the typedef'd-array USE_DEFAULT row. That is the CON-4 fix: the ops now do what the TypeObject publishes.
- One change in the published types: TRIM on an anonymous array member or case. The ops stay the same.

**Changes**
- **libidl.**
  - `struct idl_declarator` (`tree.h:313`) gets an appended field `IDL_ANNOTATABLE(enum idl_try_construct) elem_try_construct;`. Appended so the idlcxx plugin keeps working; libidl allocates the nodes.
  - In `parse_declarator`, after the identifier: on `@`, call `parse_annotation_applications` (:280), require `[` next, and apply the annotations to the declarator with `idl_annotate`. The same works for `typedef T A @try_construct(X) [N];`.
  - `annotate_try_construct` (`annotation.c:1066-1131`) gets an `idl_is_declarator` branch, with the error "@try_construct on a declarator requires array dimensions" if there are none.
  - Whether TRIM is allowed depends on the element type (§2.3), and that is not known there: the declarator is parsed before the member, case or typedef that holds the type is created. So check it right after `idl_create_member` (`parser_impl.c:1578`), `idl_create_case` (:1908) and `idl_create_typedef` (:1486).
  - The TRIM branch of `annotate_try_construct` (:1117-1124) already looks through typedef'd arrays, because `idl_unalias` (`tree.c:350`) follows an array typedef to its element type. It therefore accepts `@try_construct(TRIM) SA x` today, and keeps doing so.
  - Typedef'd arrays (D8, recommended): in the same branch, walk the aliases of `ts`; if one of them is an array (`idl_is_alias (t) && idl_is_array (t)`), emit a new warning, `IDL_WARN_TRIM_TYPEDEF_ARRAY` in `processor.h:63-71`, with `-Wno-trim-typedef-array` in `config_warning` (`idlc.c:521-542`). This covers members, cases and sequence elements; the check for declarators above gives the same warning. The text names the fix: put the annotation in the typedef, as in `typedef string<4> SA @try_construct(TRIM) [2];`.
  - One new helper gives the two modes for an array declarator: the position mode and the element mode after the rules above. Both `descriptor_type_meta.c` and libidlc call it, so TypeObject and ops cannot drift apart.
- **`src/tools/idlc/libidl/src/descriptor_type_meta.c`.**
  - `get_struct_member_flags` (:469) gets the declarator as an extra argument. `add_struct_member` already has it as `decl` (:931, call at :935). If `idl_is_array (decl)`, it publishes the position mode, so TRIM becomes DISCARD.
  - `get_union_case_flags` (:545, called at :969) does the same with `_case->declarator`.
  - `get_array_element_flags` (:569) returns the element mode: the declarator's annotation when present, for typedefs too; otherwise the member or case annotation. Its three callers (:291, :299 for plain arrays, :1140 for hashed ones) don't change.
  - `has_non_plain_annotation` (:192) already ignores try_construct, so an annotated array still gets a plain-collection TypeIdentifier.
  - `get_sequence_element_flags` (:558) doesn't change.
- **libidlc.**
  - Array emission (:1934-1994): SUBTYPE_TC from the element mode and TYPE_TC from the position mode, from the same helper and after the TRIM mapping. For a typedef'd array, the element mode is the typedef declarator's (alias element flags).
  - Inner sequences of arrays (:1804-1828) take TYPE_TC from the array element mode.
  - `set_try_construct` (:568-622) gains STRUCT, UNION, ARRAY and unbounded SEQUENCE, all DEF only. TRIM on an unbounded sequence has no effect and is not emitted (D5). It also applies to EXT members and to STU/UNI union cases (:1330-1352).
- **Typebuilder.**
  - TK_ARRAY: elements get `typebuilder_tc_for (element_flags, …, ROLE_ELEMENT)` and the ARR op gets the position TC, both after the TRIM mapping.
  - Nested arrays: an array of a typedef'd array keeps the inner array as a separate ARR op, with an XCDR2 DHEADER per level as the spec requires, and its own try-construct settings per level (WP-A, decided 2026-12-14). *History:* during implementation the arrays stayed flattened, with the innermost element mode that is not DISCARD, because nesting changes the XCDR2 bytes; checking other vendors (§5.3) showed that the flattened bytes are the wrong ones.
  - `external_type_args` (:79-120) gains `tc`.
  - `get_type_flags` (:1265-1297) emits TC for EXT, SEQ, BSQ, ARR and STU/UNI JEQ4 (`get_ops_union_case` :1543-1550).
  - The SEQ case (:913-920) keeps USE_DEFAULT for unbounded sequences, and drops TRIM.
- **Dynamic types and XML (documented Cyclone extension; 1.3's TypeDescriptor and XSD have no element-level TC).**
  - `ddsi_dynamic_type_set_try_construct` (`ddsi_dynamic_type.c:1272-1322`) accepts TK_ARRAY and sets `element_flags`.
  - The public wrapper `dds_dynamic_type_set_try_construct` (`src/core/ddsc/src/dds_dynamic_type.c:457-471`) adds `case DDS_DYNAMIC_ARRAY`.
  - dyntypelib adds `arrayElementTryConstruct` next to `arrayDimensions`. A member can be both a sequence and an array, so the name must differ from `elementTryConstruct` (`dyntypelib.c:305-314`). `print_type.c:57-80` prints it.
  - A member `tryConstruct` keeps its current TypeObject (element DISCARD unless `arrayElementTryConstruct` is given). Under the TypeObject-following ops, USE_DEFAULT on an XML or dynamic array member now defaults the whole array; TRIM keeps its old element meaning through the mapping.
  - To get the same TypeObject as idlc for `@try_construct(TRIM) string<4> a[2]`, use `arrayElementTryConstruct="trim"` in XML or `dds_dynamic_type_set_try_construct` on the array type.

**Sequence before and after:** see the §2.1 table (rows 3-7).

##### 2.3 UNION-4: reject disallowed TRIM, handle allowed TRIM correctly

**The rule.** A TRIM TryConstruct is valid on a member, case or element iff its unaliased type is one of:
- STRING8 or STRING16 (bounded or not);
- SEQUENCE or MAP;
- an ARRAY whose innermost element is one of those (the §2.2 mapping).

Not valid:
- **BITMASK (decided).** Under CON-1 Variant A a non-key bitmask is masked whatever its TryConstruct, and in keys and discriminators masking is wrong, so TRIM would have no meaning anywhere. idlc already rejects it, because `idl_is_bounded` (`tree.c:939-949`) covers only strings and sequences. The dynamic API and XML start rejecting it.
- A discriminator may only be DISCARD or USE_DEFAULT.

**TRIM on arrays in received types.** The verifier accepts TRIM on an array whenever the innermost element is trimmable. It must not require the member flags and the element flags to agree:
- for `typedef string<4> SA[2]; @try_construct(TRIM) SA x;` today's idlc publishes 0x0003 on the member and 0x0001 on the alias element (probe, §1);
- code generated before and after the update publishes different member flags for the same anonymous array (§2.2).

With D2(0) this needs no code, because no member TRIM is refused. Under any other D2 option it is a condition on the check.

**Root cause**
- `xt_valid_member_flags` (`ddsi_typewrap.c:1575-1625`) only rejects a TC of 00. For discriminators (:1607-1613) TRIM (T1|T2) passes.
- The dynamic API accepts TRIM on a member of any kind (`ddsi_dynamic_type_member_set_try_construct`, `ddsi_dynamic_type.c:1291`; test `dynamic_type.c:715`: TRIM on an int32 case, expected OK).
- At run time a TRIM enum discriminator restricts representations (:1265-1271) and then acts like USE_DEFAULT in some paths and REJECT in others. The report's example misreads 70000 as 4464.

**Changes**
1. **Received TypeObjects.**
   - `xt_valid_member_flags`, case `MEMBER_FLAG_UNION_DISC`: `(flags & (T1|T2)) == (T1|T2)` → `DDS_RETCODE_BAD_PARAMETER`, whatever `allow_invalid_try_construct` says (that option is for the 00 encoding, VAL-1, which stays as it is).
   - Member TRIM stays lenient in validation and in assignability: no matcher refusal (D2; this departs from the checked result's preferred 2(b), see there). Construction happens at the reader's side. A refusal would only ever hit deployed remote readers, whose own runtime does the constructing. It would also be inconsistent, because the equivalence early-outs (`ddsi_typewrap.c:3807`, :4995) skip it.
2. **Dynamic API.**
   - `ddsi_dynamic_type_member_set_try_construct` and `_type_set` return `DDS_RETCODE_BAD_PARAMETER` eagerly, based on the unaliased member or element kind and the discriminator rule.
   - The public wrappers (`dds_dynamic_type.c:457-471`, :537-551) store the error in `type->ret`, which is sticky: the whole dynamic type becomes unusable. Document this at `dds_public_dynamic_type.h:395-414` and :630-648.
   - dyntypelib passes the error on as a load error (`dyntypelib.c:199`, :402-407, :637-680).
3. **Typebuilder.** `get_tc` (:754) becomes `typebuilder_tc_for (flags, type, role)`, which never fails:
   - invalid TRIM maps to DISCARD;
   - TRIM at an array position follows the §2.2 mapping.

   `ddsi_topic_descriptor_from_type` therefore still works for readers and writers built from discovered types. A deployed peer's reader type with TRIM on an enum used to act as USE_DEFAULT in some paths; locally it now acts as DISCARD. TRIM on a bitmask also becomes DISCARD in the ops; a non-key bitmask is masked either way (WP-E).
4. **idlc.**
   - Disallowed settings are already errors (`annotate_try_construct` requires bounded trimmable types).
   - Newly accepted: TRIM on unbounded strings and sequences, which 1.3 allows.
     - In both cases the TypeObject carries TRIM and the ops carry nothing: there is no length failure to contain, and an element failure inside the sequence propagates (D5).
   - TRIM on a bitmask stays an error. No change.
   - idlc's C generator doesn't support maps, so maps are out of scope.
5. **Runtime.**
   - Ops validation (§2.1).
   - Remove `TC_TRIM` from the representation restriction at :1265-1271.
   - The matcher helpers `xt_try_construct_is_use_default` (:3919) and `t1_disc_use_def` (:4216) need no change.
   - Bitmasks need nothing here. WP-E owns the reader rule, and its "TRIM in a strict position acts as DISCARD" remains as a guard.

**Before and after**

| Case | Before | After |
|---|---|---|
| TRIM E2 discriminator vs E3 writer (report) | matches, misreads | received: type invalid; local dynamic/XML: BAD_PARAMETER at set or load time |
| `@try_construct(TRIM) long m` (dynamic or XML) | accepted | BAD_PARAMETER / load error |
| `@try_construct(TRIM)` on a bitmask member (dynamic or XML) | accepted; unknown bits zero the value | BAD_PARAMETER / load error |
| deployed peer's writer *or reader* type with `long m` or a bitmask TRIM | matches | still matches |
| received array member with TRIM, element flags TRIM or DISCARD | valid | valid; both build element TRIM ops |
| discovered type with enum TRIM used locally via typebuilder | ENU TRIM ops | DISCARD ops |
| `@try_construct(TRIM) string s` / `sequence<long> q` in idlc | error | accepted, no effect |

##### 2.4 UNION-11: an omitted appendable case under XCDR1

**Root cause.** `union_case_may_be_omitted` (`dds_cdrstream.c:1005`) requires XCDR2. The comment at :1000-1004 assumes only a DHEADER can bound the union. The omission is detected in `stream_normalize_delimited_members` (:6216, union check at :6240), which sets `uni_case_may_be_absent`, and in `normalize_uni` (:5634-5660, `*off == st->size`).

Under XCDR1 the DLC scope is still exactly bounded. `dds_stream_get_ops_info1` (:1390) clears XCDR1 at a DLC unless `in_xcdr1_delimited_scope` (:1476-1479). That flag holds only for:
- the top-level type;
- a value behind an XCDR1 optional parameter header;
- a PL member;
- an appendable base, which shares its enclosing bound (:1444).

A non-optional EXT member drops XCDR1 even at the tail (`FT`, `AT` = 0x4). On the read side, `is->m_size` has the same bound:
- `dds_stream_read_xcdr1_pl` sets `is1.m_size = param_len` (:4274-4300);
- `dds_stream_read_adr` rebases optional members (:3935-3990);
- at the top level, serdata excludes encapsulation padding (`dds_serdata_default.c:382-394`, :601-604).

So `union_case_omitted` (:1015) works unchanged.

**Change.** Drop the XCDR2 condition. Rewrite the comment to list the four XCDR1 bounds.
- Before: `SW{u:{_d:3},g:7}` → `SR` under XCDR1 gives ERROR.
- After: SUCCESS, and read gives `d=3 c=0 g=7`. The same holds for an optional member and a top-level union.

**Where omission can't be detected.** In XCDR1 appendable unions in unbounded positions. `get_ops_info` already drops XCDR1 there, so representation negotiation refuses an XCDR1-only writer, and no new matcher code is needed.
- Document in `dds_opcodes.h` the invariant that an XCDR1 delimited scope is always one of the four bounded positions.
- Optionally, AGG-7 (WP-D/WP-U) passes the negotiated representation into the type check for a clearer log reason.

**Padding (D4).** RTI and XTypes 1.1 writers pad XCDR1 parameter lengths to 4. After an octet discriminator with an omitted case, 3 bytes remain.
- With exact detection, a reader case of 4 bytes or more gives ERROR, as today.
- A reader case of 1-3 bytes reads a pad byte as its value and gives SUCCESS. That is pre-existing, and it is documented.
- Cyclone writers on this branch write exact lengths (64a620aa7, `dds_cdrstream_write.part.h:894-925`), and deployed Cyclone never sent XCDR1 for these shapes.

#### 3. Shared infrastructure

- **`struct construct_ctx` and its helpers** (§2.1). Used by normalize (replacing :5642-5643 and :6116-6124), by the read path, and by `dds_stream_value_construct_fails`. The key predicate in `construct_ctx_may_contain` follows the same definition of "acts as a key" as WP-K (K.1). WP-E CON-1 lands first with a leaf predicate and a `strict` parameter on the bitmask functions; `construct_ctx` then feeds that predicate.
- **`normalize_state` gains** `in_key`, `tc_failed` and `check_only`. `read_normalize_enum` gains `resumable`.
- **`normalize_seq_arr_body`** hosts per-element containment (CON-2). Its signature doesn't change.
- **`dds_stream_value_construct_fails`**, reusing the normalize routines.
- **Typebuilder `typebuilder_tc_for (flags, type, role)`**, with role member, element, discriminator or array position. It holds the TRIM-validity rule and the array mapping, so it is shared by CON-2/3/4 and UNION-4.
- **The libidl helper for array modes** (§2.2), used by `descriptor_type_meta.c` (shared with idlcxx) and libidlc.
- **`xt_tc_valid_for (const struct xt_type *t, uint32_t flags, role)`** in `ddsi_typewrap.c`, shared by the discriminator validation, the dynamic API and dyntypelib.
- **WP-P PTW-2** edits `appendable_required_tail` (:6183) and `stream_normalize_delimited_members` (:6216-6266), the same hunk as UNION-11 (:6240). Rebase order: whichever lands second. WP-P must preserve the `normalize_flags` invariant (§2.1) or plumb the flags into read.

#### 4. Wire and compatibility analysis

**Bytes on the wire.** No change. Writers are untouched. UNION-11 only accepts what exact-length writers send.

**TypeObjects, TypeIdentifiers, hashes**
- CON-2, CON-3 (sequence), UNION-11: no change.
- UNION-4: no new flag values. New IDL (unbounded TRIM) previously didn't compile.
- CON-3/4, member USE_DEFAULT or DISCARD on an array: no change for any IDL that compiles today. Other new TypeObjects come only from the new declarator syntax.
- CON-3/4, **TRIM on an anonymous array member or case (D3): the TypeIds change.**
  - The member flags in the Minimal and Complete struct or union TypeObject go from 0x0003 to 0x0001. The array's own TypeIdentifier stays the same, because its element flags were TRIM already.
  - The new ids propagate to every type that contains the struct or union.
  - Ordinary assignability doesn't compare these flags, so a topic type that has such a member directly still matches.
  - `xt_is_strongly_assignable_from` (`ddsi_typewrap.c:3804-3818`) requires minimal equivalence unless the writer type is delimited, and a final struct is not (:3717-3747). Strong assignability applies to members (:4816) and collection elements (:4939, :4950).
  - So a topic stops matching between code generated before and after the update when a final type with such a member is nested in it in a strong position: as a member of a final or appendable struct, or as a collection element. idlc's default extensibility is final, so that is the common nesting.
  - Neither mode of WP-EQ's rule helps: the strict mode compares the published ids, and the relaxed mode doesn't erase try_construct flags.
  - Under `DISALLOW_TYPE_COERCION` the published ids must be equal, so there it also affects the top level.
  - The way back is to regenerate both sides. A type cannot keep the old id: no IDL in the update publishes TRIM on an anonymous array member.
  - No `.idl` file in the Cyclone, C++ and Python repositories uses TRIM on an array, except `TypeBuilderTypes.idl` (below). How many users do is unknown. The change is in the update anyway because the update already breaks ids in other places (REP-8, recursive types).
- Copying of USE_DEFAULT stays for the same reason. Publishing it on the member only would change `element_flags` in `PlainArray*ElemDefn`, with the same break, for a setting that does have a meaning on both the member and the element.
- **`TypeBuilderTypes.idl` (the only in-tree IDL with TRIM on arrays):**
  - `t52.f1`, `f3`, `f4`, `f5`, `f7` and `f8` (:591-598) are anonymous arrays of bounded sequences with a member TRIM. Their member flags become DISCARD and the element flags stay TRIM. `f2` and `f6` have no member annotation and don't change.
  - `t52_choice` case 0 (:586), `t52.trimmed` (:599) and the sequence element in `t56.f4` (:678) use typedef'd arrays. Their TypeObjects don't change; idlc warns for each (D8).
  - No test stores these ids: the typebuilder tests compare idlc output with typebuilder output built in the same run.
- PIDs, key hashes and instance identity: unaffected.

**Compiled ops ↔ library**

| Mix | Effect |
|---|---|
| Old idlc output, new library | Old descriptors carry TC only on BST, BWSTR, ENU, BMK, bounded BSQ, leaf ARR SUBTYPE_TC, leaf JEQ4 cases and discriminators. None of the newly invalid combinations, so `ops_valid` holds. Intended change: BSQ TYPE_TC DEF now contains element failures. BSQ TRIM behaves as before. Old typedef'd arrays keep SUBTYPE_TC_DEF, which is per-element behaviour. Arrays with a member TRIM have the same ops before and after. |
| New idlc output, old library | New bits are ignored: `op_type_external` tests bit 23 only, there is no flag validation, and `tryconstruct_mode` is consulted only for leaves and discriminators (probe c2main). Contained failures degrade to "drop". The only regression is the typedef'd-array USE_DEFAULT case: the new ops carry TYPE_TC_DEF instead of SUBTYPE_TC_DEF, so an old library drops where it used to default one element. Release note. |
| Typebuilder ops (Python, dynamic types, xmltype) | Built at run time by the same library, so always consistent. |
| TypeObject of `@try_construct(TRIM) string<4> a[2]` from the new idlc, turned into ops by an old library (a discovered type) | The old typebuilder takes the element mode from the member (`ddsi_typebuilder.c:937-955`), which is now DISCARD, so that local reader drops instead of trimming. Generated readers are not affected. Release note. |

**Behaviour changes to call out in release notes**
- XML and dynamic types:
  - TRIM on a discriminator, an enum, a bitmask, a primitive or an aggregate member is now rejected at set or load time (the report's f5 `types.xml` and the UNION-4 example fail);
  - errors in the dynamic API are sticky;
  - USE_DEFAULT on an XML or dynamic array member now defaults the whole array (use `arrayElementTryConstruct` for per element).
- Received types with a TRIM discriminator are invalid, so deployed peers whose dynamic or XML types carry one stop matching (decided).
- Typedef'd arrays with member USE_DEFAULT default the whole array.
- Changed TypeIds for TRIM on an anonymous array member or case, and which topics stop matching until both sides are regenerated.
- The new idlc warning for TRIM on a typedef'd array (D8). With `-Werror` it stops the build.
- What does not change: a bad element in a TRIM sequence still drops the sample (or fails the enclosing member), wherever the element is.

**Sertype.** `sertype_default_equal` and its hash include the ops (`dds_sertype_default.c:51-55`, :139), so new ops make a new local sertype. The effect is local only.

**Python (cdds-py)**
- `_xt_builder.py` never emits TRIM, and it emits DISCARD element flags and DISCARD discriminators, so its TypeObjects are unaffected. It would publish USE_DEFAULT for a field annotation named `default` (:1027-1030), but `annotations.py` has no function that sets one.
- `clayer/pysertype.c:856-860` builds ops through `ddsi_topic_descriptor_from_type` and normalizes (:195). There are no containment ops for DISCARD types.
- Python deserializes in Python. If the binding ever exposes TryConstruct, it also needs the read-side decision (D1).
- C22 probe (owner WP-C, integration C22). Inputs that newly pass normalize reach the Python deserializer: an omitted appendable case under XCDR1 (UNION-11), an absent key member in a union-topic case (R-1), and a defaulted or truncated case (UNION-5). Before the core commits that let these inputs through (WP-C 3, WP-K's R-1, WP-U 6a and 6b) are merged, read the three inputs with a cdds-py reader on a core that has them, written by a C writer on the same core (for UNION-11, a hand-built XCDR1 sample). If any of them fails, a cdds-py commit "Deserialize union and key inputs that normalize now accepts" ships in the update with those commits, with these cases as its tests; otherwise the probe becomes a cdds-py test.

**C++ (idlcxx).** Shares libidl, so the declarator syntax, the flag functions in `descriptor_type_meta.c` and the D8 warning apply to C++ too. C++ types with TRIM on an anonymous array change their TypeIds on regeneration, exactly like C types; other C++ TypeObjects are unchanged. The C++ runtime is separate; coordinate with its maintainers.

**Older Cyclone receiving our TypeObjects.** No new flag values. Element flags from the declarator form are ordinary 1.3 values.

#### 5. Maintainer decision points

D3 and D5 are decided, and so are CON-3 (elements beyond the bound count, §2.2) and "no TRIM on bitmasks" (§2.3). For D1, D2, D4, D6, D7 and D8 the recommendations were accepted on 2026-12-11.

**D1. How the read side learns that a value was defaulted**

| Option | Consequences |
|---|---|
| **R3** (recommended) | Check-only re-walk at each containment point. No API, ABI or serdata change. Needs `construct_ctx` threaded through about 9 internal read functions, plus the `normalize_flags` invariant. Cost is an extra walk only for annotated types. Not usable by external deserializers. |
| R1 | Normalize records the defaulted offsets in a side table kept with the serdata. A single walk, usable by bindings. Changes `dds_stream_normalize*`/`dds_stream_read*` (`dds_cdrstream.h:380-460`, :637), `dds_istream_t` (public) and `dds_serdata_default` (:388-404, :452-470, :811-816). |

**D2. UNION-4 for member TRIM on received types**

| Option | Consequences |
|---|---|
| **(0)** (recommended) Lenient validation, no matcher refusal; reject only in local construction APIs; typebuilder maps to DISCARD | Deployed peers keep matching. All local creation paths reject. |
| (b') Matcher refusal limited to reader members whose type can fail construction (enum, aggregate, collection), evaluated on the reader type alone | Only ever refuses deployed remote readers, whose own runtime constructs; protects nothing locally. |
| (a) Reject in validation | One invalid flag anywhere invalidates the whole type and its dependents. |

**(0) departs from the checked result.** The check preferred option 2(b): lenient validation, but refuse at matching any reader type that contains invalid TRIM, and refuse to build a reader from such a discovered type in the typebuilder. WP-C recommends (0) instead because:
- a matcher refusal protects nothing locally: local readers come from idlc, the dynamic API or XML, which all reject invalid TRIM after commit 2, so a refusal only ever hits deployed remote readers, whose own runtime does the constructing;
- the refusal would be inconsistent, because the equivalence early-outs (`ddsi_typewrap.c:3807`, :4995) skip the assignability walk;
- a typebuilder refusal would make `ddsi_topic_descriptor_from_type` fail for discovered types that deployed peers already use, where mapping to DISCARD keeps them working.

(b') above is the closest variant of 2(b). Your UNION-4 annotation endorses rejecting disallowed settings but doesn't pick between these, so this is yours to confirm.

Two points hold under every option:
- TRIM on an array with a trimmable innermost element is valid, and the member and element flags need not agree (§2.3).
- TRIM on a bitmask is disallowed, so local APIs reject it. Received types with it stay valid under (0); under (a) or 2(b) they would be refused like TRIM on an enum.

`AllowInvalidTryConstruct` relaxes none of these; it concerns only the 00 encoding (VAL-1).

**D3. Member annotation on an anonymous array.** **Decided:** USE_DEFAULT is copied into the element flags as today; TRIM goes on the element only and leaves the member at DISCARD; the declarator form overrides the element mode.
- USE_DEFAULT: copying keeps the TypeIds of existing IDL. 7.3.1.2.1.12 lets the annotation target an element or a member, so copying is a defensible reading. Rejected: setting the member flags only (the checked result's reading), because it changes hashes for a setting that has a meaning in both places (§4).
- TRIM: Table 11 gives it a meaning for strings, sequences and maps, not for arrays, so idlc must not publish it on the array member. This changes the TypeIds of such types, in the update.
- idlc and the XML front end still publish different element flags for the same member-annotated declaration (pre-existing; §2.2 gives the XML spelling that matches).

**D4. UNION-11 padding tolerance**: **Exact** (recommended) vs not-fit tolerance. Not-fit would let a 1-3 byte reader case read padding, and would accept truncated data as an omission.

**D5. TRIM sequence, element failure with DISCARD.** **Decided: propagate.** The failure goes out of the sequence member as if the member had DISCARD, because TRIM contains only length failures. It follows that TRIM on an unbounded sequence has no effect. USE_DEFAULT on the sequence member still gives `[]`. Rejected: `[]` under TRIM, and truncating before the failing element; both invent a meaning for TRIM.

**D6. Unresumable failure (invalid DISCARD discriminator) inside a containment value**

| Option | Consequences |
|---|---|
| **Propagate** (recommended) | Keeps "SUCCESS means fully normalized", so print, skip and key extraction are untouched. XCDR1 and XCDR2 behave the same. Such a sample is dropped even under USE_DEFAULT. |
| Resume at the nearest DHEADER or parameter bound | Contains it under XCDR2 and PL. Leaves unswapped and unvalidated bytes behind SUCCESS. `prtf_str` (:8015-8021) and `prtf_delimited` (:8572) then walk them unchecked, so every structural walker would need the containment decision and key context. |

**D7. Construction failure in the topic key (O1, assigned by integration X4). Decided: DISCARD always, also for bounded strings and sequences**

| Option | Consequences |
|---|---|
| **DISCARD always** (recommended, integration X4) | Instance identity first: a key value is never replaced by a default. Changes semantics only for invalid key values from foreign or raw sources, since the matcher refuses the other cases. TRIM and USE_DEFAULT then have no effect at run time on anything in the topic key. |
| Keep today's behaviour | USE_DEFAULT and TRIM put a changed value in the key, so distinct instances can merge into one. |

**D8. TRIM on a typedef'd array (decided: (a))**

`typedef string<4> SA[2]; @try_construct(TRIM) SA x;` compiles and trims today. There is no element flag at the point of use to move TRIM to: the element flags belong to the alias `SA`, which other members share. The same holds for a union case and for a sequence element of type `SA`. In `@try_construct(TRIM) SA x[3]` TRIM moves to the elements of `x`, but those are arrays again, so it gets the same treatment.

| Option | Consequences |
|---|---|
| **(a)** (recommended) Keep publishing TRIM on the member, with a warning that points to `typedef string<4> SA @try_construct(TRIM) [2];` | Existing IDL keeps compiling, keeps its TypeIds and keeps trimming, through the mapping in §2.2. idlc still publishes TRIM on an array in this one case, which 1.3 leaves unspecified; another vendor may treat it as an error. `-Werror` builds stop until they change the typedef or pass `-Wno-trim-typedef-array`. |
| (b) Make it an error | idlc never publishes TRIM on an array. Breaks existing IDL, and the fix is not local: if other members use `SA` without TRIM, a second typedef is needed. In `TypeBuilderTypes.idl`, `t52_seq_array` is used with both TRIM and USE_DEFAULT and needs one; `t56_bstring_arr` can carry the annotation itself. The mapping is needed anyway, for received and deployed types. |

#### 6. Tests

All runs use `LSAN_OPTIONS=detect_leaks=1 CYCLONEDDS_URI="<General><Transport>fakeudp</Transport></General>"`.

**Types for `src/core/ddsc/tests/CdrStreamTryconstruct.idl`**

```idl
module TC2 {
  @final struct InR { string<4> s; unsigned long x; };
  @final struct InW { string<8> s; unsigned long x; };
  @final struct OutR { @try_construct(USE_DEFAULT) InR in; unsigned long g; };
  @final struct OutW { InW in; unsigned long g; };
  @final struct OutKR { @key unsigned long k; @key @try_construct(USE_DEFAULT) InR in; };
  @final struct OutKW { @key unsigned long k; @key InW in; };
  @final union UR switch (long) { case 1: @try_construct(USE_DEFAULT) InR a; case 2: unsigned long b; };
  @final union UW switch (long) { case 1: InW a; case 2: unsigned long b; };
  @final struct UKR { @key UR u; unsigned long g; };   // whole-union key
  @final struct UKW { @key UW u; unsigned long g; };
  @final struct SqR { @try_construct(USE_DEFAULT) sequence<string<3>,4> v;
                      sequence<@try_construct(USE_DEFAULT) InR> w;
                      @try_construct(USE_DEFAULT) sequence<InR> z; unsigned long g; };
  @final struct SqW { sequence<string<8> > v; sequence<InW> w; sequence<InW> z; unsigned long g; };
  @final struct TrR { @try_construct(TRIM) sequence<string<3>,3> t;
                      @try_construct(TRIM) sequence<string<3> > u; };    // unbounded: TRIM has no effect
  @final struct TrW { sequence<string<8> > t; sequence<string<8> > u; };
  @final struct TrOR { @try_construct(USE_DEFAULT) TrR in; unsigned long g; };
  @final struct TrOW { TrW in; unsigned long g; };
  typedef string<4> SA[2];
  @final struct ArR { @try_construct(USE_DEFAULT) string<4> a[2];
                      string<4> e @try_construct(USE_DEFAULT) [2];
                      @try_construct(USE_DEFAULT) string<4> w @try_construct(DISCARD) [2];
                      @try_construct(USE_DEFAULT) SA t;
                      @try_construct(USE_DEFAULT) InR b[2];
                      @try_construct(TRIM) string<4> r[2];
                      @try_construct(TRIM) SA s; };
  @final struct ArW { string<8> a[2]; string<8> e[2]; string<8> w[2]; string<8> t[2]; InW b[2]; string<8> r[2]; string<8> s[2]; };
  @appendable enum E2 { E2A, E2B }; @appendable enum E3 { E3A, E3B, E3C };
  @appendable union DUR switch (E2) { case E2A: long a; };          // DISCARD discriminator
  @appendable union DUW switch (E3) { case E3A: long a; case E3C: long c; };
  @appendable struct BR { @try_construct(USE_DEFAULT) DUR u; unsigned long g; };
  @appendable struct BW { DUW u; unsigned long g; };
};
```

**`src/core/ddsc/tests/cdrstream.c`**
- **New `CU_Theory(..., ddsc_cdrstream, tryconstruct_containment)`.**
  - Unlike the existing loop (:1110-1160), which normalizes a copy and reads the original: write with `dds_stream_write_sampleLE` and `dds_stream_write_sampleBE` (`dds_cdrstream.h:612`, :625), normalize in place with the matching `bswap`, then read and print *the normalized buffer*. Run for XCDR1 and XCDR2.

  | Writer → reader | Expected |
  |---|---|
  | OutW→OutR | `{in:{"",0},g:7}` |
  | OutKW→OutKR | DISCARD |
  | UW→UR (case 1, s too long) | `{1:{"",0}}` |
  | UKW→UKR (same) | DISCARD (whole-union key) |
  | SqW→SqR, v=["ab","abcdef"] | v=[] |
  | TrW→TrR, t=["a","b","c","d"] | t=["a","b","c"] |
  | t=["toolong","a","b","c"] | DISCARD |
  | t=["a","b","c","toolong"], the same elements rotated | DISCARD (CON-3: position doesn't matter) |
  | t=["a","toolong"] | DISCARD (D5) |
  | u=["a","b","c","d","e"] | unchanged (unbounded) |
  | u=["a","toolong"] | DISCARD (TRIM has no effect on an unbounded sequence) |
  | TrOW→TrOR, in.t=["a","toolong"] or in.t=["a","b","c","toolong"] | `{in:{[],[]},g}` (the failure propagates to the struct member) |
  | w, element 2 bad | that element `{"",0}` |
  | z, element 1 bad | z=[] (unbounded SEQ TYPE_TC) |
  | ArW→ArR, a[1] bad / e[1] bad | per element `["ok",""]` |
  | w[1] bad | w=["",""] |
  | t[1] bad | t=["",""] (typedef: whole array) |
  | b[0] bad | `[{"",0},b1]` |
  | r[1] or s[1] too long | trimmed to 4 characters (element TRIM, also through the typedef) |
  | BW→BR, E3C | DISCARD for XCDR2 (and XCDR1 where representable): unresumable propagates (D6) |

  Also call `dds_stream_print_sample` and `dds_stream_extract_key_from_data` on each normalized buffer: no ASan findings, and the print shows raw values.
- **Negatives.**
  - A buffer truncated inside `OutR.in` gives ERROR.
  - A must-understand failure inside a contained member gives ERROR.
- **New `CU_Test(ddsc_cdrstream, tryconstruct_check_only_idempotent)`.** Normalize a sample with TRIM and USE_DEFAULT strings, then normalize the output again. The result and every byte must be identical.
- **New `CU_Test(ddsc_cdrstream, tryconstruct_key_leaf_discard)`** (O1, commit 4a). Reader types with `@key @try_construct(USE_DEFAULT)` on an appendable enum and on a bitmask, plus an enum array key, an enum in a keyless struct used as a key, and a whole-union key whose case holds such an enum; hand-written buffers with an out-of-range enum value and an unknown bit.
  - Data path (`CDR_KIND_DATA`), key path (`CDR_KIND_KEY`) and the optimized key path: DISCARD (was: default patched into the key).
  - The same values in non-key members: the enum is defaulted, as before; the bitmask is masked to its named bits (WP-E CON-1).
  - Bounded strings and wide strings beyond the bound, with TRIM and with USE_DEFAULT: as a key member, as the element of a key array and of a key sequence, and in a keyless struct used as a key. DISCARD in all three paths; "abcdeX" and "abcdeY" must not end up as one instance. As non-key members, and as `@key` members outside the topic key, they are trimmed or emptied, as before.
  - A bounded key sequence with one element too many: the same.
  - An enum discriminator with USE_DEFAULT: DISCARD if it is the `@key` discriminator of a union topic, or the discriminator of a union that is on the topic key. Defaulted, as before, otherwise, also if it is marked `@key` (union in an ordinary member, sequence element or case).
  - A `@key` member of type `S {@key long a; E e; BM b;}`, with invalid values in e and b, which do not act as a key: the enum is defaulted, the bitmask masked.
- **New `CU_Test(ddsc_cdrstream, tryconstruct_ops_validation)`.**
  - Rejected: EXT TYPE_TC_TRIM; JEQ4-STU DEF\|TRIM; ARR TYPE_TC_TRIM; unbounded SEQ TYPE_TC_TRIM; ENU TYPE_TC_TRIM alone; discriminator SUBTYPE_TC_TRIM.
  - Accepted: final ENU DEF\|TRIM, BSQ TRIM, leaf ARR SUBTYPE_TC_TRIM (regression for old descriptors); BMK TYPE_TC_TRIM (WP-E defines it).
- **New `CU_Test(ddsc_cdrstream, union_omitted_case_xcdr1)`**, with types `@appendable union U switch(octet){case 1: unsigned long a;}` and reader `U'` adding `case 3: unsigned long c;`. Also uses `FO{g; @optional U u;}`, a `@mutable` struct holding U, `FT{g; U u;}` and `AT{g; U u;}`.
  - Under XCDR1: top level, optional and mutable member each give SUCCESS with `c=0`.
  - `FT` and `AT` report XCDR2 only (0x4).
  - Padding: an XCDR1 optional parameter of length 4 after an octet discriminator with a 4-byte reader case gives ERROR. With an octet reader case it gives SUCCESS with the pad byte as value; the test asserts that and documents it.
- **Existing tests.**
  - `ddsc_cdrstream, tryconstruct` (:6116), reader t6 (sequence USE_DEFAULT): rows "6b" (:6190), "6e" and "6f" (:6198) change from DISCARD to all sequences empty, because the sequence now contains the element failure. They change in commit 7: these ops carry the mode already.
  - Same test, reader t5 (sequence TRIM): rows "5b" (:6166), "5e" and "5f" (:6174) stay DISCARD. They pin CON-3 and D5. Add the rotated form of "5f" (`["abcd","a","b","c"]`, bound 3) → DISCARD, with a comment that the position of the bad element must not matter. This row passes today, so it lands in commit 4, before the containment code.
  - `ddsc_cdrstream, tryconstruct_nested_seq` (:6480): for outer USE_DEFAULT and inner DISCARD (`f7`) with an inner sequence over its bound, expect SUCCESS with an empty outer sequence. For outer TRIM and inner DISCARD (`f4`) it stays DISCARD.
  - The bitmask rows (t8) are WP-E's.

**`src/core/ddsc/tests/typebuilder.c` / `src/core/ddsc/tests/typewrap.c`**
- Parity idlc ↔ typebuilder for `TypeBuilderTypes.idl` t50-t58, including :586, :599 and :678 (typedef and sequence-element TRIM on arrays → SUBTYPE/inner TRIM, ARR DISCARD). After commit 11 the t52 arrays `f1`, `f3`-`f5`, `f7` and `f8` reach the typebuilder with member DISCARD and element TRIM, and must still give the same ops as idlc.
- Add to `TypeBuilderTypes.idl`: `@try_construct(TRIM) t56_bstring_arr x[2]` (TRIM has to go through two array levels), `typedef string<3> … @try_construct(TRIM) [2]` as a member, and a mixed declarator list `@try_construct(TRIM) string<3> a, b[2];`.
- `typebuilder, array_trim_published_forms`: three received TypeObjects for `string<4>[2]`, with member/element flags TRIM/TRIM (older idlc), TRIM/DISCARD (dynamic, XML) and DISCARD/TRIM (new idlc), build identical ops.
- `typebuilder, array_tc_flatten`: `typedef long A @try_construct(DISCARD) [3]; struct S { A b @try_construct(USE_DEFAULT) [2]; }` stays flattened, and only the failing innermost value gets its default. WP-A 4 renames it `array_tc_nested`: the inner array becomes its own level, and the whole inner array gets its default.
- `typebuilder, invalid_trim_maps_to_discard`: a received TypeObject with enum TRIM or bitmask TRIM builds DISCARD ops for both reader and writer.
- `typewrap, validate_disc_trim`: a T1|T2 discriminator is invalid, also with `AllowInvalidTryConstruct`.
- `typewrap, validate_array_member_trim`: all of these are valid: member 0x0003 with element 0x0003; member 0x0003 with a typedef'd array whose element is 0x0001; member 0x0001 with element 0x0003. The flags need not agree.
- `typewrap, validate_bitmask_trim_lenient`: a received member with TRIM on a bitmask stays valid (D2(0)).

**`src/core/ddsc/tests/xtypes_assignability.c`**
- A reader with TRIM on a `long` or a bitmask member (flags forced in the TypeObject) is assignable from a valid writer, and the reverse holds too (D2(0)).
- The TypeId change of D3, with the old form made by forcing the member flags to TRIM: a struct with `@try_construct(TRIM) string<4> a[2]` as topic type is assignable in both directions between the old and the new form; nested in a final struct it is not; nested as an appendable type it is.

**`src/core/ddsc/tests/dynamic_type.c`**
- :715: TRIM on an int32 case now gives BAD_PARAMETER, and later calls on the same type return it (sticky).
- TRIM on a discriminator → BAD_PARAMETER. TRIM on a bitmask member → BAD_PARAMETER.
- TRIM on unbounded string and on a `string<4>[2]` member → OK.
- `dds_dynamic_type_set_try_construct` on a `DDS_DYNAMIC_ARRAY` with USE_DEFAULT → element flags USE_DEFAULT.

**`src/tools/idlc/libidl/tests`**
- `parser, declarator_try_construct`:
  - `string<4> a @try_construct(USE_DEFAULT) [2];` parses;
  - `long a @try_construct(USE_DEFAULT);` is an error;
  - the typedef form parses;
  - an element TRIM on `long a @try_construct(TRIM) [2]` is an error.
- `annotation, try_construct_trim_unbounded`: accepted.
- `annotation, try_construct` (:1306): TRIM on a bitmask member is an error, as today.
- `annotation, try_construct_trim_typedef_array` (D8): `@try_construct(TRIM) SA x`, `@try_construct(TRIM) SA x[3]`, a union case and `sequence<@try_construct(TRIM) SA, 2>` each give one warning and parse. The annotated typedef with a plain `SA x`, and `@try_construct(TRIM) string<4> a[2]`, give none. `-Wno-trim-typedef-array` silences it.

**`src/tools/idlc/libidlc/tests/type_meta.c`** (next to `idlc_type_meta, union_max_label_value`, which already walks `descriptor_type_meta`)
- `idlc_type_meta, array_try_construct`, with the expected member / element flags for a struct member and for a union case, in the Minimal and Complete TypeObjects:
  - `@try_construct(USE_DEFAULT) T a[2]`: USE_DEFAULT / USE_DEFAULT, identical to a blob stored from edc118d97;
  - `@try_construct(TRIM) string<4> a[2]`: DISCARD / TRIM, and the same TypeObject as `string<4> a @try_construct(TRIM) [2]`;
  - `@try_construct(TRIM) string<4> a, b[2]`: `a` TRIM, `b` DISCARD / TRIM;
  - `@try_construct(TRIM) SA x`: TRIM / alias DISCARD;
  - the typedef form: DISCARD / alias TRIM;
  - the declarator form gives element X; the override form with USE_DEFAULT gives USE_DEFAULT / DISCARD.

**`src/tools/xmltype/tests` / dyntypelib**
- `arrayElementTryConstruct="USE_DEFAULT"` round-trips through print_type.
- Load errors for `tryConstruct="trim"` on `int32`, on an enum member, on a bitmask member and on a discriminator.
- `tryConstruct="trim"` on an array of bounded strings still loads and trims the elements.
- `key_mapping/types.xml` (TRIM on bounded strings) still loads.

**cdds-py (C22 probe)**
- A cdds-py reader reads: an omitted appendable case under XCDR1 (hand-built sample), an absent key member in a union-topic case, and a USE_DEFAULT-defaulted or truncated case. Each gives the value normalize produced. Run before the core commits that let these inputs through are merged (§4 Python); kept as a cdds-py test.

#### 7. Commit plan

All commits are part of the update. Numbers are kept stable because other packages refer to them, so 5 is unused. Commits 4, 6 and 9 change neither match decisions nor emitted ids nor samples and can land on master at any time (4 only after WP-E 8).

1. **Reject TRIM on union discriminators.** `xt_valid_member_flags`; dynamic API; typebuilder; ops validation of discriminators; tests; release note. Changes match decisions: a received type with a TRIM discriminator is invalid.
2. **Restrict TRIM to trimmable types in local construction APIs.** `xt_tc_valid_for`; eager dynamic-API checks and docs (sticky errors); dyntypelib load errors; `typebuilder_tc_for` (invalid TRIM, bitmasks included, → DISCARD; array mapping); remove TC_TRIM at :1265-1271; ENU and unbounded-SEQ ops validation; idlc unbounded TRIM; xmltype tests. No match decision or emitted id changes; types with invalid TRIM are refused at creation. Depends on 1.
3. **Accept omitted appendable union cases in XCDR1.** `union_case_may_be_omitted` and its comment; invariant in `dds_opcodes.h`; tests. Reader construction only. Independent; coordinate the :6240 hunk with WP-P.
4. **Let normalize record leaf TryConstruct failures and continue.** `normalize_state` fields (`in_key`, `tc_failed`, `check_only`), `construct_ctx` helpers replacing :5642/:6116, the `resumable` parameter for discriminators, check-only guards. No behaviour change yet; idempotence test; the rotated-sequence regression row for CON-3. Depends on WP-E 8 (bitmask masking and its signatures).

   4a. **Discard samples whose key cannot be represented.** O1 (D7): enums, bitmasks, bounded strings, bounded sequences and discriminators in the topic key return DISCARD whatever their TryConstruct; `tryconstruct_key_leaf_discard` test; release note. A behaviour change, so kept out of commit 4. Depends on 4 (`construct_ctx`) and WP-E 8 (leaf predicate). Ownership moved from WP-E (which had it at WP-K) to WP-C by integration X4.
5. (Dropped: "ignore failures beyond a sequence cut". CON-3 is decided for the behaviour the code already has; the regression row is in commit 4.)
6. **Track the topic-key path while reading.** Thread `construct_ctx` through the read functions, with a debug assert against normalize. No behaviour change. Depends on 4 (`construct_ctx`).
7. **Contain nested failures at a member's TryConstruct.** Containment points; `dds_stream_value_construct_fails`; read-side defaulting; ops validation for the new placements; cdrstream tests with hand-patched ops; `normalize_flags` invariant docs. Changes which samples a reader gets, for BSQ USE_DEFAULT already with existing descriptors; no match decision or id. Depends on 4 and 6; settle the `normalize_flags` invariant (§8 R2) with WP-P first.
8. **Emit TryConstruct on aggregate members, cases and unbounded sequences.** libidlc `set_try_construct`, `get_type_flags`, `external_type_args.tc`, unbounded SEQ USE_DEFAULT; regenerate test descriptors; parity tests; `check_generated_sources`. Ops only, no emitted id. Depends on 7.
9. **Parse element TryConstruct on array declarators.** libidl parser, `idl_declarator.elem_try_construct`, annotate branch, the element-type check after the member, case or typedef is created, the shared array-mode helper with the declarator override in `get_array_element_flags`, libidl and `type_meta.c` tests. No change for existing IDL.
10. **Take array element TryConstruct from the TypeObject.** libidlc array ops (typedef, sequence element, TRIM mapping), typebuilder TK_ARRAY and flattening (replaced by nesting in WP-A 4), dynamic API TK_ARRAY with the public wrapper, XML `arrayElementTryConstruct`, tests. Changes ops and reader construction (typedef'd-array USE_DEFAULT), no emitted id. Depends on 2, 8 and 9.
11. **Publish TRIM on an array only on its elements.** `get_struct_member_flags` and `get_union_case_flags` with the declarator (D3); the D8 warning and its `-W` option; `type_meta.c`, typebuilder and assignability tests; release note. **Changes emitted ids** of types with TRIM on an anonymous array member or case, and through them match decisions (§4). Depends on 9 (the warning names the new syntax) and 10 (the typebuilder must read the element flags, or parity breaks). Land it in the same release as WP-EQ's and WP-R's id changes.

**cdds-py (C22, owner WP-C).** Before WP-C 3, WP-K's R-1, WP-U 6a and WP-U 6b are merged, run the C22 probe (§4 Python, §6). If any of the three inputs fails, the cdds-py commit **Deserialize union and key inputs that normalize now accepts** ships in the update together with them, with the probe cases as its tests. Otherwise there is no cdds-py code change and the probe becomes a cdds-py test.

#### 8. Risks and open points

- **R1. Normalize/read divergence.** R3 needs the re-walk to make normalize's decisions.
  - Mitigations: shared `construct_ctx` helpers; value-level entry (no scope); the `size` argument in §2.1; the idempotence test; a debug-build counter of containment failures per sample, recorded by normalize and compared by read.
- **R2. `normalize_flags`.** Safe while flags only add ERROR exits. If WP-P PTW-2 adds a flag-dependent DISCARD, plumb the sertype flags into read before commit 7.
- **R3. Cost.** One extra walk per containment point; O(depth × size) for nested points. Measure with ddsperf; if it matters, revisit D1.
- **R4. Unresumable failures** (invalid DISCARD discriminators) inside contained values still drop the sample under both XCDR versions (D6). Document this.
- **R5. Key predicate.** Path-dependent. It must agree with the definition of "acts as a key" in K.1; only `construct_ctx_may_contain` and the leaf role test encode it.
- **R6. New descriptors on an old library.** Only typedef'd-array USE_DEFAULT regresses (whole array instead of one element). Release note.
- **R7. TypeIdentifier change.** Only for TRIM on an anonymous array member or case (commit 11). Nested final types stop matching until both sides are regenerated (§4). Release note.
- **R8. Grammar extension.** The declarator annotation is non-standard; shared IDL needs `#ifdef` or typedefs.
- **R9. Union case default.** `dds_stream_default_union_case` keeps the discriminator; it must agree with WP-U UNION-3/5/9's reading of Table 19.
- **R10. Optional defaults.** *Decided 2026-12-12:* an optional member with USE_DEFAULT whose value cannot be constructed is absent, whatever its type, as XTypes 1.3 7.2.2.4.4.4.9 initialises an optional member whose value is not provided as not present. This changes the earlier behaviour for an optional bounded string, bounded wide string, bounded sequence or enum, which was present with the default value of its type. It also holds for an optional leaf member without the key flag in a keyed struct in the topic key. The read side applies the rule in one place, `dds_stream_read_contained_member`.
- **R11. Local behaviour change for discovered types** with enum TRIM (USE_DEFAULT-like → DISCARD), for dynamic and XML types with TRIM on a bitmask (accepted → refused), and for XML array-member USE_DEFAULT (per element → whole array). Release notes.
- **R12. A TRIM sequence looks stricter than its name.** A user may expect TRIM to keep the good elements. It doesn't: a bad element with DISCARD still fails the sequence. Say so in the docs, with the remedy: give the elements their own `@try_construct`.
- **Open: C++.** Coordinate the syntax, the array flags in `descriptor_type_meta.c` (commit 11) and the D8 warning with idlcxx.
- **Key strings: decided.** TRIM and USE_DEFAULT do not work for keys, and bounded strings are no exception (your decision of 2026-12-11). Commit 4a covers strings and sequences too.
- **Not owned: O7, enum memcpy write bypass (from WP-E).** `dds_stream_check_optimize1` accepts contiguous 4-byte enums (:1059-1063, :1125), so `dds_stream_write_sampleLE` (:2363-2379) memcpys out-of-range values past `dds_stream_write_enum_valueBO`, and local same-sertype readers see them. WP-E proposes a value-check pre-pass before the memcpy. WP-C doesn't take it: it is a writer-side change that shares none of WP-C's normalize or read machinery, and its cost on the fast path needs measuring together with WP-E's O8. It needs an owner in integration §5.3.

#### Review notes

These record the reviews of an earlier draft. Where a later decision changed the result, that is noted.

- **Compatibility of array element-flag changes (major): accepted.** Strong assignability requires minimal equivalence for non-delimited writer types (`ddsi_typewrap.c:3804-3818`), so the old §4 claim was wrong. §4 is corrected. The member-only mapping is now D3(B), and the recommendation is D3(A): keep copying, with the declarator form as the override. This preserves all existing TypeObjects, as the reviewer suggested. (superseded for TRIM: D3 is decided with TRIM on the element only, which changes TypeIds; the rest stands.)
- **Whole-union key (major): accepted.** Probe `k.c:384-391` confirms there is no KEY flag on `ADR|UNI` or JEQ4. The predicate is now path-based (`construct_ctx`, `in_key`), and a UKW→UKR test is added.
- **Discriminator in the leaf list (major): accepted.** `read_normalize_uni_disc` (:5521) uses the same enum function. Added the `resumable` parameter; discriminators never record.
- **Resume vs. structural walkers (major): accepted, using the second suggested option.** No resume at bounded scopes; the invariant is stated in `dds_cdrstream.h`; the choice is D6. Print and key extraction need no change, and the tests run them on opposite-endian normalized data.
- **R3 context (major): accepted.** The hook enters at value level (no `scope`), `construct_ctx` is threaded through read, the `normalize_flags` invariant is documented, and the guards moved to the :4806/:4869 callers.
- **UNION-4 option (b) (major): accepted.** Matcher refusal dropped (D2(0)). The typebuilder maps invalid TRIM to DISCARD instead of failing.
- **Array TRIM placements (major): accepted in part.** The single TRIM-at-array-position mapping is applied in libidlc and the typebuilder for direct, typedef, case and sequence-element positions. *Rejected:* setting `element_flags` to TRIM in dynamic and XML TypeObjects. That would change the TypeObjects and hashes of deployed XML and dynamic types, with the same nested-final matching break as above. The mapping is a defined interpretation that both idlc and the typebuilder apply to the unchanged TypeObject, so ops and TypeObject no longer disagree in meaning.
- **UNION-11 bounds and padding (minor): accepted.** Text, invariant and tests corrected (FT/AT XCDR2-only; octet-case padding documented).
- **Unbounded sequences in libidlc (minor): accepted.** Unbounded SEQ emits TYPE_TC; §2.3(4) updated; test field `z`. (superseded for TRIM: TRIM on an unbounded SEQ has no effect and is not emitted, D5.)
- **Commit order (minor): accepted.** The cut now follows record-and-continue (commits 4 and 5). (superseded: commit 5 is dropped, CON-3.)
- **Ops-validation claim (minor): accepted.** Statement corrected, with release note and xmltype load-error tests.
- **Test plan (minor): accepted.** The theory reads the normalized buffer, written LE and BE. DUR has a DISCARD discriminator. The :5878/:5886 reference is dropped and the missing cases are added.
- **Dynamic wrapper (minor): accepted.** `DDS_DYNAMIC_ARRAY` case added; sticky errors documented.
- **Citations (minor): accepted.** Fixed: :5993, :6112, :6356, :6405, :6494, :1369-1401.

### WP-P: prevent_type_widening (PTW-2(a), PTW-3, PTW-4)

#### 1. Overview

This package makes the `prevent_type_widening` matcher and deserializer agree on one principle:

> With the flag set, reader type T1 is not assignable from writer type T2 if some valid T2 object would make Table 19 construction give a non-optional T1 value its default when the writer did not send that value. Truncation stays allowed. Defaults that come from the reader's own `@try_construct` settings do not count.

**The direction (PTW-1) stays as you decided: the reader is the wider type.** Its status in the specs:
- 1.3 contradicts itself. The rationale in 7.6.3.4.1 (p.229) describes building an object of the wider type from one of the narrower type and filling in defaults, which makes the reader the wider type. The bullet that defines the option says a wider type must not be assignable to a narrower one, which makes it the writer.
- 1.4 Beta 1 (7.2.5.4.3, p.101) clearly chooses the writer: the check fails if T2 has non-optional members that T1 lacks.
- A peer that follows 1.4, or the 1.3 bullet, therefore decides differently when the flag is set, and matches with it can be one-sided. You accepted that for now.

Three changes follow:

- **PTW-4 (matcher, structs).** A non-optional reader member opposite an `@optional` writer member counts as widening. Your annotation says exactly this.
- **PTW-3 (matcher, unions).** Rule A and Rule B go. In their place a per-discriminator-value rule rejects a pair only when some value that is valid on both sides selects no writer member but does select a reader member.
- **PTW-2(a) (runtime).** An appendable reader whose missing trailing members are all optional no longer drops every sample. Whether DISALLOW_TYPE_COERCION readers keep rejecting such a tail is decision D4.

The runtime check (b) (`mutable_member_is_required`) stays. Once PTW-4 is fixed, it agrees with the matcher. REQUIRE_FULL_CONSUMPTION is only outlined, because you deferred it.

**Prototype status.**
- All three changes are prototyped in a scratch copy, revised after review: `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/design/wpp/prototype.diff`. It is diffed against the repository at edc118d97. The pre-review version is `prototype-v1.diff` in the same directory, and the build is in `.../wpp/build`.
- The prototype contains:
  - the matcher and runtime changes;
  - the `DDSI_NONASSIGN_WIDENING` detail text;
  - the union witness, computed with overflow-free arithmetic;
  - the new IDL types and `type_widening` rows;
  - the unit tests `union_prevent_widening_domains` and `struct_prevent_widening_optional`;
  - the cdrstream row flips.
- It does not contain the rebase onto WP-U's label index or WP-U's 1.4 union rules, D4(b), the `xmltype/tests/widening` CMake group (the cases were run with the probe runner in `.../wpp/probe/r.sh`), or the doc update.
- Results:
  - The suites ddsc typewrap, xtypes_assignability, cdrstream and qos, plus all `xmltype_` tests, pass: 545 tests.
  - They were run with `UBSAN_OPTIONS=halt_on_error=1`, so every UBSan report is fatal.
  - Appendable-union xmltype pairs were verified with XCDR2 only, because XCDR1 is unavailable for them. Struct pairs and the mutable-union pair were verified with both XCDR1 and XCDR2.

**PTW-3 refines your principle.** You wrote that more reader cases is not widening "because no data is invented". The per-value rule keeps that criterion and applies it to discriminator values instead of case lists:

- 1.3 allows a union value whose discriminator selects no member (7.2.2.4.4.3, p.58; the UNION_TYPE row on p.156).
- Table 19 (p.83) then gives the reader's member its default, in 1.4 Beta 1 (p.111) as in 1.3. Cyclone has done exactly that since c876fc512.
- So a reader-only case invents data when the writer union has no default member. This is the same situation you call widening in PTW-4: the writer may leave the value out, so the reader defaults it.
- When the writer has a default member, every writer value selects a writer member. Nothing is invented, and any number of extra reader cases is fine.

Concretely, `SN→SX` stays rejected: the reader adds `case 3` and the writer has no default. `SX→SN`, `SL→SN`, `SD→SDX`, and any reader-only case against a writer with a default member become accepted.

**Optional union members.** A reader case whose member is `@optional` would not count as widening, because an absent optional member takes no value and nothing is invented. The case cannot occur yet: 1.3 does not allow optional union members (7.2.2.4.4.4.7), idlc rejects `@optional` on a case (`annotation.c:179-182`), and validation rejects the flag on union members (`xt_valid_member_flags`, `ddsi_typewrap.c:1601-1606`). So there is no code for it now; section 8 has the note for 1.4 support.

#### 2. Per item

##### PTW-4: optional writer member opposite a non-optional reader member

**Root cause.** `xt_is_assignable_from_struct` tests only `!match` (`src/core/ddsi/src/ddsi_typewrap.c:4823`):
```c
if ((xt_get_extensibility (te1) == DDS_XTypes_IS_FINAL || (tce->prevent_type_widening && !(m1->flags & DDS_XTypes_IS_OPTIONAL))) && !match)
```
- A writer member with the same ID that is `@optional` counts as present.
- The runtime then drops samples without it (`dds_cdrstream.c:6321-6327`).

**Change** (in `xt_is_assignable_from_struct`):
- In the T2 match loop (`:4688-4696`), record three things:
  - `m2_opt = (m2->flags & DDS_XTypes_IS_OPTIONAL) != 0`;
  - `m2_match = m2`;
  - `i2_match = i2 % i2_max`.
- Split `:4822-4827` into two tests:
```c
if (xt_get_extensibility (te1) == DDS_XTypes_IS_FINAL && !match)
  -> DDSI_NONASSIGN_NUMBER_OF_MEMBERS (unchanged)
if (tce->prevent_type_widening && !m1_opt && (!match || m2_opt))
  -> xt_non_assignable_struct_member (context, DDSI_NONASSIGN_WIDENING, t1, t2, m1->id, m1, i1, m2_match, i2_match)
```
  `m2_match` is NULL when there is no match, so the path then shows `writer .<missing>`.
- `m2_opt` can only be true for mutable types:
  - `:4808` already rejects an optional mismatch for appendable and final types when `i1 < i2_max`;
  - for `i1 >= i2_max`, an appendable member ID cannot match.
- Rewrite the comments at `:4822` and `:4834`:
  - final: the same set of IDs;
  - prevent_type_widening: no non-optional reader member may be missing from the writer or optional in it;
  - the T2 loop deliberately does not enforce the bullet's direction (PTW-1).
- New reason code `DDSI_NONASSIGN_WIDENING`, inserted before `DDSI_NONASSIGN_UNKNOWN`:
  - in `ddsi__typewrap.h:99-115`;
  - string "type widening" in `ddsi_non_assignability_code_str` (`ddsi_typelib.c:3660-3683`);
  - a case in `xt_nonassign_format_detail` (`ddsi_typewrap.c:3335`) that appends "reader member would take a default the writer did not send". For union leaves that carry a witness it adds " (discriminator value N)"; see PTW-3.
- The existing struct widening rejection also switches from NUMBER_OF_MEMBERS to the new code. No test asserts the old code.

**Behaviour** (flag on; verified, XCDR1 and XCDR2):

| Writer → reader | Before | After |
|---|---|---|
| `MW{a,@optional b}` → `MR{a,b}` | match; samples with b absent dropped | rejected, policy 24. Detail: "reader member would take a default the writer did not send; reader member id=2/…, writer member id=2/…" |
| `MR{a,b}` → `MW{a,@optional b}` | accepted | accepted (unchanged) |
| `AppA→AppAB`, `MutA→MutAB` | rejected | rejected (reason code changes) |
| `AppAB→AppA` and other pairs where the writer is wider | accepted | accepted |

**Edge cases.**
- Inheritance is handled: te1 and te2 are the expanded types (`:4612-4617`).
- A member that acts as a key cannot be optional, also not in a keyless struct used as a key (KEY-14), so the key path is unaffected.
- The check recurses through member, element and case types, because `tce` is passed down.
- Must-understand rules are unchanged.

##### PTW-3: unions

**Root cause.**
- Rule A, `ddsi_typewrap.c:4305`: `(FINAL || tce->prevent_type_widening) && (!m2_id_match || !m2_labels_match)`. It applies the final-union identity rule to every reader member.
- Rule B, `:4334-4335`: rejects every explicit writer label that selects no reader member.
- Both reject one-case differences in either direction. Rule B even rejects the truncation that "reader is wider" allows.

**Change** (in `xt_is_assignable_from_union`):
1. Remove `|| tce->prevent_type_widening` at `:4305`. If WP-U has already rewritten that statement, nothing is left to do there.
2. Delete Rule B (`:4334-4335`).
3. Immediately before the final `return true` (after NO_OVERLAP at `:4346-4347`), add:
   ```c
   if (tce->prevent_type_widening && !xt_union_no_widening (context, &uctx))
     return false;
   ```
   Because it is the last check, it does not depend on how WP-U restructures the rules before it: the final-union rule, the 1.4 member-identity rules, or UNION-8's NO_OVERLAP change.

   **Placement: after NO_OVERLAP, kept deliberately.** This departs from the checked result, whose outline puts the check before NO_OVERLAP. In the integration skeleton (C1) it is step 12, last, after NO_OVERLAP in step 11. The reasons:
   - NO_OVERLAP does not depend on the flag. With the check last, setting the flag only adds rejections and never changes the reason code of a pair that is rejected anyway. Example: reader `{case 5}` against writer `{case 0, 1, 4}`, neither with a default. Placed first, the flag would turn NO_OVERLAP into WIDENING, although the pair fails without the flag too.
   - A WIDENING rejection then always means that clearing the flag would make the pair match, because every other union check has already passed. That is the information a user needs from this reason code.
   - Nothing is lost: NO_OVERLAP does not use anything the per-value check computes.
   - A new test row pins the order (see the unit-level table).
   If you prefer the checked result's order, only that row's expected code flips to WIDENING; the other rows have overlapping labels and keep their codes.

   **Reason code.** This also departs from the checked result, which reuses MISSING_CASE (unions) and NUMBER_OF_MEMBERS (structs) and lists a dedicated code as optional. The design takes that option, `DDSI_NONASSIGN_WIDENING`, so that a rejection caused by the flag is reported as such. The check also runs for final unions, where the checked outline skips them; it is a no-op there (see the edge cases).
4. Diagnostics plumbing:
   - Add `bool label_valid` to `struct xt_nonassign_path` (`ddsi_typewrap.c:122-128`), cleared in `xt_nonassign_path_push` (`:3172-3182`).
   - `label` is stored today but never printed. `label_valid` keeps the existing callers' `0` labels out of the detail text.
   - New helper, next to `xt_non_assignable_union_member` (`:3445`):
   ```c
   /* Union prevent_type_widening failure on reader member m1; witness, if not NULL,
      is a discriminator value valid in both types that selects m1 but no writer member. */
   static bool xt_non_assignable_union_widening (struct xt_assignability_context *context,
       const struct xt_type *t1, const struct xt_type *t2,
       const struct xt_union_member *m1, uint32_t i1, const int64_t *witness);
   ```
   The prototype has `const int32_t *witness`. After the rebase onto WP-U the witness is a normalised `int64_t` value, and `label`/`label_valid` are the fields WP-U 1 widens and adds (integration C13).
   It pushes a UNION_MEMBER path entry with `m1`, no writer member and `label = *witness`, and sets `label_valid` if `context->collect_reason_detail`.
5. Two new static helpers next to the other union helpers (`~:4180`). Both use only `uctx` fields that exist today: `t1`, `t2`, `t1_disc`, `t2_disc`, `t1_def_m`, `t2_def_m`.
   ```c
   static bool xt_union_no_widening (struct xt_assignability_context *context,
                                     const struct xt_union_assignability_ctx *uctx);
   static bool xt_union_writer_labels_cover_common_values (const struct xt_union_assignability_ctx *uctx,
                                                           bool *have_witness, int64_t *witness);
   ```
   Signatures as after the rebase; the prototype uses `int32_t`.

**With the 1.4 union rules (WP-U).** WP-U replaces the 1.3 name/ID bullet by the 1.4 Beta 1 rules, and the widening check runs only on pairs that pass them.
- The check needs no change. It looks only at which member a discriminator value selects on each side. Whether two members selected by the same value belong together (name, ID, type) is decided earlier.
- `SD→SDX` stays accepted under 1.4. Its per-label name and ID rule covers only writer labels that are not the default, so the writer's default member `z` may be read as the reader's `w`, provided the types are assignable.
- 1.4 adds nothing on widening for unions: its option text speaks of members, in the opposite direction (section 1).
- By reading, no row in the tables below changes. In every pair, a label on both sides selects members with the same name and ID, and members with the same name have the same ID. The prototype ran on the 1.3 rules, so these rows must be run again on top of WP-U.

`xt_union_no_widening`:
- (0) If `uctx->t2_def_m`, return true: every writer value selects a writer member.
- (1) Loop over each explicit label `v` of each T1 member, including explicit labels on T1's default member. If `xt_union_disc_value_valid (t2_disc, v)` (`:3935`) and `xt_union_explicit_member_for_label (t2, v) == NULL` (`:3892`), fail through `xt_non_assignable_union_widening (…, m1, i1, &v)`.
- (2) If `uctx->t1_def_m` and the cover check fails, fail on the T1 default member with the witness, or with NULL if none was found.

`xt_union_writer_labels_cover_common_values`, which also produces the witness:
- **Enum T2:** iterate the T2 literals. Return false at the first literal that is valid in T1 and has no explicit T2 label; that literal's value is the witness.
- **Count:** `nlabels` is the number of T2 labels valid in T1. Labels are unique, as validation checks.
- **Bitmask on either side** (bitmask/bitmask, bitmask from uint, uint from bitmask; see `xt_is_assignable_from_bitmask`, `:4876`):
  - each side's mask is `xt_union_label_bitmask_allowed_mask` (`:1142`) or `xt_uint_max` (`:3963`), and `mask = m1 & m2`;
  - covered iff `bits = xt_popcount64 (mask) < 64 && nlabels == 2^bits`;
  - witness: enumerate the submasks of `mask` in increasing order (`v = (v - mask) & mask`, starting from 0, in `uint64_t`) and stop at the first one without an explicit T2 label or above `INT32_MAX`. Each step either finds the witness or passes a label, so it takes at most `nlabels + 1` steps.
- **Other integer, char or boolean discriminators** (the same kind on both sides, enforced by the strong-assignability check of the discriminators at `:4199`):
  - get the range from `xt_union_label_range (t2_disc)` (`:1073`): `int64_t min`, `uint64_t max`;
  - covered iff `nlabels > 0 && nlabels - 1 == range.max - (uint64_t) range.min`. This is all `uint64_t` arithmetic, as in `xt_union_labels_cover_domain` (`:1252`);
  - witness, restricted to the int32 label domain: `lo = max (range.min, INT32_MIN)` and `hi = min (range.max, INT32_MAX)` as `int64_t`. Take `lo` if it has no label; otherwise take the first `(int64_t) label + 1` in `[lo, hi]` that has no label;
  - no signed subtraction involves `range.min` and no 64-bit bound is cast to `int32_t`. For int64 the witness is `INT32_MIN`, for uint64 the first gap at or above 0.
  - A witness inside the int32 domain exists unless T2 has on the order of 2^30 labels. Otherwise `have_witness` stays false and the detail omits the value.
- Counting goes through `xt_union_disc_value_valid` against T1. Values invalid in T1 are left to try_construct, as the principle requires.

**Rebase onto WP-U's label index (integration C1).** The above is the prototype, written against today's `int32_t` helpers. After WP-U 1 the labels are normalised `int64_t` values in the sorted, deduplicated `l2.v[]`. The integration drops the int32-domain clamp. I agree, but the clamp was half of the fix for the witness overflow (review note 1), so the arithmetic that replaces it must be overflow-free on its own:
- **Coverage count:** unchanged, `uint64_t` only: `nlabels > 0 && (uint64_t) (nlabels - 1) == range.max - (uint64_t) range.min`. The conversion of `range.min` to `uint64_t` is well defined, and the unsigned difference is the exact cardinality minus one, at most 2^64 − 1.
- **Integer witness:** the domain is `[lo, hi]` with `lo = range.min` and `hi = range.max > INT64_MAX ? INT64_MAX : (int64_t) range.max`, both `int64_t`. Walk `l2.v[]` in order with a candidate `c = lo`:
  - skip values below `c` (none exist for a valid writer, but the walk must not rely on it);
  - if the value is above `c`, then `c` is the witness;
  - if it equals `c`: stop without a witness if `c == hi`, otherwise `c = c + 1`.
  - After the walk, `c` is the witness.
  - The only arithmetic is `c + 1`, and only when `c < hi <= INT64_MAX`. Nothing subtracts from `range.min`, and nothing narrows.
  - For uint64, `hi` is clamped to `INT64_MAX`: normalised values above it cannot occur. Because `nlabels < 2^32`, a gap always exists at or below `lo + nlabels`, so an uncovered integer domain now always yields a witness. The "on the order of 2^30 labels" exception disappears.
- **Bitmask witness:** submask enumeration stays in `uint64_t`, as above. Stop at the first submask that is not the normalised value of an explicit T2 label. If that submask is above `INT64_MAX`, return `have_witness = false` instead of converting it, because converting such a value to `int64_t` is implementation-defined. This can only happen for bitmasks with flag 63. If WP-U's normalisation gives such values an `int64_t` form (bitmask labels may be negative today, `:1122-1125`), use that function for the lookup and the witness instead; it must then avoid the plain cast itself.
- **Enum witness:** the literal value, already `int32_t`, widened.
- **Detail text:** the label prints with `PRId64`. The int64 witness becomes `INT64_MIN` rather than `INT32_MIN`. With VAL-2, a uint32 value above `INT32_MAX` prints as its normalised value, for example 4294967295, not −1.

**Behaviour** (flag on; verified). XCDR2 only for the appendable unions, which cannot be used with XCDR1 (`xmltype.c:836` returns 77). The mutable pair was verified with XCDR1 and XCDR2. The first eight rows are the report's own pairs.

| Writer → reader | Before | After | Why |
|---|---|---|---|
| SX→SN | reject | **accept** | writer case 3 is truncated |
| SN→SX | reject | reject | writer d=3 is legal and selects nothing; reader z would be invented |
| SD→SN | accept | accept | writer has a default member |
| SN→SD | reject | reject | writer d=5 → reader default z invented |
| SL→SN | reject | **accept** | writer label 3 is truncated |
| SN→SL | reject | reject | writer d=3 selects nothing; reader x invented |
| SX→SD | reject | reject | (2) applies |
| SDX→SD | accept | accept | |
| SD→SDX | reject | **accept** | writer d=4 selects writer default z, delivered in reader member w |
| mutable MSX→MSN (MUX→MUN) | reject | **accept** | |
| mutable MSN→MSX | reject | reject | |
| enum E3{A,B,C}: UE3(A,B,C)→UE2D(A,B,default) | reject | **accept** | writer covers every literal |
| enum: UE2(A,B)→UE2D | reject | reject | C selects nothing in the writer |
| enum: UE2→UE3 | reject | reject | |
| enum: UE3→UE2 | reject | **accept** | |
| boolean: UB2(T,F)→UBD(T,default) | reject | **accept** | |
| boolean: UB1(T)→UBD | reject | reject | |
| boolean: UB1→UB2 | reject | reject | |
| boolean: UB2→UB1 | reject | **accept** | |

Unit level (typewrap, verified with UBSan fatal):

| Discriminator | Writer labels | Reader | Result | Witness in detail |
|---|---|---|---|---|
| int8 | all 256 | {label 0; default} | accepted | |
| int8 | −128 dropped | same | WIDENING | −128 |
| int8 | 127 dropped | same | WIDENING | 127 |
| int64 | same as above | same | WIDENING | −2147483648 |
| uint64 | same as above | same | WIDENING | 127 |
| bitmask (bit_bound 8, flags at 0 and 2) | {0,1,4,5} | with default | accepted | |
| same bitmask | {0,1,4} | with default | rejected | 5 |
| same bitmask | {0,1,4} | no default, member labels {1,5} | WIDENING | 5 |
| same bitmask | {0,1,4} | no default, member labels {1,4} | accepted | |
| writer uint8, reader bitmask | {0,1,4} | with default | WIDENING | 5 |
| writer uint8, reader bitmask | {0,1,4,5} | with default | accepted | |

Rows added or changed with the rebase onto WP-U (not yet prototyped; same test, same fatal-UBSan run):

| Discriminator | Writer labels | Reader | Result | Witness in detail | Guards |
|---|---|---|---|---|---|
| int64 | as in the int64 row above | same | WIDENING | −9223372036854775808 (was −2147483648) | walk starting at `INT64_MIN`, no subtraction from `range.min` |
| int8 | all 256 except 127 | same | WIDENING | 127 (unchanged) | `c` reaching `hi` without overflow |
| uint64 | 0..255, 127 dropped | same | WIDENING | 127 | `hi` clamped to `INT64_MAX`; negative uint64 labels stay refused (VAL-2) |
| uint32 (VAL-2) | {0, 1} | no default, member labels {1, 0xFFFFFFFF} | WIDENING | 4294967295 | normalised value in check (1) and in the detail |
| bitmask, bit_bound 64, flags at 0 and 63, if accepted as a discriminator | {0, 1} | with default | WIDENING | none (submask 2^63 is above `INT64_MAX`) | no conversion of a `uint64_t` above `INT64_MAX` |
| int32 | {0, 1, 4} | no default, member label {5} | **NO_OVERLAP** with the flag on and off | | the placement after NO_OVERLAP |

The detail assertion checks the absence of "(discriminator value" when no witness is expected. These rows are the guard for the witness arithmetic: they run in `union_prevent_widening_domains` under `UBSAN_OPTIONS=halt_on_error=1` (section 6), so any signed overflow or out-of-range conversion fails the test rather than printing a report.

Under the flag, the per-value check accepts a superset of what Rule A and Rule B accepted:
- If the old rule accepted, every reader member had a writer member with the same ID, labels and default flag.
- So either the writer has a default member, which makes check (0) accept, or every reader label is a writer label and the reader has no default, which makes (1) pass and (2) not apply.
- The 1.4 rules do not narrow this. In such a pair, a writer label that selects a non-default reader member selects the one with the same ID, and the 1.3 bullet had already required the names to agree unless ignore_member_names is set. The one exception in WP-U is UNION-6: a pair whose only common label sits on both default members now gives NO_OVERLAP.

**Edge cases.**
- **Identical types** are always accepted. This is required, and it follows from (0) or from (1)+(2).
- **Final unions:** under UNION-2's rule, which 1.4 keeps (identical label sets and equal has_default) the check is a no-op. It runs regardless of extensibility so it does not depend on WP-U's order.
- **Writer labels invalid in T1** (the UNION-3 DISCARD skip) are never examined, so nothing needs coordinating.
- **Reader discriminator with `@try_construct(USE_DEFAULT)`:** a writer value invalid in T1 maps to T1's default value and may select a member that then gets defaulted. This is excluded as a default that comes from the reader's own setting (decision D2).
- **Label sortedness:** `xt_union_explicit_member_for_label` binary-searches each label sequence (`:3865`). idlc's `add_union_case` (descriptor_type_meta.c) does not sort labels; the dynamic-type and xmltype paths do (`ddsi_dynamic_type.c:881`).
  - With unsorted labels, a lookup can miss. The check then over-rejects, and never over-accepts. The old Rule B rejected those pairs too, so the superset claim holds.
  - WP-U's UNION-1, which sorts the labels, removes the spurious WIDENING rejections for idlc types whose labels are written out of order. The same lookup is already used by `xt_union_member_reaches_writer_default`.
- **IS_DEFAULT in minimal types:** checks (0) and (2) read `t1_def_m` and `t2_def_m` from the minimal types the matcher runs on. WP-EQ keeps the flag there (REP-8); see section 8.
- **UNION-11 (XCDR1 omitted case):** under the flag, the new rule rejects exactly the pairs in which XCDR1 would misread an omitted case. This is a side benefit, not a fix for UNION-11.
- **KeyHolder view (WP-K):** KeyHolder union comparisons go through `xt_is_assignable_from_union` with the same `tce`, so the new check also runs there until KEY-11 removes KeyHolder. That is harmless: KeyHolder unions are derived from the same pair.

##### PTW-2(a): appendable reader with an optional trailing member

**Root cause.**
- In `stream_normalize_delimited_members` (`dds_cdrstream.c:6216`), when the data ends past the required prefix, the flag returns an error unconditionally (`:6229-6230`).
- `appendable_required_tail` (`:6183-6208`) knows which ops are optional, but the flag ignores that.
- The mutable path already accepts a missing optional member: `mutable_member_is_required` (`:6321-6327`) tests only non-optional members.

**Change.**
- `appendable_required_tail` gains a parameter: `(const uint32_t *dlc, const uint32_t *op, bool outside_key, bool prevent_widening, const uint32_t **required_end, const uint32_t **end)`.
- In the ADR branch (`:6204-6206`):
```c
required = (op == dlc + 1 && op < prefix_end) ||
           (!outside_key && (*op & DDS_OP_FLAG_KEY)) ||
           (((*op & DDS_OP_FLAG_MU) || prevent_widening) && !op_type_optional (*op));
```
- At `:6225`, pass `(st->normalize_flags & DDS_STREAM_NORMALIZE_FLAG_PREVENT_TYPE_WIDENING) != 0`, and delete `:6229-6230`. Under D4(b), keep them, keyed on the private EXACT_TYPE bit instead.
- A missing tail is then rejected only if it contains a non-optional member, which mirrors the mutable path exactly.
- **Behaviour** (verified, XCDR1 and XCDR2, ALLOW + flag):
  - `AppA→AppAOpt` delivers `{a=1, b absent}`; before, every sample was dropped;
  - nested `OutW→OutR` (mutable outer, appendable inner with an extra optional member) delivers;
  - `AppA→AppAB` is still rejected by the matcher.
- **Runtime check (b) stays.** After PTW-4, both (a) and (b) fire only for writers matched by type name alone (`ddsi_qosmatch.c:223-239`, no TypeInformation). There they are the only defence, and they agree with the matcher.
- **DISALLOW_TYPE_COERCION interaction (decision D4).**
  - Under DISALLOW, the flag is forced on (`ddsi_plist.c:517-525`). With TypeInformation, the minimal IDs must be equal (`ddsi_qosmatch.c:253-259`). WP-EQ keeps that comparison exact; the relaxed strong assignability does not apply to DISALLOW.
  - A writer whose type is identical to the reader's never leaves an appendable tail out: an absent optional member is a presence flag in XCDR2 and a zero-length PHDR in XCDR1 (the `*-optional-absent` rows in `cdrstream.c`).
  - So under DISALLOW a missing tail proves that the writer's type differs, and the writer can only have been matched by name.
  - Today the flag rejects it. Without D4(b), commit 1 would make a DISALLOW reader accept such a narrower name-only writer.
  - The normalize flags cannot tell ALLOW+flag from DISALLOW: both get PTW|RFC (`dds_sertype_default.c:233-235`). The derive call does get the effective `kind` (`dds_reader.c:626-627`).
  - The mutable path is not comparable: an identical mutable writer does omit absent optional members, so there a missing member proves nothing.

#### 3. Shared infrastructure

- **`DDSI_NONASSIGN_WIDENING`**: reason code, string and detail case. Used by the struct and union rejections in this package. WP-E (ENUM-1) adds another code in the same place. Both insert before `DDSI_NONASSIGN_UNKNOWN`, so the merge is trivial.
- **`xt_nonassign_path.label_valid` and `xt_non_assignable_union_widening`:** the first use of the union path label in diagnostics. Other union reasons (MISSING_CASE, UNION-3 DISCARD) can set `label_valid` to report the offending label.
- **`xt_union_writer_labels_cover_common_values`:** a generic predicate for "T2's explicit labels cover every value valid in both", with a witness. WP-U can reuse it if it needs a domain-coverage test across two discriminator types.
- **New `appendable_required_tail` parameter**, plus the D4(b) private EXACT_TYPE bit if chosen: local to cdrstream and the default sertype, and not part of the installed API (see D4). WP-C (CON items) touches nearby normalize code, so whoever lands second has a small textual conflict. The principle's exclusion of defaults that come from the reader's own try_construct must stay consistent with how CON-2 maps nested failures to USE_DEFAULT.
- **Cross-package dependencies:**
  - WP-EQ keeps IS_DEFAULT in minimal flags (REP-8, section 8);
  - WP-U UNION-1 provides label lookups that do not depend on the stored order (an over-rejection otherwise);
  - WP-U's 1.4 union rules decide which members correspond, before the widening check runs;
  - WP-E ENUM-1 provides consistent enum literal values between T1 and T2. The enum path of check (2) compares literal values.

#### 4. Wire and compatibility

- **Emitted bytes.** No TypeObject, TypeIdentifier, hash or PID changes. The TCE PID (`ddsi_plist.c:546-606`) is unchanged.
- **Python binding (`cdds-py`).** Unaffected. It builds TypeObjects, but matching runs in the C library. Its sertype does no derivation (`clayer/pysertype.c:681-687`) and normalizes without flags (`pysertype.c:195`), so Python readers have no runtime widening checks before or after. The same holds for the C++ binding.
- **Matching across versions.** Both endpoints evaluate the reader's policy, so a mix of old and new Cyclone gives one-sided matches when they disagree. This happens only with the non-default flag. The flag for strong assignability (WP-EQ) covers only that rule, so it does not prevent this. "Old Cyclone" is ≤11.1:

| Category | New Cyclone | Old Cyclone |
|---|---|---|
| Structs (PTW-4): mutable optional writer member vs non-optional reader member | rejects | accepts |
| Unions (PTW-3): the "accept" rows above | accepts | rejects |

  - **Structs:** an old writer matches and sends to a new reader that ignores it. With reliability, the writer keeps unacknowledged data for that reader. This is the same failure mode as any existing one-sided match, for example the PTW-1 cross-vendor case. In the opposite combination, the old reader drops samples without b, as it does today.
  - **Unions:** the new reader waits on a writer that never sends to it, and the old writer reports incompatible QoS. The union widening decisions only ever relax (the superset argument above), so this package never makes a new reader refuse a union pair that an old writer accepts.
- **Runtime (PTW-2(a)):** local to the reader. Old writers matched by name now deliver to new ALLOW+flag readers. Under D4(b), DISALLOW readers behave as before.
- **Local sertype identity.**
  - Without D4(b), none of the commits changes the flag set.
  - D4(b) adds a private normalize flag bit for DISALLOW readers. That changes `normalize_flags`, which feeds the local sertype hash (`dds_sertype_default.c:134`) and never goes on the wire.
  - The assertion in `ddsc_qos_reader_type_consistency_normalization` (`qos.c:1041`) changes accordingly.
  - The deferred REQUIRE_FULL_CONSUMPTION options have the same local-only effect.
- **Migration:** none needed beyond release notes. Name the two categories in the table above, and say that a reader with prevent_type_widening sees one-sided matches against older Cyclone until both sides are upgraded.

#### 5. Decision points

**D1. The PTW-3 refinement.** **Decided: (a)**, the per-discriminator-value rule. It is "no data invented" applied per value, it treats unions the same way as PTW-4, and it accepts every truncation. The literal reading of the annotation, under which reader-only cases are never widening, is rejected: it would accept `SN→SX`, `SN→SL` and `SN→SD`, where a legal writer value makes the reader invent `z`.

**D2. Reader discriminator with `@try_construct(USE_DEFAULT)` and writer values invalid in T1.**
- (a) Exclude, as designed. **Recommended.** The default results from the reader's own choice, just as struct try_construct defaults are excluded.
- (b) Include. A writer value invalid in T1 that selects no writer member, while T1's discriminator default selects a member, counts as widening. This adds about 15 lines using `xt_writer_invalid_value_count` (`:4015`) and `xt_union_writer_explicit_invalid_disc_label_count` (`:4068`).

**D3. Runtime enforcement for unions matched by name only.**
- (a) No union runtime check, as designed. **Recommended.** It fixes no observed defect, and name-only matching is already loose in many ways.
- (b) Mirror (a) and (b) for unions: under the flag, an omitted case that the reader selects becomes a normalize error. This touches `normalize_uni` at `dds_cdrstream.c:5661` and the mutable-union absent paths at `:5869-5873` and `:5932-5934`.
- (c) Drop all runtime widening checks, including (a) and (b), and rely on the matcher alone. This contradicts the checked result that keeps (b).

**D4. DISALLOW_TYPE_COERCION readers and a missing optional appendable tail (PTW-2(a)).**
- (a) Accept, as ALLOW+flag readers do after commit 1.
  - Simplest.
  - It loosens DISALLOW for name-only matches: the sample is evidence that the writer's type differs, and the reader asked for no coercion.
- (b) Keep rejecting for DISALLOW with a private, derived flag bit. **Recommended.**
  - The bit is not added to the public `enum dds_stream_normalize_flags` in the installed `dds_cdrstream.h`. An earlier version of this design added a public `DDS_STREAM_NORMALIZE_FLAG_EXACT_TYPE`. That would have put part of the deferred REQUIRE_FULL_CONSUMPTION question into the installed API, to be merged or removed later.
  - New non-installed header `src/core/cdr/src/dds__cdrstream.h`. Only `include/` is installed (`src/core/cdr/CMakeLists.txt:25-28`), so the header stays private. It contains:
    - `#define DDS_STREAM_NORMALIZE_PRIVATE_FLAG_EXACT_TYPE (1u << 31)`, with the comment: derived by the default sertype for DISALLOW_TYPE_COERCION readers; the writer type is known to be identical, so a missing appendable tail is an error;
    - a static assertion that the bit is disjoint from the public flags.
  - Build plumbing:
    - add the header to the cdr source list;
    - in the `if(TARGET ddsc)` branch, add `target_include_directories(ddsc PRIVATE "${CMAKE_CURRENT_LIST_DIR}/src")`;
    - add `cdr/src` to `cunit_ddsc`'s include directories (`src/core/ddsc/tests/CMakeLists.txt:239-247`), next to the `ddsc/src` and `ddsi/src` private paths already there.
  - `sertype_default_derive_sertype` ORs the bit in iff the effective `tce_qos.kind == DISALLOW`. It reaches `dds_stream_normalize_to_istream_with_flags` through the existing `normalize_flags` field. The public `uint32_t flags` parameters are unchanged.
  - At `:6229-6230`, test the private bit instead of `PREVENT_TYPE_WIDENING`.
  - The public doc comment of `dds_stream_normalize_with_flags` adds one sentence: bits outside `enum dds_stream_normalize_flags` are reserved. cdds-py passes none (`pysertype.c:195`), and the C++ binding does not normalize.
  - Cost: about 15 lines, a private header, and a local sertype hash change for DISALLOW readers. There is no new public API.
  - **Effect on the deferred decision.** The derived REQUIRE_FULL_CONSUMPTION stays exactly as it is: PTW|RFC for both ALLOW+flag and DISALLOW. The bit only keeps today's DISALLOW tail rejection after commit 1 relaxes the ALLOW+flag case. It does follow the shape of RFC-1 (DISALLOW-only strictness), but for a check that exists today and only for this one path.
  - **Later, whatever you decide on RFC:** under option RFC-1 (section 7) the private bit coincides with RFC and is deleted, with no public trace. Under RFC-2 or RFC-3 it stays private.
- (c) Choose RFC-1 now: RFC only for DISALLOW, and key the tail rejection on RFC.
  - This avoids a new flag but forces the decision you deferred: ALLOW+flag readers would stop rejecting malformed tails (#2453).
  - Choose this if you would rather decide D4 and REQUIRE_FULL_CONSUMPTION together.

#### 6. Tests

All runs use the AGENTS.md environment. When verifying this package locally, also set `UBSAN_OPTIONS=halt_on_error=1`: the default sanitizer build only prints UBSan reports, so overflow-type defects can hide behind passing tests.

**`src/core/ddsc/tests/cdrstream.c`, `check_appendable_prevent_type_widening_normalize` (`:5865`):**
- Flip `strict_valid` to true for `xcdr1-optional-missing` (`:5878`) and for both `nested-optional-mu-missing` rows (`:5886-5887`).
- Add `{ "xcdr2-optional-missing", D(a2), XCDR2, true, true, CDR(DHDR(32,1)) }`.
- `*-wide-missing-tail` and `nested-mu-missing` stay false, as negative tests.
- Under D4(b), add an `exact_valid` column and a third `run_test_normalize` with `PREVENT_TYPE_WIDENING | REQUIRE_FULL_CONSUMPTION | DDS_STREAM_NORMALIZE_PRIVATE_FLAG_EXACT_TYPE` (from the private `dds__cdrstream.h`):
  - the `*-optional-missing` and `*-wide-missing-tail` rows → false;
  - the `*-optional-absent`, `*-complete` and `*-present` rows → true.
- `check_mutable_prevent_type_widening_normalize` (`:5043`) is unchanged and remains the regression test for (b).

**`src/core/ddsc/tests/XSpaceTypeConsistencyEnforcement.idl`** (after `:37`; prototyped):
```idl
@mutable struct t6_3 { long f1; @optional long f2; };
@appendable union t7_3 switch (long) { case 1: long f1; case 2: short f2; default: long f3; };
@appendable union t7_4 switch (long) { case 1: case 3: long f1; };
enum E3 { A, B, C };
@appendable union t8_1 switch (E3) { case A: long f1; case B: long f2; };
@appendable union t8_2 switch (E3) { case A: long f1; case B: long f2; case C: long f3; };
@appendable union t8_3 switch (E3) { case A: long f1; case B: long f2; default: long f3; };
@appendable union t9_1 switch (boolean) { case TRUE: long f1; };
@appendable union t9_2 switch (boolean) { case TRUE: long f1; case FALSE: long f2; };
@appendable union t9_3 switch (boolean) { case TRUE: long f1; default: long f2; };
```

**`xtypes_assignability.c`, `type_widening` (`:552`).**
- Add rows as (rd, wr, {flag off, flag on}). All are prototyped and pass; flipping one expectation makes the test fail, which shows the rows take effect.
- The existing theory row "widen union type, prevent_type_widening" (t7_2 ← t7_1, false) still holds. Also add the t7_1 ← t7_2 row to the `type_consistency_enforcement` theory.

| Reader ← writer | Expected | Covers |
|---|---|---|
| t6_2 ← t6_3 | {true, false} | PTW-4 |
| t6_3 ← t6_2 | {true, true} | |
| t7_1 ← t7_2 | {true, true} | truncation |
| t7_2 ← t7_1 | {true, false} | |
| t7_3 ← t7_1 | {true, false} | reader default, writer without one |
| t7_1 ← t7_3 | {true, true} | |
| t7_4 ← t7_1 | {true, false} | reader-only label |
| t7_1 ← t7_4 | {true, true} | |
| t7_4 ← t7_3 | {true, true} | **IS_DEFAULT regression:** accepted only because the minimal writer type keeps its default member |
| t7_3 ← t7_3 | {true, true} | identity |
| t8_3 ← t8_2 | {true, true} | |
| t8_3 ← t8_1 | {true, false} | |
| t8_2 ← t8_1 | {true, false} | |
| t8_1 ← t8_2 | {true, true} | |
| t9_3 ← t9_2 | {true, true} | |
| t9_3 ← t9_1 | {true, false} | |
| t9_2 ← t9_1 | {true, false} | |
| t9_1 ← t9_2 | {true, true} | |

**`src/core/ddsc/tests/typewrap.c`** (both prototyped and passing with UBSan fatal):
- `CU_Test (ddsc_typewrap, union_prevent_widening_domains)` builds the union types directly, following the `union_default_domain` pattern (`:3689`). It covers every case in the unit-level table in PTW-3. Each rejection asserts:
  - `reason.code == DDSI_NONASSIGN_WIDENING`;
  - `strstr (reason.detail, "(discriminator value N)")` for the expected witness;
  - for the int8 case, also `"reader member id=2"`.
  - In the no-default case, the reader member carries labels {1,5}. Label 1 overlaps the writer, so the rejection is WIDENING rather than NO_OVERLAP.
  - With the flag off, the int8 pair is accepted.
  - With the rebase onto WP-U, it also covers the second unit-level table: the int64 `INT64_MIN` witness, int8 with 127 dropped (`c` reaching `hi`), uint64 0..255, the uint32 value 4294967295 (VAL-2), the 64-bit bitmask without a witness, and the order-pinning row that expects NO_OVERLAP with the flag on and off. If you prefer the checked result's order, only that last row changes.
- **Fatal-UBSan requirement for the witness tests.** `union_prevent_widening_domains` guards overflow-free witness arithmetic only if UBSan reports are fatal, because the old overflow passed the test with a printed report. Until X6 (integration) makes them fatal in the build or in AGENTS.md, the commit that rebases PTW-3 onto WP-U must be verified with `UBSAN_OPTIONS=halt_on_error=1` and `ctest -R ddsc_typewrap_union_prevent_widening_domains`, plus the full typewrap and xtypes_assignability suites. The PR description lists that run.
- `CU_Test (ddsc_typewrap, struct_prevent_widening_optional)` uses a mutable writer `{1: a, 2: @optional b}` and a reader `{1: a, 2: b}`:
  - rejected with `DDSI_NONASSIGN_WIDENING`;
  - the detail contains "reader member would take a default the writer did not send" and "writer member id=2";
  - the reverse direction is accepted;
  - with the flag off, it is accepted.

**`src/tools/xmltype/tests/widening/`** (new group; add `add_subdirectory(widening)`).
- `types.xml` combines the probe types (`.../wpp/probe/t.xml`): `AppA`, `AppAOpt`, `AppAB`, `MW`, `MR`, `InApp`, `InAppOpt`, `OutW`, `OutR`, the unions UN, UX, UD, UL, UDX, UE2, UE3, UE2D, UB1, UB2, UBD, MUN and MUX, and their wrapper structs (`S*`, `MSN`, `MSX`). Boolean labels must be written as 1 and 0.
- Samples:
  - `a.xml`, `ab.xml`, `o.xml`;
  - `u1.xml` (`d=1, x=7`), `u4z.xml` (writer `d=4, z=7`), `u4.xml` (reader `d=4, w=7`);
  - `ue.xml` (`d=A`), `ub.xml` (`d=true`).
- All cases use `TCE 11011`.
  - **Both XCDR versions** (default `xmltype_case`):
    - deliver: `AppA/AppAOpt` (a→a), `OutW/OutR` (o→o), `MR/MW` (ab→ab), `MSX/MSN` (u1→u1);
    - `-q type-consistency`: `MW/MR`, `AppA/AppAB`, `MSN/MSX`.
  - **`XCDR 2` only** (appendable unions; XCDR1 topic creation returns 77, as in `union_extensibility/CMakeLists.txt:31-34`):
    - deliver: `SX/SN`, `SL/SN`, `SD/SN` (u1), `SD/SDX` (u4z → expect u4), `SE3/SE2D` (ue), `SB2/SBD` (ub);
    - `-q type-consistency`: `SN/SX`, `SN/SL`, `SN/SD`, `SX/SD`, `SE2/SE2D`, `SB1/SBD`.
  - `SD/SDX` and `SE3/SE2D` are also IS_DEFAULT regressions at the xmltype level.
- Every case was run with the probe runner `.../wpp/probe/r.sh` against the prototype build, with the results stated: XCDR1 rc=77 for all appendable-union cases, and rc=0 everywhere else.

**Full run:**
```sh
LSAN_OPTIONS=detect_leaks=1 CYCLONEDDS_URI="<General><Transport>fakeudp</Transport></General>" ctest --test-dir build -j2 --output-on-failure
```
In particular, `ddsc_qos_reader_type_consistency_normalization` (`qos.c:1024`) must keep passing. Under D4(b), update its expected flags at `:1041` to include `DDS_STREAM_NORMALIZE_PRIVATE_FLAG_EXACT_TYPE`; the test reads `normalize_flags` directly and includes the private header.

#### 7. Commit plan

Commits 2 and 3 change match decisions and are part of the update. Commit 1 changes neither matching nor the wire, so it may land on master at any time.

1. **"Accept an omitted optional tail under prevent_type_widening"** (PTW-2(a), and D4 if (b)).
   - Contents:
     - the `dds_cdrstream.c` changes;
     - for D4(b): the private `src/core/cdr/src/dds__cdrstream.h` with `DDS_STREAM_NORMALIZE_PRIVATE_FLAG_EXACT_TYPE`, the two include-directory lines, the reserved-bits sentence in `dds_cdrstream.h`, the derivation in `dds_sertype_default.c:233-235`, and the `qos.c:1041` update;
     - the cdrstream test rows;
     - the xmltype `widening` group with the runtime cases only (AppA/AppAOpt, OutW/OutR, both XCDR versions).
   - Dependencies: none. It can land first, and it fixes the medium-severity data loss.
2. **"Count optional writer members as type widening"** (PTW-4).
   - Contents:
     - the `xt_is_assignable_from_struct` change, including the matched `m2` in the path;
     - `DDSI_NONASSIGN_WIDENING` with its string and detail text;
     - the comment fixes at `:4822` and `:4834`;
     - IDL type `t6_3` and its rows;
     - `struct_prevent_widening_optional`;
     - the xmltype `MW/MR` and `MR/MW` cases.
   - Coordination: lands after WP-K 1 and 2, which edit the same loops; the reason-code insertion point with WP-E.
3. **"Apply prevent_type_widening to unions per discriminator value"** (PTW-3).
   - Contents:
     - remove the widening term from `:4305` and Rule B (`:4334-4335`);
     - `label_valid`, `xt_non_assignable_union_widening`, the two helpers and the call;
     - the union detail suffix;
     - the union IDL types and rows, including the t7_4 ← t7_3 IS_DEFAULT regression;
     - `union_prevent_widening_domains`, including the rebase rows (`int64_t` witness, order pin), verified with fatal UBSan;
     - the xmltype union cases (appendable with `XCDR 2`, mutable with both).
   - Dependencies:
     - WP-U's label index, its UNION-2 rewrite of `:4234-4306` and its 1.4 union rules land first (integration §3.1). What remains here is removing the widening term, deleting Rule B and adding the new check;
     - commit 2, for the reason code.
   - Also update the `dds_qset_type_consistency` doc (`dds_public_qos.h:589`) to summarise Cyclone's semantics: the reader is the wider type; optional members, truncation and per-value unions; and the DISALLOW behaviour from D4.
4. **(Deferred, only after you decide)** "Stop deriving full consumption from prevent_type_widening". See the outline below.

**REQUIRE_FULL_CONSUMPTION (outline only, deferred by you).**
- Today `sertype_default_derive_sertype` sets `PREVENT_TYPE_WIDENING | REQUIRE_FULL_CONSUMPTION` whenever the flag is on (`dds_sertype_default.c:234-235`).
- The full-consumption check (`dds_cdrstream.c:6829-6834`) guards against truncation, which is the bullet's direction and contradicts "reader is wider". It has no visible effect on data from a wider writer:
  - XCDR2 skips to the end of the DHEADER;
  - PL members are skipped;
  - XCDR1 appendable sets `*off = st->size`.

  It does reject malformed tails (the #2453 case).
- Options:
  - (RFC-1) Set it only for DISALLOW_TYPE_COERCION: `(kind == DISALLOW ? RFC : 0) | (ptw ? PTW : 0)` on the effective policy. This matches the header comment (`dds_cdrstream.h:119-127`), and `qos.c:1041` still passes. If D4(b) has landed, the private EXACT_TYPE bit then equals RFC and is deleted; because it never was public, nothing in the installed API changes.
  - (RFC-2) A separate opt-in: a reader QoS property or a configuration element, independent of the TCE policy.
  - (RFC-3) Keep it, and document it as a malformed-tail check.

#### 8. Risks and open points

- **One-sided matches** when the flag is set, against older Cyclone (section 4) and against peers that follow the 1.3 bullet or 1.4 (PTW-1, section 1). The flag is not the default; this needs release notes.
- **Stricter struct matching (PTW-4).** Users with the flag who pair a mutable optional writer member with a non-optional reader member lose the match. Today they lose only the samples without the value; now they see policy 24 instead.
- **IS_DEFAULT (bit 6) must stay in minimal union member and enum literal flags.** The REP-8 emission change in the update leaves out only IS_NESTED and IS_AUTOID_HASH, so this holds as designed (WP-EQ). Why the mask constant must not be applied:
  - The spec contradicts itself here. 1.3 defines `IS_DEFAULT` at position 6 (`DDS-XTypes-1.3.md:13550`). `MemberFlagMinimalMask = 0x003f` (`:13565`) keeps bits 0-5 (T1, T2, X, O, M, K) and so drops D. The comment above it (`:13563`) says it selects T1, T2, O, M, K, D, which is 0x007b.
  - Read as a whole, default-member semantics affect assignability (the union default rules, Table 19), so the comment's intent is right and the value is the defect.
  - The matcher runs on MINIMAL types. If 0x003f were applied literally:
    - `t1_def_m` and `t2_def_m` would always be NULL;
    - check (0) would never fire and (2) would never run;
    - `SD→SDX`, `t7_4 ← t7_3` and every pair with a writer default member would be decided as if the writer had none;
    - all existing union default rules would break, as would validation of a member without labels.
  - IS_OPTIONAL (bit 3) is in the mask and stays.
  - Regression tests: `t7_4 ← t7_3`, xmltype `SD/SDX` and `SE3/SE2D`.
  - The mask defect should go into the OMG comment together with the per-value union widening point below.
- **DISALLOW loosening (D4).** If D4(a) is chosen, release notes must say that DISALLOW readers matched by name accept a narrower appendable writer whose missing tail is entirely optional.
- **Diagnostics.**
  - The union witness is exact for enum, integer, char, boolean and bitmask discriminators within the int32 label domain.
  - It is absent only for types with on the order of 2^30 labels.
  - For int64 and uint64 it is the smallest unlabelled value in that domain, not the smallest value overall.
  - After the rebase onto WP-U's `int64_t` index, these three points change: the integer witness is the smallest unlabelled value of the whole normalised domain (`INT64_MIN` for int64), it always exists for integer kinds, and it is absent only for a bitmask whose first unlabelled submask is above `INT64_MAX`.
- **1.4 support, later: optional union members.** 1.4 Beta 1 allows every union member except the discriminator to be optional (7.2.3.2.4.4.7, p.85). When Cyclone accepts the flag on union members, `xt_union_no_widening` has to change in two places:
  - a reader member with IS_OPTIONAL is skipped in (1) and (2), because it takes no value when nothing was sent;
  - a writer member with IS_OPTIONAL opposite a non-optional reader member counts as widening, by the same reasoning as PTW-4.
  - Table 19 in 1.4 says such a reader member gets its default value according to its type, while 7.2.3.2.4.4.7 says no default value is provided for an omitted optional member. Put this in the OMG comment too.
- **Spec comment** (fold into the PTW-1 OMG comment):
  - 1.3 and 1.4 Beta 1 need a per-discriminator-value definition of widening for unions, including a writer union without a default member, whose discriminator may select no member;
  - the MemberFlagMinimalMask contradiction above.
- **Runtime scope.** The struct runtime checks (a) and (b) remain only as a safety net for name-only matches. D3 decides whether unions get the same; the recommendation is no.
- **Sanitizer setting (open point outside this package).** The repository's sanitizer build makes UBSan reports non-fatal, which is how the witness overflow hid behind a passing test. Consider `-fno-sanitize-recover=undefined` in the SANITIZER CMake setup, or `UBSAN_OPTIONS=halt_on_error=1` in AGENTS.md's test command.

#### Review notes

All five review issues hold, and all are fixed. None was rejected.

1. **Witness UB for 64-bit discriminators.** Confirmed: `v - range.min` overflowed `int64_t`, and `(int32_t) range.min` truncated INT64_MIN.
   - The witness search now works in the int32 label domain `[max(min, INT32_MIN), min(max, INT32_MAX)]` with `int64_t` bounds, and the coverage test uses `uint64_t` only.
   - The bitmask witness is now computed by submask enumeration instead of being 0.
   - The unit test asserts the witness (−128, 127, −2147483648, 127, 5) and passes with `UBSAN_OPTIONS=halt_on_error=1`.
2. **IS_DEFAULT and MemberFlagMinimalMask.** Confirmed: the 0x003f value drops bit 6. The spec's own comment lists D, so the spec is internally inconsistent.
   - The risk statement is corrected and made a hard WP-EQ requirement.
   - Regression row `t7_4 ← t7_3` was added and verified, alongside xmltype `SD/SDX` and `SE3/SE2D`.
3. **xmltype XCDR1 with appendable unions.** Confirmed: rc=77 for every appendable-union pair with XCDR1.
   - Those cases now use `XCDR 2`. Struct cases and the mutable-union pair (`MSX/MSN`, `MSN/MSX`, verified with both versions) keep both XCDR versions.
   - The overview no longer claims both versions for unions.
4. **Diagnostics not prototyped.** Confirmed.
   - The prototype now has the WIDENING detail case, `label_valid`, `xt_non_assignable_union_widening`, the matched `m2` in the struct path, and the `struct_prevent_widening_optional` test, all with assertions on `reason.detail`.
   - While adding the assertions, I found that the v1 test case "reader without default, label 5 → rejected" was actually rejected for NO_OVERLAP. The reader member now has labels {1,5} and {1,4}, and the case asserts WIDENING.
5. **PTW-2(a) loosens DISALLOW.** Confirmed: with TypeInformation, DISALLOW requires equal minimal IDs, and an identical appendable writer never omits a tail.
   - This is now decision D4, recommending a dedicated `EXACT_TYPE` normalize flag that is independent of the deferred REQUIRE_FULL_CONSUMPTION question.
6. **Completeness critic.** Two points, both taken.
   - A public `EXACT_TYPE` enum value in the installed `dds_cdrstream.h` would partly decide the deferred REQUIRE_FULL_CONSUMPTION question in the API. D4(b) now uses a private, derived bit in a non-installed header, and D4(c) is labelled as the way to decide both together.
   - The integration (C1) moved the union check before NO_OVERLAP and dropped the int32 witness clamp. The placement after NO_OVERLAP is kept (the integration has since adopted it as step 12, last), with its reasons and the departure from the checked result stated in PTW-3. The witness arithmetic is re-derived for normalised `int64_t` values without the clamp, and new fatal-UBSan rows guard it (unit-level table, section 6).
   - The reviewer's cross-package notes (WP-EQ, WP-U UNION-1/2/3/8, WP-E, WP-C, WP-K, R-1 (WP-K 0) with commit 1) are folded into sections 2, 3, 5 and 8.

### WP-EQ: Strong assignability and minimal equivalence

#### 1. Overview

Three items have one root cause. Cyclone decides "minimal equivalence" by comparing Minimal TypeIdentifiers exactly, and those identifiers hash information that, read as a whole, the spec says does not affect assignability:
- REP-8: IS_NESTED (N) and IS_AUTOID_HASH (H) in struct and union flags.
- REP-10: alias objects at every depth below the pair being compared.
- TCE-8: member name hashes when ignore_member_names=TRUE.

Exact comparison only matters where XTypes 1.3 needs *strong* assignability, which is when T2 is not delimited:
- members of final and appendable structs (ddsi_typewrap.c:4816);
- array, sequence and map elements, and map keys (4939, 4950, 4959, 4965);
- union discriminators (4200).

DISALLOW_TYPE_COERCION also compares Minimal TypeIdentifiers exactly, at the top level (ddsi_qosmatch.c:253-259). It asks for equivalent types, not for strong assignability, so it stays as it is.

The design has three parts:
1. **Relaxed strong assignability.** One mechanism, the **erased minimal identifier**, regenerates the Minimal TypeIdentifier of a type graph with the existing `xt_typeid_gen_context` generator (ddsi_typewrap.c:174-199, 5580-5600, 6141-6173, 6211ff), applies an *erasure*, and compares the results. Erased identifiers are never emitted.
2. **A strict option and an SPDP flag.** The relaxed relation is the default. `Compatibility/StrictAssignability` selects the strict one, and an SPDP flag tells other Cyclone participants that strict mode is off. A pair uses the relaxed relation only if both sides are relaxed. Cyclone up to and including 11.1 sends no flag, so it counts as strict, and both sides then use the relation it already has.
3. **REP-8 emission.** idlc, typewrap and cyclonedds-python leave N and H out of Minimal TypeObjects, in the update. The idlc option `-f legacy-minimal-type-flags` keeps the old identifiers (D7, decided).

The two relations:

| | Strict | Relaxed |
|---|---|---|
| Outermost alias of both operands | resolved | resolved |
| T2 delimited | ordinary assignability | ordinary assignability |
| T2 not delimited | published Minimal TypeIdentifiers are equal | erased Minimal TypeIdentifiers are equal |
| Erased | nothing | N and H (REP-8); aliases at every depth that carry no units or ranges (REP-10); struct and union member names if ignore_member_names is set (TCE-8); union label order and explicit labels on the default member (UNION-1, WP-U); IS_KEY and IS_MUST_UNDERSTAND on struct members and discriminators (K-D2(b)) |

- Strict is what Cyclone ≤11.1 does in `xt_is_strongly_assignable_from` (3804). Checked in 11.0.1 and 11.1.0, and in 0.10.5, which differs only for plain collections with invalid try-construct flags. Resolving the outermost alias is part of it, and 1.3 supports that: 7.2.4.4.3 treats an alias as its base type.
- The erasure removes exactly what the table names. In particular, multi-type SCCs keep their stored member order (D5), so fully qualified type names still count wherever they count today.
- try_construct, optional and external flags are not erased. IS_KEY and must_understand are, if you accept K-D2(b): where the identifiers are otherwise equal, both sides have every member, and the key is checked separately.

Prototype in `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/design/wpeq/`. It covers the erasure and the emission mask in typewrap. **The strict option, the SPDP flag, their plumbing and the idlc changes are not prototyped.**
- `proto.diff`: about 120 changed lines in ddsi_typewrap.c.
- `proto_d5b.diff`: the D5(b) SCC ordering, on top of `proto.diff`.
- Probes: `probe/P.idl` with `probe/t.c`, and `probe/Q.idl` with `probe/tq.c`.
- Environment switches, prototype only: `XT_ERASE_ALIASES`, `XT_D5A` (discovery-order SCCs, the rejected variant) and `XT_MASK_EMIT` (library-side emission masking).

Prototype results (both directions run for every pair):

| Pair | Baseline (edc118d97) | Prototype (D5(b)) |
|---|---|---|
| ON1/ON2 (@nested), OH1/OH2 (@autoid(HASH) vs @hashid), OU1/OU2 (@nested union) | rejected, WR_TYPE_NOT_DELIMITED | accepted |
| AP1/AP2, SQ1/SQ2, OAA1/OAA2, ARR1/ARR2, OT1/OT2 (recursion through a typedef'd sequence), ORB/OWB (2-type SCC with an alias) | rejected | accepted with alias erasure |
| SeqA/SeqB, DirA/DirB, OUA/OUB | rejected | accepted with ignore_member_names, rejected without it |
| Negatives (short vs long, alias plus changed @id, 2-SCC with short, extra member) | rejected | rejected, same reason codes |
| OM/ON (2-type SCC whose type names sort in reverse order) | rejected | **rejected** (accepted only with `XT_D5A`) |

Suite runs with the prototype build:
- With `XT_ERASE_ALIASES=1` and D5(b): **all 1950 tests pass** (full `ctest`, 4 xcdr1 xmltype cases skipped as usual).
- With `XT_MASK_EMIT=1` added (typewrap masks, idlc unchanged): exactly three tests fail, namely `ddsc_typebuilder_topic_desc`, `ddsc_typelookup_resolve_dep_type_dynamic_minimal` and `ddsc_typelookup_resolve_dep_type_descriptor_minimal`. These are the cross-site guards discussed in 2.3 and section 4.

Items covered: REP-8 (receive side and emission), REP-10, TCE-8, plus the 7.6.3.4.2 symmetry analysis.

#### 2. Items

##### 2.1 Shared mechanism: erased minimal identifiers

**Root cause.** `xt_is_equivalent_minimal` (ddsi_typewrap.c:3758-3777) works in three steps:
1. It accepts on pointer or identifier equality (3761).
2. It returns false when both operands already carry minimal ids (3765-3766).
3. Otherwise it generates ids with `reuse_minimal_ids=true` (6178-6197), so stored ids are copied verbatim (5455, 6143).

None of these steps can erase anything. `xt_is_strongly_assignable_from` (3803-3818) unaliases only the immediate pair (3806).

**Data structures** (ddsi_typewrap.c, ddsi__typewrap.h):
- `struct xt_typeid_gen_context` (174) gets a new field `uint32_t erase`. Its bits are defined in `ddsi__typewrap.h`:
  - `DDSI_XT_ERASE_TYPE_FLAGS` (1): struct and union flags `&= DDS_XTypes_TypeFlagMinimalMask`.
  - `DDSI_XT_ERASE_ALIASES` (2): an alias is replaced by its related type, at every depth.
  - `DDSI_XT_ERASE_MEMBER_NAMES` (4): name_hash is zeroed for struct and union members only.
  - `DDSI_XT_ERASE_UNION_LABEL_ORDER` and `DDSI_XT_ERASE_DEFAULT_MEMBER_LABELS`: added by WP-U's label-order erasure commit (section 3).
  - `DDSI_XT_ERASE_KEY_MU_FLAGS`: IS_KEY and IS_MUST_UNDERSTAND are cleared in struct member flags and in the discriminator flags (K-D2(b)).
- New cache:
  ```c
  struct xt_erased_id { const struct xt_type *xt; bool valid; struct DDS_XTypes_TypeIdentifier id; };
  struct xt_erased_ids { uint32_t erase; struct ddsrt_hh *ids; };   /* keyed by xt pointer */
  ```
- `struct xt_assignability_context` (209) gets a `struct xt_erased_ids erased` member and the mode, `enum ddsi_strong_assignability strong_assignability` (2.2). Both are set up in `ddsi_xt_is_assignable_from` (5165; the context initialiser is at 5177-5182). The cache is freed next to 5195-5196.

**Generator changes.** All of them are conditional on `context->erase != 0`, so emitted ids do not change.
- `xt_typeid_gen_context_init` (5580) becomes a wrapper around a new `xt_typeid_gen_context_init_erase (ctx, root, kind, reuse_minimal_ids, erase)`. Erasure implies no reuse of stored minimal ids or of stored SCC *hashes*: guard 5964 with `!context->erase`. The SCC *order* is handled below.
- `xt_typeid_gen_add_dep` (5453):
  - with ALIASES, follow `alias.related_type` before classifying, so alias nodes never enter the Tarjan graph;
  - a missing definition returns `DDS_RETCODE_BAD_PARAMETER`, as in reuse mode. The erased id is then unavailable and the literal result stands.
- `xt_typeid_gen_emit_typeid` (6141): with ALIASES, unalias `xt` first. This covers member types, base types, discriminators, and plain-collection element and key ids, because `get_plain_collection_element_id` (6009) calls it.
- `xt_typeid_gen_is_non_hash` (5214) and the default case of `xt_typeid_gen_node_add_deps` (5446): treat `erase` like `reuse_minimal_ids`. A received hash-identified collection then keeps its hash identity, as it does in the literal comparison.
- `xt_typeid_gen_emit_typeobject`, minimal branch:
  - 6238 and 6256: mask flags when `erase & TYPE_FLAGS`;
  - after 6249 and 6278: zero `detail.name_hash` when `erase & MEMBER_NAMES`;
  - enum literals (6331), bitmask flags (6347) and bitset fields are not touched (TCE-9, ENUM-3);
  - of the member flags, only IS_KEY and IS_MUST_UNDERSTAND are cleared, at 6247 (struct members) and 6258 (discriminator), when `erase & KEY_MU_FLAGS`. MemberFlagMinimalMask is never applied (see 2.3).
- **SCC order under erasure (D5(b)).** `xt_typeid_gen_finalize_recursive_scc` (5960ff) sorts with a new comparator, `xt_typeid_gen_node_stored_scc_cmp`, instead of `xt_typeid_gen_node_name_cmp` (5624-5633):
  - If both nodes carry a stored minimal SCC id (`xt->id.x._d == TI_STRONGLY_CONNECTED_COMPONENT`, `sc_component_id._d == EK_MINIMAL`, same SCC hash), it orders them by the stored `scc_index`.
  - Otherwise it falls back to `xt_typeid_gen_node_name_cmp`. Complete-kind nodes then sort by fully qualified name, as the emitter does today. Unnamed nodes sort by `_d`, then by Tarjan index.
  - Erasing aliases only removes nodes from an SCC and never creates one, so the erased SCC is the stored SCC minus its aliases, in the same relative order.
  - Why the stored order and the name order agree: Cyclone derives the stored minimal order from the complete names (5966 on a complete-kind graph), so a complete-kind operand (name order) and a minimal-kind operand (stored order) of the same type give the same erased id.
  - The SCC hash itself is recomputed from the erased objects: `xt_typeid_gen_finalize_runtime_scc` (5656-5714) is skipped because it copies the stored hash.
  - Prototype: `proto_d5b.diff`, about 20 lines. Today's name sensitivity is preserved (OM/ON is still rejected), and with no erasure in effect the erased id equals the emitted id.

**Rooted generation.** `xt_erased_minimal_id (struct xt_erased_ids *, const struct xt_type *xt)` builds a context rooted at `xt` itself, not at the topic root (`rd_ids`/`wr_ids`). With stored SCC ids the order no longer depends on the entry point. Rooting still makes the fallback order (unnamed nodes without stored SCC ids, e.g. synthetic graphs) depend only on the graph reachable from the compared type, and it keeps the cache one id per type.

The function:
1. runs `xt_typeid_gen_finalize_sccs`;
2. emits the root id with `xt_typeid_gen_emit_typeid`, which handles hash, SCC and plain or fully-descriptive roots;
3. caches it;
4. frees the context.

Optional seeding: nodes whose reachable subgraph contains no multi-node SCC have root-independent ids. They can be copied into the cache too, using a flag propagated along `scc_work`, which is ordered dependencies first.

**Comparison.**
```c
static bool xt_is_equivalent_minimal_erased (struct xt_erased_ids *c, const struct xt_type *t1, const struct xt_type *t2);
```
It compares with `ddsi_typeid_compare_acflag (id1, id2, true)`, as 3771 does. It is called **only** from `xt_is_strongly_assignable_from`, in the not-delimited branch:
```c
if (xt_is_equivalent_minimal (context, t1, t2)) return true;                       /* both modes, as today */
...
if (xt_is_delimited (gv, t2))
  result = xt_is_assignable_from_impl (...);
else if (context->strong_assignability == DDSI_STRONG_ASSIGNABILITY_RELAXED
         && xt_is_equivalent_minimal_erased (&context->erased, t1, t2))
  result = true;
else
  result = xt_non_assignable (context, DDSI_NONASSIGN_WR_TYPE_NOT_DELIMITED, ...);  /* trace detail: 2.2 */
```
When T2 is delimited, the ordinary rule runs in both modes. That rule already unaliases every member, ignores N and H, and honours ignore_member_names, so it is at least as permissive. Strong checks further down use the same mode, because the context carries it. The shortcuts at 4995 and 5008 keep comparing the published identifiers. The one at 4995 also runs before the KEY view; with erased identifiers it would accept types with different key sets (C4). There is no new reason code.

Strong-assignability operands are always member, element, key, base or discriminator types. These point into the `struct ddsi_type` graph. The projections `xt_type_key_erased`/`xt_type_keyholder` (5011-5013) are passed only to `xt_is_assignable_from_impl_body` (5014), and their member pointers lead back into the original graph (xt_dup, 3497-3520), so a projection never becomes a cache key. (WP-K removes these projections; the argument then holds trivially.) `xt_erased_minimal_id` asserts that its operand has a non-none `xt->id`, to document this.

**Interfaces** (ddsi__typewrap.h):
```c
uint32_t ddsi_xt_relaxed_erasure (const dds_type_consistency_enforcement_qospolicy_t *tce);
  /* TYPE_FLAGS | ALIASES | UNION_LABEL_ORDER | DEFAULT_MEMBER_LABELS | KEY_MU_FLAGS
     | (tce->ignore_member_names ? MEMBER_NAMES : 0) */
void ddsi_xt_get_erased_minimal_typeid_impl (const struct xt_type *xt, struct DDS_XTypes_TypeIdentifier *ti, uint32_t erase); /* tests */
```
`ddsi_xt_relaxed_erasure` is the single place that defines the relaxed relation. It is reached only under ALLOW_TYPE_COERCION, because DISALLOW never calls the assignability check.

**Cost.** Erased generation runs only in relaxed mode (and in strict mode while discovery logging is on, see 2.2), and only when the literal ids differ and T2 is not delimited. The not-delimited branch of `xt_is_strongly_assignable_from` does not go through the `visited` set, which is consulted only in `xt_is_assignable_from_view` (4994-4995). The per-type cache is therefore what bounds the work: each distinct compared type is generated at most once per check, at O(V+E) of its reachable graph plus one MD5 per hash node. A failing erased comparison ends that branch and does not recurse. Worst case: a chain of d final-in-final types that differ at the leaf costs O(d²) small hashes, about 10⁴ at the validation depth limit of 100 (RES-12), which is well under a few milliseconds. Seeding brings this down to O(graph). The cache holds one TypeIdentifier per compared type and is freed with the check. Everything runs under `gv->typelib_lock` (ddsi_typelib.c:3690), so there is no sharing and no extra locking.

##### 2.2 The strict option and the SPDP flag

**Configuration option.**
- `ddsi_config.h`: `int strict_assignability;` after `allow_recursive_types` in the compatibility block.
- `ddsi__cfgelems.h`, `compatibility_cfgelems` (1111), after `AllowRecursiveTypes` (1196-1205):
  ```c
  BOOL("StrictAssignability", NULL, 1, "false",
    MEMBER(strict_assignability),
    FUNCTIONS(0, uf_boolean, 0, pf_boolean),
    DESCRIPTION(
      "<p>This option selects the strict interpretation of strong assignability "
      "in XTypes: where the writer's type is not delimited, it must have the same "
      "minimal TypeIdentifier as the reader's type. By default, Cyclone ignores "
      "differences in nestedness, automatic member id kind, type aliases, key and "
      "must-understand annotations (the topic key is checked separately) and the "
      "way union labels are written, and differences in member names if the reader "
      "ignores member names.</p>\n"
      "<p>The relaxed interpretation is used between two Cyclone participants only "
      "if neither enables this option. Cyclone versions up to 11.1 always use the "
      "strict interpretation.</p>"
    )),
  ```
- The default is false, which is also what a zeroed `struct ddsi_config` gives to users of `dds_create_domain_with_rawconfig`.
- Generated files, rebuilt with the `_confgen` target and checked by `check_generated_sources`: `src/core/ddsi/defconfig.c` (only the hash trailer changes; false booleans are not listed there), `etc/cyclonedds.rnc`, `etc/cyclonedds.xsd`, `docs/manual/options.md` and `docs/manual/config/config_file_reference.rst`.
- The setting is per domain instance and does not change while the domain exists.

**SPDP flag, sending side.**
- `ddsi__plist.h`, after line 93:
  ```c
  /* Strong assignability ignores differences that do not affect assignability.
     Without this flag, a Cyclone participant requires equal minimal TypeIdentifiers. */
  #define DDSI_CYCLONE_FL_RELAXED_ASSIGNABILITY     (1u << 7)
  ```
- `ddsi_get_participant_builtin_topic_data` (ddsi_discovery_spdp.c:158): keep the assignment of `DDSI_CYCLONE_FL_DISCOVERY_TCE_DISALLOW`, then under `#ifdef DDS_HAS_TYPELIB` set the new flag if `!gv->config.strict_assignability`.
- A build without `DDS_HAS_TYPELIB` does not set it: it performs no assignability check and sends no type information, so matching goes by type name.
- **Bit 7 is free** (checked in the release tags). 0.7.0 to 0.10.5 set only flags from bits 2 to 5; 11.0.1 and 11.1.0 send 0. Bit 6 was added after 11.1.0. Older versions only look at their own bits, so an extra one does not disturb them.
- OpenSplice and its relatives use the same PID with their own flag definitions, so the flag means something only if the vendor is Eclipse.

**SPDP flag, receiving side.**
- `struct ddsi_proxy_participant` (ddsi_proxy_participant.h) gets `bool relaxed_assignability`. `ddsi_new_proxy_participant` sets it next to `redundant_networking` (ddsi_proxy_participant.c:380-383):
  ```c
  proxypp->relaxed_assignability = ddsi_vendor_is_eclipse (vendor) &&
    (plist->present & PP_ADLINK_PARTICIPANT_VERSION_INFO) &&
    (plist->adlink_participant_version_info.flags & DDSI_CYCLONE_FL_RELAXED_ASSIGNABILITY);
  ```
- **It never changes after creation.** A later SPDP message for a known participant goes to `ddsi_update_proxy_participant_plist_locked` (461-479), which merges user data only (`pmask` is 0). The version info in `proxypp->plist` therefore stays that of the first message. That is right: the peer's option is fixed for the life of its domain, and a restarted peer has a new GUID.
- **Locking.** The field is written before the proxy participant enters the entity index and is read-only after that, so reading it needs no lock. It is a separate `bool`, not a bit next to `lease_expired` and `deleting`: those are written under `proxypp->e.lock`, and adjacent bit-fields share a memory location, so an unlocked read would be a data race.
- **Lifetime.** A proxy endpoint holds a reference on its proxy participant (`ddsi_ref_proxy_participant_begin`), so `c.proxypp` is valid while the endpoint is being matched. `topickind_qos_match_p_lock` already dereferences it (:216, :221).
- **No implicit proxy participants.** At this HEAD the only caller of `ddsi_new_proxy_participant` in the library is `handle_spdp_alive` (ddsi_discovery_spdp.c:767), and SEDP data for an unknown participant is dropped (`ddsi_handle_sedp_checks`, ddsi_discovery.c:110-111). So the participant's SPDP data is always there before any endpoint is matched. The comment about cloud discovery in `ddsi_new_proxy_participant` describes code that no longer exists.

**From the flag to the check.** The mode is an explicit parameter, from the one function that sees both entities down to the assignability context:
```c
/* ddsi_typelib.h, which ddsi_qosmatch.h includes */
enum ddsi_strong_assignability {
  DDSI_STRONG_ASSIGNABILITY_STRICT,   /* equal minimal TypeIdentifiers, as Cyclone <= 11.1 */
  DDSI_STRONG_ASSIGNABILITY_RELAXED   /* equal erased minimal TypeIdentifiers */
};
```
1. `topickind_qos_match_p_lock` (ddsi_endpoint_match.c:168) computes it with a new static helper, under `#ifdef DDS_HAS_TYPELIB`:
   ```c
   static enum ddsi_strong_assignability get_strong_assignability (const struct ddsi_domaingv *gv, const struct ddsi_entity_common *rd, const struct ddsi_entity_common *wr)
   {
     if (gv->config.strict_assignability)
       return DDSI_STRONG_ASSIGNABILITY_STRICT;
     const struct ddsi_entity_common * const ep = ddsi_is_proxy_endpoint (rd) ? rd : ddsi_is_proxy_endpoint (wr) ? wr : NULL;
     if (ep == NULL)
       return DDSI_STRONG_ASSIGNABILITY_RELAXED;   /* both local */
     const struct ddsi_proxy_participant *proxypp = ((const struct ddsi_generic_proxy_endpoint *) ep)->c.proxypp;
     /* Other vendors do not tell, so for them the local setting decides. */
     return (ddsi_vendor_is_eclipse (proxypp->vendor) && !proxypp->relaxed_assignability)
       ? DDSI_STRONG_ASSIGNABILITY_STRICT : DDSI_STRONG_ASSIGNABILITY_RELAXED;
   }
   ```
   A pair never consists of two proxies, so at most one side has a proxy participant.
2. `ddsi_qos_match_p` and `ddsi_qos_match_mask_p` (ddsi_qosmatch.h:39, :56) get the parameter after `wr_type_pair`, in the `DDS_HAS_TYPELIB` block. They pass it on at ddsi_qosmatch.c:268. The DISALLOW branch does not use it. Neither function is exported from the library.
3. The only other caller is the built-in topic check in dds_builtin.c:201/203. It passes no type pairs, so the type check never runs; it passes STRICT.
4. `ddsi_is_assignable_from` (ddsi_typelib.c:3686) and `ddsi_xt_is_assignable_from` (ddsi_typewrap.c:5165) get it after `tce`. The latter stores it in the context and sets `erased.erase = ddsi_xt_relaxed_erasure (tce)`. The direct calls in `src/core/ddsc/tests/typewrap.c` gain an argument.

Every matching attempt goes through step 1, including the ones repeated after a TypeLookup reply or a validation retry (`ddsi_update_proxy_endpoint_matching`), so the mode is always the same for a given pair. `visited` needs no mode in its key for the same reason.

**Truth table.** Rows are the local setting, columns the remote side:

| Local | Cyclone ≤11.1 (no flag or no PID) | Cyclone update, strict | Cyclone update, relaxed | Other vendor | Same domain instance (local pair) |
|---|---|---|---|---|---|
| relaxed (default) | strict | strict | **relaxed** | **relaxed** | **relaxed** |
| strict | strict | strict | strict | strict | strict |

What the remote side uses for the same pair:

| Local | Cyclone ≤11.1 | Cyclone update, strict | Cyclone update, relaxed | Other vendor |
|---|---|---|---|---|
| relaxed (default) | strict: same | strict: same | relaxed: same | its own rule: unknown |
| strict | strict: same | strict: same | strict (it sees no flag): same | its own rule: unknown |

- For every Cyclone pair both sides use the same relation, so this rule causes no one-sided matches between Cyclone versions.
- Enabling the option on one node is enough to make all its pairs with other Cyclone nodes strict on both sides.
- Development versions between 11.1.0 and the update send bit 6 but not bit 7 and count as strict, which is what they are.
- For other vendors there is no evidence either way. I have not seen that any of them relaxes this rule; the interoperability suite in `~/AI/dds-xtypes` has no typedefs. A vendor that follows 7.2.4.3 literally can give a one-sided match when the local side is relaxed. The option is the remedy.

**"Same relation" has two small exceptions, both on the strict side.** HEAD differs from 11.1.0 since 20d64b4a8:
- If one side has only the Complete definition, HEAD derives minimal ids from it, where ≤11.1 rejects. Cyclone announces both kinds and asks for Minimal first, so this is rare. Keep it.
- 11.1.0 accepts a recursive occurrence that it is already comparing, also for a final type. HEAD requires equal ids. Recursive types of 11.1.0 do not match the update anyway (WP-R).

**Limit.** The flag covers only this rule. Everything else that changes in the ordinary assignability rules can still give one-sided matches against ≤11.1, and goes in the release notes.

**Trace output.**
- The SPDP line for a new participant already prints the flags word (ddsi_discovery_spdp.c, "(0x%08x-0x%08x-…"). It becomes `0x000000c0` for a relaxed participant and `0x00000040` for a strict one.
- `print_proxy_participant_flags` (ddsi_debmon.c:576-581) adds `relaxed_assignability`.
- The failure message in `ddsi_is_assignable_from` (ddsi_typelib.c:3705) becomes `assignability check failed (strict): …` or `(relaxed): …`.
- In strict mode, when `collect_reason_detail` is set (discovery logging on), a WR_TYPE_NOT_DELIMITED failure also runs the erased comparison on the failing pair. The outcome goes into a new field `bool equal_if_relaxed` of `struct ddsi_non_assignability_reason`, and `xt_nonassign_format_detail` (the WR_TYPE_NOT_DELIMITED case) appends "; relaxed strong assignability would ignore this difference". This tells a user why two nodes that "should" match do not: one of them is old or strict. It does not affect the result. It does not say that the pair would match: in the topic key the KEY view can still reject it.
- In relaxed mode the detail text becomes "minimal identifiers differ, also after erasure, and writer type is not delimited". Final types with different key sets in the topic key then report KEY_DIFFERS, from the KEY view.

**DDS Security.** SPDP flags are not authenticated.
- Someone who can forge the first SPDP message of a participant can set or clear the bit. The worst case is a wrong match decision on one side for a pair that differs only in what the erasure covers: no match where there should be one, or a one-sided match. Forged locators in the same message do more harm.
- Access control is not affected. The permission checks run after the QoS match and do not depend on it (ddsi_endpoint_match.c:292ff).
- A local strict setting cannot be relaxed by a remote flag.
- The secure participant topic also goes through `ddsi_handle_spdp` (ddsi_discovery.c:390-392), but for a participant that is already known, so it does not change the flag.

##### 2.3 REP-8: IS_NESTED and IS_AUTOID_HASH in Minimal

**Root cause.**
- idlc assigns the same flags to the minimal and complete objects, at src/tools/idlc/libidl/src/descriptor_type_meta.c:1197-1198 (struct) and 1229-1230 (union), via `get_struct_flags` (451-467) and `get_union_flags` (498-514).
- typewrap copies flags unmasked at ddsi_typewrap.c:6238 and 6256.
- cyclonedds-python uses `_xt_type_flag` (_xt_builder.py:907-925) for the minimal struct (893) and union (1085) objects.
- `DDS_XTypes_TypeFlagMinimalMask` (ddsi_xt_typeinfo.h:250, value 7) is never used.

The reported symptom is that `@nested`, `@default_nested`, `idlc -n` or `@autoid(HASH)` alone stop Cyclone applications from matching each other.

**Receiving side.** `ddsi_xt_relaxed_erasure` always sets `DDSI_XT_ERASE_TYPE_FLAGS`. This is needed as well as the emission change: generated code that has not been regenerated keeps announcing N and H, and must match regenerated code between two nodes of the update.

**Emission** (in the update; idlc and typewrap in one commit):
- idlc: at descriptor_type_meta.c:1197-1198 and 1229-1230, split the chained assignment. Minimal gets `get_struct_flags (_struct) & DDS_XTypes_TypeFlagMinimalMask` (likewise for unions), complete keeps the unmasked value.
- typewrap: at 6238 and 6256, mask when `(context->erase & DDSI_XT_ERASE_TYPE_FLAGS) || xt->kind == DDSI_TYPEID_KIND_COMPLETE`. Masking applies only when Minimal is derived from a complete definition. A minimal-kind xt (received, or loaded from a typemap) is re-emitted with its stored flags. That keeps three things working:
  - TypeLookup replies built by `ddsi_xt_get_typeobject_impl` (ddsi_typelookup.c:466) still hash to the requested id;
  - SCC re-verification;
  - descriptors produced by an old idlc, or by a new one with the legacy option.
- idlc and typewrap must change in the **same commit**, together with the regenerated test descriptors. With typewrap masking alone, the cross-site guards fail:
  - `ddsc_typebuilder_topic_desc` asserts `ddsi_typeinfo_equal` of the idlc and library typeinfo for TypeBuilderTypes.idl, which uses @nested (src/core/ddsc/tests/typebuilder.c:268-283);
  - `ddsc_typelookup_resolve_dep_type_{dynamic,descriptor}_minimal` resolve a proxy's minimal dependency (from an idlc descriptor) by id from a locally generated minimal object of a `dds_dynamic_type_set_nested` type (xtypes_typelookup.c:1838-1847) or of a `dds_create_topic_descriptor` result (1865-1876).
  Verified in the prototype build with `XT_MASK_EMIT=1`.
- Do **not** mask the in-memory `xt` flags: ddsi_dynamic_type.c:813, 896, 1241 and 1254 read H from them. `xt_valid_type_flags` (1522-1531) keeps accepting N and H on received objects.
- Python: add `_xt_minimal_type_flag(entity)`, keeping only IS_FINAL, IS_APPENDABLE and IS_MUTABLE, and use it in `_xt_minimal_struct_type` (_xt_builder.py:893) and `_xt_minimal_union_type` (1085). Optionally also in `_xt_minimal_bitmask_type` (1317) and `_xt_minimal_enumerated_type` (1397), where Python can put N, which C validation rejects anyway. Leave `_xt_complete_enumerated_type` (1389) untouched.
- Do **not** apply `DDS_XTypes_MemberFlagMinimalMask` (63, ddsi_xt_typeinfo.h:203). It clears IS_DEFAULT (bit 6), so every label-less `default:` union arm would become invalid under ddsi_typewrap.c:1289-1293, and the default enum literal would be lost (REP-9, REP-12). Only TypeFlagMinimalMask (7) is applied, and only to struct_flags and union_flags. On enum and bitmask flags it is a no-op, because Cyclone uses F|A there (REP-2).

**The idlc option `-f legacy-minimal-type-flags`** (decided, D7). It keeps N and H in Minimal, so that regenerated code has the identifiers of idlc ≤11.1. It follows `-f legacy-union-member-ids`:
- `int legacy_minimal_type_flags` in the idlc config (src/tools/idlc/idlc/src/idlc.c:68, default 0 next to :693), an `IDLC_FLAG` entry next to :588, and the copy into the parser state next to :355.
- `bool legacy_minimal_type_flags` in `struct idl_pstate.config` (libidl/include/idl/processor.h:83), initialised in `idl_create_pstate` (processor.c:205).
- `emit_struct` and `emit_union` in descriptor_type_meta.c apply the mask unless it is set.
- **C++ is covered.** idlcxx gets its type information through the same function and the same `pstate` (idlc.c:792, cxx `traits.c:191-193`), and common options are parsed by idlc itself.
- **CMake needs nothing new:** `idlc_generate (... FEATURES "legacy-minimal-type-flags")` passes it on.
- The help text says what it is for: "Keep nestedness and automatic member id kind in minimal type objects, as idlc up to 11.1 did, to match applications that use such versions."
- **Dynamic types, XML types and descriptors made by `dds_create_topic_descriptor`: it does nothing.** The library derives their Minimal objects from a complete definition and masks them. **Python: nothing either**, because the TypeObjects are built at run time.
- Two update nodes, one with and one without the option, match under the relaxed relation.
- It is independent of `-f legacy-union-label-order` (WP-U). A type affected by both needs both.

**Independent of the above:** fix the idlc `-n` help text, which says "(default: true)" (idlc.c:617) while the code defaults to false (692).

**Behaviour.** Take `@final @nested struct N { long x; }; @final struct O { N n; };` against the same IDL without `@nested`:
- At this HEAD: O against O gives WR_TYPE_NOT_DELIMITED in both directions. Under DISALLOW, N against N is rejected.
- After the update, both sides regenerated: the minimal ids are equal, and the pair is accepted on the literal fast path, in both modes and under DISALLOW.
- After the update, one or both sides not regenerated: accepted if both sides are relaxed, rejected if one is strict. Under DISALLOW, rejected.

The same holds for `@autoid(HASH)` against equal explicit `@hashid` IDs, and for @nested unions.

**What breaks.** `@nested` changes the Minimal id of the type and of everything that contains it. I checked this with idlc on `module M { @nested struct P {long x;}; struct T {P p;}; };`: the Minimal id of T is 254f8ba1… with `@nested` and 546bfb94… without. So once its code is regenerated, a topic that holds a final `@nested` (or `@autoid(HASH)`) type in a strong position no longer matches the same topic on ≤11.1. That is ordinary IDL, and final is idlc's default extensibility. Section 4 has the details by peer.

**Edge cases.**
- `@default_nested` modules and `idlc -n true` behave like `@nested`.
- The KeyHolder shortcut at 5005-5009 compares `union_type.flags` literally. That only skips a shortcut, and WP-K removes it.
- If one side is resolved only as complete (ddsi_typelib.c:3691-3693 picks `complete->xt`), the erased id is generated from the complete-kind graph. Under D5(b) it equals the erased id of the minimal-kind graph of the same type (tested, section 6).
- In strict mode, a Minimal id derived from a complete-only operand is masked, while the peer may have published an unmasked one. The two sides can then disagree. It needs the complete-only case above plus an N or H type, so it is accepted.

##### 2.4 REP-10: aliases at every depth

**Root cause.** `xt_is_strongly_assignable_from` unaliases only the immediate pair (3806). Nested member and element ids still refer to the alias objects that idlc emits.

**Change.**
- `ddsi_xt_relaxed_erasure` sets `DDSI_XT_ERASE_ALIASES`. Emitted ids are unchanged. Under the strict option, nothing changes.
- Forward hook: `static bool xt_alias_is_transparent (const struct xt_type *alias)` returns true today. In 1.4, aliases that carry units or ranges (MinimalAliasBody.ann_builtin) must return false. Cyclone's `struct xt_alias` (ddsi__xt_impl.h:106) has no carrier for them yet.

**Before/after** (from the prototype; all pairs symmetric; "after" is the relaxed relation):

| Pair | Before | After |
|---|---|---|
| `typedef long L; @final struct A1 { L x; }; @appendable struct AP1 { A1 a; };` against A2{long}/AP2 | WR_TYPE_NOT_DELIMITED | accepted |
| appendable{sequence<A1>} | rejected | accepted |
| `typedef sequence<T1> T1Seq; @final struct T1 { long v; T1Seq c; }` in appendable, against T2 using `sequence<T2>` | rejected | accepted |
| 2-type SCC with `L` in one member (ORB/OWB; RA/RB against WA/WB, same name order) | rejected | accepted |
| Negatives: `short` against `long` (INCOMPATIBLE_TYPE), alias plus `@id(5)` (MEMBER_ID_DIFFERS), 2-SCC with `short` | rejected | rejected |

`final{typedef A2 AA2}` is accepted in both modes, and by ≤11.1, because of 3806.

**Edge cases.**
- Arrays of typedef'd arrays are not flattened: `A3 x[2]` stays array[2] of array[3], not array[2,3]. That is a separate question about array bounds.
- An alias of a missing definition makes the erased id unavailable, so the literal result stands.
- An alias inside an SCC: the SCC loses its alias nodes, edges are forwarded through them, and the remaining nodes keep their stored relative order (D5(b)). The T1Seq and ORB probes check this.

##### 2.5 TCE-8: ignore_member_names inside strong assignability

**Root cause.** `xt_is_equivalent_minimal` takes no TCE, and minimal struct and union members carry name_hash (6249, 6278).

**Change.**
- `ddsi_xt_relaxed_erasure` adds `DDSI_XT_ERASE_MEMBER_NAMES` when `tce->ignore_member_names` is set.
- Only struct and union member names are erased. Enum literal and bitmask flag names keep TCE-9/ENUM-3 semantics, and bitset field names are unchanged.
- Base-struct members are covered through the regenerated base id.
- The erase mask is fixed per check, so one cache suffices.

**Before/after.** Take `@final struct PA { long a; }` and `@final struct PB { long b; }`, with the flag set and both sides relaxed:
- seq<PB> to seq<PA>, final DirB{PB} to DirA{PA}, and final unions OUB to OUA: rejected before (WR_TYPE_NOT_DELIMITED, or NAME_HASH_DIFFERS from the nested strong check), accepted after.
- Without the flag, or with a strict side: unchanged, rejected.
- A renamed type that also has an extra member (SeqC) is still rejected.
- Renamed `@autoid(HASH)` members get different IDs, so those types stay non-equivalent, as intended.

##### 2.6 DISALLOW_TYPE_COERCION stays exact

No change to ddsi_qosmatch.c:253-259: the published Minimal TypeIdentifiers must be equal, without any type lookup. The strict option does not affect it.
- **Reason:** DISALLOW asks for equivalent types. None of the arguments for relaxing strong assignability applies to it.
- **Consequence for the release notes:** under DISALLOW, code generated before and after the update does not match where the ids differ, until both are regenerated. The causes are N and H (this package), resorted union labels (WP-U), recursive types (WP-R), TRIM on arrays (WP-C), `@hashid("")` members (WP-V), and corrected dynamic and XML types (WP-E, WP-V).
- **Rejected:** comparing erased ids under DISALLOW. It would have made a mismatch wait for TypeLookup, with no status if the peer never serves its types.
- This also touches readers of other vendors that omit the policy: Cyclone reads that as DISALLOW (ddsi_discovery_endpoint.c:448-453), so whether they mask N and H decides whether such a pair matches.

#### 3. Shared infrastructure and users

| Piece | Users |
|---|---|
| `erase` field and `xt_typeid_gen_context_init_erase` | REP-8 receiving side, REP-10, TCE-8, WP-U label order |
| `xt_typeid_gen_node_stored_scc_cmp` | erased generation only. It falls back to the emitter's name comparator, so it follows whatever ordering the emitter uses for complete-kind graphs |
| `xt_erased_minimal_id` and the `xt_erased_ids` cache | `xt_is_strongly_assignable_from` |
| `ddsi_xt_relaxed_erasure (tce)` | the one definition of the relaxed relation |
| `enum ddsi_strong_assignability` and the parameter on `ddsi_qos_match_p`, `ddsi_qos_match_mask_p`, `ddsi_is_assignable_from`, `ddsi_xt_is_assignable_from` | every caller, including tests of other packages that call `ddsi_xt_is_assignable_from` directly |
| `DDSI_CYCLONE_FL_RELAXED_ASSIGNABILITY`, `proxypp->relaxed_assignability` | `get_strong_assignability`; tests that inject a Cyclone participant and expect relaxed matching must send the flag |
| `ddsi_xt_get_erased_minimal_typeid_impl` | tests; WP-U and WP-E if they choose "compare canonically" |

Interactions with other packages:
- **WP-U.** Per integration C3 there is one mechanism, and this package owns it. WP-U's commit 2 is "Add label-order erasure", landing after WP-EQ 1 (and WP-U 1) and before WP-EQ 3. It adds `DDSI_XT_ERASE_UNION_LABEL_ORDER` (sort each `label_seq` in the erased emit) and `DDSI_XT_ERASE_DEFAULT_MEMBER_LABELS` (D2b). `ddsi_xt_relaxed_erasure` always sets both. They follow the mode like everything else:
  - Against ≤11.1, against a strict node and under DISALLOW, a final union with resorted labels in a strong position does not match its unsorted form, on both sides. `-f legacy-union-label-order` is the way to keep such a pair matching.
  - WP-U's own comparison of two unions (ordinary assignability) is independent of label order in both modes. The flag does not cover it.
  - WP-U's recursive-union and complete-against-minimal tests are in `erased_id_complete_vs_minimal_kind` and `erased_scc_order` (section 6).
- **WP-R.**
  - RES-1 is a clean break. A strict pair compares published SCC ids, so a component hashed by 11.1.0 and one hashed by the update differ; 11.1.0 and the update do not exchange recursive types at all.
  - Erased ids are regenerated in-process from both definitions with the current hash function and are never compared with a published id.
  - D5(b) uses stored `scc_index` order. Received minimal SCCs compare correctly against complete-kind graphs only if the comparator fallback (`xt_typeid_gen_node_name_cmp`) matches the rule that produced the stored order. Keep the two in one function.
  - Bit 7 of the version-info flags belongs to this package.
- **WP-K (K-D2(b)).** The erasure of IS_KEY and IS_MUST_UNDERSTAND (`DDSI_XT_ERASE_KEY_MU_FLAGS`) is one more bit in the erased emit, in relaxed mode only: strict compares the published flags, as ≤11.1 does. Only `xt_is_strongly_assignable_from` uses the erased identifiers. The shortcut in `xt_is_assignable_from_view` runs before the KEY view and must keep comparing published ones. The flags play no part in the SCC order, so D5(b) is unaffected.
- **WP-C (array TRIM).** Moving TRIM from the array member to the element changes Minimal ids. The relaxed relation does not cover that (D9).
- **WP-E.** ENUM-2 (literal order) could likewise canonicalise in the erased emit. Left to WP-E.
- **ddsi_qosmatch.c.** This package adds a parameter to both functions and passes it on at 268; it does not touch the DISALLOW branch (253-259).

#### 4. Wire and compatibility analysis

**Strong assignability (REP-8 receiving side, REP-10, TCE-8, label order).** TypeObjects, TypeIdentifiers, TypeInformation and typeid_with_size do not change. The only change on the wire is one bit in the flags of the participant version info. Match decisions only change towards accepting more pairs, and only where both sides are relaxed.

7.6.3.4.2 (1.3 p.246) says both sides run the algorithm independently and must reach the same conclusion. Both relations are symmetric (equality of ids), and Cyclone evaluates the same function on both sides with the reader's TCE.
- **Cyclone with Cyclone, any version:** both sides use the same relation (truth table in 2.2), so this rule gives no one-sided matches.
- **A relaxed Cyclone with another vendor:** the peer may follow 7.2.4.3 literally, and then the local side matches where the peer does not:
  - a local reader matches a writer that never adds it: no data over unicast, multicast data without working reliability, and no status on the reader;
  - or the reverse, with the local side as the writer.

  `Compatibility/StrictAssignability` avoids it, at the price of strict matching with other Cyclone nodes too. This goes in the release notes.
- Under D5(b) the relaxation is confined to what the table in section 1 names. Type names in multi-type SCCs still count, so no further pairs are affected.

**A mixed system.** Two update nodes may match each other on a pair of types that neither matches with an 11.1 node. Example: A1 (with a typedef) and A2 (without) nested in an appendable struct. That is the same outcome the 11.1 node has always had.

**REP-8 emission:**
- *Changed:* the minimal TypeObject and TypeIdentifier of every struct or union with N (@nested, `@default_nested`, `idlc -n true`, `dds_dynamic_type_set_nested`, Python `@annotate.nested`) or H (@autoid(HASH), XML `autoid="hash"`). Transitively this changes every minimal object that references one, up to the topic type. If such a type sits in an SCC, the whole SCC hash changes. TypeInformation minimal ids and dependent_typeids change accordingly.
- *Unchanged:* complete objects and ids, PIDs, and serialized sizes (flags have a fixed width).
- *When:* generated C and C++ code changes when it is regenerated. Dynamic, XML and Python types change when the library or the Python package is upgraded.

In the table, "strong position" means a final N or H type as a member of a final or appendable struct, or as a collection element. "Old ids" means generated code that was not regenerated, or that was generated with `-f legacy-minimal-type-flags`. "New ids" means everything else.

| Update node announces | Peer | Result for an N or H type in a strong position |
|---|---|---|
| new ids | Cyclone ≤11.1, or an update node in strict mode with old ids | **no match, on both sides**, with policy 24 on both. The ids differ, and the relation is strict on both sides |
| old ids | Cyclone ≤11.1 | matches, as today |
| new or old ids | relaxed update node, new or old ids | matches |
| new ids | update node in strict mode with new ids | matches |
| new ids | other vendor that **applies TypeFlagMinimalMask** | matches (today it rejects on its side: the nested-final cascade of the REP-8 probes) |
| new ids | other vendor that **copies complete flags into Minimal** | relaxed Cyclone accepts, the vendor rejects on its side: one-sided, no status on the Cyclone side. It matches today |

- Under DISALLOW, and for readers of other vendors that omit the policy, "in a strong position" becomes "anywhere in the type": old and new ids never match.
- **This break is wide.** It affects every topic with a final `@nested` type in it, which is ordinary IDL, and final is idlc's default extensibility (AGG-1). It is at least visible: between Cyclone versions it is the same on both sides and raises the incompatible-QoS status.
- Whether Fast DDS, Connext or OpenDDS mask is **not known** (checked REP-8). 1.3 has no sentence saying the mask must be applied. So the number of third-party peers in the last row is unknown.
- **cyclonedds-python** must change in the same release as idlc: the fuzz cross-check (cdds-py `tests/support_modules/fuzz_tools/checks/typeobject.py`) requires byte equality with idlc. Matching runs in C, so a Python application on an update C library tolerates either emission.
- **cyclonedds-cxx** (idlcxx, via libidl's type meta generator) follows idlc once the code is regenerated.

Further effects inside a process that uses the update, for N/H types:
- **Local resolution by id stops working across the boundary.** Cyclone resolves a proxy's missing minimal dependency by id from locally known types: a dynamic type, or a minimal object derived from a complete-only definition (the paths exercised by `ddsc_typelookup_resolve_dep_type_*_minimal`). For an older peer that announced an unmasked minimal id, the locally derived masked id does not match, so the dependency has to come from that peer through TypeLookup. Matching is not lost when the peer serves its types, but it becomes slower and depends on type discovery.
- **A topic made from an older peer's type may not match that peer.** Masking keys on `xt->kind == COMPLETE`, so it also applies to complete definitions received from older peers (`get_topic_descriptor`, ddsi_typebuilder.c:2633-2642, used by `dds_create_topic_descriptor`). The derived descriptor announces masked minimal ids. Against ≤11.1 the relation is strict, so with an N or H type in a strong position there is no match with the very peer the type came from. This hits generic tools that subscribe to whatever they discover, and the Python tools in the same way through `_xt_builder`. The idlc option cannot help here. Not masking received complete definitions is not a fix either: the minimal id would then depend on where the complete object came from. D7(b) is the only remedy I see.

**Release notes** must say:
1. what changes in Minimal ids and for which IDL, with the idlc option (D7) as the way to keep talking to ≤11.1;
2. the effect on dynamic, XML and Python types and on `dds_create_topic_descriptor`, for which there is no such option;
3. the DISALLOW consequence (2.6);
4. the relaxed default, the option, and the possible one-sided match with other vendors.

**Other vendors.** Keep the OMG issue asking that the mask be made normative. Looking at what the major vendors put in minimal struct_flags and union_flags for `@nested` and `@autoid(HASH)`, for example by dumping their generated TypeObjects, is an optional check before the release. It is not a condition for it.

#### 5. Decision points for the maintainer

- **D1. REP-8 emission.** **Decided: in the update, not after a check of what other vendors emit.** There is one release that breaks compatibility, and N and H do not belong in Minimal. The form of the option that keeps the old ids is D7.
- **D2. REP-10, alias transparency in strong assignability.** **Decided: adopted in the relaxed relation**, which is the default; not applied in strict mode. It follows Table 6 and Table 12 and removes the one-level inconsistency. Keeping to the letter of 7.2.4.3 for everyone is rejected in favour of the option.
- **D3. DISALLOW scope.** **Decided: exact, as today.** It asks for equivalent types, not for strong assignability (2.6). Using the erased comparison there, in full or for N/H only, is rejected.
- **D4. TCE-8, member names under ignore_member_names.** **Decided: erased in the relaxed relation.** It fits 7.6.3.4.2 Step 1 and the spec as a whole, the pairs are data-identical, and ignore_member_names is not set by default.
- **D5. SCC order inside erased ids.** Decided: (b).
  - (b) Stored minimal `scc_index` order for minimal-kind nodes, name order for complete-kind nodes, aliases dropped with relative order kept. **Recommended**, and prototyped (`proto_d5b.diff`; full suite passes). It reproduces today's ids when nothing is erased, keeps type-name sensitivity in multi-type SCCs (OM/ON rejected, as today), and adds no relaxation beyond the list in section 1.
  - (a) Discovery order from the compared root. This makes structurally identical multi-type SCCs equivalent when only their fully qualified names differ (OM/ON accepted). Minimal objects contain no type names, so that is arguably in line with 7.3.4.4, but no item asks for it, and it is not in the definition of "relaxed" above. If wanted, it should be a separate `DDSI_XT_ERASE_SCC_ORDER` bit in its own commit. Not recommended.
- **D6. IS_EXTERNAL (REP-9 adjacency).** Decided: (a).
  - (a) Do not erase or mask X. **Recommended.** Plain-collection element_flags carry X in identifiers that no mask reaches.
  - (b) Add an `ERASE_MEMBER_X` bit, for peers that read the mask comment as 0x7b. It costs nothing on the wire, but no such peer is known.
- **D7. How to keep the old Minimal ids (REP-8).** Decided: (a).
  - (a) The idlc option `-f legacy-minimal-type-flags` (2.3), after the precedent of `-f legacy-union-member-ids`. It covers generated C and C++ code, and nothing else. **Decided.**
  - (b) Rejected: the same, plus a library option (for example `Compatibility/LegacyMinimalTypeFlags`, default false) that switches off the mask when the library derives Minimal from a complete definition. It would cover dynamic types, XML types and `dds_create_topic_descriptor`, so that a generic C tool can still match ≤11.1 peers. It needs the setting passed into `xt_typeid_gen_context`, which has no access to the domain today, and it does not reach Python's own builder. Choose this if such tools matter to your users during the transition.
  - (c) No option. Regenerated code with an N or H type in a strong position then cannot talk to ≤11.1 at all. Rejected.
- **D8. Names.** Decided: `Compatibility/StrictAssignability` (default false), `gv->config.strict_assignability`, `DDSI_CYCLONE_FL_RELAXED_ASSIGNABILITY (1u << 7)`. The behaviour is decided: relaxed by default, strict on request, an SPDP flag that says strict mode is disabled, relaxed only if both sides are relaxed, and the local option for other vendors.
- **D9. Array TRIM in the relaxed relation.** Decided: (a). It follows from WP-C no longer setting TRIM on the array member. `@try_construct(TRIM) string<4> a[2]` then has different Minimal flags in code generated before and after the update.
  - (a) Do not erase it. Two update nodes, one regenerated and one not, do not match if such a type is final and in a strong position; regenerating both fixes it. **Recommended**: it is rare IDL, try_construct flags are significant everywhere else in this comparison, and the mismatch is the same on both sides.
  - (b) Add an erase bit that writes a member TRIM on an array-typed member as DISCARD. It is safe, because only the reader's own flags govern what it does with a failure, and cheap, but it adds a special case to the definition of "relaxed".

#### 6. Tests

All runs use `LSAN_OPTIONS=detect_leaks=1 CYCLONEDDS_URI="<General><Transport>fakeudp</Transport></General>"`, on the **full** suite (`ctest --test-dir build -j2 --output-on-failure`), not a regex subset.

**New IDL `src/core/ddsc/tests/XSpaceMinimalEquivalence.idl`,** with one module per group so the names do not clash:
- `module MEFlags` (REP-8): N1/N2, ON1/ON2; H1/H2, OH1/OH2; UN1/UN2, OU1/OU2. After the emission commit these get equal Minimal ids. The old ones come from the same file compiled with `FEATURES "legacy-minimal-type-flags"` and a module prefix macro (`MEFlagsLegacy`), so the receiving side stays tested.
- `module MEAlias` (REP-10): A1/A2, AP1/AP2, SQ1/SQ2, OAA1/OAA2, ARR1/ARR2; T1/T2, OT1/OT2; RA/RB, WA/WB, ORB/OWB; negatives S1/NS1, I1/NI1, XA/XB/OXB.
- `module MEScc` (D5): M1/M2, N1/N2, OM/ON (from `probe/Q.idl`).
- `module MENames` (TCE-8): PA/PB, SeqA/SeqB, DirA/DirB, UA/UB, OUA/OUB; negative PC/SeqC.
- `module MEMixed`: a hash-identified collection member, a union with a label-less `default:`, a single-node recursive struct, and a 2-node SCC, all without N/H.

**`src/core/ddsc/tests/xtypes_assignability.c`:**
- The fixture gets a variant that sets `<Compatibility><StrictAssignability>` separately for the publishing and the subscribing domain. The two domains discover each other through SPDP, so the flag travels as it does between processes.
- `CU_Theory (ddsc_xtypes_assignability, minimal_equivalence)`. Data points: rd, wr, kind, ignore_member_names, expected when both sides are relaxed. Each pair runs in both directions and with all four combinations of strict and relaxed domains through `do_test`, which goes through discovery and TypeLookup.

  | Pairs | Both relaxed | Any side strict |
  |---|---|---|
  | MEFlags ON, OH, OU, old against new ids | match | no match |
  | MEFlags ON, OH, OU, both with new ids | match | match |
  | MEAlias AP, SQ, OT, ORB | match | no match |
  | MENames SeqA/SeqB, DirA/DirB, OUA/OUB with names ignored | match | no match |
  | the same without the flag | no match | no match |
  | NS, NI, OXB, SeqC | no match | no match |
  | MEScc OM/ON | no match (D5(b)) | no match |
  | `final{typedef A2 AA2}` against `final{A2}`; a pair whose T2 is delimited | match | match |

  Every "no match" row also checks that the reader gets REQUESTED_INCOMPATIBLE_QOS and the writer OFFERED_INCOMPATIBLE_QOS, both with the type consistency policy id. That is the symmetry claim of section 4.
- `CU_Theory (ddsc_xtypes_assignability, disallow_exact)`: under DISALLOW, MEFlags N1/N2 with old against new ids, MEAlias A1/A2 and MENames PA/PB do not match, equal types do, with the same outcome for relaxed and strict domains.
- `CU_Theory (ddsc_xtypes_assignability, strong_assignability_by_peer)`, with **injected participants**. `test_proxy_rd_create` (xtypes_common.c:56) gets a sibling that also takes the vendor, the version-info flags (or "absent"), and whether to create a proxy reader or a proxy writer. It puts `PP_ADLINK_PARTICIPANT_VERSION_INFO` in the plist that it passes to `ddsi_new_proxy_participant`. Both types are also registered locally, so the proxy's type is resolved at once and no TypeLookup is needed. The pair is AP1/AP2; the result is read from the local endpoint's matched and incompatible-QoS statuses.

  | Local option | Vendor | Flags | Expected |
  |---|---|---|---|
  | relaxed | Eclipse | PID absent | no match |
  | relaxed | Eclipse | 0 (11.x) | no match |
  | relaxed | Eclipse | bits 2, 3 and 5 (0.10.5) | no match |
  | relaxed | Eclipse | bit 6 | no match |
  | relaxed | Eclipse | bits 6 and 7 | match |
  | relaxed | eProsima | PID absent | match |
  | relaxed | ADLINK Lite | bit 7 | match (the flag is ignored, the local option decides) |
  | strict | any of the above | any | no match |
- `CU_Test (ddsc_xtypes_assignability, strong_assignability_local)`: reader and writer AP1/AP2 in the same domain match by default and do not match with the option set.
- `CU_Test (ddsc_xtypes_assignability, strong_complete_only_operand)`: a proxy writer on a participant that sends the flag, whose TypeInformation and TypeLookup reply carry only the *complete* TypeObject of `MEFlags::ON2` and `MEAlias::OT2`, against local readers of ON1/OT1. The writer side is then evaluated as a complete-kind xt (ddsi_typelib.c:3691-3693). Expected: match, and no match for the negative OXB.
- Regression: the existing `type_consistency_enforcement` row "disallow coercion, different (assignable) type" still gives false.

**`src/core/ddsi/tests/plist_leasedur.c`** (injected SPDP packets, next to the existing tests for bit 6):
- `spdp_type_consistency_default`: also check that bit 7 is set. A second case sets `gv.config.strict_assignability` before the participant is created and checks that bit 7 is clear and bit 6 still set. In a build without `DDS_HAS_TYPELIB`, bit 7 is clear.
- `CU_Test (ddsi_plist, spdp_relaxed_assignability)`: inject SPDP with the vendor and flag combinations of the table above and check `proxypp->relaxed_assignability`. Then inject a second SPDP message for the same participant with sequence number 2 and the opposite flag, and check that the field has not changed.

**`src/core/ddsc/tests/typewrap.c`:**
- `CU_Test (ddsc_typewrap, erased_minimal_id_type_flags)`: synthetic structs and unions with flags F|N, F|H and F, against F. The literal ids differ and the erased ids are equal. F against A stays different under erasure.
- `CU_Test (ddsc_typewrap, erased_id_equals_emitted_id)`: for every MEMixed, MEAlias-without-alias and MEScc type, `ddsi_xt_get_erased_minimal_typeid_impl (xt, &ti, DDSI_XT_ERASE_TYPE_FLAGS)` equals the emitted minimal id. This includes single and multi-node SCCs, which D5(b) makes possible. It exercises the erase-only branches (no stored-hash reuse, the stored-order comparator, the `is_non_hash` and default-case handling) on N/H-free input.
- `CU_Test (ddsc_typewrap, erased_id_complete_vs_minimal_kind)`: for each type in the XSpace modules, the erased id generated from the complete-kind xt equals the erased id generated from the minimal-kind xt resolved from the minimal TypeObject. Run under every erase mask (TYPE_FLAGS, plus ALIASES, plus MEMBER_NAMES). This covers hash-identified collections, unions with a default, and 1- and 2-node SCCs, including MEAlias RA/RB. With the label-order erasure commit (WP-U 2) it also has WP-U's complete-against-minimal cases: a final struct and a `sequence<U>` over a union U with unsorted labels against sorted U, with the label-order bit, both minimal, complete-kind against minimal-kind, and both complete.
- `CU_Test (ddsc_typewrap, erased_scc_order)`:
  - MEScc M2 against N1 (the isomorphic seq-only members of SCCs whose names sort in reverse): literal ids and erased ids are both unequal (D5(b));
  - M1 against M2: unequal;
  - MEAlias RA against WA with ALIASES: erased ids are equal;
  - the erased SCC hash of RA rooted at RA equals the one rooted at RB (entry independence);
  - with the label-order erasure commit (WP-U 2): WP-U's recursive union with unsorted labels (`union U switch(long){case 3: case 1: sequence<U> s; case 2: long x;}`) against its sorted form gives equal erased ids, which exercises the `:5964` guard (no stored SCC hash reuse).
- `CU_Theory (ddsc_typewrap, strong_assignability_mode)`: `ddsi_xt_is_assignable_from` directly, in STRICT and RELAXED, on one pair per erase bit. Accepted only in RELAXED. In STRICT with `DDSI_NONASSIGN_REASON_DETAIL_PATH`, `reason.equal_if_relaxed` is true for these pairs and false for the negatives. For K-D2(b) the pairs are final `{@key a; b}`, `{a; b}` and `{@key @must_understand a; b}` against each other, a discriminator with and without `@key`, and a two-type SCC with such a difference.
- `CU_Test (ddsc_typewrap, strong_assignability_unmasked_peer_typeobject)`: hand-build the minimal TypeObject an unmasked peer sends (inner final struct with IS_NESTED, outer appendable). Install it with `ddsi_type_ref_id_locked` and `ddsi_type_add_typeobj` and compare it with the same type without N, and with the idlc-generated masked type: assignable both ways in RELAXED, not in STRICT. Repeat with IS_AUTOID_HASH on a union.
- `CU_Test (ddsc_typewrap, minimal_ids_pinned)`: pin the minimal hashes, as of edc118d97, of a few N/H-free XSpace types, plus one N type and one H type. This shows that only the emission commit changes emitted bytes, and only for the N and H entries, which that commit updates. The types compiled with the legacy option keep the edc118d97 values.
- `CU_Test (ddsc_typewrap, erased_id_missing_definition)`: a graph with a TK_NONE dependency. The erased id is unavailable and the literal result stands.
- No separate projection cache test: projections cannot reach the erased path (2.1). `xt_erased_minimal_id` asserts a non-none `xt->id` instead.

**Existing cross-site guards (emission commit):** `ddsc_typebuilder_topic_desc` and `ddsc_typelookup_resolve_dep_type_{dynamic,descriptor}_minimal` must pass. They fail if typewrap masks without idlc (verified). They are the regression tests for idlc and typewrap consistency on @nested types.

**`src/core/ddsc/tests/dynamic_type.c`** (emission commit): `CU_Test (ddsc_dynamic_type, nested_autoid_minimal_identity)`.
- A struct and a union built with `dds_dynamic_type_set_nested (true)` or `set_autoid (HASH)`, against the plain ones: equal minimal ids, different complete ids.
- A dynamic type against the idlc-generated equivalent of a @nested type: equal minimal ids.

**`src/tools/idlc/libidlc/tests/type_meta.c`** (emission commit): `CU_Test (idlc_type_meta, minimal_type_flags_masked)`.
- A @nested @autoid(HASH) struct and union: `to_minimal` struct_flags and union_flags equal IS_FINAL, and `to_complete` keeps F|N|H.
- With `pstate->config.legacy_minimal_type_flags` set, `to_minimal` keeps F|N|H and the ids of the `@nested` example in 2.3 are the old ones (254f8ba1…); without it, both variants give 546bfb94….
- A union with a label-less `default:`: the minimal member keeps IS_DEFAULT. This guards against using MemberFlagMinimalMask.

**Against real 11.1.0 binaries** (by hand, before the release; not in the suite): the MEFlags ON pair and one AP pair between an 11.1.0 process and an update process, in both directions, with and without the idlc option. Check that the result and the status are the same on both sides.

**xmltype (`src/tools/xmltype/tests`):** these run with the default option.
- `collections/rename.xml`: make `Renamed` use `${XMLTYPE_EXTENSIBILITY:?...}`, and add to `collections/CMakeLists.txt`:
  ```
  xmltype_case(collection_nested_final_names_checked ${final} -q type-consistency ${types} rename.xml ${renamed})
  xmltype_case(collection_nested_final_names_ignored TCE 11101 ${final} -e nested-renamed.xml ${types} rename.xml ${renamed} nested.xml)
  ```
  The second expects delivery after commit 5.
- New directory `minimal_equivalence/` with these types, each used as the element of a bounded sequence in a mutable topic:
  - `Equiv::AutoHash` (`autoid="hash"` final struct);
  - `Equiv::ExplicitHash` (`hashid=""` members);
  - `Equiv::Aliased` (`<typedef name="U" type="uint32"/>` member);
  - `Equiv::Plain`;
  - `Equiv::Short` (int16 member).

  Cases: `autohash_vs_explicit` (delivers, commit 3; also after the emission commit, then on the fast path), `alias_vs_plain` (delivers, commit 4), `short_vs_plain` (`-q type-consistency`). Optional: `nested_vs_plain`, if dyntypelib gains a `nested="true"` attribute (dyntypelib.c has none today).

**cdds-py** (with the emission change): in `tests/test_typeobjects.py`, an `@annotate.nested` dataclass and a plain one have equal minimal and different complete TypeIdentifiers. Run the fuzz cross-check (`tests/test_fuzzy.py`) against a C build that has the emission commit.

**Always:** `cmake --build build --target check_generated_sources`. It covers the regenerated configuration files of commit 2. The checked-in xtypes sources are generated with `-t` and must not change.

#### 7. Commit plan

Commits 1 and 7 change nothing visible and can land on master at any time. The others belong to the update.

1. **Add erased minimal identifiers to the typeid generator** (ddsi_typewrap.c, ddsi__typewrap.h). Contents: the `erase` context field, `init_erase`, alias forwarding, the flag mask, name zeroing, `xt_typeid_gen_node_stored_scc_cmp` (D5(b)), rooted `xt_erased_minimal_id` with its cache, and the test hook. *Nothing visible.* Tests: `erased_minimal_id_type_flags`, `erased_id_equals_emitted_id`, `erased_id_complete_vs_minimal_kind`, `erased_scc_order`, `erased_id_missing_definition`, `minimal_ids_pinned`. WP-U 2 (label-order erasure) lands on top of it.
2. **Add an option for strict strong assignability.** The configuration option with its regenerated files, the flag definition and `proxypp->relaxed_assignability`, `enum ddsi_strong_assignability` and the parameter from `topickind_qos_match_p_lock` to the assignability context, and the trace output. The relaxed mode erases nothing yet, and the flag is not sent yet. *No match decision changes.* Tests: `spdp_relaxed_assignability`. Independent of 1.
3. **Ignore nestedness and autoid kind in relaxed strong assignability** (REP-8 receiving side). `ddsi_xt_relaxed_erasure` with TYPE_FLAGS and WP-U's label bits, used in `xt_is_strongly_assignable_from`. *Changes match decisions*, for local pairs and other vendors only until commit 6. Depends on 1, 2 and WP-U 2. Tests: the matching rows of `strong_assignability_mode`, `strong_assignability_unmasked_peer_typeobject`, xmltype `autohash_vs_explicit`.
4. **Treat aliases as transparent in relaxed strong assignability** (REP-10). *Changes match decisions*, same scope. Depends on 3. Tests: the alias rows, `strong_assignability_local`, xmltype `alias_vs_plain`.
5. **Ignore member names in relaxed strong assignability when the policy asks for it** (TCE-8). *Changes match decisions*, same scope. Depends on 3. Tests: the names rows, the xmltype final rename cases.
   5a. **Ignore key and must-understand flags in relaxed strong assignability** (K-D2(b)). Adds `DDSI_XT_ERASE_KEY_MU_FLAGS` to `ddsi_xt_relaxed_erasure`. *Changes match decisions*, same scope. Depends on 3 and WP-K 2. Tests: the flag rows, `key_mapping_outside_key_final_element` and `key_mapping_final_key_member_set` (K.6).
6. **Advertise relaxed strong assignability in SPDP.** Sets the flag in `ddsi_get_participant_builtin_topic_data`, with the CHANGELOG entry. *Changes match decisions* between two update nodes. It comes last so that the flag always means the complete relation. Depends on 3, 4, 5 and 5a. Tests: `spdp_type_consistency_default`, `minimal_equivalence` with all domain combinations, `strong_assignability_by_peer`, `strong_complete_only_operand`, `disallow_exact`.
7. **Correct the documented default of idlc -n** (idlc.c:617). *Nothing visible.* Independent.
8. **Leave nestedness and autoid kind out of minimal TypeObjects** (REP-8 emission). One commit for idlc descriptor_type_meta.c:1197-1198/1229-1230, the option `-f legacy-minimal-type-flags` (D7), typewrap 6238/6256 (kind COMPLETE only), and the regenerated test descriptors. *Changes emitted ids*, and through them match decisions with ≤11.1 and under DISALLOW. Depends on 6, so that regenerated and older generated code match between update nodes at every point. Tests: idlc `minimal_type_flags_masked`, `dynamic_type nested_autoid_minimal_identity`, the existing `ddsc_typebuilder_topic_desc` and `ddsc_typelookup_resolve_dep_type_*_minimal` guards, the old-against-new-ids rows, updated pinned hashes, and the full suite. The release note carries the compatibility table from section 4.
9. **cdds-py: leave nestedness and autoid kind out of minimal TypeObjects.** _xt_builder.py:893/1085 (optionally 1317/1397) plus a test. *Changes emitted ids.* Same release as 8.

Each commit body explains the behavioural impact. Follow-ups for the report owner: relabel TCE-8 as a spec gap, correct the REP-10 entry, and file OMG issues on mask normativity and the 0x003f value and on Minimal equivalence modulo aliases.

#### 8. Risks and open points

- **Regenerated code and ≤11.1 (REP-8 emission).** Every topic with a final `@nested` or `@autoid(HASH)` type in a strong position stops matching ≤11.1 once its code is regenerated. D7 is the mitigation for generated code; dynamic types, XML types, Python types and `dds_create_topic_descriptor` have none under D7(a).
- **Unknown vendor emission.** It is not known whether any vendor applies TypeFlagMinimalMask. If a vendor copies complete flags, as Cyclone and Python do today, interop that works now becomes one-sided, with no status on the Cyclone side. A vendor that masks starts to work.
- **One-sided matches with other vendors** that follow the letter of 7.2.4.3, when the local side is relaxed. The strict option is the remedy. Between Cyclone versions this rule gives none.
- **The flag covers one rule.** Users may read "strict" as more than it is. The option's description names the rule, and the release notes list the other changed decisions separately.
- **The meaning of the flag must not drift.** If a later release erases more, a node that sends bit 7 today would disagree with it. Any later addition needs its own flag, or must keep the present relation towards peers that send only bit 7.
- **Local effects of the emission change** (section 4): local resolution by id of an older peer's minimal dependency stops working for N/H types, and complete definitions received from older peers yield masked minimal ids that differ from what those peers announced.
- **Idlc and typewrap emission must not be split.** Masking in only one place breaks the in-process consistency that three existing tests check.
- **Fidelity of erasure.** Erased ids reuse the emitter, so anything a later change adds to minimal objects is compared automatically. But every new erasure bit must be applied in `xt_typeid_gen_emit_typeobject`, not only in the dependency walk. `erased_id_equals_emitted_id` (non-trivial erase mask) and `erased_id_complete_vs_minimal_kind` guard this.
- **Stored SCC order from non-Cyclone peers.** If a peer orders its minimal SCC by another rule, a complete-kind operand (name order) and that peer's minimal-kind operand can give different erased ids. The literal comparison already rejects that pair today, so there is no regression, and the erased path still accepts minimal-kind against minimal-kind from the same peer.
- **Missing definitions** make the erased comparison unavailable, which is the conservative outcome. The validation-depth limit (RES-12) bounds the cost.
- **Remaining strictness:** optional, external and try-construct flags in nested final structures. IS_KEY and must_understand flags only in strict mode and under DISALLOW (K-D2(b)).
- **Python enum N flag.** cyclonedds-python can put IS_NESTED on enum and bitmask flags, which C validation rejects (1541-1545). This is pre-existing and outside this package.

#### Review notes

All ten review issues were checked against the code and the prototype. Nine are adopted in full. Issue 2 (vendors) is adopted, with D1 split into "recommend (c) now, promote to (a) on evidence". (superseded: emission is decided for the update, without a survey.)

1. **D5 overcorrection: adopted.** Confirmed that `xt_typeid_gen_node_name_cmp` orders unnamed nodes by `_d` and then by index (5624-5633), so the earlier "collapses to discovery order" rationale was wrong. D5(b) is now recommended and prototyped (`proto_d5b.diff`): OM/ON is rejected again, every other probe result is unchanged, and the full suite of 1950 tests passes with alias erasure on. D5(a) is now an opt-in bit only.
2. **Non-masking vendors: adopted.** A row is added to the section 4 table, D1(c) is recommended until a vendor survey, and section 8 no longer says "tolerant either way" without qualification. (superseded: D1 is decided; the survey is an optional check.)
3. **Existing cross-site tests: adopted and confirmed.** With `XT_MASK_EMIT=1`, exactly `ddsc_typebuilder_topic_desc` and `ddsc_typelookup_resolve_dep_type_{dynamic,descriptor}_minimal` fail across the full suite. The earlier risk statement was false and is removed. Commit 7 (commit 8 in the present plan) is now one commit, and the local-resolution and received-complete effects are in section 4.
4. **Vacuous fidelity test: adopted.** It is replaced by `erased_id_equals_emitted_id` (non-trivial erase mask; D5(b) makes multi-node SCCs part of it), `erased_id_complete_vs_minimal_kind`, and the end-to-end `strong_complete_only_operand`.
5. **DISALLOW without type discovery: adopted.** Confirmed at ddsi_qosmatch.c:154-162: the immediate reject is kept when no lookup is possible, and a test is added. The behaviour when a peer never serves its types is assigned explicitly to the TCE-2 work (on WP-R S6), with integration X5 as an optional interim reject. (superseded: DISALLOW keeps comparing published ids, so nothing waits for TypeLookup, and X5 is dropped.)
6. **D3(b) not expressible: adopted.** `ddsi_xt_equivalence_erasure` takes an `enum ddsi_xt_equivalence_use`. (superseded: DISALLOW does not use erasure, so the function is now `ddsi_xt_relaxed_erasure (tce)`.)
7. **D1(a) bundling: adopted.** The A release must carry the RES-1 and UNION-1 receive tolerances, and the WP-R bullet now says that RES-7 verification is not covered by erased ids. (superseded: there is one release, and RES-1 is a clean break.)
8. **Python lines: adopted.** Confirmed: 1389 is `_xt_complete_enumerated_type`, and the minimal enum is at 1397.
9. **SCC test, module names, projection test: adopted.** M2 against N1 is the right pair. Under D5(b) its erased ids are unequal; the test is redefined accordingly and adds RA/WA plus an entry-independence check. The types are split into modules. The projection cache test is dropped in favour of an assertion.
10. **Citations and cost: adopted.** The context initialiser is at 5177-5182 (`struct ... context = {` at 5177), the projection calls at 5013 with the body call at 5014, idlc flags at 1196-1197 and 1228-1229, and the typelib lock at 3688. (superseded: rechecked, the idlc assignments are at 1197-1198 and 1229-1230, and the lock is at 3690.) The not-delimited branch does not go through `visited`, so the cost wording now rests on the per-type cache.

### WP-R: Recursive types, SCC identifiers and TypeLookup

#### 1. Overview

This package brings Cyclone's handling of recursive types (strongly connected components, SCCs) into line with DDS-XTypes 1.3 §7.3.4.9 and §7.6.3. It is a clean break with 11.1.0, the only release that has recursive types (D1): recursive types do not match between 11.1.0 and the update, and code generated by 11.1.0 for recursive topic types must be regenerated. Every change is either confined to SCC TypeIdentifiers or is a relaxation on the receive side. Non-recursive types keep their bytes, their ids and their behaviour.

Items:
- **RES-1 (fix).** The SCC hash includes the XCDR2 sequence DHEADER, in both idlc and the library, through one shared serializer. A topic descriptor that still carries the 11.1.0 hash is refused at topic creation, with a log line that says to regenerate the code.
- **RES-6 (fix).** `Compatibility/AllowMismatchingTypeId` also applies to the SCC component hash. The strong-connectivity check stays.
- **RES-5 (fix).** `scc_index` 0 is accepted in `dependent_typeids`. The TypeLookup server answers SCCIdentifier requests atomically. A topic-type root with index 0 is refused with a logged reason and, if D3(ii) is accepted, a status.
- **RES-3 (fix).** TypeInformation announces one SCCIdentifier per dependent SCC, and TypeLookup requests always use SCCIdentifiers. `typeid_with_size` keeps the member id (RES-4).
- **TCE-5 (fix).** A `dependent_typeid_count` of −1 with a non-empty list is accepted. Each element gets the same checks as when the count is 0 or more.
- **RES-9 and TCE-2: outline only.** You marked these "Fix later" and "Fix eventually".

What the annotations and the checking pass settled:
- RES-1 and RES-3: "Double-check against the spec" → the check confirms both.
- RES-5 and RES-6: "Fix".
- RES-1 and RES-3, compatibility: "bite the bullet", one update that breaks compatibility → D1(a), clean break.
- RES-7 stays as it is: strict verification under one hash scheme.
- TCE-5: −1 is legal; it is the only legal negative value.
- TCE-3 (status kind): you rejected INCONSISTENT_TOPIC ("Leave it"). Every type-consistency failure in this package therefore reports incompatible QoS policy 24, permanently.

The checked result for RES-1+RES-3 is right on the spec, with two corrections:
1. It misses that TypeInformation for static (idlc-generated) types is produced by idlc, not by the library:
   - The bytes are emitted by `descriptor_type_meta.c:2196-2224`.
   - They are deserialized verbatim by `dds_sertype_default.c:116-120` and announced by `ddsi_entity.c:185-194`.
   - So RES-3 needs an idlc change as well as `ddsi_typelib.c`. idlcxx gets its blobs from the same libidl code (cxx `src/idlcxx/src/traits.c:191-206`), so C++ follows automatically.
2. Its concern that "idlc and the library cannot share hash code" is too pessimistic:
   - libidl links ddsc publicly and already calls exported ddsc/ddsi symbols (`dds_stream_writeLE` at `descriptor_type_meta.c:1933`, `ddsi_typeid_compare` at :2212).
   - So the sequence writer can be one `DDS_EXPORT` function. Only the MD5 call stays per side, and both MD5 implementations are the same ddsrt code (`libidl/CMakeLists.txt:82-88`).

The Python failure "invalid top-level type" that the check could not explain is almost certainly RES-5:
- Python announces its own SCCIdentifier in `dependent_typeids` (`cdds-py/cyclonedds/idl/_xt_builder.py:289-300, 599-622`).
- `type_add_deps` rejects index 0 (`ddsi_typelib.c:2228-2231`), and `type_add_ref_impl` turns that into exactly this warning (`ddsi_typelib.c:2452`).
- This is inferred from the code path; it has not been rerun.

AllowRecursiveTypes: every SCC path stays gated by `Compatibility/AllowRecursiveTypes`, which defaults to true (`ddsi__cfgelems.h:1196-1205`).
- With false, index-0 entries are refused as UNSUPPORTED before any of the code below runs (`ddsi_typelib.c:2226-2227`, `ddsi_typelookup.c:339`).
- No local SCC types exist to serve.
- Nothing in this design changes RES-13.

Fixed test vectors were recomputed in this session with a probe built against the Debug build: `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/design/wpr/probe.c`, using `R.idl` from the check.

| Type (R.idl, default/final) | Current C id (= hash without DHEADER) | Rule (12) id | TypeObjectSeq size incl. DHEADER |
|---|---|---|---|
| M::TreeNode minimal, len 1 | 08cfbd1b60b8e93d5e65473c2974 | e35ce65b372618656c799ddce008 | 96 |
| M::TreeNode complete, len 1 | 2526e6bea032de272f7a338d1593 | 93c28ea720c63bc1e57d8581eae4 | 131 |
| M::A/M::B minimal, len 2 | 5d70f3f12963e3a0ee5ffb568d4d | 00477e77d40b9372e96e87e5ceb0 | 183 |
| M::A/M::B complete, len 2 | 0ccaad39ff72b6fb0b3fb19e8c05 | 4b686c98edfe1e6a15c3cc762ca1 | 236 |

These agree with Python:
- TreeNode: minimal e35ce65b…, complete 93c28ea7…, and dependent SCCIdentifier size 96.
- A/B complete: 4b686c98….

Python's A/B minimal differs for a separate reason (see §8).

#### 2. Items

##### RES-1: include the sequence DHEADER in the SCC hash

**Root cause.** Three places omit the DHEADER:
- `ddsi_typewrap.c:5717-5745` (`ddsi_typeobj_get_scc_hash`) writes a bare 4-byte count, then the TypeObjects, and hashes that.
- idlc's `get_scc_type_hash` (`descriptor_type_meta.c:1915-1946`) does the same.
- Verification (`type_scc_verify_component_hash`, `ddsi_typelib.c:709-741`) and runtime id generation (`xt_typeid_gen_finalize_recursive_scc`, `ddsi_typewrap.c:5960-5996`) call the library function.

So the C stack agrees with itself but not with rule (12) of §7.4.3.5.3. The elements are an appendable union, so the sequence needs a DHEADER. Python already does this by serializing a struct that wraps the sequence (`_xt_builder.py:548-551`).

**Change.**

1. Add a new exported serializer (S1) in `src/core/ddsi/include/dds/ddsi/ddsi_typewrap.h` (under `DDS_HAS_TYPELIB`), implemented in `ddsi_typewrap.c` next to `ddsi_typeobj_get_scc_hash`:
   ```c
   /* XTypes 1.3 7.3.4.9.2 step 4.d: XCDR2 little-endian TypeObjectSeq
      (DHEADER, length, elements), no encapsulation header. */
   DDS_EXPORT bool ddsi_typeobj_seq_serializeLE (dds_ostreamLE_t *os,
       const struct dds_cdrstream_allocator *allocator,
       const struct DDS_XTypes_TypeObject * const *type_objects, uint32_t n);
   ```
   - It takes an array of pointers because idlc holds one object pointer per node (`scc->nodes[n]->to_minimal`).
   - It initialises the stream with 8 bytes, writes each object with `dds_stream_writeLE`, then stores the count at [4..7] and patches the DHEADER at [0..3] to `m_index - 4`.
   - Both words are written byte-wise in little-endian order, so the result is host-independent.
   - `os.x.m_index` is the TypeObjectSeq size that RES-3 needs.
2. Library: `ddsi_typeobj_get_scc_hash (hash, objs, n)` (`ddsi__typewrap.h:60`) keeps its signature and hashes the whole S1 buffer, which is rule (12). It builds the pointer array that S1 takes from its `objs` array. Nothing else in the library changes for the hash itself, because every library-side producer and consumer already calls this function:
   - verification of TypeMaps and TypeLookup replies (`type_scc_verify_component_hash`);
   - runtime generation in `xt_typeid_gen_finalize_recursive_scc` (dynamic types, XML types, minimal ids regenerated from a complete SCC);
   - WP-EQ's erased ids, which regenerate SCC hashes with the same function.
3. idlc:
   - `get_scc_type_hash` (`descriptor_type_meta.c:1915-1946`) calls `ddsi_typeobj_seq_serializeLE (&os, &idlc_cdrstream_default_allocator, …)`, then `idl_md5` over the whole buffer.
   - It returns the size into new fields `uint32_t seq_size_minimal, seq_size_complete` of `struct type_meta_scc` (`descriptor_type_meta.c:43-50`), filled in `type_meta_finalize_recursive_scc` (:1999-2042).
4. There is one scheme. No hash without the DHEADER is accepted from anyone, locally or remotely, and nothing records which scheme a component used.
5. Diagnostic for descriptors generated by 11.1.0. See the error path below.
   - `type_scc_verify_component_hash` reports a hash mismatch separately from other failures (new `bool *hash_matches` out parameter; RES-6 needs it too). Today it returns `DDS_RETCODE_BAD_PARAMETER` for both a mismatch and a TypeObject that cannot be serialized.
   - On a mismatch while importing a TypeMap (`require_complete` is true in `ddsi_type_add_scc_typeobjs_locked`, `ddsi_typelib.c:1876`; the TypeLookup reply path at `ddsi_typelookup.c:644` passes false), and without AllowMismatchingTypeId: `GVWARNING ("TypeObjects of recursive type %s do not reproduce its hash: type support code generated by Cyclone DDS 11.1.0 for recursive types must be regenerated\n", …)`.
   - In `dds_create_topic_impl`, where `ddsi_type_add` fails (`dds_topic.c:529-540`), add a `GVWARNING` with the topic name and the type name. Only this function knows both; the type library has only the id.

**Topic descriptors generated by 11.1.0.** This was tried on edc118d97 by changing the SCC hashes in idlc's TypeInformation and TypeMap consistently, which is what the new library sees in an old descriptor (`/private/tmp/claude-501/s/176248971125/scratchpad/xt13/design/wpr/old-descriptor/old_descriptor.c`). The messages in step 5 are new and were not prototyped.

- The path is `dds_create_topic` → `dds_create_topic_impl` → `ddsi_type_add` (`dds_topic.c:529`) → `type_add_ref_impl` for the minimal type (`ddsi_typelib.c:2489`, :2338). The complete type is never reached.
- Topic type is itself recursive (`M::TreeNode`, `M::A`):
  - `ddsi_type_add_scc_typeobjs_locked` (call at :2379) → `type_scc_verify_component_pairs` → `type_scc_verify_component_hash` (:709) returns `DDS_RETCODE_BAD_PARAMETER`, and `type_add_ref_impl` leaves through `unlock`.
  - `dds_create_topic` returns `DDS_RETCODE_BAD_PARAMETER`.
  - Today nothing is logged at warning level; the only trace is in the `typelib` category. Hence the diagnostic in step 5.
- Topic type contains a recursive type (`struct Holder { long k; M::TreeNode t; }`):
  - The topic type's own hash is correct, because its TypeObject embeds the old SCC id. The failure comes from the dependency: `type_add_deps` → `type_add_dep` → `ddsi_type_add_scc_typeobjs_locked` (call at :2174).
  - The return code is the same. Today the log says "invalid top-level type" with the id of the topic type (:2452), not of the recursive type.
- idlcxx: `dds_create_topic_sertype` (cxx `TTopicImpl.hpp:179`) ends in the same function, so the `Topic` constructor throws `InvalidArgumentError` (cxx `ReportUtils.cpp:333`).
- Not affected:
  - descriptors without recursive types;
  - descriptors generated with `idlc -t` (no type information);
  - libraries built without `DDS_HAS_TYPELIB`;
  - dynamic, XML and Python types, whose ids are computed at run time.

**Before and after.**
- `M::TreeNode` minimal id changes from `b0 f1 08cfbd1b… len1 idx1` to `b0 f1 e35ce65b… len1 idx1`.
- Any type that contains a recursive type changes id as well, because its TypeObject embeds the SCC id. Example: `struct Holder { M::TreeNode t; }`.
- Non-recursive types are unchanged.

**Edge cases.**
- With n ≤ 100 (`DDSI_TYPE_SCC_MAX_WIRE_TYPES`) the size fits easily.
- No XCDR2 alignment exceeds 4, so writing objects at offset 8 matches the spec layout.
- The intra-SCC zero-hash normalisation for verification (`type_scc_normalize_typeobj`, `ddsi_typelib.c:622-628`) is unchanged.

##### RES-6: AllowMismatchingTypeId for SCC hashes

**Root cause.** `type_scc_verify_component_pairs` (`ddsi_typelib.c:743-760`) always enforces the component hash, and its only caller, `ddsi_type_add_scc_typeobjs_locked` (:1889-1890), never consults the option. The non-SCC path does honour it (:1672).

**Change.**
- Give `type_scc_verify_component_pairs` a `struct ddsi_domaingv *gv` parameter.
- If `type_scc_verify_component_hash` reports a hash mismatch (RES-1, step 5: not any other failure) and `gv->config.allow_mismatching_typeid` is set:
  - Emit `GVWARNING ("accepting SCC %s whose TypeObjects do not reproduce its hash (AllowMismatchingTypeId)\n", …)`.
  - Continue.
- OUT_OF_RESOURCES and serialization failures are never masked.
- `ddsi_typeobj_scc_verify_strongly_connected` still runs.
- The component is stored under the received hash, which is the hash all its members use for each other.
- Update the description at `ddsi__cfgelems.h:1189-1195`. It should say that the option covers single TypeObjects and SCC component hashes, and that structural checks still apply. Regenerate the docs (`check_generated_sources`).

**Before and after.** A component with a consistently altered hash, as in probe p5:
- Today it is unresolved whatever the setting.
- After the change it resolves with the option set and stays unresolved without it.

A component that is not strongly connected is rejected under both settings.

**Edge case: 11.1.0 descriptors.** Today topic creation from an 11.1.0 descriptor would fail with the option set as well (tried, RES-1). After the change it succeeds: the component is installed under its old hash, and the endpoint announces the old ids. This is a lever for a process that cannot be rebuilt at once. It is not a migration path: the option relaxes verification for every TypeObject, and it gives one-sided matches in mixed deployments (§4).

##### RES-5: accept and serve SCCIdentifiers; refuse an index-0 root visibly

**Root cause.**
- `ddsi_type_scc_id_is_valid_impl` (`ddsi_typewrap.c:451-456`) requires `scc_index ≥ 1`.
- `type_add_deps` (`ddsi_typelib.c:2228-2231`) applies it to dependencies, although its loop (:2232-2236) already expands any SCC entry into members 1..n.
- The failure propagates: `ddsi_type_ref_proxy` (`ddsi_typelib.c:2538`; the `type_add_deps` call at :2559) → `proxy_endpoint_common_init` (`ddsi_proxy_endpoint.c:139-141`) → no proxy endpoint is created.
- The server looks ids up literally (`ddsi_typelookup.c:530-541`), so it never finds index 0.
- A single unresolved member makes `tl_reply_append_type_component` (:472-486) fail, and the `break` at :538-539 then suppresses the entire reply ("failed to construct tl-reply").
- On the import side, `type_scc_collect_component_pairs` (`ddsi_typelib.c:655-700`) matches pairs by component only (`ddsi_type_scc_id_same_component_impl`, `ddsi_typewrap.c:458-461`, which ignores the index), then applies the member-only check at :681 and returns BAD_PARAMETER. An index-0 pair next to the member pairs of the same component therefore makes the whole component unresolvable, and `ddsi_typelookup.c:631-654` caches that result for the rest of the reply. `type_ref_scc_pairseq_locked` (`ddsi_typelib.c:2083-2110`) likewise fails on an index-0 pair in a local TypeMap.

**Change.**

1. Predicates (S2), in `ddsi_typewrap.c` and declared in `ddsi__xt_impl.h:339`:
   - `ddsi_type_scc_identifier_is_valid_impl (id)`: index == 0, kind EK_MINIMAL/EK_COMPLETE, 1 ≤ len ≤ 100.
   - `ddsi_type_scc_ref_is_valid_impl (id)`: either an identifier or a member.
   - `ddsi_type_scc_id_is_valid_impl` stays member-only, because every caller that indexes slots (`ddsi_typelib.c:666, 681, 800, 2692, 2727`; `ddsi_typewrap.c:5780, 5915`) depends on index ≥ 1.
2. `type_add_deps` (`ddsi_typelib.c:2230`) uses `ddsi_type_scc_ref_is_valid_impl`. The 1..n expansion and the self-skip in `type_add_dep` (:2127-2131) already do the rest. An invalid SCC entry now also produces `GVWARNING` naming the proxy GUID; today it is silent.
3. Index-0 pairs in TypeMaps and replies:
   - In `type_scc_collect_component_pairs`, skip pairs whose `scc_index` is 0 with a `TYPELIB_IMPORT_TRACE`, before the validity check at :681.
   - In `type_ref_scc_pairseq_locked`, skip index-0 pairs the same way instead of failing on them.
4. Index-0 root:
   - Add `static bool typeid_is_scc_identifier (const DDS_XTypes_TypeIdentifier *)`.
   - In `ddsi_type_ref_proxy`, before `ddsi_type_ref_id_locked_impl` (:2549), when it is true: `GVWARNING ("endpoint "PGUIDFMT": topic type %s is an SCCIdentifier (scc_index 0), which does not identify a type\n")` and return `DDS_RETCODE_BAD_PARAMETER`.
   - The same check goes in `type_add_ref_impl` (:2338) for local TypeInformation.
   - `ddsi_topic.c:367-368` is covered through `ddsi_type_ref_proxy`.
   - Under D3(ii), `proxy_endpoint_common_init` instead creates the proxy with a failed type pair (S6 `ROOT_SCC_IDENTIFIER`), so it appears in the built-in topics and matching reports policy 24.
5. Server (`ddsi_tl_handle_request`, `ddsi_typelookup.c:501-558`):
   - For an SCC id with index 0 that passes the identifier check, build the member-1 id and look it up.
   - If the member exists and every `scc->types[0..n_wire_types)` is resolved, append the component through `tl_reply_append_type_component`. Pairs are keyed by member id, as today for member-id requests.
   - Otherwise omit the id.
   - New helper `tl_scc_component_resolved` performs the all-members check before anything is appended, so a component appears completely or not at all.
   - Any id whose component is incomplete is skipped instead of aborting the reply. Only OUT_OF_RESOURCES ends the loop.
   - Member-id requests are still answered with the whole component, because looking up a member id needs no extra code and a third party may still ask that way.
6. `dds_get_typeobj` with index 0 keeps returning BAD_PARAMETER, because one TypeObject cannot represent an SCC. Document this.

**Before and after.** A peer publishes topic type A of {A, B} with `dependent_typeids = [SCCId(A,B)]`:
- Before: the remote writer never appears.
- After:
  - The proxy is created with placeholders A#1 and B#2.
  - The request carries the SCCIdentifier (RES-3).
  - The reply's member pairs are imported atomically by `ddsi_type_add_scc_typeobjs_locked`, which collects the component across the whole reply (`type_scc_collect_component_pairs`, :655).
  - Step 1 then runs.

A reply with pairs keyed [A#0, A#1, A#2]: today the component is rejected; afterwards A#0 is skipped with a trace and the component resolves.

A peer that announces an index-0 root: today it is invisible; afterwards the warning is logged and, with D3(ii), the proxy is visible and unmatched with policy 24.

**Edge cases.**
- Both the SCCIdentifier and member ids of one component listed in `dependent_typeids`: harmless, because dependency registration deduplicates.
- Index 0 with `scc_length > 100`: rejected with the warning.
- An SCCIdentifier of the root's own component: the root is skipped as self.
- A reply whose pairs are all keyed by index 0: nothing is imported, because the lookup at `ddsi_typelookup.c:598-604` fails and the collector skips them (see §8).

##### RES-3: announce and request SCCIdentifiers

**Root cause.**
- TypeInformation, library side: `add_type_info_hash_deps_r` (`ddsi_typelib.c:3142-3193`) appends each SCC member through `ddsi_typeinfo_deps_append` (:2810-2848) and `DDS_XTypes_TypeIdentifierWithDependencies_deps_append` (:2632-2654).
- TypeInformation, static types: idlc adds every `tm` with its member id (`descriptor_type_meta.c:2196-2224`).
- Requests: `tl_typeid_request_count` (`ddsi_typelookup.c:128-133`), `tl_request_get_deps` (:93-97) and `tl_typeid_copy_request_ids` (:198-214) expand components into indices 1..n.
- §7.6.3.3.4.2 says getTypes requests shall not list individual SCC members but the SCCIdentifier.

**Change: TypeInformation.**

1. Library:
   - In `ddsi_typeinfo_deps_append`, when `ti_dep_m` or `dep_type_c->xt.id` is an SCC id, call the new `type_scc_identifier_with_size (const struct ddsi_type *member, DDS_XTypes_TypeIdentifierWithSize *out)`. It copies the id, sets the index to 0, and sets the size to the TypeObjectSeq size from `ddsi_typeobj_seq_serializeLE` over the component's `n_wire_types` members in index order.
     - Complete: `dep_type_c->scc`.
     - Minimal: the SCC of the materialized minimal type that `ddsi_type_ref_minimal_locked` returns.
   - The existing deduplication (:2640-2650) then leaves one entry per component, so the count equals the number of entries.
   - Each member still gets its minimal reference (`minimal_deps`, :3218-3232).
2. Own SCC: after the walk in `ddsi_type_get_typeinfo_locked` (:3195), if the root is an SCC member, append the root component's SCCIdentifier.
   - Length ≥ 2: already present, because the other members are dependencies.
   - Length 1: subject to D2.
   - Add 1 to the `n_deps` bound from `get_type_ndeps_hash_r` (:3104).
3. idlc (`generate_type_meta_ser_impl`):
   - For `tm->scc && tm->scc->recursive`, emit a copy of `tm->ti_minimal` / `tm->ti_complete` with index 0 and sizes `tm->scc->seq_size_*`.
   - Deduplicate the complete half as well; today only the minimal half is deduplicated, at :2210-2213.
   - Handle the root's own SCC per D2.
4. Factor the dependency walk of `add_type_info_hash_deps_r` out of the append into `ddsi_type_walk_hash_deps_locked (gv, root, visit_cb, arg)` (S5), which does the SCC collapse. RES-9 is its second user.

**Change: requests.**

Requests always carry the SCCIdentifier, whatever the peer is. There is no per-peer form:
- A request in member form would be useful only towards 11.1.0, which looks ids up literally and so ignores index 0. But 11.1.0's reply cannot verify under rule (12), so getting it gains nothing.
- The one setting in which the reply could be used is AllowMismatchingTypeId. There, not asking avoids a hazard: new-generated code with the option set would otherwise resolve 11.1.0's types and match one-sidedly (§4).
- §7.6.3.3.4.2 forbids member ids in requests, for every peer. No third party is known that serves only member ids.

1. `tl_typeid_copy_request_ids` (:198-214) emits one id for an SCC, with `scc_index` 0.
2. `tl_typeid_request_count` (:128-133) goes, and `tl_request_get_deps` (:93-97) adds 1 for an SCC as for any other type.
3. In `create_tl_request_msg` (:216), with `DDSI_TYPE_INCLUDE_DEPS`, put an unresolved root in the `deps` table (component equality, `deps_typeid_equal` :107-117) before `tl_request_get_deps` and emit it through the table. Then the root and a dependency in the same component never produce two copies of one SCCIdentifier.
4. Reply handling is unchanged apart from the index-0 skip in RES-5.

A new node that sees a recursive type of an 11.1.0 peer gets a reply without TypeObjects, or no reply. The type stays unresolved, so the endpoints do not match, and `dds_get_typeobj` or `dds_create_topic_descriptor` for such a type times out.

`typeid_with_size` keeps the member id (RES-4, no change).

**Before and after for topic A.**

| | Before | After |
|---|---|---|
| minimal deps | [A/B len2 idx2] | [A/B len2 idx0, size 183] |
| complete deps | [A/B len2 idx2] | [A/B len2 idx0, size 236] |
| getTypes(A) with dependencies, to any peer | [A#1, A#2, A#1, A#2]: the root, and the same component again as a dependency | [A#0] |

`M::TreeNode` (D2 = announce): minimal deps `[idx0 size 96]`, complete `[idx0 size 131]`, count 1. This is byte-identical to Python's TypeInformation.

##### TCE-5: dependent_typeid_count −1 with a list

**Root cause.** `typeinfo_dependent_typeids_valid` (`ddsi_typelib.c:288-307`) rejects −1 with a non-empty list and skips the per-element checks in that branch. `valid_type_information` (`ddsi_plist.c:822-826`) then invalidates the whole SEDP sample.

**Change.**
```c
if (t->dependent_typeid_count < -1 || t->dependent_typeids._length > INT32_MAX ||
    (t->dependent_typeids._length > 0 && t->dependent_typeids._buffer == NULL))
  return false;
if (t->dependent_typeid_count >= 0 && t->dependent_typeid_count < (int32_t) t->dependent_typeids._length)
  return false;
for (n …) kind == expected (SCC ids via ddsi_typeid_kind_impl, ddsi_typewrap.c:5058-5072)
          && typeobject_serialized_size != 0
```
Nothing changes in `type_add_deps` (:2216 only tests for zero) or on the send side.

##### RES-9 (outline): getTypeDependencies server

- In `ddsi_tl_handle_request`, dispatch on `req.data._d`:
  - `DDS_Builtin_TypeLookup_getDependencies_HashId` → new `tl_handle_get_dependencies`.
  - Any unknown operation → a reply with `header.remoteEx = DDS_RPC_REMOTE_EX_UNKNOWN_OPERATION` instead of today's silent drop (:513-518).
- `tl_handle_get_dependencies`:
  - Require all ids to be direct hash ids of one kind; otherwise reply with `DDS_RPC_REMOTE_EX_INVALID_ARGUMENT`.
  - Map member ids and index-0 ids to their component.
  - Collect the closure with `ddsi_type_walk_hash_deps_locked` (S5), emitting SCCIdentifiers with sizes and excluding the requested ids.
  - Return an empty `continuation_point`. Paging is unnecessary at 100-type SCC limits plus existing reply sizes; revisit if replies exceed the max message size.
  - Unknown ids are omitted, as in getTypes.
- Reply: `return_data._d = …getDependencies_HashId`, `getTypeDependencies._d = DDS_RETCODE_OK`.
- Client-side use belongs to RES-8, which is not in this package.

##### TCE-2 (outline): TypeInformation present but TypeObjects unobtainable

- Unobtainable means: the proxy participant lacks `DDSI_BUILTIN_ENDPOINT_TL_SVC_REQUEST_DATA_READER | …_REPLY_DATA_WRITER` (`ddsi__protocol.h:39-42`), or the local build lacks `DDS_HAS_TYPE_DISCOVERY` while the type is not locally resolvable. A lookup timeout is optional.
- Mark the proxy type pair `DDSI_TYPE_PAIR_UNOBTAINABLE` (S6).
- In `ddsi_qos_match_mask_p`:
  - With `force_type_validation`, report policy 24.
  - Otherwise use Step 2 type names, or report policy 24. This is still to be chosen when TCE-2 is taken up (later work, §3).
- Log endpoints stuck unresolved, once each, after a fixed delay.

#### 3. Shared infrastructure

| Id | Introduced | Users |
|---|---|---|
| S1 `ddsi_typeobj_seq_serializeLE` (DDS_EXPORT) | RES-1 | RES-1 hash (library and idlc), RES-3 SCCIdentifier sizes (library and idlc), RES-9 sizes |
| S2 SCC predicates (member / identifier / either) | RES-5 | RES-5, RES-3, RES-9 |
| S5 `ddsi_type_walk_hash_deps_locked` | RES-3 | RES-9 |
| S6 failure state in `ddsi_type_pair` (`ddsi_entity.h:52-58`): `enum ddsi_type_pair_failure { DDSI_TYPE_PAIR_OK, DDSI_TYPE_PAIR_ROOT_SCC_IDENTIFIER, DDSI_TYPE_PAIR_UNOBTAINABLE }` | RES-5 (D3(ii)) | TCE-2. Both values are intrinsic to one proxy endpoint. Checked in `ddsi_qos_match_mask_p` before `type_pair_has_id` (`ddsi_qosmatch.c:125-128, 223`), giving policy 24, permanently (TCE-3: no INCONSISTENT_TOPIC). |

S3, S4 and S7 are not used. They were the record of the hash scheme, the version-info flag with its peer test, and the refusal state for a tolerant migration, which D1(a) rejects.

#### 4. Wire and compatibility analysis

**Emitted bytes.**
- RES-1 changes every SCC id, both minimal and complete, and every id of a type that transitively contains a recursive type.
- RES-3 changes `dependent_typeids` for such types: SCCIdentifiers with sequence sizes, and a smaller count. getTypes requests carry SCCIdentifiers.
- RES-9 adds getDependencies replies.
- TCE-5, RES-6 and RES-5 on the receive side emit nothing new.
- TypeObjects of non-recursive types, their ids, their TypeInformation, and all PIDs are unchanged.

**Deployed base.**
- Recursive types first appear in commit 7d1b8554c (2026-06-09). 11.1.0, released 2026-11-09, is the only release tag containing it.
- 11.0.x and earlier have no SCC support.
- 11.1.0 has the same scheme as HEAD (`ddsi_typewrap.c:433` and the bare count at :5340 in that tag).

**What happens between 11.1.0 and the update.** Communication needs both sides to match. With D1(a) neither does:
- An 11.1.0 peer built with TYPELIB drops any proxy whose TypeInformation contains index 0 (`proxy_endpoint_common_init`, `ddsi_proxy_endpoint.c:131-141`; same code in that tag). This happens regardless of whether its own endpoint has TypeInformation. Without index 0 it still could not verify a rule-(12) hash.
- The new side creates a proxy for the 11.1.0 endpoint. It never gets TypeObjects that verify, so the type pair stays unresolved and the endpoints do not match.
- Accepting 11.1.0's hash only on the new side is not an alternative: the new side would then match one-sidedly, and a reliable writer would hold samples for a reader that never acknowledges (`non_responsive_count` at `ddsi_endpoint_match.c:777` has no handling).
- Neither side reports a status. On the new side that is the TCE-2 case (type never resolves), which is outlined only.

**Matrix for recursive topic types** (also types containing one). L = 11.1.0 library; N/o = new library with code generated by 11.1.0 idlc or idlcxx; N/n = new library with new-generated code, dynamic types, XML types or Python. The last column applies after RES-6. The option does not cover SCC hashes in 11.1.0 itself.

| Pair | Default | `AllowMismatchingTypeId=true` |
|---|---|---|
| L ↔ L | unchanged | unchanged |
| N/o by itself | `dds_create_topic` fails with BAD_PARAMETER and a "must be regenerated" warning | works with a warning; announces the old ids and member-form dependencies |
| L ↔ N/o | n/a (no topic) | set on N/o: the same type matches on both sides, because the ids are equal. Different versions of the type: L resolves N/o's type and can match, N/o cannot resolve L's: **one-sided** |
| L ↔ N/n | no match on either side, no status | set on N/n: still no match on either side. Exception: if another new-library process holds the same old type, it answers N/n's request, and N/n can match one-sidedly |
| N/o ↔ N/n | n/a (no topic) | set only on N/o: N/o matches, N/n rejects N/o's old ids: **one-sided**. Set on both: ALLOW can match on both sides. DISALLOW never matches, because the ids differ |
| N/n ↔ N/n, N/n ↔ Python on the new library | full; ids and TypeInformation byte-identical to Python (apart from the A/B minimal point, §8) | same |
| N/n ↔ third party following §7.3.4.9 with Cyclone's vertex set (RES-2) | ids equal; works if it accepts and serves SCCIdentifiers | same |

This matrix follows from reading the code; only the N/o row in the default column was tried (RES-1).

The last column is not a new class of hazard: AllowMismatchingTypeId set on one side only is already asymmetric for non-SCC types. It does show that the option is not a migration path for mixed deployments.

**Exception to the symmetry.** An 11.1.0 TYPELIB endpoint without TypeInformation (generated with `idlc -t`, or a custom sertype without it) used to match by type name. It now drops the proxy of an N/n endpoint because of the index-0 dependency, while N/n still matches it by name (`ddsi_qosmatch.c:223-235`). That is one-sided. An 11.1.0 build without TYPELIB ignores TypeInformation and keeps matching by name on both sides.

**Talking to 11.1.0 anyway.** Two existing settings avoid the type check. Both are by reading, not tried, and a reader with `force_type_validation` does not match under either (`ddsi_qosmatch.c:228-232`):
- Generate the new side's code with `idlc -t`. It then announces no TypeInformation, and both sides compare type names. This is per type.
- Set `Compatibility/IgnoreTypeInformation` to `1.16` (Eclipse) on **both** sides (`ddsi_serdata_plist.c:201-207`, also in 11.1.0). This drops type checking between all Cyclone nodes. On one side only, it gives a one-sided match.

**RES-7.** Strict verification is unchanged: every received or local SCC must reproduce its id under rule (12), by re-serializing and hashing.

**Python binding.**
- No change is needed. Python already implements rule (12) and SCCIdentifiers, and announces index 0 in `dependent_typeids`.
- Python recursive topics have never worked against this C library, 11.1.0 included: hash mismatch, then index-0 rejection. They start working once commits 3 and 6 (§7) have landed.
- cdds-py tests should add a C↔Python TreeNode round trip.

**Migration story.**
- Add an entry to CHANGELOG.rst under "Limitations on backwards compatibility". It should cover:
  - the id change for recursive types and for types containing one;
  - that C and C++ code generated by 11.1.0 for such topic types must be regenerated, and that topic creation fails with BAD_PARAMETER until it is;
  - that such topics do not match between 11.1.0 and the update, on either side and without a status: upgrade all participants that use them together;
  - that `AllowMismatchingTypeId` is not a way around this in a mixed deployment;
  - that DISALLOW_TYPE_COERCION compares the published ids exactly (WP-EQ), so it rejects any pair with different ids.
- `check_generated_sources` only covers the configuration docs (RES-6). The checked-in `ddsi_xt_*.c` files carry no type information, and test IDL is compiled at build time.

#### 5. Decision points

**D1.** Migration level for recursive types. **Decided: (a), clean break.** Recursive types exist only in 11.1.0 and are hardly used, and this way the break happens once, in the update. Rejected: (b), accepting the 11.1.0 hash during a transition together with a rule that refuses matches 11.1.0 cannot reciprocate, and (c), the same plus an option to emit the 11.1.0 ids. Both need a second hash scheme, per-peer state and a removal later.

**D2. Announce the topic type's own SCCIdentifier when scc_length = 1** (e.g. TreeNode).
- The spec counts "other" types, so this is optional (checked result, point 7).
- Announcing gives TypeInformation byte-identical to Python. Python's and C's TypeInformation for one topic then compare equal (`ddsi_type_id_with_deps_equal`, `ddsi_typewrap.c:506-511`), and coherent peers learn the SCCIdentifier without deriving it.
- Cost: 11.1.0 drops the proxy instead of leaving it unresolved. The only difference this makes is for an 11.1.0 endpoint without TypeInformation (§4, exception to the symmetry), which already has the problem for every longer component.
- **Recommendation: announce.**

**D3. Behaviour of a received index-0 root.**
- (i) Warn and drop, as today but logged.
- (ii) Warn and create an unmatched proxy that reports policy 24 (S6 `ROOT_SCC_IDENTIFIER`).
- You prefer a status. (ii) needs S6, which TCE-2 needs anyway.
- **Recommendation: (ii).**

**D4.** Lifetime of a second hash scheme. **Closed:** there is none under D1(a), and no configuration option for it.

#### 6. Tests

All tests run with `LSAN_OPTIONS=detect_leaks=1 CYCLONEDDS_URI="<General><Transport>fakeudp</Transport></General>"`.

**Fixtures.**
- New test IDL `RecursiveVectors.idl` in src/core/ddsc/tests: R.idl with explicit `@final`, so AGG-1 cannot shift the vectors.
- New `legacy_scc_descriptors.c`: the `TYPE_INFO_CDR` / `TYPE_MAP_CDR` arrays for `M::TreeNode`, `M::A` and a `Holder` containing TreeNode, as emitted by 11.1.0, with current ops. The arrays for TreeNode and A emitted at edc118d97 are in `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/design/wpr/R.c`. Keep the generated arrays, not the IDL, because idlc no longer produces them.

**src/core/ddsc/tests/typewrap.c**
- `ddsc_typewrap, scc_hash_rule12_vectors`: create topics for TreeNode and A from the IDL. Assert the four rule-(12) ids in the §1 table, len/idx 1/1 and 2/1. Also call `ddsi_typeobj_get_scc_hash` on the normalised TypeObjects of those components and expect the same four hashes, so that a failure shows whether idlc or the library is wrong.
- `ddsc_typewrap, scc_seq_serialize_layout`: for two objects, bytes[0..3] = LE(total−4), bytes[4..7] = 2, and the total equals 183 for A/B minimal.
- `scc_identifier_bounds` (:1841) stays unchanged: `init_scc_typeid (&typeid, 0, 1)` is length 0, index 1, and keeps returning BAD_PARAMETER through `nslots == 0` (`ddsi_typelib.c:1886-1887`).
- New `ddsc_typewrap, scc_identifier_not_a_member`: `init_scc_typeid (&typeid, 2, 0)` → `ddsi_type_add_scc_typeobjs_locked` and `ddsi_type_ref_id_locked` both BAD_PARAMETER, since they stay member-only.
- New `ddsc_typewrap, scc_collect_skips_identifier_pair`: pairs [A#0, A#1, A#2] for the A/B component → `ddsi_type_add_scc_typeobjs_locked` OK, `complete == true`.

**src/core/ddsc/tests/dynamic_type.c**
- `ddsc_dynamic_type, recursive_scc_ids_match_idlc`: build TreeNode and A/B as dynamic types; ids equal the idlc ids and the fixed rule-(12) vectors; `dds_get_typeinfo` is equal to the static topic's.

**src/tools/idlc/libidlc/tests/type_meta.c**
- `idlc_type_meta, recursive_scc_hash_vectors`: the same vectors computed directly by idlc.
- `idlc_type_meta, typeinfo_scc_identifier_deps`:
  - A: minimal deps = [idx0 len2 size 183], complete = [idx0 size 236], counts 1.
  - TreeNode (D2): [idx0 size 96] / [idx0 size 131].
  - `struct Holder { M::TreeNode t; }`: deps = [TreeNode SCCId] only.

**src/core/ddsc/tests/xtypes_typelookup.c**
- TCE-5: `typeinfo_unknown_count_with_list` accepted, and the proxy is created and matches. Negatives:
  - `typeinfo_unknown_count_wrong_kind_rejected`;
  - `typeinfo_unknown_count_zero_size_rejected`;
  - `typeinfo_count_minus_two_rejected`.
  - Controls stay accepted: count −1 with an empty list, and count 5 with one entry.
- RES-6:
  - `scc_hash_mismatch_allowed`: `AllowMismatchingTypeId=true` with the `corrupt_scc_reply_hash` pairs → resolved, warning logged.
  - `scc_not_strongly_connected_rejected_even_if_mismatch_allowed`.
  - Existing `scc_rejects_hash_mismatch` (:1735) unchanged.
- RES-1, descriptors generated by 11.1.0:
  - `scc_legacy_generated_topic_rejected`: `dds_create_topic` with each legacy fixture returns BAD_PARAMETER. A log sink (`dds_set_log_sink`) sees the "must be regenerated" warning with the id of the recursive type, also for `Holder`, and the warning with the topic and type names.
  - `scc_legacy_generated_topic_allowed`: the same with `AllowMismatchingTypeId=true` succeeds with the RES-6 warning, and the root hash in the topic's TypeInformation is 08cfbd1b….
  - `scc_reply_legacy_hash_rejected`: a reply with the component from the TreeNode fixture's TypeMap leaves the type unresolved, and the "must be regenerated" warning is not logged, because this is not a local descriptor.
- RES-5:
  - `typeinfo_scc_identifier_dependency`: a proxy TypeInformation with A#1 root and [SCCId idx0] → `ddsi_type_ref_proxy` OK, placeholders for idx 1 and 2 exist.
  - `scc_identifier_root_refused`: logged warning (via `dds_set_log_sink`); with D3(ii), the proxy exists in DCPSPublication and the local reader gets policy 24.
  - `serve_scc_identifier_request`:
    - getTypes([SCCId(A/B)]) returns both member pairs.
    - With one member forced unresolved, the component is omitted but another requested id is still answered.
    - This needs the reply construction factored into `ddsi_tl_build_getTypes_reply` in `ddsi__typelookup.h`.
  - `reply_with_identifier_key_resolves`: a reply [A#0, A#1, A#2] resolves A.
- RES-3:
  - `request_uses_scc_identifier`: the request for A, whose root and dependency are in one component, is [A#0], exactly one entry. The same without a target (API resolution) and for a target participant with vendor ECLIPSE and no version-info PID.
  - The end-to-end `resolve_recursive_scc` (:762) must keep passing; it exercises index-0 requests and replies.
  - `legacy_peer_recursive_type_no_match`: an injected participant (the `plist_leasedur.c` machinery) with a reader of TreeNode that carries the fixture's TypeInformation, and a local writer → no match, and a reply with the fixture's TypeObjects does not change that.

**src/tools/xmltype/tests/recursive**
- The existing `xmltype_recursive_*` cases must stay green, since they exercise new ids in matching.

**fuzz/fuzz_type_graph**
- Extend `fuzz_type_graph.cc`:
  - in `append_typeinfo_dep` (:2152-2176), optionally replace an SCC member dependency with its SCCIdentifier and S1 size;
  - in `invalidate_typeinfo_dependent_count` (:1929-1936), add count −1 with a non-empty list and values below −1;
  - in `apply_typeinfo_typemap_mutations`, add an index-0 copy of an SCC pair to the TypeMap.
- Add a getTypes request with an index-0 id to the `fuzz_handle_rtps_message` seeds.
- Build with `bash fuzz/local.sh` (Homebrew LLVM, `CYCLONEDDS_HOME=/Users/erik/C/cdds/CC/install`, `CYCLONEDDS_PYTHON=/Users/erik/C/cdds-py`, per AGENTS.md) and run each changed fuzzer for a fixed time before merging commits 3 and 6.

**Focused and full runs**
- Focused: `ctest -R 'ddsc_typelookup|ddsc_typewrap|ddsc_dynamic_type|idlc_type_meta|xmltype_recursive|ddsi_plist'`, then the full suite.

#### 7. Commit plan

Each commit builds and passes the tests. No commit accepts a hash that 11.1.0 and the update would judge differently, so none creates one-sided matches between endpoints that both have TypeInformation. Number 5 is empty, so that the numbers other packages refer to stay valid.

1. **Accept TypeInformation with an unknown dependency count** (TCE-5). Validation restructure and tests. Independent. Effect: peers that were dropped at discovery can match; nothing emitted changes.
2. **Apply AllowMismatchingTypeId to SCC component hashes** (RES-6). Verification change (mismatch reported separately, warn and continue), cfgelems text, regenerated docs, tests. Independent. Effect: match decisions only with the option set.
3. **Accept and serve SCC identifiers** (RES-5): S2, `type_add_deps`, index-0 skip in the pair collectors, server index-0 handling and atomic replies, index-0 root warning (refuse). Effect: endpoints that announce index 0 are no longer dropped at discovery, and getTypes replies answer index-0 requests. Against 11.1.0 nothing changes.
4. **Report endpoints whose topic type cannot be identified** (RES-5 under D3(ii)): S6 in `ddsi_type_pair` and `ddsi_qosmatch.c`, policy 24. Effect: a status; no match decision changes.
5. *Not used.* It held the refusal of matches that 11.1.0 cannot reciprocate, which D1(a) drops.
6. **Include the sequence DHEADER in SCC hashes** (RES-1): S1 exported serializer; library and idlc; idlc `seq_size_*`; the diagnostics for old descriptors; fixed-vector tests, legacy fixture, CHANGELOG. Depends on 2 (the separate mismatch result). Effect: emitted ids of recursive types and of types containing one; no match with 11.1.0 for these.
   - Library and idlc must change in the same commit, or every recursive topic fails at creation.
   - Coordinate with WP-EQ REP-8 and WP-U UNION-1, which also change minimal and union ids. Whichever lands second re-derives the minimal vectors; complete vectors are not affected by REP-8.
7. **Request recursive types by SCC identifier** (RES-3 requests). Depends on 3. Effect: TypeLookup requests. It must not be released without 6: before 6, new and 11.1.0 nodes still use the same ids, and 11.1.0 does not answer these requests.
8. **Announce SCC identifiers in TypeInformation** (RES-3 announcements, library and idlc, S5 walker, D2). Depends on 3 and 6. Effect: emitted TypeInformation.

Commits 3, 4, 6, 7 and 8 are released together, in the update. 1 and 2 also belong to the update, because they change match decisions (2 only with the option set).

Later:

9. **Answer getTypeDependencies requests** (RES-9). Depends on 8 for S5.
10. TCE-2 series on S6.

#### 8. Risks and open points

- **Minimal ids for imported components.** Minimal ids derived from an imported complete SCC are regenerated with the current hash function (`xt_typeid_gen_finalize_runtime_scc` refuses a kind mismatch at `ddsi_typewrap.c:5667-5670`; then `xt_typeid_gen_finalize_recursive_scc`). This matters only for a complete SCC accepted under AllowMismatchingTypeId: its derived minimal id is a rule-(12) id, not the one its producer announces. ALLOW is unaffected; DISALLOW against that producer fails. This should be documented, not fixed.
- **Reply format for SCCIdentifier requests.** The spec does not fix how reply pairs are keyed. Index-0 pairs next to member pairs are skipped (RES-5). If a third-party server keys the component only by index 0, Cyclone imports nothing and traces it. Revisit when a vendor shows this; positional mapping would be speculative.
- **Third parties that serve only member ids.** If a vendor copied Cyclone 11.1's member-id requests and replies and ignores SCCIdentifier requests, its recursive types do not resolve. None is known, and its hashes would have to follow rule (12) for a reply to be of any use. Revisit when one shows up.
- **RES-2 vertex set.** Disagreement with peers that read Figure 22 literally remains, independent of this package.
- **Python A/B minimal.** The checker's Python A/B minimal hash did not match even without the DHEADER (member_name "as" suspected). Investigate in cdds-py before claiming full minimal parity for multi-type SCCs. Resolved in PR 6: cdds-py was wrong (see the PR 6 note).
- **No status for 11.1.0 peers.** Users see recursive topics that do not match and get neither a status nor a warning at matching. The release notes must say so; the general remedy is TCE-2.
- **11.1.0 endpoints without TypeInformation** drop N/n's proxy while N/n matches them by name (§4). Document it; such an endpoint cannot be told apart from one in a build without TYPELIB by its discovery data alone.
- **Struct changes.** S6 changes `struct ddsi_type_pair`, which is in an installed ddsi header. No known external user; verify the C++ binding and cdds-py do not allocate it.
- **Test expectations.** Eight existing tests derive expected ids from `ddsi_typeobj_get_scc_hash` (`typewrap.c:1745, 1905, 2175, 2327`; `xtypes_typelookup.c:944, 978, 1053, 1086`). They stay valid but tautological; the fixed-vector tests carry the regression weight.
- **Status kind.** S6 failures report incompatible QoS policy 24 permanently. You decided against INCONSISTENT_TOPIC (TCE-3).
- **Unresponsive readers.** `non_responsive_count` is never evaluated, so any remaining one-sided match path, outside this package too, can throttle writers. Handling that is postponed (§5, X1).
- **Assertion on a recursive type (found 2026-12-11, not analysed).** `@final struct Node {long a; sequence<Node> kids;}; @mutable struct Top {@key long id; sequence<Node> e;};`, loaded from XML with xmltype, fails `members[i]->state == DDSI_TYPE_PARTIAL_RESOLVED` in `update_type_state_locked` (`ddsi_typelib.c:1425`) in a debug build of edc118d97, every time. The same type from idlc did not fail. Find the cause before WP-R 3, and check whether a peer's TypeObject can reach it. File: `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/km/adv-verify/adv/rec2.xml`.

#### Review notes

- **Legacy detection and refusal scope (major): accepted.** Bit 7 is now advertised under `DDS_HAS_TYPELIB` and means "rule-(12) hashes, accepts SCCIdentifiers". Serving follows from bit 7 plus the TL builtin-endpoint bits. A missing version-info PID counts as legacy, as at `ddsi_discovery_endpoint.c:449-452`. The refusal also requires evidence that the peer interprets TypeInformation. The reviewer's condition alone ("proxy endpoint has a type_pair") is not enough: an 11.1.0 TYPELIB build drops our proxy even when its own endpoint has no TypeInformation. So the TL builtin-endpoint bits are added as a second indicator, and the remaining gap is documented in §8. (superseded: D1(a) has no refusal and no flag; bit 7 is used by WP-EQ.)
- **LEGACY_PEER_CANNOT_RECIPROCATE in S6: accepted.** Removed. The refusal is computed per pair from S7 and the participant flag, with log-once state on the proxy participant. (superseded: no refusal.)
- **Commit ordering: accepted in substance, with a different fix.** The reviewer's first alternative (local fallback only in the RES-1 commit) is also one-sided: L resolves N/o's legacy types and matches, while N/o rejects L's. The plan now lands the refusal (commit 5) before the hash change, inert, and puts both fallbacks and the flag in the hash-change commit. The stated rationale is corrected. (superseded: no refusal and no fallbacks; §7.)
- **scc_identifier_bounds: accepted.** The test is left unchanged; a separate index-0 case is added.
- **Index-0 pair alongside member pairs: accepted.** Both collectors skip index-0 pairs, with a test.
- **Status coupling to TCE-3: accepted.** Policy 24 is permanent.
- **Decision labels and S3 enum: accepted.** References now say D3, the enum has UNSET/XTYPES/CYCLONE_11_1/UNVERIFIED, and §4 states how each counts in the refusal helper. (superseded: the enum is gone.)
- **Request form toward foreign peers: accepted** in the reviewer's second variant, implemented as a per-component flag rather than per-peer state (RES-3 step 3). Sending member ids to every foreign peer was rejected because §7.6.3.3.4.2 forbids them in requests. (superseded: every request uses the SCCIdentifier.)
- **Fuzzing: accepted.** Added to §6.
- **RES-6 lever under D1(a): accepted as missing analysis.** It is now in the D1 matrix and decision. It does not change the recommendation: the lever relaxes verification globally and gives one-sided matches in mixed deployments. (superseded: D1(a) is decided; the lever stays in the matrix.)
- **Citations: partly accepted.** `topickind_qos_match_p_lock` is at `ddsi_endpoint_match.c:168` (corrected; the refusal now sits in the callers at :283 and :325; superseded: no refusal). The `type_add_deps` call in `ddsi_type_ref_proxy` is at `ddsi_typelib.c:2559`, not :2550 as the reviewer stated nor :2565 as the design stated; `ddsi_type_ref_id_locked_impl` is at :2549.

### WP-V: TypeObject validation and idlc type mapping

#### 1. Overview

WP-V makes three components agree on which types are well-formed:
- the ddsi TypeObject validator;
- the type producers: idlc, the dynamic type API and dyntypelib/XML;
- the descriptor/cdrstream path that turns a type into a topic.

It also fixes two places where idlc maps IDL to the wrong TypeObject or descriptor: `@hashid("")` and `@data_representation`.

Items:
- **Validation of received and dynamic types** (`ddsi_typewrap.c`): AGG-8 (extensibility), AGG-12, VAL-6, VAL-7, VAL-15, VAL-16.
- **Producers that emit what validation will reject:** idlc for REP-16 and VAL-16, and three findings in the dynamic API (below).
- **Robustness:** AGG-5 in cdrstream.
- **idlc annotation semantics:** REP-13, REP-14 and REP-15, plus the C++ crash found under REP-14.

Every check that ddsi gains is also enforced at the producers. Otherwise Cyclone would emit types that its own validation refuses. Derived keys are not part of validation: whether an application may use them is checked when it creates a topic (D8). Dynamic types are validated in `dynamic_type_complete_locked` (`ddsi_dynamic_type.c:482-483`), and local idlc types go through `ddsi_xt_type_init_impl`. Local validation also applies to applications built with an older idlc and run against the new libddsc, so §4 analyses "old binaries, new library" as well as "old peers".

Everything in WP-V that changes TypeIds, match decisions or what Cyclone accepts lands in the update. §7 gives the effect of each commit. WP-V adds no check on try_construct flags: which members may carry TRIM is WP-C's rule (UNION-4).

Three points to note:
- **Topics with derived structs that declare key members are refused by default, and supported if `Compatibility/AllowDerivedKeys` is set** (D6, decided). 1.3 forbids them. 1.4 Beta 1 allows them and then makes the derived type non-assignable to its base, which gives up what inheritance is for. Supporting them takes more than lifting the check in idlc: four places in Cyclone and one in the C++ binding assume that a keyed derived struct has a keyed base, and the Python binding loses the base's keys when it rebuilds a class.
- **Types with duplicate or reserved member names are rejected in the update** (D1, decided). Existing applications with such a type can then no longer create the topic, even without regenerating code. Matching with old peers is not affected.
- **The check whether Cyclone can encode a type** runs cdrstream's own analysis on the generated ops, not a libidl rule that would have to mirror cdrstream. The current libidl rule disagrees with cdrstream for mutable unions.

Findings confirmed by probes in `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/design/wpv/` and `.../design/wpv-review/`:
1. **The dynamic API can set two extensibility flags.** `ddsi_dynamic_type_set_extensibility` passes enum *values* as the mask to clear: `DDS_DYNAMIC_TYPE_EXT_FINAL|APPENDABLE|MUTABLE` = 0|1|2 = 3, which is the F|A bits (`ddsi_dynamic_type.c:707`). Setting MUTABLE and then FINAL gives struct_flags 0x5 (F|M), and registration succeeds (probe `wpv/dyn_ext.c`).
2. **Dynamic derived structs ignore the base's extensibility.** `ddsi_dynamic_type_create_struct` sets IS_FINAL whatever the base is (`ddsi_dynamic_type.c:528`).
3. **idlc checks member-name clashes against the direct base only** (`tree.c:1731-1740`). `wpv/g.idl` (`SC : SB : SA` with `SC.x` and `SA.x`) compiles, rc 0.
4. **idlc accepts a union member named `discriminator`** (`wpv/u.idl` compiles).
5. **idlc emits derived key members through `#pragma keylist`.** `wpv-review/pk.idl` (`struct D : B {long b; long c;}; #pragma keylist D b`) compiles. D's minimal TypeObject has a base and member flags 0x21 (IS_KEY), because `tree.c:1727` only looks at `@key` and `idl_set_keylist_key_flags` runs later (`processor.c:535`).
6. **libidl's requires-XCDR2 rule disagrees with cdrstream.**
   - libidl treats every `@mutable` union as XCDR2-only (`tree.c:1572`). cdrstream only sets DEFAULTS_TO_XCDR2 and keeps XCDR1 (`dds_cdrstream.c:1262-1263`).
   - `wpv-review/mu_main` gives supported=0x5 for `@mutable union MU` and for `@final struct HoldMU { long x; MU u; long y; }`. `mu_rt` round-trips HoldMU over XCDR1-only endpoints.
   - Yet `wpv-review/mu2.idl` (`@data_representation(XCDR1)` on HoldMU) is an idlc error.
   - libidl's `requires_xcdr2` is also sticky (`tree.c:1561-1564`). So in `wpv/dr1.idl`, A is reported as needing XCDR2 because a final O contains it, although A is encodable in XCDR1 as a topic.
7. **Dynamic member IDs can overflow.** Sequential IDs wrap with `(id+1) & MASK` (`ddsi_dynamic_type.c:785`), and union auto-IDs (`:899-903`) are not range-checked.

#### 2. Per item

##### AGG-5: mutable struct with an empty base aborts

**Root cause.**
- For a BASE PLM, `dds_stream_get_ops_info_plc_members` recurses and ignores the return value (`dds_cdrstream.c:1344-1347`).
- After its loop, `ops` points *at* the base list's RTS, and `ops_end` is set to that address (`:1365-1366`), not past it.
- If the base list is empty and is the last thing in the ops, nothing moves `ops_end` beyond it, so the count is one word short of `m_nops`.
- `prepare_desc_metadata` then treats that RTS as trailing metadata and calls `abort ()` (`:9814`).
- Its helpers also abort or assert on unexpected input:
  - unknown op: `:9711`, `:9754`, `:9780`;
  - EVM without EVS: `:9763`;
  - unsorted EVS values: assert at `:9741`;
  - EVM whose set id matches no EVS: assert at `:9773`, after which a release build stores `NULL` in `m->enum_value_set`.

  They also loop until RTS without a bound.

**Change.**
1. In `dds_stream_get_ops_info_plc_members`, replace `:1365-1366` with:
   ```c
   /* The RTS ending the member list belongs to the ops, also for an empty base */
   if (info->ops_valid && ops + 1 > info->ops_end)
     info->ops_end = ops + 1;
   ```
   On the top-level path the caller (`dds_stream_get_ops_info1`) still consumes the RTS itself, so its result does not change.
2. Make the metadata parsers bounded and non-aborting.
   - `dds_stream_get_memberid_table`, `dds_stream_get_enum_value_sets` and `dds_stream_get_enum_value_maps` take a `const uint32_t *end`. They return `NULL` in any of these cases:
     - an unknown op;
     - reading past `end`;
     - EVM before any EVS (`:9763`);
     - unsorted EVS values (`:9741`);
     - an EVM whose set id is not in `enum_value_sets` (`:9772-9773`).
   - `prepare_desc_metadata` returns `DDS_RETCODE_BAD_PARAMETER` for a `NULL` result or an unknown op (`:9812-9815`).
   - The callers already clean up: `dds_cdrstream_desc_init_with_nops` calls `dds_cdrstream_desc_fini` (`:9860-9864`), and `prepare_standalone_keys` calls `fini_standalone_keys` (`:9939-9943`).

**Before/after.** Take `@mutable struct B0 {}; @mutable struct E3 : B0 { long x; };`, whose idlc ops are `E3: PLC; PLM|BASE→B0; PLM x; RTS; ADR; RTS; B0: PLC; RTS`.
- Before: SIGABRT (probe `p_orig`, exit 134).
- After: rc 0, and an XCDR2 write/normalize/read round trip gives x=42.
- A chain of two empty mutable bases also works (`probe_agg5b.c` against `cdr_fixed.c`).
- Junk after the counted ops: before, SIGABRT; after, BAD_PARAMETER with no LSan leak (`cdr_fixed2.c`).

**Edge cases.**
- Topics created from discovered types use the same path: typebuilder ops go into `dds_sertype_default_init` (`dds_sertype_default.c:335`), so dynamic subscribers are fixed too.
- Old binaries whose descriptor has an empty mutable base last stop aborting on the new library; nothing else changes for them.
- The idlc C generator still emits an empty C struct body for empty structs. That is a separate binding issue (report Notes) and is not in WP-V.

##### AGG-8: derived/base extensibility mismatch and derived keys

**Root cause.**
- ddsi only checks that the base is a struct (`xt_resolve_valid_struct_base_type`, `ddsi_typewrap.c:1010-1027`), so it accepts a derived struct whose extensibility differs from the base's.
- Assignability compares the *derived* flags (`:4612`), but after `xt_expand_basetype` (`:3469-3495`) it applies member rules using the root's flags (`:4800`, `:4823`).
- Producers:
  - idlc copies the base's extensibility or rejects a mismatch (`tree.c:1712-1715`; `wpv-review/ext.idl` gives "Extensibility of inherited type does not match that of base");
  - dyntypelib rejects mismatches (`dyntypelib.c:430-431`);
  - the dynamic API accepts mismatches and defaults derived structs to FINAL (finding 2).
- 1.3 7.2.2.4.5 (p.63) and 1.4 Beta 1 7.2.3.2.5 both require derived extensibility to be unspecified or equal to the base's.

**Derived keys.** An application can use a type that contains a derived struct with key members of its own only if `Compatibility/AllowDerivedKeys` is set (D6).
- 1.3 7.2.2.4.5 (p.63) forbids key fields in a derived type, so that its key equals that of the root type.
- 1.4 Beta 1 (7.2.3.2.5) drops that rule and makes such a type non-assignable to and from its base. Cyclone's key rules already give that result for topic types and inside the topic key. §5 (D6) has the checks.
- Today nothing in ddsi rejects such types. idlc rejects `@key` on a derived member, but emits one for `#pragma keylist D b` (finding 5). XML, dynamic and Python types, and remote TypeObjects, can also contain them.
- `#pragma keylist D a`, where `a` is a member of the base, sets IS_KEY in the base only. D then declares no key of its own and stays valid, whatever the setting.

**Change in ddsi** (`xt_validate_impl`, struct case `:1842-1846`). Add `xt_valid_struct_inheritance (gv, t)`, called after the base has been validated (`:1845`):
- If the base is resolved (`xt_resolve_valid_struct_base_type` returns non-NULL) and `(t->_u.structure.flags ^ base->_u.structure.flags) & (IS_FINAL|IS_APPENDABLE|IS_MUTABLE)`, return BAD_PARAMETER with a GVWARNING that names the clause (X3): "derived struct extensibility differs from base".
- Derived keys are not checked here. This function also sees remote types, and refusing those would break matches that are safe (D8).
- If the base is still missing, skip. The final `validate_component` pass (`ddsi_typelib.c:1369-1376`) revalidates once dependencies are ready, as the implicit-key logic at `:1849-1861` already relies on.
- Checking the direct base is enough: the base is validated first, so by induction the whole chain has one extensibility.

**Support for derived keys (commits 18 to 24).**

*The setting.* `dds_create_topic_impl` calls a new `ddsi_type_check_local_use (gv, type)` right after `ddsi_type_add` has validated the type and put it in the type library (`dds_topic.c:529`). If the setting is off, it walks the complete type with everything it depends on. If it finds a struct that has a base and a member of its own with IS_KEY, it returns BAD_PARAMETER with a GVWARNING: "type ...: derived struct declares key member 3, which requires Compatibility/AllowDerivedKeys". Only declared flags count, not members that are keys because the whole struct is one. Every topic passes here, whether its type comes from idlc, C++, Python, XML or the dynamic API. Remote types do not.

*The fixes.* For a topic type that derives from a base, lifting the check at `tree.c:1727` is nearly enough: key set, key order, sample bytes, key bytes and key hash equal those of the flattened struct, over keyed and keyless bases, at up to three levels, also with a lower `@id` in the derived struct. Except for the Python row, what fails has one cause. Code assumes that a derived struct with keys gets them from its base, so it goes wrong if *the derived struct has a key and the base has none*:

| Where | What goes wrong | Fix |
|---|---|---|
| idlc, `idl_is_topic_key` (`tree.c:4109`), `emit_inherit_spec` and `get_ctype_keys` (`libidlc__descriptor.c:1615`, `:2877`) | `B{a}`, `D:B{@key k}`, `O{@key D o}`: o.a becomes a key as well. C then splits instances that C++, Python and dynamic types keep together, although the types match. A dispose from C disposed the wrong instance in C++. idlc also refuses the type if a is optional. | Decide implicit keys from the struct that the key member names, not from the struct that declares the member; use `idl_is_keyless` of the base instead of `has_key_member` |
| typebuilder, `get_keys_aggrtype` (`ddsi_typebuilder.c:2089`) | `O{@key B x; @key D o}`: the base's members are added to D's key. Final types abort in a debug build (`dds_cdrstream.c:9291`) and split instances in a release build. Appendable types abort in a debug build and are right in a release build. Mutable types split instances in both. Affects XML, dynamic and Python types. | Visit the base only if `base_is_key` is set |
| Mutable types in cdrstream | A program for a mutable struct cannot say that the base is outside the key. If the base is a key elsewhere in the topic, its members end up in D's key as well, also for `D:B{@key B x}` as a topic type. | A flag on the base link, `DDS_PLM_FLAG_BASE_NOT_KEY`. idlc and the typebuilder set it for every mutable struct that has a key while its base has none |
| ddsi validation (`ddsi_typewrap.c:1845`) | `B{@optional a}`, `D:B{@key b}`, `O{@key D o}` is refused, as if a were part of the key | Pass `in_key && !xt_struct_has_key (t)` to the base |
| C++, `emit_isKeyless` (cxx `idlcxx/src/traits.c:75-87`) | Looks only at the root of the chain. D over a keyless base counts as keyless: all instances become one, and it does not match C. | Keyless only if every struct in the chain is |
| Python, `make_idl_struct` (`cyclonedds/idl/__init__.py:53-54`) | A class rebuilt from a discovered type loses the keys of the base if the derived struct has annotations. A received key a=1, b=3 is read as b=1, without an error. | Merge the annotations instead of replacing them |

- All of these can be reached today, without any change to idlc: the C ones through `#pragma keylist` or XML types, the C++ one through `#pragma keylist`, and the Python one even without derived keys. The setting alone does not hide them. Code generated with `idlc -t` carries no type information and is not checked, and the typebuilder runs before a topic is created. So commits 18 and 19 are needed whatever the setting.
- The flag in the third row does not occur in types that are legal under 1.3. An older library ignores it and keeps using the wrong key (from the code, not run). The alternative is to refuse such mutable types. I prefer the flag: the setting would otherwise have an exception that is hard to explain.
- Prototype of the four C fixes, about 70 lines in 7 files: `$XT13/dk14/c/results/proto.diff`. 31 type structures, each final, appendable and mutable, compared with the flattened struct: sample and key bytes, key hash, key order, instances and disposes. All pass with `@key`. The variants with `#pragma keylist` that still fail do so because the pragma marks the shared base (section 3, §5.3). The output of idlc for the 72 IDL files under `src` does not change.
- The same fixes, the WP-K prototype with the matcher half of WP-K 4, the idlc warning and the check at topic creation also work together (`$XT13/dk14/loc`). Of the type-related tests, seven fail for reasons that belong to WP-K 4, and one is the test that expects idlc's error (commit 21).
- The C++ and Python changes were tried in scratch copies; 81 selected C++ tests pass with and without the change. The Python test suite was not run.

**Change in assignability** (`xt_expand_basetype`, `:3474-3495`). Today there is no check here: the expanded type silently takes the root's flags. After resolving `b`, a mismatch in F|A|M is reported (not asserted) as `xt_non_assignable (context, DDSI_NONASSIGN_DIFFERENT_EXTENSIBILITY, t, b, 0)` and the function returns NULL, like the existing missing-base and non-struct cases (`:3478-3484`). This covers any window in which assignability sees a type whose deferred validation has not yet run. Remote input can then never abort a debug build here, which is exactly what went wrong in VAL-7. This change does not depend on the validation rule or on the dynamic API fix, so it is a commit of its own (10a in §7).

**Change in the dynamic API** (`ddsi_dynamic_type.c`), so that the result does not depend on call order:
- `ddsi_dynamic_type_create_struct` (`:517-532`): with a base, leave F|A|M at 0 ("unspecified") instead of setting IS_FINAL (`:528`). Without a base it stays IS_FINAL.
- `ddsi_dynamic_type_set_extensibility` sets the bits explicitly, as today, with the mask fix from VAL-7.
- In `dynamic_type_mark_deps_completing_locked`, struct case (`:68-73`): after the base has been marked (so its flags are final), if the derived struct's F|A|M is 0, copy the F|A|M bits of the base. Resolve the base through ALIAS/REPLACED as in `next_struct_member_id` (`:772-778`). This runs before `ddsi_xt_validate` (`:482-483`) and before any TypeIdentifier is hashed. That matches the stated purpose of the mark pass ("local finalization such as enum defaults").
- An explicit derived value that differs from the base's is left to validation at completion (BAD_PARAMETER from `dds_dynamic_type_register`). No check at set time, because the base may still change.
- No dynamic code reads struct extensibility during construction (`ddsi_dynamic_type.c` only tests union IS_MUTABLE at `:912`, `:1261`), and there is no public getter, so the temporary 0 is never observed.

**dyntypelib**: no change. It already inherits the base's extensibility (`dyntypelib.c:419`) and rejects mismatches (`:430-431`).

**Before/after.**
- `@final B` with a remote `@mutable D : B`: before, valid, and assignability uses the root's (final) member rules for a mutable D. After: invalid TypeObject, no match.
- A dynamic D over a mutable base with no set_extensibility: before, F-over-M is registered. After, D is mutable, whether the base's extensibility was set before or after D was created.
- A dynamic D explicitly FINAL over a mutable base: before, it registers. After, `dds_dynamic_type_register` returns BAD_PARAMETER.

##### AGG-12: TK_STRING8/16 as TypeIdentifier discriminators

**Root cause.** Several places treat every `_d <= TK_STRING16` as discriminator-only:
- `ddsi_xt_type_init_impl` (`ddsi_typewrap.c:2404-2409`). This also covers TK_NONE, the unassigned 0x0E/0x0F/0x12-0x1F, and 0x20/0x21.
- `ddsi_typeid_copy_impl` (`:224`), `ddsi_typeid_compare_acflag` (`:523`) and `ddsi_typeid_hash_impl` (`:652`).

Validation then accepts TK_STRING8/16 with no checks (`:1980`). Table 29 (1.3 p.124) identifies strings only by TI_STRING{8,16}_{SMALL,LARGE}.

**Change.**
- Add `static bool xt_typeid_disc_is_primitive (uint8_t d)`: true for TK_BOOLEAN..TK_UINT8 (0x01-0x0D), TK_CHAR8 and TK_CHAR16.
- In `ddsi_xt_type_init_impl`:
  - if primitive: today's branch;
  - else if `ti->_d <= TK_STRING16`: `GVTRACE ("type identifier discriminator 0x%x is not a primitive type kind\n")`, `ddsi_typeid_fini`, return BAD_PARAMETER;
  - else: the switch as today.
- Copy, compare and hash stay as they are: they only process identifiers that may be rejected later.
- The STRING cases at `:1980` stay, because those xt kinds are legitimately produced from TI_STRING*.
- TK_NONE is already refused by `ddsi_type_register_dep_impl` (`ddsi_typelib.c:1998`).

**Before/after.** A struct member typed `{_d=0x20}` currently validates and matches as an unbounded string. After the change the TypeObject is invalid. idlc, the dynamic API and Python's `_xt_builder` emit TI_STRING* for strings, so no Cyclone producer is affected.

##### VAL-6: maps are indirection

**Root cause.** `xt_validate_path_enter` counts aggregates and TK_SEQUENCE but not TK_MAP (`ddsi_typewrap.c:1723-1734`). `xt_validate_cycle_is_valid` (`:1736-1750`) therefore rejects `struct Node { long v; map<long, Node> kids; }`.

**Change.**
- Rename `xt_validate_path_entry.sequence` to `.collection` and increment it for `TK_SEQUENCE || TK_MAP`.
- Update the comment at `:1744-1746` to "sequence or map, or an @external/@optional edge".
- Union cases are unchanged: a by-value cycle that only passes through union cases stays invalid.

**Before/after.**
- With `AllowRecursiveTypes=true`, `map<long,Node>` goes from INVALID to VALID.
- The struct/union by-value cycle stays INVALID.
- Everything stays INVALID with `AllowRecursiveTypes=false`.

**Edge case.** The typebuilder still returns UNSUPPORTED for maps (`ddsi_typebuilder.c:698/980`). Such types now resolve. They can only match a local type that comes from a custom sertype, because no Cyclone front end supports maps, and a dynamic subscriber cannot create a topic from them. That is the existing map limitation.

##### VAL-7: exactly one extensibility flag

**Root cause.**
- `xt_valid_type_flags` checks for "at least one" flag (`ddsi_typewrap.c:1530-1531`, `:1544-1547`). F|A then reaches the assert in `xt_get_extensibility` (`:3708`).
- The typebuilder applies its own priority, M over A over F (`ddsi_typebuilder.c:420-431`).
- Annex B TypeFlag (1.3 p.281) says F/A/M are "exactly one flag".

**Change** (`xt_valid_type_flags`):
- struct/union: `ext = flags & (F|A|M)`, and require `ext ∈ {F, A, M}`.
- enum/bitmask: `ext = flags & (F|A)`, and require `ext ∈ {F, A}` or `(ext == 0 && gv->config.allow_invalid_extensibility)`.
- N and H remain accepted on structs and unions (WP-EQ: old peers keep sending them).
- With validation guaranteeing a single flag, the assert in `xt_get_extensibility` (`:3708`) states a precondition and can stay.

**Producer fix (finding 1).**
- `ddsi_dynamic_type_set_extensibility` (`:707`) passes the flag mask `DDS_XTypes_IS_FINAL | DDS_XTypes_IS_APPENDABLE | DDS_XTypes_IS_MUTABLE`.
- `dds_dynamic_type_set_extensibility` (`dds_dynamic_type.c:367-389`) rejects MUTABLE for enums and bitmasks with BAD_PARAMETER.

**Before/after.**
- A remote F|A struct against a local `@final` one: before, a debug build aborts and a release build silently does not match. After: invalid TypeObject.
- Dynamic "set M, then F": before, flags 0x5 and the type registers. After, flags 0x1. Old binaries that use the dynamic API get the corrected flags just by running on the new library.

##### VAL-15: member IDs above 0x0FFFFFFF

**Root cause.** `xt_valid_struct_member_ids` and `xt_valid_union_member_ids` (`ddsi_typewrap.c:1151-1250`) check only uniqueness, plus ID 0 in mutable unions. 7.2.2.4.4.4.4 (p.59) makes member IDs 28-bit, and 1.4 Beta 1 keeps that.

**Change.**
- Both functions reject `id & ~XT_MEMBERID_MAX`: BAD_PARAMETER with "member id 0x%x out of range".
- `#define XT_MEMBERID_MAX 0x0FFFFFFFu` goes in `ddsi__xt_impl.h`. Define `DDSI_DYNAMIC_TYPE_MEMBERID_MASK` (`ddsi__dynamic_type.h`) in terms of it.
- The struct loop already walks the base chain, so inherited IDs are covered.
- The reserved range 0x0FFFC000-0x0FFFFFFF stays accepted, as the report decided.

**Producer fix.** `ddsi_dynamic_type_add_union_member` checks the auto-computed `member_id` (`:899-903`) against the mask, as the explicit path already does (`:908`).

idlc masks IDs with `IDL_FIELDID_MASK`, so no idlc output is affected, including old binaries.

##### VAL-16: names and the reserved union member name

**Root cause.** Validation has no name checks at all. Member names must be unique (7.2.2.4.4.4.1, p.59), including across the base chain (7.2.2.4.4.2, p.57; 7.2.2.4.5, p.63). `discriminator` is reserved for unions (7.2.2.4.4.3, p.57; 1.4 Beta 1 keeps it, :3449).

These defects do not stop Cyclone from interpreting data, because members are found by ID. They make name-based mapping ambiguous:
- `(id equal) != (name hash equal)` at `:4679` makes such a type non-assignable to a correct peer type;
- JSON or `dds_dynamic_data` output contains duplicate keys, for example `{"a":1,"a":0}`.

**Where the check takes effect.** Exact names exist only in complete objects (D2), so the check runs in two situations:
- **The type is registered locally.** `dds_create_topic` installs both the minimal and the complete object and fails if either is invalid (`ddsi_type_add`, `ddsi_typelib.c:2491-2498`). This covers idlc types (old binaries included), dynamic types and XML types.
- **The application fetches a remote complete type**, for example through `dds_create_topic_descriptor`.

It does not run when endpoints are matched. Cyclone requests the minimal type from a peer (`ddsi_endpoint_match.c:213-222`), and one resolved object of the pair is enough, the minimal one preferred (`ddsi_qosmatch.c:80-82`, `ddsi_typelib.c:3692-3693`). An old peer's type with such names therefore keeps matching.

**Change in ddsi** (rejection in the update, per D1(a)):
- **Structs:** `xt_valid_struct_member_ids` becomes `xt_valid_struct_members (gv, t)`. It still collects IDs across the chain. For COMPLETE kinds it also collects `detail.name` pointers across the chain, sorts them with `strcmp`, and finds duplicates.
- **Unions:** `xt_valid_union_member_ids` becomes `xt_valid_union_members`. For COMPLETE kinds it finds duplicate case names and a case named exactly `"discriminator"`. The comparison is case-sensitive, because TypeObject names are not IDL identifiers.
- **What a violation does:** BAD_PARAMETER, plus a GVWARNING that gives the type name, the member name and the rule. A trace message alone is not enough here: an application that worked with 11.1 can now fail in `dds_create_topic`, and the existing warning (`:2512`) gives only the type id.
- **Key members without IS_MUST_UNDERSTAND** stay accepted (REP-6). Where the member acts as a key the flag is redundant; elsewhere `@key` does not imply it (K.1).
- **Minimal objects:** no name-hash check (D2).
- Keep these checks out of `xt_valid_union_case_labels` (`:1270`), which WP-U rewrites.

**Producer fixes.**
- **idlc ancestor clashes:** `idl_finalize_struct` (`tree.c:1731-1740`) walks all ancestors (`for (b = base; b; b = b->inherit_spec ? b->inherit_spec->base : NULL)`) instead of only `base->members`.
- **idlc `discriminator` case:** `idl_finalize_union` (`tree.c:2320`) checks each case declarator.
- **idlc severity:** both are an `idl_error`.
- **Dynamic API:**
  - `ddsi_dynamic_type_add_struct_member` detects a name already used in the struct or a base, walking the chain under `typelib_lock` as `next_struct_member_id` does.
  - `ddsi_dynamic_type_add_union_member` detects duplicate names and `"discriminator"`.
  - Both return BAD_PARAMETER.
- **dyntypelib** needs no change: it reports `add_member failed`.

**Optional warning before the update.** The same checks can first go into an 11.x minor release as warnings, because a warning changes neither matching nor the wire:
- ddsi: the same GVWARNING, ending in "will be rejected in a future release", and OK.
- idlc: a warning `IDL_WARN_ILL_FORMED_NAME` (`-Wno-ill-formed-name`). A build that uses `-Werror` needs that option.
- Dynamic API: a GVWARNING through `type->gv` and OK. It must not set `type->ret`, because WP-C makes errors in the public wrappers sticky.

**Before/after.**
- Complete `struct S { @id(1) long a; @id(2) long a; }`: before, valid, printing `{"a":1,"a":0}`; after, invalid.
- `g.idl` grandparent clash: before, compiles; after, an idlc error. A binary built with an older idlc fails in `dds_create_topic`.
- `union U switch(long) { case 1: long discriminator; }`: the same.
- An 11.1 peer that uses one of these types: matches as before, because its minimal object stays valid.

##### REP-16: sequential member IDs wrap

**Root cause.**
- `assign_id` computes `(last->id.value + 1) & IDL_FIELDID_MASK`, commented "identifiers silently overflow" (`tree.c:1337-1359`).
- The dynamic API does the same in `next_struct_member_id` (`ddsi_dynamic_type.c:785`).
- 7.3.1.2.1.1 (pp.92-93): sequential means previous plus one, and IDs are limited to 28 bits.

**Change.**
- `assign_id` returns `idl_retcode_t`. If `last && autoid != IDL_HASH && !declarator->id.annotation && last->id.value == IDL_FIELDID_MASK`, it reports `idl_error (pstate, idl_location (declarator), "Sequential member id after 0x0fffffff for '%s' is out of range", …)` and returns SEMANTIC_ERROR.
- `assign_field_ids` (`tree.c:1450-1456`) propagates the error. This covers structs (including the first derived member after a base) and unions.
- Dynamic API: in `next_struct_member_id`, if `members->seq[index-1].id == DDSI_DYNAMIC_TYPE_MEMBERID_MASK`, return `DDS_DYNAMIC_MEMBER_ID_INVALID`. The mask test at `:819-820` then gives BAD_PARAMETER.
- Explicit IDs in 0x0FFFC000-0x0FFFFFFF do not change.

Old binaries carry a wrapped ID, which is in range and valid as long as it is unique (a duplicate is already rejected today), so nothing changes for them at run time.

##### REP-15: `@hashid("")`

**Spec basis** (your annotation asks where this is stated). 1.3 7.3.1.2.1.1 says it twice, once on p.92 (`@hashid` with `@autoid(HASH)`) and once on p.93 (the `@hashid` definition with the hash algorithm): used without a parameter or with the empty string, the member ID is computed from the member name. The annotation is declared as `string value default ""`, so `@hashid` and `@hashid("")` are the same annotation value. 1.4 Beta 1 keeps both sentences and the declaration.

**Root cause.**
- idlc: `annotate_hashid` falls back to the member name only when there is no parameter (`annotation.c:110-111`).
- Dynamic API: `ddsi_dynamic_type_member_set_hashid` hashes the string as given (`ddsi_dynamic_type.c:1238`). `""` hashes the empty string, and `NULL` crashes in `strlen`.
- dyntypelib forwards XML `hashid=""` to it (`dyntypelib.c:391-393`).
- The duplicate loops compare the member with itself (`:1245-1247`, `:1262-1264`). Under `@autoid(HASH)` a member's ID already equals the hash of its own name, so setting hashid to that name, or falling back to it, fails.

**Change.**
- `annotation.c:110`: `if (name == NULL || *name == '\0') name = decl->name->identifier;`. `descriptor_type_meta.c:801-807` already stores `""` for both spellings.
- `ddsi_dynamic_type_member_set_hashid`:
  1. find the member first;
  2. `name = (hash_member_name && *hash_member_name) ? hash_member_name : <member's detail.name>`;
  3. compute the ID;
  4. skip `n == member_index` in both duplicate loops.
- Document the NULL/`""` behaviour at `dds_public_dynamic_type.h:588-606`.
- Optional per D4: an idlc warning `IDL_WARN_HASHID_EMPTY`.

**Before/after.** `struct S { @hashid("") long color; }` gets ID 0x098C1DD4 before and 0x0FA5DD70 after. XML `hashid=""` behaves the same way on an `autoid="hash"` type.

**Out of scope.** The dynamic API accepts hashid only on AUTOID_HASH types (`:1240-1241`, `:1253-1254`), although the spec and idlc allow it under SEQUENTIAL. That needs a separate entry.

##### REP-13 and REP-14: `@data_representation`

**Root cause.**
- REP-13: `idl_allowable_data_representations` looks only at the type and its enclosing modules (`tree.c:1027-1036`), and the descriptor uses that value (`libidlc__descriptor.c:3677-3682`).
- REP-14:
  - The descriptor sets RESTRICT only if an XCDR bit remains (`:3678`), and `print_descriptor` can only print XCDR bits (`:3402-3417`).
  - The idlc errors depend on parse order: `annotation.c:323-330` (inside `annotate_extensibility`) and `:843-847` (mutable union). `@appendable @data_representation(XML)` compiles unrestricted, while the reverse order is an error.
  - `validate_datarepresentation` (`processor.c:418-438`) uses libidl's `requires_xcdr2`. That rule is sticky (finding 6, `dr1.idl`) and wrong for mutable unions (finding 6, `mu2.idl`). The `:843-847` error has the same mutable-union mistake.

**Design principle.** There are two separate questions, answered in different places:
1. **Spec level:** is there any representation in which an object of T may be encoded? That is the AND of the masks of all types reachable from T. Binding-independent, so it lives in libidl. Empty means error.
2. **Binding level:** can this binding encode T in one of those representations? Only the binding knows. For C, the authority is cdrstream's `dds_stream_supported_data_representations`, the same function `dds_create_topic` uses (`dds_topic.c:636-638`). The C generator runs it on the ops it has just generated, so there is no second rule that has to mirror cdrstream. If nothing remains: warning (D3), RESTRICT, and the topic is unusable.

**libidl** (new public API in `include/idl/tree.h`):
```c
IDL_EXPORT allowable_data_representations_t idl_effective_data_representations(const void *node);
```
- It is computed on demand by a static `walk_reachable (root, visit, arg)` in `tree.c`, with a small open-addressing pointer set for visited nodes (libidl has none).
- Edges: alias to its target, sequence/array/map elements (and map keys), the base struct, struct members, the union switch type and union cases. Forward declarations go through `idl_type_spec`, and a NULL type_spec is skipped (`tree.c:3977-3978`).
- The result is the AND of `idl_allowable_data_representations (n)` over every reachable struct, union, enum and bitmask. For enums and bitmasks that is the module mask, since the annotation is refused on them (`annotation.c:852-855`).
- It is a reachability closure, so a per-root walk with a visited set is exact for cycles. Nothing is stored in `idl_struct_t`/`idl_union_t`, so the libidl struct ABI used by idlcxx and idlpy does not change.
- `idl_requires_xcdr2` and `idl_set_xcdr2_required` stay unchanged: idlcxx uses them (`traits.c:163`).

**libidl validation pass** (`processor.c`):
- Remove the `validate_datarepresentation` visitor (`:510-519`, function `:418-438`).
- Add `validate_data_representations` after `validate_forwards` (`:523`), so that every forward declaration has been checked to have a definition. (Extensibility is already final while parsing, `tree.c:1712-1713`; `set_type_extensibility` at `:477-488` only warns.)
- For each struct/union T: if `idl_effective_data_representations (T) == 0`, call `idl_error (…, "no data representation can encode '%s'")`, naming T's own mask and the first reachable type whose mask removes the last bit.
- Delete the data-representation checks at `annotation.c:323-330` and `:843-847`. This removes the order dependence. Keep the enum "mutable not allowed" error (`:315-321`).
- libidl itself no longer emits any binding-specific diagnostic, so idlpy users see only the spec-level error.

**libidlc C generator** (`libidlc__descriptor.c`):
- `generate_descriptor_impl` (`:3677-3682`): `eff = idl_effective_data_representations (descriptor->topic)`. If `eff != IDL_ALLOWABLE_DATAREPRESENTATION_DEFAULT`, set RESTRICT and `data_representations = eff`, with no XCDR-bit condition.
- New `static uint32_t descriptor_supported_reprs (const struct descriptor *)`:
  - after `resolve_offsets` (`:3650`), concatenate the `ctype->instructions.table` entries in the order `print_opcodes` emits them (one word per instruction);
  - OFFSET and MEMBER_SIZE become 0, since `dds_stream_get_ops_info` reads only opcodes, jumps and counts (the XCDR1 narrowing at `dds_cdrstream.c:1262-1271` and `:1476-1479` is structural);
  - call `dds_stream_supported_data_representations`.
- In `generate_descriptor` (`:3698`, the C-generator entry point): if `(eff & supported & (XCDR1|XCDR2)) == 0`, call `idl_warning (pstate, IDL_WARN_UNSUPPORTED_DATA_REPRESENTATION, idl_location (topic), "the C binding cannot encode '%s' in any allowed data representation (%s); creating a topic of this type will fail", …)`. Under D3(a) this is an `idl_error` instead. `-Werror` promotes the warning.
- `print_descriptor` (`:3402-3417`) also prints `(1u << DDS_DATA_REPRESENTATION_XML)`, joins the terms with ` | `, and prints `0u` if no known bit is set. That cannot happen after the libidl error, but it keeps the generated C valid.
- Export `dds_stream_supported_data_representations` (`dds_cdrstream.h:895`, add `DDS_EXPORT`). libidlc already links ddsc (`libidlc/CMakeLists.txt:60`), and the symbol is visible in the Debug build, but release builds with hidden visibility need the export.

**idlc options.** Add `-Wno-unsupported-data-representation` in `idlc.c:521-538` and to the help text at `:619-622`. Add `IDL_WARN_UNSUPPORTED_DATA_REPRESENTATION` to `processor.h:63-71`. Under D7, also add `IDL_WARN_NESTED_DATA_REPRESENTATION` and `-Wno-nested-data-representation`.

**libddsc.**
- `dds_create_topic_impl` (`dds_topic.c:636-638`): after `allowed_repr &= dds_stream_supported_data_representations (…)`, if `allowed_repr == 0`, log `DDS_CERROR (…, "type %s: none of its allowed data representations is supported", …)` and return `DDS_RETCODE_UNSUPPORTED`.
- Make the same change in `dds_sertype_default_init` (`dds_sertype_default.c:330-333`).
- Update the comment at `dds_public_impl.h:204`: the field is now the restriction for the topic type and everything it contains.

**C++** (`/Users/erik/AI/cxx`):
- Null guards: `TTopicImpl.hpp:175` and `ContentFilteredTopic.hpp:435` check `getSerType` for `nullptr` and throw `ISOCPP_UNSUPPORTED_ERROR` ("no data representation allowed for this type is supported") before `dds_create_topic_sertype`. This removes the `ddsi_sertype_unref (nullptr)` crash at `TTopicImpl.hpp:186`. `TopicTraits::getSerType` (`TopicTraits.hpp:104-112`) keeps its `nullptr` contract, on which `deriveSertype` (`:287-302`) relies.
- `traits.c:162-165`: use `idl_effective_data_representations (node)` and keep the existing `idl_requires_xcdr2` narrowing. That rule is the C++ streamer's capability, and it is conservative for mutable unions.
- If `(reps & (XCDR1|XCDR2)) == 0`: `idl_warning (…, IDL_WARN_UNSUPPORTED_DATA_REPRESENTATION, …, "the C++ binding cannot encode '%s' …")`. This replaces the error idlcxx used to inherit from `processor.c:432`.

**Python** (`/Users/erik/AI/cdds-py`, needed for REP-13 interop; see §4):
- idlpy (`idlpy/src/types.c:286-299` for structs, `:440` for unions) emits `@annotate.xcdrv2` when the type's own `idl_allowable_data_representations` excludes XCDR1, and `@annotate.cdrv0` when it excludes XCDR2.
- Python already propagates DISALLOWS_XCDR1/2 from nested types (`_builder.py:60-90`) into `supported_versions` (`_builder.py:336-348`), which the Python sertype uses (`clayer/pysertype.c:744`). The per-type mapping is therefore enough to give the effective mask.
- If both XCDR1 and XCDR2 are excluded, `_builder.py:342` raises "Mutually incompatible restrictions on type". That is Python's equivalent of "unusable" for XML-only types.

**Before/after.**

| IDL | before | after (C) |
|---|---|---|
| `@final @data_representation(XCDR2) struct In {long x;}; @final struct Out { In i; };` | Out unrestricted, defaults to XCDR1 | Out has RESTRICT XCDR2 and writes XCDR2; warning under D7 |
| `@data_representation(XML) struct X {…}` | unrestricted (XCDR1 default) | warning; RESTRICT XML; `dds_create_topic` returns UNSUPPORTED with an error log |
| `@appendable @data_representation(XML)` vs the reverse order | unrestricted vs error | the same warning for both orders |
| `mu2.idl` (XCDR1-only final holding a `@mutable` union) | idlc error | OK, RESTRICT XCDR1, XCDR1 round trip works (as `mu_rt`); C++: warning, exception at topic creation |
| `dr1.idl` (`@appendable @data_representation(XCDR1) A`; final `O { A a; }`) | error on A | A OK (XCDR1). O: eff=XCDR1, cdrstream supported=XCDR2 (the same shape as `HAP` in `design/wpv2/se.idl`: 0x4), so a warning under D3(b) |
| `@data_representation(XCDR1) struct Out { In i; }` with In XCDR2-only | accepted, per-type mask | error: empty intersection |

#### 3. Shared infrastructure

- **`XT_MEMBERID_MAX`** in `ddsi__xt_impl.h`. Used by VAL-15, the dynamic API (REP-16, VAL-15) and the dynamic union auto-ID check.
- **`xt_typeid_disc_is_primitive`** in `ddsi_typewrap.c`. Used by AGG-12; WP-R may reuse it when it checks SCC dependency identifiers.
- **`xt_valid_struct_members` / `xt_valid_union_members`.** They replace the `*_member_ids` functions and hold ID range, ID uniqueness, names and `discriminator`. WP-U keeps label rules in `xt_valid_union_case_labels` (`:1270`).
- **`xt_valid_struct_inheritance`.** WP-K can rely on derived extensibility being equal to the root's. It cannot rely on derived structs having no IS_KEY members.
- **Extensibility resolution in `dynamic_type_mark_deps_completing_locked`** (D5). Later "unspecified means inherited" rules, such as derived unions, can use the same place.
- **libidl `idl_effective_data_representations` and `walk_reachable`.** Used by the libidlc descriptor, the libidl validation pass, idlcxx traits, and optionally idlpy.
- **libidlc `descriptor_supported_reprs`.** Cyclone's C-side encodability check, using cdrstream as the authority.
- **New warning ids:** `IDL_WARN_UNSUPPORTED_DATA_REPRESENTATION`; under D4 `IDL_WARN_HASHID_EMPTY`; under D7 `IDL_WARN_NESTED_DATA_REPRESENTATION`. D8 gives idlc an option, `-f derived-keys`, instead of a warning. `IDL_WARN_ILL_FORMED_NAME` exists only if the VAL-16 warnings go out before the update (commit 11a).

No new non-assignability reason codes are needed. `xt_expand_basetype` reuses `DDSI_NONASSIGN_DIFFERENT_EXTENSIBILITY`. All new rejections are validation failures (BAD_PARAMETER plus GVTRACE; a GVWARNING, once per type id, for VAL-16 and the AGG-8 mismatch; derived keys give a GVWARNING at topic creation), and `ddsi_xt_type_init_impl` already logs GVWARNING "invalid type object" (`:2512`).

#### 4. Wire and compatibility analysis

**Emitted bytes, and old binaries on the new library.** An "old binary" is an application generated with an earlier idlc, or one using the dynamic API or XML, that runs against the new libddsc without regenerating code.

| Item | TypeObject / TypeIdentifier | Other wire effect | Old binary, new libddsc |
|---|---|---|---|
| AGG-5 | none | none | an empty-mutable-base descriptor stops aborting |
| AGG-12, VAL-6, VAL-15 | none | none | none (idlc never emits these cases) |
| VAL-7 | idlc: none. Dynamic F\|M-style types get correct flags, so new hashes | none | dynamic types get corrected flags automatically |
| AGG-8 extensibility | idlc: none. A dynamic derived struct without explicit extensibility over a non-final base goes from FINAL to the base's kind, so its hash changes | none | implicit: fixed automatically (new hash). Explicit mismatch: `dds_dynamic_type_register` returns BAD_PARAMETER |
| AGG-8 derived keys (D6, decided) | none | Matching does not change. Commits 18 and 19 change the key and the key hash of two kinds of types. (a) Generated C: a key member whose type is a derived struct with its own key over a keyless base, and mutable types with such a struct whose base is also a key elsewhere in the topic. (b) XML, dynamic and Python types, final or mutable, in which that keyless base is also a key elsewhere, including `D:B{@key B x}` as the topic type. In C++, commit 22 does so for a topic with a key over a keyless base. | Topics of types that contain derived keys can only be created with the setting on. For generated code this concerns every topic whose type contains a derived struct with a member that a `#pragma keylist` in the same IDL names, directly or through a path: the pragma marks the member itself. Types under (a) must be regenerated. For (b), upgrade all nodes together: the TypeIdentifier stays the same, so old and new nodes match and group instances differently |
| VAL-16 | none | none | D1(a): topics of types with a grandparent name clash or a `discriminator` case fail in `dds_create_topic`, with a warning that names the member. Regenerating does not help, because idlc rejects the IDL too: the member must be renamed |
| REP-16 | none; IDL that wrapped fails to compile | none | none (wrapped IDs are in range) |
| REP-15 | IDs of `@hashid("")` members change, so minimal and complete hashes change | XCDR2 EMHEADER / XCDR1 PL member IDs change for mutable types | none (the old TypeObject and ops are embedded) |
| REP-13 | none (the restriction is not in the TypeObject) | DataRepresentation QoS of rebuilt endpoints can narrow (for example to XCDR2 only) | none (old descriptors carry the per-type mask) |
| REP-14 | none | topics of types the C binding cannot encode cannot be created | none: old idlc never set RESTRICT without an XCDR bit. A RESTRICT that cdrstream cannot honour failed with BAD_PARAMETER before and now gives UNSUPPORTED plus a log |

**Older Cyclone peers.**
- **REP-15.** Old and new builds of the same IDL disagree on the member ID but agree on its name, so the name/ID rule `(id equal) != (name hash equal)` (`ddsi_typewrap.c:4679`) rejects the pair for every extensibility.
  - `ignore_member_names` waives that rule but does not help. Final and appendable structs also need equal IDs at the same index (`:4805`). Mutable structs then match if another member has the same ID on both sides, but this member's value is not transferred. For unions, WP-U's ID rule rejects the pair, because neither hash ID is the case's index.
  - Migration: replace `@hashid("")` with `@id(0x098C1DD4)` to keep the old ID. Today a type can only have one such member, since two would collide.
- **REP-13.** A rebuilt writer whose topic type nests an XCDR2-only type offers only XCDR2.
  - Old readers of final types accept XCDR1 and XCDR2 by default, so they still match.
  - Old XCDR1 writers stop matching rebuilt readers through the DataRepresentation policy. That is the intended effect, but it happens with no source and no TypeObject change.
  - Migration: rebuild all applications that use the topic, or relax the nested annotation. D7 makes idlc tell the user.
- **REP-14.** Old binaries that publish XML-annotated types in XCDR keep doing so. Rebuilt applications cannot create the topic. Migration: change the annotation. A new descriptor run against an old libddsc fails with BAD_PARAMETER (`allowed & supported == 0` at `dds_topic.c:636-640`, then `dds_qos.c:937-938`). The descriptor ABI is unchanged and nothing is silently accepted.
- **AGG-8, dynamic F-over-M derived types from old Cyclone.**
  - New Cyclone rejects them as invalid, so there is no match at all.
  - Conversely, the new consistent M-over-M type is valid for old Cyclone but has a different extensibility from the old F-over-M type (`:4612`, DIFFERENT_EXTENSIBILITY), so old Cyclone refuses the pair too. If the new node uses a different final struct instead, old Cyclone may still accept the pair: a one-sided match, as with any changed match decision.
  - Migration: upgrade both sides. Mixed-version systems with such types cannot match, because the old type's serialized form is ambiguous.
- **VAL-16.** Old peers' types with name violations keep matching, because their minimal objects stay valid. The effect is local: a node running the update cannot create a topic of such a type.
  - The only source fix is to rename the member. The renamed type then has a different name hash for the same ID, so it matches peers that still use the old name only where the reader sets `ignore_member_names`.
  - Migration: rename, and set `ignore_member_names` on the readers of the affected topics until every peer runs the renamed type. Both the old and the new side then accept the pair.
  - Limit: if the renamed type is not delimited and sits where strong assignability applies (for example a final struct inside a final or appendable struct), its minimal identifiers are compared. Nodes ≤11.1 compare them exactly, and a new node does the same with such a peer (WP-EQ), so `ignore_member_names` does not help there. Those nodes must switch to the new name together.
- **VAL-7, VAL-15 (dynamic auto-IDs):** old peers' malformed dynamic types are rejected. These are practically unreachable, except "set M then F", which is rare.

**Conforming third-party peers.** None of the newly rejected constructs is well-formed under 1.3 or 1.4 Beta 1:
- multiple F/A/M flags;
- IDs of 2^28 or more;
- string kinds as TypeIdentifier discriminators;
- duplicate names and `discriminator` (checked only in complete objects, so never a reason not to match);
- derived/base extensibility mismatch.

Derived keys, which 1.4 Beta 1 allows, do not stand in the way either: a 1.4 peer that uses them matches, because the setting concerns local topics only (D8). The remaining risk is implementations that deviate (§8).

**Python binding** (`/Users/erik/AI/cdds-py`):
- **REP-13 is a Python interop regression unless idlpy is fixed.** idlpy ignores `@data_representation`, and Python writes final types in XCDR1 by default (`_builder.py:346-349`). Rebuilt C/C++ readers of `Out { In i; }` with In XCDR2-only would stop matching Python writers of the same IDL. Python writers of `In` itself already fail to match C readers today.
  - Fix: the idlpy change in §2, released together with commit 13.
  - Until then, a Python application can add `@annotate.xcdrv2` to the class by hand.
- **REP-15** makes C agree with Python, which already hashes the member name for an empty `hash_id` (`cyclonedds/idl/_main.py:107`).
- **Derived keys:** Python inherits annotations (`_main.py:331-333`), so users can key derived fields. Topic creation refuses such a type unless the setting is on (D6). Python does not know the setting, so it must not refuse the type itself; it raises BAD_PARAMETER, and the log names the setting. Python needs commit 24, and the typebuilder changes of commits 18 and 19, because it builds its key program with ddsi's typebuilder.
- **Python can emit types the new validation rejects only if the user writes them explicitly:** an explicit derived extensibility that differs from the base's, or clashing names. Python's default derived extensibility is inherited.

**Release notes** ("Limitations on backwards compatibility"), one entry each for:
- names that are now refused (VAL-16), with the rename and `ignore_member_names`;
- the new member ID for `@hashid("")` (REP-15), with `@id(0x098C1DD4)` to keep the old one;
- nested `@data_representation` now restricting the topic (REP-13), and types the C binding cannot encode (REP-14);
- dynamic derived structs inheriting the base's extensibility, and the refusal of a mismatch (AGG-8, VAL-7);
- key members in derived structs (AGG-8): creating a topic with such a type requires `Compatibility/AllowDerivedKeys`; it does not match its base type, as a topic type or inside the topic key; idlc accepts `@key` and `#pragma keylist` there only with `-f derived-keys`, so IDL with such a `#pragma keylist` that compiled before needs the option; which types have another key than before, and what to regenerate;
- IDL whose sequential member IDs overflow (REP-16).

#### 5. Decision points

**D1. When to reject types with duplicate or reserved member names (VAL-16). Decided: (a), in the update.**

Of the refused constructs, only the names need a decision (for derived keys, see D6 and D8). The other newly rejected constructs (AGG-8 extensibility mismatch, VAL-7 multiple flags, AGG-12, VAL-15) have no well-defined meaning, so Cyclone rejects them in the update.

The case for waiting is that Cyclone interprets types with bad names correctly: it finds members by ID. Three Cyclone producers emit them today: idlc (grandparent clashes and `discriminator`), the dynamic API and XML (also plain duplicates).

Options:
- (a) Reject in the update: ddsi, idlc and the dynamic API. Optionally ship the same checks as warnings in an 11.x minor release first.
- (b) Warn in the update, reject in a later release.
- (c) A configuration option `AllowIllFormedLegacyTypes` (default false) that accepts such types, and the extensibility mismatches, for good. It needs a cfgelems entry and regenerated docs, coordinated with WP-D.

Consequences:
- (a) An application with such a type must rename the member before it can run on the update, even if its code is not regenerated. Nothing changes for matching with old peers, and the rename can be rolled out with `ignore_member_names` (§4, with a limit for nested final types).
- (b) The rejection becomes a second break after the update, for the same few applications. That is what the single release is meant to avoid.
- (c) Cyclone keeps producing ambiguous types, and the inconsistent choice of rules in AGG-8 stays reachable under the option.

Decided: (a). I still suggest the warnings in an 11.x minor if one is released before the update. The warnings break nothing and give users time to rename. Without such a release, the update rejects without prior warning. I think that is acceptable: such types should be rare, they are ill-formed under both 1.3 and 1.4, and the error names the member.

**D2. Name checks for MINIMAL struct/union objects.**
- (a) Complete objects only (exact names).
- (b) Also reject duplicate name hashes in minimal objects, as already done for enums and bitmasks (`:1426-1430`, `:1497-1502`).

(b) also catches minimal-only malformed types. But it would reject every multi-member struct from a vendor that zero-fills struct member name hashes, and 2^-32 collisions are legal. Recommendation: (a).

**D3. Types that are valid under the spec but that the C binding cannot encode in any allowed representation** (for example XML-only, or XCDR1-only around a non-delimited appendable type as in `dr1.idl` O).
- (a) An error in the C generator.
- (b) A warning, plus RESTRICT, plus UNSUPPORTED at topic creation.

The REP-14 decision was "warn and mark unusable". XCDR1 can encode appendable and mutable types (1.3 Table 60, p.231), so the IDL is valid. With (b), `-Werror` gives an error.

Recommendation: (b). Either way, the existing wrong errors (`mu2.idl`, mutable unions under XCDR1) disappear for C, because the check now uses cdrstream.

**D4. Migration warning for `@hashid("")`.**
- (a) Fix silently.
- (b) Add the warning `-Wno-hashid-empty`, on by default for one or two releases: "member id of '%s' now derives from its name; earlier Cyclone versions used 0x098c1dd4".

Recommendation: (b). The ID change silently breaks matching with old binaries.

**D5. Dynamic derived struct extensibility when the application does not set it.**
- (a) Inherit the base's, resolved at completion in the mark pass.
- (b) Keep FINAL and fail registration unless the application sets it.

Recommendation: (a). The spec says unspecified means the base's kind, dyntypelib does the same (`dyntypelib.c:419`), and resolving at completion does not depend on call order.

**D6. Derived key members (AGG-8). Decided: (c), support them behind a setting.** First decided as (b), reject them. You changed that on 2026-12-11: however silly, the 1.4 rule is probably here to stay. The case against the rule has not changed, which is why it is not simply switched on:

- Inheritance exists so that a reader of the base type can read objects of the derived type (1.3 7.2.1.2, and the same clause in 1.4). If D adds a key member, two instances of D that differ only in that member are one instance to a reader of B. 1.3 7.2.2.4.5 (p.63) prevents this by forbidding key fields in derived types.
- 1.4 Beta 1 7.2.3.2.5 (p.90) allows them and avoids the merging by making D non-assignable to and from B. The instances are then safe (checked, see below), but `D : B` no longer has the property inheritance is for: only the textual reuse of B's members is left. The clause gives no reason for the change.
- The change comes from OMG issue DDSXTY14-77, which calls the 1.3 rule overly restrictive. The 1.3 rule came from DDSXTY13-23, which makes the argument above. I know both only from search results: the issue tracker could not be reached.
- An application that wants the reuse without the substitution can make B a member of D.

**Can instances collapse?** No, not through matching on types. With its own keys, D never matches B, in either direction, as a topic type or anywhere inside the topic key.
- Exhaustive search over 738 types with int32 members: up to three levels, every combination of keys, three extensibilities, on edc118d97 and on the WP-K prototype with and without the matcher half of WP-K 4. 77 of 86 runs completed, 41 million pair checks in all; the other 9 stopped at topic creation, because XCDR1 does not allow nested appendable types. No pair that matched merged or split instances. D always matches its flattened equivalent as a topic type, except under DISALLOW_TYPE_COERCION.
- 3402 more pairs with other key types (string, enum, struct, union, sequence, array, external, int64) in nine positions, XCDR2, matching only, on the combined prototype. 1944 of them pair the base with a struct derived from it, and none of those matches.
- The exception is matching without type information, where only the type names are compared. If a writer of D and a reader of a keyed B use the same type name, they match and instances merge. Flat types do the same today, and the setting cannot prevent it. `force_type_validation` does.

Effects of the setting:
- Off: `dds_create_topic` fails for a type that contains such a struct, with a message that names the setting. This covers idlc, C++, Python, XML and dynamic types with one check.
- On: such topics can be created, as in 1.4 Beta 1, with the fixes of §2.
- Matching does not depend on it.
- `#pragma keylist` gets no special treatment. idlc turns it into key flags, so a key declared in the derived struct itself (`wpv-review/pk.idl`) behaves like `@key`. Listing the base's keys for a derived type (`wpv-review/pk2.idl`) is valid with and without the setting.
- The only such type I found in the three source trees is in the C++ binding: `RegressionModels_pragma.idl` has `#pragma keylist Derived Member_Derived` on `Derived : Base`. It is a regression model for a 2022 bug report (issue 263), so at least one user probably had such a type. The test only compiles the type. It needs `-f derived-keys` once idlc refuses such members without it (D8 point 4); its `isKeyless()` is wrong today (commit 22).

Rejected: (a) accept them unconditionally; (b) reject them unconditionally.

**D7. Transition aid for REP-13.**
- (a) None.
- (b) A warning `IDL_WARN_NESTED_DATA_REPRESENTATION` (`-Wno-nested-data-representation`, on by default for one or two releases) when a type's effective mask is narrower than its own mask: "data representations of '%s' narrowed to %s by '%s'; endpoints built with earlier idlc versions may no longer match".
- (c) Also an idlc flag that restores per-type masks.

(c) keeps a spec deviation alive on request.

Recommendation: (b).

**D8. How the setting for derived keys works.** Decided (2026-12-11): off by default, for local topics only. idlc: point 4, changed by the user on 2026-12-15. Point 5 follows from K-D3.

1. **Form and default.** A boolean `Compatibility/AllowDerivedKeys`, default false, next to `AllowRecursiveTypes`. Off is what 1.3, the current formal version, requires. It can become true later, when 1.4 is final, without taking anything away; the reverse would be a second break. The cost: whoever has such a type today, through `#pragma keylist`, XML, Python or the dynamic API, must set it after the update.
2. **Scope: topics that the application creates, not remote types.** The check is made when a topic is created, for the topic type and everything in it. The matcher and the validation of remote types do not look at the setting.
   - Earlier I had the check in validation, which local and remote types share. That goes wrong. A remote type that contains such a struct anywhere is then invalid as a whole, also for an application that has nothing to do with derived keys. Run: a reader of `O{w}` and a writer of `O{w; D n}` match today. With the setting off at the reader, only the writer saw a match. The reader got no status, and a reliable keep-all writer blocked after a few hundred to a few thousand samples.
   - With the check at topic creation, the same pairs, a flattened equivalent, and nested D against nested B match on both sides, and the samples arrive, also if only the node with the derived type has the setting on. D against B as topic types is refused on both sides, with policy 24.
   - It also means that an XML library that contains such a type can be loaded, that a dynamic type can be built and registered, and that a 1.4 peer is not refused. Only creating the topic fails.
3. **No need to agree.** Since matching does not depend on the setting, nodes may have different values. Only a node that creates a topic with such a type must have it on.
4. **idlc: an option of its own.** Changed by the user on 2026-12-15: idlc must not depend on the Cyclone configuration file. idlc refuses a key member declared in a derived struct, through `@key` or `#pragma keylist` alike, once per declarator, unless it is given `-f derived-keys`; the error names that option and not the runtime setting. With the option it accepts such members without a diagnostic. The option applies to every backend (C, C++ and idlpy). It says nothing about the runtime: a topic of such a type still needs `Compatibility/AllowDerivedKeys` on the node that creates it, which the release notes and the documentation of both say. `#pragma keylist D b`, which compiles today, needs the option after the update. (Before this change: a warning naming the setting, `-Wno-derived-keys`, on the grounds that two switches would have to agree.)
5. **Nested uses outside the topic key.** There D and B follow the ordinary rules (K-D3): an appendable or mutable D and B are assignable both ways, and b is dropped or gets its default. The letter of 1.4 Beta 1 says "not assignable", without an exception. But b does not act as a key there, no instance is at risk, and a flattened D would be accepted. A rule that looks at the chain would make D differ from its flattened form. Two limits: a C++ reader loses every sample without b until its completeness check is changed (C22), and a writer whose TypeObject sets must_understand on its keys, as 1.4 asks, does not match a reader of B.

Not covered: builds without the type library and code generated with `idlc -t`. There the type never reaches validation, and only idlc's option applies.

#### 6. Tests

All ddsc tests run with `LSAN_OPTIONS=detect_leaks=1 CYCLONEDDS_URI="<General><Transport>fakeudp</Transport></General>"`.

**AGG-5**
- `src/core/ddsc/tests/cdrstream.c`, `CU_Test (ddsc_cdrstream, mutable_empty_base_last)`: the §2 ops (B0 last, and a two-level empty chain). `dds_cdrstream_desc_init_with_nops` returns OK, and an XCDR2 write/normalize/read of x=42 round-trips.
- `CU_Test (ddsc_cdrstream, desc_rejects_malformed_metadata)`, each case BAD_PARAMETER with no leak:
  - `{ADR 4BY,0; RTS; ADR 4BY,0}` with nops 4;
  - MID without a terminating RTS within nops;
  - EVM without EVS;
  - EVM whose set id has no EVS;
  - unsorted EVS values.
- `src/tools/xmltype/tests/inheritance`: `<struct name="EmptyBase" extensibility="mutable"/>` and `<struct name="OnEmpty" baseType="EmptyBase" extensibility="mutable"><member name="x" type="int32"/></struct>`, with `xmltype_case(inheritance_empty_mutable_base -e onempty.xml types.xml Inheritance::OnEmpty/Inheritance::OnEmpty onempty.xml)`.

**AGG-8 and D6**
- `src/core/ddsc/tests/typewrap.c`, `CU_Test (ddsc_typewrap, validate_derived_extensibility)`, with xt structs built as in `recursive_type_validation` (`:187`):
  - `@final` base and `@mutable` derived: BAD_PARAMETER;
  - equal extensibility: OK;
  - a three-level chain with a mismatch at the top: BAD_PARAMETER.
- `CU_Theory (ddsc_typewrap, deferred_derived_extensibility)`: the base is installed after the derived type, as in `deferred_inherited_member_ids` (`:1172`). The derived type is PARTIAL first and INVALID on resolution.
- `CU_Test (ddsc_typewrap, expand_base_extensibility_mismatch)`: call assignability directly on an unvalidated F-over-M pair. The result is non-assignable with reason DIFFERENT_EXTENSIBILITY, with no assert.
- D6: `CU_Test (ddsc_topic, derived_keys_setting)`, with the setting off and on.
  - Off: creating a topic fails with BAD_PARAMETER for `D:B{@key b; c}` over a keyed and over a keyless B, also when the key is declared at the top or in the middle of a three-level chain, and when D is only used as a member, an element or a case. Registering the dynamic type succeeds.
  - On: all of these succeed.
  - In both modes a topic of `D:B{b; c}` over `B{@key a}` succeeds, and so does one of a type that uses a D without explicit keys as a key member.
- `CU_Test (ddsc_typewrap, validate_optional_in_keyless_base)`: `O{@key D o}` with `B{@optional a}` and `D:B{@key b}` is valid. With a keyless chain and an optional member anywhere in it, it stays invalid.
- D6: `CU_Test (ddsc_typewrap, derived_keys_assignability)`: the pairs of the WP-K/WP-V cross-package test in section 3, §6. Those with a setting off on one side need two domains.
- `dynamic_type.c`:
  - `CU_Test (ddsc_dynamic_type, derived_inherits_extensibility)`: create D over B, *then* set B to MUTABLE, then register. D's minimal flags are `IS_MUTABLE`. Explicitly setting D to FINAL gives BAD_PARAMETER at register.
- ddsc: creating a topic from `pk.idl` (`#pragma keylist D b`) fails with BAD_PARAMETER with the setting off. With it on, instances that differ only in b are distinct. From `pk2.idl` (`#pragma keylist D a`) it succeeds in both cases.
- Derived keys in idlc, cdrstream and the typebuilder (commits 18, 19), each final, appendable and mutable, and compared with the flattened struct. With `B {long a; octet b}` and `D:B {@key octet k; long d}`:
  - `O {octet p; @key D o; long long q}`, and the same with `@key sequence<D> o`;
  - `O {octet p; @key B x; @key D o}`, and the same with o before x;
  - `D:B {@key B x; long d}` as the topic type;
  - with `E:B {short e}`: `O {octet p; @key E y; @key D o}`;
  - a lower id in the derived struct: `B {@key @id(10) long a; @id(11) octet b}`, `D:B {@key @id(5) octet k; @id(6) long d}`.

  Commits 18 and 19 test these with XML and dynamic types (typebuilder, cdrstream, xmltype) and the first one also with `#pragma keylist` in `libidlc/tests/descriptor.c`. The versions with `@key` in IDL (`descriptor.c`, `CdrStreamKeySize.idl`, `TypeBuilderTypes.idl`) come with commit 21, because idlc refuses them before that.
- libidl: without `-f derived-keys`, `@key` in a derived struct and `#pragma keylist D b` are errors that name the option, once per declarator; `#pragma keylist D a b` is an error for b only; `#pragma keylist D a` compiles. With the option all of them compile without a diagnostic. `inheritance.c:96-97` keeps its error without the option and gains the case with it.
- xmltype `inheritance/`: derived keys with instance identity (`-I`) and D against B in both directions, with the setting on.
- C++: key hash and `isKeyless()` of a derived struct with a key over a keyless base, at two and three levels, and `isKeyless()` of `regression_models::Derived`. A C writer of nested B with a C++ reader of nested D, outside the topic key: they match, and the sample arrives with b at its default. This one needs the completeness change of C22.
- Python: a class rebuilt from the type object has the same keys as the original, with keys at two levels; a type that uses the keyless base both as a key member and as the base of a keyed struct.

**AGG-12**
- `typewrap.c`, `CU_Theory ((uint8_t disc), ddsc_typewrap, non_primitive_typekind_identifier)` with disc in {0x0E, 0x12, TK_STRING8, TK_STRING16}: a complete struct whose member TI has that `_d` gives BAD_PARAMETER from `ddsi_type_ref_id` / `ddsi_type_add_typeobj`.
- Control: `TI_STRING8_SMALL` with bound 0 is OK.

**VAL-6**
- Extend `recursive_type_validation`: `Node{ map<int32,Node> }` is OK, and the struct/union by-value cycle gives BAD_PARAMETER.
- Extend `recursive_type_validation_disabled`: the map cycle gives BAD_PARAMETER.

**VAL-7**
- `CU_Theory ((uint8_t kind, uint16_t flags, bool ok), ddsc_typewrap, extensibility_flags)`:
  - struct and union: {F, A, M, F|N, M|H} are OK; {0, F|A, F|M, A|M, F|A|M} are bad;
  - enum and bitmask: {F, A} are OK; {F|A, M} are bad; {0} is bad, but OK under `AllowInvalidExtensibility`.
- Regression: an F|A writer struct against a local `@final` one gives BAD_PARAMETER from `ddsi_type_add_typeobj`, with no assert.
- `dynamic_type.c` `extensibility_valid`: set M then F, register, and check `struct_flags == IS_FINAL`. MUTABLE on an enum gives BAD_PARAMETER.

**VAL-15**
- `CU_Test (ddsc_typewrap, member_id_range)`:
  - struct IDs 0x0FFFBFFF, 0x0FFFC000 and 0x0FFFFFFF are OK; 0x10000000 and 0xFFFFFFFF give BAD_PARAMETER;
  - the same for union cases;
  - an out-of-range ID in a base is reported through the derived type.
- `dynamic_type.c` `union_member_prop_invalid`: an auto ID after a case with ID 0x0FFFFFFF gives BAD_PARAMETER.

**VAL-16** (under D1(a))
- `CU_Test (ddsc_typewrap, member_names)`, complete kinds:
  - duplicate struct names;
  - a derived name equal to a grandparent's;
  - a union case `discriminator`.

  Each gives BAD_PARAMETER and one GVWARNING that names the member (log-capture sink). `Discriminator` is OK, and so is a key without M.
- Old peers keep matching: register only the minimal object of a type with a grandparent name clash, as a remote endpoint would supply it, and check that it resolves. Against the same type with the member renamed it is assignable with `ignore_member_names` and non-assignable without.
- A minimal struct with duplicate name hashes is OK (D2 a).
- `libidl/tests/inheritance.c` `members`: `struct a {char x;}; struct b : a {char y;}; struct c : b {char x;};` gives SEMANTIC_ERROR.
- `libidl/tests/union.c`, `CU_Test(idl_union, reserved_discriminator_name)`: SEMANTIC_ERROR for `union u switch(long){case 1: long discriminator;};`.
- `dynamic_type.c`: a duplicate struct member name (also one from the base) and a union member `discriminator`, each BAD_PARAMETER.
- If commit 11a ships first, its version of these tests expects OK plus one warning; commit 11b flips them.

**REP-16**
- `libidl/tests/annotation.c` `id`:
  - `struct W { @id(0x0FFFFFFF) long a; long b; };` gives SEMANTIC_ERROR;
  - the union equivalent gives SEMANTIC_ERROR;
  - `struct B { @id(0x0FFFFFFF) long a; }; struct D : B { long b; };` gives SEMANTIC_ERROR;
  - `@id(0x0FFFFFFE) a; b` is OK with b = 0x0FFFFFFF.
- `dynamic_type.c` `struct_member_id`: a member with ID 0x0FFFFFFF followed by `DDS_DYNAMIC_MEMBER_ID_SEQUENTIAL` gives BAD_PARAMETER.

**REP-15**
- `libidl/tests/annotation.c` `hashid`:
  - `struct s { @hashid("") char c; };` gives 0x00088a4a;
  - `@hashid("") @hashid char c` is OK, also 0x00088a4a;
  - a union branch with `@hashid("")`;
  - `@autoid(HASH) struct s { @hashid("") long color; };` gives 0x0FA5DD70.
- `dynamic_type.c`, `CU_Test (ddsc_dynamic_type, hashid_empty_and_self)`: on an `@autoid(HASH)` struct, `set_hashid(m, "")`, `set_hashid(m, NULL)` and `set_hashid(m, "color")` all succeed and give the hash of `color`.
- xmltype: a struct with `autoid="hash" extensibility="mutable"` and member `color` with `hashid=""`. Without `autoid="hash"`, dyntypelib's set_hashid returns PRECONDITION_NOT_MET (`ddsi_dynamic_type.c:1240-1241`). A writer delivers to a reader type with `id="267181424"` (0x0FA5DD70). This also covers the self-collision fix.

**REP-13/14**

The case set below goes into a shared IDL file, `src/core/ddsc/tests/data_representation_cases.idl`. Expected values go into a shared header used by the libidlc test and the ddsc test, so that the idlc diagnosis and the runtime capability are checked against the same table:
- `HoldMU` under XCDR1 (supported 0x5, no warning);
- `HAP` under XCDR1 (supported 0x4, warning);
- XML-only final (warning);
- `dr1.idl` A (no warning) and O (warning);
- a try-construct enum-discriminated union in a sequence and in an array (as in `design/wpv2/se.idl`).

Tests:
- `libidl/tests/annotation.c`, `CU_Test(idl_annotation, effective_data_representation)`, checking `idl_effective_data_representations`:
  - XCDR2 final nested in an unannotated final gives XCDR2;
  - a module-level XCDR2 on the nested type's module propagates;
  - alias chains;
  - a union case and a discriminator enum's module;
  - a sequence element and a map element;
  - a forward-declared struct defined later;
  - XCDR1 outer with XCDR2 inner gives SEMANTIC_ERROR;
  - a recursive pair with different masks gives the same AND for both;
  - `@appendable @data_representation(XML)` and the reverse order behave identically (no libidl diagnostic).
- `libidlc/tests/descriptor.c`:
  - `CU_Test(idlc_descriptor, restrict_effective_mask)`: RESTRICT and `data_representations` for the cases above, including XML only.
  - `CU_Test(idlc_descriptor, unencodable_warning)`: the warning set equals the shared table. `-Werror` gives an error. Under D7, the nested-narrowing warning fires for `Out { In i; }`.
- `xtests` (`src/tools/idlc/xtests/main.c:90` already computes `dds_stream_supported_data_representations` on generated ops): add the case IDL, and assert that the runtime mask equals the one `descriptor_supported_reprs` computed. That validates the flat-ops approach with OFFSET/MEMBER_SIZE set to 0.
- `src/core/ddsc/tests/data_representation.c`:
  - `CU_Test (ddsc_data_representation, unusable_type)`: a descriptor copied from an idlc type with `restrict_data_representation = 1u<<XML`. `dds_create_topic` returns UNSUPPORTED with default QoS, XCDR1 QoS and XCDR2 QoS.
  - Extend `qos_annotation` with the nested XCDR2 case: the topic QoS is XCDR2 only, and an XCDR1 writer QoS gives BAD_PARAMETER.
  - `CU_Test (ddsc_data_representation, mutable_union_xcdr1)`: HoldMU with RESTRICT XCDR1 creates the topic and round-trips, as `mu_rt`.
- Update `libidl/tests/annotation.c` `data_representation` (`:1636-1641`): the mutable-union and XCDR1-only cases no longer fail in libidl.
- C++ (`/Users/erik/AI/cxx`): a topic of an XML-only type throws `dds::core::UnsupportedError`, with no crash under ASan. idlcxx warns for `mu2.idl`.
- cdds-py: idlpy output for `In`/`Out` carries `@annotate.xcdrv2` on In. A Python Out writer matches a rebuilt C Out reader and delivers.

Run the full suite and `cmake --build build --target check_generated_sources` (descriptor output changes when RESTRICT appears).

#### 7. Commit plan

The tag after each title says what the commit changes: **ids** (emitted TypeIds), **matching** (match decisions), **refusal** (IDL or local types that worked before are refused, but remote matching does not change) or **nothing visible**. Commits tagged "nothing visible" may land on master at any time. All others land in the update. Commits 18 to 24 (derived keys) say in words what they change; of these, 23 and 24 can also land at any time.

1. **Count the end of an empty mutable base list** [nothing visible, apart from the abort it removes] (`dds_cdrstream.c:1365`; cdrstream and xmltype tests). No dependencies. Land before WP-C touches `dds_stream_get_ops_info*`.
2. **Return an error for malformed descriptor metadata** [nothing visible]. Bounded parsers, including the EVM set-id lookup; `prepare_desc_metadata` returns BAD_PARAMETER.
3. **Clear all extensibility flags when setting extensibility** [ids: dynamic types that were set MUTABLE and then FINAL, or similar] (`ddsi_dynamic_type.c:707`, the enum MUTABLE check, dynamic test). Must precede commit 4.
4. **Require exactly one extensibility flag** [matching] (VAL-7). WP-EQ: N and H stay valid on received objects. No other package edits `xt_valid_type_flags`; WP-E edits `xt_valid_enum_values` and `xt_valid_bitmask_positions` nearby.
5. **Reject string type kinds as TypeIdentifier discriminators** [matching] (AGG-12).
6. **Reject member IDs outside 28 bits** [matching] (VAL-15, `XT_MEMBERID_MAX`, dynamic union auto-ID).
7. **Report overflowing sequential member IDs** [refusal] (REP-16, idlc and the dynamic API).
8. **Count maps as indirection in recursive types** [matching, only against a local map type from a custom sertype] (VAL-6). Coordinate with WP-R (RES-12 depth, SCC edges).
9. **Inherit base extensibility in dynamic derived structs** [ids: dynamic derived structs without an explicit extensibility over a non-final base] (D5, resolved in the mark pass). The producer fix for AGG-8. It must precede 10b.
10. AGG-8, receive side. (The setting for derived keys is a series of its own, 18 to 24.) 9, 10a and 10b land together in the update:
    - 10a. **Report a base with different extensibility as non-assignable** [matching] (`xt_expand_basetype` returns DIFFERENT_EXTENSIBILITY; test `expand_base_extensibility_mismatch`). No dependencies. Identical types still match through the equivalence shortcut (`xt_is_equivalent_minimal`, `:3761`, `:3807`), so only non-identical pairs involving an inconsistent type change, from an inconsistent choice of rules to non-assignable.
    - 10b. **Reject derived structs whose extensibility differs from the base** [matching, refusal] (`xt_valid_struct_inheritance` and its tests). Depends on 9 and 10a: without 9, Cyclone would refuse its own dynamic derived structs that leave the extensibility implicit. Once 10b is in, 10a only matters for types whose deferred validation has not run yet.
11. VAL-16, per D1(a). Rebase over WP-U's union validation.
    - 11a. **Warn about duplicate and reserved member names** [nothing visible except warnings]. Optional: only useful if it ships in an 11.x minor before the update. Otherwise fold it into 11b.
    - 11b. **Reject duplicate and reserved member names** [refusal] (ddsi, idlc ancestor walk and union check, dynamic API). If 11a shipped, it turns the warnings into errors.
12. **Hash the member name for an empty @hashid** [ids, and member IDs in the data] (REP-15: idlc, dynamic API, header docs, D4 warning).
13. **Restrict topic types by the data representations of nested types** [matching, through the DataRepresentation QoS] (REP-13: libidl `idl_effective_data_representations` and the spec-level error, which moves here so the descriptor never sees an empty mask; descriptor RESTRICT; XML bit and `0u` in `print_descriptor`; D7 warning). Coordinate `libidlc__descriptor.c` with WP-C, whose try_construct commits edit other parts of it. Release together with commit 17.
14. **Check C encodability with the serializer's own analysis** [refusal] (REP-14: `descriptor_supported_reprs`, the warning, removal of `processor.c:418-438` and `annotation.c:323-330`/`:843-847`, UNSUPPORTED in ddsc, `DDS_EXPORT` on `dds_stream_supported_data_representations`, D3 test updates). Depends on 13 and on 15 being in the cxx repo, because it removes the libidl error that protected C++.
15. In cxx, **Throw instead of crashing when a type has no usable encoding** [nothing visible, apart from the crash it removes] (null guards only). No dependencies; land first.
16. In cxx, **Use effective data representations and warn about unencodable types** [matching, as 13] (`traits.c`). Depends on 13.
17. In cdds-py, **Map @data_representation to the xcdrv2 and cdrv0 annotations** [matching, as 13] (idlpy `types.c`). Uses only the existing `idl_allowable_data_representations`.
18. **Leave a keyless base out of the key of a keyed derived struct** [key lists of such types] (idlc `idl_is_topic_key`, `emit_inherit_spec`, `get_ctype_keys` and the comment at `libidlc__descriptor.c:2873`; `get_keys_aggrtype`; the `in_key` argument at `ddsi_typewrap.c:1845`; tests). Changes the key of the types named in §4.
19. **Mark a base outside the key in mutable descriptors** [descriptor ops] (`DDS_PLM_FLAG_BASE_NOT_KEY` in `dds_opcodes.h`, set by idlc and the typebuilder, honoured in cdrstream, printed by `dyntypelib/disassemble.c`). Depends on 18. Also changes the key of types named in §4.
20. **Require a setting to create topics with derived keys** [refusal] (`Compatibility/AllowDerivedKeys` with the regenerated configuration files, `ddsi_type_check_local_use`, its call in `dds_create_topic_impl`, the README and CMake comments in `src/tools/xmltype/tests` that say a derived struct has its base's key, and the tests). Until this commit such topics are accepted, as today. Depends on 18 and 19; its D-against-B tests depend on WP-K 1, 2 and 4.
21. **Accept key members in derived structs with -f derived-keys** [refusal lifted with the option; key members of a derived struct named by `#pragma keylist` are refused without it] (`tree.c:1727-1731` checks the option; the same check after `idl_set_keylist_key_flags` in `processor.c`, so that it covers `#pragma keylist`; the option in idlc, its help and documentation). After 20, so that the runtime setting that the documentation names exists.
22. In cxx, **Check the whole base chain in isKeyless** [entity kind and key hash of such types] (`traits.c:75-87`). Needed for 20; fixes a type that `#pragma keylist` can produce today.
23. In cxx, **Find inherited members in #pragma keylist** [nothing visible, apart from the crash it removes] (`resolve_member`, `streamers.c:1084-1103`). `#pragma keylist D a` with a in the base aborts the generator today. Independent of the setting; any time.
24. In cdds-py, **Merge key annotations of base and derived classes** [keys of rebuilt classes] (`make_idl_struct`, `annotate.keylist`, `_machine_struct`). Needed for 20. The first part also fixes classes without derived keys: a rebuilt class loses the base's keys if a derived field has any annotation. Any time.

Commit messages follow AGENTS.md: an imperative subject and a body wrapped at 72 columns.

#### 8. Risks and open points

- **Derived keys, not checked:** a real older Cyclone or another vendor (all runs with different settings used two domains in one process); the Python test suite; whether the Python deserializer accepts an absent nested key member; the combination with WP-EQ's erased identifiers and with the runtime half of WP-K 4. The reason for the 1.4 change is known from search results only.
- **Third-party deviations.** Implementations that encode derived extensibility as FINAL on a non-final base would now be refused. I could not verify any vendor's behaviour. The trace names the rule. There is no option to accept such types (D1(c) is rejected).
- **Flat-ops encodability check.** It relies on `dds_stream_get_ops_info` ignoring offsets and sizes. That holds for the current code (narrowing at `dds_cdrstream.c:1262-1271`, `:1476-1479` is structural). The xtests cross-check guards future changes.
- **C++ keeps its own conservative rule** (sticky `idl_requires_xcdr2`, mutable unions as XCDR2-only). C++ may therefore warn about, and refuse, types that C can serve (`mu2.idl`). Aligning C++ needs knowledge of the C++ streamer's XCDR1 support for mutable unions; that belongs to the cxx project.
- **REP-13 changes matching without a TypeObject change.** Systems that mix rebuilt and old binaries of a nested-annotated type can lose XCDR1 matches. D7 warns at build time, and the idlpy commit closes the Python gap.
- **Pre-existing side issues, not in WP-V:**
  - idlc refuses `@data_representation` on enums, bitmasks and typedefs (`annotation.c:852-855`);
  - `#pragma keylist D a` with `a` a base member puts FLAG_KEY on the base's ops within D's descriptor (`wpv-review/pk2.idl`); needs its own check;
  - idlc emits an empty C struct body for empty structs;
  - the dynamic API refuses hashid under SEQUENTIAL;
  - `processor.c:505-508` assigns `ret = (call != OK)` (operator precedence).
- **Python binding** (to report to cdds-py):
  - `md5(f_annot.get("hash_id", "") or name.encode())` (`_main.py:107`) passes a `str` for a non-empty `hash_id`, which raises TypeError;
  - sequential IDs are not range-checked;
  - `xt_to_class` accepts `TK_STRING8` as `str` (`_xt_builder.py:1469`), the same permissiveness as AGG-12.
- **VAL-6** makes map-recursive remote types resolve, but dynamic topic creation still fails with UNSUPPORTED from the typebuilder. Document it.
- **Name checks use exact, case-sensitive comparison**, so `Discriminator` stays legal. Within a scope, idlc already enforces IDL's case-insensitive collisions.

Probe files:
- `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/design/wpv/`: `probe_agg5.c`, `probe_agg5b.c`, `cdr_fixed.c`, `cdr_fixed2.c`, `build_cdr.sh`, `dyn_ext.c`, `u.idl`, `g.idl`, `g2.idl`, `dr1.idl`, `dr2.idl`.
- `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/design/wpv-review/`: `pk.idl`, `pk2.idl`, `pk3.idl`, `pk_main.c`, `mu.idl`, `mu2.idl`, `mu_main.c`, `mu_rt.c`, `ext.idl`, `fw*.idl`.
- `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/design/wpv2/`: `se.idl` and `se_main.c`, giving supported masks SE 0x5, AE 0x5, HAP 0x4, MP 0x5.

##### Review notes

1. **Derived keys (blocker): accepted, later reversed.** (superseded twice: first derived keys were rejected; now D6(c) supports them behind a setting.)
   - Re-probed: `pk.idl` compiles, and `pk_main` shows member flags 0x21 on D.
   - 1.4 Beta 1:3970-3972 allows derived keys and makes them non-assignable to and from the base. Cyclone's `KEY_DIFFERS` (`ddsi_typewrap.c:4656-4659`) already implements that.
   - The rejection becomes option D6(b), and acceptance is recommended as D6(a). This reverses your AGG-8 "Fix" for derived keys, so D6 is your decision. The extensibility rejection stays. (superseded: see D6(c).)
2. **Old binaries on the new library: accepted.** §4 now has that column. D1 phases in the name rules and states the rename plus `ignore_member_names` migration. Derived keys no longer cause such a break. (superseded: the names are rejected in the update, with optional warnings beforehand; topics with derived keys need a setting.)
3. **libidl/cdrstream disagreement: accepted, with a different remedy.**
   - Confirmed: `mu_main` gives 0x5 for MU and HoldMU, `mu_rt` round-trips over XCDR1, and idlc rejects `mu2.idl`.
   - The libidl union rule is not corrected, because idlcxx depends on it as the C++ capability.
   - Instead the C generator asks cdrstream on the generated ops, and libidl keeps only the spec-level check. `idl_requires_xcdr2_as_topic` and its mirroring walker are dropped.
4. **REP-13 and Python: accepted.**
   - The idlpy mapping commit (17) is added.
   - The interop effect is in §4.
   - The narrowing warning is D7.
   - A flag to restore the old behaviour is offered as D7(c) but not recommended.
5. **`print_descriptor` with an empty mask: accepted.** The spec-level error moves into commit 13, and the printer emits `0u` as a guard.
6. **Assert in `xt_expand_basetype`: accepted.** It now reports DIFFERENT_EXTENSIBILITY as non-assignable, like the existing missing-base case. After the completeness review this is commit 10a, and the validation rule is 10b, both separate from the dynamic API fix (9) so they can land in R1 (§7). (superseded: 9, 10a and 10b all land in the update.)
7. **Call-order dependence in the dynamic API: accepted.** Resolution now happens in the mark pass. §4 states that old F-over-M types become invalid and that the new types do not match old ones either way.
8. **REP-15 XML test: accepted.** It uses `autoid="hash"` (`dyntypelib.c:440-448`).
9. **EVM with an unknown set id: accepted.** Confirmed at `dds_cdrstream.c:9771-9773`; it now returns NULL, leading to BAD_PARAMETER, and has a test.
10. **Pass ordering: accepted.** `set_type_extensibility` only warns (`processor.c:477-488`). The pass runs after `validate_forwards`, and the walker skips a NULL type_spec.
11. **Warning wording: accepted.** The binding-level warning is emitted only by the C and C++ generators and names the binding, so idlpy users never see it.
12. **Cross-package notes.** WP-K cannot assume that derived structs declare no keys (D6(c)). WP-C: AGG-5 lands first. WP-U: separate functions. WP-E and WP-EQ: as in commit 4. WP-R: map edges. WP-D: only under D1(c). The cxx null guards land before commit 14.

### WP-D: Discovery parameters and options (TCE-13, RES-11)

#### 1. Overview

This package fixes two small discovery-layer defects. Neither changes TypeObjects, TypeIdentifiers or hashes.

- **TCE-13.** Cyclone uses PID 0x0072 for its private "reader favours SSM" flag. XTypes 1.3 (7.6.3.2.2, Annex D) and 1.4 Beta 1 (7.6.3.2.3) assign that PID to the optional TypeObjectV1 member.
  - Cyclone reads 0x72 from every vendor, and it sends it.
  - The fix moves the flag to a new Eclipse vendor PID, 0x801e, without the 0x4000 must-understand bit.
  - Cyclone stops sending 0x72.
  - On receive, 0x72 from other vendors is ignored without parsing. 0x72 from Eclipse peers is remapped to 0x801e.
  - From now on, Cyclone must never send 0x72 for any purpose, including TypeObjectV1. The permanent Eclipse remap would misread it (see §3 and D2).
  - All of this lands in one commit, in the update (D3).
  - The cost: Cyclone writers ≤11.1 do not know 0x801e, so they treat a reader built from the update as one that does not favour SSM. Delivery continues. SSM is lost only where the SSM address comes from a network partition (§4). In the other direction nothing changes: a writer built from the update keeps using SSM for ≤11.1 readers.
- **RES-11.** `Compatibility/IgnoreTypeInformation` accepts vendor id 1.1 (RTI), but the receive path tests `1 < id[1] <= 32`, so 1.1 never takes effect.
  - The option is also declared `BOOL`, so the generated XSD/RNC say `xs:boolean` and the docs say "Boolean". A value like `1.1,1.16` therefore fails XSD validation, while `true` passes the XSD and is rejected at runtime.
  - Fix: one shared vendor-mask mapping with `1 <= N <= 32`, used by the receive path, the config parser and the config printer. Declare the option `STRING`, correct the text to "1<=N<=32", and regenerate the docs, XSD, RNC and defconfig.

Both items were prototyped on a clean export of edc118d97 in the scratch area, not in the repository:
- The TCE-13 prototype is the design as described here: it stops sending 0x72 and has the receive remap.
- Diff: `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/design/wpd/wpd-prototype.diff`
- Builds: `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/design/wpd/build` (SSM on) and `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/design/wpd/build-nossm` (SSM off)
- All 74 `ddsi_*` CTest cases pass in both builds with LSAN and fakeudp.
- Probes: `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/design/wpd/probe/pd.c` (edc118d97 behaviour) and `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/design/wpd/probe/pd2.c` (prototype behaviour).
- The prototype does not yet include the `pf_vendorid_list` change (§2 RES-11, change 3). That change is mechanical.

#### 2. Per item

##### TCE-13: PID 0x0072 used for "reader favours SSM"

**Root cause**

- `src/core/ddsi/src/ddsi__protocol.h:300-304`: under `DDSRT_HAVE_SSM`, it has `#define DDSI_PID_READER_FAVOURS_SSM 0x72u`, with no vendor bit.
- `src/core/ddsi/src/ddsi_plist.c:2044-2046`: `PPV (READER_FAVOURS_SSM, reader_favours_ssm, Xu)` is in `piddesc_omg`.
  - `init_one_parameter` (`ddsi_plist.c:2925`) uses that table for every non-vendor PID, whatever the vendor (`:2949-2950`).
  - So any vendor's 0x72 is decoded as a uint32. Extra bytes are accepted. `dvx_reader_favours_ssm` (`:1974-1983`) maps values other than 0/1 to 0.
  - A foreign 0x72 that is short (<4 bytes) or repeated makes the whole list fail: BAD_PARAMETER from `deser_generic`, or "multiply defined" (`:2986-2992`). The SEDP sample is then dropped.
- Sending:
  - `ddsi_discovery_endpoint.c:183-197` sets `PP_READER_FAVOURS_SSM` when `rd->favours_ssm` is set.
  - `rd->favours_ssm` is set in `ddsi_endpoint.c:1443-1446` (network partition with SSM addresses) and `:1458-1466` (SSM default multicast address).
  - `plist_or_xqos_addtomsg` (`ddsi_plist.c:2506-2538`) emits `entry->pid`, which is 0x72.
- Use:
  - `ddsi_discovery_endpoint.c:535-540` passes `ssm` to `ddsi_new_proxy_reader`.
  - `ddsi_proxy_endpoint.c:692` sets `prd->favours_ssm`.
  - `ddsi_wraddrset.c:538` uses it when the writer `supports_ssm`.
- History:
  - The PID is in the 2018 initial contribution (`11d9ce37a`, `q_protocol.h:420`), in the vendor-independent switch of `q_plist.c:2746`.
  - That code came from OpenSplice DDSI2, which strongly suggests DDSI2E used 0x72 too. This is not verified; no OpenSplice source is available here.
- SSM is built by default wherever the platform supports it: `src/CMakeLists.txt:43` (AUTO) and `src/ddsrt/CMakeLists.txt:208-229`. It is on in the macOS build (`build/src/ddsrt/include/dds/config.h:23`).

**Probe at edc118d97 (`pd.c`)**

| Input | Vendor | Result |
|---|---|---|
| 0x72, len 4, value 1 | 1.1, 1.2, 1.16 | `favours_ssm=1` |
| 0x72, len 16, starting `00000001` | 1.15 | `favours_ssm=1` |
| 0x72, len 0 | 1.1 | ret -3 |
| 0x72 twice | 1.1 | ret -3 |
| 0x801e | 1.16 | ret 0, flag absent (an old Cyclone ignores an unknown Eclipse PID) |
| 0xc01e | 1.16 | ret -2 (UNSUPPORTED, `PP_INCOMPATIBLE`) |

**Change**

1. `ddsi__protocol.h`
   - Replace the SSM block at `:300-304` with an unconditional `#define DDSI_PID_TYPE_OBJECT_V1 0x72u`.
   - Its comment states three things:
     - Cyclone does not interpret it (TCE-12).
     - Cyclone ≤11.1 (and probably DDSI2E) used it for the SSM flag. Eclipse-vendor 0x72 is therefore always remapped to `DDSI_PID_CYCLONE_READER_FAVOURS_SSM`.
     - Consequently, Cyclone must never send 0x72, not even as TypeObjectV1.
   - After `:366` (`CYCLONE_REDUNDANT_NETWORKING`, 0x801d), add `#define DDSI_PID_CYCLONE_READER_FAVOURS_SSM (DDSI_PID_VENDORSPECIFIC_FLAG | 0x1eu)`, deliberately without `DDSI_PID_UNRECOGNIZED_INCOMPATIBLE_FLAG`.
   - The define is unconditional; the table entry stays under `DDSRT_HAVE_SSM`.
2. `ddsi__plist.h:58`: rename `PP_READER_FAVOURS_SSM` to `PP_CYCLONE_READER_FAVOURS_SSM`. It keeps bit 29 and stays under `#ifdef DDSRT_HAVE_SSM`.
   - The rename is forced: the `ENTRY` macro (`ddsi_plist.c:1902-1905`) derives both the PID and the present-flag name from `NAME_`.
   - Update the two users at `ddsi_discovery_endpoint.c:194` and `:538`.
   - `ddsi_plist.h` is unchanged (`reader_favours_ssm` member, type `ddsi_reader_favours_ssm_t`).
3. `ddsi_plist.c` tables
   - Delete `:2044-2046` from `piddesc_omg`.
   - Append to `piddesc_eclipse`, after `CYCLONE_REDUNDANT_NETWORKING` (`:2114`) and still among the non-QoS entries: `#ifdef DDSRT_HAVE_SSM` / `PPV (CYCLONE_READER_FAVOURS_SSM, reader_favours_ssm, Xu),` / `#endif`.
   - The validator name `dvx_reader_favours_ssm` derives from the member name and does not change.
   - Replace `piddesc_eclipse_index[30]` (`:2187`) with a computed size. The assert `maxpididx == index_max` at `:2283` requires the exact size in both builds:
     ```c
     #ifdef DDSRT_HAVE_SSM
     #define ECLIPSE_PIDS_ARRAY_SIZE (DDSI_PID_CYCLONE_READER_FAVOURS_SSM - DDSI_PID_VENDORSPECIFIC_FLAG + 1)   /* 31 */
     #else
     #define ECLIPSE_PIDS_ARRAY_SIZE (DDSI_PID_CYCLONE_REDUNDANT_NETWORKING - DDSI_PID_VENDORSPECIFIC_FLAG + 1) /* 30 */
     #endif
     ```
   - `DEFAULT_OMG_PIDS_ARRAY_SIZE` stays `TYPE_INFORMATION+1`.
   - The `piddesc_unalias`/`piddesc_fini` counts (`:2212-2218`) do not change, because `Xu` needs neither unalias nor fini.
4. `init_one_parameter` (`ddsi_plist.c:2925`): after the context switch (`:2930-2946`) and before index selection (`:2948`), add:
   ```c
   if (pid == DDSI_PID_TYPE_OBJECT_V1)
   {
   #ifdef DDSRT_HAVE_SSM
     /* Cyclone 11.1 and older send reader-favours-SSM as 0x72; Cyclone no longer sends it */
     if (!ddsi_vendor_is_eclipse (dd->vendorid))
       return 0;
     pid = DDSI_PID_CYCLONE_READER_FAVOURS_SSM;
   #else
     return 0;
   #endif
   }
   ```
   - Models: the lease-duration remap at `:2935-2942`, and the PSMX locator gating on the Eclipse vendor (`:2900-2901`).
   - The remap stays for good (D2).
   - After the remap, the vendor bit is set and the vendor is Eclipse. The lookup therefore uses `piddesc_eclipse_index`, and `pid == entry->pid` holds (`:2966`).
5. `ddsi_discovery_endpoint.c` changes only by the rename. Serialization now emits 0x801e; the prototype produces `80 1e 00 04 00 00 00 01`.
6. `CHANGELOG.rst`, "Limitations on backwards compatibility" (`CHANGELOG.rst:9`): one entry (text in §4).

**Alternatives rejected**

- **Keep sending 0x72 for one release while already accepting 0x801e.** This would keep SSM between a newer reader and a writer from that intermediate release. There is no intermediate release: everything lands in one update (D3).
- **Send both 0x72 and 0x801e.** This would keep SSM with ≤11.1 writers, but Cyclone would go on misusing the OMG PID. A writer built from the update would also reject such a list as "multiply defined" (next item), unless the generic duplicate check got a special case.
- **Choose the PID per peer.** Not possible without a redesign: a reader's SEDP sample is written once and goes to every participant.

**Both PIDs in one list, from an Eclipse peer.** The remap maps 0x72 onto the 0x801e entry, so the second occurrence hits the duplicate check (`ddsi_plist.c:2986-2992`). The result is a GVWARNING and `DDS_RETCODE_BAD_PARAMETER`, and the SEDP sample is dropped.
- No Cyclone version sends both: ≤11.1 sends 0x72 only, the update sends 0x801e only. Only a corrupt message or another product using vendor 1.16 could do it, and Cyclone rejects any duplicated non-multi PID from such a source.
- Keeping the first and ignoring the second would need a special case for one PID in the generic duplicate check. Not worth it.

**Behaviour after (prototype, `pd2.c`)**

| Input | Vendor | Result |
|---|---|---|
| 0x72, len 4, value 1 | 1.1, 1.2 | ret 0, no flag |
| 0x72, len 0 | 1.1 | ret 0, no flag |
| 0x72 twice | 1.1 | ret 0, no flag |
| 0x72, len 16, starting `00000001` | 1.15 | ret 0, no flag |
| 0x72, value 1 | 1.16 | `favours_ssm=1` |
| 0x801e, value 1 | 1.16 | `favours_ssm=1` |
| 0x801e | 1.1 | ignored (other vendors' vendor PIDs are never interpreted) |
| 0x72 + 0x801e | 1.16 | ret -3, "multiply defined" (no Cyclone version sends both) |
| 0x72, len 0 | 1.16 | ret -3 (same as any malformed Cyclone PID) |

**Edge cases**

- A malformed Eclipse 0x72 triggers a GVWARNING naming `pid 801e (CYCLONE_READER_FAVOURS_SSM)`, because the remap rewrites `pid`.
  - The `DDS_LC_PLIST` trace in `ddsi_plist_init_frommsg` (`:3254-3260`) still logs the original "PID 72".
  - This is acceptable. If wanted, keep the original PID in a local used only by the two warnings.
- The remap applies in every context kind. Old Cyclone sends 0x72 only in SEDP reader data, and nothing else reads `PP_CYCLONE_READER_FAVOURS_SSM`, so this is harmless.
- Pre-February-2019 Cyclone used vendor 1.13 (`11d9ce37a:q_protocol.h:142`; switched in `98465035e`). It is pre-release and not covered.
- 0x801e is unused in this repository's history: `git log --all -G` over `src`, all 544 local refs and 44 tags.
  - Upstream `upstream/master` at `2ce813808` (2026-12-09) also ends the Eclipse PIDs at `DDSI_PID_CYCLONE_REDUNDANT_NETWORKING` 0x1d, with `piddesc_eclipse_index[30]`. So 0x801e is free upstream too.
- Without SSM, 0x72 from anyone is ignored (as before). 0x801e is outside the Eclipse index range, so it is ignored too.
- A future Cyclone that sent a real TypeObjectV1 under 0x72 would be misread by every version that has the remap. Its first word would set or clear `favours_ssm`, and a list also carrying 0x801e would be rejected as "multiply defined". Hence the "never send 0x72" rule in the define's comment and the commit message. TCE-12, if ever implemented, can only receive TypeObjectV1 from non-Eclipse vendors.

##### RES-11: IgnoreTypeInformation never applies to vendor 1.1; option declared BOOL

**Root cause**

- The parser `uf_vendorid_list` (`ddsi_config.c:1292-1313`) accepts `1.N` for 1<=N<=32 and sets bit N-1. The mapping is documented at `ddsi_config.h:460`.
- The printer `pf_vendorid_list` (`ddsi_config.c:1315-1333`) repeats the mapping by hand: `for (min = 1; min <= 32; ...)` with `1u << (min-1)`.
- The receive path `serdata_plist_untyped_to_sample` (`ddsi_serdata_plist.c:200-206`) tests `1 < d->vendorid.id[1]`, so bit 0 (1.1) is never consulted.
- `ddsi__cfgelems.h:1206` declares the option with `BOOL(...)`, so `_confgen` writes `xs:boolean`/`Boolean`. The description gives the example `"1.1,1.16"` and then says `1<N<=32` (`:1217`).
- Probe at edc118d97 (`pd.c`): the receive path goes through `ddsi_serdata_to_sample`. It uses a spoofed vendor id, with a zero-length (therefore invalid) `TYPE_INFORMATION` as discriminator.
  - Vendor 1.1 with mask 0x1: TYPE_INFORMATION is still parsed, and the sample is rejected.
  - Vendors 1.15, 1.16 and 1.32 with their bits set: TYPE_INFORMATION is skipped.
  - Config: empty, `1.1`, `1.1,1.16` and `1.32` are accepted. `1.0`, `1.33` and `true` are rejected.

**Change**

1. `ddsi__vendor.h`: add the shared mapping (prototype text):
   ```c
   #define DDSI_VENDORID_MASK_MAX_MINOR 32
   #define DDSI_VENDORID_MASK_BIT(minor_) ((uint32_t) 1 << ((minor_) - 1))
   inline uint32_t ddsi_vendor_mask_bit (ddsi_vendorid_t vendor) {
     if (vendor.id[0] != 1 || vendor.id[1] < 1 || vendor.id[1] > DDSI_VENDORID_MASK_MAX_MINOR)
       return 0;
     return DDSI_VENDORID_MASK_BIT (vendor.id[1]);
   }
   inline bool ddsi_vendor_in_mask (ddsi_vendorid_t vendor, uint32_t mask) {
     return (ddsi_vendor_mask_bit (vendor) & mask) != 0;
   }
   ```
   - Add the `extern inline` declarations to `ddsi_vendor.c:14-24`.
   - The macros are required, not cosmetic. `_confgen-exe` links `ddsi_config.c` without `ddsi_vendor.c` (`src/tools/_confgen/CMakeLists.txt:38-41`).
   - The first prototype called the inline function from the parser. It failed to link `_confgen-exe` with `_ddsi_vendor_mask_bit` undefined, because Debug builds do not inline.
   - The config code therefore uses only the two macros.
2. `ddsi_serdata_plist.c:201-206` becomes:
   ```c
   if (ddsi_vendor_in_mask (d->vendorid, gv->config.ignore_type_information))
     qwanted &= ~DDSI_QP_TYPE_INFORMATION;
   ```
   The file already includes `ddsi__vendor.h` (`:29`).
3. `ddsi_config.c`: add `#include "ddsi__vendor.h"`.
   - `uf_vendorid_list` (`:1305-1310`): replace `min > 32` with `min > DDSI_VENDORID_MASK_MAX_MINOR`, and `1u << (min - 1)` with `DDSI_VENDORID_MASK_BIT (min)`.
   - `pf_vendorid_list` (`:1315-1333`): the loop bound becomes `min <= DDSI_VENDORID_MASK_MAX_MINOR`, and the test becomes `*p & DDSI_VENDORID_MASK_BIT (min)`.
   - Keep the `buf[151]` size comment. It is derived for 32 minors, so add `DDSRT_STATIC_ASSERT (DDSI_VENDORID_MASK_MAX_MINOR == 32)` beside it so that widening the mask forces a revisit.
4. `ddsi__cfgelems.h:1206`: `BOOL(` becomes `STRING(`, and `1<N<=32` becomes `1<=N<=32`.
   - Optionally, name both examples in the text: "1.1" is RTI, "1.16" is Eclipse.
   - The default `""` is unchanged; the empty value already parses to mask 0.
5. Regenerate with the configure-time `_confgen` target, then run `cmake --build build --target check_generated_sources`.
   - Changed files:
     - `docs/manual/options.md`
     - `docs/manual/config/config_file_reference.rst` ("Boolean" to "Text", plus the N text)
     - `etc/cyclonedds.xsd` (`xs:boolean` to `xs:string`)
     - `etc/cyclonedds.rnc` (`xsd:boolean` to `text`)
     - `src/core/ddsi/defconfig.c` (hash lines only)
   - Both `ddsi_config.c` and `ddsi__cfgelems.h` are hash inputs (`src/tools/_confgen/CMakeLists.txt:15-26`). Any commit that touches either file must include the regenerated files.

**Behaviour after (prototype)**

- Vendor 1.1 with mask 0x1: TYPE_INFORMATION is skipped. With mask 0: it is parsed.
- Vendors 1.15, 1.16 and 1.32: unchanged.
- Parser results are unchanged: `1.0`, `1.33` and `true` are rejected.
- The printer output is unchanged (for example, mask 0x8001 prints as `1.1,1.16`).
- The XSD now accepts `1.1,1.16`.

**Edge cases**

- Vendor ids above 1.32, or with `id[0] != 1`, cannot be expressed: the parser rejects them and the helper returns 0.
- A user who followed the documented example `1.1,1.16` now really drops RTI type information. RTI endpoints are then matched by type name (Step 2), or rejected under force_type_validation. This is what the user configured, but it is a behaviour change and gets a CHANGELOG line in the commit that makes it (commit 2).

#### 3. Shared infrastructure

- `DDSI_PID_TYPE_OBJECT_V1` (unconditional define).
  - If TCE-12 is ever implemented, a TypeObjectV1 table entry can be added to `piddesc_omg`.
  - The Eclipse remap in `init_one_parameter` runs first, so Eclipse-vendor 0x72 is never treated as TypeObjectV1. This holds only because Cyclone never sends 0x72; the define's comment records that as a binding rule.
- In `ddsi__vendor.h`: `ddsi_vendor_mask_bit`, `ddsi_vendor_in_mask`, `DDSI_VENDORID_MASK_BIT` and `DDSI_VENDORID_MASK_MAX_MINOR`.
  - Users: `ddsi_serdata_plist.c` (the inline functions), and `uf_vendorid_list`/`pf_vendorid_list` in `ddsi_config.c` (the macros).
  - They are available for any future per-vendor configuration mask. No other package needs them now.
- No new reason codes, no new public API, and no change to `struct ddsi_config` (`ignore_type_information` stays `uint32_t`).
- A new test file `src/core/ddsi/tests/plist_vendor.c` with a full-`ddsi_init` fixture (§6).

**Interactions with other packages**

- None functional. WP-U, WP-K, WP-E, WP-C, WP-P, WP-R and WP-V work in typewrap, typelib, cdrstream and idlc, not in plist or discovery. WP-EQ adds a flag to the SPDP version info and a configuration option (strict assignability), and WP-V another one (derived keys). These touch neither the 0x72/0x801e handling nor `IgnoreTypeInformation`.
- Textual conflicts only:
  - `CHANGELOG.rst`, "Limitations on backwards compatibility" (`:9`). Most packages edit it.
  - The generated config files and their hash lines. WP-EQ (the strict-assignability option), WP-V (the derived-keys option) and WP-R (the RES-6 description text) edit `ddsi__cfgelems.h` too. After rebasing, regenerate and run `check_generated_sources`; never hand-merge the hashes.
  - `ddsi_plist.c`, if another package changes TYPE_INFORMATION/TYPE_CONSISTENCY_ENFORCEMENT deserialization (TCE-5 territory) or the piddesc tables.
    - `ECLIPSE_PIDS_ARRAY_SIZE` and the remap must survive rebases.
    - The assert at `ddsi_plist.c:2283` catches mistakes only when both SSM and non-SSM builds are exercised. CI covers both: `azure-pipelines.yml:67` and `.github/workflows/linux.yml:90` build with SSM off.
- With RES-11 fixed, vendor-1.1 endpoints listed in IgnoreTypeInformation reach the "no type information" matching path. Whatever another package does to that path (TCE-2 force_type_validation, TCE-5) applies to them too.

#### 4. Wire and compatibility analysis

**Emitted bytes**

- The only change: SEDP DATA(r) from a reader with `favours_ssm` carries `PID 0x801e, len 4, value 1` instead of `PID 0x0072, len 4, value 1`. From the update on, Cyclone never sends 0x72.
- No TypeObject, TypeIdentifier, hash or other PID changes.
- RES-11 changes nothing on the wire; it only changes what Cyclone keeps from received data.

**TCE-13: old and new readers and writers (SSM builds)**

"New" is a node built from the update; "old" is any Cyclone ≤11.1. The flag travels in one direction only: the reader announces it in SEDP, and the remote writer uses it when it selects addresses (`ddsi_wraddrset.c:538`).

| Reader | Writer | What is sent | What the writer does |
|---|---|---|---|
| new | new | 0x801e | Accepts it. SSM as today. |
| old | new | 0x72, vendor 1.16 | Remaps it to 0x801e. SSM as today. |
| new | old | 0x801e | Ignores it, so `prd->favours_ssm` is 0. See below. |
| old | old | 0x72 | As today. |

**New reader, old writer, in detail.**
- The old writer does not reject the SEDP sample. 0x801e is outside its Eclipse PID index (`piddesc_eclipse_index[30]` in 11.1.0) and lacks the 0x4000 bit, so `return_unrecognized_pid` returns 0 (probe at edc118d97: ret 0, flag absent). Discovery and matching are unaffected.
- What happens to the data depends on where the SSM address comes from. I derived this from the code (the same in 11.1.0 and edc118d97); it has not been tested between two versions.
  - **A network partition with SSM addresses.** The old writer does not add its SSM address (`wr->ssm_as`) to the candidates for this reader. It uses the addresses the reader announced: the unicast and ASM multicast addresses of the partition or, if it has neither, the participant's default addresses. The reader receives data on those. SSM is lost for this pair until the writer's node is upgraded.
  - **An SSM default multicast address** (no network partition). The participant announces that address as its default multicast locator in SPDP (`ddsi_discovery_spdp.c:143-151`), and a reader that announces no locators of its own inherits it (`ddsi_get_endpoint_addrset`, `ddsi_discovery_endpoint.c:417-418`). The old writer therefore already has the SSM address as a candidate, and the flag adds nothing. SSM should be kept.
- The new reader still joins the writer's SSM group: that decision is local (`rd->favours_ssm && pwr->supports_ssm`, `ddsi_endpoint_match.c:956`) and uses the writer's announced address, not this PID. If the old writer also serves SSM-favouring old readers, the new reader may therefore receive a sample twice. Duplicates are filtered by sequence number.
- No data is lost in any of these cases.

**Other peers**

| Pair | Outcome |
|---|---|
| Either side built without SSM | No SSM for that pair, as today. Such a build ignores both PIDs. |
| Foreign peer sending TypeObjectV1 | No longer misread; no longer rejected when malformed or repeated. |
| Foreign peer decoding 0x72 | Never again receives a 4-byte "TypeObject" from Cyclone. |
| OpenSplice (1.2) | Its 0x72, if DDSI2E sends it, is now ignored, so a Cyclone writer falls back to non-SSM for those readers. OpenSplice ignores Cyclone's 0x801e as a vendor-specific PID of an unknown vendor, so it falls back likewise. Graceful both ways. See D1. |

**Why no 0x4000 bit**

The probe of 0xc01e at edc118d97 shows that an old Cyclone sets `PP_INCOMPATIBLE` and returns `DDS_RETCODE_UNSUPPORTED`. `serdata_plist_untyped_to_sample` then silently returns false (`ddsi_serdata_plist.c:208-212`). The old writer would never discover the new reader, and data would be lost.

**Migration**

None required for delivery. Deployments that rely on SSM in a network partition for bandwidth should upgrade the nodes that write the high-volume topics first: a new writer keeps using SSM for old readers, but not the other way round. The receive remap is kept indefinitely (D2).

CHANGELOG entries:

- Commit 1 (limitations): "Readers that favour source-specific multicast (SSM) now announce this with an Eclipse vendor-specific parameter (0x801e) instead of PID 0x0072, which the OMG assigns to TypeObjectV1. Writers in Cyclone DDS 11.1 and older do not recognise it. If the SSM address comes from a network partition, they deliver to such readers by unicast or ordinary multicast instead. Readers in older versions keep SSM with new writers. PID 0x0072 from other vendors is now ignored."
- Commit 2 (limitations): "`Compatibility/IgnoreTypeInformation` now applies to vendor id 1.1 (RTI), as documented. A configuration listing 1.1 now really ignores type information from RTI endpoints."
- Commit 3 (fixes): "`Compatibility/IgnoreTypeInformation` is a string (vendor-id list) in the XSD/RNC and documentation, rather than a boolean."

**Other effects**

- Python binding (`/Users/erik/AI/cdds-py`): no impact. It builds TypeObjects but never parameter lists (no 0x72 or SSM use in `cyclonedds/`).
- XSD change: every configuration that was valid at runtime (a vendor list) was XSD-invalid and becomes valid. `true`/`false` were XSD-valid but invalid at runtime, and now fail both. No working configuration changes meaning.

#### 5. Decision points

**D1. Accept legacy 0x72 from OpenSplice (vendor 1.2) as well? Decided: no, (a). 0x72 is recognised only when it comes from Cyclone.**

- (a) Eclipse only, as prototyped.
  - Consequence: OpenSplice readers that favour SSM get non-SSM delivery from Cyclone writers. No data loss.
- (b) Eclipse or OpenSplice. Rejected.
  - The remap target 0x801e is not in `piddesc_adlink`. The remap would therefore also have to select `piddesc_vendor_index[DDSI_VENDORID_MINOR_ECLIPSE]` explicitly for 1.2.
  - Adding 0x801e to `piddesc_adlink` instead would interpret OpenSplice's own 0x801e, whose meaning is unknown.
  - Needs confirmation that DDSI2E used 0x72 with the same encoding. The 2018 import strongly suggests it, but it is unverified.

**D2. Lifetime of the Eclipse 0x72 remap. Decided: keep it permanently.** It is about 8 lines and has no runtime cost. Dropping it after some releases would silently take SSM away from old readers with new writers.
- **Consequence for TCE-12.** You said to leave TCE-12 (TypeObjectV1 not supported) as a limitation. The remap goes further: Cyclone can never send TypeObjectV1, or anything else, under 0x72. It could only receive TypeObjectV1 from non-Eclipse vendors. Deployed versions already force this, because every Cyclone ≤11.1 reads Eclipse 0x72 as the SSM flag. The define's comment records the rule.

**D3. Stage the send change over two releases? Decided: no.** The sender stops using 0x72 in the update, in the same commit as the receive remap. The staged variants (keep sending 0x72 for one release, or send both PIDs) are rejected, because everything that affects compatibility lands in one release (§2, alternatives rejected).

#### 6. Tests

All runs use `LSAN_OPTIONS=detect_leaks=1 CYCLONEDDS_URI="<General><Transport>fakeudp</Transport></General>"`.

**Fixtures**

- `src/core/ddsi/tests/plist.c`: its `setup` (`:276-294`) only memsets the gv and adds transport factories. There is no `ddsi_init`, so there is no `gv.xmsgpool` and no `gv.sedp_reader_type`. Use it only for pure `ddsi_plist_init_frommsg` tests (TCE-13 tests 1 and 3), with `.init = ddsi_plist_init_tables` as in `type_information_empty` (`:306`).
- A new `src/core/ddsi/tests/plist_vendor.c`, suite `ddsi_plist_vendor`, with a full fixture copied from `plist_leasedur.c:104-126`: `ddsrt_init`, `ddsi_iid_init`, `ddsi_thread_states_init`, `ddsi_config_init` from `CYCLONEDDS_URI`, `ddsi_config_domain_init`, `ddsi_rbufpool_new` and `ddsi_init`, with the matching teardown.
  - `ddsi_init` creates `gv.xmsgpool` and `gv.sedp_reader_type` (`ddsi_init.c:888`).
  - This fixture hosts TCE-13 test 2 and RES-11 test 2.
  - Add `"plist_vendor.c"` to `ddsi_test_sources` in `src/core/ddsi/tests/CMakeLists.txt:14-27`.

**TCE-13**

1. `CU_Test (ddsi_plist, reader_favours_ssm_deser, .init = ddsi_plist_init_tables)` in `plist.c`, under `#ifdef DDSRT_HAVE_SSM`.
   - Table-driven over `DDSI_PLIST_CONTEXT_ENDPOINT`, using the `HDR` macro and big-endian buffers.
   - Each row gives (vendor, payload, expected ret, flag present, state):

   | Vendor | Payload | Expected |
   |---|---|---|
   | 1.1 | 0x72 len 4 =1 | 0, absent |
   | 1.1 | 0x72 len 0 | 0, absent (regression for the dropped sample) |
   | 1.1 | 0x72 twice | 0, absent |
   | 1.15 | 0x72 len 16 starting `00000001` | 0, absent |
   | 1.2 | 0x72 len 4 =1 | 0, absent (flips under D1(b)) |
   | 1.16 | 0x72 len 4 =1 | 0, present, 1 |
   | 1.16 | 0x72 len 4 =2 | 0, present, 0 (dvx) |
   | 1.16 | 0x801e len 4 =1 | 0, present, 1 |
   | 1.1 | 0x801e len 4 =1 | 0, absent |
   | 1.16 | 0x72 + 0x801e | `DDS_RETCODE_BAD_PARAMETER` |
   | 1.16 | 0x72 len 0 | `DDS_RETCODE_BAD_PARAMETER` |

   - Repeat one row little-endian.
2. `CU_Test (ddsi_plist_vendor, reader_favours_ssm_ser, .init = setup, .fini = teardown)` in `plist_vendor.c`, under `#ifdef DDSRT_HAVE_SSM`. Modelled on `ddsi_plist_leasedur, ser_spdp` (`plist_leasedur.c:165-190`).
   - Steps: `ddsi_xmsg_new (gv.xmsgpool, ...)`, `ddsi_xmsg_append`, then a plist with `PP_CYCLONE_READER_FAVOURS_SSM` and state 1.
   - Serialize with `ddsi_plist_addtomsg_bo (m, &plist, PP_CYCLONE_READER_FAVOURS_SSM, 0, DDSRT_BOSEL_BE, DDSI_PLIST_CONTEXT_ENDPOINT)` and `ddsi_xmsg_addpar_sentinel_bo`.
   - Expected bytes: `{ HDR(0x801e,4), 0,0,0,1, SENTINEL }`. Assert that no 0x0072 header appears.
   - Round trip: feed the serialized bytes back through `ddsi_plist_init_frommsg` with vendor 1.16 and check that the flag is present with state 1. This covers a new reader with a new writer. Test 1's row "1.16, 0x72 len 4 =1" covers an old reader with a new writer.
3. `CU_Test (ddsi_plist, type_object_v1_ignored, .init = ddsi_plist_init_tables)` in `plist.c`, run in both builds.
   - 0x72 from 1.1 (len 0, len 4, twice) gives ret 0 with nothing present.
   - In non-SSM builds, Eclipse 0x72 and 0x801e are also ignored.
4. Every plist test exercises the table-sizing assert at `ddsi_plist.c:2283`. CI builds both with and without SSM; the prototype did too.

Old-version behaviour (ignores 0x801e, rejects 0xc01e) cannot be tested in-tree. The evidence is `/private/tmp/claude-501/s/176248971125/scratchpad/xt13/design/wpd/probe/pd.c` at edc118d97; cite it in the commit message.

**RES-11**

1. `src/core/ddsc/tests/config.c`, `CU_Test (ddsc_config, ignore_type_information)`, modelled on `ddsc_config, explicit_qos` (`:80-116`).
   - Valid: `""` gives 0; `1.1` gives 0x1; `1.1,1.16` gives 0x8001; `1.32` gives 0x80000000. Check via `get_domaingv (domain)->config.ignore_type_information`.
   - Invalid (`dds_create_domain` < 0): `1.0`, `1.33`, `2.1`, `true`, `1.1,`, `1.x`.
   - Also check that `ddsi_config_init_default` gives 0.
2. `CU_Theory ((uint8_t minor, bool listed), ddsi_plist_vendor, ignore_type_information, .init = setup, .fini = teardown)` in `plist_vendor.c`, with minor ∈ {1, 2, 15, 16, 32} × listed.
   - Guard: the whole theory is wrapped in `#ifdef DDS_HAS_TYPELIB`. Without typelib, PID 0x75 is not in `piddesc_omg` (`ddsi_plist.c:2029-2033`) and is ignored whether or not the vendor is listed, the same reason `type_information_empty` is guarded (`plist.c:308`).
   - Build ENDPOINT_GUID, a zero-length TYPE_INFORMATION and SENTINEL. Create the sample with `ddsi_serdata_from_ser_iov (gv.sedp_reader_type, SDK_DATA, ...)` and set `((struct ddsi_serdata_plist *) sd)->vendorid`.
   - Set `gv.config.ignore_type_information = listed ? DDSI_VENDORID_MASK_BIT (minor) : 0`.
   - Expected:
     - Listed: `ddsi_serdata_to_sample` returns true and `!(qos.present & DDSI_QP_TYPE_INFORMATION)`.
     - Not listed: it returns false, because the invalid payload is skipped unvalidated only when ignored.
   - minor=1, listed is the regression case.
   - Optionally add a positive case with a valid TypeInformation blob, if a helper exists by then.
3. `CU_Test (ddsi_plist_vendor, mask_bit)` in `plist_vendor.c`. It needs no fixture and runs in all builds:

   | Vendor | `ddsi_vendor_mask_bit` |
   |---|---|
   | 0.0 | 0 |
   | 1.0 | 0 |
   | 1.1 | 0x1 |
   | 1.16 | 0x8000 |
   | 1.32 | 0x80000000 |
   | 1.33 | 0 |
   | 2.1 | 0 |

   - Also test `ddsi_vendor_in_mask` with mask 0 and mask ~0.
4. Printer round trip: in the `ddsc_config` test, configure `1.1,1.16,1.32` with `Tracing/Category` `config` to a log sink (as other `config.c` tests do). Assert that the logged value is `1.1,1.16,1.32`.
5. `cmake --build build --target check_generated_sources` must pass.

Then run the full suite, in both an SSM and a non-SSM build.

#### 7. Commit plan

WP-D has no dependency on other packages. Commits 1 and 2 belong in the update: commit 1 changes what Cyclone sends, and commit 2 can change which endpoints match for users who list 1.1. Commit 3 has no effect on matching or on the wire, but it needs the macros from commit 2.

1. **Move the reader-favours-SSM flag to an Eclipse vendor PID**
   - Contents:
     - `ddsi__protocol.h`: `DDSI_PID_TYPE_OBJECT_V1` with the "never send 0x72" comment, and `DDSI_PID_CYCLONE_READER_FAVOURS_SSM`.
     - The rename in `ddsi__plist.h` and `ddsi_discovery_endpoint.c`.
     - `ddsi_plist.c`: table move, `ECLIPSE_PIDS_ARRAY_SIZE`, and the remap in `init_one_parameter`.
     - New `src/core/ddsi/tests/plist_vendor.c` with its fixture and CMake entry.
     - TCE-13 tests 1-3.
     - The CHANGELOG entry for TCE-13.
   - The body explains:
     - The OMG assignment of 0x72.
     - The missing 0x4000 bit and why.
     - Old-version behaviour, citing the probe.
     - The fallback to unicast or ASM for a new reader with an old writer.
     - The permanent rule that Cyclone never sends 0x72.
2. **Apply IgnoreTypeInformation to vendor id 1.1**
   - Contents: the `ddsi__vendor.h` helper and macros, the `ddsi_vendor.c` externs, `ddsi_serdata_plist.c`, the mask-bit and receive-path tests (in `plist_vendor.c`), and the CHANGELOG line for the behaviour change.
   - Does not touch `ddsi_config.c` or `ddsi__cfgelems.h`, so no regeneration is needed.
   - Depends on commit 1 for `plist_vendor.c`. If commit 2 must stand alone, it creates the file itself.
3. **Declare IgnoreTypeInformation as a string option**
   - Contents:
     - `ddsi__cfgelems.h`: BOOL to STRING, and "1<=N<=32".
     - `ddsi_config.c`: `uf_vendorid_list` and `pf_vendorid_list` use `DDSI_VENDORID_MASK_BIT`/`DDSI_VENDORID_MASK_MAX_MINOR`, plus the include and static assert.
     - All regenerated files: options.md, config_file_reference.rst, cyclonedds.xsd, cyclonedds.rnc and defconfig.c.
     - The `ddsc_config` tests (parser and printer round trip).
     - The "string in XSD/RNC" CHANGELOG line.
   - Depends on commit 2 for the macros.

#### 8. Risks and open points

- **Upstream PID allocation.** 0x801e is free in this repository's history and in `upstream/master` at `2ce813808` (2026-12-09). Re-check at merge time, and check any downstream fork that uses vendor 1.16. If 0x801e has been taken, use the next free value; nothing else in the design depends on 0x1e.
- **0x72 is closed to Cyclone for good.** The permanent remap (D2a) means no Cyclone may ever send 0x72. The define's comment and the commit message record this. It is a constraint on any TCE-12 work, not a runtime risk, and it narrows TCE-12 (D2).
- **OpenSplice history (D1)** is unverified.
- **Mixed-version SSM efficiency.** A new reader with a ≤11.1 writer loses SSM when the SSM address comes from a network partition; delivery continues (§4). Upgrade writers first where that matters. This is derived from the code; a test with two versions on an SSM-capable network would confirm it.
- **Vendor ids above 1.32** cannot be listed in IgnoreTypeInformation. Widening to 64 bits would change `struct ddsi_config` (exported header, raw-config users). Defer until the OMG allocates such ids. The macros and the static assert in `pf_vendorid_list` isolate and flag the change.
- **Generated-file conflicts** with any other package touching the config sources. Always regenerate after a rebase.
- **Warning text** for a malformed Eclipse 0x72 names 0x801e (§2, TCE-13 edge cases). Cosmetic.

#### Review notes

All seven review issues were checked against edc118d97 and accepted; none were rejected.

1. **Test fixtures.** Confirmed: the `plist.c` setup (`:276-294`) has no `ddsi_init`. Serialization (TCE-13 test 2) and the receive-path theory (RES-11 test 2) move to a new `plist_vendor.c` with the `plist_leasedur.c:104-126` fixture. A ddsi-level file is preferred over `src/core/ddsc/tests` because the theory needs `struct ddsi_serdata_plist` internals.
2. **Typelib guard.** Confirmed (`ddsi_plist.c:2029-2033`). The theory is wrapped in `#ifdef DDS_HAS_TYPELIB`; `mask_bit` runs everywhere.
3. **CHANGELOG placement.** The behaviour-change line moves to commit 2; commit 3 keeps only the XSD/RNC line.
4. **`pf_vendorid_list`.** Confirmed (`ddsi_config.c:1315-1333`). Commit 3 now uses the macros there too, plus a static assert tied to the buffer-size comment.
5. **Upstream check.** Done: `upstream/master` `2ce813808` ends at 0x1d with `piddesc_eclipse_index[30]`. The risk is narrowed to re-checking at merge time.
6. **Permanent remap vs TypeObjectV1.** The "never send 0x72" rule is now in the define's comment, the commit message, §2 edge cases, §3 and D2.
7. **Citations.** Corrected to `ddsi_plist.c:2212-2218` (unalias/fini arrays) and `:2900-2901` (PSMX Eclipse gating). The lease-duration remap citation is widened to `:2935-2942`.

### WP-A: Arrays of typedef'd arrays (XCDR2 nesting)

#### 1. Overview

**Decided 2026-12-14.** An array whose element type is a typedef'd array is an array of arrays, and XCDR2 nests it (§5.3, "arrays of typedef'd arrays"). idlc nests by default and gets an option that keeps the old flattened ops. The typebuilder nests by default too; it was to have no option, but on 2026-12-15 the user asked for one, through the API rather than the configuration: `dds_create_topic_descriptor_with_flags (scope, participant, type_info, timeout, flags, descriptor)` with `DDS_TOPIC_DESCRIPTOR_LEGACY_FLAT_TYPEDEF_ARRAYS` keeps today's flattened ops for that one descriptor (`dds_create_topic_descriptor` is the same call with flags 0; unknown flags give BAD_PARAMETER), and the exported `ddsi_topic_descriptor_from_type_with_flags` does the same one level down. The application always asks for a typebuilder descriptor explicitly (these two calls are the only ways in), so a per-call flag covers every use and needs no domain-wide setting. That is easy, extends compatibility with ≤11.1 to dynamic types, and lets idlc's legacy mode be tested op for op against the typebuilder.

**Why this reading (A).** Three readings were weighed:
- (A) Nested: a DHEADER for every array whose element type is not primitive.
- (B) Flattened, as `long a[3][2]`: what Cyclone, its C++ binding and Python do today.
- (C) Nested, but with fewer DHEADERs (none for fixed-size elements, or one on the outermost array only).

A is the reading to follow, for these reasons:
- The serialization rules apply mechanically. An alias is serialized as its base type (rule 7). PARRAY, which has no DHEADER, is an array whose *element type* is primitive (rule 8), and arrays are not primitive types (§7.2.2.2). So the outer array gets a DHEADER (rule 9), and each element is serialized as the inner array, which has its own DHEADER only if its own elements are not primitive.
- Table 7 says that a higher-dimensional array is distinct from an array of arrays. Its footnote names an intermediate alias as the IDL way to write an array of arrays. 1.4 Beta 1 keeps both.
- An alias does not make a distinct type (§7.2.2.4.2). That makes `A2 a[3]` an array of `long[2]`; it does not make it `long[3][2]`.
- The clause that serializes a multi-dimensional array as one array covers one array type with several bounds.
- Sequences of typedef'd arrays already nest, also in Cyclone. The TypeObjects of `A2 a[3]` and `long a[3][2]` differ, and Cyclone does not match them.
- RTI Connext writes A, and TwinOaks CoreDX reads only A (§5.3).

B rests on the C memory layout, which Table 7 says does not limit the type system. C has no basis in rules 8 and 9, which test the element type and not its size. No implementation that was examined does C.

**The rule for generators.**
- One `ARR` op per array *type*. A real multi-dimensional array stays one `ARR`: `long x[3][2]` in IDL, or `bounds={3,2}` in a TypeObject.
- An array whose element type, after non-array aliases are stripped, is an array gets `ADR|ARR|SUBTYPE_ARR, offset, alen, (next<<16)+5, sizeof(element)`, followed by the element program `ADR|ARR|<subtype>, 0u, inner_alen[, …], RTS`. A typedef of a typedef'd array nests again inside that.
- A multi-dimensional array of a typedef'd array, `I2 i[2][2]`, is one outer `ARR` of 4 with `SUBTYPE_ARR`, then an `ARR` of 2. Today idlc emits one `ARR` of 8.
- If the outer op is a key, the inner ADR gets `FLAG_KEY` too. The KOF still points at the outer ADR.
- Try-construct, level by level:
  - the position mode (member, case or sequence element) goes on the outer op as `TYPE_TC`;
  - the outer array's element mode goes on the inner ADR as `TYPE_TC`;
  - the alias's element mode goes on the inner op as `SUBTYPE_TC`;
  - the TRIM mapping of WP-C §2.2 ("TRIM at an array position means element TRIM") applies at each level.
  - `SUBTYPE_TC` on an `ARR|SUBTYPE_ARR` op means nothing: the verifier accepts it (`dds_cdrstream.c:1493-1499`), and normalize and read ignore it (`:1228-1234`).
- Concrete ops:
  - `aoa_i`: `ADR|ARR|SUBTYPE_ARR, off, 3u, (9u<<16)+5u, sizeof(I2), ADR|ARR|SUBTYPE_4BY|SGN, 0u, 2u, RTS, RTS`.
  - `aoa_s`: `ADR|ARR|SUBTYPE_ARR, off, 3u, (11u<<16)+5u, sizeof(S2), ADR|ARR|SUBTYPE_BST, 0u, 2u, 0u, 5u, RTS, RTS`.

The design was mapped by a workflow on 2026-12-14 and checked by a second one, in which three reviewers tried to refute every claim. The probes are in `$XT13/../wf-nested/` and `$XT13/../wf-verify/`: hand-written ops linked against an ASan/UBSan build, idlc output, xmltype runs and a regenerated C++ header.

#### 2. Per area

**cdrstream: no change needed for correctness.**
- `ARR|SUBTYPE_ARR` is a documented op form (`dds_opcodes.h:317-318`, `:594`). Every walker treats it like the other element-program subtypes:
  - write (`dds_cdrstream_write.part.h:485-493`), read (`dds_cdrstream.c:4249-4256`), normalize (`:6190-6260`), skip (`:8466-8484`);
  - getsize (`:3096-3104`), free (`:7956-7965`), print (`:9278-9293`), ops info (`:1561`);
  - key size (`:9933-9940`, `:10083-10088`) and keyhash (`keys.part.h:58-61`, `:107-140`).
- `is_dheader_needed` (`:793-796`) decides per op: the outer level gets a DHEADER, an inner array of primitives does not, and an inner BST array gets its own.
- The probe covers 17 nested types, each next to its flattened equivalent, with no failures and no sanitizer reports. The types include inner STR, STU, ENU, BMK and SEQ levels, `char` followed by `long long L2[2]`, `@optional` and `@external` members, final, appendable and mutable structs, a union with plain and external cases, and keys `O2 k[2]`, `I2 k[2]` and `S2 k[2]`.
  - It writes XCDR1 and XCDR2 in native, LE and BE order, normalizes with and without byte swap, reads into empty and filled samples, prints and frees.
  - For keys it also extracts from data and from a key, with SAMPLE and KEYHASH, and reads keyhashes.
- The XCDR2 bytes are exactly Connext's: `aoa_i` is `18000000` followed by 1..6, and `aoa_s` has the outer DHEADER 0x3e and inner DHEADERs 0x0f, 0x11 and 0x0e.
- XCDR1 is byte-identical to the flattened form in every probed case, also with 8-byte elements after a `char` (`dds_cdr_get_align`, `:364-375`).
- Try-construct works per level. With `x1[1][0]="toolong"` in `aoa_s`:
  - no flags gives DISCARD;
  - an inner `TYPE_TC_DEF` defaults the whole inner array;
  - an inner `SUBTYPE_TC_DEF` defaults one element, and an inner `SUBTYPE_TC_TRIM` trims it;
  - an outer `TYPE_TC_DEF` with the inner op DISCARD defaults the whole member;
  - an `@optional` outer member with `TYPE_TC_DEF` becomes absent.
- `construct_ctx_enter_adr` (`:1093-1112`) treats the inner ADR at offset 0 like a member ADR.
- Old flattened descriptors are ordinary `ARR`-of-primitive or `ARR`-of-BST ops and keep working, so the runtime needs no switch.
- Caveats, each covered by a test (§6):
  - `dds_stream_read_key_impl` (`:8683-8711`) and the optimized key-list path abort on an `ARR` with a non-primitive subtype. That is unreachable only because `KEY_ARRAY_NONPRIM` forces `KEY_USE_REGULAR` for SAMPLE.
  - KEYHASH serialization still takes the optimized key list under `KEY_USE_REGULAR` (`keys.part.h:96-107`). That reaches `write_arrBO` and works.
  - Nesting shifts op indices, so MID-table entries (XCDR1 optional member headers, key order) and the PLM and KOF offsets after a nested member change.

**A1: verifier hardening (decided, G6).**
- In `aggregate_elements_tryconstruct_valid` (`:1493-1499`), reject `SUBTYPE_TC` bits when the subtype is `ARR`.
  - The check keys on the subtype, so it also covers `SEQ|SUBTYPE_ARR` and `BSQ|SUBTYPE_ARR`. idlc emits those today, but never with `SUBTYPE_TC` (`set_try_construct` returns for an array alias, `libidlc__descriptor.c:568-`), and the typebuilder's `get_type_flags` has no `ARR` case (`ddsi_typebuilder.c:1320-1361`). No deployed descriptor is rejected.
  - Do not extend it to other subtypes: the typebuilder puts `SUBTYPE_TC` on `ARR|SUBTYPE_BSQ` (`ddsi_typebuilder.c:1474`).
- Reject an `ARR|SUBTYPE_ARR` with `FLAG_KEY` whose inner ADR lacks `FLAG_KEY`.
  - Without the inner flag, `dds_cdrstream_desc_init` accepts the descriptor, and the key silently shrinks to the outer DHEADER (4 bytes, `FIXED_KEY*` flags). `enter_adr` then sets `outside_key`, so a failure inside the key is contained instead of discarded, which can merge instances (probe `k.c`).
  - Limit this check to `ARR|SUBTYPE_ARR`. Existing idlc output has keyed `ARR|SUBTYPE_SEQ` without an inner key flag (the `nested_collection_key` gap below), and those descriptors must keep loading.

**A2: XCDR1 memcpy for arrays of primitive arrays (decided, G4).**
- Flattened `aoa_i` is memcpy-able today, and in XCDR2 only because its encoding is wrong. `dds_stream_check_optimize1` (`:1334`) reaches `default: return 0` (`:1401`) for `SUBTYPE_ARR`.
- For XCDR1 only, accept `ARR|SUBTYPE_ARR` when the element program is a single inner `ARR` of 1/2/4/8/16BY at offset 0 (recursively), followed by RTS, with `ops[4] == inner_alen * prim_size`. Then call `check_optimize_impl(xcdr1, ops, prim_size, outer*inner, …)`. Inner BLN is not accepted.
- This follows the XCDR1-only ENU and BMK cases (`:1383`, `:1392`). XCDR2 keeps returning 0.
- `check_optimize_impl` uses `ops[1]`, the outer offset, so this reproduces the flattened values (`aoa_i` 24, `char` + `L2 x[2]` 40).

**Typebuilder (nested by default; flattened with `DDS_TOPIC_DESCRIPTOR_LEGACY_FLAT_TYPEDEF_ARRAYS`, added 2026-12-15).** With the flag, `TK_ARRAY` keeps today's loop: unalias the element, multiply inner bounds, keep the innermost element mode that is not DISCARD. xmltype gets a command-line option that passes the flag.
- `ddsi_typebuilder.c:955-1001`, the `TK_ARRAY` case. Today the `while (true)` loop at `:966-978` unaliases the element, multiplies inner bounds into `bound` and keeps the innermost element mode that is not DISCARD. Replace it with one level:
  - `bound` is the product of the array's own bounds only;
  - the element type is not unaliased;
  - the element mode is `typebuilder_tc_for (element_flags, el_type, DDSI_XT_TC_ELEMENT)`, with the TRIM mapping;
  - then `typebuilder_add_type` for the element.
- `TK_ALIAS` (`:1002-1005`) then reaches the inner `TK_ARRAY`, which applies the rule again. `typebuilder_tc_for` with TRIM calls `ddsi_xt_tc_valid_for`, which already unaliases and walks nested arrays (`ddsi_typewrap.c:1002-1004`).
- Op emission for an `ARR` element exists (`:1505-1513`). It writes the jump and `elem_sz`, recurses with `flags & DDS_OP_FLAG_KEY` so the inner op inherits KEY, and puts no `SUBTYPE_TC` on the outer op. The inner op takes its own TC as `TYPE_TC`.
- `elem_sz` becomes `sizeof(alias)`: 8 for I2, 10 for S2. Member offsets, sizes and alignment do not change, also for `char` + `long long L2[2]`.
- Anonymous `PLAIN_ARRAY` of `PLAIN_ARRAY` (only in dynamic and received types) nests too, following the TypeObject (G3).
- External union case `@external I2 a[3]`: JEQ4 word 3 becomes `sizeof(I2)` (`:1653-1654`), which then equals idlc's `sizeof (U_I2)`. The runtime ignores word 3 for `ARR` (`get_jeq4_type_size`, `dds_cdrstream.c:925-928`).
  - Other external forms still differ between idlc and the typebuilder, today as after the change. For `@external I2 a`, idlc emits the size of the whole array and the typebuilder 4. For `@external I2x3 b`, idlc emits 24 and the nested typebuilder 8. For `@external long c[3]` and `@external string<5> d[2]`, idlc emits 0 and the typebuilder 4 and 6.
  - This is harmless at run time, but `topic_desc` compares every word: the new datapoints avoid these forms, or a separate commit unifies word 3 first.
- `typebuilder_may_fail_construction` (`:781-792`) and idlc's `may_fail_construction` (`libidlc__descriptor.c:679-687`) recurse into array elements, in the same commit (G5). Then `@try_construct(USE_DEFAULT) I2 x[3]` gets no meaningless `TYPE_TC_DEF`.
- Rewrite the comments at `:956-962` and above `typebuilder_tc_for` (`:756-763`), which speak of flattening and the innermost element mode.

**idlc: nested by default (`libidlc__descriptor.c`).**
- **`emit_array` (`:1940`).** The squash loop (`:1970-1977`) moves to the legacy branch. In default mode, strip only non-array aliases and forwards: `add_typecode` (`:692-695`) then gives `SUBTYPE_ARR`, and the element is not simple.
- **Inner levels need their own visit.** On revisit `emit_array` returns UNALIAS, and the visitor answers that with `idl_strip(ALIASES|ALIASES_ARRAY)`, which jumps to the innermost element (`libidl/src/visit.c:209-213`). Returning without UNALIAS, as `emit_sequence` does (`:1933`), would emit the outer `ARR` twice for a plain declarator whose type is an array alias (`I2x3 m`).
- **Recommended (G2): a new libidl visitor signal `IDL_VISIT_ARRAY_ELEMENT` (1<<8).** It visits the element of the array that the node denotes, with non-array aliases and forwards stripped. That is `idl_type_spec(node)` for an array declarator, and otherwise `idl_type_spec(idl_strip(idl_type_spec(node), ALIASES|FORWARD))`.
  - Then `emit_array` runs once per level, with the alias declarator as the node: offset 0, no field pushed. The inner levels reuse the path that `sequence<I2>` already takes.
  - Bit 8 is free among the visit signals (`visit.h:66-91`), and the per-entry stack flags use bits 0-6. The define resolves the FIXME at `visit.h:94`. idlcxx uses only TYPE_SPEC, REVISIT and DONT_RECURSE, so the change is additive.
  - Alternative without a libidl change: emit all level headers in one `emit_array` call, push one frame holding the offsets of every level, and insert element sizes and RTSs innermost-first on revisit, with `shift_enum_metadata_offsets` per level. That keeps libidl's API unchanged but puts new index bookkeeping in one place. The flag is slightly less risky, because each level goes through per-node code that is already exercised.
- **Try-construct.**
  - Relax the assert at `:2018-2019` to `idl_is_sequence(stype->node) || idl_is_declarator(stype->node)`.
  - At `:2058-2070`, add `else if (idl_is_declarator(stype->node)) tc = stype->elem_try_construct;`, as `emit_sequence` does (`:1873-1877`). `array_try_construct` (`:646-660`) then puts `TYPE_TC_DEF` on the inner `ARR` and applies the TRIM mapping per level.
  - `array_element_try_construct`'s merge (`:670-675`) applies in legacy mode only. Rewrite its comment (`:661-669`), which says XCDR2 has a single DHEADER.
- **`nested_collection_key` (`:1760-1780`)** tests `idl_is_array(stype->node)`, which is false for the frame of a plain declarator (`tree.c:3395-3402`). Test `idl_is_declarator(stype->node)` instead; array frames always hold declarators.
  - For the topic key this is masked: `get_ctype_keys_adr` (`:2868-2882`) adds `FLAG_KEY` to the element ADR of every nested collection on the key path.
  - The gap is a keyed member of a struct that is not on the topic-key path. It exists today for `@key Q2 z` with `typedef sequence<long> Q2[2]`: the inner SEQ lacks `FLAG_KEY`, where the typebuilder sets it (`ddsi_typebuilder.c:1509`, `:1578`). So the fix changes current idlc output for that form and removes an idlc/typebuilder mismatch. It is a separate commit (§7, commit 2).
- **`stash_member_size` (`:299-400`).** In default mode the element size of a level is the C type of its direct element.
  - The element of a level: for an array declarator (member or typedef), `idl_type_spec(node)`; for a non-array declarator, `idl_type_spec(idl_strip(idl_type_spec(node), ALIASES|FORWARD))`.
  - Print the alias name when that element is a named typedef: `I2x3 m` needs `sizeof (I2)`. The current fallback would give the innermost `int32_t`, and `print_type(idl_type_spec(m))` would give `sizeof (I2x3)`; both are wrong.
  - `arr_of_seq` (`sizeof (struct X)`) must also fire when the node is an array alias of an anonymous sequence. This is already a bug today: `typedef sequence<long> Q2[2]; struct S { sequence<Q2> y; };` generates `sizeof (dds_sequence_long)`, and the C file does not compile (probe `q/q.idl`). The fix applies in both modes and is a separate commit (§7, commit 3).
  - Legacy mode keeps the innermost-alias logic.
- **Unchanged:** TypeObjects and TypeInfo (`print_type_meta_ser` does not use the descriptor), the C types, `m_size` and `m_align`. **Changed:** ops, `nops`, and the KOF and `m_keys[].m_offset` values after a nested member.

**idlc option `-f legacy-flat-typedef-arrays` (decided, G1).**
- A C-generator option in `libidlc__generator.c:192-204`, next to `cdrstream-desc` (G1). It changes only the ops, which belong to the backend. CMake: `idlc_generate(... FEATURES legacy-flat-typedef-arrays)`, which `Generate.cmake:116-121` maps to `-f`.
  - The precedent `-f legacy-union-member-ids` (`idlc.c:588-591`) is a core option. It is a `bool` field in `pstate->config` (`processor.h:83`), not an `IDL_FLAG_*` bit, because it changes the TypeObject.
  - Plumbing: a field in `struct generator.config`; `generate_descriptor_impl_opts(…, const struct descriptor_opts *)`, with `generate_descriptor_impl` kept as a wrapper with defaults, so the existing tests (`libidlc/tests/test_common.c:45`, `descriptor.c:213`) do not change; `generate_descriptor` (`:3779-3797`) passes the config.
- **What it does:** exactly the old behaviour of `emit_array` and `stash_member_size`: squashed dimensions with the merged element mode, and the innermost element size. A sequence of a typedef'd array still nests at the sequence level and flattens below it, as today.
- **What it leaves alone:** TypeObjects, TypeInfo and TypeMap; the C types; key names and order; the descriptor flags that idlc emits. `FIXED_SIZE`, `FIXED_KEY*`, `KEY_ARRAY_NONPRIM` and `opt_size` are derived from the ops at run time, so they differ between the modes by construction.
- **Scope:** every topic descriptor of one idlc invocation, including ops inlined from included files. Several invocations can mix modes in one application; document that it should be used uniformly.
- **Help text:** "Flatten arrays whose elements are typedef'd arrays into one array in the serializer ops, as Cyclone DDS 11.1 and earlier do. Keeps XCDR2 compatible with those versions, at the cost of compatibility with the XTypes specification, other vendors and Cyclone's dynamic types (xmltype, Python). Type information is not affected." The manual does not list idlc `-f` options, so only `-h` changes.
- No warning in either mode (G7): a default-mode warning would fire forever on correct IDL.

#### 3. Shared infrastructure

- The libidl visitor signal (G2), with a new libidl visitor test file and its CMake registration; libidl has no visitor tests yet.
- `generate_descriptor_impl_opts` and the `descriptor_opts` struct, which later idlc options can reuse.

#### 4. Wire and compatibility analysis

**Data bytes, XCDR2 only.** XCDR1 sample bytes are identical in every combination.

| Writer ↔ reader | Result |
|---|---|
| new idlc default, typebuilder (xmltype, Dynamic Type API, topics from discovered types), Connext, CoreDX | interoperate |
| new default ↔ Cyclone ≤11.1, or new idlc with the option | broken (below) |
| new idlc with the option ↔ ≤11.1 | interoperate |
| new idlc with the option ↔ dynamic types of the same release | interoperate if the dynamic side's descriptor is built with `DDS_TOPIC_DESCRIPTOR_LEGACY_FLAT_TYPEDEF_ARRAYS`, else broken |

- TypeIds are equal in both modes, so the endpoints match and the failure is silent: dropped samples and wrong values.
  - A flattened reader misreads nested `aoa_i` without an error: xmltype gives `{24,1},{2,3},{4,5}` (probe `nested_aoa_i.bin`), as Cyclone did with Connext. It rejects nested `aoa_s`.
  - A nested reader rejects flattened data in the common case, always for a final type whose only member is `aoa_i`. It can misread it when the first inner value happens to look like a valid DHEADER and more bytes follow: an appendable writer `{I2 x1[3]; long extra;}` with `x1[0][0]` = 24 is read by an appendable reader `{I2 x1[3];}` as `{2,3},{4,5},{6,77}` (probe `rev.c`). That needs trailing members, type evolution or variable-length members.
- In mutable types the EMHEADER of such a member changes from length code 4 (NEXTINT) to 5 (ALSO_NEXTINT, `get_length_code_arr`, `dds_cdrstream.c:2540-2553`).
- **Exposure.** A writer without an explicit data representation uses XCDR1 (`dds_ensure_valid_data_representation`, `dds_qos.c:901-955`), unless one of these applies:
  - the type has `@optional` members, appendable or mutable parts, including mutable unions (`DDS_DATA_TYPE_DEFAULTS_TO_XCDR2_MASK`, `dds_data_type_properties.h:47`; `dds_cdrstream.c:1619-1620`, `:1748`, `:1877`);
  - XCDR1 is unsupported for the type, e.g. a union whose enum or bitmask discriminator has USE_DEFAULT (`:1631-1636`), or a DLC outside an XCDR1-delimited scope (`:1878-1879`);
  - `@data_representation(XCDR2)` restricts the type (`libidlc__descriptor.c:3484-3495`);
  - idlc `-x appendable` or `-x mutable` makes unannotated types appendable or mutable.

  Topics and readers allow both representations by default (`dds_qos.c:952`), so every reader is exposed to a remote writer that picks XCDR2, by QoS or because it is another vendor. `@external` does not force XCDR2. C++ (`idl_xcdr2_is_default`, `tree.c:1624-1660`) and Python (`_builder.py:331-350`) use the same rule.
- Discovery and type lookup are unaffected: no built-in IDL has an array of typedef'd arrays. The TypeLookup IDL has typedef'd arrays (EquivalenceHash, NameHash, GuidPrefix_t) only as plain members, whose ops do not change.
- **C descriptors generated by an older idlc keep their flattened ops on the new library**, because those are ordinary `ARR` ops. An application that upgrades only the library stays on the old encoding and cannot exchange XCDR2 for these types with dynamic types or Python of the same release. Hence the release note asks for regeneration.

**Keys and keyhash.**
- An `ARR|SUBTYPE_ARR` key sets `DDS_TOPIC_KEY_ARRAY_NONPRIM` (`dds_cdrstream.c:10083-10088`, `:10396`), so key handling takes the full-traversal paths.
- The XCDR2 key, and with it the keyhash, changes:
  - `typedef octet O2[2]; @key O2 k[2]`: the keyhash input becomes `00000004 01020304` instead of `01020304`. The type stays `FIXED_KEY_XCDR2_KEYHASH`.
  - `aoa_i` as a key: 28 bytes instead of 24.
  - `typedef long I2[2]; @key I2 k[2]`: 16 bytes become 20. The type loses `FIXED_KEY_XCDR2_KEYHASH` and switches to MD5, and it also loses `DDS_TOPIC_FIXED_KEY_XCDR2`, which selects the static 16-byte key buffer in serdata (`dds_serdata_default.c:283`). Every such sample now allocates its key. `FIXED_KEY` (XCDR1) stays.
- The new hash is the one the spec and Connext use.
- The keyhash is always computed from big-endian XCDR2, also for XCDR1 samples (CHANGELOG, "keyhash"), so the change also shows in XCDR1 traffic. Instance identity between old and new Cyclone does not depend on it, though:
  - a receiver computes the key from the payload with its own ops;
  - a received KeyHash is used only for messages without a payload (`ddsi_receive.c:2067-2087`), and only for `FIXED_KEY_XCDR2_KEYHASH` types (`dds_serdata_default.c:552-570`);
  - a Cyclone writer always sends a payload, either the sample or the serialized key (`ddsi_transmit.c`); only other vendors send keyhash-only disposals, and those use the nested form, which the update now decodes correctly.
- So keyed XCDR1 traffic still interoperates, and keyed XCDR2 traffic fails as above.

**Performance.** Keys of these types take the slower key paths. The memcpy path is lost in XCDR2, which is unavoidable, and kept in XCDR1 by A2.

**Printing.** `dds_stream_print_sample` and `print_key` change shape, e.g. `{{{1,2},{3,4},{5,6}}}`, and so does the printed EMHEADER length code.

**C++ (cyclonedds-cxx), separate runtime.** It flattens today, like old C:
- the generator computes "primitive" through array aliases (`idlcxx/src/streamers.c:634`, `:649`);
- the runtime leaves out the DHEADER of an array nested directly in an array (`extended_cdr_v2_ser.cpp:336`).

After this change C++ stays compatible with ≤11.1 and with C built with the option, and is incompatible with new default C, Python after its fix, Connext and CoreDX. Follow-up in cyclonedds-cxx, for the same release (G9):
- a generator fix with `IDL_STRIP_ALIASES|IDL_STRIP_FORWARD`, as `unroll_sequence` (`:557-558`) already does;
- the DHEADER decided in the generated code rather than in the runtime, so that already generated code does not become half fixed;
- an idlcxx `-f legacy-flat-typedef-arrays` with the same name.

Separately, a union in an array of unions loses its DHEADER in C++ (by reading). That is an existing C/C++ XCDR2 incompatibility, independent of this change.

**Python (cyclonedds-python).**
- Its ops come from the C typebuilder (`clayer/pysertype.c:850-861`), and every sample it writes or receives is normalized with them (`:195`, `:296-347`). Received samples are then deserialized by Python itself (`sub.py:193`, `:238`). Its own serializer flattens: `_builder.py:124-125` resolves a typedef to its subtype, and `:126-146` drop the outer header and clear the inner ones.
- With the new libddsc:
  - Python XCDR2 writes of these types normally fail in normalize. Depending on the data they can also pass, and then flattened bytes go on the wire without an error;
  - received nested data is misread, or makes the deserializer raise.
- So the cdds-py fix ships in the same release, and Python has no compatibility mode (G8): it calls the typebuilder without the flag.
  - The fix keeps the outer header and the inner ones when the element resolves to an array. idlpy emits string forward references (`types.array['M.I2', 3]`), so the check must use the resolved type and handle a typedef of a typedef.
  - A minimum-libddsc check needs new infrastructure. Decide whether it is a build-time check (CMake package version) or a run-time one. If the release keeps the 11.x soname, an older library can be picked up without notice.
- Python's own TypeObject builder turns a received nested anonymous array into one multi-dimensional `pt.array` (`_xt_builder.py:755-758`, `:1514`). Its ops then differ from the sender's nested form. This is an edge case, but G3's "follow the TypeObject" does not hold for Python dynamic subscriptions.
- `fuzz/fuzz_sample_deser/generate_idl.py:79-91` builds the XCDR2 seed corpus with cdds-py's serializer. Until cdds-py is fixed, seeds for random types with these arrays are flattened and rejected by normalize. That lowers fuzz quality; it does not break the build.

#### 5. Decision points

All decided on 2026-12-14: reading A and the idlc option with the decision itself (§1), and the recommendations below when you accepted them all:

| Id | Decision |
|---|---|
| G1 | `-f legacy-flat-typedef-arrays`, a C-generator option; `-l cxx` and `-l py` reject it until they implement it. |
| G2 | The libidl visitor signal `IDL_VISIT_ARRAY_ELEMENT`. |
| G3 | An anonymous `PLAIN_ARRAY` of `PLAIN_ARRAY` nests, following the TypeObject. Only an array with several bounds is one array. |
| G4 | A2, the XCDR1 memcpy, in the same series. |
| G5 | `may_fail_construction` and `typebuilder_may_fail_construction` recurse into array elements, in the same commit. |
| G6 | A1, both checks. |
| G7 | No warnings. |
| G8 | cdds-py fixed in lockstep, with a minimum libddsc version. |
| G9 | cyclonedds-cxx fixed for the same release, with the same option name and the DHEADER decided in generated code. |
| G10 | The option is kept through the next major release, documented as only for interoperability with Cyclone ≤11.1, and deprecated then. |

#### 6. Tests

All runs use `LSAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 CYCLONEDDS_URI="<General><Transport>fakeudp</Transport></General>"`.

**cdrstream** (`src/core/ddsc/tests/cdrstream.c`): hand-written ops first, IDL once idlc nests.
- `aoa_i` and `aoa_s` in XCDR1 and XCDR2, native, LE and BE. Expected XCDR2 LE bytes: `aoa_i` `18000000 01000000 … 06000000`; `aoa_s` with `{a,bb},{ccc,dddd},{e,f}` as Connext's payload in §5.3. XCDR1 equals the flattened bytes.
- Normalize with byte swap, read round-trip, skip (an aoa member before a key member, on the optimized key-from-data path), getsize, free with an inner `STR` (LSan), print.
- Keys `O2 k[2]` and `I2 k[2]` with `FLAG_KEY` on both ADRs:
  - extract from data and from a key, XCDR1 to XCDR2, SAMPLE and KEYHASH;
  - keyhash bytes `00000004 01020304`;
  - descriptor flags: `KEY_ARRAY_NONPRIM`, and for `I2 k[2]` neither `FIXED_KEY_XCDR2_KEYHASH` nor `FIXED_KEY_XCDR2`; this pins the `KEY_USE_REGULAR` path that keeps `dds_stream_read_key_impl` away from its abort;
  - KOF offset.
- Try-construct per level, as in §2, including that the containment counts of normalize and read agree.
- An `@optional` member after a nested member in a final struct, in XCDR1, where the MID table is used.
- Mutable container: EMHEADER length code 5.
- Verifier (A1): `SUBTYPE_TC` on `ARR|SUBTYPE_ARR` is rejected; a keyed `ARR|SUBTYPE_ARR` whose inner ADR lacks KEY is rejected; a keyed `ARR|SUBTYPE_SEQ` without an inner KEY still loads.
- `CdrStreamOptimize.idl`: `aoa_i` has `opt_size_xcdr1 > 0` and `opt_size_xcdr2 == 0`; `aoa_s` has 0 for both; `char` + `L2 x[2]` has XCDR1 40.

**Typebuilder** (`typebuilder.c`, `TypeBuilderTypes.idl`).
- New `topic_desc` datapoints:
  - an array of a typedef'd array, with primitive, bounded string, enum and struct elements;
  - a typedef of a typedef (`I2b x[3]`), three levels (`I2x3 x[4]`), and `I2 i[2][2]`;
  - the plain member `I2x3 m` (its outer element size is `sizeof (I2)`);
  - `sequence<I2x3>`, and `typedef sequence<long> Q2[2]; Q2 x[3]`;
  - union cases `I2 a[3]` and `@external I2 a[3]` (no other external array forms, see §2);
  - `@key I2x3 k`, and a struct with `@key Q2 z` used as a non-key member (`nested_collection_key`);
  - `@optional` and `@external` `I2 x[3]`;
  - appendable and mutable containers;
  - `md_i` and `md_s` as controls, which stay one `ARR`.
- Existing datapoints whose ops change: t5 (`tda4 u32[400][500]`), t6 (f11, f12, f13, f17), t22 (f2, f3), t23 (`arr_s2 f1[2]`), t49 (`td49 u4[4]`, the only one that exercises the `arr_of_seq` size of an inner level, in a union case), `TypeBuilderArrayTryConstruct_t` (f12-f15, f18) and `TypeBuilderArrayTcFlatten_s`.
- Existing tests whose expectations change:
  - `array_try_construct_ops` (`:1476`): the flags of f12-f15 and f18 are split over the outer and inner ops;
  - `array_published_forms` (`:1555`): count the inner ADRs, and expect length 2 at each level and `TYPE_TC_DEF` on the inner op. The anonymous nested `PLAIN_ARRAY` nests now;
  - `array_tc_flatten` (`:1640`) becomes `array_tc_nested`: the expected `exp_r` row is the default for the whole inner array. Rename the module `TypeBuilderArrayTcFlatten`, and rewrite the comments in `TypeBuilderTypes.idl` at `:1245-1250` and `:1290-1295`, which say "flattened".
- Try-construct per level from the TypeObject: outer element USE_DEFAULT with alias element DISCARD gives an inner `TYPE_TC_DEF`; alias element USE_DEFAULT gives an inner `SUBTYPE_TC_DEF`; TRIM at the member gives `SUBTYPE_TC_TRIM` on the innermost op only; `@try_construct(TRIM) SA x[3]`.
- `topic_desc` compares idlc in default mode with the typebuilder. Its IDL must not be compiled with the option.

**idlc** (`libidlc/tests/descriptor.c`).
- Ops, `nops` and KOF for the forms above, in both modes.
- In legacy mode, the ops of `I2 x1[3]` equal those of `long x1[3][2]`, as today.
- Legacy-mode TypeInfo and TypeMap are byte-equal to default mode.
- The `sequence<Q2>` case compiles (the `arr_of_seq` fix).
- Tests that change behaviour but not their expectations: the xtest `idlc_test_bounded_str` (`str_arr_t f6[4]`, round-trips XCDR1, XCDR2 and keys through nested BST levels) and `descriptor.c:562` (`arrlong b[5]` inside `@key sub a[2][3]`, now through the key post-pass with `ARR|SUBTYPE_ARR`).

**ddsc, legacy option.** A new `TypeBuilderLegacyArrays.idl`, compiled with `FEATURES legacy-flat-typedef-arrays` in `src/core/ddsc/tests/CMakeLists.txt`. Check the flattened ops, TypeInfo equal to the same IDL compiled normally, equal XCDR1 bytes, and today's XCDR2 bytes (`aoa_i` six ints without DHEADER, `aoa_s` DHEADER 0x32 then six strings).

**Typebuilder, legacy flag (added 2026-12-15).** With `DDS_TOPIC_DESCRIPTOR_LEGACY_FLAT_TYPEDEF_ARRAYS` the typebuilder's ops equal idlc's legacy ops op for op: a legacy `topic_desc` theory over the `TypeBuilderTypes.idl` datapoints compiled a second time with `FEATURES legacy-flat-typedef-arrays` (and `TypeBuilderLegacyArrays.idl`). With the flag the ops equal the typebuilder's at the base commit where practical, XCDR2 bytes are today's, and a dynamic-type writer with the flag and an idlc-legacy reader interoperate in XCDR2. Unknown flags give BAD_PARAMETER; flags 0 equals `dds_create_topic_descriptor`. xmltype with its new option.

**xmltype** (`src/tools/xmltype/tests/typedef_arrays/`, with `xmltype_expect_output` and `-C`).
- `-x 2` dumps of `aoa_i` and `aoa_s` contain the expected DHEADERs; `-x 1` dumps equal today's.
- `.bin` inputs with Connext's payloads decode to the right values; the flattened `aoa_i` `.bin` is rejected.
- A sequence of a typedef'd array (unchanged: BSQ DHEADER 0x17, then inner 0x0f), a union case, a typedef of a typedef, a key member, and the `md_*` controls.

**Manual.** Repeat the §5.3 runs with Connext and CoreDX in the qubuntu24 VM, Cyclone built from the branch, in both directions. Run the cdds-py fuzz harness once Python is fixed.

**Per commit.** Run `check_generated_sources` in commit 4. No static function may become unused in any commit, so that `WERROR=ON` builds (`CMakeLists.txt:67`, `:133`) pass at each step.

#### 7. Commit plan

1. **Test arrays of arrays in cdrstream.** Hand-written `ARR|SUBTYPE_ARR` ops, the cdrstream tests of §6, and A1. Emitted ops do not change.
2. **Mark the elements of key collections in nested structs as key.** `nested_collection_key` tests for a declarator. Changes the ops of keyed array-of-sequence-alias members of structs off the topic-key path; a `topic_desc` datapoint for it. (Any time.)
3. **Size inner sequences of arrays as structs.** The `arr_of_seq` fix in `stash_member_size`, with the `sequence<Q2>` test. Fixes generated C that does not compile today. (Any time.)
4. **Serialize arrays of typedef'd arrays as nested arrays.** One commit, because `topic_desc` compares idlc with the typebuilder:
   - the libidl visitor signal and its test;
   - libidlc `emit_array` and `stash_member_size`, with try-construct per level;
   - typebuilder `TK_ARRAY`, and G5 on both sides;
   - the typebuilder, idlc and `TypeBuilderTypes.idl` changes of §6;
   - the rewritten comments;
   - `docs/dev/xtypes_relnotes.md:99-103`, from "Arrays of typedef'd arrays" on: "Arrays of typedef'd arrays are arrays of arrays: with `USE_DEFAULT` for the outer elements and `DISCARD` for the inner ones, an inner element that cannot be constructed gives the whole inner array its default value.";
   - `CHANGELOG.rst`: remove the last two sentences of the existing try-construct bullet (`:195-200`, "Arrays of typedef'd arrays remain one array …"), and add the bullet below under "Limitations on backwards compatibility".
5. **Add idlc option for flattened typedef'd arrays.** The option, its plumbing, the legacy idlc tests and the ddsc FEATURES test, with its own CHANGELOG bullet.
5b. **Add a flag for flattened typedef'd arrays from type information.** `dds_create_topic_descriptor_with_flags` and `DDS_TOPIC_DESCRIPTOR_LEGACY_FLAT_TYPEDEF_ARRAYS` (dds.h, documented), `ddsi_topic_descriptor_from_type_with_flags`, both in `symbol_export.c`, the typebuilder's legacy branch, the xmltype option, the tests of "Typebuilder, legacy flag" in §6, its own CHANGELOG bullet. Added by the user 2026-12-15, through the API rather than a configuration setting.
6. **Copy XCDR1 arrays of primitive arrays directly.** A2, with the `CdrStreamOptimize.idl` cases. Between commits 4 and 6 the XCDR1 memcpy path for these arrays is missing; no existing test asserts it.
7. **Check typedef'd arrays against the specified bytes.** The xmltype regression directory with hexdumps and the Connext `.bin` inputs.

The visitor signal could be a commit of its own before 4, but it has no user until 4.

**CHANGELOG bullet of commit 4** (draft):

"Regenerate C topic descriptors for types with an array whose element type is a typedef'd array (e.g. `typedef long I2[2]; struct S { I2 x[3]; };`), also as a union case, sequence element or key. Their XCDR2 serialization now follows XTypes 1.3 §7.4.3.5: the outer array has a DHEADER, and so does every inner array whose elements are not primitive. Cyclone DDS 11.1 and earlier, the C++ binding until its matching release, and Python before its matching release flatten these arrays into one, which RTI Connext and TwinOaks CoreDX reject or misread. Type information does not change, so old and new endpoints still match, but in XCDR2 a reader can drop the samples or deliver wrong values. XCDR1 sample bytes do not change; the key hash of keys of such types does. Writers use XCDR2 by default for types with `@optional` members or appendable or mutable parts, and for types restricted to it with `@data_representation`; readers accept both. Descriptors generated by an older idlc keep the old encoding."

Commit 5 adds: "`idlc -f legacy-flat-typedef-arrays` (CMake: `FEATURES legacy-flat-typedef-arrays`) keeps the flattened encoding in generated C, for XCDR2 compatibility with Cyclone DDS 11.1 and earlier. Dynamic types (the Dynamic Type API, XML types, topics built from discovered types, Python) use the new encoding unless the descriptor is built with `DDS_TOPIC_DESCRIPTOR_LEGACY_FLAT_TYPEDEF_ARRAYS`."

**Outside this repository, in the same release:** the cdds-py serializer fix with its minimum libddsc version (required), and the cyclonedds-cxx generator fix with the matching idlcxx option.

#### 8. Risks and open points

- Where idlc and the typebuilder disagree, take the typebuilder as the reference: it is the better built of the two (your remark, 2026-12-14). That applies to the JEQ4 word 3 below and to `nested_collection_key` above, and to any mismatch `topic_desc` turns up while WP-A 4 is written.
- Mixed systems with ≤11.1 that use XCDR2 for these types fail silently. The option and the release note are the only mitigation; there is no detection.
- `@external` union cases of array type: JEQ4 word 3 differs between idlc and the typebuilder for several forms (§2). Harmless today; if a test needs those forms, change idlc to emit what the typebuilder emits.
- Not checked at other vendors: Fast DDS and OpenDDS; sequences of typedef'd arrays, typedef'd arrays as union cases, and typedefs of typedefs (all follow from the same rules).
