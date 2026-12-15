// Copyright(c) 2026 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#include <string.h>

#include "CUnit/Theory.h"
#include "dds/dds.h"
#include "dds/ddsrt/string.h"
#include "dds/ddsi/ddsi_domaingv.h"
#include "ddsi__typewrap.h"
#include "ddsi__xt_impl.h"
#include "test_util.h"
#include "typewrap_common.h"

/* Key rules in the assignability check: the key of the topic type
   identifies instances, a struct with key members elsewhere is compared
   with the rules for ordinary data. */

static const dds_type_consistency_enforcement_qospolicy_t keys_tce = {
  .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION, .ignore_string_bounds = true, .ignore_sequence_bounds = true
};

static void init_named_member (struct xt_struct_member *m, uint32_t id, const char *name, DDS_XTypes_StructMemberFlag flags, struct ddsi_type *type)
{
  *m = (struct xt_struct_member) { .id = id, .flags = DDS_XTypes_TRY_CONSTRUCT1 | flags, .type = type };
  ddsrt_strlcpy (m->detail.name, name, sizeof (m->detail.name));
  ddsi_xt_get_namehash (m->detail.name_hash, m->detail.name);
}

static bool keys_assignable (struct ddsi_domaingv *gv, struct ddsi_type *rd, struct ddsi_type *wr, struct ddsi_non_assignability_reason *reason)
{
  return ddsi_xt_is_assignable_from (gv, &rd->xt, &wr->xt, &keys_tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, reason, DDSI_NONASSIGN_REASON_DETAIL_PATH);
}

/* Checks whether reader type RD is assignable from writer type WR as a
   sequence element and as a non-key member of a mutable, appendable and final
   topic struct. MINIMAL says whether RD and WR have minimal identifiers. */
static void check_outside_topic_key (struct ddsi_domaingv *gv, struct ddsi_type *rd, struct ddsi_type *wr, bool minimal, bool expected)
{
  struct ddsi_type *ts[2] = { rd, wr };
  struct ddsi_type seq[2], seq_top[2], member_top[2];
  struct xt_struct_member seq_member[2], member[2];
  struct ddsi_non_assignability_reason reason;
  for (int i = 0; i < 2; i++)
  {
    init_assignability_sequence (&seq[i], ts[i], 0, minimal);
    init_named_member (&seq_member[i], 1, "s", 0, &seq[i]);
    init_assignability_struct (&seq_top[i], (uint8_t) (100 + i), DDS_XTypes_IS_MUTABLE, 1, &seq_member[i]);
    if (minimal)
      refresh_minimal_struct_id (&seq_top[i]);
  }
  CU_ASSERT_EQ (keys_assignable (gv, &seq_top[0], &seq_top[1], &reason), expected);

  const DDS_XTypes_StructTypeFlag ext[] = { DDS_XTypes_IS_MUTABLE, DDS_XTypes_IS_APPENDABLE, DDS_XTypes_IS_FINAL };
  for (size_t k = 0; k < sizeof (ext) / sizeof (ext[0]); k++)
  {
    for (int i = 0; i < 2; i++)
    {
      init_named_member (&member[i], 1, "e", 0, ts[i]);
      init_assignability_struct (&member_top[i], (uint8_t) (102 + i), ext[k], 1, &member[i]);
      if (minimal)
        refresh_minimal_struct_id (&member_top[i]);
    }
    CU_ASSERT_EQ (keys_assignable (gv, &member_top[0], &member_top[1], &reason), expected);
  }
}

/* Different key sets in a mutable struct whose members all exist on both
   sides. Outside the topic key there is nothing they identify. As the topic
   types the keys differ, and the member that is a key on one side only is
   named in the reason, also if it is a must-understand member. */
CU_Test (ddsc_typewrap, key_set_outside_topic_key, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type int32_type = { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE,
    ._d = DDS_XTypes_TK_INT32, .id.x = { ._d = DDS_XTypes_TK_INT32 } } };
  /* Bit 0: a is a key, bit 1: b is a key, bit 2: b is must-understand */
  static const uint32_t variants[] = { 1, 3, 2, 5, 7 };
  enum { NV = sizeof (variants) / sizeof (variants[0]) };
  struct xt_struct_member em[NV][2];
  struct ddsi_type e[NV];
  for (uint32_t i = 0; i < NV; i++)
  {
    init_named_member (&em[i][0], 1, "a", (variants[i] & 1) ? DDS_XTypes_IS_KEY : 0, &int32_type);
    init_named_member (&em[i][1], 2, "b", ((variants[i] & 2) ? DDS_XTypes_IS_KEY : 0) | ((variants[i] & 4) ? DDS_XTypes_IS_MUST_UNDERSTAND : 0), &int32_type);
    init_assignability_struct (&e[i], (uint8_t) (10 + i), DDS_XTypes_IS_MUTABLE, 2, em[i]);
  }
  /* {@key a; b} against {@key a; @key b}, {a; @key b} against {@key a; b},
     and {@key a; @must_understand b} against {@key a; @key @must_understand b} */
  static const struct { uint32_t x, y; } pairs[] = { { 0, 1 }, { 0, 2 }, { 3, 4 } };
  for (int minimal = 0; minimal < 2; minimal++)
  {
    if (minimal)
    {
      for (uint32_t i = 0; i < NV; i++)
        refresh_minimal_struct_id (&e[i]);
    }
    for (size_t p = 0; p < sizeof (pairs) / sizeof (pairs[0]); p++)
    {
      for (int dir = 0; dir < 2; dir++)
      {
        struct ddsi_type *rd = &e[dir ? pairs[p].y : pairs[p].x], *wr = &e[dir ? pairs[p].x : pairs[p].y];
        check_outside_topic_key (gv, rd, wr, minimal, true);

        struct ddsi_non_assignability_reason reason;
        CU_ASSERT (!keys_assignable (gv, rd, wr, &reason));
        CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_KEY_DIFFERS);
        CU_ASSERT (strstr (reason.path, (pairs[p].x == 0 && pairs[p].y == 2) ? ".a[id=1]" : ".b[id=2]") != NULL);
      }
    }
  }
}

/* A struct without key members that is itself a key member has all its
   members in the key. So {a; b} and {@key a; @key b} have the same key,
   whatever the extensibility of the topic type, while {@key a; b} has
   another one. */
CU_Test (ddsc_typewrap, implicit_key_in_topic_key, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type int32_type = { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE,
    ._d = DDS_XTypes_TK_INT32, .id.x = { ._d = DDS_XTypes_TK_INT32 } } };
  /* Bit 0: a is a key, bit 1: b is a key */
  static const uint32_t variants[] = { 0, 3, 1 };
  enum { NV = sizeof (variants) / sizeof (variants[0]) };
  struct xt_struct_member pm[NV][2];
  struct ddsi_type p[NV];
  for (uint32_t i = 0; i < NV; i++)
  {
    init_named_member (&pm[i][0], 1, "a", (variants[i] & 1) ? DDS_XTypes_IS_KEY : 0, &int32_type);
    init_named_member (&pm[i][1], 2, "b", (variants[i] & 2) ? DDS_XTypes_IS_KEY : 0, &int32_type);
    init_assignability_struct (&p[i], (uint8_t) (20 + i), DDS_XTypes_IS_MUTABLE, 2, pm[i]);
  }
  const DDS_XTypes_StructTypeFlag ext[] = { DDS_XTypes_IS_MUTABLE, DDS_XTypes_IS_APPENDABLE, DDS_XTypes_IS_FINAL };
  for (int minimal = 0; minimal < 2; minimal++)
  {
    if (minimal)
    {
      for (uint32_t i = 0; i < NV; i++)
        refresh_minimal_struct_id (&p[i]);
    }
    for (size_t k = 0; k < sizeof (ext) / sizeof (ext[0]); k++)
    {
      for (uint32_t x = 0; x < NV; x++)
      {
        for (uint32_t y = 0; y < NV; y++)
        {
          struct xt_struct_member tm[2];
          struct ddsi_type t[2];
          init_named_member (&tm[0], 1, "p", DDS_XTypes_IS_KEY, &p[x]);
          init_named_member (&tm[1], 1, "p", DDS_XTypes_IS_KEY, &p[y]);
          for (int i = 0; i < 2; i++)
          {
            init_assignability_struct (&t[i], (uint8_t) (30 + i), ext[k], 1, &tm[i]);
            if (minimal)
              refresh_minimal_struct_id (&t[i]);
          }
          /* Only the last variant has a key different from the others */
          const bool same_key = (x == NV - 1) == (y == NV - 1);
          struct ddsi_non_assignability_reason reason;
          CU_ASSERT_EQ (keys_assignable (gv, &t[0], &t[1], &reason), same_key);
          if (!same_key)
          {
            CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_KEY_DIFFERS);
            CU_ASSERT (strstr (reason.path, ".p[id=1].b[id=2]") != NULL);
          }
        }
      }
    }
  }
}

/* Inherited key members of a struct outside the topic key are as ordinary
   as its own: a base with keys {a, b} against one with keys {a} where both
   have a and b, and against one that has only a. As the topic types, the
   keys differ. */
CU_Test (ddsc_typewrap, inherited_key_outside_topic_key, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type int32_type = { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE,
    ._d = DDS_XTypes_TK_INT32, .id.x = { ._d = DDS_XTypes_TK_INT32 } } };
  /* Bases {@key a; b}, {@key a; @key b} and {@key a}, each with a derived
     struct that adds c */
  enum { NV = 3 };
  struct xt_struct_member bm[NV][2], dm[NV];
  struct ddsi_type base[NV], der[NV];
  for (int i = 0; i < NV; i++)
  {
    init_named_member (&bm[i][0], 1, "a", DDS_XTypes_IS_KEY, &int32_type);
    init_named_member (&bm[i][1], 2, "b", i == 1 ? DDS_XTypes_IS_KEY : 0, &int32_type);
    init_assignability_struct (&base[i], (uint8_t) (40 + i), DDS_XTypes_IS_MUTABLE, i == 2 ? 1 : 2, bm[i]);
    init_named_member (&dm[i], 3, "c", 0, &int32_type);
    init_assignability_struct (&der[i], (uint8_t) (43 + i), DDS_XTypes_IS_MUTABLE, 1, &dm[i]);
    der[i].xt._u.structure.base_type = &base[i];
  }
  static const struct { int x, y; } pairs[] = { { 0, 1 }, { 2, 1 } };
  for (int minimal = 0; minimal < 2; minimal++)
  {
    if (minimal)
    {
      for (int i = 0; i < NV; i++)
      {
        refresh_minimal_struct_id (&base[i]);
        refresh_minimal_struct_id (&der[i]);
      }
    }
    for (size_t p = 0; p < sizeof (pairs) / sizeof (pairs[0]); p++)
    {
      for (int dir = 0; dir < 2; dir++)
      {
        struct ddsi_type *rd = &der[dir ? pairs[p].y : pairs[p].x], *wr = &der[dir ? pairs[p].x : pairs[p].y];
        tprintf ("inherited_key_outside_topic_key: minimal %d rd %d wr %d\n", minimal, (int) (rd - der), (int) (wr - der));
        check_outside_topic_key (gv, rd, wr, minimal, true);

        struct ddsi_non_assignability_reason reason;
        CU_ASSERT (!keys_assignable (gv, rd, wr, &reason));
        CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_KEY_DIFFERS);
        CU_ASSERT (strstr (reason.path, "b[id=2]") != NULL);
      }
    }
  }
}

/* A struct without keys that is a key member has all its members in the
   key, those of its bases included. With mutable types, only the key path
   can see that the writer's base has a member the reader lacks: the
   ordinary rules accept it. As a sequence element, the same struct is not
   in the key, and the pair is assignable. */
CU_Test (ddsc_typewrap, keyless_base_chain_in_topic_key, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type int32_type = { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE,
    ._d = DDS_XTypes_TK_INT32, .id.x = { ._d = DDS_XTypes_TK_INT32 } } };
  /* 0: the reader, 1: the writer, whose base has a member extra. Index 2
     and 3 are the same without bases: {p; q} and {p; extra; q}. */
  struct xt_struct_member bm[2][2], dm[2], fm[2][3];
  struct ddsi_type base[2], der[2], flat[2];
  for (int i = 0; i < 2; i++)
  {
    init_named_member (&bm[i][0], 1, "p", 0, &int32_type);
    init_named_member (&bm[i][1], 3, "extra", 0, &int32_type);
    init_assignability_struct (&base[i], (uint8_t) (50 + i), DDS_XTypes_IS_MUTABLE, i == 0 ? 1 : 2, bm[i]);
    init_named_member (&dm[i], 2, "q", 0, &int32_type);
    init_assignability_struct (&der[i], (uint8_t) (52 + i), DDS_XTypes_IS_MUTABLE, 1, &dm[i]);
    der[i].xt._u.structure.base_type = &base[i];
    init_named_member (&fm[i][0], 1, "p", 0, &int32_type);
    init_named_member (&fm[i][i == 0 ? 1 : 2], 2, "q", 0, &int32_type);
    if (i == 1)
      init_named_member (&fm[i][1], 3, "extra", 0, &int32_type);
    init_assignability_struct (&flat[i], (uint8_t) (54 + i), DDS_XTypes_IS_MUTABLE, i == 0 ? 2 : 3, fm[i]);
  }
  for (int minimal = 0; minimal < 2; minimal++)
  {
    if (minimal)
    {
      for (int i = 0; i < 2; i++)
      {
        refresh_minimal_struct_id (&base[i]);
        refresh_minimal_struct_id (&der[i]);
        refresh_minimal_struct_id (&flat[i]);
      }
    }
    for (int form = 0; form < 2; form++)
    {
      struct ddsi_type *ts[2] = { form ? &flat[0] : &der[0], form ? &flat[1] : &der[1] };
      struct xt_struct_member em[2][2], seq_member[2];
      struct ddsi_type e[2], seq[2], seq_top[2];
      for (int i = 0; i < 2; i++)
      {
        init_named_member (&em[i][0], 1, "k", DDS_XTypes_IS_KEY, ts[i]);
        init_named_member (&em[i][1], 2, "v", 0, &int32_type);
        init_assignability_struct (&e[i], (uint8_t) (56 + i), DDS_XTypes_IS_MUTABLE, 2, em[i]);
        if (minimal)
          refresh_minimal_struct_id (&e[i]);
        init_assignability_sequence (&seq[i], &e[i], 0, minimal);
        init_named_member (&seq_member[i], 1, "s", 0, &seq[i]);
        init_assignability_struct (&seq_top[i], (uint8_t) (58 + i), DDS_XTypes_IS_MUTABLE, 1, &seq_member[i]);
        if (minimal)
          refresh_minimal_struct_id (&seq_top[i]);
      }
      for (int dir = 0; dir < 2; dir++)
      {
        struct ddsi_non_assignability_reason reason;
        CU_ASSERT (!keys_assignable (gv, &e[dir], &e[1 - dir], &reason));
        CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_KEY_DIFFERS);
        CU_ASSERT (strstr (reason.path, ".k[id=1]") != NULL);
        CU_ASSERT (strstr (reason.detail, "extra[id=3]") != NULL);
        CU_ASSERT (keys_assignable (gv, &seq_top[dir], &seq_top[1 - dir], &reason));
      }
    }
  }
}

/* A recursive struct as a key member, with keys {a} on one side and {a, b}
   on the other: the key differs, whatever the extensibility of the struct.
   For the final pair the key path must refuse it by itself, because the
   relaxed interpretation of strong assignability ignores key flags in the
   minimal identifiers it compares. Outside the topic key, as a sequence
   element, the mutable pair is assignable, and so is the final pair in the
   relaxed interpretation; the strict one requires equal minimal
   identifiers for the final pair. The identifiers of these types are
   complete hashes, so the minimal ones are derived. */
CU_Test (ddsc_typewrap, recursive_key_member_set, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type int32_type = { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE,
    ._d = DDS_XTypes_TK_INT32, .id.x = { ._d = DDS_XTypes_TK_INT32 } } };
  const DDS_XTypes_StructTypeFlag ext[] = { DDS_XTypes_IS_MUTABLE, DDS_XTypes_IS_FINAL };
  for (size_t k = 0; k < sizeof (ext) / sizeof (ext[0]); k++)
  {
    /* 0: {@key a; b; sequence<self> kids}, 1: the same with @key b */
    struct xt_struct_member rm[2][3], tm[2];
    struct ddsi_type r[2], kids[2], t[2];
    for (int i = 0; i < 2; i++)
    {
      init_named_member (&rm[i][0], 1, "a", DDS_XTypes_IS_KEY, &int32_type);
      init_named_member (&rm[i][1], 2, "b", i == 1 ? DDS_XTypes_IS_KEY : 0, &int32_type);
      init_assignability_sequence (&kids[i], &r[i], 0, false);
      init_named_member (&rm[i][2], 3, "kids", 0, &kids[i]);
      init_assignability_struct (&r[i], (uint8_t) (64 + i), ext[k], 3, rm[i]);
      init_named_member (&tm[i], 1, "k", DDS_XTypes_IS_KEY, &r[i]);
      init_assignability_struct (&t[i], (uint8_t) (66 + i), DDS_XTypes_IS_MUTABLE, 1, &tm[i]);
    }
    for (int dir = 0; dir < 2; dir++)
    {
      tprintf ("recursive_key_member_set: ext %d rd %d\n", (int) k, dir);
      struct ddsi_non_assignability_reason reason;
      CU_ASSERT (!keys_assignable (gv, &t[dir], &t[1 - dir], &reason));
      CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_KEY_DIFFERS);
      CU_ASSERT (strstr (reason.path, ".k[id=1].b[id=2]") != NULL);
      struct ddsi_type seq[2], seq_top[2];
      struct xt_struct_member seq_member[2];
      for (int i = 0; i < 2; i++)
      {
        init_assignability_sequence (&seq[i], &r[i == 0 ? dir : 1 - dir], 0, false);
        init_named_member (&seq_member[i], 1, "s", 0, &seq[i]);
        init_assignability_struct (&seq_top[i], (uint8_t) (68 + i), DDS_XTypes_IS_MUTABLE, 1, &seq_member[i]);
      }
      CU_ASSERT (keys_assignable (gv, &seq_top[0], &seq_top[1], &reason));
      const bool final = ext[k] == DDS_XTypes_IS_FINAL;
      CU_ASSERT_EQ (ddsi_xt_is_assignable_from (gv, &seq_top[0].xt, &seq_top[1].xt, &keys_tce, DDSI_STRONG_ASSIGNABILITY_STRICT, &reason, 0), !final);
      if (final)
        CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_WR_TYPE_NOT_DELIMITED);
    }
  }
}

/* The key annotation of a union discriminator matters only if the union
   is the topic type. As a sequence element, unions that differ only in it
   are assignable; as the topic type, the key differs, whichever side has
   the key. */
CU_Test (ddsc_typewrap, discriminator_key_flag_outside_topic_key, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type int32_type = { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE,
    ._d = DDS_XTypes_TK_INT32, .id.x = { ._d = DDS_XTypes_TK_INT32 } } };
  int32_t label = 1;
  struct xt_union_member cases[2];
  struct ddsi_type u[2];
  for (int i = 0; i < 2; i++)
  {
    /* 0: the discriminator is a key, 1: it is not */
    cases[i] = (struct xt_union_member) { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT1,
      .label_seq = { ._length = 1, ._maximum = 1, ._buffer = &label }, .type = &int32_type };
    ddsrt_strlcpy (cases[i].detail.name, "a", sizeof (cases[i].detail.name));
    ddsi_xt_get_namehash (cases[i].detail.name_hash, cases[i].detail.name);
    u[i] = (struct ddsi_type) { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_COMPLETE,
      ._d = DDS_XTypes_TK_UNION, ._u.union_type = { .flags = DDS_XTypes_IS_MUTABLE,
        .disc_type = &int32_type, .disc_flags = DDS_XTypes_TRY_CONSTRUCT1 | (i == 0 ? DDS_XTypes_IS_KEY : 0),
        .members = { .length = 1, .seq = &cases[i] } } } };
    init_test_hash_id (&u[i].xt.id, (uint8_t) (60 + i));
  }
  for (int minimal = 0; minimal < 2; minimal++)
  {
    if (minimal)
    {
      for (int i = 0; i < 2; i++)
        refresh_minimal_struct_id (&u[i]);
    }
    for (int dir = 0; dir < 2; dir++)
    {
      struct ddsi_type *ts[2] = { &u[dir], &u[1 - dir] };
      struct ddsi_type seq[2], seq_top[2];
      struct xt_struct_member seq_member[2];
      for (int i = 0; i < 2; i++)
      {
        init_assignability_sequence (&seq[i], ts[i], 0, minimal);
        init_named_member (&seq_member[i], 1, "s", 0, &seq[i]);
        init_assignability_struct (&seq_top[i], (uint8_t) (62 + i), DDS_XTypes_IS_MUTABLE, 1, &seq_member[i]);
        if (minimal)
          refresh_minimal_struct_id (&seq_top[i]);
      }
      struct ddsi_non_assignability_reason reason;
      CU_ASSERT (keys_assignable (gv, &seq_top[0], &seq_top[1], &reason));
      CU_ASSERT (!keys_assignable (gv, ts[0], ts[1], &reason));
      CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_KEY_DIFFERS);
    }
  }
}

/* A reader must know the must-understand members of the writer. An
   optional one counts too, except in a mutable type, where the flag travels
   with the member and the reader drops the samples that have it. With the
   XTypes 1.3 rules, the default, a non-optional must-understand member of
   the reader must also exist in the writer; with the 1.4 Beta 1 rules, it
   may be missing and gets its default value. An optional one of the reader
   may be missing with either. Checked as topic types and in every position
   outside the topic key. */
CU_Test (ddsc_typewrap, must_understand_known_to_reader, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type int32_type = { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE,
    ._d = DDS_XTypes_TK_INT32, .id.x = { ._d = DDS_XTypes_TK_INT32 } } };
  /* {a}, {a; @must_understand b} and {a; @optional @must_understand b} */
  enum { A, AB, AOPTB, NV };
  static const DDS_XTypes_StructMemberFlag b_flags[NV] = {
    [AB] = DDS_XTypes_IS_MUST_UNDERSTAND,
    [AOPTB] = DDS_XTypes_IS_MUST_UNDERSTAND | DDS_XTypes_IS_OPTIONAL
  };
  /* Whether mutable and appendable types match, with the 1.3 rules and with
     the 1.4 Beta 1 rules */
  static const struct { int rd, wr; bool mutable_ok[2], appendable_ok[2]; } pairs[] = {
    { A, AB, { false, false }, { false, false } },
    { AB, A, { false, true }, { false, true } },
    { A, AOPTB, { true, true }, { false, false } },
    { AOPTB, A, { true, true }, { true, true } }
  };
  const DDS_XTypes_StructTypeFlag ext[] = { DDS_XTypes_IS_MUTABLE, DDS_XTypes_IS_APPENDABLE };
  for (size_t k = 0; k < sizeof (ext) / sizeof (ext[0]); k++)
  {
    struct xt_struct_member em[NV][2];
    struct ddsi_type e[NV];
    for (int i = 0; i < NV; i++)
    {
      init_named_member (&em[i][0], 1, "a", 0, &int32_type);
      init_named_member (&em[i][1], 2, "b", b_flags[i], &int32_type);
      init_assignability_struct (&e[i], (uint8_t) (10 + i), ext[k], (i == A) ? 1 : 2, em[i]);
    }
    for (int minimal = 0; minimal < 2; minimal++)
    {
      if (minimal)
      {
        for (int i = 0; i < NV; i++)
          refresh_minimal_struct_id (&e[i]);
      }
      for (size_t p = 0; p < sizeof (pairs) / sizeof (pairs[0]); p++)
      {
        for (int rules = 0; rules < 2; rules++)
        {
          gv->config.assignability_rules = rules ? DDSI_ASSIGNABILITY_RULES_XTYPES_1_4_BETA1 : DDSI_ASSIGNABILITY_RULES_XTYPES_1_3;
          const bool expected = (ext[k] == DDS_XTypes_IS_MUTABLE) ? pairs[p].mutable_ok[rules] : pairs[p].appendable_ok[rules];
          tprintf ("must_understand_known_to_reader: ext %d minimal %d rd %d wr %d rules %s\n", (int) k, minimal, pairs[p].rd, pairs[p].wr, rules ? "1.4" : "1.3");
          struct ddsi_non_assignability_reason reason;
          CU_ASSERT_EQ (keys_assignable (gv, &e[pairs[p].rd], &e[pairs[p].wr], &reason), expected);
          if (!expected)
          {
            CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_STRUCT_MUST_UNDERSTAND);
            CU_ASSERT (strstr (reason.path, ".b[id=2]") != NULL);
          }
          check_outside_topic_key (gv, &e[pairs[p].rd], &e[pairs[p].wr], minimal, expected);
        }
      }
    }
  }

  /* A key member that is missing on one side is reported as a key
     difference, also if it is a must-understand member, with either rules:
     {@key a} against {@key a; @key @must_understand b} */
  struct xt_struct_member km[2][2];
  struct ddsi_type k[2];
  for (int i = 0; i < 2; i++)
  {
    init_named_member (&km[i][0], 1, "a", DDS_XTypes_IS_KEY, &int32_type);
    init_named_member (&km[i][1], 2, "b", DDS_XTypes_IS_KEY | DDS_XTypes_IS_MUST_UNDERSTAND, &int32_type);
    init_assignability_struct (&k[i], (uint8_t) (20 + i), DDS_XTypes_IS_MUTABLE, (uint32_t) (1 + i), km[i]);
  }
  for (int rules = 0; rules < 2; rules++)
  {
    gv->config.assignability_rules = rules ? DDSI_ASSIGNABILITY_RULES_XTYPES_1_4_BETA1 : DDSI_ASSIGNABILITY_RULES_XTYPES_1_3;
    for (int dir = 0; dir < 2; dir++)
    {
      struct ddsi_non_assignability_reason reason;
      CU_ASSERT (!keys_assignable (gv, &k[dir], &k[!dir], &reason));
      CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_KEY_DIFFERS);
      CU_ASSERT (strstr (reason.path, ".b[id=2]") != NULL);
    }
  }
}
