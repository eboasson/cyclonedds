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
  return ddsi_xt_is_assignable_from (gv, &rd->xt, &wr->xt, &keys_tce, reason, DDSI_NONASSIGN_REASON_DETAIL_PATH);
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
