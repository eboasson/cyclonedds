// Copyright(c) 2026 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "CUnit/Theory.h"
#include "dds/dds.h"
#include "dds/ddsrt/heap.h"
#include "dds/ddsrt/string.h"
#include "dds/ddsi/ddsi_domaingv.h"
#include "dds/ddsi/ddsi_typelib.h"
#include "ddsi__typelib.h"
#include "ddsi__typewrap.h"
#include "ddsi__xt_impl.h"
#include "test_util.h"
#include "typewrap_common.h"
#include "XSpaceMinimalEquivalence.h"
#include "XSpaceMinimalEquivalenceLabels.h"
#include "XSpaceMinimalEquivalenceFlags.h"
#include "XSpaceMinimalEquivalenceFlagsLegacy.h"

/* Erased minimal identifiers: the minimal identifiers of types with the
   differences that do not affect strong assignability left out */

#define ERASE_FLAGS DDSI_XT_ERASE_TYPE_FLAGS
#define ERASE_FLAGS_ALIASES (DDSI_XT_ERASE_TYPE_FLAGS | DDSI_XT_ERASE_ALIASES)
#define ERASE_ALL (DDSI_XT_ERASE_TYPE_FLAGS | DDSI_XT_ERASE_ALIASES | DDSI_XT_ERASE_MEMBER_NAMES)
#define ERASE_LABELS (DDSI_XT_ERASE_UNION_LABEL_ORDER | DDSI_XT_ERASE_DEFAULT_MEMBER_LABELS)
#define ERASE_FLAGS_LABELS (ERASE_FLAGS | ERASE_LABELS)
#define ERASE_ALL_LABELS (ERASE_ALL | ERASE_LABELS)
#define ERASE_RELAXED (ERASE_ALL_LABELS | DDSI_XT_ERASE_KEY_MU_FLAGS)

/* A topic type from XSpaceMinimalEquivalence.idl, as registered in the
   type library: its minimal definition, from the minimal type object, and
   its complete one */
struct me_type {
  dds_entity_t topic;
  const struct xt_type *minimal, *complete;
};

static void me_type_init (struct me_type *t, const dds_topic_descriptor_t *desc)
{
  char name[100];
  t->topic = dds_create_topic (typewrap_participant, desc, create_unique_topic_name ("ddsc_typewrap_equivalence", name, sizeof (name)), NULL, NULL);
  CU_ASSERT_GT_FATAL (t->topic, 0);
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  ddsi_typeinfo_t *type_info = ddsi_typeinfo_deser (desc->type_information.data, desc->type_information.sz);
  CU_ASSERT_NEQ_FATAL (type_info, NULL);
  const struct ddsi_type *minimal = ddsi_type_lookup (gv, ddsi_typeinfo_minimal_typeid (type_info));
  const struct ddsi_type *complete = ddsi_type_lookup (gv, ddsi_typeinfo_complete_typeid (type_info));
  CU_ASSERT_NEQ_FATAL (minimal, NULL);
  CU_ASSERT_NEQ_FATAL (complete, NULL);
  CU_ASSERT_EQ_FATAL (minimal->xt.kind, DDSI_TYPEID_KIND_MINIMAL);
  CU_ASSERT_EQ_FATAL (complete->xt.kind, DDSI_TYPEID_KIND_COMPLETE);
  t->minimal = &minimal->xt;
  t->complete = &complete->xt;
  ddsi_typeinfo_free (type_info);
}

static void me_type_fini (struct me_type *t)
{
  CU_ASSERT_EQ (dds_delete (t->topic), DDS_RETCODE_OK);
}

/* The type of member N of struct XT, with aliases */
static const struct xt_type *me_member (const struct xt_type *xt, uint32_t n)
{
  CU_ASSERT_EQ_FATAL (xt->_d, DDS_XTypes_TK_STRUCTURE);
  CU_ASSERT_GT_FATAL (xt->_u.structure.members.length, n);
  return &xt->_u.structure.members.seq[n].type->xt;
}

static void get_erased (const struct xt_type *xt, uint32_t erase, struct DDS_XTypes_TypeIdentifier *ti)
{
  memset (ti, 0, sizeof (*ti));
  CU_ASSERT_EQ_FATAL (ddsi_xt_get_erased_minimal_typeid_impl (xt, ti, erase), DDS_RETCODE_OK);
}

static int compare_erased (const struct xt_type *a, const struct xt_type *b, uint32_t erase)
{
  struct DDS_XTypes_TypeIdentifier ia, ib;
  get_erased (a, erase, &ia);
  get_erased (b, erase, &ib);
  const int cmp = ddsi_typeid_compare_impl (&ia, &ib);
  ddsi_typeid_fini_impl (&ia);
  ddsi_typeid_fini_impl (&ib);
  return cmp;
}

static bool erased_equal (const struct xt_type *a, const struct xt_type *b, uint32_t erase)
{
  return compare_erased (a, b, erase) == 0;
}

static bool erased_equals_id (const struct xt_type *xt, uint32_t erase, const struct DDS_XTypes_TypeIdentifier *expected)
{
  struct DDS_XTypes_TypeIdentifier ti;
  get_erased (xt, erase, &ti);
  const bool eq = ddsi_typeid_compare_impl (&ti, expected) == 0;
  ddsi_typeid_fini_impl (&ti);
  return eq;
}

static bool literal_equal (const struct xt_type *a, const struct xt_type *b)
{
  return ddsi_typeid_compare_impl (&a->id.x, &b->id.x) == 0;
}

static void init_member (struct xt_struct_member *m, uint32_t id, const char *name, struct ddsi_type *type)
{
  *m = (struct xt_struct_member) { .id = id, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = type };
  ddsrt_strlcpy (m->detail.name, name, sizeof (m->detail.name));
  ddsi_xt_get_namehash (m->detail.name_hash, name);
}

static void init_union_member (struct xt_union_member *m, uint32_t id, const char *name, struct ddsi_type *type, int32_t *label)
{
  *m = (struct xt_union_member) { .id = id, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = type,
    .label_seq = { ._length = 1, ._maximum = 1, ._buffer = label } };
  ddsrt_strlcpy (m->detail.name, name, sizeof (m->detail.name));
  ddsi_xt_get_namehash (m->detail.name_hash, name);
}

/* Nestedness and automatic member ids are left out of erased identifiers;
   the extensibility is kept */
CU_Test (ddsc_typewrap, erased_minimal_id_type_flags, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_type integer = { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE,
    ._d = DDS_XTypes_TK_INT32, .id.x._d = DDS_XTypes_TK_INT32 } };
  const DDS_XTypes_StructTypeFlag struct_flags[] = {
    DDS_XTypes_IS_FINAL, DDS_XTypes_IS_FINAL | DDS_XTypes_IS_NESTED,
    DDS_XTypes_IS_FINAL | DDS_XTypes_IS_AUTOID_HASH, DDS_XTypes_IS_APPENDABLE
  };
  enum { N_FLAGS = sizeof (struct_flags) / sizeof (struct_flags[0]) };
  struct xt_struct_member smember;
  init_member (&smember, 1, "x", &integer);
  int32_t label = 1;
  struct xt_union_member umember;
  init_union_member (&umember, 1, "x", &integer, &label);
  struct ddsi_type s[N_FLAGS], u[N_FLAGS];
  for (uint32_t i = 0; i < N_FLAGS; i++)
  {
    init_assignability_struct (&s[i], (uint8_t) (1 + i), struct_flags[i], 1, &smember);
    refresh_minimal_struct_id (&s[i]);
    /* minimal, as if received, so that the identifier covers the flags */
    u[i] = (struct ddsi_type) { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_MINIMAL, ._d = DDS_XTypes_TK_UNION,
      ._u.union_type = { .flags = struct_flags[i], .disc_type = &integer, .disc_flags = DDS_XTypes_TRY_CONSTRUCT1,
        .members = { .length = 1, .seq = &umember } } } };
    ddsi_xt_get_typeid_impl (&u[i].xt, &u[i].xt.id.x, DDSI_TYPEID_KIND_MINIMAL);
  }
  for (uint32_t i = 1; i < N_FLAGS; i++)
  {
    CU_ASSERT (!literal_equal (&s[0].xt, &s[i].xt));
    CU_ASSERT (!literal_equal (&u[0].xt, &u[i].xt));
    /* Appendable is the last entry */
    const bool equal = i + 1 < N_FLAGS;
    CU_ASSERT_EQ (erased_equal (&s[0].xt, &s[i].xt, ERASE_FLAGS), equal);
    CU_ASSERT_EQ (erased_equal (&u[0].xt, &u[i].xt, ERASE_FLAGS), equal);
    /* Erasing other things does not erase the flags */
    CU_ASSERT (!erased_equal (&s[0].xt, &s[i].xt, DDSI_XT_ERASE_ALIASES | DDSI_XT_ERASE_MEMBER_NAMES));
    CU_ASSERT (!erased_equal (&u[0].xt, &u[i].xt, DDSI_XT_ERASE_ALIASES | DDSI_XT_ERASE_MEMBER_NAMES));
  }
  /* Masking the flags gives the identifier of the type without them */
  CU_ASSERT (erased_equals_id (&s[1].xt, ERASE_FLAGS, &s[0].xt.id.x));
  CU_ASSERT (erased_equals_id (&u[2].xt, ERASE_FLAGS, &u[0].xt.id.x));
  for (uint32_t i = 0; i < N_FLAGS; i++)
  {
    ddsi_typeid_fini_impl (&s[i].xt.id.x);
    ddsi_typeid_fini_impl (&u[i].xt.id.x);
  }

  /* The same for the generated types, minimal and complete, with the flags
     in the minimal type objects of the first of each pair, as idlc
     generates them with -f legacy-minimal-type-flags */
  struct me_type on1, on2, oh1, oh2, ou1, ou2;
  me_type_init (&on1, &MEFlagsLegacy_ON1_desc);
  me_type_init (&on2, &MEFlags_ON2_desc);
  me_type_init (&oh1, &MEFlagsLegacy_OH1_desc);
  me_type_init (&oh2, &MEFlags_OH2_desc);
  me_type_init (&ou1, &MEFlagsLegacy_OU1_desc);
  me_type_init (&ou2, &MEFlags_OU2_desc);
  const struct me_type *pairs[][2] = { { &on1, &on2 }, { &oh1, &oh2 }, { &ou1, &ou2 } };
  for (size_t i = 0; i < sizeof (pairs) / sizeof (pairs[0]); i++)
  {
    const struct me_type *a = pairs[i][0], *b = pairs[i][1];
    CU_ASSERT (!literal_equal (a->minimal, b->minimal));
    CU_ASSERT (!literal_equal (me_member (a->minimal, 0), me_member (b->minimal, 0)));
    CU_ASSERT (!erased_equal (a->minimal, b->minimal, DDSI_XT_ERASE_ALIASES | DDSI_XT_ERASE_MEMBER_NAMES));
    CU_ASSERT (erased_equal (a->minimal, b->minimal, ERASE_FLAGS));
    CU_ASSERT (erased_equal (a->complete, b->complete, ERASE_FLAGS));
    CU_ASSERT (erased_equal (a->minimal, b->complete, ERASE_FLAGS));
    CU_ASSERT (erased_equal (me_member (a->minimal, 0), me_member (b->complete, 0), ERASE_FLAGS));
    /* The type without the flags has the identifier that is published */
    CU_ASSERT (erased_equals_id (a->minimal, ERASE_FLAGS, &b->minimal->id.x));
  }
  me_type_fini (&on1);
  me_type_fini (&on2);
  me_type_fini (&oh1);
  me_type_fini (&oh2);
  me_type_fini (&ou1);
  me_type_fini (&ou2);
}

/* idlc and the library leave nestedness and automatic member ids out of the
   minimal type objects they derive from a complete definition, so types
   that differ only in these have the same minimal identifier. The
   complete identifiers differ. */
CU_Test (ddsc_typewrap, minimal_ids_without_type_flags, .init = typewrap_init, .fini = typewrap_fini)
{
  /* the type with the flag is the first of the pair (H1), or the type of
     its first member (ON1, OH1, OU1); N1 and UN1 are nested, and so have no
     topic descriptor */
  static const struct {
    const dds_topic_descriptor_t *a, *b;
    bool in_member;
  } pairs[] = {
    { &MEFlags_H1_desc, &MEFlags_H2_desc, false },
    { &MEFlags_ON1_desc, &MEFlags_ON2_desc, true },
    { &MEFlags_OH1_desc, &MEFlags_OH2_desc, true },
    { &MEFlags_OU1_desc, &MEFlags_OU2_desc, true }
  };
  for (size_t i = 0; i < sizeof (pairs) / sizeof (pairs[0]); i++)
  {
    struct me_type a, b;
    me_type_init (&a, pairs[i].a);
    me_type_init (&b, pairs[i].b);
    CU_ASSERT (literal_equal (a.minimal, b.minimal));
    CU_ASSERT (!literal_equal (a.complete, b.complete));
    /* the library derives the same from the complete definition */
    struct DDS_XTypes_TypeIdentifier emitted;
    ddsi_xt_get_typeid_impl (a.complete, &emitted, DDSI_TYPEID_KIND_MINIMAL);
    CU_ASSERT_EQ (ddsi_typeid_compare_impl (&emitted, &b.minimal->id.x), 0);
    ddsi_typeid_fini_impl (&emitted);
    /* the complete definition keeps the flag, also in the type library */
    const struct xt_type *xa = pairs[i].in_member ? me_member (a.complete, 0) : a.complete;
    const uint16_t flags = (xa->_d == DDS_XTypes_TK_STRUCTURE) ? xa->_u.structure.flags : xa->_u.union_type.flags;
    CU_ASSERT_NEQ (flags & (DDS_XTypes_IS_NESTED | DDS_XTypes_IS_AUTOID_HASH), 0);
    me_type_fini (&a);
    me_type_fini (&b);
  }
}

static const dds_topic_descriptor_t *no_erasure_descs[] = {
  /* nothing to erase in these with only the type flags erased */
  &MEFlags_ON1_desc, &MEFlags_OH1_desc, &MEFlags_H1_desc, &MEFlags_OU1_desc,
  &MEAlias_A2_desc, &MEAlias_AP2_desc, &MEAlias_SQ2_desc, &MEAlias_OAA2_desc, &MEAlias_ARR2_desc,
  &MEAlias_T2_desc, &MEAlias_OT2_desc, &MEAlias_WA_desc, &MEAlias_WB_desc, &MEAlias_OWB_desc,
  &MEAlias_S1_desc, &MEAlias_NS1_desc, &MEAlias_XA_desc, &MEAlias_XB_desc, &MEAlias_OXB_desc,
  &MEScc_M1_desc, &MEScc_M2_desc, &MEScc_N1_desc, &MEScc_N2_desc, &MEScc_OM_desc, &MEScc_ON_desc,
  &MENames_PA_desc, &MENames_SeqA_desc, &MENames_DirA_desc, &MENames_OUA_desc, &MENames_SeqC_desc,
  &MEMixed_U_desc, &MEMixed_R_desc, &MEMixed_S1_desc, &MEMixed_S2_desc, &MEMixed_Mixed_desc,
  &MELabels_S2_desc, &MELabels_Q2_desc, &MELabels_SD2_desc, &MELabels_S3_desc, &MELabels_SR2_desc,
  &MEKeys_OK1_desc, &MEKeys_OK2_desc, &MEKeys_OKD1_desc, &MEKeys_ORK_desc, &MEKeys_TK1_desc
};

/* Without anything to erase, the erased identifier is the one that is
   published: it is derived the same way, including those of SCCs, also
   from a minimal definition that has a stored identifier and from a
   complete definition */
CU_Test (ddsc_typewrap, erased_id_equals_emitted_id, .init = typewrap_init, .fini = typewrap_fini)
{
  for (size_t i = 0; i < sizeof (no_erasure_descs) / sizeof (no_erasure_descs[0]); i++)
  {
    struct me_type t;
    me_type_init (&t, no_erasure_descs[i]);
    struct DDS_XTypes_TypeIdentifier emitted;
    ddsi_xt_get_typeid_impl (t.complete, &emitted, DDSI_TYPEID_KIND_MINIMAL);
    CU_ASSERT_EQ (ddsi_typeid_compare_impl (&emitted, &t.minimal->id.x), 0);
    ddsi_typeid_fini_impl (&emitted);
    const bool ok = erased_equals_id (t.minimal, ERASE_FLAGS, &t.minimal->id.x) &&
      erased_equals_id (t.complete, ERASE_FLAGS, &t.minimal->id.x);
    if (!ok)
      printf ("%s: erased identifier differs from the published one\n", no_erasure_descs[i]->m_typename);
    CU_ASSERT (ok);
    me_type_fini (&t);
  }

  /* The types of an SCC are ordered by name, so the one with a long member
     is the first in M1/M2 and the second in N1/N2 */
  struct me_type m1, n2;
  me_type_init (&m1, &MEScc_M1_desc);
  me_type_init (&n2, &MEScc_N2_desc);
  CU_ASSERT_EQ_FATAL (m1.minimal->id.x._d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
  CU_ASSERT_EQ_FATAL (n2.minimal->id.x._d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
  CU_ASSERT_EQ (m1.minimal->id.x._u.sc_component_id.scc_index, 1);
  CU_ASSERT_EQ (n2.minimal->id.x._u.sc_component_id.scc_index, 2);
  me_type_fini (&m1);
  me_type_fini (&n2);
}

/* A received collection that has a type object keeps its hash identifier:
   the erased identifier is then derived from its minimal type object,
   whether the definition is minimal or complete */
CU_Test (ddsc_typewrap, erased_id_hash_identified_collection, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_type integer = { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE,
    ._d = DDS_XTypes_TK_INT32, .id.x._d = DDS_XTypes_TK_INT32 } };
  struct xt_struct_member value;
  init_member (&value, 1, "value", &integer);
  struct ddsi_type element[2], sequence[2], outer[2];
  struct xt_struct_member outer_member[2];
  for (uint8_t i = 0; i < 2; i++)
  {
    const bool minimal = i == 0;
    const ddsi_typeid_kind_t kind = minimal ? DDSI_TYPEID_KIND_MINIMAL : DDSI_TYPEID_KIND_COMPLETE;
    init_assignability_struct (&element[i], i, DDS_XTypes_IS_FINAL, 1, &value);
    ddsi_xt_get_typeid_impl (&element[i].xt, &element[i].xt.id.x, kind);
    element[i].xt.kind = kind;
    struct DDS_XTypes_TypeObject object = {0};
    const DDS_XTypes_CommonCollectionElement common = {
      .element_flags = DDS_XTypes_TRY_CONSTRUCT1, .type = element[i].xt.id.x
    };
    if (minimal)
    {
      object._d = DDS_XTypes_EK_MINIMAL;
      object._u.minimal._d = DDS_XTypes_TK_SEQUENCE;
      object._u.minimal._u.sequence_type.element.common = common;
    }
    else
    {
      object._d = DDS_XTypes_EK_COMPLETE;
      object._u.complete._d = DDS_XTypes_TK_SEQUENCE;
      object._u.complete._u.sequence_type.element.common = common;
    }
    sequence[i] = (struct ddsi_type) { .refc = 1, .xt = { .kind = kind, ._d = DDS_XTypes_TK_SEQUENCE,
      ._u.seq.c = { .element_flags = common.element_flags, .element_type = &element[i] } } };
    CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&object, &sequence[i].xt.id), DDS_RETCODE_OK);
    init_member (&outer_member[i], 1, "s", &sequence[i]);
    init_assignability_struct (&outer[i], (uint8_t) (10 + i), DDS_XTypes_IS_FINAL, 1, &outer_member[i]);
  }
  CU_ASSERT_EQ_FATAL (sequence[0].xt.id.x._d, DDS_XTypes_EK_MINIMAL);
  CU_ASSERT (erased_equals_id (&sequence[0].xt, ERASE_FLAGS, &sequence[0].xt.id.x));
  CU_ASSERT (erased_equals_id (&sequence[1].xt, ERASE_FLAGS, &sequence[0].xt.id.x));
  CU_ASSERT (erased_equal (&sequence[0].xt, &sequence[1].xt, ERASE_ALL));
  CU_ASSERT (erased_equal (&outer[0].xt, &outer[1].xt, ERASE_FLAGS));
  CU_ASSERT (erased_equal (&outer[0].xt, &outer[1].xt, ERASE_ALL));
  for (uint8_t i = 0; i < 2; i++)
    ddsi_typeid_fini_impl (&element[i].xt.id.x);
}

static const dds_topic_descriptor_t *all_descs[] = {
  &MEFlags_ON1_desc, &MEFlags_ON2_desc, &MEFlags_N2_desc, &MEFlags_OH1_desc, &MEFlags_OH2_desc,
  &MEFlags_H1_desc, &MEFlags_H2_desc, &MEFlags_OU1_desc, &MEFlags_OU2_desc, &MEFlags_UN2_desc,
  &MEFlagsLegacy_ON1_desc, &MEFlagsLegacy_OH1_desc, &MEFlagsLegacy_H1_desc, &MEFlagsLegacy_OU1_desc,
  &MEAlias_A1_desc, &MEAlias_A2_desc, &MEAlias_AP1_desc, &MEAlias_AP2_desc, &MEAlias_SQ1_desc, &MEAlias_SQ2_desc,
  &MEAlias_OAA1_desc, &MEAlias_OAA2_desc, &MEAlias_ARR1_desc, &MEAlias_ARR2_desc,
  &MEAlias_T1_desc, &MEAlias_T2_desc, &MEAlias_OT1_desc, &MEAlias_OT2_desc,
  &MEAlias_RA_desc, &MEAlias_RB_desc, &MEAlias_WA_desc, &MEAlias_WB_desc, &MEAlias_ORB_desc, &MEAlias_OWB_desc,
  &MEAlias_S1_desc, &MEAlias_NS1_desc, &MEAlias_I1_desc, &MEAlias_NI1_desc,
  &MEAlias_XA_desc, &MEAlias_XB_desc, &MEAlias_OXB_desc,
  &MEScc_M1_desc, &MEScc_M2_desc, &MEScc_N1_desc, &MEScc_N2_desc, &MEScc_OM_desc, &MEScc_ON_desc,
  &MENames_PA_desc, &MENames_PB_desc, &MENames_SeqA_desc, &MENames_SeqB_desc, &MENames_DirA_desc, &MENames_DirB_desc,
  &MENames_UA_desc, &MENames_UB_desc, &MENames_OUA_desc, &MENames_OUB_desc, &MENames_PC_desc, &MENames_SeqC_desc,
  &MEMixed_U_desc, &MEMixed_R_desc, &MEMixed_S1_desc, &MEMixed_S2_desc, &MEMixed_Mixed_desc,
  &MELabels_S1_desc, &MELabels_S2_desc, &MELabels_Q1_desc, &MELabels_Q2_desc, &MELabels_SD1_desc, &MELabels_SD2_desc,
  &MELabels_S3_desc, &MELabels_SR1_desc, &MELabels_SR2_desc,
  &MEKeys_OK0_desc, &MEKeys_OK1_desc, &MEKeys_OK2_desc, &MEKeys_OKD0_desc, &MEKeys_OKD1_desc,
  &MEKeys_RK1_desc, &MEKeys_RK2_desc, &MEKeys_ORK_desc, &MEKeys_ORN_desc, &MEKeys_TK1_desc
};

/* The erased identifier of a type is the same whether it is derived from
   the minimal definition, which may have stored identifiers and a stored
   order of the types in an SCC, or from the complete one */
CU_Test (ddsc_typewrap, erased_id_complete_vs_minimal_kind, .init = typewrap_init, .fini = typewrap_fini)
{
  const uint32_t masks[] = { ERASE_FLAGS, ERASE_FLAGS_ALIASES, ERASE_ALL, ERASE_FLAGS_LABELS, ERASE_ALL_LABELS, ERASE_RELAXED };
  for (size_t i = 0; i < sizeof (all_descs) / sizeof (all_descs[0]); i++)
  {
    struct me_type t;
    me_type_init (&t, all_descs[i]);
    for (size_t m = 0; m < sizeof (masks) / sizeof (masks[0]); m++)
    {
      bool ok = erased_equal (t.minimal, t.complete, masks[m]);
      /* Also with a member as the root, which for a two-type SCC is the
         other type */
      if (t.minimal->_d == DDS_XTypes_TK_STRUCTURE)
        ok = ok && erased_equal (me_member (t.minimal, 0), me_member (t.complete, 0), masks[m]);
      if (!ok)
        printf ("%s: erase %"PRIu32": minimal and complete differ\n", all_descs[i]->m_typename, masks[m]);
      CU_ASSERT (ok);
    }
    me_type_fini (&t);
  }

  /* Unions with the labels of a member in another order, or with labels on
     the default member: the minimal definition of one and the complete
     definition of the other */
  const dds_topic_descriptor_t *label_pairs[][2] = {
    { &MELabels_S1_desc, &MELabels_S2_desc }, { &MELabels_Q1_desc, &MELabels_Q2_desc },
    { &MELabels_SD1_desc, &MELabels_SD2_desc }, { &MELabels_SR1_desc, &MELabels_SR2_desc }
  };
  for (size_t i = 0; i < sizeof (label_pairs) / sizeof (label_pairs[0]); i++)
  {
    struct me_type a, b;
    me_type_init (&a, label_pairs[i][0]);
    me_type_init (&b, label_pairs[i][1]);
    CU_ASSERT (!erased_equal (a.minimal, b.complete, ERASE_ALL));
    CU_ASSERT (erased_equal (a.minimal, b.complete, ERASE_FLAGS_LABELS));
    CU_ASSERT (erased_equal (a.complete, b.minimal, ERASE_FLAGS_LABELS));
    CU_ASSERT (erased_equal (me_member (a.minimal, 0), me_member (b.complete, 0), ERASE_ALL_LABELS));
    me_type_fini (&a);
    me_type_fini (&b);
  }
}

/* The order of the types in an SCC is as in the published identifiers, so
   the names of the types in a multi-type SCC count. Erased aliases do not
   change it, and neither does the type the identifier is derived for. */
CU_Test (ddsc_typewrap, erased_scc_order, .init = typewrap_init, .fini = typewrap_fini)
{
  struct me_type m1, m2, n1, ra, rb, wa;
  me_type_init (&m1, &MEScc_M1_desc);
  me_type_init (&m2, &MEScc_M2_desc);
  me_type_init (&n1, &MEScc_N1_desc);
  me_type_init (&ra, &MEAlias_RA_desc);
  me_type_init (&rb, &MEAlias_RB_desc);
  me_type_init (&wa, &MEAlias_WA_desc);

  /* M2 and N1 are the types with only a sequence member, but in M1/M2 that
     type sorts last and in N1/N2 first */
  CU_ASSERT (!literal_equal (m2.minimal, n1.minimal));
  CU_ASSERT (!erased_equal (m2.minimal, n1.minimal, ERASE_ALL));
  CU_ASSERT (!erased_equal (m2.complete, n1.complete, ERASE_ALL));
  CU_ASSERT (!erased_equal (m1.minimal, m2.minimal, ERASE_ALL));

  /* RA and WA differ only in an alias */
  CU_ASSERT (!literal_equal (ra.minimal, wa.minimal));
  CU_ASSERT (!erased_equal (ra.minimal, wa.minimal, ERASE_FLAGS));
  CU_ASSERT (erased_equal (ra.minimal, wa.minimal, ERASE_FLAGS_ALIASES));
  CU_ASSERT (erased_equal (ra.complete, wa.minimal, ERASE_FLAGS_ALIASES));
  CU_ASSERT (erased_equal (ra.minimal, wa.complete, ERASE_FLAGS_ALIASES));

  /* RA rooted at RA and at RB: the same component and the same order */
  const struct xt_type *roots[][2] = { { ra.minimal, rb.minimal }, { ra.complete, rb.complete } };
  for (size_t i = 0; i < sizeof (roots) / sizeof (roots[0]); i++)
  {
    for (uint32_t e = 0; e < 2; e++)
    {
      struct DDS_XTypes_TypeIdentifier ia, ib;
      get_erased (roots[i][0], e ? ERASE_FLAGS_ALIASES : ERASE_FLAGS, &ia);
      get_erased (roots[i][1], e ? ERASE_FLAGS_ALIASES : ERASE_FLAGS, &ib);
      CU_ASSERT_EQ_FATAL (ia._d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
      CU_ASSERT_EQ_FATAL (ib._d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
      CU_ASSERT_EQ (memcmp (ia._u.sc_component_id.sc_component_id._u.hash, ib._u.sc_component_id.sc_component_id._u.hash,
                            sizeof (ia._u.sc_component_id.sc_component_id._u.hash)), 0);
      CU_ASSERT_EQ (ia._u.sc_component_id.scc_length, 2);
      CU_ASSERT_EQ (ia._u.sc_component_id.scc_index, 1);
      CU_ASSERT_EQ (ib._u.sc_component_id.scc_index, 2);
      ddsi_typeid_fini_impl (&ia);
      ddsi_typeid_fini_impl (&ib);
    }
  }

  me_type_fini (&m1);
  me_type_fini (&m2);
  me_type_fini (&n1);
  me_type_fini (&ra);
  me_type_fini (&rb);
  me_type_fini (&wa);

  /* A recursive union with the labels of a member out of order is derived
     anew, not from its stored identifier, and gets the identifier of the
     sorted form */
  struct me_type sr1, sr2;
  me_type_init (&sr1, &MELabels_SR1_desc);
  me_type_init (&sr2, &MELabels_SR2_desc);
  const struct xt_type *r1 = me_member (sr1.minimal, 0), *r2 = me_member (sr2.minimal, 0);
  CU_ASSERT_EQ_FATAL (r1->id.x._d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
  CU_ASSERT_EQ_FATAL (r2->id.x._d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
  CU_ASSERT (!literal_equal (r1, r2));
  CU_ASSERT (!erased_equal (r1, r2, ERASE_ALL));
  CU_ASSERT (erased_equals_id (r1, ERASE_FLAGS_LABELS, &r2->id.x));
  CU_ASSERT (erased_equals_id (me_member (sr1.complete, 0), ERASE_FLAGS_LABELS, &r2->id.x));
  CU_ASSERT (erased_equals_id (sr1.minimal, ERASE_FLAGS_LABELS, &sr2.minimal->id.x));
  me_type_fini (&sr1);
  me_type_fini (&sr2);
}

/* The labels of a union member form a set, and labels on the default member
   select it anyway: the order of the labels and the labels on the default
   member are left out of erased identifiers, the set of labels is not */
CU_Test (ddsc_typewrap, union_label_order_equivalence, .init = typewrap_init, .fini = typewrap_fini)
{
  struct me_type s1, s2, q1, q2, sd1, sd2, s3;
  me_type_init (&s1, &MELabels_S1_desc);
  me_type_init (&s2, &MELabels_S2_desc);
  me_type_init (&q1, &MELabels_Q1_desc);
  me_type_init (&q2, &MELabels_Q2_desc);
  me_type_init (&sd1, &MELabels_SD1_desc);
  me_type_init (&sd2, &MELabels_SD2_desc);
  me_type_init (&s3, &MELabels_S3_desc);

  /* A final struct and a sequence of the union with unsorted labels and
     with sorted labels. That the published identifiers differ depends on
     idlc keeping the labels in the order of declaration. */
  const struct me_type *order_pairs[][2] = { { &s1, &s2 }, { &q1, &q2 } };
  for (size_t i = 0; i < sizeof (order_pairs) / sizeof (order_pairs[0]); i++)
  {
    const struct me_type *a = order_pairs[i][0], *b = order_pairs[i][1];
    CU_ASSERT (!literal_equal (a->minimal, b->minimal));
    CU_ASSERT (!literal_equal (me_member (a->minimal, 0), me_member (b->minimal, 0)));
    CU_ASSERT (!erased_equal (a->minimal, b->minimal, ERASE_ALL | DDSI_XT_ERASE_DEFAULT_MEMBER_LABELS));
    CU_ASSERT (erased_equal (a->minimal, b->minimal, DDSI_XT_ERASE_UNION_LABEL_ORDER));
    CU_ASSERT (erased_equal (a->complete, b->complete, ERASE_FLAGS_LABELS));
    CU_ASSERT (erased_equal (me_member (a->minimal, 0), me_member (b->minimal, 0), ERASE_ALL_LABELS));
    /* Sorted is the published form */
    CU_ASSERT (erased_equals_id (a->minimal, ERASE_FLAGS_LABELS, &b->minimal->id.x));
    CU_ASSERT (erased_equals_id (b->minimal, ERASE_FLAGS_LABELS, &b->minimal->id.x));
  }

  /* {case 1: default: a; case 2: b} and {default: a; case 2: b} */
  CU_ASSERT (!literal_equal (sd1.minimal, sd2.minimal));
  CU_ASSERT (!erased_equal (sd1.minimal, sd2.minimal, ERASE_ALL | DDSI_XT_ERASE_UNION_LABEL_ORDER));
  CU_ASSERT (erased_equal (sd1.minimal, sd2.minimal, DDSI_XT_ERASE_DEFAULT_MEMBER_LABELS));
  CU_ASSERT (erased_equal (sd1.complete, sd2.minimal, ERASE_ALL_LABELS));
  CU_ASSERT (erased_equals_id (sd1.minimal, ERASE_FLAGS_LABELS, &sd2.minimal->id.x));

  /* Another set of labels is another type */
  CU_ASSERT (!erased_equal (s1.minimal, s3.minimal, ERASE_ALL_LABELS));
  CU_ASSERT (!erased_equal (s2.minimal, s3.minimal, ERASE_ALL_LABELS));
  CU_ASSERT (!erased_equal (s1.complete, s3.minimal, ERASE_ALL_LABELS));

  /* In strict mode the published identifiers must be equal, and these are
     not. With another set of labels, the unions themselves differ. */
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  const dds_type_consistency_enforcement_qospolicy_t tce = { .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION };
  const struct {
    const struct me_type *rd, *wr;
    enum ddsi_non_assignability_code code;
  } strict_pairs[] = {
    { &s2, &s1, DDSI_NONASSIGN_WR_TYPE_NOT_DELIMITED }, { &s1, &s2, DDSI_NONASSIGN_WR_TYPE_NOT_DELIMITED },
    { &q2, &q1, DDSI_NONASSIGN_WR_TYPE_NOT_DELIMITED }, { &sd2, &sd1, DDSI_NONASSIGN_WR_TYPE_NOT_DELIMITED },
    { &s3, &s1, DDSI_NONASSIGN_MISSING_CASE }
  };
  ddsrt_mutex_lock (&gv->typelib_lock);
  for (size_t i = 0; i < sizeof (strict_pairs) / sizeof (strict_pairs[0]); i++)
  {
    struct ddsi_non_assignability_reason reason;
    CU_ASSERT (!ddsi_xt_is_assignable_from (gv, strict_pairs[i].rd->minimal, strict_pairs[i].wr->minimal, &tce,
                                            DDSI_STRONG_ASSIGNABILITY_STRICT, &reason, 0));
    CU_ASSERT_EQ (reason.code, strict_pairs[i].code);
  }
  ddsrt_mutex_unlock (&gv->typelib_lock);

  me_type_fini (&s1);
  me_type_fini (&s2);
  me_type_fini (&q1);
  me_type_fini (&q2);
  me_type_fini (&sd1);
  me_type_fini (&sd2);
  me_type_fini (&s3);

  /* The order is that of the labels as stored in a type object, a signed
     int32, also for an unsigned discriminator */
  struct ddsi_type uinteger = { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE,
    ._d = DDS_XTypes_TK_UINT32, .id.x._d = DDS_XTypes_TK_UINT32 } };
  int32_t labels[2][2] = { { 1, INT32_MIN }, { INT32_MIN, 1 } };
  struct xt_union_member umember[2];
  struct ddsi_type u[2];
  for (uint32_t i = 0; i < 2; i++)
  {
    init_union_member (&umember[i], 1, "x", &uinteger, labels[i]);
    umember[i].label_seq._length = umember[i].label_seq._maximum = 2;
    u[i] = (struct ddsi_type) { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_COMPLETE, ._d = DDS_XTypes_TK_UNION,
      ._u.union_type = { .flags = DDS_XTypes_IS_FINAL, .disc_type = &uinteger, .disc_flags = DDS_XTypes_TRY_CONSTRUCT1,
        .members = { .length = 1, .seq = &umember[i] } } } };
    ddsi_xt_get_typeid_impl (&u[i].xt, &u[i].xt.id.x, DDSI_TYPEID_KIND_MINIMAL);
    u[i].xt.kind = DDSI_TYPEID_KIND_MINIMAL;
  }
  CU_ASSERT (!literal_equal (&u[0].xt, &u[1].xt));
  CU_ASSERT (erased_equals_id (&u[0].xt, ERASE_FLAGS_LABELS, &u[1].xt.id.x));
  CU_ASSERT (erased_equals_id (&u[1].xt, ERASE_FLAGS_LABELS, &u[1].xt.id.x));
  /* The labels in the type itself are not changed */
  CU_ASSERT_EQ (labels[0][0], 1);
  CU_ASSERT_EQ (labels[0][1], INT32_MIN);
  for (uint32_t i = 0; i < 2; i++)
    ddsi_typeid_fini_impl (&u[i].xt.id.x);
}

/* Without all definitions there is no erased identifier */
CU_Test (ddsc_typewrap, erased_id_missing_definition, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_type missing = { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_MINIMAL, ._d = DDS_XTypes_TK_NONE } };
  missing.xt.id.x._d = DDS_XTypes_EK_MINIMAL;
  missing.xt.id.x._u.equivalence_hash[0] = 1;
  CU_ASSERT_FATAL (ddsi_xt_missing_definition (&missing.xt));
  struct ddsi_type alias = { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_MINIMAL, ._d = DDS_XTypes_TK_ALIAS,
    ._u.alias = { .related_type = &missing } } };
  alias.xt.id.x._d = DDS_XTypes_EK_MINIMAL;
  alias.xt.id.x._u.equivalence_hash[0] = 2;
  struct xt_struct_member members[2];
  init_member (&members[0], 1, "direct", &missing);
  init_member (&members[1], 2, "aliased", &alias);
  struct ddsi_type s[2], seq;
  init_assignability_sequence (&seq, &missing, 0, true);
  for (uint32_t i = 0; i < 2; i++)
  {
    init_assignability_struct (&s[i], (uint8_t) (3 + i), DDS_XTypes_IS_FINAL, 1, &members[i]);
    s[i].xt.kind = DDSI_TYPEID_KIND_MINIMAL;
  }
  const struct xt_type *xts[] = { &missing.xt, &s[0].xt, &s[1].xt, &seq.xt };
  for (size_t i = 0; i < sizeof (xts) / sizeof (xts[0]); i++)
  {
    struct DDS_XTypes_TypeIdentifier ti = {0};
    CU_ASSERT_EQ (ddsi_xt_get_erased_minimal_typeid_impl (xts[i], &ti, ERASE_ALL), DDS_RETCODE_BAD_PARAMETER);
    CU_ASSERT_EQ (ti._d, DDS_XTypes_TK_NONE);
  }
}

/* The minimal identifiers that idlc and the library derive for some types
   are those of idlc 11.1, except for types with nestedness or automatic
   member ids in a struct or union, which the minimal type objects now leave
   out. The latter have the identifiers of the same types without these
   (the values of ON2 and OH2), and with -f legacy-minimal-type-flags those
   of idlc 11.1. A change in these breaks matching with older versions in
   strict mode, so it should be deliberate. The types contain no recursion
   and no unions with unsorted labels, whose identifiers are expected to
   change for other reasons. */
struct pinned_id {
  const dds_topic_descriptor_t *desc;
  uint8_t hash[14];
  bool legacy; /* the library derives another minimal identifier */
};

CU_Test (ddsc_typewrap, minimal_ids_pinned, .init = typewrap_init, .fini = typewrap_fini)
{
  static const struct pinned_id pinned[] = {
    { &MEFlags_ON1_desc, { 0xc0, 0x9d, 0xef, 0xcb, 0xa2, 0xfb, 0x73, 0x90, 0x06, 0x94, 0xf9, 0xf6, 0x5b, 0xe4 }, false },
    { &MEFlags_ON2_desc, { 0xc0, 0x9d, 0xef, 0xcb, 0xa2, 0xfb, 0x73, 0x90, 0x06, 0x94, 0xf9, 0xf6, 0x5b, 0xe4 }, false },
    { &MEFlags_OH1_desc, { 0xee, 0x3b, 0x11, 0x24, 0x54, 0x71, 0x0d, 0x19, 0x05, 0x93, 0xda, 0x3f, 0x00, 0x8b }, false },
    { &MEFlags_OH2_desc, { 0xee, 0x3b, 0x11, 0x24, 0x54, 0x71, 0x0d, 0x19, 0x05, 0x93, 0xda, 0x3f, 0x00, 0x8b }, false },
    { &MEFlagsLegacy_ON1_desc, { 0x62, 0x97, 0xd3, 0x8e, 0x55, 0x5d, 0xf6, 0x8f, 0x08, 0xa9, 0xb2, 0x73, 0xa9, 0x66 }, true },
    { &MEFlagsLegacy_ON2_desc, { 0xc0, 0x9d, 0xef, 0xcb, 0xa2, 0xfb, 0x73, 0x90, 0x06, 0x94, 0xf9, 0xf6, 0x5b, 0xe4 }, false },
    { &MEFlagsLegacy_OH1_desc, { 0x0c, 0x6d, 0xd5, 0xfc, 0x59, 0xfa, 0xcb, 0xc6, 0xc8, 0xc6, 0x31, 0x7c, 0xe0, 0x69 }, true },
    { &MEFlagsLegacy_OH2_desc, { 0xee, 0x3b, 0x11, 0x24, 0x54, 0x71, 0x0d, 0x19, 0x05, 0x93, 0xda, 0x3f, 0x00, 0x8b }, false },
    { &MEAlias_AP1_desc, { 0x8c, 0xa5, 0xef, 0xee, 0x04, 0x19, 0x25, 0x74, 0x36, 0x0c, 0x88, 0x39, 0xc0, 0xe3 }, false },
    { &MEAlias_AP2_desc, { 0x59, 0x4a, 0x49, 0x19, 0xd7, 0x35, 0xfb, 0x45, 0xc9, 0x52, 0xdd, 0x06, 0x5d, 0x4e }, false },
    { &MENames_SeqA_desc, { 0xd5, 0xae, 0xb5, 0x44, 0x04, 0x3a, 0x2d, 0x66, 0x07, 0xf9, 0xf5, 0xdc, 0xaf, 0xca }, false },
    { &MEMixed_U_desc, { 0x01, 0xf3, 0xf4, 0x69, 0x1a, 0xe9, 0xbf, 0x7e, 0xa6, 0xcc, 0xe3, 0x1b, 0xc2, 0x46 }, false },
    { &MEMixed_Flat_desc, { 0x75, 0x00, 0xbb, 0x4f, 0x69, 0xff, 0xcd, 0xdc, 0xd6, 0x7a, 0x27, 0xf0, 0x2b, 0xdd }, false }
  };
  for (size_t i = 0; i < sizeof (pinned) / sizeof (pinned[0]); i++)
  {
    ddsi_typeinfo_t *type_info = ddsi_typeinfo_deser (pinned[i].desc->type_information.data, pinned[i].desc->type_information.sz);
    CU_ASSERT_NEQ_FATAL (type_info, NULL);
    const ddsi_typeid_t *published = ddsi_typeinfo_minimal_typeid (type_info);
    CU_ASSERT_EQ_FATAL (published->x._d, DDS_XTypes_EK_MINIMAL);
    CU_ASSERT_EQ (memcmp (published->x._u.equivalence_hash, pinned[i].hash, sizeof (pinned[i].hash)), 0);

    /* The library derives the same from the complete definition, except
       for code generated with -f legacy-minimal-type-flags */
    struct me_type t;
    me_type_init (&t, pinned[i].desc);
    struct DDS_XTypes_TypeIdentifier emitted;
    ddsi_xt_get_typeid_impl (t.complete, &emitted, DDSI_TYPEID_KIND_MINIMAL);
    CU_ASSERT_EQ (ddsi_typeid_compare_impl (&emitted, &published->x) != 0, pinned[i].legacy);
    ddsi_typeid_fini_impl (&emitted);
    me_type_fini (&t);
    ddsi_typeinfo_free (type_info);
  }
}

/* Checks whether the topic types of DESC1 and DESC2 are assignable in both
   directions, in the strict and in the relaxed interpretation of strong
   assignability, and the reason if not. If LEGACY_FLAGS1, DESC1 has
   nestedness or automatic member ids in its minimal type objects, which
   the library leaves out when it derives a minimal identifier from the
   complete definition of DESC1, so that the strict interpretation accepts
   the pair where it uses that definition. Endpoint matching does not use
   a complete definition in the strict interpretation if the minimal
   identifier derived from it differs from the announced one. */
static void check_strong_assignability_mode (const dds_topic_descriptor_t *desc1, const dds_topic_descriptor_t *desc2, bool ignore_member_names, bool legacy_flags1, bool strict, bool relaxed)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  const dds_type_consistency_enforcement_qospolicy_t tce = {
    .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION, .ignore_member_names = ignore_member_names
  };
  struct me_type t[2];
  me_type_init (&t[0], desc1);
  me_type_init (&t[1], desc2);
  ddsrt_mutex_lock (&gv->typelib_lock);
  for (int dir = 0; dir < 2; dir++)
  {
    const struct me_type *rd = &t[dir], *wr = &t[1 - dir];
    /* Minimal definitions, and one of them complete */
    const struct xt_type *operands[][2] = {
      { rd->minimal, wr->minimal }, { rd->complete, wr->minimal }, { rd->minimal, wr->complete }
    };
    for (size_t k = 0; k < sizeof (operands) / sizeof (operands[0]); k++)
    {
      enum ddsi_non_assignability_code strict_code = DDSI_NONASSIGN_ASSIGNABLE;
      for (int mode = 0; mode < 2; mode++)
      {
        const enum ddsi_strong_assignability sa = mode ? DDSI_STRONG_ASSIGNABILITY_RELAXED : DDSI_STRONG_ASSIGNABILITY_STRICT;
        const bool complete1 = (operands[k][0] == t[0].complete || operands[k][1] == t[0].complete);
        const bool expected = mode ? relaxed : (strict || (legacy_flags1 && complete1));
        struct ddsi_non_assignability_reason reason;
        const bool result = ddsi_xt_is_assignable_from (gv, operands[k][0], operands[k][1], &tce, sa, &reason, DDSI_NONASSIGN_REASON_DETAIL_PATH);
        if (result != expected)
          printf ("%s <= %s (%zu) %s: %s (%s)\n", rd->minimal == operands[k][0] ? "minimal" : "complete", wr->minimal == operands[k][1] ? "minimal" : "complete",
                  k, mode ? "relaxed" : "strict", result ? "accepted" : "rejected", reason.detail);
        CU_ASSERT_EQ (result, expected);
        if (result)
          continue;
        if (mode == 0)
        {
          strict_code = reason.code;
          /* The detail says whether the relaxed interpretation would accept
             the pair */
          if (relaxed)
            CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_WR_TYPE_NOT_DELIMITED);
          CU_ASSERT_EQ (reason.equal_if_relaxed, relaxed);
          CU_ASSERT_EQ (strstr (reason.detail, "relaxed strong assignability would ignore") != NULL, relaxed);
        }
        else
        {
          /* A difference that the relaxed interpretation does not erase is
             reported as in the strict one */
          if (!strict)
            CU_ASSERT_EQ (reason.code, strict_code);
          CU_ASSERT (!reason.equal_if_relaxed);
          if (reason.code == DDSI_NONASSIGN_WR_TYPE_NOT_DELIMITED)
            CU_ASSERT (strstr (reason.detail, "also after erasure") != NULL);
        }
      }
    }
  }
  ddsrt_mutex_unlock (&gv->typelib_lock);
  me_type_fini (&t[0]);
  me_type_fini (&t[1]);
}

/* Strong assignability, which applies where the writer's type is not
   delimited, in its strict and relaxed interpretation. Each pair of topic
   types has the same members, but a final type in a strong position differs
   in something that relaxed strong assignability may ignore. Pairs that the
   relaxed interpretation must reject have relaxed false. */
CU_TheoryDataPoints (ddsc_typewrap, strong_assignability_mode) = {
  CU_DataPoints (const dds_topic_descriptor_t *,
    /* nestedness and automatic member ids, in code generated with
       -f legacy-minimal-type-flags */
    &MEFlagsLegacy_ON1_desc, &MEFlagsLegacy_OH1_desc, &MEFlagsLegacy_OU1_desc,
    /* the same without that option: the minimal identifiers are equal */
    &MEFlags_ON1_desc, &MEFlags_OH1_desc, &MEFlags_OU1_desc,
    /* union labels in another order, labels on the default member */
    &MELabels_S1_desc, &MELabels_Q1_desc, &MELabels_SD1_desc, &MELabels_SR1_desc,
    /* aliases */
    &MEAlias_AP1_desc, &MEAlias_SQ1_desc, &MEAlias_OT1_desc, &MEAlias_ORB_desc,
    /* member names, ignored and not */
    &MENames_SeqB_desc, &MENames_DirB_desc, &MENames_OUB_desc, &MENames_SeqB_desc, &MENames_DirB_desc,
    /* the outermost alias is resolved in both interpretations */
    &MEAlias_OAA1_desc,
    /* key and must-understand flags */
    &MEKeys_OK1_desc, &MEKeys_OK2_desc, &MEKeys_OK2_desc, &MEKeys_OKD1_desc, &MEKeys_ORK_desc,
    /* negatives */
    &MELabels_S3_desc, &MEAlias_NS1_desc, &MEAlias_NI1_desc, &MEAlias_OXB_desc, &MENames_SeqC_desc, &MEScc_OM_desc),
  CU_DataPoints (const dds_topic_descriptor_t *,
    &MEFlags_ON2_desc, &MEFlags_OH2_desc, &MEFlags_OU2_desc,
    &MEFlags_ON2_desc, &MEFlags_OH2_desc, &MEFlags_OU2_desc,
    &MELabels_S2_desc, &MELabels_Q2_desc, &MELabels_SD2_desc, &MELabels_SR2_desc,
    &MEAlias_AP2_desc, &MEAlias_SQ2_desc, &MEAlias_OT2_desc, &MEAlias_OWB_desc,
    &MENames_SeqA_desc, &MENames_DirA_desc, &MENames_OUA_desc, &MENames_SeqA_desc, &MENames_DirA_desc,
    &MEAlias_OAA2_desc,
    &MEKeys_OK0_desc, &MEKeys_OK0_desc, &MEKeys_OK1_desc, &MEKeys_OKD0_desc, &MEKeys_ORN_desc,
    &MELabels_S1_desc, &MEAlias_AP2_desc, &MEAlias_AP2_desc, &MEAlias_OWB_desc, &MENames_SeqA_desc, &MEScc_ON_desc),
  CU_DataPoints (bool, /* ignore member names */
    false, false, false,
    false, false, false,
    false, false, false, false,
    false, false, false, false,
    true, true, true, false, false,
    false,
    false, false, false, false, false,
    false, false, false, false, true, false),
  CU_DataPoints (bool, /* accepted in the strict interpretation */
    false, false, false,
    true, true, true,
    false, false, false, false,
    false, false, false, false,
    false, false, false, false, false,
    true,
    false, false, false, false, false,
    false, false, false, false, false, false),
  CU_DataPoints (bool, /* accepted in the relaxed interpretation */
    true, true, true,
    true, true, true,
    true, true, true, true,
    true, true, true, true,
    true, true, true, false, false,
    true,
    true, true, true, true, true,
    false, false, false, false, false, false)
};

CU_Theory ((const dds_topic_descriptor_t *desc1, const dds_topic_descriptor_t *desc2, bool ignore_member_names, bool strict, bool relaxed),
    ddsc_typewrap, strong_assignability_mode, .init = typewrap_init, .fini = typewrap_fini)
{
  const bool legacy_flags1 =
    desc1 == &MEFlagsLegacy_ON1_desc || desc1 == &MEFlagsLegacy_OH1_desc || desc1 == &MEFlagsLegacy_OU1_desc;
  check_strong_assignability_mode (desc1, desc2, ignore_member_names, legacy_flags1, strict, relaxed);
}

/* Differences that change the type are rejected in both interpretations,
   for the same reason, whatever the relaxed interpretation erases */
CU_Test (ddsc_typewrap, strong_assignability_not_erased, .init = typewrap_init, .fini = typewrap_fini)
{
  static const struct {
    const dds_topic_descriptor_t *a, *b;
    bool ignore_member_names;
  } pairs[] = {
    /* try-construct and external flags */
    { &MENegatives_OTC1_desc, &MENegatives_OTC2_desc, false },
    { &MENegatives_OEX1_desc, &MENegatives_OEX2_desc, false },
    /* bounds of strings, sequences and arrays */
    { &MENegatives_OBS1_desc, &MENegatives_OBS2_desc, false },
    { &MENegatives_OBQ1_desc, &MENegatives_OBQ2_desc, false },
    { &MENegatives_OBA1_desc, &MENegatives_OBA2_desc, false },
    /* enum literal values and bit bound, bitmask flag positions */
    { &MENegatives_EnumBase_O_desc, &MENegatives_EnumValues_O_desc, false },
    { &MENegatives_EnumBase_O_desc, &MENegatives_EnumBitBound_O_desc, false },
    { &MENegatives_MaskBase_O_desc, &MENegatives_MaskPositions_O_desc, false },
    /* names of enum literals and bitmask flags, also if member names are
       ignored */
    { &MENegatives_EnumBase_O_desc, &MENegatives_EnumNames_O_desc, false },
    { &MENegatives_EnumBase_O_desc, &MENegatives_EnumNames_O_desc, true },
    { &MENegatives_MaskBase_O_desc, &MENegatives_MaskNames_O_desc, false },
    { &MENegatives_MaskBase_O_desc, &MENegatives_MaskNames_O_desc, true }
  };
  for (size_t i = 0; i < sizeof (pairs) / sizeof (pairs[0]); i++)
  {
    tprintf ("%s, %s, ignore member names %d\n", pairs[i].a->m_typename, pairs[i].b->m_typename, pairs[i].ignore_member_names);
    check_strong_assignability_mode (pairs[i].a, pairs[i].b, pairs[i].ignore_member_names, false, false, false);
  }
}

/* Erased identifiers need every definition reachable from a type, also
   those the ordinary rules do not visit, such as the types of members of a
   mutable struct that only one side has. Without them the relaxed
   interpretation rejects the pair as the strict one does, and says why. */
CU_Test (ddsc_typewrap, strong_assignability_missing_definition, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  const dds_type_consistency_enforcement_qospolicy_t tce = { .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION };
  struct ddsi_type integer = { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE,
    ._d = DDS_XTypes_TK_INT32, .id.x._d = DDS_XTypes_TK_INT32 } };
  struct ddsi_type missing = { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_MINIMAL, ._d = DDS_XTypes_TK_NONE } };
  missing.xt.id.x._d = DDS_XTypes_EK_MINIMAL;
  missing.xt.id.x._u.equivalence_hash[0] = 1;
  /* As received, with minimal identifiers, the reader's type (0) and the
     writer's (1): E = final {missing z}, M0 = mutable {long a},
     M1 = mutable {long a; E e}, Fi = final {Mi m}, Oi = appendable {Fi f} */
  struct xt_struct_member e_member, m_member[2][2], f_member[2], o_member[2];
  struct ddsi_type e, m[2], f[2], o[2];
  init_member (&e_member, 1, "z", &missing);
  init_assignability_struct (&e, 20, DDS_XTypes_IS_FINAL, 1, &e_member);
  struct ddsi_type *types[] = { &e, &m[0], &m[1], &f[0], &f[1], &o[0], &o[1] };
  for (uint32_t i = 0; i < 2; i++)
  {
    init_member (&m_member[i][0], 1, "a", &integer);
    init_member (&m_member[i][1], 2, "e", &e);
    init_assignability_struct (&m[i], (uint8_t) (21 + i), DDS_XTypes_IS_MUTABLE, 1 + i, m_member[i]);
    init_member (&f_member[i], 1, "m", &m[i]);
    init_assignability_struct (&f[i], (uint8_t) (23 + i), DDS_XTypes_IS_FINAL, 1, &f_member[i]);
    init_member (&o_member[i], 1, "f", &f[i]);
    init_assignability_struct (&o[i], (uint8_t) (25 + i), DDS_XTypes_IS_APPENDABLE, 1, &o_member[i]);
  }
  for (size_t i = 0; i < sizeof (types) / sizeof (types[0]); i++)
  {
    types[i]->xt.kind = DDSI_TYPEID_KIND_MINIMAL;
    types[i]->xt.id.x._d = DDS_XTypes_EK_MINIMAL;
  }
  ddsrt_mutex_lock (&gv->typelib_lock);
  for (int mode = 0; mode < 2; mode++)
  {
    const enum ddsi_strong_assignability sa = mode ? DDSI_STRONG_ASSIGNABILITY_RELAXED : DDSI_STRONG_ASSIGNABILITY_STRICT;
    struct ddsi_non_assignability_reason reason;
    CU_ASSERT (!ddsi_xt_is_assignable_from (gv, &o[0].xt, &o[1].xt, &tce, sa, &reason, DDSI_NONASSIGN_REASON_DETAIL_PATH));
    CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_WR_TYPE_NOT_DELIMITED);
    CU_ASSERT (!reason.equal_if_relaxed);
    CU_ASSERT_EQ (strstr (reason.detail, "erased identifiers unavailable (missing definition)") != NULL, mode == 1);
    CU_ASSERT (strstr (reason.detail, "also after erasure") == NULL);
  }
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

/* Adds a received minimal type object to the type library, returns the type
   with a reference. The caller holds the type library lock. */
static struct ddsi_type *add_received_minimal_typeobj (struct ddsi_domaingv *gv, const struct DDS_XTypes_TypeObject *to, ddsi_typeid_t *id)
{
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (to, id), DDS_RETCODE_OK);
  struct ddsi_type *type;
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &type, id), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_type_add_typeobj (gv, type, to), DDS_RETCODE_OK);
  return type;
}

/* A peer may put nestedness and automatic member ids in its minimal type
   objects, as Cyclone 11.1 and code generated with
   -f legacy-minimal-type-flags do. A final type with such a flag in a
   strong position is then assignable from and to the local type without it
   only in the relaxed interpretation. The peer's type objects are those of
   the local types with the flag added. */
CU_Test (ddsc_typewrap, strong_assignability_unmasked_peer_typeobject, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  const dds_type_consistency_enforcement_qospolicy_t tce = { .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION };
  const struct {
    const dds_topic_descriptor_t *desc;
    uint16_t flag;
  } cases[] = {
    /* appendable struct with a final struct member */
    { &MEAlias_AP2_desc, DDS_XTypes_IS_NESTED },
    /* final struct with a final union member */
    { &MEFlags_OU2_desc, DDS_XTypes_IS_AUTOID_HASH }
  };
  for (size_t i = 0; i < sizeof (cases) / sizeof (cases[0]); i++)
  {
    struct me_type local;
    me_type_init (&local, cases[i].desc);
    const struct xt_type *inner = me_member (local.minimal, 0);
    struct DDS_XTypes_TypeObject inner_to, outer_to;
    ddsi_xt_get_typeobject_impl (inner, &inner_to);
    ddsi_xt_get_typeobject_impl (local.minimal, &outer_to);
    CU_ASSERT_EQ_FATAL (inner_to._d, DDS_XTypes_EK_MINIMAL);
    if (inner_to._u.minimal._d == DDS_XTypes_TK_STRUCTURE)
    {
      CU_ASSERT_EQ (inner_to._u.minimal._u.struct_type.struct_flags, DDS_XTypes_IS_FINAL);
      inner_to._u.minimal._u.struct_type.struct_flags |= cases[i].flag;
    }
    else
    {
      CU_ASSERT_EQ_FATAL (inner_to._u.minimal._d, DDS_XTypes_TK_UNION);
      CU_ASSERT_EQ (inner_to._u.minimal._u.union_type.union_flags, DDS_XTypes_IS_FINAL);
      inner_to._u.minimal._u.union_type.union_flags |= cases[i].flag;
    }

    ddsrt_mutex_lock (&gv->typelib_lock);
    ddsi_typeid_t inner_id, outer_id;
    struct ddsi_type *peer_inner = add_received_minimal_typeobj (gv, &inner_to, &inner_id);
    CU_ASSERT_EQ_FATAL (outer_to._u.minimal._d, DDS_XTypes_TK_STRUCTURE);
    struct DDS_XTypes_TypeIdentifier * const member_type_id = &outer_to._u.minimal._u.struct_type.member_seq._buffer[0].common.member_type_id;
    CU_ASSERT_EQ_FATAL (member_type_id->_d, DDS_XTypes_EK_MINIMAL);
    *member_type_id = inner_id.x;
    struct ddsi_type *peer_outer = add_received_minimal_typeobj (gv, &outer_to, &outer_id);
    CU_ASSERT_NEQ (ddsi_typeid_compare_impl (&peer_outer->xt.id.x, &local.minimal->id.x), 0);
    CU_ASSERT_EQ (peer_outer->xt.kind, DDSI_TYPEID_KIND_MINIMAL);

    const struct xt_type *operands[][2] = {
      { local.minimal, &peer_outer->xt }, { &peer_outer->xt, local.minimal },
      { local.complete, &peer_outer->xt }, { &peer_outer->xt, local.complete }
    };
    for (size_t k = 0; k < sizeof (operands) / sizeof (operands[0]); k++)
    {
      struct ddsi_non_assignability_reason reason;
      CU_ASSERT (!ddsi_xt_is_assignable_from (gv, operands[k][0], operands[k][1], &tce, DDSI_STRONG_ASSIGNABILITY_STRICT, &reason, DDSI_NONASSIGN_REASON_DETAIL_PATH));
      CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_WR_TYPE_NOT_DELIMITED);
      CU_ASSERT (reason.equal_if_relaxed);
      CU_ASSERT (ddsi_xt_is_assignable_from (gv, operands[k][0], operands[k][1], &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
    }
    ddsi_type_unref_locked (gv, peer_outer);
    ddsi_type_unref_locked (gv, peer_inner);
    ddsrt_mutex_unlock (&gv->typelib_lock);
    ddsi_typeid_fini (&outer_id);
    ddsi_typeid_fini (&inner_id);
    ddsi_typeobj_fini_impl (&outer_to);
    ddsi_typeobj_fini_impl (&inner_to);
    me_type_fini (&local);
  }
}

/* In the topic key, the key members of a final key member must be the same,
   so the erased key flags do not make struct {@key K k} with K = {@key a; b}
   assignable from one with K = {a; b}; the key rules reject it in both
   interpretations. The same holds where K is the element of a key sequence
   or array, a case of a key union, the base of a key struct or behind an
   alias: the relaxed interpretation rejects these for the key. Outside the
   topic key the same K are interchangeable in the relaxed
   interpretation. */
CU_Test (ddsc_typewrap, strong_assignability_key_member, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  const dds_type_consistency_enforcement_qospolicy_t tce = { .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION };
  /* In the strict interpretation the ordinary rules reject a pair of key
     sequences or arrays first, because the minimal identifiers of their
     elements differ */
  static const struct {
    const dds_topic_descriptor_t *a, *b;
    bool strict_key_differs;
  } key_pairs[] = {
    { &MEKeys_TK0_desc, &MEKeys_TK1_desc, true },
    { &MEKeys_TS0_desc, &MEKeys_TS1_desc, false },
    { &MEKeys_TA0_desc, &MEKeys_TA1_desc, false },
    { &MEKeys_TU0_desc, &MEKeys_TU1_desc, true },
    { &MEKeys_TB0_desc, &MEKeys_TB1_desc, true },
    { &MEKeys_TK0_desc, &MEKeys_TL1_desc, true }
  };
  struct me_type tk0, tk1, ok0, ok1;
  me_type_init (&tk0, &MEKeys_TK0_desc);
  me_type_init (&tk1, &MEKeys_TK1_desc);
  me_type_init (&ok0, &MEKeys_OK0_desc);
  me_type_init (&ok1, &MEKeys_OK1_desc);
  CU_ASSERT (erased_equal (me_member (tk0.minimal, 0), me_member (tk1.minimal, 0), ERASE_RELAXED));
  ddsrt_mutex_lock (&gv->typelib_lock);
  for (int mode = 0; mode < 2; mode++)
  {
    const enum ddsi_strong_assignability sa = mode ? DDSI_STRONG_ASSIGNABILITY_RELAXED : DDSI_STRONG_ASSIGNABILITY_STRICT;
    for (int dir = 0; dir < 2; dir++)
    {
      struct ddsi_non_assignability_reason reason;
      CU_ASSERT_EQ (ddsi_xt_is_assignable_from (gv, dir ? ok0.minimal : ok1.minimal, dir ? ok1.minimal : ok0.minimal, &tce, sa, &reason, 0), mode == 1);
    }
  }
  ddsrt_mutex_unlock (&gv->typelib_lock);
  me_type_fini (&tk0);
  me_type_fini (&tk1);
  me_type_fini (&ok0);
  me_type_fini (&ok1);

  for (size_t i = 0; i < sizeof (key_pairs) / sizeof (key_pairs[0]); i++)
  {
    struct me_type t[2];
    me_type_init (&t[0], key_pairs[i].a);
    me_type_init (&t[1], key_pairs[i].b);
    ddsrt_mutex_lock (&gv->typelib_lock);
    for (int mode = 0; mode < 2; mode++)
    {
      const enum ddsi_strong_assignability sa = mode ? DDSI_STRONG_ASSIGNABILITY_RELAXED : DDSI_STRONG_ASSIGNABILITY_STRICT;
      for (int dir = 0; dir < 2; dir++)
      {
        struct ddsi_non_assignability_reason reason;
        const bool result = ddsi_xt_is_assignable_from (gv, t[dir].minimal, t[1 - dir].minimal, &tce, sa, &reason, DDSI_NONASSIGN_REASON_DETAIL_PATH);
        CU_ASSERT (!result);
        if (mode == 1 || key_pairs[i].strict_key_differs)
          CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_KEY_DIFFERS);
      }
    }
    ddsrt_mutex_unlock (&gv->typelib_lock);
    me_type_fini (&t[0]);
    me_type_fini (&t[1]);
  }
}
