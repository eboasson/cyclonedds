// Copyright(c) 2006 to 2021 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#include <assert.h>

#include "dds/dds.h"
#include "config_env.h"

#include "dds/ddsc/dds_opcodes.h"
#include "dds/cdr/dds_cdrstream.h"
#include "dds/ddsrt/align.h"
#include "dds/ddsrt/heap.h"
#include "dds/ddsrt/string.h"
#include "dds/ddsi/ddsi_domaingv.h"
#include "dds/ddsi/ddsi_typelib.h"
#include "dds/ddsi/ddsi_typebuilder.h"
#include "ddsi__xt_impl.h"
#include "ddsi__typelib.h"
#include "ddsi__typewrap.h"
#include "dds__types.h"
#include "dds__topic.h"
#include "CdrStreamKeySize.h"
#include "CdrStreamParamHeader.h"
#include "TypeBuilderKeylist.h"
#include "TypeBuilderTypes.h"
#include "TypeBuilderTypesLegacy.h"
#include "TypeBuilderLegacyArrays.h"
#include "CdrStreamNestedArrays.h"
#include "CdrStreamDataFree.h"
#include "SerdataData.h"
#include "Float128Types.h"
#include "CUnit/Test.h"
#include "test_common.h"

static dds_entity_t g_participant = 0;

static void typebuilder_init (void)
{
  g_participant = dds_create_participant (0, NULL, NULL);
  CU_ASSERT_GT_FATAL (g_participant, 0);
}

static void typebuilder_fini (void)
{
  dds_delete (g_participant);
}

static void topic_type_ref (dds_entity_t topic, struct ddsi_type **type)
{
  dds_topic *t;
  dds_return_t ret = dds_topic_pin (topic, &t);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  struct ddsi_sertype *sertype = t->m_stype;
  ret = ddsi_type_ref_local (&t->m_entity.m_domain->gv, type, sertype, DDSI_TYPEID_KIND_COMPLETE);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  CU_ASSERT_NEQ_FATAL (type, NULL);
  CU_ASSERT_NEQ_FATAL (*type, NULL);
  dds_topic_unpin (t);
}

static void topic_type_unref (dds_entity_t topic, struct ddsi_type *type)
{
  dds_topic *t;
  dds_return_t ret = dds_topic_pin (topic, &t);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ddsi_type_unref (&t->m_entity.m_domain->gv, type);
  dds_topic_unpin (t);
}

static struct ddsi_domaingv *gv_from_topic (dds_entity_t topic)
{
  dds_topic *t;
  dds_return_t ret = dds_topic_pin (topic, &t);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  struct ddsi_domaingv *gv = &t->m_entity.m_domain->gv;
  dds_topic_unpin (t);
  return gv;
}

static bool ti_to_pairs_equal (dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair *a, dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair *b)
{
  if (a->_length != b->_length)
    return false;
  for (uint32_t n = 0; n < a->_length; n++)
  {
    struct DDS_XTypes_TypeObject *to_b = NULL;
    uint32_t m;
    for (m = 0; !to_b && m < b->_length; m++)
    {
      if (!ddsi_typeid_compare_impl (&a->_buffer[n].type_identifier, &b->_buffer[m].type_identifier))
        to_b = &b->_buffer[m].type_object;
    }
    if (!to_b)
      return false;

    dds_ostreamLE_t to_a_ser = { .x = { NULL, 0, 0, DDSI_RTPS_CDR_ENC_VERSION_2 } };
    xcdr2_ser (&a->_buffer[n].type_object, &DDS_XTypes_TypeObject_desc, &to_a_ser);
    dds_ostreamLE_t to_b_ser = { .x = { NULL, 0, 0, DDSI_RTPS_CDR_ENC_VERSION_2 } };
    xcdr2_ser (to_b, &DDS_XTypes_TypeObject_desc, &to_b_ser);

    if (to_a_ser.x.m_index != to_b_ser.x.m_index)
      return false;
    if (memcmp (to_a_ser.x.m_buffer, to_b_ser.x.m_buffer, to_a_ser.x.m_index))
      return false;

    dds_ostreamLE_fini (&to_a_ser, &dds_cdrstream_default_allocator);
    dds_ostreamLE_fini (&to_b_ser, &dds_cdrstream_default_allocator);
  }
  return true;
}

static bool ti_pairs_equal (dds_sequence_DDS_XTypes_TypeIdentifierPair *a, dds_sequence_DDS_XTypes_TypeIdentifierPair *b)
{
    if (a->_length != b->_length)
    return false;
  for (uint32_t n = 0; n < a->_length; n++)
  {
    bool found = false;
    for (uint32_t m = 0; !found && m < b->_length; m++)
    {
      if (!ddsi_typeid_compare_impl (&a->_buffer[n].type_identifier1, &b->_buffer[m].type_identifier1))
      {
        if (ddsi_typeid_compare_impl (&a->_buffer[n].type_identifier2, &b->_buffer[m].type_identifier2))
          return false;
        found = true;
      }
    }
    if (!found)
      return false;
  }
  return true;
}

static bool tmap_equal (ddsi_typemap_t *a, ddsi_typemap_t *b)
{
  return ti_to_pairs_equal (&a->x.identifier_object_pair_minimal, &b->x.identifier_object_pair_minimal)
      && ti_to_pairs_equal (&a->x.identifier_object_pair_complete, &b->x.identifier_object_pair_complete)
      && ti_pairs_equal (&a->x.identifier_complete_minimal, &b->x.identifier_complete_minimal);
}

#define D(n) TypeBuilderTypes_ ## n ## _desc
CU_TheoryDataPoints (ddsc_typebuilder, topic_desc) = {
  CU_DataPoints (const dds_topic_descriptor_t *,
                 &D(t1), &D(t2), &D(t3), &D(t4), &D(t5), &D(t6), &D(t7), &D(t8),
                 &D(t9), &D(t10), &D(t11), &D(t12), &D(t13), &D(t14), &D(t15), &D(t16),
                 &D(t17), &D(t18), &D(t19), &D(t20), &D(t21), &D(t22), &D(t23), &D(t24),
                 &D(t25), &D(t26), &D(t27), &D(t28), &D(t29), &D(t30), &D(t31), &D(t32),
                 &D(t33), &D(t34), &D(t35), &D(t36), &D(t37), &D(t38), /* TODO &D(t39), */
                 &D(t40), &D(t41), &D(t42), &D(t43), &D(t44), &D(t45), &D(t46), &D(t47),
                 &D(t48), &D(t49), &D(t50), &D(t51), &D(t52), &D(t53), &D(t54), &D(t55),
                 &D(t56), &D(t57), &D(t58), &D(t59), &D(t60), &D(t61), &D(t62),
                 &D(t63), &D(t64), &D(t65), &D(t66), &D(t67), &D(t68), &D(t69),
                 &D(t70), &D(t71), &D(t72), &D(t73), &D(t74), &D(t83), &D(t84), &D(t85_reader), &D(t86), &D(t88_enums),
                 &D(t91_wchar),
                 &D(EmptyExternal), &SerdataKeyStringBounded_desc, &SerdataEmptyExternalFinal_desc, &SerdataOnlyEmptyExternal_desc,
                 &CdrStreamKeySize_shared_union_key_desc, &CdrStreamKeySize_shared_union_key_offsets_desc,
                 &CdrStreamMutable_newer_desc, &CdrStreamMutable_declared_desc,
                 &TypeBuilderKeylist_selected_first_desc, &TypeBuilderKeylist_ordinary_first_desc,
                 &TypeBuilderTrim_unbounded_desc,
                 &TypeBuilderAggregateTryConstruct_t_desc, &TypeBuilderAggregateTryConstruct_cu_desc,
                 &TypeBuilderAggregateTryConstruct_tu_desc, &TypeBuilderAggregateTryConstruct_tm_desc,
                 &TypeBuilderArrayTryConstruct_t_desc, &TypeBuilderArrayTryConstruct_q_desc,
                 &TypeBuilderArrayTryConstruct_qt_desc, &TypeBuilderArrayTryConstruct_u_desc,
                 &TypeBuilderArrayTryConstruct_tu_desc, &TypeBuilderArrayTryConstruct_ut_desc,
                 &TypeBuilderArrayTcNested_s_desc,
                 &TypeBuilderNestedCollectionKey_inner_desc, &TypeBuilderNestedCollectionKey_t_desc,
                 &TypeBuilderNestedCollectionKey_tk_desc,
                 &TypeBuilderNestedArrays_aoa_desc, &TypeBuilderNestedArrays_levels_desc,
                 &TypeBuilderNestedArrays_seqs_desc, &TypeBuilderNestedArrays_tu_desc,
                 &TypeBuilderNestedArrays_key_desc, &TypeBuilderNestedArrays_keyarr_desc,
                 &TypeBuilderNestedArrays_inner_desc, &TypeBuilderNestedArrays_nonkey_desc,
                 &TypeBuilderNestedArrays_opt_desc, &TypeBuilderNestedArrays_app_desc,
                 &TypeBuilderNestedArrays_mut_desc, &TypeBuilderNestedArrays_md_desc,
                 &TypeBuilderNestedArrays_tc_desc,
                 &TypeBuilderExternalArrayCases_t_desc,
                 &TypeBuilderUnionLabelOrder_ul_desc, &TypeBuilderUnionLabelOrder_uu_desc,
                 &TypeBuilderUnionLabelOrder_us_desc, &TypeBuilderUnionLabelOrder_ue_desc,
                 &TypeBuilderUnionLabelOrder_uc_desc, &TypeBuilderUnionLabelOrder_uo_desc,
                 &TypeBuilderUnionLabelOrder_ub_desc, &TypeBuilderUnionLabelOrder_s_desc,
                 &TypeBuilderWide_t_desc, &TypeBuilderWide_tkf_desc, &TypeBuilderWide_tka_desc,
                 &TypeBuilderWide_tkm_desc, &TypeBuilderWide_tkd_desc, &TypeBuilderWide_tcw_desc,
                 &TypeBuilderWide_tcr_desc, &TypeBuilderWide_kw_desc, &TypeBuilderWide_kbw_desc,
                 &TypeBuilderWide_kwc_desc, &TypeBuilderWide_kwcoll_desc,
                 &TypeBuilderEmptyStructs_members_desc, &TypeBuilderEmptyStructs_members_mut_desc,
                 &TypeBuilderEmptyStructs_cases_desc, &TypeBuilderEmptyStructs_seqs_desc,
                 &TypeBuilderEmptyStructs_seqs_app_desc, &TypeBuilderEmptyStructs_seqs_mut_desc,
                 &TypeBuilderEmptyStructs_arrs_desc, &TypeBuilderEmptyStructs_ext_desc,
                 &TypeBuilderEmptyStructs_derived_desc, &TypeBuilderEmptyStructs_derived_app_desc,
                 &TypeBuilderEmptyStructs_derived_mut_desc, &TypeBuilderEmptyStructs_unions_desc,
                 &TypeBuilderEmptyStructs_keys_desc, &TypeBuilderEmptyStructs_key_empty_desc,
                 &TypeBuilderEmptyStructs_empty_topic_desc, &TypeBuilderEmptyStructs_empty_topic_app_desc,
                 &TypeBuilderEmptyStructs_empty_topic_mut_desc, &TypeBuilderEmptyStructs_empty_members_desc,
                 &TypeBuilderEmptyStructs_empty_derived_desc,
                 &TypeBuilderUnionDiscriminators_s_desc, &TypeBuilderUnionDiscriminators_k_desc ),
};
#undef D

static void check_minimal_typeinfo_equal (const dds_topic_descriptor_t *a, const dds_topic_descriptor_t *b)
{
  ddsi_typeinfo_t *ta = ddsi_typeinfo_deser (a->type_information.data, a->type_information.sz);
  ddsi_typeinfo_t *tb = ddsi_typeinfo_deser (b->type_information.data, b->type_information.sz);
  CU_ASSERT_NEQ_FATAL (ta, NULL);
  CU_ASSERT_NEQ_FATAL (tb, NULL);
  const DDS_XTypes_TypeIdentifierWithDependencies *ma = &ta->x.minimal, *mb = &tb->x.minimal;
  CU_ASSERT_EQ (ddsi_typeid_compare_impl (&ma->typeid_with_size.type_id, &mb->typeid_with_size.type_id), 0);
  CU_ASSERT_EQ (ma->typeid_with_size.typeobject_serialized_size, mb->typeid_with_size.typeobject_serialized_size);
  CU_ASSERT_EQ (ma->dependent_typeid_count, mb->dependent_typeid_count);
  CU_ASSERT_EQ_FATAL (ma->dependent_typeids._length, mb->dependent_typeids._length);
  for (uint32_t n = 0; n < ma->dependent_typeids._length; n++)
  {
    CU_ASSERT_EQ (ddsi_typeid_compare_impl (&ma->dependent_typeids._buffer[n].type_id, &mb->dependent_typeids._buffer[n].type_id), 0);
    CU_ASSERT_EQ (ma->dependent_typeids._buffer[n].typeobject_serialized_size, mb->dependent_typeids._buffer[n].typeobject_serialized_size);
  }
  ddsi_typeinfo_fini (ta);
  ddsrt_free (ta);
  ddsi_typeinfo_fini (tb);
  ddsrt_free (tb);
}

/* idlc -f legacy-flat-typedef-arrays changes only the ops: the types of
   TypeBuilderLegacyArrays.idl, compiled with it, have the minimal type
   information of the same types in CdrStreamNestedArrays.idl, compiled
   without it. The complete type information has the module names in it; the
   idlc test idlc_legacy_flat_typedef_arrays_* compares that too, byte for
   byte. */
CU_Test(ddsc_typebuilder, legacy_flat_typedef_arrays_typeinfo)
{
#define T(n, s) { &TypeBuilderLegacyArrays_##n##_desc, &CdrStreamNestedArrays_##n##_desc, s }
  static const struct {
    const dds_topic_descriptor_t *legacy, *nested;
    bool same_ops; // a sequence of a typedef'd array is nested in both
  } tests[] = {
    T (sq, true), T (aoa_i, false), T (aoa_s, false), T (aoa_str, false), T (align, false),
    T (opt, false), T (mut, false), T (key_o, false), T (key_i, false), T (skip, false)
  };
#undef T
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("%s\n", tests[i].legacy->m_typename);
    const bool same_ops = tests[i].legacy->m_nops == tests[i].nested->m_nops &&
      memcmp (tests[i].legacy->m_ops, tests[i].nested->m_ops, tests[i].legacy->m_nops * sizeof (uint32_t)) == 0;
    CU_ASSERT_EQ (same_ops, tests[i].same_ops);
    check_minimal_typeinfo_equal (tests[i].legacy, tests[i].nested);
  }
}

/* A descriptor from type information, with and without
   DDS_TOPIC_DESCRIPTOR_LEGACY_FLAT_TYPEDEF_ARRAYS */
static dds_topic_descriptor_t *descriptor_with_flags (const dds_topic_descriptor_t *idlc_desc, uint32_t flags)
{
  dds_typeinfo_t *type_info = ddsi_typeinfo_deser (idlc_desc->type_information.data, idlc_desc->type_information.sz);
  CU_ASSERT_NEQ_FATAL (type_info, NULL);
  dds_topic_descriptor_t *desc;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor_with_flags (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0, flags, &desc), DDS_RETCODE_OK);
  dds_free_typeinfo (type_info);
  return desc;
}

static bool same_ops (const dds_topic_descriptor_t *a, const dds_topic_descriptor_t *b)
{
  return a->m_nops == b->m_nops && memcmp (a->m_ops, b->m_ops, a->m_nops * sizeof (*a->m_ops)) == 0;
}

/* Flags 0 is dds_create_topic_descriptor, the flag gives the ops of idlc
   with -f legacy-flat-typedef-arrays, and unknown flags are refused */
CU_Test(ddsc_typebuilder, create_descriptor_with_flags, .init = typebuilder_init, .fini = typebuilder_fini)
{
  const dds_topic_descriptor_t *idlc_desc = &CdrStreamNestedArrays_aoa_s_desc;
  dds_entity_t topic = dds_create_topic (g_participant, idlc_desc, "TypebuilderWithFlags", NULL, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);
  dds_typeinfo_t *type_info = ddsi_typeinfo_deser (idlc_desc->type_information.data, idlc_desc->type_information.sz);
  CU_ASSERT_NEQ_FATAL (type_info, NULL);

  dds_topic_descriptor_t *plain, *zero, *legacy;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0, &plain), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor_with_flags (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0, 0, &zero), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor_with_flags (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0, DDS_TOPIC_DESCRIPTOR_LEGACY_FLAT_TYPEDEF_ARRAYS, &legacy), DDS_RETCODE_OK);
  CU_ASSERT (same_ops (plain, idlc_desc));
  CU_ASSERT (same_ops (zero, idlc_desc));
  CU_ASSERT (same_ops (legacy, &TypeBuilderLegacyArrays_aoa_s_desc));
  CU_ASSERT (!same_ops (legacy, idlc_desc));
  CU_ASSERT_EQ (legacy->m_size, idlc_desc->m_size);
  CU_ASSERT_EQ (legacy->type_information.sz, idlc_desc->type_information.sz);
  CU_ASSERT_MEMEQ (legacy->type_information.data, legacy->type_information.sz, idlc_desc->type_information.data, idlc_desc->type_information.sz);
  dds_delete_topic_descriptor (plain);
  dds_delete_topic_descriptor (zero);
  dds_delete_topic_descriptor (legacy);

  dds_topic_descriptor_t original = TypeBuilderTypes_t1_desc;
  dds_topic_descriptor_t *desc = &original;
  CU_ASSERT_EQ (dds_create_topic_descriptor_with_flags (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0, DDS_TOPIC_DESCRIPTOR_LEGACY_FLAT_TYPEDEF_ARRAYS << 1, &desc), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (desc, &original);
  CU_ASSERT_EQ (dds_create_topic_descriptor_with_flags (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0, ~DDS_TOPIC_DESCRIPTOR_FLAGS_MASK, &desc), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (desc, &original);

  struct ddsi_type *type;
  topic_type_ref (topic, &type);
  dds_topic_descriptor_t generated = { 0 };
  CU_ASSERT_EQ (ddsi_topic_descriptor_from_type_with_flags (gv_from_topic (topic), &generated, type, DDS_TOPIC_DESCRIPTOR_LEGACY_FLAT_TYPEDEF_ARRAYS << 1), DDS_RETCODE_BAD_PARAMETER);
  topic_type_unref (topic, type);

  dds_free_typeinfo (type_info);
  CU_ASSERT_EQ_FATAL (dds_delete (topic), DDS_RETCODE_OK);
}

/* With the flag, the XCDR2 bytes are those of Cyclone DDS 11.1, which leave
   out the DHEADERs of the levels; XCDR1 is the same either way */
CU_Test(ddsc_typebuilder, legacy_flat_typedef_arrays_bytes, .init = typebuilder_init, .fini = typebuilder_fini)
{
#define I32(v) (v),0,0,0
  static const uint8_t aoa_i_legacy[] = { I32(1), I32(2), I32(3), I32(4), I32(5), I32(6) };
  static const uint8_t aoa_i_nested[] = { I32(0x18), I32(1), I32(2), I32(3), I32(4), I32(5), I32(6) };
  static const uint8_t aoa_s_legacy[] = {
    I32(0x32),
    I32(2), 'a',0, 0,0, I32(3), 'b','b',0, 0, I32(4), 'c','c','c',0, I32(5), 'd','d','d','d',0, 0,0,0,
    I32(2), 'e',0, 0,0, I32(2), 'f',0
  };
  static const uint8_t aoa_s_nested[] = {
    I32(0x3e),
    I32(0x0f), I32(2), 'a',0, 0,0, I32(3), 'b','b',0, 0,
    I32(0x11), I32(4), 'c','c','c',0, I32(5), 'd','d','d','d',0, 0,0,0,
    I32(0x0e), I32(2), 'e',0, 0,0, I32(2), 'f',0
  };
#undef I32
  static const CdrStreamNestedArrays_aoa_i aoa_i = { { { 1, 2 }, { 3, 4 }, { 5, 6 } } };
  static const CdrStreamNestedArrays_aoa_s aoa_s = { { { "a", "bb" }, { "ccc", "dddd" }, { "e", "f" } } };
  static const struct {
    const dds_topic_descriptor_t *idlc_desc;
    const void *sample;
    const uint8_t *legacy, *nested;
    size_t legacy_size, nested_size;
  } tests[] = {
    { &CdrStreamNestedArrays_aoa_i_desc, &aoa_i, aoa_i_legacy, aoa_i_nested, sizeof (aoa_i_legacy), sizeof (aoa_i_nested) },
    { &CdrStreamNestedArrays_aoa_s_desc, &aoa_s, aoa_s_legacy, aoa_s_nested, sizeof (aoa_s_legacy), sizeof (aoa_s_nested) }
  };
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("%s\n", tests[i].idlc_desc->m_typename);
    dds_entity_t topic = dds_create_topic (g_participant, tests[i].idlc_desc, "TypebuilderLegacyBytes", NULL, NULL);
    CU_ASSERT_GT_FATAL (topic, 0);
    dds_topic_descriptor_t *descs[2] = { descriptor_with_flags (tests[i].idlc_desc, 0), descriptor_with_flags (tests[i].idlc_desc, DDS_TOPIC_DESCRIPTOR_LEGACY_FLAT_TYPEDEF_ARRAYS) };
    dds_ostreamLE_t xcdr1[2];
    for (int legacy = 0; legacy <= 1; legacy++)
    {
      struct dds_cdrstream_desc desc;
      CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, descs[legacy]), DDS_RETCODE_OK);
      dds_ostreamLE_t os;
      dds_ostreamLE_init (&os, a, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
      CU_ASSERT_FATAL (dds_stream_write_sampleLE (&os, a, tests[i].sample, &desc));
      if (legacy)
        CU_ASSERT_MEMEQ (os.x.m_buffer, os.x.m_index, tests[i].legacy, tests[i].legacy_size);
      else
        CU_ASSERT_MEMEQ (os.x.m_buffer, os.x.m_index, tests[i].nested, tests[i].nested_size);
      dds_ostreamLE_fini (&os, a);
      dds_ostreamLE_init (&xcdr1[legacy], a, 0, DDSI_RTPS_CDR_ENC_VERSION_1);
      CU_ASSERT_FATAL (dds_stream_write_sampleLE (&xcdr1[legacy], a, tests[i].sample, &desc));
      dds_cdrstream_desc_fini (&desc, a);
    }
    CU_ASSERT_MEMEQ (xcdr1[0].x.m_buffer, xcdr1[0].x.m_index, xcdr1[1].x.m_buffer, xcdr1[1].x.m_index);
    for (int legacy = 0; legacy <= 1; legacy++)
    {
      dds_ostreamLE_fini (&xcdr1[legacy], a);
      dds_delete_topic_descriptor (descs[legacy]);
    }
    CU_ASSERT_EQ_FATAL (dds_delete (topic), DDS_RETCODE_OK);
  }
}

/* TypeBuilderLegacyArrays::aoa_s made with the Dynamic Type API, which has
   the type information of the type made by idlc */
static dds_typeinfo_t *legacy_aoa_s_dynamic_typeinfo (dds_dynamic_type_t *t)
{
  dds_dynamic_type_t str = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_STRING8, .name = "str", .bounds = (uint32_t[]) { 4 }, .num_bounds = 1 });
  dds_dynamic_type_t inner = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_ARRAY, .name = "inner", .element_type = DDS_DYNAMIC_TYPE_SPEC (str), .bounds = (uint32_t[]) { 2 }, .num_bounds = 1 });
  dds_dynamic_type_t s2 = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_ALIAS, .name = "TypeBuilderLegacyArrays::s2", .base_type = DDS_DYNAMIC_TYPE_SPEC (inner) });
  dds_dynamic_type_t outer = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_ARRAY, .name = "outer", .element_type = DDS_DYNAMIC_TYPE_SPEC (s2), .bounds = (uint32_t[]) { 3 }, .num_bounds = 1 });
  *t = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "TypeBuilderLegacyArrays::aoa_s" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (t, DDS_DYNAMIC_TYPE_EXT_FINAL), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (t, DDS_DYNAMIC_MEMBER_ID (outer, "x1", 0)), DDS_RETCODE_OK);
  dds_typeinfo_t *type_info;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (t, &type_info), DDS_RETCODE_OK);
  ddsi_typeinfo_t *idlc_ti = ddsi_typeinfo_deser (TypeBuilderLegacyArrays_aoa_s_desc.type_information.data, TypeBuilderLegacyArrays_aoa_s_desc.type_information.sz);
  CU_ASSERT_NEQ_FATAL (idlc_ti, NULL);
  CU_ASSERT_EQ (ddsi_typeid_compare (ddsi_typeinfo_complete_typeid ((const ddsi_typeinfo_t *) type_info), ddsi_typeinfo_complete_typeid (idlc_ti)), 0);
  ddsi_typeinfo_fini (idlc_ti);
  ddsrt_free (idlc_ti);
  return type_info;
}

/* A writer of a type built with the Dynamic Type API and a descriptor with
   the flag interoperates in XCDR2 with a reader of the same type generated
   by idlc with -f legacy-flat-typedef-arrays; without the flag, the reader
   drops the data */
CU_Test(ddsc_typebuilder, legacy_flat_typedef_arrays_interop, .init = typebuilder_init, .fini = typebuilder_fini)
{
  static const TypeBuilderLegacyArrays_aoa_s sample = { { { "a", "bb" }, { "ccc", "dddd" }, { "e", "f" } } };
  dds_dynamic_type_t dtype;
  dds_typeinfo_t *type_info = legacy_aoa_s_dynamic_typeinfo (&dtype);
  for (int legacy = 1; legacy >= 0; legacy--)
  {
    char topic_name[100];
    tprintf ("%s flag\n", legacy ? "with" : "without");
    create_unique_topic_name ("ddsc_typebuilder", topic_name, sizeof (topic_name));
    dds_topic_descriptor_t *desc;
    CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor_with_flags (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0,
      legacy ? DDS_TOPIC_DESCRIPTOR_LEGACY_FLAT_TYPEDEF_ARRAYS : 0, &desc), DDS_RETCODE_OK);
    CU_ASSERT_EQ (same_ops (desc, &TypeBuilderLegacyArrays_aoa_s_desc), legacy);
    const dds_entity_t wr_topic = dds_create_topic (g_participant, desc, topic_name, NULL, NULL);
    CU_ASSERT_GT_FATAL (wr_topic, 0);
    const dds_entity_t rd_topic = dds_create_topic (g_participant, &TypeBuilderLegacyArrays_aoa_s_desc, topic_name, NULL, NULL);
    CU_ASSERT_GT_FATAL (rd_topic, 0);
    dds_qos_t *qos = dds_create_qos ();
    dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_INFINITY);
    dds_qset_data_representation (qos, 1, (dds_data_representation_id_t[]) { DDS_DATA_REPRESENTATION_XCDR2 });
    const dds_entity_t wr = dds_create_writer (g_participant, wr_topic, qos, NULL);
    CU_ASSERT_GT_FATAL (wr, 0);
    const dds_entity_t rd = dds_create_reader (g_participant, rd_topic, qos, NULL);
    CU_ASSERT_GT_FATAL (rd, 0);
    dds_delete_qos (qos);
    dds_publication_matched_status_t pm;
    CU_ASSERT_EQ_FATAL (dds_get_publication_matched_status (wr, &pm), DDS_RETCODE_OK);
    CU_ASSERT_EQ (pm.current_count, 1);

    CU_ASSERT_EQ_FATAL (dds_write (wr, &sample), DDS_RETCODE_OK);
    void *ptrs[1] = { NULL };
    dds_sample_info_t si;
    const dds_return_t n = dds_take (rd, ptrs, &si, 1, 1);
    CU_ASSERT_EQ_FATAL (n, legacy ? 1 : 0);
    if (n > 0)
    {
      const TypeBuilderLegacyArrays_aoa_s *s = ptrs[0];
      CU_ASSERT (si.valid_data);
      for (int j = 0; j < 3; j++)
        for (int k = 0; k < 2; k++)
          CU_ASSERT_STREQ (s->x1[j][k], sample.x1[j][k]);
      dds_return_loan (rd, ptrs, n);
    }
    CU_ASSERT_EQ_FATAL (dds_delete (rd), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_delete (wr), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_delete (rd_topic), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_delete (wr_topic), DDS_RETCODE_OK);
    dds_delete_topic_descriptor (desc);
  }
  dds_free_typeinfo (type_info);
  dds_dynamic_type_unref (&dtype);
}

CU_Test(ddsc_typebuilder, create_descriptor_error_preserves_output, .init = typebuilder_init, .fini = typebuilder_fini)
{
  dds_topic_descriptor_t original = TypeBuilderTypes_t1_desc;
  dds_topic_descriptor_t *desc = &original;
  dds_typeinfo_t *type_info = ddsi_typeinfo_deser (original.type_information.data, original.type_information.sz);
  CU_ASSERT_NEQ_FATAL (type_info, NULL);

  dds_entity_t domain = dds_get_parent (g_participant);
  CU_ASSERT_GT_FATAL (domain, 0);
  dds_return_t ret = dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, domain, type_info, 0, &desc);
  CU_ASSERT_EQ (ret, DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (desc, &original);

  dds_entity_t topic = dds_create_topic (g_participant, &original, "TypebuilderTimeout", NULL, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);
  ret = dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, -1, &desc);
  CU_ASSERT_EQ (ret, DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (desc, &original);
  CU_ASSERT_EQ_FATAL (dds_delete (topic), DDS_RETCODE_OK);
  dds_free_typeinfo (type_info);
}

static void assert_key_names (const dds_topic_descriptor_t *desc, uint32_t nkeys, const char * const *names)
{
  CU_ASSERT_EQ_FATAL (desc->m_nkeys, nkeys);
  for (uint32_t n = 0; n < nkeys; n++)
    CU_ASSERT_STREQ_FATAL (desc->m_keys[n].m_name, names[n]);
}

CU_Test(ddsc_typebuilder, union_key_rule_matrix)
{
  static const char * const t63_keys[] = { "_d" };
  static const char * const t64_keys[] = { "u" };
  static const char * const t65_keys[] = { "t1.s1" };
  static const char * const t67_keys[] = { "t1.s1._d" };
  static const char * const t68_keys[] = { "t1.s1._d", "t1.s2" };
  static const char * const t69_keys[] = { "t1.s2" };
  static const char * const t73_keys[] = { "u._d" };

  assert_key_names (&TypeBuilderTypes_t63_desc, 1, t63_keys);
  assert_key_names (&TypeBuilderTypes_t64_desc, 1, t64_keys);
  assert_key_names (&TypeBuilderTypes_t65_desc, 1, t65_keys);
  assert_key_names (&TypeBuilderTypes_t66_desc, 0, NULL);
  assert_key_names (&TypeBuilderTypes_t67_desc, 1, t67_keys);
  assert_key_names (&TypeBuilderTypes_t68_desc, 2, t68_keys);
  assert_key_names (&TypeBuilderTypes_t69_desc, 1, t69_keys);
  assert_key_names (&TypeBuilderTypes_t70_desc, 0, NULL);
  assert_key_names (&TypeBuilderTypes_t71_desc, 0, NULL);
  assert_key_names (&TypeBuilderTypes_t72_desc, 0, NULL);
  assert_key_names (&TypeBuilderTypes_t73_desc, 1, t73_keys);
}

static void check_topic_desc_flags (const dds_topic_descriptor_t *desc, uint32_t flags)
{
  char topic_name[100];
  dds_return_t ret;
  dds_entity_t topic;
  struct ddsi_type *type;
  dds_topic_descriptor_t *generated_desc;

  tprintf ("Testing %s [TYPEBUILDER (IDLC)]\n", desc->m_typename);

  create_unique_topic_name ("ddsc_typebuilder", topic_name, sizeof (topic_name));
  topic = dds_create_topic (g_participant, desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);

  // generate a topic descriptor
  topic_type_ref (topic, &type);
  generated_desc = dds_alloc (sizeof (*generated_desc));
  ret = ddsi_topic_descriptor_from_type_with_flags (gv_from_topic (topic), generated_desc, type, flags);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  // check
  tprintf ("size: %u (%u)\n", generated_desc->m_size, desc->m_size);
  CU_ASSERT_EQ_FATAL (desc->m_size, generated_desc->m_size);
  tprintf ("align: %u (%u)\n", generated_desc->m_align, desc->m_align);
  CU_ASSERT_EQ_FATAL (desc->m_align, generated_desc->m_align);
  tprintf ("flagset: %x (%x)\n", generated_desc->m_flagset, desc->m_flagset);
  CU_ASSERT_EQ_FATAL (desc->m_flagset, generated_desc->m_flagset);
  tprintf ("nkeys: %u (%u)\n", generated_desc->m_nkeys, desc->m_nkeys);
  CU_ASSERT_EQ_FATAL (desc->m_nkeys, generated_desc->m_nkeys);
  for (uint32_t n = 0; n < desc->m_nkeys; n++)
  {
    tprintf("key[%u] name: %s (%s)\n", n, generated_desc->m_keys[n].m_name, desc->m_keys[n].m_name);
    CU_ASSERT_STREQ_FATAL (desc->m_keys[n].m_name, generated_desc->m_keys[n].m_name);
    tprintf("  offset: %u (%u)\n", generated_desc->m_keys[n].m_offset, desc->m_keys[n].m_offset);
    CU_ASSERT_EQ_FATAL (desc->m_keys[n].m_offset, generated_desc->m_keys[n].m_offset);
    tprintf("  index: %u (%u)\n", generated_desc->m_keys[n].m_idx, desc->m_keys[n].m_idx);
    CU_ASSERT_EQ_FATAL (desc->m_keys[n].m_idx, generated_desc->m_keys[n].m_idx);
  }
  tprintf ("typename: %s (%s)\n", generated_desc->m_typename, desc->m_typename);
  CU_ASSERT_STREQ_FATAL (desc->m_typename, generated_desc->m_typename);
  tprintf ("nops: %u (%u)\n", generated_desc->m_nops, desc->m_nops);
  CU_ASSERT_EQ_FATAL (desc->m_nops, generated_desc->m_nops);

  uint32_t ops_cnt_gen = dds_stream_countops (generated_desc->m_ops, generated_desc->m_nkeys, generated_desc->m_keys);
  uint32_t ops_cnt = dds_stream_countops (desc->m_ops, desc->m_nkeys, desc->m_keys);
  tprintf ("ops count: %u (%u)\n", ops_cnt_gen, ops_cnt);
  CU_ASSERT_EQ_FATAL (ops_cnt_gen, ops_cnt);
  for (uint32_t n = 0; n < desc->m_nops; n++)
  {
    if (desc->m_ops[n] != generated_desc->m_ops[n])
    {
      tprintf ("incorrect op at index %u: 0x%08x (0x%08x)\n", n, generated_desc->m_ops[n], desc->m_ops[n]);
      CU_FAIL_FATAL ("different ops");
    }
  }

  tprintf ("typeinfo: %u (%u)\n", generated_desc->type_information.sz, desc->type_information.sz);
  ddsi_typeinfo_t *tinfo = ddsi_typeinfo_deser (desc->type_information.data, desc->type_information.sz);
  ddsi_typeinfo_t *gen_tinfo = ddsi_typeinfo_deser (generated_desc->type_information.data, generated_desc->type_information.sz);
  CU_ASSERT_NEQ_FATAL (ddsi_typeinfo_equal (tinfo, gen_tinfo, DDSI_TYPE_INCLUDE_DEPS), 0);
  ddsi_typeinfo_fini (tinfo);
  ddsrt_free (tinfo);
  ddsi_typeinfo_fini (gen_tinfo);
  ddsrt_free (gen_tinfo);

  tprintf ("typemap: %u (%u)\n", generated_desc->type_mapping.sz, desc->type_mapping.sz);
  ddsi_typemap_t *tmap = ddsi_typemap_deser (desc->type_mapping.data, desc->type_mapping.sz);
  ddsi_typemap_t *gen_tmap = ddsi_typemap_deser (generated_desc->type_mapping.data, generated_desc->type_mapping.sz);
  CU_ASSERT_FATAL (tmap_equal (tmap, gen_tmap));
  ddsi_typemap_fini (tmap);
  ddsrt_free (tmap);
  ddsi_typemap_fini (gen_tmap);
  ddsrt_free (gen_tmap);

  // we don't check restrict_data_representation, this information is not in the type meta-data

  // cleanup
  ddsi_topic_descriptor_fini (generated_desc);
  ddsrt_free (generated_desc);
  topic_type_unref (topic, type);
  tprintf ("\n");
}

static void check_topic_desc (const dds_topic_descriptor_t *desc)
{
  check_topic_desc_flags (desc, 0);
}

CU_Theory((const dds_topic_descriptor_t *desc), ddsc_typebuilder, topic_desc, .init = typebuilder_init, .fini = typebuilder_fini)
{
  check_topic_desc (desc);
}

/* With DDS_TOPIC_DESCRIPTOR_LEGACY_FLAT_TYPEDEF_ARRAYS the type builder
   flattens arrays of typedef'd arrays as idlc does with
   -f legacy-flat-typedef-arrays, and as both did in Cyclone DDS 11.1 and
   earlier: the same datapoints as topic_desc, with the types of
   TypeBuilderTypes.idl compiled with that option (with Legacy appended to
   the module names), and those of TypeBuilderLegacyArrays.idl. The others
   have no arrays of arrays. The ops of an external array union case differ
   from those of idlc 11.1 in the size in the JEQ4 instruction, which the
   deserializer does not use: idlc now gives the size of the innermost
   elements of the flattened array there, as the type builder always did. */
#define D(n) TypeBuilderTypesLegacy_ ## n ## _desc
CU_TheoryDataPoints (ddsc_typebuilder, legacy_flat_topic_desc) = {
  CU_DataPoints (const dds_topic_descriptor_t *,
                 &D(t1), &D(t2), &D(t3), &D(t4), &D(t5), &D(t6), &D(t7), &D(t8),
                 &D(t9), &D(t10), &D(t11), &D(t12), &D(t13), &D(t14), &D(t15), &D(t16),
                 &D(t17), &D(t18), &D(t19), &D(t20), &D(t21), &D(t22), &D(t23), &D(t24),
                 &D(t25), &D(t26), &D(t27), &D(t28), &D(t29), &D(t30), &D(t31), &D(t32),
                 &D(t33), &D(t34), &D(t35), &D(t36), &D(t37), &D(t38), /* TODO &D(t39), */
                 &D(t40), &D(t41), &D(t42), &D(t43), &D(t44), &D(t45), &D(t46), &D(t47),
                 &D(t48), &D(t49), &D(t50), &D(t51), &D(t52), &D(t53), &D(t54), &D(t55),
                 &D(t56), &D(t57), &D(t58), &D(t59), &D(t60), &D(t61), &D(t62),
                 &D(t63), &D(t64), &D(t65), &D(t66), &D(t67), &D(t68), &D(t69),
                 &D(t70), &D(t71), &D(t72), &D(t73), &D(t74), &D(t83), &D(t84), &D(t85_reader), &D(t86), &D(t88_enums),
                 &D(t91_wchar),
                 &D(EmptyExternal), &SerdataKeyStringBounded_desc, &SerdataEmptyExternalFinal_desc, &SerdataOnlyEmptyExternal_desc,
                 &CdrStreamKeySize_shared_union_key_desc, &CdrStreamKeySize_shared_union_key_offsets_desc,
                 &CdrStreamMutable_newer_desc, &CdrStreamMutable_declared_desc,
                 &TypeBuilderKeylist_selected_first_desc, &TypeBuilderKeylist_ordinary_first_desc,
                 &TypeBuilderTrimLegacy_unbounded_desc,
                 &TypeBuilderAggregateTryConstructLegacy_t_desc, &TypeBuilderAggregateTryConstructLegacy_cu_desc,
                 &TypeBuilderAggregateTryConstructLegacy_tu_desc, &TypeBuilderAggregateTryConstructLegacy_tm_desc,
                 &TypeBuilderArrayTryConstructLegacy_t_desc, &TypeBuilderArrayTryConstructLegacy_q_desc,
                 &TypeBuilderArrayTryConstructLegacy_qt_desc, &TypeBuilderArrayTryConstructLegacy_u_desc,
                 &TypeBuilderArrayTryConstructLegacy_tu_desc, &TypeBuilderArrayTryConstructLegacy_ut_desc,
                 &TypeBuilderArrayTcNestedLegacy_s_desc,
                 &TypeBuilderNestedCollectionKeyLegacy_inner_desc, &TypeBuilderNestedCollectionKeyLegacy_t_desc,
                 &TypeBuilderNestedCollectionKeyLegacy_tk_desc,
                 &TypeBuilderNestedArraysLegacy_aoa_desc, &TypeBuilderNestedArraysLegacy_levels_desc,
                 &TypeBuilderNestedArraysLegacy_seqs_desc, &TypeBuilderNestedArraysLegacy_tu_desc,
                 &TypeBuilderNestedArraysLegacy_key_desc, &TypeBuilderNestedArraysLegacy_keyarr_desc,
                 &TypeBuilderNestedArraysLegacy_inner_desc, &TypeBuilderNestedArraysLegacy_nonkey_desc,
                 &TypeBuilderNestedArraysLegacy_opt_desc, &TypeBuilderNestedArraysLegacy_app_desc,
                 &TypeBuilderNestedArraysLegacy_mut_desc, &TypeBuilderNestedArraysLegacy_md_desc,
                 &TypeBuilderNestedArraysLegacy_tc_desc,
                 &TypeBuilderExternalArrayCasesLegacy_t_desc,
                 &TypeBuilderUnionLabelOrderLegacy_ul_desc, &TypeBuilderUnionLabelOrderLegacy_uu_desc,
                 &TypeBuilderUnionLabelOrderLegacy_us_desc, &TypeBuilderUnionLabelOrderLegacy_ue_desc,
                 &TypeBuilderUnionLabelOrderLegacy_uc_desc, &TypeBuilderUnionLabelOrderLegacy_uo_desc,
                 &TypeBuilderUnionLabelOrderLegacy_ub_desc, &TypeBuilderUnionLabelOrderLegacy_s_desc,
                 &TypeBuilderLegacyArrays_sq_desc, &TypeBuilderLegacyArrays_aoa_i_desc,
                 &TypeBuilderLegacyArrays_aoa_s_desc, &TypeBuilderLegacyArrays_aoa_str_desc,
                 &TypeBuilderLegacyArrays_align_desc, &TypeBuilderLegacyArrays_opt_desc,
                 &TypeBuilderLegacyArrays_mut_desc, &TypeBuilderLegacyArrays_key_o_desc,
                 &TypeBuilderLegacyArrays_key_i_desc, &TypeBuilderLegacyArrays_skip_desc,
                 &TypeBuilderLegacyArrays_md_i_desc, &TypeBuilderLegacyArrays_md_s_desc,
                 &TypeBuilderLegacyArrays_levels_desc, &TypeBuilderLegacyArrays_seqs_desc,
                 &TypeBuilderLegacyArrays_u_desc, &TypeBuilderLegacyArrays_tu_desc,
                 &TypeBuilderLegacyArrays_key_desc, &TypeBuilderLegacyArrays_app_desc,
                 &TypeBuilderLegacyArrays_tc_desc,
                 &TypeBuilderWideLegacy_t_desc, &TypeBuilderWideLegacy_tkf_desc, &TypeBuilderWideLegacy_tka_desc,
                 &TypeBuilderWideLegacy_tkm_desc, &TypeBuilderWideLegacy_tkd_desc, &TypeBuilderWideLegacy_tcw_desc,
                 &TypeBuilderWideLegacy_tcr_desc, &TypeBuilderWideLegacy_kw_desc, &TypeBuilderWideLegacy_kbw_desc,
                 &TypeBuilderWideLegacy_kwc_desc, &TypeBuilderWideLegacy_kwcoll_desc,
                 &TypeBuilderEmptyStructsLegacy_members_desc, &TypeBuilderEmptyStructsLegacy_members_mut_desc,
                 &TypeBuilderEmptyStructsLegacy_cases_desc, &TypeBuilderEmptyStructsLegacy_seqs_desc,
                 &TypeBuilderEmptyStructsLegacy_seqs_app_desc, &TypeBuilderEmptyStructsLegacy_seqs_mut_desc,
                 &TypeBuilderEmptyStructsLegacy_arrs_desc, &TypeBuilderEmptyStructsLegacy_ext_desc,
                 &TypeBuilderEmptyStructsLegacy_derived_desc, &TypeBuilderEmptyStructsLegacy_derived_app_desc,
                 &TypeBuilderEmptyStructsLegacy_derived_mut_desc, &TypeBuilderEmptyStructsLegacy_unions_desc,
                 &TypeBuilderEmptyStructsLegacy_keys_desc, &TypeBuilderEmptyStructsLegacy_key_empty_desc,
                 &TypeBuilderEmptyStructsLegacy_empty_topic_desc, &TypeBuilderEmptyStructsLegacy_empty_topic_app_desc,
                 &TypeBuilderEmptyStructsLegacy_empty_topic_mut_desc,
                 &TypeBuilderEmptyStructsLegacy_empty_members_desc,
                 &TypeBuilderEmptyStructsLegacy_empty_derived_desc ),
};
#undef D

CU_Theory((const dds_topic_descriptor_t *desc), ddsc_typebuilder, legacy_flat_topic_desc, .init = typebuilder_init, .fini = typebuilder_fini)
{
  check_topic_desc_flags (desc, DDS_TOPIC_DESCRIPTOR_LEGACY_FLAT_TYPEDEF_ARRAYS);
}

/* Key members declared in a derived struct need -f derived-keys in idlc and
   Compatibility/AllowDerivedKeys to create a topic. The type builder gives
   the same descriptor as idlc, and both have the key of the type with the
   members of the bases inlined. */
static dds_entity_t g_derived_keys_domain = 0;

static void typebuilder_derived_keys_init (void)
{
  g_derived_keys_domain = test_create_domain_from_env (0, "<Compatibility><AllowDerivedKeys>true</AllowDerivedKeys></Compatibility>");
  CU_ASSERT_GT_FATAL (g_derived_keys_domain, 0);
  typebuilder_init ();
}

static void typebuilder_derived_keys_fini (void)
{
  CU_ASSERT_EQ (dds_delete (g_derived_keys_domain), DDS_RETCODE_OK);
}

#define D(n) TypeBuilderDerivedKeys_ ## n ## _desc
CU_TheoryDataPoints (ddsc_typebuilder, derived_keys_topic_desc) = {
  CU_DataPoints (const dds_topic_descriptor_t *,
                 &D(t1), &D(t2), &D(t3), &D(t4), &D(t5), &D(t6), &D(t7), &D(t8), &D(t9), &D(t10),
                 &D(t11), &D(t12), &D(t13), &D(t14), &D(t15), &D(t16), &D(t17), &D(t18), &D(t19), &D(t20)),
};

CU_Theory((const dds_topic_descriptor_t *desc), ddsc_typebuilder, derived_keys_topic_desc, .init = typebuilder_derived_keys_init, .fini = typebuilder_derived_keys_fini)
{
  check_topic_desc (desc);
}

/* Key names without the "parent." that final and appendable derived structs
   have for the members of their bases */
static void strip_parent (char *dst, size_t size, const char *src)
{
  size_t i = 0;
  while (*src && i + 1 < size)
  {
    if (strncmp (src, "parent.", 7) == 0)
      src += 7;
    else
      dst[i++] = *src++;
  }
  dst[i] = 0;
}

CU_Test(ddsc_typebuilder, derived_keys_flattened, .init = typebuilder_derived_keys_init, .fini = typebuilder_derived_keys_fini)
{
  static const TypeBuilderDerivedKeys_flat f3_elems[2] = {
    { .a = 1, .b = 2, .k = 3, .d = 4 }, { .a = 5, .b = 6, .k = 7, .d = 8 }
  };
  static const TypeBuilderDerivedKeys_f1 f1 = { .a = 1, .b = 2, .k = 3, .d = 4 };
  static const TypeBuilderDerivedKeys_f2 f2 = { .p = 1, .o = { .a = 2, .b = 3, .k = 4, .d = 5 }, .q = 6 };
  static const TypeBuilderDerivedKeys_f3 f3 = { .p = 1, .o = { ._maximum = 2, ._length = 2, ._buffer = (TypeBuilderDerivedKeys_flat *) f3_elems, ._release = false }, .q = 9 };
  static const TypeBuilderDerivedKeys_f4 f4 = { .p = 1, .x = { .a = 2, .b = 3 }, .o = { .a = 4, .b = 5, .k = 6, .d = 7 } };
  static const TypeBuilderDerivedKeys_f5 f5 = { .p = 1, .o = { .a = 2, .b = 3, .k = 4, .d = 5 }, .x = { .a = 6, .b = 7 } };
  static const TypeBuilderDerivedKeys_f6 f6 = { .a = 1, .b = 2, .x = { .a = 3, .b = 4 }, .d = 5 };
  static const TypeBuilderDerivedKeys_f7 f7 = { .p = 1, .y = { .a = 2, .b = 3, .e = 4 }, .o = { .a = 5, .b = 6, .k = 7, .d = 8 } };
  static const TypeBuilderDerivedKeys_f8 f8 = { .o = { .a = 1, .b = 2, .k = 3, .d = 4 }, .q = 5 };
  static const TypeBuilderDerivedKeys_f9 f9 = { .o = { .a = 1, .b = 2, .k = 3, .d = 4 }, .q = 5 };
  static const TypeBuilderDerivedKeys_f10 f10 = { .a = 1, .b = 2, .k = 3, .d = 4 };
  static const TypeBuilderDerivedKeys_aflat f11_elems[2] = {
    { .a = 1, .b = 2, .k = 3, .d = 4 }, { .a = 5, .b = 6, .k = 7, .d = 8 }
  };
  static const TypeBuilderDerivedKeys_mflat f16_elems[2] = {
    { .a = 1, .b = 2, .k = 3, .d = 4 }, { .a = 5, .b = 6, .k = 7, .d = 8 }
  };
  static const TypeBuilderDerivedKeys_f11 f11 = { .p = 1, .o = { ._maximum = 2, ._length = 2, ._buffer = (TypeBuilderDerivedKeys_aflat *) f11_elems, ._release = false }, .q = 9 };
  static const TypeBuilderDerivedKeys_f12 f12 = { .p = 1, .x = { .a = 2, .b = 3 }, .o = { .a = 4, .b = 5, .k = 6, .d = 7 } };
  static const TypeBuilderDerivedKeys_f13 f13 = { .p = 1, .o = { .a = 2, .b = 3, .k = 4, .d = 5 }, .x = { .a = 6, .b = 7 } };
  static const TypeBuilderDerivedKeys_f14 f14 = { .a = 1, .b = 2, .x = { .a = 3, .b = 4 }, .d = 5 };
  static const TypeBuilderDerivedKeys_f15 f15 = { .p = 1, .y = { .a = 2, .b = 3, .e = 4 }, .o = { .a = 5, .b = 6, .k = 7, .d = 8 } };
  static const TypeBuilderDerivedKeys_f16 f16 = { .p = 1, .o = { ._maximum = 2, ._length = 2, ._buffer = (TypeBuilderDerivedKeys_mflat *) f16_elems, ._release = false }, .q = 9 };
  static const TypeBuilderDerivedKeys_f17 f17 = { .p = 1, .x = { .a = 2, .b = 3 }, .o = { .a = 4, .b = 5, .k = 6, .d = 7 } };
  static const TypeBuilderDerivedKeys_f18 f18 = { .p = 1, .o = { .a = 2, .b = 3, .k = 4, .d = 5 }, .x = { .a = 6, .b = 7 } };
  static const TypeBuilderDerivedKeys_f19 f19 = { .a = 1, .b = 2, .x = { .a = 3, .b = 4 }, .d = 5 };
  static const TypeBuilderDerivedKeys_f20 f20 = { .p = 1, .y = { .a = 2, .b = 3, .e = 4 }, .o = { .a = 5, .b = 6, .k = 7, .d = 8 } };
  static const struct {
    const dds_topic_descriptor_t *derived, *flat;
    const void *sample; /* of the flat type */
  } tests[] = {
    { &D(t1), &D(f1), &f1 }, { &D(t2), &D(f2), &f2 }, { &D(t3), &D(f3), &f3 }, { &D(t4), &D(f4), &f4 },
    { &D(t5), &D(f5), &f5 }, { &D(t6), &D(f6), &f6 }, { &D(t7), &D(f7), &f7 }, { &D(t8), &D(f8), &f8 },
    { &D(t9), &D(f9), &f9 }, { &D(t10), &D(f10), &f10 }, { &D(t11), &D(f11), &f11 }, { &D(t12), &D(f12), &f12 },
    { &D(t13), &D(f13), &f13 }, { &D(t14), &D(f14), &f14 }, { &D(t15), &D(f15), &f15 }, { &D(t16), &D(f16), &f16 },
    { &D(t17), &D(f17), &f17 }, { &D(t18), &D(f18), &f18 }, { &D(t19), &D(f19), &f19 }, { &D(t20), &D(f20), &f20 }
  };
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("Testing %s against %s\n", tests[i].derived->m_typename, tests[i].flat->m_typename);
    const dds_entity_t topic = dds_create_topic (g_participant, tests[i].derived, "DerivedKeys", NULL, NULL);
    CU_ASSERT_GT_FATAL (topic, 0);
    dds_typeinfo_t *type_info;
    CU_ASSERT_EQ_FATAL (dds_get_typeinfo (topic, &type_info), DDS_RETCODE_OK);
    dds_topic_descriptor_t *runtime;
    CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0, &runtime), DDS_RETCODE_OK);

    /* same key names in the same order, from the same data */
    CU_ASSERT_EQ_FATAL (tests[i].derived->m_nkeys, tests[i].flat->m_nkeys);
    for (uint32_t k = 0; k < tests[i].flat->m_nkeys; k++)
    {
      char name[64];
      strip_parent (name, sizeof (name), tests[i].derived->m_keys[k].m_name);
      CU_ASSERT_STREQ (name, tests[i].flat->m_keys[k].m_name);
      CU_ASSERT_EQ (tests[i].derived->m_keys[k].m_idx, tests[i].flat->m_keys[k].m_idx);
    }
    const dds_topic_descriptor_t *descs[] = { tests[i].flat, tests[i].derived, runtime };
    const uint32_t versions[] = { DDSI_RTPS_CDR_ENC_VERSION_1, DDSI_RTPS_CDR_ENC_VERSION_2 };
    for (size_t v = 0; v < sizeof (versions) / sizeof (versions[0]); v++)
    {
      /* XCDR1 cannot encode a type with an appendable struct that is a
         member of another struct, and so there are no XCDR1 data for it */
      if (!(dds_stream_supported_data_representations (tests[i].flat->m_ops) & (versions[v] == DDSI_RTPS_CDR_ENC_VERSION_1 ? DDS_DATA_REPRESENTATION_FLAG_XCDR1 : DDS_DATA_REPRESENTATION_FLAG_XCDR2)))
        continue;
      struct dds_cdrstream_desc flat_desc;
      CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&flat_desc, tests[i].flat), DDS_RETCODE_OK);
      dds_ostream_t data;
      dds_ostream_init (&data, a, 0, versions[v]);
      CU_ASSERT_FATAL (dds_stream_write_sample (&data, a, tests[i].sample, &flat_desc));
      dds_cdrstream_desc_fini (&flat_desc, a);
      dds_ostreamBE_t hash[3];
      for (size_t d = 0; d < sizeof (descs) / sizeof (descs[0]); d++)
      {
        struct dds_cdrstream_desc desc;
        CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, descs[d]), DDS_RETCODE_OK);
        dds_istream_t is;
        dds_istream_init_well_formed (&is, data.m_index, data.m_buffer, versions[v]);
        dds_ostreamBE_init (&hash[d], a, 0, versions[v]);
        CU_ASSERT_FATAL (dds_stream_extract_keyBE_from_data (&is, &hash[d], a, &desc));
        dds_cdrstream_desc_fini (&desc, a);
      }
      for (size_t d = 1; d < sizeof (descs) / sizeof (descs[0]); d++)
        CU_ASSERT_MEMEQ (hash[d].x.m_buffer, hash[d].x.m_index, hash[0].x.m_buffer, hash[0].x.m_index);
      for (size_t d = 0; d < sizeof (descs) / sizeof (descs[0]); d++)
        dds_ostreamBE_fini (&hash[d], a);
      dds_ostream_fini (&data, a);
    }
    dds_delete_topic_descriptor (runtime);
    dds_free_typeinfo (type_info);
    CU_ASSERT_EQ (dds_delete (topic), DDS_RETCODE_OK);
  }
}
#undef D

CU_Test (ddsc_typebuilder, empty_external)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  const dds_topic_descriptor_t *topic = &TypeBuilderTypes_EmptyExternal_desc;
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, topic), DDS_RETCODE_OK);
  TypeBuilderTypes_EmptyExternal src = {
    .id = 73, .marker = TypeBuilderTypes_EmptyPointee__alloc (),
    .nested = { .value = TypeBuilderTypes_EmptyAlias__alloc () },
    .choice = { ._d = 'e', ._u.value = TypeBuilderTypes_EmptyPointee__alloc () }, .payload = 42
  };
  /* In XCDR1 a zero-length optional member of a final struct denotes absence.
     XCDR2 has a separate presence flag for the empty value. */
  for (int present = 0; present <= 1; present++)
  {
    if (present)
      src.extra = TypeBuilderTypes_EmptyPointee__alloc ();
    dds_ostream_t os;
    dds_ostream_init (&os, a, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
    CU_ASSERT_FATAL (dds_stream_write_sample (&os, a, &src, &desc));

    TypeBuilderTypes_EmptyExternal dst = { 0 };
    dds_istream_t is;
    dds_istream_init_well_formed (&is, os.m_index, os.m_buffer, os.m_xcdr_version);
    dds_stream_read_sample (&is, &dst, a, &desc);
    CU_ASSERT_EQ (dst.id, 73);
    CU_ASSERT_NEQ (dst.marker, NULL);
    CU_ASSERT_NEQ (dst.nested.value, NULL);
    CU_ASSERT_EQ (dst.extra != NULL, present);
    CU_ASSERT_EQ (dst.choice._d, 'e');
    CU_ASSERT_NEQ (dst.choice._u.value, NULL);
    CU_ASSERT_EQ (dst.payload, 42);
    dds_sample_free (&dst, topic, DDS_FREE_CONTENTS);
    dds_ostream_fini (&os, a);
  }
  dds_sample_free (&src, topic, DDS_FREE_CONTENTS);

  const unsigned char hash[DDS_FIXED_KEY_MAX_SIZE] = { 73 };
  TypeBuilderTypes_EmptyExternal key = { 0 };
  CU_ASSERT_FATAL (dds_stream_read_keyhash (hash, &key, a, &desc, DDS_STREAM_NORMALIZE_FLAG_NONE));
  CU_ASSERT_EQ (key.id, 73);
  CU_ASSERT_NEQ (key.marker, NULL);
  CU_ASSERT_NEQ (key.nested.value, NULL);
  dds_sample_free (&key, topic, DDS_FREE_KEY);
  CU_ASSERT_EQ (key.marker, NULL);
  CU_ASSERT_EQ (key.nested.value, NULL);
  dds_cdrstream_desc_fini (&desc, a);
}

/* Writes SAMPLE and takes it on a topic of type DESC with data
   representation XCDRV, in TAKEN, which must hold one sample */
static void empty_struct_write_take (const dds_topic_descriptor_t *desc, dds_data_representation_id_t xcdrv, const void *sample, void *taken)
{
  char topic_name[100];
  create_unique_topic_name ("ddsc_typebuilder_empty", topic_name, sizeof (topic_name));
  dds_qos_t *qos = dds_create_qos ();
  dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_INFINITY);
  dds_qset_history (qos, DDS_HISTORY_KEEP_ALL, 0);
  dds_qset_data_representation (qos, 1, &xcdrv);
  const dds_entity_t topic = dds_create_topic (g_participant, desc, topic_name, qos, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);
  const dds_entity_t reader = dds_create_reader (g_participant, topic, qos, NULL);
  CU_ASSERT_GT_FATAL (reader, 0);
  const dds_entity_t writer = dds_create_writer (g_participant, topic, qos, NULL);
  CU_ASSERT_GT_FATAL (writer, 0);
  dds_delete_qos (qos);
  CU_ASSERT_EQ_FATAL (dds_write (writer, sample), 0);
  void *ptrs[1] = { taken };
  dds_sample_info_t si;
  CU_ASSERT_EQ_FATAL (dds_take (reader, ptrs, &si, 1, 1), 1);
  CU_ASSERT_FATAL (si.valid_data);
  dds_delete (topic);
}

/* The C types that idlc generates for empty structs, and collections of them,
   work for topics in both data representations */
CU_Test (ddsc_typebuilder, empty_struct_topics, .init = typebuilder_init, .fini = typebuilder_fini)
{
  static const dds_data_representation_id_t xcdrvs[] = { DDS_DATA_REPRESENTATION_XCDR1, DDS_DATA_REPRESENTATION_XCDR2 };
  for (size_t i = 0; i < sizeof (xcdrvs) / sizeof (xcdrvs[0]); i++)
  {
    /* sequences of empty structs, only their lengths are data; reading
       allocates a buffer for a non-empty one, as a writer must, and as the
       generated allocbuf macro does */
    TypeBuilderEmptyStructs_seqs seqs = {
      .a = { ._length = 5, ._maximum = 5, ._release = true, ._buffer = dds_sequence_TypeBuilderEmptyStructs_e_allocbuf (5) },
      .b = { ._length = 3, ._maximum = 3, ._release = true, ._buffer = dds_sequence_TypeBuilderEmptyStructs_e_allocbuf (3) },
      .g = { ._length = 2, ._maximum = 2, ._release = true, ._buffer = dds_sequence_TypeBuilderEmptyStructs_wa_allocbuf (2) },
      .x = 7
    }, seqs_rd = { 0 };
    empty_struct_write_take (&TypeBuilderEmptyStructs_seqs_desc, xcdrvs[i], &seqs, &seqs_rd);
    CU_ASSERT_EQ (seqs_rd.a._length, 5);
    CU_ASSERT_EQ (seqs_rd.b._length, 3);
    CU_ASSERT_EQ (seqs_rd.c._length, 0);
    CU_ASSERT_EQ (seqs_rd.g._length, 2);
    CU_ASSERT_EQ (seqs_rd.x, 7);
    dds_sample_free (&seqs, &TypeBuilderEmptyStructs_seqs_desc, DDS_FREE_CONTENTS);
    dds_sample_free (&seqs_rd, &TypeBuilderEmptyStructs_seqs_desc, DDS_FREE_CONTENTS);

    /* a key that is partly without data */
    TypeBuilderEmptyStructs_keys keys = {
      .c = { ._length = 2, ._maximum = 2, ._release = true, ._buffer = dds_sequence_TypeBuilderEmptyStructs_e_allocbuf (2) },
      .d = 3, .x = 4
    }, keys_rd = { 0 };
    empty_struct_write_take (&TypeBuilderEmptyStructs_keys_desc, xcdrvs[i], &keys, &keys_rd);
    CU_ASSERT_EQ (keys_rd.c._length, 2);
    CU_ASSERT_EQ (keys_rd.d, 3);
    CU_ASSERT_EQ (keys_rd.x, 4);
    dds_sample_free (&keys, &TypeBuilderEmptyStructs_keys_desc, DDS_FREE_CONTENTS);
    dds_sample_free (&keys_rd, &TypeBuilderEmptyStructs_keys_desc, DDS_FREE_CONTENTS);

    /* a union of which no case has storage, and one with cases without it */
    TypeBuilderEmptyStructs_unions unions = { .a = { ._d = 1 }, .b = { ._d = 1 }, .x = 9 }, unions_rd = { 0 };
    empty_struct_write_take (&TypeBuilderEmptyStructs_unions_desc, xcdrvs[i], &unions, &unions_rd);
    CU_ASSERT_EQ (unions_rd.a._d, 1);
    CU_ASSERT_EQ (unions_rd.b._d, 1);
    CU_ASSERT_EQ (unions_rd.x, 9);
    dds_sample_free (&unions_rd, &TypeBuilderEmptyStructs_unions_desc, DDS_FREE_CONTENTS);

    /* a topic of an empty struct, of which a sample is one byte */
    TypeBuilderEmptyStructs_empty_topic *empty = TypeBuilderEmptyStructs_empty_topic__alloc ();
    TypeBuilderEmptyStructs_empty_topic *empty_rd = TypeBuilderEmptyStructs_empty_topic__alloc ();
    empty_struct_write_take (&TypeBuilderEmptyStructs_empty_topic_desc, xcdrvs[i], empty, empty_rd);
    TypeBuilderEmptyStructs_empty_topic_free (empty, DDS_FREE_ALL);
    TypeBuilderEmptyStructs_empty_topic_free (empty_rd, DDS_FREE_ALL);
  }

  /* present optional and external members without data stay present in
     XCDR2; XCDR1 cannot tell such an optional member from an absent one,
     and does not support this type anyway because of the appendable one */
  TypeBuilderEmptyStructs_ext ext = {
    .a = TypeBuilderEmptyStructs_e__alloc (),
    .b = TypeBuilderEmptyStructs_e_arr__alloc (),
    .c = TypeBuilderEmptyStructs_e_arr2__alloc (),
    .d = TypeBuilderEmptyStructs_ea__alloc (),
    .f = dds_alloc (sizeof (dds_sequence_TypeBuilderEmptyStructs_e)),
    .x = 5
  }, ext_rd = { 0 };
  *ext.f = (dds_sequence_TypeBuilderEmptyStructs_e) {
    ._length = 4, ._maximum = 4, ._release = true, ._buffer = dds_sequence_TypeBuilderEmptyStructs_e_allocbuf (4)
  };
  empty_struct_write_take (&TypeBuilderEmptyStructs_ext_desc, DDS_DATA_REPRESENTATION_XCDR2, &ext, &ext_rd);
  CU_ASSERT_NEQ (ext_rd.a, NULL);
  CU_ASSERT_NEQ (ext_rd.b, NULL);
  CU_ASSERT_NEQ (ext_rd.c, NULL);
  CU_ASSERT_NEQ (ext_rd.d, NULL);
  CU_ASSERT_NEQ_FATAL (ext_rd.f, NULL);
  CU_ASSERT_EQ (ext_rd.f->_length, 4);
  CU_ASSERT_EQ (ext_rd.x, 5);
  dds_sample_free (&ext, &TypeBuilderEmptyStructs_ext_desc, DDS_FREE_CONTENTS);
  dds_sample_free (&ext_rd, &TypeBuilderEmptyStructs_ext_desc, DDS_FREE_CONTENTS);
}

CU_Test(ddsc_typebuilder, invalid_toplevel, .init = typebuilder_init, .fini = typebuilder_fini)
{
  char topic_name[100];
  dds_return_t ret;
  dds_entity_t topic;
  struct ddsi_type *type;
  dds_topic_descriptor_t *generated_desc;

  create_unique_topic_name ("ddsc_typebuilder", topic_name, sizeof (topic_name));
  topic = dds_create_topic (g_participant, &TypeBuilderTypes_t2_desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);

  // generate a topic descriptor
  topic_type_ref (topic, &type);
  generated_desc = dds_alloc (sizeof (*generated_desc));
  assert (generated_desc);
  for (uint32_t n = 0; n < type->xt._u.structure.members.length; n++)
  {
    ret = ddsi_topic_descriptor_from_type (gv_from_topic (topic), generated_desc, type->xt._u.structure.members.seq[n].type);
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  }

  // cleanup
  ddsrt_free (generated_desc);
  topic_type_unref (topic, type);
}

CU_Test(ddsc_typebuilder, alias_toplevel, .init = typebuilder_init, .fini = typebuilder_fini)
{
  char topic_name[100];
  dds_return_t ret;
  dds_entity_t topic;
  struct ddsi_type *type;
  dds_topic_descriptor_t *generated_desc;

  create_unique_topic_name ("ddsc_typebuilder", topic_name, sizeof (topic_name));
  topic = dds_create_topic (g_participant, &TypeBuilderTypes_t48_desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);

  // generate a topic descriptor
  topic_type_ref (topic, &type);
  generated_desc = dds_alloc (sizeof (*generated_desc));
  assert (generated_desc);
  assert (type->xt._u.structure.members.length == 1);
  assert (type->xt._u.structure.members.seq[0].type->xt._d == DDS_XTypes_TK_ALIAS);
  ret = ddsi_topic_descriptor_from_type (gv_from_topic (topic), generated_desc, type->xt._u.structure.members.seq[0].type);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  // should be able to create a topic
  char topic_name2[100];
  create_unique_topic_name ("ddsc_typebuilder", topic_name2, sizeof (topic_name2));
  const dds_entity_t topic2 = dds_create_topic (g_participant, generated_desc, topic_name2, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic2, 0);

  // verify its type really is the alias
  struct ddsi_type *type2;
  topic_type_ref (topic2, &type2);
  CU_ASSERT_EQ (type2->xt._d, DDS_XTypes_TK_ALIAS);
  topic_type_unref (topic2, type2);

#if 0
  const dds_entity_t wr = dds_create_writer (g_participant, topic2, NULL, NULL);
  CU_ASSERT_GT_FATAL (wr, 0);
  while (true)
  {
    dds_write (wr, &(TypeBuilderTypes_t48){ .t1 = { .n1 = 33 } });
    dds_sleepfor (DDS_SECS (1));
  }
#endif

  // cleanup
  ddsi_topic_descriptor_fini (generated_desc);
  ddsrt_free (generated_desc);
  topic_type_unref (topic, type);
}

CU_Test(ddsc_typebuilder, union_float128_case, .init = typebuilder_init, .fini = typebuilder_fini)
{
  dds_dynamic_type_t dtype = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_UNION,
    .name = "float128_union",
    .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32)
  });
  CU_ASSERT_EQ_FATAL (dtype.ret, DDS_RETCODE_OK);

  dds_return_t ret = dds_dynamic_type_add_member (&dtype,
      DDS_DYNAMIC_UNION_MEMBER_PRIM (DDS_DYNAMIC_FLOAT128, "u1", 1, ((int32_t[]) { 1 })));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_typeinfo_t *type_info;
  ret = dds_dynamic_type_register (&dtype, &type_info);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_topic_descriptor_t *desc;
  ret = dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0, &desc);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  bool found_case = false;
  for (uint32_t n = 0; n + 3 < desc->m_nops; n++)
  {
    if (DDS_OP (desc->m_ops[n]) == DDS_OP_JEQ4)
    {
      found_case = true;
      CU_ASSERT_EQ_FATAL (DDS_OP_TYPE (desc->m_ops[n]), DDS_OP_VAL_16BY);
      CU_ASSERT_EQ_FATAL (desc->m_ops[n + 1], 1u);
      break;
    }
  }
  CU_ASSERT_FATAL (found_case);

  dds_delete_topic_descriptor (desc);
  dds_free_typeinfo (type_info);
  dds_dynamic_type_unref (&dtype);
}

/* idlc maps long double to dds_float128_t, with the layout and instructions
   of the type builder */
CU_Test(ddsc_typebuilder, float128_idlc, .init = typebuilder_init, .fini = typebuilder_fini)
{
  const dds_topic_descriptor_t *descs[] = {
    &Float128Types_members_desc, &Float128Types_appendable_members_desc,
    &Float128Types_mutable_members_desc, &Float128Types_with_union_desc
  };
  for (size_t i = 0; i < sizeof (descs) / sizeof (descs[0]); i++)
    check_topic_desc (descs[i]);
}

/* The same for long double keys, which compare by their bits */
CU_Test(ddsc_typebuilder, float128_idlc_keys, .init = typebuilder_init, .fini = typebuilder_fini)
{
  const dds_topic_descriptor_t *descs[] = {
    &Float128Types_key_scalar_desc, &Float128Types_key_array_desc,
    &Float128Types_key_nested_desc, &Float128Types_key_mutable_desc
  };
  for (size_t i = 0; i < sizeof (descs) / sizeof (descs[0]); i++)
    check_topic_desc (descs[i]);
}

static void check_descriptor_layout (const dds_topic_descriptor_t *desc, const dds_topic_descriptor_t *generated,
  const void *sample, size_t size, size_t align)
{
  tprintf ("Layout of %s\n", desc->m_typename);
  CU_ASSERT_EQ_FATAL (generated->m_size, size);
  CU_ASSERT_EQ_FATAL (generated->m_align, align);
  CU_ASSERT_EQ (generated->m_nkeys, desc->m_nkeys);

  /* Distinct values in each field expose incorrect offsets and array/sequence
     strides without depending on the ordering of descriptor instructions. */
  dds_ostreamLE_t expected, actual;
  xcdr2_ser (sample, desc, &expected);
  xcdr2_ser (sample, generated, &actual);
  CU_ASSERT_MEMEQ (actual.x.m_buffer, actual.x.m_index, expected.x.m_buffer, expected.x.m_index);
  dds_ostreamLE_fini (&actual, &dds_cdrstream_default_allocator);

  void *decoded;
  xcdr2_deser (expected.x.m_buffer, expected.x.m_index, &decoded, generated);
  xcdr2_ser (decoded, desc, &actual);
  CU_ASSERT_MEMEQ (actual.x.m_buffer, actual.x.m_index, expected.x.m_buffer, expected.x.m_index);
  dds_sample_free (decoded, generated, DDS_FREE_ALL);
  dds_ostreamLE_fini (&actual, &dds_cdrstream_default_allocator);
  dds_ostreamLE_fini (&expected, &dds_cdrstream_default_allocator);
}

static void check_layout_sample (const dds_topic_descriptor_t *desc, const void *sample, size_t size, size_t align)
{
  char topic_name[100];
  create_unique_topic_name ("typebuilder_layout", topic_name, sizeof (topic_name));
  const dds_entity_t topic = dds_create_topic (g_participant, desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);
  struct ddsi_type *type;
  topic_type_ref (topic, &type);
  dds_topic_descriptor_t generated = { 0 };
  CU_ASSERT_EQ_FATAL (ddsi_topic_descriptor_from_type (gv_from_topic (topic), &generated, type), DDS_RETCODE_OK);
  check_descriptor_layout (desc, &generated, sample, size, align);
  ddsi_topic_descriptor_fini (&generated);
  topic_type_unref (topic, type);
  CU_ASSERT_EQ (dds_delete (topic), DDS_RETCODE_OK);
}

CU_Test (ddsc_typebuilder, invalid_layout, .init = typebuilder_init, .fini = typebuilder_fini)
{
  char topic_name[100];
  create_unique_topic_name ("typebuilder_invalid_layout", topic_name, sizeof (topic_name));
  const dds_entity_t topic = dds_create_topic (g_participant, &TypeBuilderTypes_t1_desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);
  struct ddsi_domaingv *gv = gv_from_topic (topic);

  /* The type library rejects inline cycles during validation. Construct a
     resolved graph here to exercise the descriptor builder's own layout
     checks, without allocating objects whose declared sizes overflow. */
  struct ddsi_type scalar = { .xt._d = DDS_XTypes_TK_UINT64 };
  uint32_t array_bound = UINT32_MAX;
  struct ddsi_type array = {
    .xt._d = DDS_XTypes_TK_ARRAY,
    .xt._u.array.c.element_type = &scalar,
    .xt._u.array.bounds = { ._length = 1, ._buffer = &array_bound }
  };
  struct ddsi_type string = {
    .xt._d = DDS_XTypes_TK_STRING8,
    .xt._u.str8.bound = UINT32_MAX
  };
  struct ddsi_type large_string = {
    .xt._d = DDS_XTypes_TK_STRING8,
    .xt._u.str8.bound = UINT32_MAX - 1
  };
  struct ddsi_type discriminator = { .xt._d = DDS_XTypes_TK_UINT32 };
  struct ddsi_type small_scalar = { .xt._d = DDS_XTypes_TK_UINT8 };
  int32_t label = 1;
  struct xt_union_member union_members[2] = {
    { .id = 0, .flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD, .detail.name = "a", .type = &small_scalar,
      .label_seq = { ._length = 1, ._buffer = &label } },
    { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD, .detail.name = "b", .type = &scalar }
  };
  struct ddsi_type unlabeled_union = {
    .state = DDSI_TYPE_RESOLVED,
    .xt.kind = DDSI_TYPEID_KIND_COMPLETE,
    .xt.id.x._d = DDS_XTypes_EK_COMPLETE,
    .xt._d = DDS_XTypes_TK_UNION,
    .xt._u.union_type.flags = DDS_XTypes_IS_FINAL,
    .xt._u.union_type.detail.type_name = "UnlabeledUnion",
    .xt._u.union_type.disc_type = &discriminator,
    .xt._u.union_type.members = { .length = 2, .seq = union_members }
  };
  struct xt_struct_member members[2] = {
    { .id = 0, .flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD, .detail.name = "value" },
    { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD, .detail.name = "after", .type = &scalar }
  };
  struct ddsi_type root = {
    .state = DDSI_TYPE_RESOLVED,
    .xt.kind = DDSI_TYPEID_KIND_COMPLETE,
    .xt.id.x._d = DDS_XTypes_EK_COMPLETE,
    .xt._d = DDS_XTypes_TK_STRUCTURE,
    .xt._u.structure.flags = DDS_XTypes_IS_FINAL,
    .xt._u.structure.detail.type_name = "InvalidLayout",
    .xt._u.structure.members.seq = members
  };
  const struct {
    const char *name;
    struct ddsi_type *member_type;
    uint32_t member_count;
  } cases[] = {
    { "inline cycle", &root, 1 },
    { "array size overflow", &array, 1 },
    { "bounded string terminator overflow", &string, 1 },
    { "member alignment overflow", &large_string, 2 },
    { "union member without labels or default", &unlabeled_union, 1 }
  };
  for (size_t n = 0; n < sizeof (cases) / sizeof (cases[0]); n++)
  {
    tprintf ("Rejecting %s\n", cases[n].name);
    root.xt._u.structure.members.length = cases[n].member_count;
    members[0].type = cases[n].member_type;
    dds_topic_descriptor_t generated = { 0 };
    const dds_return_t ret = ddsi_topic_descriptor_from_type (gv, &generated, &root);
    if (ret == DDS_RETCODE_OK)
      ddsi_topic_descriptor_fini (&generated);
    CU_ASSERT_EQ (ret, DDS_RETCODE_BAD_PARAMETER);
  }
  CU_ASSERT_EQ (dds_delete (topic), DDS_RETCODE_OK);
}

CU_Test (ddsc_typebuilder, mutable_inheritance_layout, .init = typebuilder_init, .fini = typebuilder_fini)
{
  const TypeBuilderTypes_InheritanceSample sample = {
    .parent = { .parent = { .deepBase = 1 }, .valueA = 2, .valueB = 3 },
    .valueC = 4,
    .sub = { .parent = { .parent = { .deepBase = 5 }, .valueA = 6, .valueB = 7 }, .valueD = 8 },
    .valueE = 9
  };
  check_layout_sample (&TypeBuilderTypes_InheritanceSample_desc, &sample, sizeof (sample), dds_alignof (TypeBuilderTypes_InheritanceSample));
}

static void check_inherited_key (const dds_topic_descriptor_t *idlc, const void *sample, const uint8_t *expected, size_t size)
{
  const dds_entity_t topic = dds_create_topic (g_participant, idlc, "InheritedKey", NULL, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);
  dds_typeinfo_t *type_info;
  CU_ASSERT_EQ_FATAL (dds_get_typeinfo (topic, &type_info), DDS_RETCODE_OK);
  dds_topic_descriptor_t *runtime;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0, &runtime), DDS_RETCODE_OK);
  CU_ASSERT_MEMEQ_FATAL (runtime->m_ops, runtime->m_nops * sizeof (*runtime->m_ops), idlc->m_ops, idlc->m_nops * sizeof (*idlc->m_ops));
  CU_ASSERT_EQ_FATAL (runtime->m_nkeys, idlc->m_nkeys);
  for (uint32_t k = 0; k < idlc->m_nkeys; k++)
  {
    CU_ASSERT_STREQ (runtime->m_keys[k].m_name, idlc->m_keys[k].m_name);
    CU_ASSERT_EQ (runtime->m_keys[k].m_idx, idlc->m_keys[k].m_idx);
    CU_ASSERT_EQ (runtime->m_keys[k].m_offset, idlc->m_keys[k].m_offset);
  }

  const struct dds_cdrstream_allocator *alloc = &dds_cdrstream_default_allocator;
  const dds_topic_descriptor_t *descs[] = { idlc, runtime };
  for (size_t i = 0; i < sizeof (descs) / sizeof (descs[0]); i++)
  {
    struct dds_cdrstream_desc desc;
    CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, descs[i]), DDS_RETCODE_OK);
    dds_ostreamBE_t os;
    dds_ostreamBE_init (&os, alloc, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
    CU_ASSERT_FATAL (dds_stream_write_keyBE (&os, DDS_CDR_KEY_SERIALIZATION_KEYHASH, alloc, sample, &desc));
    CU_ASSERT_MEMEQ (os.x.m_buffer, os.x.m_index, expected, size);
    dds_ostreamBE_fini (&os, alloc);
    dds_cdrstream_desc_fini (&desc, alloc);
  }
  dds_delete_topic_descriptor (runtime);
  dds_free_typeinfo (type_info);
  CU_ASSERT_EQ (dds_delete (topic), DDS_RETCODE_OK);
}

CU_Test (ddsc_typebuilder, nested_inherited_key_offsets, .init = typebuilder_init, .fini = typebuilder_fini)
{
  const TypeBuilderTypes_t87 forward = {
    .mutable_key.parent.parent = { .n2_1 = 0x1122, .n2_2 = 0x3344 },
    .appendable_key.parent.parent = { .n2_1 = 0x5566, .n2_2 = 0x7788 }
  };
  const TypeBuilderTypes_t88 backward = {
    .ordinary_base = { .n2_1 = 1, .n2_2 = 2 },
    .mutable_key.parent.parent = { .n2_1 = 0x1122, .n2_2 = 0x3344 },
    .final_key.parent.parent = { .n2_1 = 0x5566, .n2_2 = 0x7788 }
  };
  const uint8_t expected[] = { 0x33, 0x44, 0x11, 0x22, 0x77, 0x88, 0x55, 0x66 };
  check_inherited_key (&TypeBuilderTypes_t87_desc, &forward, expected, sizeof (expected));
  check_inherited_key (&TypeBuilderTypes_t88_desc, &backward, expected, sizeof (expected));
}

CU_Test (ddsc_typebuilder, implicit_inherited_key_order, .init = typebuilder_init, .fini = typebuilder_fini)
{
  const TypeBuilderTypes_t89 sample = {
    .value = { .parent = { .late = 30, .early = 5 }, .middle = 15 }, .lead = 1
  };
  const char * const names[] = { "lead", "value.early", "value.middle", "value.late" };
  assert_key_names (&TypeBuilderTypes_t89_desc, 4, names);
  const uint32_t definition_order[] = { 3, 1, 2, 0 };
  for (uint32_t k = 0; k < TypeBuilderTypes_t89_desc.m_nkeys; k++)
    CU_ASSERT_EQ (TypeBuilderTypes_t89_desc.m_keys[k].m_idx, definition_order[k]);
  const uint8_t expected[] = { 1, 5, 15, 30 };
  check_inherited_key (&TypeBuilderTypes_t89_desc, &sample, expected, sizeof (expected));
}

CU_Test (ddsc_typebuilder, final_appendable_inherited_key_order, .init = typebuilder_init, .fini = typebuilder_fini)
{
  const TypeBuilderTypes_t90 sample = {
    .f = { .parent = { .late = 30, .early = 5 }, .middle = 15, .first = 0 },
    .a = { .parent = { .late = 130, .early = 105 }, .middle = 115, .first = 100 }
  };
  const uint8_t expected[] = { 100, 105, 115, 130, 0, 5, 15, 30 };
  check_inherited_key (&TypeBuilderTypes_t90_desc, &sample, expected, sizeof (expected));
}

CU_Test (ddsc_typebuilder, recursive_layout, .init = typebuilder_init, .fini = typebuilder_fini)
{
  TypeBuilderTypes_t76 children[2] = {
    { .parent = { .id = 0x11223344, .tag = 0x51 }, .value = 0x61 },
    { .parent = { .id = 0x22334455, .tag = 0x52 }, .value = 0x62 }
  };
  TypeBuilderTypes_t76 derived = {
    .parent = {
      .id = 0x33445566,
      .children = { ._maximum = 2, ._length = 2, ._buffer = children },
      .tag = 0x53
    },
    .value = 0x63
  };
  TypeBuilderTypes_t77 arrays = {
    .before = 0x71, .values = { derived, children[1] }, .after = UINT64_C (0x1020304050607080)
  };
  TypeBuilderTypes_t78 end = { .before = 0x81, .after = 0x8283 };
  TypeBuilderTypes_t79 link = { .id = UINT64_C (0x2030405060708090), .target = &end, .tag = 0x84 };
  TypeBuilderTypes_t80 optional = { .before = 0x85, .next = &link, .after = 0x8687 };
  TypeBuilderTypes_t82 nodes[2] = {
    { .before = 0x91, .choice = { ._d = 3, ._u.value = UINT64_C (0x30405060708090a0) }, .after = 0x9293 },
    { .before = 0x94, .choice = { ._d = 99, ._u.value = UINT64_C (0x405060708090a0b0) }, .after = 0x9596 }
  };
  TypeBuilderTypes_t82 node = {
    .before = 0xa1,
    .choice = { ._d = 2, ._u.children = { ._maximum = 2, ._length = 2, ._buffer = nodes } },
    .after = 0xa2a3
  };
  const struct {
    const dds_topic_descriptor_t *desc;
    const void *sample;
    size_t size;
    size_t align;
  } cases[] = {
    { &TypeBuilderTypes_t75_desc, &derived.parent, sizeof (derived.parent), dds_alignof (TypeBuilderTypes_t75) },
    { &TypeBuilderTypes_t76_desc, &derived, sizeof (derived), dds_alignof (TypeBuilderTypes_t76) },
    { &TypeBuilderTypes_t77_desc, &arrays, sizeof (arrays), dds_alignof (TypeBuilderTypes_t77) },
    { &TypeBuilderTypes_t80_desc, &optional, sizeof (optional), dds_alignof (TypeBuilderTypes_t80) },
    { &TypeBuilderTypes_t79_desc, &link, sizeof (link), dds_alignof (TypeBuilderTypes_t79) },
    { &TypeBuilderTypes_t81_desc, &node.choice, sizeof (node.choice), dds_alignof (TypeBuilderTypes_t81) },
    { &TypeBuilderTypes_t82_desc, &node, sizeof (node), dds_alignof (TypeBuilderTypes_t82) }
  };
  for (size_t n = 0; n < sizeof (cases) / sizeof (cases[0]); n++)
    check_layout_sample (cases[n].desc, cases[n].sample, cases[n].size, cases[n].align);
}

CU_Test (ddsc_typebuilder, recursive_pointer_layout, .init = typebuilder_init, .fini = typebuilder_fini)
{
  /* IDLC requires complete optional member types. Its nonrecursive pointer
     chain has the same C layout and wire data as this finite recursive sample. */
  dds_dynamic_type_t optional = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_STRUCTURE, .name = "recursive_layout_optional"
  });
  dds_dynamic_type_t link = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_STRUCTURE, .name = "recursive_layout_link"
  });
  CU_ASSERT_EQ_FATAL (optional.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (link.ret, DDS_RETCODE_OK);
  dds_dynamic_type_t alias = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_ALIAS, .name = "recursive_layout_alias", .base_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&optional))
  });
  CU_ASSERT_EQ_FATAL (alias.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&optional, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT8, "before")), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&optional, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&link), "next")), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_optional (&optional, 1, true), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&optional, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT16, "after")), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&link, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT64, "id")), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&link, DDS_DYNAMIC_MEMBER (alias, "target")), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_external (&link, 1, true), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&link, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT8, "tag")), DDS_RETCODE_OK);

  TypeBuilderTypes_t78 end = { .before = 0x81, .after = 0x8283 };
  TypeBuilderTypes_t79 link_sample = { .id = UINT64_C (0x2030405060708090), .target = &end, .tag = 0x84 };
  TypeBuilderTypes_t80 optional_sample = { .before = 0x85, .next = &link_sample, .after = 0x8687 };
  const struct {
    dds_dynamic_type_t *type;
    const dds_topic_descriptor_t *reference;
    const void *sample;
    size_t size;
    size_t align;
  } cases[] = {
    { &optional, &TypeBuilderTypes_t80_desc, &optional_sample, sizeof (optional_sample), dds_alignof (TypeBuilderTypes_t80) },
    { &link, &TypeBuilderTypes_t79_desc, &link_sample, sizeof (link_sample), dds_alignof (TypeBuilderTypes_t79) }
  };
  for (size_t n = 0; n < sizeof (cases) / sizeof (cases[0]); n++)
  {
    dds_typeinfo_t *type_info;
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (cases[n].type, &type_info), DDS_RETCODE_OK);
    dds_topic_descriptor_t *desc;
    CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0, &desc), DDS_RETCODE_OK);
    check_descriptor_layout (cases[n].reference, desc, cases[n].sample, cases[n].size, cases[n].align);
    dds_delete_topic_descriptor (desc);
    dds_free_typeinfo (type_info);
  }
  dds_dynamic_type_unref (&optional);
  dds_dynamic_type_unref (&link);
}

/* Creates final structs x0 { octet v; } and xk { x(k-1) a, b; } for 0 < k <= n,
   in which following the members of xn visits 2^n octets */
static void create_shared_nested_structs (dds_dynamic_type_t *level, int n)
{
  level[0] = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "x0" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&level[0], DDS_DYNAMIC_TYPE_EXT_FINAL), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&level[0], DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT8, "v")), DDS_RETCODE_OK);
  for (int k = 1; k <= n; k++)
  {
    char name[8];
    (void) snprintf (name, sizeof (name), "x%d", k);
    level[k] = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = name });
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&level[k], DDS_DYNAMIC_TYPE_EXT_FINAL), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&level[k], DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&level[k - 1]), "a")), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&level[k], DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&level[k - 1]), "b")), DDS_RETCODE_OK);
  }
}

/* The type has a member of every level, so the members of a level jump back
   to the ops of the level below. Checking whether a sample can be copied as
   a block of memory would take 2^29 steps if a nested struct were checked
   once for each member it ends up in. */
CU_Test (ddsc_typebuilder, check_optimize_shared_nested_structs, .init = typebuilder_init, .fini = typebuilder_fini)
{
  enum { N = 28 };
  dds_dynamic_type_t level[N + 1];
  create_shared_nested_structs (level, N);
  dds_dynamic_type_t dtype = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "t" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&dtype, DDS_DYNAMIC_TYPE_EXT_FINAL), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dtype, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "first")), DDS_RETCODE_OK);
  for (int k = 0; k <= N; k++)
  {
    char name[8];
    (void) snprintf (name, sizeof (name), "m%d", k);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dtype, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&level[k]), name)), DDS_RETCODE_OK);
  }
  dds_typeinfo_t *type_info;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&dtype, &type_info), DDS_RETCODE_OK);
  dds_topic_descriptor_t *desc;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0, &desc), DDS_RETCODE_OK);
  /* An int32, then 2^29 - 1 octets */
  const uint32_t size = 4 + (UINT32_C (1) << (N + 1)) - 1;
  CU_ASSERT_EQ (desc->m_size, size + 1);
  struct dds_cdrstream_desc cdrstream_desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&cdrstream_desc, desc), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_stream_check_optimize (&cdrstream_desc, DDSI_RTPS_CDR_ENC_VERSION_1), size);
  CU_ASSERT_EQ (dds_stream_check_optimize (&cdrstream_desc, DDSI_RTPS_CDR_ENC_VERSION_2), size);
  dds_cdrstream_desc_fini (&cdrstream_desc, &dds_cdrstream_default_allocator);
  const dds_entity_t topic = dds_create_topic (g_participant, desc, "check_optimize_shared_nested_structs", NULL, NULL);
  CU_ASSERT_GT (topic, 0);
  dds_delete_topic_descriptor (desc);
  dds_free_typeinfo (type_info);
  dds_dynamic_type_unref (&dtype);
  for (int k = 0; k <= N; k++)
    dds_dynamic_type_unref (&level[k]);
}

/* The type has one member, of the deepest level, so the members of every
   level jump forward to the ops of the level below. Looking at the ops of a
   nested struct once for every member it ends up in, as is done when
   creating a topic, would take 2^28 steps. */
CU_Test (ddsc_typebuilder, ops_info_shared_nested_structs, .init = typebuilder_init, .fini = typebuilder_fini)
{
  enum { N = 28 };
  dds_dynamic_type_t level[N + 1];
  create_shared_nested_structs (level, N);
  dds_dynamic_type_t dtype = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "t" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&dtype, DDS_DYNAMIC_TYPE_EXT_FINAL), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dtype, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "first")), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dtype, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&level[N]), "m")), DDS_RETCODE_OK);
  dds_typeinfo_t *type_info;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&dtype, &type_info), DDS_RETCODE_OK);
  dds_topic_descriptor_t *desc;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0, &desc), DDS_RETCODE_OK);
  const dds_entity_t topic = dds_create_topic (g_participant, desc, "ops_info_shared_nested_structs", NULL, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);
  const dds_entity_t writer = dds_create_writer (g_participant, topic, NULL, NULL);
  CU_ASSERT_GT_FATAL (writer, 0);
  const dds_entity_t reader = dds_create_reader (g_participant, topic, NULL, NULL);
  CU_ASSERT_GT_FATAL (reader, 0);
  dds_delete_topic_descriptor (desc);
  dds_free_typeinfo (type_info);
  dds_dynamic_type_unref (&dtype);
  for (int k = 0; k <= N; k++)
    dds_dynamic_type_unref (&level[k]);
}

/* Creates a keyed struct NAME with an int32 and a key member of type MEMBER */
static dds_dynamic_type_t create_keyed_struct (const char *name, dds_dynamic_type_t *member)
{
  dds_dynamic_type_t dtype = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = name });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&dtype, DDS_DYNAMIC_TYPE_EXT_FINAL), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dtype, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "first")), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dtype, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (member), "m")), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_key (&dtype, 1, true), DDS_RETCODE_OK);
  return dtype;
}

/* Every octet in a key of a type of N levels is a key field, so there are
   2^N. A descriptor holds 4096 with a path of 14 parts, but not 2^28, and
   collecting them all before finding out would take exponential time and
   memory. */
CU_Test (ddsc_typebuilder, keys_shared_nested_structs, .init = typebuilder_init, .fini = typebuilder_fini)
{
  enum { N = 28 };
  dds_dynamic_type_t level[N + 1];
  create_shared_nested_structs (level, N);
  static const struct { int level; dds_return_t ret; } tests[] = {
    { 12, DDS_RETCODE_OK }, { 13, DDS_RETCODE_UNSUPPORTED }, { N, DDS_RETCODE_UNSUPPORTED }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    char name[16];
    (void) snprintf (name, sizeof (name), "keyed%d", tests[i].level);
    dds_dynamic_type_t dtype = create_keyed_struct (name, &level[tests[i].level]);
    dds_typeinfo_t *type_info;
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&dtype, &type_info), DDS_RETCODE_OK);
    dds_topic_descriptor_t *desc = NULL;
    CU_ASSERT_EQ (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0, &desc), tests[i].ret);
    if (tests[i].ret == DDS_RETCODE_OK)
    {
      CU_ASSERT_EQ (desc->m_nkeys, 1u << tests[i].level);
      const dds_entity_t topic = dds_create_topic (g_participant, desc, name, NULL, NULL);
      CU_ASSERT_GT (topic, 0);
      dds_delete_topic_descriptor (desc);
    }
    else
    {
      CU_ASSERT_EQ (desc, NULL);
    }
    dds_free_typeinfo (type_info);
    dds_dynamic_type_unref (&dtype);
  }
  for (int k = 0; k <= N; k++)
    dds_dynamic_type_unref (&level[k]);
}

/* A key of nested structs that are used more than once but have no key field,
   because the structs at the bottom are empty or because the key fields of
   the structs are structs: the key has no key fields, but looking for them
   in every struct it holds would take 2^28 steps. A member of the key that
   is external needs memory all the same, also in a struct without key
   fields. */
CU_Test (ddsc_typebuilder, keys_shared_nested_structs_without_key_fields, .init = typebuilder_init, .fini = typebuilder_fini)
{
  enum { N = 28 };
  for (int variant = 0; variant < 3; variant++)
  {
    /* variant 0: y0 is empty, yk is { y(k-1) a, b; }
       variant 1: as 0, but yk is { @key y(k-1) a, b; octet v; }
       variant 2: as 0, but yN is { @external y(N-1) a; y(N-1) b; } */
    dds_dynamic_type_t level[N + 1];
    level[0] = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "y0" });
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&level[0], DDS_DYNAMIC_TYPE_EXT_FINAL), DDS_RETCODE_OK);
    for (int k = 1; k <= N; k++)
    {
      char name[8];
      (void) snprintf (name, sizeof (name), "y%d", k);
      level[k] = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = name });
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&level[k], DDS_DYNAMIC_TYPE_EXT_FINAL), DDS_RETCODE_OK);
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&level[k], DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&level[k - 1]), "a")), DDS_RETCODE_OK);
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&level[k], DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&level[k - 1]), "b")), DDS_RETCODE_OK);
      if (variant == 1)
      {
        CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&level[k], DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT8, "v")), DDS_RETCODE_OK);
        CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_key (&level[k], 0, true), DDS_RETCODE_OK);
        CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_key (&level[k], 1, true), DDS_RETCODE_OK);
      }
      else if (variant == 2 && k == N)
      {
        CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_external (&level[k], 0, true), DDS_RETCODE_OK);
      }
    }
    char name[32];
    (void) snprintf (name, sizeof (name), "keyed_without_key_fields%d", variant);
    dds_dynamic_type_t dtype = create_keyed_struct (name, &level[N]);
    dds_typeinfo_t *type_info;
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&dtype, &type_info), DDS_RETCODE_OK);
    dds_topic_descriptor_t *desc = NULL;
    CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0, &desc), DDS_RETCODE_OK);
    CU_ASSERT_EQ (desc->m_nkeys, 0);
    CU_ASSERT_EQ ((desc->m_flagset & DDS_TOPIC_KEY_NO_ALLOC) != 0, variant != 2);
    const dds_entity_t topic = dds_create_topic (g_participant, desc, name, NULL, NULL);
    CU_ASSERT_GT (topic, 0);
    dds_delete_topic_descriptor (desc);
    dds_free_typeinfo (type_info);
    dds_dynamic_type_unref (&dtype);
    for (int k = 0; k <= N; k++)
      dds_dynamic_type_unref (&level[k]);
  }
}

CU_Test (ddsc_typebuilder, external_float128_layout, .init = typebuilder_init, .fini = typebuilder_fini)
{
  /* An external member occupies a pointer. */
  struct float128_sample {
    uint8_t before;
    uint64_t (*value)[2];
    uint32_t after;
  };
  dds_dynamic_type_t dtype = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_STRUCTURE, .name = "external_float128_layout"
  });
  CU_ASSERT_EQ_FATAL (dtype.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dtype, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT8, "before")), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dtype, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_FLOAT128, "value")), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_external (&dtype, 1, true), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dtype, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT32, "after")), DDS_RETCODE_OK);
  dds_typeinfo_t *type_info;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&dtype, &type_info), DDS_RETCODE_OK);
  dds_topic_descriptor_t *desc;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0, &desc), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (desc->m_size, sizeof (struct float128_sample));
  CU_ASSERT_EQ_FATAL (desc->m_align, dds_alignof (struct float128_sample));
  CU_ASSERT_EQ_FATAL (DDS_OP_TYPE (desc->m_ops[2]), DDS_OP_VAL_16BY);
  CU_ASSERT_FATAL (desc->m_ops[2] & DDS_OP_FLAG_EXT);
  CU_ASSERT_EQ (desc->m_ops[3], offsetof (struct float128_sample, value));
  CU_ASSERT_EQ (desc->m_ops[5], offsetof (struct float128_sample, after));

  uint64_t value[2] = { UINT64_C (0x5a5a5a5a5a5a5a5a), UINT64_C (0x5a5a5a5a5a5a5a5a) };
  const struct float128_sample sample = { .before = 0x11, .value = &value, .after = 0x22334455 };
  const uint8_t expected[] = {
    0x11, 0, 0, 0,
    0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a,
    0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a,
    0x55, 0x44, 0x33, 0x22
  };
  dds_ostreamLE_t os;
  xcdr2_ser (&sample, desc, &os);
  CU_ASSERT_MEMEQ (os.x.m_buffer, os.x.m_index, expected, sizeof (expected));
  dds_ostreamLE_fini (&os, &dds_cdrstream_default_allocator);
  dds_delete_topic_descriptor (desc);
  dds_free_typeinfo (type_info);
  dds_dynamic_type_unref (&dtype);
}

/* IDLC does not map FLOAT128 to C, so a float128 is 16 bytes with the
   alignment of a 64-bit integer, holding the value in native byte order */
struct f128 { uint64_t w[2]; };
struct f128_key { struct f128 k; int32_t v; };
struct f128_key_array { struct f128 k[2]; int32_t v; };

enum f128_key_shape { F128_KEY_SCALAR, F128_KEY_ARRAY, F128_KEY_NESTED };

static dds_dynamic_type_t f128_key_type (enum f128_key_shape shape, const char *name)
{
  dds_dynamic_type_t dtype = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = name });
  CU_ASSERT_EQ_FATAL (dtype.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&dtype, DDS_DYNAMIC_TYPE_EXT_FINAL), DDS_RETCODE_OK);
  switch (shape)
  {
    case F128_KEY_SCALAR:
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dtype, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_FLOAT128, "k")), DDS_RETCODE_OK);
      break;
    case F128_KEY_ARRAY: {
      char aname[64];
      (void) snprintf (aname, sizeof (aname), "%s_array", name);
      dds_dynamic_type_t darray = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
        .kind = DDS_DYNAMIC_ARRAY, .name = aname, .element_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_FLOAT128),
        .bounds = (uint32_t[]) { 2 }, .num_bounds = 1
      });
      CU_ASSERT_EQ_FATAL (darray.ret, DDS_RETCODE_OK);
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dtype, DDS_DYNAMIC_MEMBER (darray, "k")), DDS_RETCODE_OK);
      break;
    }
    case F128_KEY_NESTED: {
      char iname[64];
      (void) snprintf (iname, sizeof (iname), "%s_inner", name);
      dds_dynamic_type_t dinner = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = iname });
      CU_ASSERT_EQ_FATAL (dinner.ret, DDS_RETCODE_OK);
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&dinner, DDS_DYNAMIC_TYPE_EXT_FINAL), DDS_RETCODE_OK);
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dinner, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_FLOAT128, "f")), DDS_RETCODE_OK);
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dtype, DDS_DYNAMIC_MEMBER (dinner, "k")), DDS_RETCODE_OK);
      break;
    }
  }
  CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_key (&dtype, 0, true), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dtype, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "v")), DDS_RETCODE_OK);
  return dtype;
}

/* Sets the native representation of the float128 from its 16 bytes in
   little-endian order */
static void f128_set (struct f128 *x, const uint8_t le[16])
{
  uint8_t native[16];
  for (int i = 0; i < 16; i++)
    native[i] = (DDSRT_ENDIAN == DDSRT_LITTLE_ENDIAN) ? le[i] : le[15 - i];
  memcpy (x, native, sizeof (*x));
}

static void f128_key_check_desc (enum f128_key_shape shape, const dds_topic_descriptor_t *desc)
{
  CU_ASSERT_EQ_FATAL (desc->m_nkeys, 1u);
  CU_ASSERT_EQ (desc->m_size, (shape == F128_KEY_ARRAY) ? sizeof (struct f128_key_array) : sizeof (struct f128_key));
  CU_ASSERT_EQ (desc->m_align, dds_alignof (struct f128_key));
  const uint32_t *adr = desc->m_ops;
  while (DDS_OP (*adr) != DDS_OP_ADR)
    adr++;
  CU_ASSERT_FATAL (*adr & DDS_OP_FLAG_KEY);
  switch (shape)
  {
    case F128_KEY_SCALAR:
      CU_ASSERT_EQ (DDS_OP_TYPE (*adr), DDS_OP_VAL_16BY);
      break;
    case F128_KEY_ARRAY:
      CU_ASSERT_EQ (DDS_OP_TYPE (*adr), DDS_OP_VAL_ARR);
      CU_ASSERT_EQ (DDS_OP_SUBTYPE (*adr), DDS_OP_VAL_16BY);
      CU_ASSERT_EQ (adr[2], 2u);
      break;
    case F128_KEY_NESTED:
      CU_ASSERT (DDS_OP_TYPE (*adr) == DDS_OP_VAL_EXT || DDS_OP_TYPE (*adr) == DDS_OP_VAL_16BY);
      break;
  }
}

static void f128_key_check_cdr (enum f128_key_shape shape, struct dds_cdrstream_desc *cdesc, const void *sample, const uint8_t *le, uint32_t n)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  uint8_t expected_le[32], expected_be[32];
  for (uint32_t e = 0; e < n; e++)
    for (int i = 0; i < 16; i++)
    {
      expected_le[16 * e + (uint32_t) i] = le[16 * e + (uint32_t) i];
      expected_be[16 * e + (uint32_t) i] = le[16 * e + 15 - (uint32_t) i];
    }
  for (int v = 0; v < 2; v++)
  {
    const enum dds_cdr_enc_version xv = v ? DDSI_RTPS_CDR_ENC_VERSION_2 : DDSI_RTPS_CDR_ENC_VERSION_1;
    tprintf ("shape %d XCDR%d\n", (int) shape, v + 1);

    // The key on its own in native byte order, as written from a sample
    dds_ostream_t oskey;
    dds_ostream_init (&oskey, a, 0, xv);
    CU_ASSERT_FATAL (dds_stream_write_key (&oskey, DDS_CDR_KEY_SERIALIZATION_SAMPLE, a, sample, cdesc));
    CU_ASSERT_MEMEQ (oskey.m_buffer, oskey.m_index, (DDSRT_ENDIAN == DDSRT_LITTLE_ENDIAN) ? expected_le : expected_be, 16 * n);
    dds_ostream_fini (&oskey, a);

    // The big-endian key holder of data in native byte order
    dds_ostream_t os;
    dds_ostream_init (&os, a, 0, xv);
    CU_ASSERT_FATAL (dds_stream_write_sample (&os, a, sample, cdesc));
    dds_istream_t is;
    dds_istream_init_well_formed (&is, os.m_index, os.m_buffer, xv);
    dds_ostreamBE_t osbe;
    dds_ostreamBE_init (&osbe, a, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
    CU_ASSERT_FATAL (dds_stream_extract_keyBE_from_data (&is, &osbe, a, cdesc));
    CU_ASSERT_MEMEQ (osbe.x.m_buffer, osbe.x.m_index, expected_be, 16 * n);
    dds_ostreamBE_fini (&osbe, a);

    // And the same data written big-endian, normalized back to native order
    dds_ostreamBE_t osdbe;
    dds_ostreamBE_init (&osdbe, a, 0, xv);
    CU_ASSERT_FATAL (dds_stream_write_sampleBE (&osdbe, a, sample, cdesc));
    CU_ASSERT_MEMEQ (osdbe.x.m_buffer, 16 * n, expected_be, 16 * n);
    uint32_t actsize;
    CU_ASSERT_EQ_FATAL (dds_stream_normalize (osdbe.x.m_buffer, osdbe.x.m_index, DDSRT_ENDIAN == DDSRT_LITTLE_ENDIAN, xv, cdesc, false, &actsize), DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_MEMEQ (osdbe.x.m_buffer, osdbe.x.m_index, os.m_buffer, os.m_index);
    dds_ostreamBE_fini (&osdbe, a);
    dds_ostream_fini (&os, a);
  }
}

static void f128_key_check_instances (const dds_topic_descriptor_t *desc, const void *samples, size_t sample_size, size_t key_size, size_t v_offset)
{
  // samples: [0] and [2] have the same key, [1] a different one
  for (int v = 0; v < 2; v++)
  {
    char topic_name[100];
    create_unique_topic_name ("ddsc_typebuilder_f128", topic_name, sizeof (topic_name));
    dds_qos_t *qos = dds_create_qos ();
    dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_INFINITY);
    dds_qset_history (qos, DDS_HISTORY_KEEP_LAST, 1);
    dds_qset_data_representation (qos, 1, (dds_data_representation_id_t[]) { v ? DDS_DATA_REPRESENTATION_XCDR2 : DDS_DATA_REPRESENTATION_XCDR1 });
    const dds_entity_t topic = dds_create_topic (g_participant, desc, topic_name, qos, NULL);
    CU_ASSERT_GT_FATAL (topic, 0);
    const dds_entity_t reader = dds_create_reader (g_participant, topic, qos, NULL);
    CU_ASSERT_GT_FATAL (reader, 0);
    const dds_entity_t writer = dds_create_writer (g_participant, topic, qos, NULL);
    CU_ASSERT_GT_FATAL (writer, 0);
    dds_delete_qos (qos);
    const char *s = samples;
    dds_instance_handle_t ih[3];
    for (int i = 0; i < 3; i++)
    {
      CU_ASSERT_EQ_FATAL (dds_register_instance (writer, &ih[i], s + (size_t) i * sample_size), DDS_RETCODE_OK);
      CU_ASSERT_EQ_FATAL (dds_write (writer, s + (size_t) i * sample_size), DDS_RETCODE_OK);
    }
    CU_ASSERT_NEQ (ih[0], ih[1]);
    CU_ASSERT_EQ (ih[0], ih[2]);
    void *ptrs[4] = { NULL };
    dds_sample_info_t si[4];
    const int32_t n = dds_take (reader, ptrs, si, 4, 4);
    CU_ASSERT_EQ_FATAL (n, 2);
    for (int32_t i = 0; i < n; i++)
    {
      int32_t v_value;
      memcpy (&v_value, (const char *) ptrs[i] + v_offset, sizeof (v_value));
      CU_ASSERT_FATAL (v_value == 2 || v_value == 3);
      CU_ASSERT (memcmp (ptrs[i], s + (size_t) (v_value - 1) * sample_size, key_size) == 0);
    }
    CU_ASSERT_EQ (dds_return_loan (reader, ptrs, n), DDS_RETCODE_OK);
    CU_ASSERT_EQ (dds_delete (topic), DDS_RETCODE_OK);
  }
}

CU_Test (ddsc_typebuilder, float128_key, .init = typebuilder_init, .fini = typebuilder_fini)
{
  /* Bytes of the keys in little-endian order, with a low half that prints
     with leading zeros */
  static const uint8_t keys[3][32] = {
    { 1,0,0,0,0,0,0,0, 2,0,0,0,0,0,0,0, 0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18, 0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,0x20 },
    { 1,0,0,0,0,0,0,0, 3,0,0,0,0,0,0,0, 0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18, 0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,0x21 },
    { 1,0,0,0,0,0,0,0, 2,0,0,0,0,0,0,0, 0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18, 0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,0x20 }
  };
  static const char *names[] = { "float128_key", "float128_key_array", "float128_key_nested" };
  for (enum f128_key_shape shape = F128_KEY_SCALAR; shape <= F128_KEY_NESTED; shape++)
  {
    tprintf ("shape %d\n", (int) shape);
    dds_dynamic_type_t dtype = f128_key_type (shape, names[shape]);
    dds_typeinfo_t *type_info;
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&dtype, &type_info), DDS_RETCODE_OK);
    dds_topic_descriptor_t *desc;
    CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0, &desc), DDS_RETCODE_OK);
    f128_key_check_desc (shape, desc);

    struct dds_cdrstream_desc cdesc;
    CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&cdesc, desc), DDS_RETCODE_OK);
    // A single float128 fits in the 16 bytes of a key hash, an array of two does not
    const uint32_t fixed_flags = DDS_TOPIC_FIXED_KEY | DDS_TOPIC_FIXED_KEY_XCDR2 | DDS_TOPIC_FIXED_KEY_XCDR2_KEYHASH;
    CU_ASSERT_EQ (cdesc.flagset & fixed_flags, (shape == F128_KEY_ARRAY) ? 0u : fixed_flags);
    if (shape == F128_KEY_ARRAY)
    {
      struct f128_key_array samples[3];
      memset (samples, 0, sizeof (samples));
      for (int i = 0; i < 3; i++)
      {
        f128_set (&samples[i].k[0], keys[i]);
        f128_set (&samples[i].k[1], keys[i] + 16);
        samples[i].v = i + 1;
      }
      f128_key_check_cdr (shape, &cdesc, &samples[0], keys[0], 2);
      f128_key_check_instances (desc, samples, sizeof (samples[0]), sizeof (samples[0].k), offsetof (struct f128_key_array, v));
    }
    else
    {
      struct f128_key samples[3];
      memset (samples, 0, sizeof (samples));
      for (int i = 0; i < 3; i++)
      {
        f128_set (&samples[i].k, keys[i]);
        samples[i].v = i + 1;
      }
      f128_key_check_cdr (shape, &cdesc, &samples[0], keys[0], 1);
      f128_key_check_instances (desc, samples, sizeof (samples[0]), sizeof (samples[0].k), offsetof (struct f128_key, v));

      if (shape == F128_KEY_SCALAR)
      {
        /* The value prints as 32 hexadecimal digits: the high half followed
           by the low half, both with leading zeros */
        dds_ostream_t os;
        dds_ostream_init (&os, &dds_cdrstream_default_allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
        CU_ASSERT_FATAL (dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, &samples[0], &cdesc));
        dds_istream_t is;
        dds_istream_init_well_formed (&is, os.m_index, os.m_buffer, DDSI_RTPS_CDR_ENC_VERSION_2);
        char buf[100];
        (void) dds_stream_print_sample (&is, &cdesc, buf, sizeof (buf));
        CU_ASSERT_STREQ (buf, "{00000000000000020000000000000001,1}");
        dds_ostream_fini (&os, &dds_cdrstream_default_allocator);
      }
    }
    dds_cdrstream_desc_fini (&cdesc, &dds_cdrstream_default_allocator);
    dds_delete_topic_descriptor (desc);
    dds_free_typeinfo (type_info);
    dds_dynamic_type_unref (&dtype);
  }
}

/* union U switch (int32) { case 0: int32 x; case 1: U a[2]; }, with the
   elements of "a" external if EXTERNAL_ELEMENTS, or else with "a" a
   sequence<U,2>. Either way U has finite values, including its default
   value, which has case "x". The Dynamic Type API has no setter for
   external elements, so this sets the flag in the array type before the
   union is registered. */
static dds_dynamic_type_t make_union_with_collection_of_itself (const char *name, bool external_elements)
{
  dds_dynamic_type_t du = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_UNION, .name = name, .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32)
  });
  CU_ASSERT_EQ_FATAL (du.ret, DDS_RETCODE_OK);
  char collname[100];
  (void) snprintf (collname, sizeof (collname), "%s_collection", name);
  const uint32_t bounds[] = { 2 };
  dds_dynamic_type_t dcoll = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
    .kind = external_elements ? DDS_DYNAMIC_ARRAY : DDS_DYNAMIC_SEQUENCE, .name = collname,
    .element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&du)), .bounds = bounds, .num_bounds = 1
  });
  CU_ASSERT_EQ_FATAL (dcoll.ret, DDS_RETCODE_OK);
  if (external_elements)
  {
    for (int i = 0; i < 2; i++)
      if (dcoll.x[i] != NULL)
        ((struct ddsi_type *) dcoll.x[i])->xt._u.array.c.element_flags |= DDS_XTypes_IS_EXTERNAL;
  }
  int32_t labels[] = { 0, 1 };
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&du, DDS_DYNAMIC_UNION_MEMBER_PRIM (DDS_DYNAMIC_INT32, "x", 1, &labels[0])), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&du, DDS_DYNAMIC_UNION_MEMBER (dcoll, "a", 1, &labels[1])), DDS_RETCODE_OK);
  return du;
}

/* struct S { @key int32 k; @external S next; }, with "next" optional if
   OPTIONAL. Without it, every value of S contains another one, so that S
   has no finite value; with it, the values of S are finite. */
static dds_dynamic_type_t make_struct_with_external_self (const char *name, bool optional)
{
  dds_dynamic_type_t ds = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_STRUCTURE, .name = name
  });
  CU_ASSERT_EQ_FATAL (ds.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&ds, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "k")), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_key (&ds, 0, true), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&ds, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&ds), "next")), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_external (&ds, 1, true), DDS_RETCODE_OK);
  if (optional)
    CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_optional (&ds, 1, true), DDS_RETCODE_OK);
  return ds;
}

static dds_return_t register_and_create_descriptor (dds_dynamic_type_t *type)
{
  dds_typeinfo_t *type_info;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (type, &type_info), DDS_RETCODE_OK);
  dds_topic_descriptor_t *desc = NULL;
  const dds_return_t ret = dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0, &desc);
  if (ret == DDS_RETCODE_OK)
  {
    CU_ASSERT_NEQ (desc, NULL);
    dds_delete_topic_descriptor (desc);
  }
  else
  {
    CU_ASSERT_EQ (desc, NULL);
  }
  dds_free_typeinfo (type_info);
  return ret;
}

CU_Test (ddsc_typebuilder, external_array_element_recursion, .init = typebuilder_init, .fini = typebuilder_fini)
{
  /* A union that contains itself through an array of external elements in
     one case and ends the recursion in another is valid and has finite
     values, but the type builder lays out the elements of an array inline,
     so it cannot be built: that is unsupported, not a bad parameter. The
     same union with a sequence instead, which the builder lays out as a
     header, gives a descriptor, so the refusal is not because of its
     values. */
  dds_dynamic_type_t du = make_union_with_collection_of_itself ("external_array_element_recursion", true);
  CU_ASSERT_EQ (register_and_create_descriptor (&du), DDS_RETCODE_UNSUPPORTED);
  dds_dynamic_type_unref (&du);
  du = make_union_with_collection_of_itself ("external_array_element_recursion_seq", false);
  CU_ASSERT_EQ (register_and_create_descriptor (&du), DDS_RETCODE_OK);
  dds_dynamic_type_unref (&du);
}

CU_Test (ddsc_typebuilder, external_member_no_finite_value, .init = typebuilder_init, .fini = typebuilder_fini)
{
  /* The builder lays out an external member as a pointer, so it can build a
     struct that contains itself through one, but if the member is not
     optional, the struct has no finite value and the descriptor is refused
     as unsupported, as creating a topic refuses it. If the member is
     optional, the struct is accepted. */
  dds_dynamic_type_t ds = make_struct_with_external_self ("external_member_no_finite_value", false);
  CU_ASSERT_EQ (register_and_create_descriptor (&ds), DDS_RETCODE_UNSUPPORTED);
  dds_dynamic_type_unref (&ds);
  ds = make_struct_with_external_self ("external_member_no_finite_value_opt", true);
  CU_ASSERT_EQ (register_and_create_descriptor (&ds), DDS_RETCODE_OK);
  dds_dynamic_type_unref (&ds);
}

CU_Test (ddsc_typebuilder, recursive_key, .init = typebuilder_init, .fini = typebuilder_fini)
{
  /* struct A; struct B { @key @external A a; };
     struct A { @key @external B b; @key long x; };
     struct T { @key A a; long v; };
     A key that holds itself has infinitely many key fields, whichever of A
     and T is the topic type. With T, B is first met while A is visited as a
     key, which once made it look as if B had no key fields. */
  for (int top_is_a = 0; top_is_a <= 1; top_is_a++)
  {
    tprintf ("running test top_is_a %d\n", top_is_a);
    char name[3][40];
    for (int i = 0; i < 3; i++)
      (void) snprintf (name[i], sizeof (name[i]), "recursive_key_%c%d", "ABT"[i], top_is_a);
    dds_dynamic_type_t a = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = name[0] });
    dds_dynamic_type_t b = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = name[1] });
    dds_dynamic_type_t t = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = name[2] });
    CU_ASSERT_EQ_FATAL (a.ret, DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (b.ret, DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (t.ret, DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&b, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&a), "a")), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_key (&b, 0, true), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_external (&b, 0, true), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&a, DDS_DYNAMIC_MEMBER (b, "b")), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_key (&a, 0, true), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_external (&a, 0, true), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&a, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "x")), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_key (&a, 1, true), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&t, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&a), "a")), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_key (&t, 0, true), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&t, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "v")), DDS_RETCODE_OK);
    dds_typeinfo_t *type_info;
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (top_is_a ? &a : &t, &type_info), DDS_RETCODE_OK);
    dds_topic_descriptor_t *desc = NULL;
    CU_ASSERT_EQ (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0, &desc), DDS_RETCODE_BAD_PARAMETER);
    CU_ASSERT (desc == NULL);
    dds_free_typeinfo (type_info);
    dds_dynamic_type_unref (&a);
    dds_dynamic_type_unref (&t);
  }
}

/* The labels of a signed 64-bit discriminator are negative as int64
   values, so that a case is selected only by the value of the label, and
   not by the value of its 32 bits extended with zeros */
CU_Test (ddsc_typebuilder, union_int64_negative_label)
{
  static const struct { int64_t d; char member; } tests[] = {
    { INT32_MIN, 'a' }, { -7, 'b' }, { INT32_MAX, 'c' },
    { -8, 'd' }, { UINT32_C (0xfffffff9), 'd' }, { INT64_C (-0x80000000) - 1, 'd' }
  };
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &TypeBuilderUnionDiscriminators_k_desc), DDS_RETCODE_OK);
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    for (int v = 0; v < 2; v++)
    {
      const enum dds_cdr_enc_version xv = v ? DDSI_RTPS_CDR_ENC_VERSION_2 : DDSI_RTPS_CDR_ENC_VERSION_1;
      tprintf ("disc %"PRId64" XCDR%d\n", tests[i].d, v + 1);
      TypeBuilderUnionDiscriminators_k s;
      memset (&s, 0, sizeof (s));
      s.a._d = tests[i].d;
      switch (tests[i].member)
      {
        case 'a': s.a._u.a = 0x12345678; break;
        case 'b': s.a._u.b = 0x1234; break;
        case 'c': s.a._u.c = 0x12; break;
        default: s.a._u.d = 0x12; break;
      }
      s.b._d = -7;
      s.b._u.a = 0x0abcdef0;
      s.x = 42;
      dds_ostream_t os;
      dds_ostream_init (&os, a, 0, xv);
      CU_ASSERT_FATAL (dds_stream_write_sample (&os, a, &s, &desc));
      uint32_t actsize;
      CU_ASSERT_EQ_FATAL (dds_stream_normalize (os.m_buffer, os.m_index, false, xv, &desc, false, &actsize), DDS_STREAM_NORMALIZE_SUCCESS);
      dds_istream_t is;
      dds_istream_init_well_formed (&is, actsize, os.m_buffer, xv);
      TypeBuilderUnionDiscriminators_k r;
      memset (&r, 0, sizeof (r));
      dds_stream_read_sample (&is, &r, a, &desc);
      CU_ASSERT_EQ (r.a._d, s.a._d);
      switch (tests[i].member)
      {
        case 'a': CU_ASSERT_EQ (r.a._u.a, s.a._u.a); break;
        case 'b': CU_ASSERT_EQ (r.a._u.b, s.a._u.b); break;
        case 'c': CU_ASSERT_EQ (r.a._u.c, s.a._u.c); break;
        default: CU_ASSERT_EQ (r.a._u.d, s.a._u.d); break;
      }
      CU_ASSERT_EQ (r.b._d, -7);
      CU_ASSERT_EQ (r.b._u.a, s.b._u.a);
      CU_ASSERT_EQ (r.x, 42);
      dds_stream_free_sample (&r, a, desc.ops.ops);
      dds_ostream_fini (&os, a);
    }
  }
  dds_cdrstream_desc_fini (&desc, a);
}

CU_Test (ddsc_typebuilder, wchar_discriminator, .init = typebuilder_init, .fini = typebuilder_fini)
{
  /* A wide character discriminator is a wchar_t, with the labels the code
     units, as idlc generates for one */
  dds_dynamic_type_t dunion = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_UNION, .name = "wchar_discriminator", .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_CHAR16)
  });
  CU_ASSERT_EQ_FATAL (dunion.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dunion, DDS_DYNAMIC_UNION_MEMBER_PRIM (DDS_DYNAMIC_INT32, "a", 1, ((int32_t[]) { 'a' }))), DDS_RETCODE_OK);
  dds_typeinfo_t *type_info;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&dunion, &type_info), DDS_RETCODE_OK);
  dds_topic_descriptor_t *desc = NULL;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0, &desc), DDS_RETCODE_OK);
  struct layout { wchar_t _d; union { int32_t a; } _u; };
  CU_ASSERT_EQ (desc->m_size, sizeof (struct layout));
  CU_ASSERT_EQ (desc->m_align, dds_alignof (struct layout));
  const uint32_t *adr = desc->m_ops;
  while (DDS_OP (*adr) != DDS_OP_ADR)
    adr++;
  CU_ASSERT_EQ (DDS_OP_TYPE (*adr), DDS_OP_VAL_UNI);
  CU_ASSERT_EQ (DDS_OP_SUBTYPE (*adr), DDS_OP_VAL_WCHAR);
  CU_ASSERT_EQ (adr[1], offsetof (struct layout, _d));
  const uint32_t *jeq = adr + DDS_OP_ADR_JSR (adr[3]);
  CU_ASSERT_EQ (DDS_OP (jeq[0]), DDS_OP_JEQ4);
  CU_ASSERT_EQ (jeq[1], (uint32_t) 'a');
  CU_ASSERT_EQ (jeq[2], offsetof (struct layout, _u.a));
  char topic_name[100];
  create_unique_topic_name ("ddsc_typebuilder", topic_name, sizeof (topic_name));
  dds_entity_t topic = dds_create_topic (g_participant, desc, topic_name, NULL, NULL);
  CU_ASSERT_GT (topic, 0);
  dds_delete_topic_descriptor (desc);
  dds_free_typeinfo (type_info);
  dds_dynamic_type_unref (&dunion);
}

/* A union of int32 with one int32 member with labels 0 .. NLABELS-1, of which
   the ops are 4 for each label */
static dds_dynamic_type_t make_many_labels_union (const char *name, uint32_t nlabels, bool mutable)
{
  dds_dynamic_type_t u = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_UNION, .name = name, .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32)
  });
  CU_ASSERT_EQ_FATAL (u.ret, DDS_RETCODE_OK);
  if (mutable)
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&u, DDS_DYNAMIC_TYPE_EXT_MUTABLE), DDS_RETCODE_OK);
  int32_t *labels = ddsrt_malloc (nlabels * sizeof (*labels));
  for (uint32_t i = 0; i < nlabels; i++)
    labels[i] = (int32_t) i;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&u, DDS_DYNAMIC_UNION_MEMBER_PRIM (DDS_DYNAMIC_INT32, "a", nlabels, labels)), DDS_RETCODE_OK);
  ddsrt_free (labels);
  return u;
}

/* A union with members "a" for labels 0 .. nlabels-2 and "b" of type LAST for
   label nlabels-1, taking over the reference to LAST */
static dds_dynamic_type_t make_many_labels_union_ending_in (const char *name, uint32_t nlabels, dds_dynamic_type_t last)
{
  dds_dynamic_type_t u = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_UNION, .name = name, .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32)
  });
  CU_ASSERT_EQ_FATAL (u.ret, DDS_RETCODE_OK);
  int32_t *labels = ddsrt_malloc (nlabels * sizeof (*labels));
  for (uint32_t i = 0; i < nlabels; i++)
    labels[i] = (int32_t) i;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&u, DDS_DYNAMIC_UNION_MEMBER_PRIM (DDS_DYNAMIC_INT32, "a", nlabels - 1, labels)), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&u, DDS_DYNAMIC_UNION_MEMBER (last, "b", 1, &labels[nlabels - 1])), DDS_RETCODE_OK);
  ddsrt_free (labels);
  return u;
}

static dds_return_t create_descriptor_for (dds_dynamic_type_t *type, dds_topic_descriptor_t **desc)
{
  dds_typeinfo_t *type_info;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (type, &type_info), DDS_RETCODE_OK);
  *desc = NULL;
  const dds_return_t ret = dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0, desc);
  dds_free_typeinfo (type_info);
  return ret;
}

CU_Test (ddsc_typebuilder, large_types, .init = typebuilder_init, .fini = typebuilder_fini, .timeout = 30)
{
  /* Offsets in the ops of the types are 16 bits wide, jumps between the ops
     of types signed. A type from a remote peer can need more, which must
     give an error rather than abort on an assertion or give ops that jump to
     the wrong place. Short jumps in a large type work, and so do a member id
     table that ends beyond what 16 bits can address and types that have
     more ops than that in all. */
  dds_dynamic_type_t small = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_STRUCTURE, .name = "large_types_small"
  });
  CU_ASSERT_EQ_FATAL (small.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&small, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT8, "x")), DDS_RETCODE_OK);

  /* A keyed struct with a union with more than INT16_MAX ops, of which the
     member ids of the mutable unions are in a table after the ops of the
     types and of the key, and for the last one end beyond UINT16_MAX: this
     works */
  static const struct { const char *name; uint32_t nlabels; bool mutable; uint32_t min_nops; } oks[] = {
    { "large_types_ok", 8300, false, INT16_MAX + 1 },
    { "large_types_ok_m", 8300, true, INT16_MAX + 1 },
    { "large_types_mid", 12000, true, UINT16_MAX + 1 }
  };
  for (size_t i = 0; i < sizeof (oks) / sizeof (oks[0]); i++)
  {
    char uname[32];
    (void) snprintf (uname, sizeof (uname), "%s_u", oks[i].name);
    dds_dynamic_type_t u = make_many_labels_union (uname, oks[i].nlabels, oks[i].mutable);
    dds_dynamic_type_t top = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
      .kind = DDS_DYNAMIC_STRUCTURE, .name = oks[i].name
    });
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&top, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "k")), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_key (&top, 0, true), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&top, DDS_DYNAMIC_MEMBER (u, "u")), DDS_RETCODE_OK);
    dds_topic_descriptor_t *desc;
    CU_ASSERT_EQ_FATAL (create_descriptor_for (&top, &desc), DDS_RETCODE_OK);
    CU_ASSERT_GEQ (desc->m_nops, oks[i].min_nops);
    CU_ASSERT_EQ_FATAL (desc->m_size, 12);
    const dds_entity_t topic = dds_create_topic (g_participant, desc, oks[i].name, NULL, NULL);
    CU_ASSERT_GT_FATAL (topic, 0);
    const dds_entity_t writer = dds_create_writer (g_participant, topic, NULL, NULL);
    CU_ASSERT_GT_FATAL (writer, 0);
    const dds_entity_t reader = dds_create_reader (g_participant, topic, NULL, NULL);
    CU_ASSERT_GT_FATAL (reader, 0);
    /* The label near the end of the ops of the union selects the member */
    const int32_t sample[3] = { 42, (int32_t) oks[i].nlabels - 100, 1234 };
    CU_ASSERT_EQ_FATAL (dds_write (writer, sample), DDS_RETCODE_OK);
    void *raw = NULL;
    dds_sample_info_t si;
    CU_ASSERT_EQ_FATAL (dds_take (reader, &raw, &si, 1, 1), 1);
    CU_ASSERT_MEMEQ (raw, sizeof (sample), sample, sizeof (sample));
    CU_ASSERT_EQ (dds_return_loan (reader, &raw, 1), DDS_RETCODE_OK);
    CU_ASSERT_EQ (dds_delete (topic), DDS_RETCODE_OK);
    dds_delete_topic_descriptor (desc);
    dds_dynamic_type_unref (&top);
  }

  /* More ops for the types than 16 bits can address, but all references are
     short: the last label of the outer union selects the inner union, of
     which the ops follow those of the outer one */
  {
    const uint32_t nlabels = 8300;
    dds_dynamic_type_t inner = make_many_labels_union ("large_types_total_v", nlabels, false);
    dds_dynamic_type_t outer = make_many_labels_union_ending_in ("large_types_total_u", nlabels, inner);
    dds_dynamic_type_t top = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
      .kind = DDS_DYNAMIC_STRUCTURE, .name = "large_types_total"
    });
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&top, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "k")), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_key (&top, 0, true), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&top, DDS_DYNAMIC_MEMBER (outer, "u")), DDS_RETCODE_OK);
    dds_topic_descriptor_t *desc;
    CU_ASSERT_EQ_FATAL (create_descriptor_for (&top, &desc), DDS_RETCODE_OK);
    CU_ASSERT_GT (desc->m_nops, UINT16_MAX);
    CU_ASSERT_EQ_FATAL (desc->m_size, 16);
    const dds_entity_t topic = dds_create_topic (g_participant, desc, "large_types_total", NULL, NULL);
    CU_ASSERT_GT_FATAL (topic, 0);
    const dds_entity_t writer = dds_create_writer (g_participant, topic, NULL, NULL);
    CU_ASSERT_GT_FATAL (writer, 0);
    const dds_entity_t reader = dds_create_reader (g_participant, topic, NULL, NULL);
    CU_ASSERT_GT_FATAL (reader, 0);
    /* { k, u._d, u._u.a } and { k, u._d, u._u.b._d, u._u.b._u.a } */
    const int32_t samples[][4] = { { 42, 5, 1234, 0 }, { 43, (int32_t) nlabels - 1, 8000, 5678 } };
    const size_t sizes[] = { 3 * sizeof (int32_t), 4 * sizeof (int32_t) };
    for (size_t i = 0; i < sizeof (samples) / sizeof (samples[0]); i++)
    {
      CU_ASSERT_EQ_FATAL (dds_write (writer, samples[i]), DDS_RETCODE_OK);
      void *raw = NULL;
      dds_sample_info_t si;
      CU_ASSERT_EQ_FATAL (dds_take (reader, &raw, &si, 1, 1), 1);
      CU_ASSERT_MEMEQ (raw, sizes[i], samples[i], sizes[i]);
      CU_ASSERT_EQ (dds_return_loan (reader, &raw, 1), DDS_RETCODE_OK);
    }
    CU_ASSERT_EQ (dds_delete (topic), DDS_RETCODE_OK);
    dds_delete_topic_descriptor (desc);
    dds_dynamic_type_unref (&top);
  }

  /* The jump from the struct to the type of its second member passes the
     ops of the union */
  {
    dds_dynamic_type_t u = make_many_labels_union ("large_types_far_u", 8300, false);
    dds_dynamic_type_t top = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
      .kind = DDS_DYNAMIC_STRUCTURE, .name = "large_types_far"
    });
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&top, DDS_DYNAMIC_MEMBER (u, "u")), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&top, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&small), "s")), DDS_RETCODE_OK);
    dds_topic_descriptor_t *desc;
    CU_ASSERT_EQ (create_descriptor_for (&top, &desc), DDS_RETCODE_UNSUPPORTED);
    CU_ASSERT (desc == NULL);
    dds_dynamic_type_unref (&top);
  }

  /* The same with a struct with an optional member in the last label of the
     inner union, of which the ops follow those of the inner union: its entry
     in the member id table cannot refer to it */
  {
    dds_dynamic_type_t s = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
      .kind = DDS_DYNAMIC_STRUCTURE, .name = "large_types_mid_far_s"
    });
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&s, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "x")), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_optional (&s, 0, true), DDS_RETCODE_OK);
    dds_dynamic_type_t inner = make_many_labels_union_ending_in ("large_types_mid_far_v", 8300, s);
    dds_dynamic_type_t outer = make_many_labels_union_ending_in ("large_types_mid_far_u", 8300, inner);
    dds_dynamic_type_t top = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
      .kind = DDS_DYNAMIC_STRUCTURE, .name = "large_types_mid_far"
    });
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&top, DDS_DYNAMIC_MEMBER (outer, "u")), DDS_RETCODE_OK);
    dds_topic_descriptor_t *desc;
    CU_ASSERT_EQ (create_descriptor_for (&top, &desc), DDS_RETCODE_UNSUPPORTED);
    CU_ASSERT (desc == NULL);
    dds_dynamic_type_unref (&top);
  }

  /* A union of which the ops are more than 16 bits can skip */
  {
    dds_dynamic_type_t u = make_many_labels_union ("large_types_many_u", 17000, false);
    dds_dynamic_type_t top = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
      .kind = DDS_DYNAMIC_STRUCTURE, .name = "large_types_many"
    });
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&top, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "k")), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_key (&top, 0, true), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&top, DDS_DYNAMIC_MEMBER (u, "u")), DDS_RETCODE_OK);
    dds_topic_descriptor_t *desc;
    CU_ASSERT_EQ (create_descriptor_for (&top, &desc), DDS_RETCODE_UNSUPPORTED);
    CU_ASSERT (desc == NULL);
    dds_dynamic_type_unref (&top);
  }
  dds_dynamic_type_unref (&small);
}

CU_Test(ddsc_typebuilder, union_discriminator_key, .init = typebuilder_init, .fini = typebuilder_fini)
{
  dds_dynamic_type_t dtype = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_UNION,
    .name = "disc_key_union",
    .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32)
  });
  CU_ASSERT_EQ_FATAL (dtype.ret, DDS_RETCODE_OK);

  dds_return_t ret = dds_dynamic_type_add_member (&dtype,
      DDS_DYNAMIC_UNION_MEMBER_PRIM (DDS_DYNAMIC_INT32, "u1", 1, ((int32_t[]) { 1 })));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_member_set_key (&dtype, 0, true);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_typeinfo_t *type_info;
  ret = dds_dynamic_type_register (&dtype, &type_info);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_topic_descriptor_t *desc;
  ret = dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0, &desc);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  CU_ASSERT_EQ_FATAL (desc->m_nkeys, 1u);
  CU_ASSERT_STREQ_FATAL (desc->m_keys[0].m_name, "_d");
  const uint32_t kof_offs = desc->m_keys[0].m_offset;
  CU_ASSERT_EQ_FATAL (DDS_OP (desc->m_ops[kof_offs]), DDS_OP_KOF);
  CU_ASSERT_EQ_FATAL (DDS_OP_LENGTH (desc->m_ops[kof_offs]), 1u);

  const uint32_t disc_offs = desc->m_ops[kof_offs + 1];
  CU_ASSERT_EQ_FATAL (DDS_OP (desc->m_ops[disc_offs]), DDS_OP_ADR);
  CU_ASSERT_EQ_FATAL (DDS_OP_TYPE (desc->m_ops[disc_offs]), DDS_OP_VAL_UNI);
  CU_ASSERT_FATAL (desc->m_ops[disc_offs] & DDS_OP_FLAG_KEY);

  dds_delete_topic_descriptor (desc);
  dds_free_typeinfo (type_info);
  dds_dynamic_type_unref (&dtype);
}

static uint32_t find_union_desc_offs (const dds_topic_descriptor_t *desc)
{
  for (uint32_t n = 0; n + 3 < desc->m_nops; n++)
  {
    const uint32_t op = desc->m_ops[n];
    if (DDS_OP (op) == DDS_OP_ADR && DDS_OP_TYPE (op) == DDS_OP_VAL_UNI)
      return n;
  }
  return UINT32_MAX;
}

static void assert_member_key_flags (const uint32_t *plm, uint32_t id, uint32_t plm_flags, uint32_t adr_flags)
{
  CU_ASSERT_EQ_FATAL (DDS_OP (plm[0]), DDS_OP_PLM);
  CU_ASSERT_EQ (plm[1], id);
  CU_ASSERT_EQ (DDS_PLM_FLAGS (plm[0]), plm_flags);
  const uint32_t adr = plm[DDS_OP_ADR_PLM (plm[0])];
  CU_ASSERT_EQ_FATAL (DDS_OP (adr), DDS_OP_ADR);
  CU_ASSERT_EQ (DDS_OP_FLAGS (adr) & (DDS_OP_FLAG_KEY | DDS_OP_FLAG_MU), adr_flags);
}

CU_Test (ddsc_typebuilder, mutable_implicit_key_flags, .init = typebuilder_init, .fini = typebuilder_fini)
{
  const dds_topic_descriptor_t *idlc = &CdrStreamMutable_newer_desc;
  const dds_entity_t topic = dds_create_topic (g_participant, idlc, "MutableImplicitKeyFlags", NULL, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);
  dds_typeinfo_t *type_info;
  CU_ASSERT_EQ_FATAL (dds_get_typeinfo (topic, &type_info), DDS_RETCODE_OK);
  dds_topic_descriptor_t *runtime;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0, &runtime), DDS_RETCODE_OK);
  const dds_topic_descriptor_t *descs[] = { idlc, runtime };
  for (size_t i = 0; i < sizeof (descs) / sizeof (descs[0]); i++)
  {
    const uint32_t offs = find_union_desc_offs (descs[i]);
    CU_ASSERT_NEQ_FATAL (offs, UINT32_MAX);
    const uint32_t *choice = descs[i]->m_ops + offs;
    const uint32_t *arm_a = choice + DDS_OP_ADR_JSR (choice[3]);
    const uint32_t *arm_b = arm_a + 4;
    CU_ASSERT_EQ_FATAL (DDS_OP (arm_a[0]), DDS_OP_JEQ4);
    CU_ASSERT_EQ_FATAL (arm_a[1], 'a');
    CU_ASSERT_EQ_FATAL (DDS_OP (arm_b[0]), DDS_OP_JEQ4);
    CU_ASSERT_EQ_FATAL (arm_b[1], 'b');

    /* The ordinary member and arm 'a' share two_fields. Its base and derived
       fields become keys only through the union. */
    const uint32_t *derived = arm_a + DDS_OP_ADR_JSR (arm_a[0]);
    CU_ASSERT_EQ_FATAL (DDS_OP (derived[0]), DDS_OP_PLC);
    const uint32_t *base_plm = derived + 1;
    CU_ASSERT_EQ_FATAL (DDS_OP (base_plm[0]), DDS_OP_PLM);
    CU_ASSERT_EQ_FATAL (DDS_PLM_FLAGS (base_plm[0]), DDS_OP_FLAG_BASE);
    const uint32_t *base = base_plm + DDS_OP_ADR_PLM (base_plm[0]);
    CU_ASSERT_EQ_FATAL (DDS_OP (base[0]), DDS_OP_PLC);
    assert_member_key_flags (base + 1, 1, DDS_PLM_FLAG_IMPLICIT_KEY, DDS_OP_FLAG_KEY);
    assert_member_key_flags (base_plm + 2, 2, DDS_PLM_FLAG_IMPLICIT_KEY, DDS_OP_FLAG_KEY);

    /* Arm 'b' has a declared key and a separate must-understand field. */
    const uint32_t *declared = arm_b + DDS_OP_ADR_JSR (arm_b[0]);
    CU_ASSERT_EQ_FATAL (DDS_OP (declared[0]), DDS_OP_PLC);
    assert_member_key_flags (declared + 1, 1, 0, DDS_OP_FLAG_KEY);
    assert_member_key_flags (declared + 3, 2, 0, DDS_OP_FLAG_MU);
  }
  dds_delete_topic_descriptor (runtime);
  dds_free_typeinfo (type_info);
  CU_ASSERT_EQ (dds_delete (topic), DDS_RETCODE_OK);
}

static void assert_union_case_labels (const dds_topic_descriptor_t *desc, uint32_t nlabels, const uint32_t *labels)
{
  const uint32_t union_offs = find_union_desc_offs (desc);
  CU_ASSERT_NEQ_FATAL (union_offs, UINT32_MAX);
  CU_ASSERT_FATAL (desc->m_ops[union_offs] & DDS_OP_FLAG_DEF);
  CU_ASSERT_EQ_FATAL (desc->m_ops[union_offs + 2], nlabels);

  const int16_t case_jsr = DDS_OP_ADR_JSR (desc->m_ops[union_offs + 3]);
  CU_ASSERT_FATAL (case_jsr > 0);
  uint32_t case_offs = union_offs + (uint32_t) (uint16_t) case_jsr;
  for (uint32_t n = 0; n < nlabels; n++)
  {
    CU_ASSERT_LT_FATAL (case_offs + 1, desc->m_nops);
    CU_ASSERT_EQ_FATAL (DDS_OP (desc->m_ops[case_offs]), DDS_OP_JEQ4);
    CU_ASSERT_EQ_FATAL (desc->m_ops[case_offs + 1], labels[n]);
    case_offs += 4;
  }
}

static void assert_dynamic_type_union_case_labels (dds_dynamic_type_t *dtype, uint32_t nlabels, const uint32_t *labels)
{
  dds_typeinfo_t *type_info;
  dds_return_t ret = dds_dynamic_type_register (dtype, &type_info);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_topic_descriptor_t *desc;
  ret = dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0, &desc);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  assert_union_case_labels (desc, nlabels, labels);

  dds_delete_topic_descriptor (desc);
  dds_free_typeinfo (type_info);
}

CU_Test(ddsc_typebuilder, union_default_case_last, .init = typebuilder_init, .fini = typebuilder_fini)
{
  dds_dynamic_type_t dtype = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_UNION,
    .name = "default_case_last_union",
    .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32)
  });
  CU_ASSERT_EQ_FATAL (dtype.ret, DDS_RETCODE_OK);

  dds_return_t ret = dds_dynamic_type_add_member (&dtype,
      DDS_DYNAMIC_UNION_MEMBER_DEFAULT_PRIM (DDS_DYNAMIC_INT32, "d"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&dtype,
      DDS_DYNAMIC_UNION_MEMBER_PRIM (DDS_DYNAMIC_INT32, "u1", 1, ((int32_t[]) { 1 })));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  assert_dynamic_type_union_case_labels (&dtype, 2, (uint32_t[]) { 1, 0 });
  dds_dynamic_type_unref (&dtype);

  dtype = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_UNION,
    .name = "default_explicit_case_last_union",
    .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32)
  });
  CU_ASSERT_EQ_FATAL (dtype.ret, DDS_RETCODE_OK);

  ret = dds_dynamic_type_add_member (&dtype,
      DDS_DYNAMIC_UNION_MEMBER_DEFAULT_LABELS_PRIM (DDS_DYNAMIC_INT32, "d", 1, ((int32_t[]) { 10 })));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&dtype,
      DDS_DYNAMIC_UNION_MEMBER_PRIM (DDS_DYNAMIC_INT32, "u1", 1, ((int32_t[]) { 1 })));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  assert_dynamic_type_union_case_labels (&dtype, 3, (uint32_t[]) { 10, 1, 0 });
  dds_dynamic_type_unref (&dtype);
}

/* A JEQ instruction holds a 32-bit label, which the deserializer extends
   with zeros to compare it with the discriminator, or with the sign for a
   signed 64-bit one. So a negative label of an int64 discriminator is the
   label as an int32, as is any label of a 32-bit discriminator, and the
   labels of a uint32 discriminator are the bit pattern of the value. */
CU_Test(ddsc_typebuilder, union_label_jeq_value, .init = typebuilder_init, .fini = typebuilder_fini)
{
  static const struct {
    dds_dynamic_type_kind_t disc;
    int32_t label;
    dds_return_t ret;
  } tests[] = {
    { DDS_DYNAMIC_INT64, 1, DDS_RETCODE_OK },
    { DDS_DYNAMIC_INT64, -1, DDS_RETCODE_OK },
    { DDS_DYNAMIC_INT64, INT32_MIN, DDS_RETCODE_OK },
    { DDS_DYNAMIC_UINT64, 1, DDS_RETCODE_OK },
    { DDS_DYNAMIC_UINT32, INT32_MIN, DDS_RETCODE_OK },
    { DDS_DYNAMIC_UINT32, -1, DDS_RETCODE_OK }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    dds_dynamic_type_t dtype = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
      .kind = DDS_DYNAMIC_UNION,
      .name = "jeq_value_union",
      .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (tests[i].disc)
    });
    CU_ASSERT_EQ_FATAL (dtype.ret, DDS_RETCODE_OK);
    dds_return_t ret = dds_dynamic_type_add_member (&dtype,
        DDS_DYNAMIC_UNION_MEMBER_PRIM (DDS_DYNAMIC_INT32, "a", 1, ((int32_t[]) { tests[i].label })));
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
    ret = dds_dynamic_type_add_member (&dtype,
        DDS_DYNAMIC_UNION_MEMBER_PRIM (DDS_DYNAMIC_INT32, "b", 1, ((int32_t[]) { INT32_MAX })));
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
    ret = dds_dynamic_type_add_member (&dtype,
        DDS_DYNAMIC_UNION_MEMBER_DEFAULT_PRIM (DDS_DYNAMIC_INT32, "d"));
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

    dds_typeinfo_t *type_info;
    ret = dds_dynamic_type_register (&dtype, &type_info);
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
    dds_topic_descriptor_t *desc;
    ret = dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0, &desc);
    CU_ASSERT_EQ (ret, tests[i].ret);
    if (ret == DDS_RETCODE_OK)
    {
      assert_union_case_labels (desc, 3, (uint32_t[]) { (uint32_t) tests[i].label, INT32_MAX, 0 });
      dds_delete_topic_descriptor (desc);
    }
    dds_free_typeinfo (type_info);
    dds_dynamic_type_unref (&dtype);
  }
}

CU_Test(ddsc_typebuilder, union_default_label_key, .init = typebuilder_init, .fini = typebuilder_fini)
{
  const dds_entity_t topic = dds_create_topic (g_participant, &TypeBuilderTypes_t86_desc, "UnionDefaultLabelKey", NULL, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);
  dds_typeinfo_t *type_info;
  CU_ASSERT_EQ_FATAL (dds_get_typeinfo (topic, &type_info), DDS_RETCODE_OK);
  dds_topic_descriptor_t *runtime;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0, &runtime), DDS_RETCODE_OK);

  static const struct {
    TypeBuilderTypes_t86 sample;
    uint8_t key[5];
    size_t size;
  } cases[] = {
    { { .choice = { ._d = 'a', ._u.four = {1,2,3,4} } }, { 'a',1,2,3,4 }, 5 },
    { { .choice = { ._d = 'a', ._u.four = {1,2,3,5} } }, { 'a',1,2,3,5 }, 5 },
    { { .choice = { ._d = 'c', ._u.four = {5,6,7,8} } }, { 'c',5,6,7,8 }, 5 },
    { { .choice = { ._d = 'z', ._u.four = {8,7,6,5} } }, { 'z',8,7,6,5 }, 5 },
    { { .choice = { ._d = 'b', ._u.two = {9,8} } }, { 'b',9,8 }, 3 }
  };
  const dds_topic_descriptor_t *descs[] = { &TypeBuilderTypes_t86_desc, runtime };
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  for (size_t d = 0; d < sizeof (descs) / sizeof (descs[0]); d++)
  {
    struct dds_cdrstream_desc desc;
    CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, descs[d]), DDS_RETCODE_OK);
    for (size_t i = 0; i < sizeof (cases) / sizeof (cases[0]); i++)
    {
      dds_ostreamBE_t os;
      dds_ostreamBE_init (&os, a, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
      CU_ASSERT (dds_stream_write_keyBE (&os, DDS_CDR_KEY_SERIALIZATION_KEYHASH, a, (const char *) &cases[i].sample, &desc));
      CU_ASSERT_MEMEQ (os.x.m_buffer, os.x.m_index, cases[i].key, cases[i].size);
      dds_ostreamBE_fini (&os, a);
    }
    dds_cdrstream_desc_fini (&desc, a);
  }
  dds_delete_topic_descriptor (runtime);
  dds_free_typeinfo (type_info);
  CU_ASSERT_EQ (dds_delete (topic), DDS_RETCODE_OK);
}

static void assert_mutable_union_case_member_ids (const dds_topic_descriptor_t *desc, uint32_t n_cases, const uint32_t *member_ids)
{
  uint32_t union_offs = UINT32_MAX;
  for (uint32_t n = 0; n + 3 < desc->m_nops; n++)
  {
    const uint32_t op = desc->m_ops[n];
    if (DDS_OP (op) == DDS_OP_PLC &&
        DDS_OP (desc->m_ops[n + 1]) == DDS_OP_ADR &&
        DDS_OP_TYPE (desc->m_ops[n + 1]) == DDS_OP_VAL_UNI)
    {
      union_offs = n + 1;
      break;
    }
  }
  CU_ASSERT_NEQ_FATAL (union_offs, UINT32_MAX);
  CU_ASSERT_EQ_FATAL (desc->m_ops[union_offs + 2], n_cases);

  const int16_t case_jsr = DDS_OP_ADR_JSR (desc->m_ops[union_offs + 3]);
  CU_ASSERT_FATAL (case_jsr > 0);
  const uint32_t case_jsr_offs = (uint32_t) (uint16_t) case_jsr;
  const uint32_t first_case_offs = union_offs + case_jsr_offs;
  for (uint32_t c = 0; c < n_cases; c++)
  {
    const uint32_t case_offs = first_case_offs + 4u * c;
    CU_ASSERT_LT_FATAL (case_offs, desc->m_nops);
    CU_ASSERT_EQ_FATAL (DDS_OP (desc->m_ops[case_offs]), DDS_OP_JEQ4);

    bool found_mid = false;
    for (uint32_t n = 0; n + 1 < desc->m_nops; n++)
    {
      const uint32_t op = desc->m_ops[n];
      if (DDS_OP (op) == DDS_OP_MID && (op & DDS_MID_OFFSET_MASK) == case_offs)
      {
        CU_ASSERT_EQ_FATAL (desc->m_ops[n + 1], member_ids[c]);
        found_mid = true;
        break;
      }
    }
    CU_ASSERT_FATAL (found_mid);
  }
}

CU_Test(ddsc_typebuilder, mutable_union_descriptor, .init = typebuilder_init, .fini = typebuilder_fini)
{
  dds_dynamic_type_t dtype = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_UNION,
    .name = "mutable_union",
    .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32)
  });
  CU_ASSERT_EQ_FATAL (dtype.ret, DDS_RETCODE_OK);

  dds_return_t ret = dds_dynamic_type_set_extensibility (&dtype, DDS_DYNAMIC_TYPE_EXT_MUTABLE);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&dtype,
      DDS_DYNAMIC_UNION_MEMBER_ID_PRIM (DDS_DYNAMIC_INT32, "u1", 77u, 1, ((int32_t[]) { 1 })));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_member_set_key (&dtype, DDS_DYNAMIC_MEMBER_ID_DISCRIMINATOR, true);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_typeinfo_t *type_info;
  ret = dds_dynamic_type_register (&dtype, &type_info);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_topic_descriptor_t *desc;
  ret = dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0, &desc);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  enum dds_cdr_type_extensibility ext;
  CU_ASSERT_FATAL (dds_stream_extensibility (desc->m_ops, &ext));
  CU_ASSERT_EQ_FATAL (ext, DDS_CDR_TYPE_EXT_MUTABLE);
  CU_ASSERT_FATAL (dds_stream_data_types (desc->m_ops) & DDS_DATA_TYPE_DEFAULTS_TO_XCDR2);
  CU_ASSERT_FATAL (dds_stream_data_types (desc->m_ops) & DDS_DATA_TYPE_CONTAINS_KEY);

  const uint32_t member_ids[] = { 77u };
  assert_mutable_union_case_member_ids (desc, 1u, member_ids);

  dds_delete_topic_descriptor (desc);
  dds_free_typeinfo (type_info);
  dds_dynamic_type_unref (&dtype);
}

CU_Test(ddsc_typebuilder, mutable_union_multi_label_member_ids, .init = typebuilder_init, .fini = typebuilder_fini)
{
  dds_dynamic_type_t dtype = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_UNION,
    .name = "mutable_union_multi_label",
    .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32)
  });
  CU_ASSERT_EQ_FATAL (dtype.ret, DDS_RETCODE_OK);

  dds_return_t ret = dds_dynamic_type_set_extensibility (&dtype, DDS_DYNAMIC_TYPE_EXT_MUTABLE);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&dtype,
      DDS_DYNAMIC_UNION_MEMBER_DEFAULT_LABELS_ID_PRIM (DDS_DYNAMIC_INT32, "u1", 77u, 2, ((int32_t[]) { 1, 2 })));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&dtype,
      DDS_DYNAMIC_UNION_MEMBER_ID_PRIM (DDS_DYNAMIC_INT16, "u2", 88u, 1, ((int32_t[]) { 3 })));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_typeinfo_t *type_info;
  ret = dds_dynamic_type_register (&dtype, &type_info);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_topic_descriptor_t *desc;
  ret = dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0, &desc);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  const uint32_t member_ids[] = { 77u, 77u, 88u, 77u };
  assert_mutable_union_case_member_ids (desc, 4u, member_ids);

  dds_delete_topic_descriptor (desc);
  dds_free_typeinfo (type_info);
  dds_dynamic_type_unref (&dtype);
}

CU_Test(ddsc_typebuilder, nested_mutable_union_descriptor, .init = typebuilder_init, .fini = typebuilder_fini)
{
  dds_dynamic_type_t dunion = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_UNION,
    .name = "nested_mutable_union",
    .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32)
  });
  CU_ASSERT_EQ_FATAL (dunion.ret, DDS_RETCODE_OK);

  dds_return_t ret = dds_dynamic_type_set_extensibility (&dunion, DDS_DYNAMIC_TYPE_EXT_MUTABLE);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&dunion,
      DDS_DYNAMIC_UNION_MEMBER_ID_PRIM (DDS_DYNAMIC_INT32, "u1", 77u, 1, ((int32_t[]) { 1 })));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_dynamic_type_t dstruct = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_STRUCTURE,
    .name = "nested_mutable_union_struct"
  });
  CU_ASSERT_EQ_FATAL (dstruct.ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER (dunion, "u"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_typeinfo_t *type_info;
  ret = dds_dynamic_type_register (&dstruct, &type_info);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_topic_descriptor_t *desc;
  ret = dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0, &desc);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  const uint32_t member_ids[] = { 77u };
  assert_mutable_union_case_member_ids (desc, 1u, member_ids);

  dds_delete_topic_descriptor (desc);
  dds_free_typeinfo (type_info);
  dds_dynamic_type_unref (&dstruct);
}

CU_TheoryDataPoints (ddsc_typebuilder, union_member_key) = {
  CU_DataPoints (bool, false, true)
};

CU_Theory ((bool disc_is_key), ddsc_typebuilder, union_member_key,
    .init = typebuilder_init, .fini = typebuilder_fini)
{
  dds_dynamic_type_t dunion = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_UNION,
    .name = "disc_key_union",
    .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32)
  });
  CU_ASSERT_EQ_FATAL (dunion.ret, DDS_RETCODE_OK);

  dds_return_t ret = dds_dynamic_type_add_member (&dunion,
      DDS_DYNAMIC_UNION_MEMBER_PRIM (DDS_DYNAMIC_INT32, "u1", 1, ((int32_t[]) { 1 })));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  if (disc_is_key)
    CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_key (&dunion, DDS_DYNAMIC_MEMBER_ID_DISCRIMINATOR, true), DDS_RETCODE_OK);

  dds_dynamic_type_t dstruct = dds_dynamic_type_create (g_participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_STRUCTURE,
    .name = "disc_key_struct"
  });
  CU_ASSERT_EQ_FATAL (dstruct.ret, DDS_RETCODE_OK);

  ret = dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER (dunion, "u"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_member_set_key (&dstruct, 0, true);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_typeinfo_t *type_info;
  ret = dds_dynamic_type_register (&dstruct, &type_info);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_topic_descriptor_t *desc;
  ret = dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, type_info, 0, &desc);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  CU_ASSERT_EQ_FATAL (desc->m_nkeys, 1u);
  CU_ASSERT_STREQ_FATAL (desc->m_keys[0].m_name, disc_is_key ? "u._d" : "u");
  const uint32_t kof_offs = desc->m_keys[0].m_offset;
  CU_ASSERT_EQ_FATAL (DDS_OP (desc->m_ops[kof_offs]), DDS_OP_KOF);
  CU_ASSERT_EQ_FATAL (DDS_OP_LENGTH (desc->m_ops[kof_offs]), 2u);

  const uint32_t member_offs = desc->m_ops[kof_offs + 1];
  CU_ASSERT_EQ_FATAL (DDS_OP (desc->m_ops[member_offs]), DDS_OP_ADR);
  CU_ASSERT_EQ_FATAL (DDS_OP_TYPE (desc->m_ops[member_offs]), DDS_OP_VAL_EXT);
  CU_ASSERT_FATAL (desc->m_ops[member_offs] & DDS_OP_FLAG_KEY);

  const int16_t member_jsr = DDS_OP_ADR_JSR (desc->m_ops[member_offs + 2]);
  CU_ASSERT_FATAL (member_jsr >= 0);
  const uint32_t member_jsr_offs = (uint32_t) (uint16_t) member_jsr;
  const uint32_t disc_offs = member_offs + member_jsr_offs + desc->m_ops[kof_offs + 2];
  CU_ASSERT_EQ_FATAL (DDS_OP (desc->m_ops[disc_offs]), DDS_OP_ADR);
  CU_ASSERT_EQ_FATAL (DDS_OP_TYPE (desc->m_ops[disc_offs]), DDS_OP_VAL_UNI);
  CU_ASSERT_EQ (!!(desc->m_ops[disc_offs] & DDS_OP_FLAG_KEY), disc_is_key);
  /* A scalar arm needs no member-ID table after the two-part key path. */
  CU_ASSERT_EQ (desc->m_nops, kof_offs + 3);

  dds_delete_topic_descriptor (desc);
  dds_free_typeinfo (type_info);
  dds_dynamic_type_unref (&dstruct);
}

/* Adds a received complete type object to the type library, returns the type
   with a reference */
static struct ddsi_type *add_received_typeobj (struct ddsi_domaingv *gv, const struct DDS_XTypes_TypeObject *to, ddsi_typeid_t *id)
{
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (to, id), DDS_RETCODE_OK);
  struct ddsi_type *type;
  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &type, id), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_type_add_typeobj (gv, type, to), DDS_RETCODE_OK);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  return type;
}

/* Type validation accepts TRIM where it has no meaning on received members
   and elements, so that deployed peers keep matching. The type builder must
   then build them as DISCARD: TRIM on an enum used to act as USE_DEFAULT in
   some paths, and the ops validation refuses it. TRIM on a bitmask becomes
   DISCARD as well. TRIM on strings, including unbounded ones, and on arrays
   of strings is kept where it has an effect. */
CU_Test (ddsc_typebuilder, invalid_trim_maps_to_discard, .init = typebuilder_init, .fini = typebuilder_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (g_participant);
  const uint16_t trim = DDS_XTypes_TRY_CONSTRUCT_TRIM;

  struct DDS_XTypes_CompleteEnumeratedLiteral literals[] = {
    { .common = { .value = 0, .flags = DDS_XTypes_IS_DEFAULT }, .detail.name = "A" },
    { .common = { .value = 1 }, .detail.name = "B" }
  };
  struct DDS_XTypes_TypeObject enum_to = { ._d = DDS_XTypes_EK_COMPLETE, ._u.complete = { ._d = DDS_XTypes_TK_ENUM,
    ._u.enumerated_type = { .enum_flags = DDS_XTypes_IS_APPENDABLE,
      .header = { .common.bit_bound = 32, .detail.type_name = "TrimEnum" },
      .literal_seq = { ._maximum = 2, ._length = 2, ._buffer = literals } } } };
  struct DDS_XTypes_CompleteBitflag bitflags[] = { { .common.position = 0, .detail.name = "F0" } };
  struct DDS_XTypes_TypeObject bitmask_to = { ._d = DDS_XTypes_EK_COMPLETE, ._u.complete = { ._d = DDS_XTypes_TK_BITMASK,
    ._u.bitmask_type = { .bitmask_flags = DDS_XTypes_IS_FINAL,
      .header = { .common.bit_bound = 8, .detail.type_name = "TrimBitmask" },
      .flag_seq = { ._maximum = 1, ._length = 1, ._buffer = bitflags } } } };
  ddsi_typeid_t enum_id, bitmask_id, struct_id;
  struct ddsi_type *enum_type = add_received_typeobj (gv, &enum_to, &enum_id);
  struct ddsi_type *bitmask_type = add_received_typeobj (gv, &bitmask_to, &bitmask_id);

  struct DDS_XTypes_TypeIdentifier enum_seq = { ._d = DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL, ._u.seq_sdefn = {
    .header = { .equiv_kind = DDS_XTypes_EK_COMPLETE, .element_flags = trim }, .element_identifier = &enum_id.x } };
  struct DDS_XTypes_TypeIdentifier bstring = { ._d = DDS_XTypes_TI_STRING8_SMALL, ._u.string_sdefn.bound = 4 };
  DDS_XTypes_SBound dims[] = { 2 };
  struct DDS_XTypes_TypeIdentifier bstring_array = { ._d = DDS_XTypes_TI_PLAIN_ARRAY_SMALL, ._u.array_sdefn = {
    .header = { .equiv_kind = DDS_XTypes_EK_BOTH, .element_flags = trim },
    .array_bound_seq = { ._maximum = 1, ._length = 1, ._buffer = dims }, .element_identifier = &bstring } };
  const struct {
    const char *name;
    struct DDS_XTypes_TypeIdentifier type_id;
    uint16_t flags;
    uint32_t ops_tc;
  } members[] = {
    { "e", enum_id.x, trim, 0 },
    { "b", bitmask_id.x, trim, 0 },
    { "q", enum_seq, DDS_XTypes_TRY_CONSTRUCT_DISCARD, 0 },
    { "s", bstring, trim, DDS_OP_FLAG_TYPE_TC_TRIM },
    { "a", bstring_array, trim, DDS_OP_FLAG_SUBTYPE_TC_TRIM },
    { "u", { ._d = DDS_XTypes_TI_STRING8_SMALL }, trim, 0 },
    { "d", enum_id.x, DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT, DDS_OP_FLAG_TYPE_TC_DEF }
  };
  enum { NMEMBERS = sizeof (members) / sizeof (members[0]) };
  struct DDS_XTypes_CompleteStructMember struct_members[NMEMBERS];
  memset (struct_members, 0, sizeof (struct_members));
  for (uint32_t n = 0; n < NMEMBERS; n++)
  {
    struct_members[n].common = (struct DDS_XTypes_CommonStructMember) { .member_id = n, .member_flags = members[n].flags, .member_type_id = members[n].type_id };
    ddsrt_strlcpy (struct_members[n].detail.name, members[n].name, sizeof (struct_members[n].detail.name));
  }
  struct DDS_XTypes_TypeObject struct_to = { ._d = DDS_XTypes_EK_COMPLETE, ._u.complete = { ._d = DDS_XTypes_TK_STRUCTURE,
    ._u.struct_type = { .struct_flags = DDS_XTypes_IS_FINAL, .header.detail.type_name = "TrimStruct",
      .member_seq = { ._maximum = NMEMBERS, ._length = NMEMBERS, ._buffer = struct_members } } } };
  struct ddsi_type *struct_type = add_received_typeobj (gv, &struct_to, &struct_id);
  CU_ASSERT_EQ_FATAL (struct_type->state, DDSI_TYPE_RESOLVED);

  dds_topic_descriptor_t generated = { 0 };
  CU_ASSERT_EQ_FATAL (ddsi_topic_descriptor_from_type (gv, &generated, struct_type), DDS_RETCODE_OK);
  uint32_t n = 0;
  for (uint32_t i = 0; i < generated.m_nops && n < NMEMBERS; i++)
  {
    if (DDS_OP (generated.m_ops[i]) != DDS_OP_ADR)
      continue;
    tprintf ("member %s ops 0x%08"PRIx32"\n", members[n].name, generated.m_ops[i]);
    const uint32_t tc = generated.m_ops[i] & (DDS_OP_FLAG_TYPE_TC_DEF | DDS_OP_FLAG_TYPE_TC_TRIM | DDS_OP_FLAG_SUBTYPE_TC_DEF | DDS_OP_FLAG_SUBTYPE_TC_TRIM);
    CU_ASSERT_EQ (tc, members[n].ops_tc);
    n++;
  }
  CU_ASSERT_EQ (n, NMEMBERS);

  /* The ops validation accepts the result */
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ (dds_cdrstream_desc_from_topic_desc (&desc, &generated), DDS_RETCODE_OK);
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
  ddsi_topic_descriptor_fini (&generated);

  ddsi_type_unref (gv, struct_type);
  ddsi_type_unref (gv, bitmask_type);
  ddsi_type_unref (gv, enum_type);
}

/* idlc accepts TRIM on unbounded strings and sequences. It is published in
   the TypeObject, but an unbounded value is never too long, so the ops do
   not carry it (the topic_desc test checks the type builder does the same) */
CU_Test (ddsc_typebuilder, unbounded_trim, .init = typebuilder_init, .fini = typebuilder_fini)
{
  const dds_topic_descriptor_t *desc = &TypeBuilderTrim_unbounded_desc;
  char topic_name[100];
  create_unique_topic_name ("typebuilder_unbounded_trim", topic_name, sizeof (topic_name));
  const dds_entity_t topic = dds_create_topic (g_participant, desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);
  struct ddsi_type *type;
  topic_type_ref (topic, &type);
  const uint16_t tc_mask = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_TRY_CONSTRUCT2;
  const struct xt_struct_member_seq *members = &type->xt._u.structure.members;
  CU_ASSERT_EQ_FATAL (members->length, 5);
  CU_ASSERT_EQ (members->seq[0].flags & tc_mask, DDS_XTypes_TRY_CONSTRUCT_TRIM);
  CU_ASSERT_EQ (members->seq[1].flags & tc_mask, DDS_XTypes_TRY_CONSTRUCT_TRIM);
  CU_ASSERT_EQ (members->seq[2].flags & tc_mask, DDS_XTypes_TRY_CONSTRUCT_TRIM);
  CU_ASSERT_EQ (members->seq[3].flags & tc_mask, DDS_XTypes_TRY_CONSTRUCT_DISCARD);
  CU_ASSERT_EQ_FATAL (members->seq[3].type->xt._d, DDS_XTypes_TK_SEQUENCE);
  CU_ASSERT_EQ (members->seq[3].type->xt._u.seq.c.element_flags & tc_mask, DDS_XTypes_TRY_CONSTRUCT_TRIM);
  CU_ASSERT_EQ (members->seq[4].flags & tc_mask, DDS_XTypes_TRY_CONSTRUCT_TRIM);
  topic_type_unref (topic, type);

  const uint32_t tc_ops = DDS_OP_FLAG_TYPE_TC_DEF | DDS_OP_FLAG_TYPE_TC_TRIM | DDS_OP_FLAG_SUBTYPE_TC_DEF | DDS_OP_FLAG_SUBTYPE_TC_TRIM;
  uint32_t n = 0;
  for (uint32_t i = 0; i < desc->m_nops && n < 5; i++)
  {
    if (DDS_OP (desc->m_ops[i]) != DDS_OP_ADR)
      continue;
    // only the bounded string has a length that can be trimmed
    CU_ASSERT_EQ (desc->m_ops[i] & tc_ops, (n == 4) ? DDS_OP_FLAG_TYPE_TC_TRIM : 0);
    n++;
  }
  CU_ASSERT_EQ (n, 5);
  CU_ASSERT_EQ (dds_delete (topic), DDS_RETCODE_OK);
}

/* The try-construct bits that idlc sets in the ops of members, union cases
   and elements of struct and union type and of unbounded sequences (the
   topic_desc test checks the type builder does the same). For an array of
   arrays, also the subtype and bits of the op of its elements. */
struct aggr_tc_op { const char *what; uint32_t op, type, subtype, arg, tc, inner_subtype, inner_tc; };

static void check_aggr_tc_ops (const dds_topic_descriptor_t *desc, const struct aggr_tc_op *exp, size_t nexp)
{
  const uint32_t tc_ops = DDS_OP_FLAG_TYPE_TC_DEF | DDS_OP_FLAG_TYPE_TC_TRIM | DDS_OP_FLAG_SUBTYPE_TC_DEF | DDS_OP_FLAG_SUBTYPE_TC_TRIM;
  for (size_t k = 0; k < nexp; k++)
  {
    tprintf ("%s\n", exp[k].what);
    // the ops of the topic type come first, those of nested types may have
    // instructions that look the same
    bool found = false;
    for (uint32_t i = 0; i + 1 < desc->m_nops && !found; i++)
    {
      // the member offset of an ADR, the label of a JEQ4
      const uint32_t insn = desc->m_ops[i];
      if (DDS_OP (insn) != exp[k].op || desc->m_ops[i + 1] != exp[k].arg)
        continue;
      if (exp[k].op == DDS_OP_ADR && (DDS_OP_TYPE (insn) != exp[k].type || (exp[k].subtype && DDS_OP_SUBTYPE (insn) != exp[k].subtype)))
        continue;
      if (exp[k].op == DDS_OP_JEQ4 && DDS_JEQ_TYPE (insn) != exp[k].type)
        continue;
      // the offset in a JEQ4 to the ops of the case overlaps the subtype bits
      const uint32_t mask = (exp[k].op == DDS_OP_JEQ4) ? (DDS_OP_FLAG_TYPE_TC_DEF | DDS_OP_FLAG_TYPE_TC_TRIM) : tc_ops;
      CU_ASSERT_EQ (insn & mask, exp[k].tc);
      if (exp[k].op == DDS_OP_ADR && exp[k].type == DDS_OP_VAL_ARR && exp[k].subtype == DDS_OP_VAL_ARR)
      {
        // the ops of the elements of an array of arrays follow those of the array
        const uint32_t inner = desc->m_ops[i + (uint32_t) DDS_OP_ADR_JSR (desc->m_ops[i + 3])];
        CU_ASSERT_EQ (DDS_OP (inner), DDS_OP_ADR);
        CU_ASSERT_EQ (DDS_OP_TYPE (inner), DDS_OP_VAL_ARR);
        CU_ASSERT_EQ (DDS_OP_SUBTYPE (inner), exp[k].inner_subtype);
        CU_ASSERT_EQ (inner & tc_ops, exp[k].inner_tc);
      }
      found = true;
    }
    CU_ASSERT (found);
  }
}

CU_Test (ddsc_typebuilder, aggregate_try_construct_ops)
{
#define T(m) offsetof (TypeBuilderAggregateTryConstruct_t, m)
#define DEF DDS_OP_FLAG_TYPE_TC_DEF
#define SUBDEF DDS_OP_FLAG_SUBTYPE_TC_DEF
  static const struct aggr_tc_op exp_t[] = {
    { "struct", DDS_OP_ADR, DDS_OP_VAL_EXT, 0, T(f1), DEF },
    { "union", DDS_OP_ADR, DDS_OP_VAL_EXT, 0, T(f2), DEF },
    { "optional", DDS_OP_ADR, DDS_OP_VAL_EXT, 0, T(f3), DEF },
    { "external", DDS_OP_ADR, DDS_OP_VAL_EXT, 0, T(f4), DEF },
    { "unbounded sequence", DDS_OP_ADR, DDS_OP_VAL_SEQ, DDS_OP_VAL_4BY, T(f5), DEF },
    { "struct element", DDS_OP_ADR, DDS_OP_VAL_SEQ, DDS_OP_VAL_STU, T(f6), SUBDEF },
    { "unbounded sequence of unions", DDS_OP_ADR, DDS_OP_VAL_SEQ, DDS_OP_VAL_UNI, T(f7), DEF | SUBDEF },
    { "sequence element", DDS_OP_ADR, DDS_OP_VAL_SEQ, DDS_OP_VAL_SEQ, T(f8), SUBDEF },
    // the member annotation applies to the array and to its elements
    { "array of structs", DDS_OP_ADR, DDS_OP_VAL_ARR, DDS_OP_VAL_STU, T(f9), DEF | SUBDEF },
    { "unbounded sequence, trim", DDS_OP_ADR, DDS_OP_VAL_SEQ, DDS_OP_VAL_STU, T(f10), 0 },
    { "struct, discard", DDS_OP_ADR, DDS_OP_VAL_EXT, 0, T(f11), 0 },
    { "mutable struct", DDS_OP_ADR, DDS_OP_VAL_EXT, 0, T(f12), DEF },
    { "key", DDS_OP_ADR, DDS_OP_VAL_EXT, 0, T(f13), DEF },
    { "bounded sequence", DDS_OP_ADR, DDS_OP_VAL_BSQ, DDS_OP_VAL_STU, T(f14), DEF }
  };
  static const struct aggr_tc_op exp_cu[] = {
    { "struct case", DDS_OP_JEQ4, DDS_OP_VAL_STU, 0, 1, DEF },
    { "union case", DDS_OP_JEQ4, DDS_OP_VAL_UNI, 0, 2, DEF },
    { "struct case, discard", DDS_OP_JEQ4, DDS_OP_VAL_STU, 0, 3, 0 },
    { "external case", DDS_OP_JEQ4, DDS_OP_VAL_STU, 0, 5, DEF }
  };
#undef SUBDEF
#undef DEF
#undef T
  check_aggr_tc_ops (&TypeBuilderAggregateTryConstruct_t_desc, exp_t, sizeof (exp_t) / sizeof (exp_t[0]));
  check_aggr_tc_ops (&TypeBuilderAggregateTryConstruct_cu_desc, exp_cu, sizeof (exp_cu) / sizeof (exp_cu[0]));

  /* The ops validation accepts them */
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ (dds_cdrstream_desc_from_topic_desc (&desc, &TypeBuilderAggregateTryConstruct_t_desc), DDS_RETCODE_OK);
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
  CU_ASSERT_EQ (dds_cdrstream_desc_from_topic_desc (&desc, &TypeBuilderAggregateTryConstruct_cu_desc), DDS_RETCODE_OK);
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

/* The try-construct bits that idlc sets in the ops of arrays: the mode of the
   member, union case or sequence element on the array, and the mode of the
   elements as the subtype mode (the topic_desc test checks the type builder
   does the same). An array of typedef'd arrays is an array of arrays: the
   mode of its elements goes on the op of the inner array, and the element
   mode of the typedef as the subtype mode of the inner array. */
CU_Test (ddsc_typebuilder, array_try_construct_ops)
{
#define T(m) offsetof (TypeBuilderArrayTryConstruct_t, m)
// the ops of an array in a union case have offset 0
#define U 0
#define DEF DDS_OP_FLAG_TYPE_TC_DEF
#define TRIM DDS_OP_FLAG_TYPE_TC_TRIM
#define SUBDEF DDS_OP_FLAG_SUBTYPE_TC_DEF
#define SUBTRIM DDS_OP_FLAG_SUBTYPE_TC_TRIM
#define ARR(what, sub, off, tc) { what, DDS_OP_ADR, DDS_OP_VAL_ARR, DDS_OP_VAL_##sub, off, tc, 0, 0 }
#define AOA(what, off, tc, inner_sub, inner_tc) { what, DDS_OP_ADR, DDS_OP_VAL_ARR, DDS_OP_VAL_ARR, off, tc, DDS_OP_VAL_##inner_sub, inner_tc }
  static const struct aggr_tc_op exp_t[] = {
    ARR ("member annotation, also for the elements", BST, T(f1), DEF | SUBDEF),
    ARR ("element annotation", BST, T(f2), SUBDEF),
    ARR ("member and element annotation", BST, T(f3), DEF),
    ARR ("typedef'd array, whole array", BST, T(f4), DEF),
    ARR ("trim on the member", BST, T(f5), SUBTRIM),
    ARR ("trim on the elements", BST, T(f6), SUBTRIM),
    ARR ("typedef'd array, trim on the member", BST, T(f7), SUBTRIM),
    ARR ("typedef'd array, trim in the typedef", BST, T(f8), SUBTRIM),
    ARR ("typedef'd array, both", BST, T(f9), DEF | SUBTRIM),
    ARR ("structs", STU, T(f10), DEF | SUBDEF),
    ARR ("primitives cannot fail", 4BY, T(f11), 0),
    AOA ("array of typedef'd arrays", T(f12), DEF, BST, DEF),
    AOA ("array of typedef'd arrays, trim", T(f13), 0, BST, SUBTRIM),
    AOA ("array of typedef'd arrays, inner discard", T(f14), 0, ENU, DEF),
    AOA ("array of typedef'd arrays, discard", T(f15), 0, ENU, 0),
    ARR ("typedef'd array of sequences", BSQ, T(f16), DEF),
    ARR ("typedef'd array of sequences, trim", BSQ, T(f17), SUBTRIM),
    AOA ("array of typedef'd arrays of sequences", T(f18), 0, BSQ, DEF),
    { "declarator without dimensions", DDS_OP_ADR, DDS_OP_VAL_BST, 0, T(f19), TRIM },
    ARR ("declarator with dimensions", BST, T(f20), SUBTRIM),
    ARR ("typedef'd array, use_default in the typedef", BST, T(f21), SUBDEF)
  };
  static const struct aggr_tc_op exp_q[] = {
    { "sequence of arrays", DDS_OP_ADR, DDS_OP_VAL_SEQ, DDS_OP_VAL_ARR, 0, 0 },
    ARR ("element array", BST, 0, DEF)
  };
  static const struct aggr_tc_op exp_qt[] = {
    { "sequence of arrays, trim", DDS_OP_ADR, DDS_OP_VAL_BSQ, DDS_OP_VAL_ARR, 0, 0 },
    ARR ("element array, trim", BST, 0, SUBTRIM)
  };
  static const struct aggr_tc_op exp_u[] = {
    ARR ("case, typedef'd array", BST, U, DEF),
    ARR ("case, structs", STU, U, DEF | SUBDEF),
    ARR ("case, typedef'd array of sequences, trim", BSQ, U, SUBTRIM),
    ARR ("case, element annotation", ENU, U, SUBDEF)
  };
  static const struct aggr_tc_op exp_ut[] = {
    ARR ("case, trim", BST, U, SUBTRIM),
    ARR ("case, trim and element annotation", BSQ, U, SUBDEF)
  };
#undef AOA
#undef ARR
#undef SUBTRIM
#undef SUBDEF
#undef TRIM
#undef DEF
#undef U
#undef T
  check_aggr_tc_ops (&TypeBuilderArrayTryConstruct_t_desc, exp_t, sizeof (exp_t) / sizeof (exp_t[0]));
  check_aggr_tc_ops (&TypeBuilderArrayTryConstruct_q_desc, exp_q, sizeof (exp_q) / sizeof (exp_q[0]));
  check_aggr_tc_ops (&TypeBuilderArrayTryConstruct_qt_desc, exp_qt, sizeof (exp_qt) / sizeof (exp_qt[0]));
  check_aggr_tc_ops (&TypeBuilderArrayTryConstruct_u_desc, exp_u, sizeof (exp_u) / sizeof (exp_u[0]));
  check_aggr_tc_ops (&TypeBuilderArrayTryConstruct_ut_desc, exp_ut, sizeof (exp_ut) / sizeof (exp_ut[0]));

  /* The ops validation accepts them */
  const dds_topic_descriptor_t *descs[] = {
    &TypeBuilderArrayTryConstruct_t_desc, &TypeBuilderArrayTryConstruct_q_desc,
    &TypeBuilderArrayTryConstruct_qt_desc, &TypeBuilderArrayTryConstruct_u_desc,
    &TypeBuilderArrayTryConstruct_ut_desc
  };
  for (size_t i = 0; i < sizeof (descs) / sizeof (descs[0]); i++)
  {
    struct dds_cdrstream_desc desc;
    CU_ASSERT_EQ (dds_cdrstream_desc_from_topic_desc (&desc, descs[i]), DDS_RETCODE_OK);
    dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
  }
}

/* The try-construct bits of arrays of typedef'd arrays, level by level: the
   mode of the member on the outer array, the element mode of the outer array
   on the inner one, and the element mode of the typedef on its elements.
   TRIM on the member trims the innermost elements only, and USE_DEFAULT has
   no effect on arrays of primitives at any level. */
CU_Test (ddsc_typebuilder, nested_array_try_construct_ops)
{
#define T(m) offsetof (TypeBuilderNestedArrays_tc, m)
#define DEF DDS_OP_FLAG_TYPE_TC_DEF
#define SUBDEF DDS_OP_FLAG_SUBTYPE_TC_DEF
#define SUBTRIM DDS_OP_FLAG_SUBTYPE_TC_TRIM
#define AOA(what, off, tc, inner_sub, inner_tc) { what, DDS_OP_ADR, DDS_OP_VAL_ARR, DDS_OP_VAL_ARR, off, tc, DDS_OP_VAL_##inner_sub, inner_tc }
  static const struct aggr_tc_op exp[] = {
    AOA ("use_default in the typedef", T(f1), 0, BST, SUBDEF),
    AOA ("trim on the member", T(f2), 0, BST, SUBTRIM),
    AOA ("trim on the member, three levels", T(f3), 0, ARR, 0),
    AOA ("primitives cannot fail", T(f4), 0, 4BY, 0),
    AOA ("element use_default", T(f5), 0, BST, DEF),
    AOA ("member use_default, also for the elements", T(f6), DEF, BST, DEF),
    AOA ("primitives cannot fail, three levels", T(f7), 0, ARR, 0)
  };
#undef AOA
#undef SUBTRIM
#undef SUBDEF
#undef DEF
#undef T
  check_aggr_tc_ops (&TypeBuilderNestedArrays_tc_desc, exp, sizeof (exp) / sizeof (exp[0]));

  /* the innermost elements of the three-level arrays */
  const uint32_t *ops = TypeBuilderNestedArrays_tc_desc.m_ops;
  const uint32_t tc_ops = DDS_OP_FLAG_TYPE_TC_DEF | DDS_OP_FLAG_TYPE_TC_TRIM | DDS_OP_FLAG_SUBTYPE_TC_DEF | DDS_OP_FLAG_SUBTYPE_TC_TRIM;
  uint32_t n = 0;
  for (uint32_t i = 0; i + 1 < TypeBuilderNestedArrays_tc_desc.m_nops; i++)
  {
    if (DDS_OP (ops[i]) != DDS_OP_ADR || (ops[i + 1] != offsetof (TypeBuilderNestedArrays_tc, f3) && ops[i + 1] != offsetof (TypeBuilderNestedArrays_tc, f7)))
      continue;
    const uint32_t middle = i + (uint32_t) DDS_OP_ADR_JSR (ops[i + 3]);
    const uint32_t innermost = middle + (uint32_t) DDS_OP_ADR_JSR (ops[middle + 3]);
    CU_ASSERT_EQ (ops[middle + 2], 3u);
    CU_ASSERT_EQ (ops[innermost + 2], 2u);
    if (ops[i + 1] == offsetof (TypeBuilderNestedArrays_tc, f3))
      CU_ASSERT_EQ (ops[innermost], DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_BST | DDS_OP_FLAG_SUBTYPE_TC_TRIM);
    else
      CU_ASSERT_EQ (ops[innermost] & tc_ops, 0u);
    n++;
  }
  CU_ASSERT_EQ (n, 2u);

  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ (dds_cdrstream_desc_from_topic_desc (&desc, &TypeBuilderNestedArrays_tc_desc), DDS_RETCODE_OK);
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

/* The forms in which received types carry the try-construct of an array of
   bounded strings: older idlc publishes a member TRIM on the member and on
   the elements, a dynamic or XML type on the member only, and newer idlc on
   the elements only. All three trim the elements. USE_DEFAULT on the member
   applies to the array as a whole, on the elements to each element. An
   array of arrays has ops for each level, also when the inner array is
   anonymous, and the element mode of the outer array is the mode of the
   inner array. */
CU_Test (ddsc_typebuilder, array_published_forms, .init = typebuilder_init, .fini = typebuilder_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (g_participant);
  const uint16_t discard = DDS_XTypes_TRY_CONSTRUCT_DISCARD, use_default = DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT, trim = DDS_XTypes_TRY_CONSTRUCT_TRIM;
  const uint32_t def = DDS_OP_FLAG_TYPE_TC_DEF, subdef = DDS_OP_FLAG_SUBTYPE_TC_DEF, subtrim = DDS_OP_FLAG_SUBTYPE_TC_TRIM;
  struct DDS_XTypes_TypeIdentifier bstring = { ._d = DDS_XTypes_TI_STRING8_SMALL, ._u.string_sdefn.bound = 4 };
  struct DDS_XTypes_TypeIdentifier int32 = { ._d = DDS_XTypes_TK_INT32 };
  DDS_XTypes_SBound dims[] = { 2 };
  const struct {
    const char *name;
    uint16_t member_flags, element_flags, inner_element_flags;
    bool nested, primitive;
    uint32_t ops_tc, inner_ops_tc;
  } members[] = {
    { "older_idlc_trim", trim, trim, 0, false, false, subtrim, 0 },
    { "xml_trim", trim, discard, 0, false, false, subtrim, 0 },
    { "idlc_trim", discard, trim, 0, false, false, subtrim, 0 },
    { "member_use_default", use_default, discard, 0, false, false, def, 0 },
    { "element_use_default", discard, use_default, 0, false, false, subdef, 0 },
    { "both_use_default", use_default, use_default, 0, false, false, def | subdef, 0 },
    { "use_default_trim", use_default, trim, 0, false, false, def | subtrim, 0 },
    { "trim_use_default", trim, use_default, 0, false, false, subdef, 0 },
    { "primitives", use_default, use_default, 0, false, true, 0, 0 },
    { "nested_inner_discard", discard, use_default, discard, true, false, 0, def },
    { "nested_inner_trim", use_default, use_default, trim, true, false, def, def | subtrim },
    { "nested_member_trim", trim, discard, discard, true, false, 0, subtrim },
    { "nested_primitives", use_default, use_default, use_default, true, true, 0, 0 }
  };
  enum { NMEMBERS = sizeof (members) / sizeof (members[0]) };
  struct DDS_XTypes_TypeIdentifier inner[NMEMBERS], outer[NMEMBERS];
  struct DDS_XTypes_CompleteStructMember struct_members[NMEMBERS];
  memset (struct_members, 0, sizeof (struct_members));
  for (uint32_t n = 0; n < NMEMBERS; n++)
  {
    struct DDS_XTypes_TypeIdentifier *element = members[n].primitive ? &int32 : &bstring;
    if (members[n].nested)
    {
      inner[n] = (struct DDS_XTypes_TypeIdentifier) { ._d = DDS_XTypes_TI_PLAIN_ARRAY_SMALL, ._u.array_sdefn = {
        .header = { .equiv_kind = DDS_XTypes_EK_BOTH, .element_flags = members[n].inner_element_flags },
        .array_bound_seq = { ._maximum = 1, ._length = 1, ._buffer = dims }, .element_identifier = element } };
      element = &inner[n];
    }
    outer[n] = (struct DDS_XTypes_TypeIdentifier) { ._d = DDS_XTypes_TI_PLAIN_ARRAY_SMALL, ._u.array_sdefn = {
      .header = { .equiv_kind = DDS_XTypes_EK_BOTH, .element_flags = members[n].element_flags },
      .array_bound_seq = { ._maximum = 1, ._length = 1, ._buffer = dims }, .element_identifier = element } };
    struct_members[n].common = (struct DDS_XTypes_CommonStructMember) { .member_id = n, .member_flags = members[n].member_flags, .member_type_id = outer[n] };
    ddsrt_strlcpy (struct_members[n].detail.name, members[n].name, sizeof (struct_members[n].detail.name));
  }
  struct DDS_XTypes_TypeObject struct_to = { ._d = DDS_XTypes_EK_COMPLETE, ._u.complete = { ._d = DDS_XTypes_TK_STRUCTURE,
    ._u.struct_type = { .struct_flags = DDS_XTypes_IS_FINAL, .header.detail.type_name = "ArrayForms",
      .member_seq = { ._maximum = NMEMBERS, ._length = NMEMBERS, ._buffer = struct_members } } } };
  ddsi_typeid_t struct_id;
  struct ddsi_type *struct_type = add_received_typeobj (gv, &struct_to, &struct_id);
  CU_ASSERT_EQ_FATAL (struct_type->state, DDSI_TYPE_RESOLVED);

  dds_topic_descriptor_t generated = { 0 };
  CU_ASSERT_EQ_FATAL (ddsi_topic_descriptor_from_type (gv, &generated, struct_type), DDS_RETCODE_OK);
  const uint32_t tc_ops = DDS_OP_FLAG_TYPE_TC_DEF | DDS_OP_FLAG_TYPE_TC_TRIM | DDS_OP_FLAG_SUBTYPE_TC_DEF | DDS_OP_FLAG_SUBTYPE_TC_TRIM;
  uint32_t n = 0;
  for (uint32_t i = 0; i < generated.m_nops && n < NMEMBERS; i++)
  {
    if (DDS_OP (generated.m_ops[i]) != DDS_OP_ADR)
      continue;
    tprintf ("member %s ops 0x%08"PRIx32"\n", members[n].name, generated.m_ops[i]);
    CU_ASSERT_EQ (DDS_OP_TYPE (generated.m_ops[i]), DDS_OP_VAL_ARR);
    CU_ASSERT_EQ (generated.m_ops[i + 2], 2u);
    CU_ASSERT_EQ (generated.m_ops[i] & tc_ops, members[n].ops_tc);
    if (members[n].nested)
    {
      // the ops of the inner array follow, and the next member follows those
      CU_ASSERT_EQ_FATAL (DDS_OP_SUBTYPE (generated.m_ops[i]), DDS_OP_VAL_ARR);
      const uint32_t inner_op = i + (uint32_t) DDS_OP_ADR_JSR (generated.m_ops[i + 3]);
      tprintf ("member %s inner ops 0x%08"PRIx32"\n", members[n].name, generated.m_ops[inner_op]);
      CU_ASSERT_EQ (DDS_OP (generated.m_ops[inner_op]), DDS_OP_ADR);
      CU_ASSERT_EQ (DDS_OP_TYPE (generated.m_ops[inner_op]), DDS_OP_VAL_ARR);
      CU_ASSERT_EQ (DDS_OP_SUBTYPE (generated.m_ops[inner_op]), members[n].primitive ? DDS_OP_VAL_4BY : DDS_OP_VAL_BST);
      CU_ASSERT_EQ (generated.m_ops[inner_op + 1], 0u);
      CU_ASSERT_EQ (generated.m_ops[inner_op + 2], 2u);
      CU_ASSERT_EQ (generated.m_ops[inner_op] & tc_ops, members[n].inner_ops_tc);
      i += (uint32_t) DDS_OP_ADR_JMP (generated.m_ops[i + 3]) - 1;
    }
    n++;
  }
  CU_ASSERT_EQ (n, NMEMBERS);

  /* The ops validation accepts the result */
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ (dds_cdrstream_desc_from_topic_desc (&desc, &generated), DDS_RETCODE_OK);
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
  ddsi_topic_descriptor_fini (&generated);
  ddsi_type_unref (gv, struct_type);
}

/* An array of typedef'd arrays, with USE_DEFAULT for the outer elements and
   DISCARD for the inner ones: an inner element that cannot be constructed
   gives the inner array that contains it its default value, as the type
   information says. The inner array is an element of the outer one, with
   ops of its own. */
CU_Test (ddsc_typebuilder, array_tc_nested)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  static const struct aggr_tc_op exp[] = {
    { "nested, use_default on the inner array", DDS_OP_ADR, DDS_OP_VAL_ARR, DDS_OP_VAL_ARR, offsetof (TypeBuilderArrayTcNested_s, b), 0, DDS_OP_VAL_ENU, DDS_OP_FLAG_TYPE_TC_DEF }
  };
  check_aggr_tc_ops (&TypeBuilderArrayTcNested_s_desc, exp, sizeof (exp) / sizeof (exp[0]));
  const uint32_t *op = TypeBuilderArrayTcNested_s_desc.m_ops;
  CU_ASSERT_EQ_FATAL (DDS_OP (op[0]), DDS_OP_ADR);
  CU_ASSERT_EQ (op[2], 2);
  CU_ASSERT_EQ (op[op[3] & 0xffff], DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_ENU | (2 << DDS_OP_FLAG_SZ_SHIFT) | DDS_OP_FLAG_TYPE_TC_DEF);
  CU_ASSERT_EQ (op[(op[3] & 0xffff) + 2], 3);

  struct dds_cdrstream_desc rdesc, wdesc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&rdesc, &TypeBuilderArrayTcNested_s_desc), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&wdesc, &TypeBuilderArrayTcNested_sw_desc), DDS_RETCODE_OK);
  static const TypeBuilderArrayTcNested_sw w = { .b = {
    { TypeBuilderArrayTcNested_EW2, TypeBuilderArrayTcNested_EW3, TypeBuilderArrayTcNested_EW2 },
    { TypeBuilderArrayTcNested_EW2, TypeBuilderArrayTcNested_EW1, TypeBuilderArrayTcNested_EW2 }
  } };
  static const TypeBuilderArrayTcNested_e exp_r[2][3] = {
    { TypeBuilderArrayTcNested_E1, TypeBuilderArrayTcNested_E1, TypeBuilderArrayTcNested_E1 },
    { TypeBuilderArrayTcNested_E2, TypeBuilderArrayTcNested_E1, TypeBuilderArrayTcNested_E2 }
  };
  static const enum dds_cdr_enc_version versions[] = { DDSI_RTPS_CDR_ENC_VERSION_1, DDSI_RTPS_CDR_ENC_VERSION_2 };
  for (size_t v = 0; v < sizeof (versions) / sizeof (versions[0]); v++)
  {
    tprintf ("xcdr%d\n", versions[v] == DDSI_RTPS_CDR_ENC_VERSION_1 ? 1 : 2);
    dds_ostream_t os;
    dds_ostream_init (&os, a, 0, versions[v]);
    CU_ASSERT_FATAL (dds_stream_write_sample (&os, a, &w, &wdesc));
    uint32_t size;
    CU_ASSERT_EQ_FATAL (dds_stream_normalize (os.m_buffer, os.m_index, false, versions[v], &rdesc, false, &size), DDS_STREAM_NORMALIZE_SUCCESS);
    TypeBuilderArrayTcNested_s r;
    memset (&r, 0xff, sizeof (r));
    dds_istream_t is;
    dds_istream_init_well_formed (&is, size, os.m_buffer, versions[v]);
    dds_stream_read_sample (&is, &r, a, &rdesc);
    for (int i = 0; i < 2; i++)
      for (int j = 0; j < 3; j++)
        CU_ASSERT_EQ (r.b[i][j], exp_r[i][j]);
    dds_ostream_fini (&os, a);
  }
  dds_cdrstream_desc_fini (&wdesc, a);
  dds_cdrstream_desc_fini (&rdesc, a);
}

/* The type library accepts any valid type, also one for which no topic can
   be created because descriptor initialization refuses the descriptor of it,
   such as a type with no finite value at all or one of which a value needs
   too many external objects or too much storage. A type of which only the
   default value is infinite is accepted (RU). The type builder refuses
   exactly those types, with the same error as creating a topic for the
   descriptor that idlc generates. */
CU_Test (ddsc_typebuilder, refuses_what_topic_refuses, .init = typebuilder_init, .fini = typebuilder_fini, .timeout = 60)
{
  static const struct { const dds_topic_descriptor_t *desc; dds_return_t ret; } tests[] = {
    { &CdrStreamDataFree_RF_desc, DDS_RETCODE_UNSUPPORTED },
    { &CdrStreamDataFree_RX_desc, DDS_RETCODE_UNSUPPORTED },
    { &CdrStreamDataFree_RM_desc, DDS_RETCODE_UNSUPPORTED },
    { &CdrStreamDataFree_RU_desc, DDS_RETCODE_OK },
    { &CdrStreamDataFree_RO_desc, DDS_RETCODE_OK },
    { &CdrStreamDataFree_RV_desc, DDS_RETCODE_OK },
    { &CdrStreamDataFree_TXP15_desc, DDS_RETCODE_OK },
    { &CdrStreamDataFree_TXP16_desc, DDS_RETCODE_UNSUPPORTED },
    { &CdrStreamDataFree_TBG11_desc, DDS_RETCODE_OK },
    { &CdrStreamDataFree_TBG12_desc, DDS_RETCODE_UNSUPPORTED },
    { &CdrStreamDataFree_TSG11_desc, DDS_RETCODE_OK },
    { &CdrStreamDataFree_TSG12_desc, DDS_RETCODE_UNSUPPORTED }
  };
  struct ddsi_domaingv *gv = get_domaingv (g_participant);
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    const dds_topic_descriptor_t *idlc_desc = tests[i].desc;
    tprintf ("%s\n", idlc_desc->m_typename);

    /* descriptor initialization of what idlc generates */
    struct dds_cdrstream_desc cdrdesc;
    CU_ASSERT_EQ (dds_cdrstream_desc_from_topic_desc (&cdrdesc, idlc_desc), tests[i].ret);
    if (tests[i].ret == DDS_RETCODE_OK)
      dds_cdrstream_desc_fini (&cdrdesc, &dds_cdrstream_default_allocator);
    char topic_name[100];
    create_unique_topic_name ("ddsc_typebuilder_refuses", topic_name, sizeof (topic_name));
    const dds_entity_t idlc_topic = dds_create_topic (g_participant, idlc_desc, topic_name, NULL, NULL);
    if (tests[i].ret == DDS_RETCODE_OK)
      CU_ASSERT_GT (idlc_topic, 0);
    else
      CU_ASSERT_EQ (idlc_topic, tests[i].ret);

    /* the type library has the type, also if the topic was refused */
    ddsi_typeinfo_t *type_info = ddsi_typeinfo_deser (idlc_desc->type_information.data, idlc_desc->type_information.sz);
    ddsi_typemap_t *type_map = ddsi_typemap_deser (idlc_desc->type_mapping.data, idlc_desc->type_mapping.sz);
    CU_ASSERT_NEQ_FATAL (type_info, NULL);
    CU_ASSERT_NEQ_FATAL (type_map, NULL);
    struct ddsi_type *type_m = NULL, *type_c = NULL;
    CU_ASSERT_EQ_FATAL (ddsi_type_add (gv, &type_m, &type_c, type_info, type_map), DDS_RETCODE_OK);
    CU_ASSERT_EQ (type_c->state, DDSI_TYPE_RESOLVED);

    /* the type builder, with and without flags */
    for (uint32_t flags = 0; flags <= DDS_TOPIC_DESCRIPTOR_LEGACY_FLAT_TYPEDEF_ARRAYS; flags += DDS_TOPIC_DESCRIPTOR_LEGACY_FLAT_TYPEDEF_ARRAYS)
    {
      dds_topic_descriptor_t *desc = NULL;
      CU_ASSERT_EQ (dds_create_topic_descriptor_with_flags (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant, (dds_typeinfo_t *) type_info, 0, flags, &desc), tests[i].ret);
      CU_ASSERT_EQ (desc == NULL, tests[i].ret != DDS_RETCODE_OK);
      if (desc == NULL)
        continue;
      create_unique_topic_name ("ddsc_typebuilder_refuses", topic_name, sizeof (topic_name));
      const dds_entity_t topic = dds_create_topic (g_participant, desc, topic_name, NULL, NULL);
      CU_ASSERT_GT (topic, 0);
      dds_delete_topic_descriptor (desc);
    }
    dds_topic_descriptor_t direct = { 0 };
    CU_ASSERT_EQ (ddsi_topic_descriptor_from_type (gv, &direct, type_c), tests[i].ret);
    if (tests[i].ret == DDS_RETCODE_OK)
      ddsi_topic_descriptor_fini (&direct);

    ddsi_type_unref (gv, type_m);
    ddsi_type_unref (gv, type_c);
    ddsi_typemap_fini (type_map);
    ddsrt_free (type_map);
    ddsi_typeinfo_free (type_info);
  }
}
