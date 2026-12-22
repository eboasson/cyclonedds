// Copyright(c) 2021 to 2022 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>

#include "dds/ddsi/ddsi_protocol.h"
#include "dds/ddsi/ddsi_xqos.h"
#include "dds/ddsi/ddsi_typelib.h"
#include "dds/ddsi/ddsi_typewrap.h"
#include "dds/ddsc/dds_opcodes.h"
#include "dds/cdr/dds_cdrstream.h"
#include "idl/heap.h"
#include "idl/string.h"
#include "libidlc__descriptor.h"
#include "idlc/generator.h"
#include "test_common.h"

#include "CUnit/Theory.h"

#ifdef DDS_HAS_TYPELIB
#include "idl/descriptor_type_meta.h"

static void *calloc_no_fail (size_t count, size_t size)
{
  assert (count > 0 && size > 0);
  void *p = calloc (count, size);
  if (p == NULL)
    abort ();
  return p;
}

/* In a type object, case label is stored as 32 bits signed integer,
   so this test should be enabled when type object generation is enabled.
   The labels of a uint32 discriminator are the bit pattern of the value,
   those of a 64-bit discriminator must fit an int32. */
CU_Test(idlc_type_meta, union_max_label_value)
{
  idl_retcode_t ret;
  char idl[256];
  const char *fmt = "union u switch(%s) { case %lld: long l; };";

  static const struct {
    bool type_info;
    const char *switch_type;
    int64_t label_value;
    idl_retcode_t result_descr;
    idl_retcode_t result_meta;
    int32_t label; /* in the type object, if generated */
  } tests[] = {
    { true, "int32",  INT32_MAX,               IDL_RETCODE_OK,            IDL_RETCODE_OK, INT32_MAX },
    { true, "int32",  INT32_MIN,               IDL_RETCODE_OK,            IDL_RETCODE_OK, INT32_MIN },
    { true, "int32",  (int64_t) INT32_MAX + 1, IDL_RETCODE_OUT_OF_RANGE,  0, 0 },
    { true, "uint32", INT32_MAX,               IDL_RETCODE_OK,            IDL_RETCODE_OK, INT32_MAX },
    { true, "uint32", (int64_t) INT32_MAX + 1, IDL_RETCODE_OK,            IDL_RETCODE_OK, INT32_MIN },
    { true, "uint32", UINT32_MAX,              IDL_RETCODE_OK,            IDL_RETCODE_OK, -1 },
    { true, "uint64", INT32_MAX,               IDL_RETCODE_OK,            IDL_RETCODE_OK, INT32_MAX },
    { true, "uint64", (int64_t) INT32_MAX + 1, IDL_RETCODE_OK,            IDL_RETCODE_OUT_OF_RANGE, 0 },
    /* the deserializer extends the label of a signed 64-bit discriminator
       with its sign, so a negative one works, but one above INT32_MAX does
       not fit in its 32 bits */
    { true, "int64",  INT32_MIN,               IDL_RETCODE_OK,            IDL_RETCODE_OK, INT32_MIN },
    { true, "int64",  -7,                      IDL_RETCODE_OK,            IDL_RETCODE_OK, -7 },
    { true, "int64",  INT32_MAX,               IDL_RETCODE_OK,            IDL_RETCODE_OK, INT32_MAX },
    { true, "int64",  (int64_t) INT32_MAX + 1, IDL_RETCODE_OUT_OF_RANGE,  0, 0 },
    { true, "int64",  (int64_t) INT64_MAX,     IDL_RETCODE_OUT_OF_RANGE,  IDL_RETCODE_OUT_OF_RANGE, 0 },
    { true, "int64",  (int64_t) INT64_MIN,     IDL_RETCODE_OUT_OF_RANGE,  IDL_RETCODE_OUT_OF_RANGE, 0 },
    /* the labels of a wchar discriminator are wide characters */
    { true, "wchar",  1,                       IDL_RETCODE_ILLEGAL_EXPRESSION, 0, 0 },

    { false, "uint32", (int64_t) INT32_MAX + 1, IDL_RETCODE_OK,           IDL_RETCODE_OK, 0 },
    { false, "int64",  (int64_t) INT32_MAX + 1, IDL_RETCODE_OUT_OF_RANGE, IDL_RETCODE_OK, 0 },
    { false, "int64",  (int64_t) INT64_MAX,     IDL_RETCODE_OUT_OF_RANGE, IDL_RETCODE_OK, 0 },
    { false, "int64",  (int64_t) INT64_MIN,     IDL_RETCODE_OUT_OF_RANGE, IDL_RETCODE_OK, 0 }
  };

  uint32_t flags = IDL_FLAG_EXTENDED_DATA_TYPES |
                   IDL_FLAG_ANONYMOUS_TYPES |
                   IDL_FLAG_ANNOTATIONS;

  for (size_t i=0, n = sizeof (tests) / sizeof (tests[0]); i < n; i++) {
    static idl_pstate_t *pstate = NULL;
    struct descriptor descriptor;
    struct descriptor_type_meta dtm;

    idl_snprintf (idl, sizeof (idl), fmt, tests[i].switch_type, tests[i].label_value);

    printf ("running test for idl: %s\n", idl);

    ret = idl_create_pstate (flags, NULL, &pstate);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);

    memset (&descriptor, 0, sizeof (descriptor)); /* static analyzer */
    ret = generate_test_descriptor (pstate, idl, &descriptor);
    CU_ASSERT_EQ_FATAL (ret, tests[i].result_descr);

    if (ret == IDL_RETCODE_OK && tests[i].type_info)
    {
      ret = generate_descriptor_type_meta (pstate, descriptor.topic, &dtm);
      CU_ASSERT_EQ_FATAL (ret, tests[i].result_meta);
      if (ret == IDL_RETCODE_OK)
      {
        const DDS_XTypes_CompleteUnionMemberSeq *cseq = &dtm.admin->to_complete->_u.complete._u.union_type.member_seq;
        const DDS_XTypes_MinimalUnionMemberSeq *mseq = &dtm.admin->to_minimal->_u.minimal._u.union_type.member_seq;
        CU_ASSERT_EQ_FATAL (cseq->_length, 1);
        CU_ASSERT_EQ_FATAL (cseq->_buffer[0].common.label_seq._length, 1);
        CU_ASSERT_EQ (cseq->_buffer[0].common.label_seq._buffer[0], tests[i].label);
        CU_ASSERT_EQ_FATAL (mseq->_length, 1);
        CU_ASSERT_EQ_FATAL (mseq->_buffer[0].common.label_seq._length, 1);
        CU_ASSERT_EQ (mseq->_buffer[0].common.label_seq._buffer[0], tests[i].label);
      }
      descriptor_type_meta_fini (&dtm);
    }

    if (tests[i].result_descr == IDL_RETCODE_OK)
      descriptor_fini (&descriptor);
    idl_delete_pstate (pstate);
  }
}

/* The labels of a bitmask discriminator of up to 32 bits are the bit
   pattern of the value, as for a uint32, those of a larger bitmask must be
   in 0..INT32_MAX, as for a uint64, because another implementation may
   sign-extend a negative label to the 64-bit value */
CU_Test(idlc_type_meta, union_bitmask_label_value)
{
  static const struct {
    bool type_info;
    uint16_t bit_bound;
    const char *label;
    idl_retcode_t result_meta;
    int32_t value; /* in the type object, if generated */
  } tests[] = {
    { true,  32, "F30", IDL_RETCODE_OK,           INT32_C(0x40000000) },
    { true,  32, "F31", IDL_RETCODE_OK,           INT32_MIN },
    { true,  33, "F30", IDL_RETCODE_OK,           INT32_C(0x40000000) },
    { true,  33, "F31", IDL_RETCODE_OUT_OF_RANGE, 0 },
    { true,  64, "F31", IDL_RETCODE_OUT_OF_RANGE, 0 },
    { false, 64, "F31", IDL_RETCODE_OK,           0 }
  };
  const uint32_t flags = IDL_FLAG_EXTENDED_DATA_TYPES | IDL_FLAG_ANONYMOUS_TYPES | IDL_FLAG_ANNOTATIONS;

  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    idl_pstate_t *pstate = NULL;
    struct descriptor descriptor;
    struct descriptor_type_meta dtm;
    char idl[256];
    idl_retcode_t ret;

    idl_snprintf (idl, sizeof (idl),
      "@bit_bound(%u) bitmask BM { @position(30) F30, @position(31) F31 };\n"
      "union u switch (BM) { case %s: long l; };", (unsigned) tests[i].bit_bound, tests[i].label);
    printf ("running test for idl: %s\n", idl);
    ret = idl_create_pstate (flags, NULL, &pstate);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
    memset (&descriptor, 0, sizeof (descriptor));
    ret = generate_test_descriptor (pstate, idl, &descriptor);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
    if (tests[i].type_info)
    {
      ret = generate_descriptor_type_meta (pstate, descriptor.topic, &dtm);
      CU_ASSERT_EQ (ret, tests[i].result_meta);
      if (ret == IDL_RETCODE_OK)
      {
        const DDS_XTypes_CompleteUnionMemberSeq *cseq = &dtm.admin->to_complete->_u.complete._u.union_type.member_seq;
        CU_ASSERT_EQ_FATAL (cseq->_length, 1);
        CU_ASSERT_EQ_FATAL (cseq->_buffer[0].common.label_seq._length, 1);
        CU_ASSERT_EQ (cseq->_buffer[0].common.label_seq._buffer[0], tests[i].value);
      }
      descriptor_type_meta_fini (&dtm);
    }
    descriptor_fini (&descriptor);
    idl_delete_pstate (pstate);
  }
}

/* The labels of a wchar discriminator are the UTF-16 code units */
CU_Test(idlc_type_meta, union_wchar_label_value)
{
  const char *idl = "union u switch(wchar) { case L'a': case L'\\uffff': long l; case 'b': short s; };";
  const int32_t labels[2][2] = { { 0x61, 0xffff }, { 0x62, 0 } };
  uint32_t flags = IDL_FLAG_EXTENDED_DATA_TYPES | IDL_FLAG_ANONYMOUS_TYPES | IDL_FLAG_ANNOTATIONS;
  idl_pstate_t *pstate = NULL;
  struct descriptor descriptor;
  struct descriptor_type_meta dtm;
  CU_ASSERT_EQ_FATAL (idl_create_pstate (flags, NULL, &pstate), IDL_RETCODE_OK);
  memset (&descriptor, 0, sizeof (descriptor));
  CU_ASSERT_EQ_FATAL (generate_test_descriptor (pstate, idl, &descriptor), IDL_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (generate_descriptor_type_meta (pstate, descriptor.topic, &dtm), IDL_RETCODE_OK);
  const DDS_XTypes_CompleteUnionType *cu = &dtm.admin->to_complete->_u.complete._u.union_type;
  const DDS_XTypes_MinimalUnionType *mu = &dtm.admin->to_minimal->_u.minimal._u.union_type;
  CU_ASSERT_EQ (cu->discriminator.common.type_id._d, DDS_XTypes_TK_CHAR16);
  CU_ASSERT_EQ (mu->discriminator.common.type_id._d, DDS_XTypes_TK_CHAR16);
  CU_ASSERT_EQ_FATAL (cu->member_seq._length, 2);
  CU_ASSERT_EQ_FATAL (mu->member_seq._length, 2);
  for (uint32_t m = 0; m < 2; m++)
  {
    const uint32_t nlabels = m == 0 ? 2 : 1;
    CU_ASSERT_EQ_FATAL (cu->member_seq._buffer[m].common.label_seq._length, nlabels);
    CU_ASSERT_EQ_FATAL (mu->member_seq._buffer[m].common.label_seq._length, nlabels);
    for (uint32_t l = 0; l < nlabels; l++)
    {
      CU_ASSERT_EQ (cu->member_seq._buffer[m].common.label_seq._buffer[l], labels[m][l]);
      CU_ASSERT_EQ (mu->member_seq._buffer[m].common.label_seq._buffer[l], labels[m][l]);
    }
  }
  descriptor_type_meta_fini (&dtm);
  descriptor_fini (&descriptor);
  idl_delete_pstate (pstate);
}

/* Type information lists the labels of a union case in increasing order of
   the int32 that a type object holds for them (XTypes 1.3 Annex B), unless
   legacy_union_label_order is set, which keeps the declared order. The
   identifiers with the legacy order are those that this IDL got before the
   labels were sorted; sorting gives the identifiers of the IDL that declares
   the labels in sorted order. */
CU_Test(idlc_type_meta, union_label_order)
{
  static const struct {
    const char *idl;
    bool legacy;
    uint32_t n_labels;
    int32_t labels[3]; /* of the first case */
    const char *same_ids_as; /* IDL with the same type identifiers */
    uint8_t minimal[14], complete[14];
  } tests[] = {
    { "module UL { @final union U switch (long) { case 3: case 1: long a; case 2: short b; }; };", false, 2, { 1, 3 },
      "module UL { @final union U switch (long) { case 1: case 3: long a; case 2: short b; }; };",
      { 0x34, 0x8f, 0x99, 0x01, 0x80, 0x71, 0x6e, 0xc5, 0xea, 0x96, 0xc6, 0x4e, 0xe7, 0x98 },
      { 0x85, 0x0e, 0xd3, 0xc8, 0xb1, 0x74, 0x3d, 0xe1, 0x40, 0xf6, 0x3d, 0x29, 0xe7, 0x4e } },
    { "module UL { @final union U switch (long) { case 3: case 1: long a; case 2: short b; }; };", true, 2, { 3, 1 }, NULL,
      { 0xd1, 0xe9, 0xea, 0x0a, 0x7e, 0xd5, 0x5e, 0x57, 0xc4, 0x80, 0xcd, 0xc7, 0x47, 0x9b },
      { 0x58, 0xf7, 0xdd, 0x95, 0xf9, 0xcf, 0xed, 0x07, 0x02, 0x4e, 0x1c, 0x01, 0xc9, 0x6a } },
    /* enumerators by value */
    { "enum E { A, B, C }; @final union U switch (E) { case B: case A: long a; case C: short b; };", false, 2, { 0, 1 },
      "enum E { A, B, C }; @final union U switch (E) { case A: case B: long a; case C: short b; };", { 0 }, { 0 } },
    { "enum E { @value(2) A, @value(1) B }; @final union U switch (E) { case A: case B: long a; };", false, 2, { 1, 2 },
      "enum E { @value(2) A, @value(1) B }; @final union U switch (E) { case B: case A: long a; };", { 0 }, { 0 } },
    /* the label of a uint32 is the bit pattern of the value */
    { "@final union U switch (unsigned long) { case 1: case 0x80000000: long a; };", false, 2, { INT32_MIN, 1 },
      "@final union U switch (unsigned long) { case 0x80000000: case 1: long a; };", { 0 }, { 0 } },
    { "@final union U switch (unsigned long) { case 1: case 0x80000000: long a; };", true, 2, { 1, INT32_MIN }, NULL, { 0 }, { 0 } },
    /* explicit labels of the default member, and three labels */
    { "@final union U switch (long) { case 2: default: case 1: long a; case 3: short b; };", false, 2, { 1, 2 },
      "@final union U switch (long) { case 1: case 2: default: long a; case 3: short b; };", { 0 }, { 0 } },
    { "@final union U switch (char) { case 'c': case 'a': case 'b': long a; };", false, 3, { 'a', 'b', 'c' },
      "@final union U switch (char) { case 'a': case 'b': case 'c': long a; };", { 0 }, { 0 } }
  };
  static const uint8_t no_hash[14] = { 0 };
  const uint32_t flags = IDL_FLAG_EXTENDED_DATA_TYPES | IDL_FLAG_ANONYMOUS_TYPES | IDL_FLAG_ANNOTATIONS;

  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++) {
    printf ("running test for idl: %s%s\n", tests[i].idl, tests[i].legacy ? " (legacy order)" : "");
    uint8_t ids[2][2][14]; /* minimal and complete hash of each IDL */
    for (int k = 0; k < 2; k++) {
      const char *idl = (k == 0) ? tests[i].idl : tests[i].same_ids_as;
      if (idl == NULL)
        continue;
      idl_pstate_t *pstate = NULL;
      struct descriptor descriptor;
      struct descriptor_type_meta dtm;
      idl_retcode_t ret = idl_create_pstate (flags, NULL, &pstate);
      CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
      pstate->config.legacy_union_label_order = tests[i].legacy;
      memset (&descriptor, 0, sizeof (descriptor));
      ret = generate_test_descriptor (pstate, idl, &descriptor);
      CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
      ret = generate_descriptor_type_meta (pstate, descriptor.topic, &dtm);
      CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
      if (k == 0) {
        const DDS_XTypes_MinimalUnionMemberSeq *mseq = &dtm.admin->to_minimal->_u.minimal._u.union_type.member_seq;
        const DDS_XTypes_CompleteUnionMemberSeq *cseq = &dtm.admin->to_complete->_u.complete._u.union_type.member_seq;
        CU_ASSERT_EQ_FATAL (mseq->_buffer[0].common.label_seq._length, tests[i].n_labels);
        CU_ASSERT_EQ_FATAL (cseq->_buffer[0].common.label_seq._length, tests[i].n_labels);
        for (uint32_t n = 0; n < tests[i].n_labels; n++) {
          CU_ASSERT_EQ (mseq->_buffer[0].common.label_seq._buffer[n], tests[i].labels[n]);
          CU_ASSERT_EQ (cseq->_buffer[0].common.label_seq._buffer[n], tests[i].labels[n]);
        }
        if (memcmp (tests[i].minimal, no_hash, sizeof (no_hash)) != 0) {
          CU_ASSERT_EQ (memcmp (dtm.admin->ti_minimal->_u.equivalence_hash, tests[i].minimal, sizeof (tests[i].minimal)), 0);
          CU_ASSERT_EQ (memcmp (dtm.admin->ti_complete->_u.equivalence_hash, tests[i].complete, sizeof (tests[i].complete)), 0);
        }
      }
      CU_ASSERT_EQ_FATAL (dtm.admin->ti_minimal->_d, DDS_XTypes_EK_MINIMAL);
      CU_ASSERT_EQ_FATAL (dtm.admin->ti_complete->_d, DDS_XTypes_EK_COMPLETE);
      memcpy (ids[k][0], dtm.admin->ti_minimal->_u.equivalence_hash, sizeof (ids[k][0]));
      memcpy (ids[k][1], dtm.admin->ti_complete->_u.equivalence_hash, sizeof (ids[k][1]));
      descriptor_type_meta_fini (&dtm);
      descriptor_fini (&descriptor);
      idl_delete_pstate (pstate);
    }
    if (tests[i].same_ids_as) {
      CU_ASSERT_EQ (memcmp (ids[0][0], ids[1][0], sizeof (ids[0][0])), 0);
      CU_ASSERT_EQ (memcmp (ids[0][1], ids[1][1], sizeof (ids[0][1])), 0);
    }
  }
}

CU_Test(idlc_type_meta, bitmask_default_extensibility)
{
#define BITMASK(annot) annot " bitmask B { bit0 }; @final struct S { B bits; };"
  static const struct {
    const char *idl;
    int default_extensibility;
    DDS_XTypes_BitmaskTypeFlag expected;
  } tests[] = {
    { BITMASK(""), IDL_DEFAULT_EXTENSIBILITY_UNDEFINED, DDS_XTypes_IS_FINAL },
    { BITMASK(""), IDL_FINAL, DDS_XTypes_IS_FINAL },
    { BITMASK(""), IDL_APPENDABLE, DDS_XTypes_IS_APPENDABLE },
    { BITMASK(""), IDL_MUTABLE, DDS_XTypes_IS_FINAL },
    { BITMASK("@final"), IDL_APPENDABLE, DDS_XTypes_IS_FINAL },
    { BITMASK("@appendable"), IDL_FINAL, DDS_XTypes_IS_APPENDABLE }
  };
#undef BITMASK

  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++) {
    idl_pstate_t *pstate;
    struct descriptor descriptor = { 0 };
    struct descriptor_type_meta dtm;
    idl_retcode_t ret = idl_create_pstate (IDL_FLAG_ANNOTATIONS | IDL_FLAG_EXTENDED_DATA_TYPES, NULL, &pstate);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
    pstate->config.default_extensibility = tests[i].default_extensibility;
    ret = generate_test_descriptor (pstate, tests[i].idl, &descriptor);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
    ret = generate_descriptor_type_meta (pstate, descriptor.topic, &dtm);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);

    CU_ASSERT_EQ_FATAL (dtm.admin->n_deps, 1);
    const struct type_meta *bitmask = dtm.admin->deps[0];
    CU_ASSERT_EQ_FATAL (bitmask->to_minimal->_u.minimal._d, DDS_XTypes_TK_BITMASK);
    CU_ASSERT_EQ_FATAL (bitmask->to_complete->_u.complete._d, DDS_XTypes_TK_BITMASK);
    CU_ASSERT_EQ (bitmask->to_minimal->_u.minimal._u.bitmask_type.bitmask_flags, tests[i].expected);
    CU_ASSERT_EQ (bitmask->to_complete->_u.complete._u.bitmask_type.bitmask_flags, tests[i].expected);

    descriptor_type_meta_fini (&dtm);
    descriptor_fini (&descriptor);
    idl_delete_pstate (pstate);
  }
}

static void check_scc_type_id (
  const DDS_XTypes_TypeIdentifier *ti,
  DDS_XTypes_EquivalenceKind kind,
  int32_t length,
  int32_t index)
{
  CU_ASSERT_NEQ_FATAL (ti, NULL);
  CU_ASSERT_EQ_FATAL (ti->_d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
  CU_ASSERT_EQ (ti->_u.sc_component_id.sc_component_id._d, kind);
  CU_ASSERT_EQ (ti->_u.sc_component_id.scc_length, length);
  CU_ASSERT_EQ (ti->_u.sc_component_id.scc_index, index);

  bool nonzero_hash = false;
  for (size_t n = 0; n < sizeof (ti->_u.sc_component_id.sc_component_id._u.hash); n++)
    nonzero_hash = nonzero_hash || ti->_u.sc_component_id.sc_component_id._u.hash[n] != 0;
  CU_ASSERT_NEQ (nonzero_hash, false);
}

static const DDS_XTypes_TypeIdentifier *plain_sequence_element_type_id (const DDS_XTypes_TypeIdentifier *ti)
{
  switch (ti->_d)
  {
    case DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL:
      return ti->_u.seq_sdefn.element_identifier;
    case DDS_XTypes_TI_PLAIN_SEQUENCE_LARGE:
      return ti->_u.seq_ldefn.element_identifier;
    default:
      return NULL;
  }
}

/* IDL long double is TK_FLOAT128, also as the element type of an array or a
   sequence */
CU_Test(idlc_type_meta, long_double_float128)
{
  const char *idl = "@topic @final struct s { long double v; long double a[2]; sequence<long double> q; @key long double k; };";
  uint32_t flags = IDL_FLAG_EXTENDED_DATA_TYPES | IDL_FLAG_ANONYMOUS_TYPES | IDL_FLAG_ANNOTATIONS;
  idl_pstate_t *pstate = NULL;
  struct descriptor descriptor;
  struct descriptor_type_meta dtm;
  CU_ASSERT_EQ_FATAL (idl_create_pstate (flags, NULL, &pstate), IDL_RETCODE_OK);
  memset (&descriptor, 0, sizeof (descriptor));
  CU_ASSERT_EQ_FATAL (generate_test_descriptor (pstate, idl, &descriptor), IDL_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (generate_descriptor_type_meta (pstate, descriptor.topic, &dtm), IDL_RETCODE_OK);
  const DDS_XTypes_CompleteStructType *cs = &dtm.admin->to_complete->_u.complete._u.struct_type;
  const DDS_XTypes_MinimalStructType *ms = &dtm.admin->to_minimal->_u.minimal._u.struct_type;
  CU_ASSERT_EQ_FATAL (cs->member_seq._length, 4);
  CU_ASSERT_EQ_FATAL (ms->member_seq._length, 4);
  for (uint32_t m = 0; m < 4; m++)
  {
    const DDS_XTypes_TypeIdentifier *tis[] = { &cs->member_seq._buffer[m].common.member_type_id, &ms->member_seq._buffer[m].common.member_type_id };
    for (size_t i = 0; i < sizeof (tis) / sizeof (tis[0]); i++)
    {
      const DDS_XTypes_TypeIdentifier *ti = tis[i];
      if (m == 1)
      {
        CU_ASSERT_EQ_FATAL (ti->_d, DDS_XTypes_TI_PLAIN_ARRAY_SMALL);
        ti = ti->_u.array_sdefn.element_identifier;
      }
      else if (m == 2)
      {
        ti = plain_sequence_element_type_id (ti);
        CU_ASSERT_NEQ_FATAL (ti, NULL);
      }
      CU_ASSERT_EQ (ti->_d, DDS_XTypes_TK_FLOAT128);
    }
  }
  CU_ASSERT (cs->member_seq._buffer[3].common.member_flags & DDS_XTypes_IS_KEY);
  descriptor_type_meta_fini (&dtm);
  descriptor_fini (&descriptor);
  idl_delete_pstate (pstate);
}

static void check_recursive_struct_type_meta (const struct descriptor_type_meta *dtm)
{
  const struct type_meta *tm = dtm->admin;
  check_scc_type_id (tm->ti_minimal, DDS_XTypes_EK_MINIMAL, 1, 1);
  check_scc_type_id (tm->ti_complete, DDS_XTypes_EK_COMPLETE, 1, 1);

  CU_ASSERT_EQ_FATAL (tm->to_minimal->_u.minimal._d, DDS_XTypes_TK_STRUCTURE);
  CU_ASSERT_EQ_FATAL (tm->to_complete->_u.complete._d, DDS_XTypes_TK_STRUCTURE);
  CU_ASSERT_EQ_FATAL (tm->to_minimal->_u.minimal._u.struct_type.member_seq._length, 2);
  CU_ASSERT_EQ_FATAL (tm->to_complete->_u.complete._u.struct_type.member_seq._length, 2);

  const DDS_XTypes_TypeIdentifier *min_seq_id = &tm->to_minimal->_u.minimal._u.struct_type.member_seq._buffer[0].common.member_type_id;
  const DDS_XTypes_TypeIdentifier *complete_seq_id = &tm->to_complete->_u.complete._u.struct_type.member_seq._buffer[0].common.member_type_id;
  check_scc_type_id (plain_sequence_element_type_id (min_seq_id), DDS_XTypes_EK_MINIMAL, 1, 1);
  check_scc_type_id (plain_sequence_element_type_id (complete_seq_id), DDS_XTypes_EK_COMPLETE, 1, 1);
}

static void check_recursive_union_type_meta (const struct descriptor_type_meta *dtm)
{
  const struct type_meta *tm = dtm->admin;
  check_scc_type_id (tm->ti_minimal, DDS_XTypes_EK_MINIMAL, 1, 1);
  check_scc_type_id (tm->ti_complete, DDS_XTypes_EK_COMPLETE, 1, 1);

  CU_ASSERT_EQ_FATAL (tm->to_minimal->_u.minimal._d, DDS_XTypes_TK_UNION);
  CU_ASSERT_EQ_FATAL (tm->to_complete->_u.complete._d, DDS_XTypes_TK_UNION);
  CU_ASSERT_EQ_FATAL (tm->to_minimal->_u.minimal._u.union_type.member_seq._length, 2);
  CU_ASSERT_EQ_FATAL (tm->to_complete->_u.complete._u.union_type.member_seq._length, 2);

  const DDS_XTypes_TypeIdentifier *min_self_id = &tm->to_minimal->_u.minimal._u.union_type.member_seq._buffer[0].common.type_id;
  const DDS_XTypes_TypeIdentifier *complete_self_id = &tm->to_complete->_u.complete._u.union_type.member_seq._buffer[0].common.type_id;
  check_scc_type_id (min_self_id, DDS_XTypes_EK_MINIMAL, 1, 1);
  check_scc_type_id (complete_self_id, DDS_XTypes_EK_COMPLETE, 1, 1);
}

CU_Test(idlc_type_meta, recursive_scc_typeids)
{
  idl_retcode_t ret;
  static const struct {
    const char *idl;
    void (*check) (const struct descriptor_type_meta *dtm);
  } tests[] = {
    {
      "struct struct_test; @topic @final struct struct_test { sequence<struct_test> u1; @key long u2; };",
      check_recursive_struct_type_meta
    },
    {
      "union union_test; @topic @final union union_test switch (short) { case 1: @external union_test u1; default: char u2; };",
      check_recursive_union_type_meta
    }
  };

  uint32_t flags = IDL_FLAG_EXTENDED_DATA_TYPES |
                   IDL_FLAG_ANONYMOUS_TYPES |
                   IDL_FLAG_ANNOTATIONS;

  for (size_t i = 0, n = sizeof (tests) / sizeof (tests[0]); i < n; i++) {
    idl_pstate_t *pstate = NULL;
    struct descriptor descriptor;
    struct descriptor_type_meta dtm;

    ret = idl_create_pstate (flags, NULL, &pstate);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);

    memset (&descriptor, 0, sizeof (descriptor)); /* static analyzer */
    ret = generate_test_descriptor (pstate, tests[i].idl, &descriptor);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);

    ret = generate_descriptor_type_meta (pstate, descriptor.topic, &dtm);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);

    tests[i].check (&dtm);

    descriptor_type_meta_fini (&dtm);
    descriptor_fini (&descriptor);
    idl_delete_pstate (pstate);
  }
}


#define TC_MASK (DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_TRY_CONSTRUCT2)
#define TC_D DDS_XTypes_TRY_CONSTRUCT_DISCARD
#define TC_U DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT
#define TC_T DDS_XTypes_TRY_CONSTRUCT_TRIM

struct array_tc_expect {
  const char *member;
  uint16_t member_flags;
  const char *alias; // NULL if the member type is an anonymous array
  uint16_t element_flags; // 0 if the member is not an array
};

static uint16_t plain_array_element_flags (const DDS_XTypes_TypeIdentifier *ti)
{
  switch (ti->_d)
  {
    case DDS_XTypes_TI_PLAIN_ARRAY_SMALL:
      return ti->_u.array_sdefn.header.element_flags;
    case DDS_XTypes_TI_PLAIN_ARRAY_LARGE:
      return ti->_u.array_ldefn.header.element_flags;
    default:
      CU_FAIL ("not a plain array");
      return 0;
  }
}

static const struct type_meta *find_type_meta (const struct descriptor_type_meta *dtm, const char *scoped_name)
{
  for (const struct type_meta *tm = dtm->admin; tm; tm = tm->admin_next)
    if (strcmp (tm->scoped_name, scoped_name) == 0)
      return tm;
  CU_FAIL_FATAL ("type not found");
  return NULL;
}

/* The element flags of an array member or case: from the type identifier of
   an anonymous array, or from the alias of a typedef'd array */
static uint16_t array_element_flags (const struct descriptor_type_meta *dtm, const struct array_tc_expect *exp, const DDS_XTypes_TypeIdentifier *ti, bool minimal)
{
  if (exp->alias == NULL)
    return plain_array_element_flags (ti);
  const struct type_meta *tm = find_type_meta (dtm, exp->alias);
  if (minimal)
  {
    CU_ASSERT_EQ_FATAL (tm->to_minimal->_u.minimal._d, DDS_XTypes_TK_ALIAS);
    return plain_array_element_flags (&tm->to_minimal->_u.minimal._u.alias_type.body.common.related_type);
  }
  else
  {
    CU_ASSERT_EQ_FATAL (tm->to_complete->_u.complete._d, DDS_XTypes_TK_ALIAS);
    return plain_array_element_flags (&tm->to_complete->_u.complete._u.alias_type.body.common.related_type);
  }
}

static void check_array_tc_struct (const struct descriptor_type_meta *dtm, const struct type_meta *tm, size_t n, const struct array_tc_expect *exp)
{
  const DDS_XTypes_MinimalStructMemberSeq *mseq = &tm->to_minimal->_u.minimal._u.struct_type.member_seq;
  const DDS_XTypes_CompleteStructMemberSeq *cseq = &tm->to_complete->_u.complete._u.struct_type.member_seq;
  CU_ASSERT_EQ_FATAL (mseq->_length, n);
  CU_ASSERT_EQ_FATAL (cseq->_length, n);
  for (uint32_t i = 0; i < n; i++)
  {
    printf ("member %s\n", exp[i].member);
    CU_ASSERT_STREQ_FATAL (cseq->_buffer[i].detail.name, exp[i].member);
    CU_ASSERT_EQ (mseq->_buffer[i].common.member_flags & TC_MASK, exp[i].member_flags);
    CU_ASSERT_EQ (cseq->_buffer[i].common.member_flags & TC_MASK, exp[i].member_flags);
    if (exp[i].element_flags == 0)
    {
      // not an array
      CU_ASSERT_EQ (cseq->_buffer[i].common.member_type_id._d, DDS_XTypes_TI_STRING8_SMALL);
      continue;
    }
    CU_ASSERT_EQ (array_element_flags (dtm, &exp[i], &mseq->_buffer[i].common.member_type_id, true) & TC_MASK, exp[i].element_flags);
    CU_ASSERT_EQ (array_element_flags (dtm, &exp[i], &cseq->_buffer[i].common.member_type_id, false) & TC_MASK, exp[i].element_flags);
  }
}

static void check_array_tc_union (const struct descriptor_type_meta *dtm, const struct type_meta *tm, size_t n, const struct array_tc_expect *exp)
{
  const DDS_XTypes_MinimalUnionMemberSeq *mseq = &tm->to_minimal->_u.minimal._u.union_type.member_seq;
  const DDS_XTypes_CompleteUnionMemberSeq *cseq = &tm->to_complete->_u.complete._u.union_type.member_seq;
  CU_ASSERT_EQ_FATAL (mseq->_length, n);
  CU_ASSERT_EQ_FATAL (cseq->_length, n);
  for (uint32_t i = 0; i < n; i++)
  {
    printf ("case %s\n", exp[i].member);
    CU_ASSERT_STREQ_FATAL (cseq->_buffer[i].detail.name, exp[i].member);
    CU_ASSERT_EQ (mseq->_buffer[i].common.member_flags & TC_MASK, exp[i].member_flags);
    CU_ASSERT_EQ (cseq->_buffer[i].common.member_flags & TC_MASK, exp[i].member_flags);
    CU_ASSERT_EQ (array_element_flags (dtm, &exp[i], &mseq->_buffer[i].common.type_id, true) & TC_MASK, exp[i].element_flags);
    CU_ASSERT_EQ (array_element_flags (dtm, &exp[i], &cseq->_buffer[i].common.type_id, false) & TC_MASK, exp[i].element_flags);
  }
}

/* The try-construct flags of array members and cases, and of the elements of
   the arrays, in the minimal and complete type objects. An annotation of the
   member or case applies to the elements as well, an annotation between the
   name and the dimensions only to the elements and takes precedence. TRIM
   has no meaning for an array (XTypes 1.3 Table 11), so TRIM of the member
   or case of an anonymous array is only on its elements. The elements of a
   typedef'd array take it from the typedef, and the member keeps TRIM, as
   that is the only way to publish it. */
CU_Test(idlc_type_meta, array_try_construct)
{
  static const char idl[] =
    "module m {"
    "  typedef string<4> Arr[2];"
    "  typedef string<4> ArrT @try_construct(TRIM) [2];"
    "  typedef string<4> ArrU @try_construct(USE_DEFAULT) [2];"
    "  @nested @final struct S {"
    "    @try_construct(USE_DEFAULT) string<4> ud[2];"
    "    @try_construct(TRIM) string<4> tr[2];"
    "    string<4> de @try_construct(TRIM) [2];"
    "    string<4> du @try_construct(USE_DEFAULT) [2];"
    "    @try_construct(USE_DEFAULT) string<4> ov @try_construct(DISCARD) [2];"
    "    @try_construct(TRIM) string<4> m1, m2 @try_construct(USE_DEFAULT) [2], m3[2];"
    "    @try_construct(TRIM) Arr sa;"
    "    @try_construct(USE_DEFAULT) Arr su;"
    "    ArrT sat;"
    "    @try_construct(USE_DEFAULT) ArrU sau;"
    "  };"
    "  @nested @final union U switch (long) {"
    "    case 1: @try_construct(USE_DEFAULT) string<4> ud[3];"
    "    case 2: string<4> du @try_construct(USE_DEFAULT) [3];"
    "    case 3: @try_construct(USE_DEFAULT) string<4> ov @try_construct(DISCARD) [3];"
    "    case 4: string<4> de @try_construct(TRIM) [3];"
    "    case 5: ArrT sat;"
    "    case 6: @try_construct(TRIM) string<4> tr[3];"
    "    case 7: @try_construct(TRIM) string<4> td @try_construct(USE_DEFAULT) [3];"
    "  };"
    "  @topic @final struct T { S s; U u; };"
    "};";
  static const struct array_tc_expect exp_s[] = {
    { "ud", TC_U, NULL, TC_U },
    { "tr", TC_D, NULL, TC_T },
    { "de", TC_D, NULL, TC_T },
    { "du", TC_D, NULL, TC_U },
    { "ov", TC_U, NULL, TC_D },
    { "m1", TC_T, NULL, 0 }, // not an array
    { "m2", TC_D, NULL, TC_U },
    { "m3", TC_D, NULL, TC_T },
    { "sa", TC_T, "m::Arr", TC_D },
    { "su", TC_U, "m::Arr", TC_D },
    { "sat", TC_D, "m::ArrT", TC_T },
    { "sau", TC_U, "m::ArrU", TC_U }
  };
  static const struct array_tc_expect exp_u[] = {
    { "ud", TC_U, NULL, TC_U },
    { "du", TC_D, NULL, TC_U },
    { "ov", TC_U, NULL, TC_D },
    { "de", TC_D, NULL, TC_T },
    { "sat", TC_D, "m::ArrT", TC_T },
    { "tr", TC_D, NULL, TC_T },
    { "td", TC_D, NULL, TC_U }
  };

  idl_pstate_t *pstate = NULL;
  struct descriptor descriptor;
  struct descriptor_type_meta dtm;
  idl_retcode_t ret = idl_create_pstate (IDL_FLAG_EXTENDED_DATA_TYPES | IDL_FLAG_ANONYMOUS_TYPES | IDL_FLAG_ANNOTATIONS, NULL, &pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  memset (&descriptor, 0, sizeof (descriptor));
  ret = generate_test_descriptor (pstate, idl, &descriptor);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  ret = generate_descriptor_type_meta (pstate, descriptor.topic, &dtm);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);

  check_array_tc_struct (&dtm, find_type_meta (&dtm, "m::S"), sizeof (exp_s) / sizeof (exp_s[0]), exp_s);
  check_array_tc_union (&dtm, find_type_meta (&dtm, "m::U"), sizeof (exp_u) / sizeof (exp_u[0]), exp_u);

  descriptor_type_meta_fini (&dtm);
  descriptor_fini (&descriptor);
  idl_delete_pstate (pstate);
}

/* The type identifiers of type NAME in IDL */
static void check_pinned_ids (const char *idl, const char *name, const DDS_XTypes_EquivalenceHash minimal, const DDS_XTypes_EquivalenceHash complete)
{
  idl_pstate_t *pstate = NULL;
  struct descriptor descriptor;
  struct descriptor_type_meta dtm;
  idl_retcode_t ret = idl_create_pstate (IDL_FLAG_EXTENDED_DATA_TYPES | IDL_FLAG_ANONYMOUS_TYPES | IDL_FLAG_ANNOTATIONS, NULL, &pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  memset (&descriptor, 0, sizeof (descriptor));
  ret = generate_test_descriptor (pstate, idl, &descriptor);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  ret = generate_descriptor_type_meta (pstate, descriptor.topic, &dtm);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);

  const struct type_meta *tm = find_type_meta (&dtm, name);
  CU_ASSERT_EQ_FATAL (tm->ti_minimal->_d, DDS_XTypes_EK_MINIMAL);
  CU_ASSERT_EQ_FATAL (tm->ti_complete->_d, DDS_XTypes_EK_COMPLETE);
  CU_ASSERT_MEMEQ (tm->ti_minimal->_u.equivalence_hash, sizeof (DDS_XTypes_EquivalenceHash), minimal, sizeof (DDS_XTypes_EquivalenceHash));
  CU_ASSERT_MEMEQ (tm->ti_complete->_u.equivalence_hash, sizeof (DDS_XTypes_EquivalenceHash), complete, sizeof (DDS_XTypes_EquivalenceHash));

  descriptor_type_meta_fini (&dtm);
  descriptor_fini (&descriptor);
  idl_delete_pstate (pstate);
}

/* Type identifiers of a type with USE_DEFAULT on array members, as generated
   before element try-construct could be written in IDL. The annotation
   applies to the member and to the elements, and must keep doing so. */
CU_Test(idlc_type_meta, array_try_construct_pinned)
{
  static const char idl[] =
    "module pin { @topic @final struct P {"
    "  @try_construct(USE_DEFAULT) string<4> a[2];"
    "  @try_construct(USE_DEFAULT) sequence<long, 3> c[2];"
    "  long d;"
    "}; };";
  static const DDS_XTypes_EquivalenceHash minimal = {
    0xd6, 0xe0, 0x00, 0x91, 0xc7, 0xa8, 0xfc, 0x6e, 0xcc, 0x69, 0x29, 0x53, 0x5c, 0x04
  };
  static const DDS_XTypes_EquivalenceHash complete = {
    0xa0, 0x83, 0xfd, 0xe7, 0x4a, 0xfb, 0x5b, 0xaa, 0xd3, 0xe9, 0x49, 0xfb, 0x63, 0x63
  };
  check_pinned_ids (idl, "pin::P", minimal, complete);
}

/* Type identifiers of a type with TRIM on an anonymous array member: DISCARD
   for the member, TRIM for the elements. They are those of the cdds-py type
   builder for an array[bounded_str[4], 2] member with these flags. Versions
   before this one also had TRIM for the member, which gave minimal
   333bad7a0f58f50cfdd6cb60e68d and complete 498cf8380933481bf985a11a5609. */
CU_Test(idlc_type_meta, array_trim_pinned)
{
  static const char idl[] =
    "module pin { @topic @final struct P {"
    "  @try_construct(TRIM) string<4> a[2];"
    "  long d;"
    "}; };";
  static const DDS_XTypes_EquivalenceHash minimal = {
    0x21, 0x0e, 0xfc, 0x0d, 0xcc, 0x4e, 0xf4, 0x4f, 0xf4, 0x10, 0xa0, 0x7d, 0xc2, 0x92
  };
  static const DDS_XTypes_EquivalenceHash complete = {
    0x7a, 0x1b, 0xec, 0x65, 0xe9, 0x46, 0x66, 0xa1, 0xcc, 0xf8, 0x04, 0x5c, 0xcf, 0x48
  };
  check_pinned_ids (idl, "pin::P", minimal, complete);
}

#undef TC_T
#undef TC_U
#undef TC_D
#undef TC_MASK

/* The struct or union named NAME in module M, the first definition of the
   IDL */
static const idl_node_t *find_in_module (const idl_pstate_t *pstate, const char *name)
{
  const idl_module_t *module = (const idl_module_t *) pstate->root;
  CU_ASSERT_FATAL (idl_is_module (module));
  for (const idl_node_t *n = module->definitions; n; n = idl_next (n))
    if ((idl_is_struct (n) || idl_is_union (n)) && strcmp (idl_identifier (n), name) == 0)
      return n;
  CU_FAIL_FATAL ("definition not found");
  return NULL;
}

/* The type objects of struct T in module M of IDL, in DTM, with
   -f legacy-minimal-type-flags if LEGACY */
static void minimal_type_flags_meta (const char *idl, bool legacy, idl_pstate_t **pstate, struct descriptor *descriptor, struct descriptor_type_meta *dtm)
{
  printf ("running test for idl: %s%s\n", idl, legacy ? " (legacy flags)" : "");
  idl_retcode_t ret = idl_create_pstate (IDL_FLAG_EXTENDED_DATA_TYPES | IDL_FLAG_ANONYMOUS_TYPES | IDL_FLAG_ANNOTATIONS, NULL, pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  (*pstate)->config.legacy_minimal_type_flags = legacy;
  memset (descriptor, 0, sizeof (*descriptor));
  ret = generate_test_descriptor (*pstate, idl, descriptor);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  ret = generate_descriptor_type_meta (*pstate, find_in_module (*pstate, "T"), dtm);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
}

/* Nestedness and the kind of automatic member ids are in the complete type
   objects of structs and unions, but not in the minimal ones, unless
   legacy_minimal_type_flags is set (-f legacy-minimal-type-flags). Member
   flags are not masked, so the default member of a union keeps IS_DEFAULT.
   Without the option, a nested type gets the minimal identifiers of the
   same type without @nested; with it, those of idlc before the option. The
   values were computed with the type object builder of the Python binding,
   which keeps the flags, and with that builder changed to keep only the
   extensibility in minimal struct and union flags. */
CU_Test(idlc_type_meta, minimal_type_flags_masked)
{
  static const char idl_flags[] =
    "module M {"
    "  @final @nested @autoid(HASH) struct P { long x; };"
    "  @final @nested @autoid(HASH) union V switch (long) { case 1: long a; default: short b; };"
    "  @final struct T { P p; V v; };"
    "};";
  const DDS_XTypes_TypeFlag all = DDS_XTypes_IS_FINAL | DDS_XTypes_IS_NESTED | DDS_XTypes_IS_AUTOID_HASH;
  for (int legacy = 0; legacy <= 1; legacy++) {
    idl_pstate_t *pstate;
    struct descriptor descriptor;
    struct descriptor_type_meta dtm;
    minimal_type_flags_meta (idl_flags, legacy, &pstate, &descriptor, &dtm);
    const struct type_meta *p = find_type_meta (&dtm, "M::P");
    const struct type_meta *v = find_type_meta (&dtm, "M::V");
    const struct type_meta *t = find_type_meta (&dtm, "M::T");
    CU_ASSERT_EQ (p->to_minimal->_u.minimal._u.struct_type.struct_flags, legacy ? all : DDS_XTypes_IS_FINAL);
    CU_ASSERT_EQ (p->to_complete->_u.complete._u.struct_type.struct_flags, all);
    CU_ASSERT_EQ (v->to_minimal->_u.minimal._u.union_type.union_flags, legacy ? all : DDS_XTypes_IS_FINAL);
    CU_ASSERT_EQ (v->to_complete->_u.complete._u.union_type.union_flags, all);
    CU_ASSERT_EQ (t->to_minimal->_u.minimal._u.struct_type.struct_flags, DDS_XTypes_IS_FINAL);
    CU_ASSERT_EQ (t->to_complete->_u.complete._u.struct_type.struct_flags, DDS_XTypes_IS_FINAL);
    const DDS_XTypes_MinimalUnionMemberSeq *mseq = &v->to_minimal->_u.minimal._u.union_type.member_seq;
    CU_ASSERT_EQ_FATAL (mseq->_length, 2);
    CU_ASSERT_EQ (mseq->_buffer[0].common.member_flags & DDS_XTypes_IS_DEFAULT, 0);
    CU_ASSERT_NEQ (mseq->_buffer[1].common.member_flags & DDS_XTypes_IS_DEFAULT, 0);
    descriptor_type_meta_fini (&dtm);
    descriptor_fini (&descriptor);
    idl_delete_pstate (pstate);
  }

  static const struct {
    const char *idl;
    bool legacy;
    uint8_t minimal[14], complete[14];
  } tests[] = {
    { "module M { @final @nested struct P { long x; }; @final struct T { P p; }; };", false,
      { 0x54, 0x6b, 0xfb, 0x94, 0xd6, 0x0f, 0xce, 0x5b, 0x5c, 0x2c, 0x03, 0x64, 0x30, 0x12 },
      { 0xcf, 0x9f, 0x20, 0xdc, 0x0b, 0xe2, 0xc3, 0xab, 0x06, 0xe6, 0x89, 0xa3, 0x12, 0xf4 } },
    { "module M { @final @nested struct P { long x; }; @final struct T { P p; }; };", true,
      { 0x25, 0x4f, 0x8b, 0xa1, 0x37, 0xa4, 0x47, 0x6b, 0x92, 0x3d, 0xfd, 0x1b, 0x56, 0xc6 },
      { 0xcf, 0x9f, 0x20, 0xdc, 0x0b, 0xe2, 0xc3, 0xab, 0x06, 0xe6, 0x89, 0xa3, 0x12, 0xf4 } },
    { "module M { @final struct P { long x; }; @final struct T { P p; }; };", false,
      { 0x54, 0x6b, 0xfb, 0x94, 0xd6, 0x0f, 0xce, 0x5b, 0x5c, 0x2c, 0x03, 0x64, 0x30, 0x12 },
      { 0x50, 0x4a, 0xfc, 0xc1, 0xff, 0x88, 0xaf, 0x65, 0xec, 0x7d, 0x1c, 0x3c, 0xb7, 0xff } },
    { "module M { @final struct P { long x; }; @final struct T { P p; }; };", true,
      { 0x54, 0x6b, 0xfb, 0x94, 0xd6, 0x0f, 0xce, 0x5b, 0x5c, 0x2c, 0x03, 0x64, 0x30, 0x12 },
      { 0x50, 0x4a, 0xfc, 0xc1, 0xff, 0x88, 0xaf, 0x65, 0xec, 0x7d, 0x1c, 0x3c, 0xb7, 0xff } }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++) {
    idl_pstate_t *pstate;
    struct descriptor descriptor;
    struct descriptor_type_meta dtm;
    minimal_type_flags_meta (tests[i].idl, tests[i].legacy, &pstate, &descriptor, &dtm);
    const struct type_meta *t = find_type_meta (&dtm, "M::T");
    CU_ASSERT_EQ_FATAL (t->ti_minimal->_d, DDS_XTypes_EK_MINIMAL);
    CU_ASSERT_EQ_FATAL (t->ti_complete->_d, DDS_XTypes_EK_COMPLETE);
    CU_ASSERT_MEMEQ (t->ti_minimal->_u.equivalence_hash, sizeof (tests[i].minimal), tests[i].minimal, sizeof (tests[i].minimal));
    CU_ASSERT_MEMEQ (t->ti_complete->_u.equivalence_hash, sizeof (tests[i].complete), tests[i].complete, sizeof (tests[i].complete));
    descriptor_type_meta_fini (&dtm);
    descriptor_fini (&descriptor);
    idl_delete_pstate (pstate);
  }
}


static void xcdr2_ser (const void *obj, const struct dds_cdrstream_desc *desc, dds_ostreamLE_t *os)
{
  os->x.m_buffer = NULL;
  os->x.m_index = 0;
  os->x.m_size = 0;
  os->x.m_xcdr_version = DDSI_RTPS_CDR_ENC_VERSION_2;
  bool ret = dds_stream_write_sampleLE (os, &dds_cdrstream_default_allocator, obj, desc);
  CU_ASSERT_FATAL (ret);
}

static void xcdr2_deser (unsigned char *buf, uint32_t sz, void **obj, const struct dds_cdrstream_desc *desc)
{
  unsigned char *data;
  uint32_t srcoff = 0;
  dds_istream_t is;
  DDSRT_WARNING_MSVC_OFF(6326)
  bool bswap = (DDSRT_ENDIAN != DDSRT_LITTLE_ENDIAN);
  DDSRT_WARNING_MSVC_ON(6326)
  if (bswap)
  {
    data = malloc (sz);
    memcpy (data, buf, sz);
    enum dds_stream_normalize_result ret =
      dds_stream_normalize_xcdr2_data_to_istream (&is, (char *) data, &srcoff, sz, bswap, desc->ops.ops);
    CU_ASSERT_EQ_FATAL (ret, DDS_STREAM_NORMALIZE_SUCCESS);
  }
  else
  {
    data = buf;
    dds_istream_init_well_formed (&is, sz, data, DDSI_RTPS_CDR_ENC_VERSION_2);
  }

  *obj = calloc_no_fail (1, desc->size);
  dds_stream_read (&is, (void *) *obj, &dds_cdrstream_default_allocator, desc->ops.ops);
  if (bswap)
    free (data);
}


typedef struct smember { uint32_t id; uint16_t flags; DDS_XTypes_TypeIdentifier ti; DDS_XTypes_MemberName name; } smember_t;
static struct DDS_XTypes_CompleteStructMember *get_typeobj_struct_member_seq(uint32_t cnt, struct smember *m)
{
  struct DDS_XTypes_CompleteStructMember *member_seq = calloc_no_fail (cnt, sizeof (*member_seq));
  for (uint32_t n = 0; n < cnt; n++)
  {
    member_seq[n] = (DDS_XTypes_CompleteStructMember) { .common = { .member_id = m[n].id, .member_flags = m[n].flags, .member_type_id = m[n].ti } };
    assert (strlen (m[n].name) < sizeof (member_seq[n].detail.name));
    (void) idl_strlcpy (member_seq[n].detail.name, m[n].name, sizeof (member_seq[n].detail.name));
  }
  return member_seq;
}

typedef struct umember { uint32_t id; uint16_t flags; DDS_XTypes_TypeIdentifier ti; DDS_XTypes_MemberName name; uint32_t num_case_labels; int32_t *case_labels; } umember_t;
static struct DDS_XTypes_CompleteUnionMember *get_typeobj_union_member_seq(uint32_t cnt, struct umember *m)
{
  struct DDS_XTypes_CompleteUnionMember *member_seq = calloc_no_fail (cnt, sizeof (*member_seq));
  for (uint32_t n = 0; n < cnt; n++)
  {
    member_seq[n] = (DDS_XTypes_CompleteUnionMember) { .common = { .member_id = m[n].id, .member_flags = m[n].flags, .type_id = m[n].ti } };
    member_seq[n].common.label_seq._maximum = m[n].num_case_labels;
    member_seq[n].common.label_seq._length = m[n].num_case_labels;
    if (m[n].num_case_labels > 0)
    {
      member_seq[n].common.label_seq._buffer = calloc_no_fail (m[n].num_case_labels, sizeof (*member_seq[n].common.label_seq._buffer));
      for (uint32_t cl = 0; cl < m[n].num_case_labels; cl++)
        member_seq[n].common.label_seq._buffer[cl] = m[n].case_labels[cl];
      member_seq[n].common.label_seq._release = true;
    }
    assert (strlen(m[n].name) < sizeof (member_seq[n].detail.name));
    (void) idl_strlcpy (member_seq[n].detail.name, m[n].name, sizeof (member_seq[n].detail.name));
  }
  return member_seq;
}

static DDS_XTypes_TypeObject *get_typeobj_struct(const char *name, uint16_t flags, DDS_XTypes_TypeIdentifier base, uint32_t member_cnt, struct smember *members)
{
  DDS_XTypes_TypeObject *to = calloc_no_fail (1, sizeof (*to));
  to->_d = DDS_XTypes_EK_COMPLETE;
  to->_u.complete = (DDS_XTypes_CompleteTypeObject) {
    ._d = DDS_XTypes_TK_STRUCTURE,
    ._u.struct_type = (DDS_XTypes_CompleteStructType) {
      .struct_flags = flags,
      .header = { .base_type = base },
      .member_seq = {
        ._maximum = member_cnt,
        ._length = member_cnt,
        ._buffer = get_typeobj_struct_member_seq (member_cnt, members),
        ._release = true
      }
    }
  };
  assert (strlen (name) < sizeof (to->_u.complete._u.struct_type.header.detail.type_name));
  (void) idl_strlcpy (to->_u.complete._u.struct_type.header.detail.type_name, name, sizeof (to->_u.complete._u.struct_type.header.detail.type_name));
  return to;
}

static DDS_XTypes_TypeObject *get_typeobj_union(const char *name, uint16_t flags, DDS_XTypes_TypeIdentifier disc_type, uint32_t member_cnt, struct umember *members)
{
  DDS_XTypes_TypeObject *to = calloc_no_fail (1, sizeof (*to));
  to->_d = DDS_XTypes_EK_COMPLETE;
  to->_u.complete = (DDS_XTypes_CompleteTypeObject) {
    ._d = DDS_XTypes_TK_UNION,
    ._u.union_type = (DDS_XTypes_CompleteUnionType) {
      .union_flags = flags,
      .discriminator = { .common = { .member_flags = DDS_XTypes_IS_MUST_UNDERSTAND | DDS_XTypes_TRY_CONSTRUCT_DISCARD, .type_id = disc_type } },
      .member_seq = {
        ._maximum = member_cnt,
        ._length = member_cnt,
        ._buffer = get_typeobj_union_member_seq (member_cnt, members),
        ._release = true
      }
    }
  };
  assert (strlen(name) < sizeof (to->_u.complete._u.union_type.header.detail.type_name));
  (void) idl_strlcpy (to->_u.complete._u.union_type.header.detail.type_name, name, sizeof (to->_u.complete._u.union_type.header.detail.type_name));
  return to;
}


static DDS_XTypes_TypeObject *get_typeobj1 (void)
{
  return get_typeobj_struct (
    "t1::test_struct",
    DDS_XTypes_IS_APPENDABLE,
    (DDS_XTypes_TypeIdentifier) { ._d = DDS_XTypes_TK_NONE },
    8, (smember_t[]) {
      { 0, DDS_XTypes_IS_KEY | DDS_XTypes_TRY_CONSTRUCT_DISCARD, { ._d = DDS_XTypes_TK_INT64 }, "f1" },
      { 1, DDS_XTypes_IS_OPTIONAL | DDS_XTypes_TRY_CONSTRUCT_DISCARD, { ._d = DDS_XTypes_TI_STRING8_SMALL, ._u.string_sdefn.bound = 0 }, "f2" },
      { 4, DDS_XTypes_IS_EXTERNAL | DDS_XTypes_TRY_CONSTRUCT_DISCARD, { ._d = DDS_XTypes_TK_CHAR8 }, "f3" },
      { 3, DDS_XTypes_TRY_CONSTRUCT_DISCARD, { ._d = DDS_XTypes_TK_INT8 }, "f4" },
      { 8, DDS_XTypes_TRY_CONSTRUCT_DISCARD, { ._d = DDS_XTypes_TK_UINT32 }, "f5" },
      { 7, DDS_XTypes_TRY_CONSTRUCT_DISCARD, { ._d = DDS_XTypes_TK_INT64 }, "f6" },
      { 10, DDS_XTypes_TRY_CONSTRUCT_DISCARD, { ._d = DDS_XTypes_TK_UINT8 }, "f7" },
      { 11, DDS_XTypes_TRY_CONSTRUCT_DISCARD, { ._d = DDS_XTypes_TK_BYTE }, "f8" }
    });
}

static DDS_XTypes_TypeObject *get_typeobj2 (void)
{
  return get_typeobj_struct (
    "t2::test_struct",
    DDS_XTypes_IS_MUTABLE,
    (DDS_XTypes_TypeIdentifier) { ._d = DDS_XTypes_TK_NONE },
    2, (smember_t[]) {
      { 0, DDS_XTypes_IS_OPTIONAL | DDS_XTypes_IS_EXTERNAL | DDS_XTypes_TRY_CONSTRUCT_DISCARD, { ._d = DDS_XTypes_TK_UINT32 }, "f1" },
      { 1, DDS_XTypes_IS_OPTIONAL | DDS_XTypes_IS_EXTERNAL | DDS_XTypes_TRY_CONSTRUCT_DISCARD, { ._d = DDS_XTypes_TK_UINT32 }, "f2" }
    });
}

static DDS_XTypes_TypeObject *get_typeobj3 (void)
{
  return get_typeobj_union (
    "t3::test_union",
    DDS_XTypes_IS_FINAL,
    (DDS_XTypes_TypeIdentifier) { ._d = DDS_XTypes_TK_INT16 },
    2, (umember_t[]) {
      { 1, DDS_XTypes_TRY_CONSTRUCT_DISCARD, { ._d = DDS_XTypes_TK_INT32 }, "f1", 1, (int32_t[]) { 1 } },
      { 2, DDS_XTypes_IS_EXTERNAL | DDS_XTypes_IS_DEFAULT | DDS_XTypes_TRY_CONSTRUCT_DISCARD, { ._d = DDS_XTypes_TI_STRING8_SMALL, ._u.string_sdefn.bound = 0 }, "f2", 2, (int32_t[]) { 2, 3 } }
    });
}

static void get_typeid (DDS_XTypes_TypeIdentifier *ti, DDS_XTypes_TypeObject *to)
{
  memset (ti, 0, sizeof (*ti));
  ti->_d = DDS_XTypes_EK_COMPLETE;
  idl_retcode_t ret = get_type_hash (ti->_u.equivalence_hash, to);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  dds_stream_free_sample (to, &dds_cdrstream_default_allocator, DDS_XTypes_TypeObject_desc.m_ops);
  free (to);
}

static DDS_XTypes_TypeObject *get_typeobj4 (void)
{
  /* get type identifier for base type */
  DDS_XTypes_TypeIdentifier ti_base;
  get_typeid (&ti_base, get_typeobj_struct (
    "t4::a",
    DDS_XTypes_IS_MUTABLE | DDS_XTypes_IS_NESTED,
    (DDS_XTypes_TypeIdentifier) { ._d = DDS_XTypes_TK_NONE },
    1, (smember_t[]) {
      { 5, DDS_XTypes_TRY_CONSTRUCT_DISCARD, { ._d = DDS_XTypes_TK_INT32 }, "a1" }
    }));
  return get_typeobj_struct (
    "t4::test_struct",
    DDS_XTypes_IS_MUTABLE,
    ti_base,
    1, (smember_t[]) {
      { 10, DDS_XTypes_TRY_CONSTRUCT_DISCARD, { ._d = DDS_XTypes_TK_INT32 }, "f1" }
    });
}

static DDS_XTypes_TypeObject *get_typeobj5 (void)
{
  DDS_XTypes_TypeIdentifier *ti_long = calloc_no_fail (1, sizeof (*ti_long));
  ti_long->_d = DDS_XTypes_TK_INT32;

  /* get type identifier for typedef */
  DDS_XTypes_TypeIdentifier ti_alias;
  DDS_XTypes_TypeObject *to_alias = calloc_no_fail (1, sizeof (*to_alias));
  to_alias->_d = DDS_XTypes_EK_COMPLETE;
  to_alias->_u.complete = (DDS_XTypes_CompleteTypeObject) {
    ._d = DDS_XTypes_TK_ALIAS,
    ._u.alias_type = (DDS_XTypes_CompleteAliasType) {
      .alias_flags = 0,
      .header = { .detail = { .type_name = "t5::seqshort_t" } },
      .body = { .common = { .related_flags = 0, .related_type = (DDS_XTypes_TypeIdentifier) {
        ._d = DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL,
        ._u.seq_sdefn = {
          .header = { .equiv_kind = DDS_XTypes_EK_BOTH, .element_flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD },
          .bound = 0,
          .element_identifier = ti_long
        }
      } } }
    }
  };
  get_typeid (&ti_alias, to_alias);

  /* get type identifier for sequence<seqshort_t> */
  DDS_XTypes_TypeIdentifier ti_seq = {
    ._d = DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL,
    ._u.seq_sdefn = {
      .header = { .equiv_kind = DDS_XTypes_EK_COMPLETE, .element_flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD },
      .bound = 0
    }
  };
  ti_seq._u.seq_sdefn.element_identifier = calloc_no_fail (1, sizeof (*ti_seq._u.seq_sdefn.element_identifier));
  memcpy (ti_seq._u.seq_sdefn.element_identifier, &ti_alias, sizeof (ti_alias));

  return get_typeobj_struct (
    "t5::test_struct",
    DDS_XTypes_IS_FINAL,
    (DDS_XTypes_TypeIdentifier) { ._d = DDS_XTypes_TK_NONE },
    2, (smember_t[]) {
      { 0, DDS_XTypes_TRY_CONSTRUCT_DISCARD, ti_seq, "f1" },
      { 1, DDS_XTypes_TRY_CONSTRUCT_DISCARD, ti_alias, "f2" }
    });
}

static DDS_XTypes_TypeObject *get_typeobj6 (void)
{
  DDS_XTypes_TypeIdentifier ti_f1, ti_f2, ti_f3;

  /* f1 type identifier: long f1[5] */
  {
    DDS_XTypes_TypeIdentifier *ti_f1_el = calloc_no_fail (1, sizeof (*ti_f1_el));
    ti_f1_el->_d = DDS_XTypes_TK_INT32;

    uint8_t *f1bound_seq = calloc_no_fail (1, sizeof (*f1bound_seq));
    f1bound_seq[0] = 5;
    ti_f1 = (DDS_XTypes_TypeIdentifier) {
      ._d = DDS_XTypes_TI_PLAIN_ARRAY_SMALL,
      ._u.array_sdefn = {
        .header = { .equiv_kind = DDS_XTypes_EK_BOTH, .element_flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD },
        .array_bound_seq = { ._maximum = 1, ._length = 1, ._buffer = f1bound_seq, ._release = true },
        .element_identifier = ti_f1_el
      }
    };
    // These two superfluous lines silence Clang's static analyzer warning of leaking
    // (in the case of this field) f1bound_seq, ti_f1_el if they are only assigned via
    // the compound literal, but it doesn't when assigned like this. Same thing for
    // the other 2 fields.
    ti_f1._u.array_sdefn.array_bound_seq._buffer = f1bound_seq;
    ti_f1._u.array_sdefn.element_identifier = ti_f1_el;
    ti_f1._u.array_sdefn.header.element_flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD;
  }

  /* f2 type identifier: string<555> f2[999][3] */
  {
    DDS_XTypes_TypeIdentifier *ti_f2_el = calloc_no_fail (1, sizeof (*ti_f2_el));
    ti_f2_el->_d = DDS_XTypes_TI_STRING8_LARGE;
    ti_f2_el->_u.string_ldefn.bound = 555;

    uint32_t *f2bound_seq = calloc_no_fail (2, sizeof (*f2bound_seq));
    f2bound_seq[0] = 999;
    f2bound_seq[1] = 3;
    ti_f2 = (DDS_XTypes_TypeIdentifier) {
      ._d = DDS_XTypes_TI_PLAIN_ARRAY_LARGE,
      ._u.array_ldefn = {
        .header = { .equiv_kind = DDS_XTypes_EK_BOTH, .element_flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD },
        .array_bound_seq = { ._maximum = 2, ._length = 2, ._buffer = f2bound_seq, ._release = true },
        .element_identifier = ti_f2_el
      }
    };
    // Clang's static analyzer ...
    ti_f2._u.array_ldefn.array_bound_seq._buffer = f2bound_seq;
    ti_f2._u.array_ldefn.element_identifier = ti_f2_el;
    ti_f2._u.array_ldefn.header.element_flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD;
  }

  /* f3 type identifier: a[3] f3 */
  {
    /* type a identifier */
    DDS_XTypes_TypeIdentifier *ti_a = calloc_no_fail (1, sizeof (*ti_a));
    get_typeid (ti_a, get_typeobj_struct (
      "t6::a",
      DDS_XTypes_IS_FINAL | DDS_XTypes_IS_NESTED,
      (DDS_XTypes_TypeIdentifier) { ._d = DDS_XTypes_TK_NONE },
      1, (smember_t[]) {
        { 0, DDS_XTypes_TRY_CONSTRUCT_DISCARD, { ._d = DDS_XTypes_TK_INT32 }, "a1" }
      }));

    uint8_t *f3bound_seq = calloc_no_fail (1, sizeof (*f3bound_seq));
    f3bound_seq[0] = 3;
    ti_f3 = (DDS_XTypes_TypeIdentifier) {
      ._d = DDS_XTypes_TI_PLAIN_ARRAY_SMALL,
      ._u.array_sdefn = {
        .header = { .equiv_kind = DDS_XTypes_EK_COMPLETE, .element_flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD },
        .array_bound_seq = { ._maximum = 1, ._length = 1, ._buffer = f3bound_seq, ._release = true },
        .element_identifier = ti_a
      }
    };
    // Clang's static analyzer ...
    ti_f3._u.array_sdefn.array_bound_seq._buffer = f3bound_seq;
    ti_f3._u.array_sdefn.element_identifier = ti_a;
    ti_f3._u.array_sdefn.header.element_flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD;
  }

  return get_typeobj_struct (
    "t6::test_struct",
    DDS_XTypes_IS_FINAL,
    (DDS_XTypes_TypeIdentifier) { ._d = DDS_XTypes_TK_NONE },
    3, (smember_t[]) {
      { 0, DDS_XTypes_TRY_CONSTRUCT_DISCARD, ti_f1, "f1" },
      { 1, DDS_XTypes_TRY_CONSTRUCT_DISCARD, ti_f2, "f2" },
      { 2, DDS_XTypes_TRY_CONSTRUCT_DISCARD, ti_f3, "f3" }
    });
}

static DDS_XTypes_TypeObject *get_typeobj7 (void)
{
  DDS_XTypes_TypeIdentifier ti_f1, ti_f2;

  /* f1 type identifier */
  {
    struct DDS_XTypes_CompleteBitflag *flag_seq = calloc_no_fail (2, sizeof (*flag_seq));
    flag_seq[0] = (DDS_XTypes_CompleteBitflag) { .common = { .position = 0, .flags = 0 }, .detail.name = "bm0" };
    flag_seq[1] = (DDS_XTypes_CompleteBitflag) { .common = { .position = 5, .flags = 0 }, .detail.name = "bm5" };

    DDS_XTypes_TypeObject *to_bitmask = calloc_no_fail (1, sizeof (*to_bitmask));
    to_bitmask->_d = DDS_XTypes_EK_COMPLETE;
    to_bitmask->_u.complete = (DDS_XTypes_CompleteTypeObject) {
      ._d = DDS_XTypes_TK_BITMASK,
      ._u.bitmask_type = (DDS_XTypes_CompleteBitmaskType) {
        .bitmask_flags = DDS_XTypes_IS_FINAL,
        .header = { .common.bit_bound = 6, .detail.type_name = "t7::x::bm" },
        .flag_seq = { ._maximum = 2, ._length = 2, ._buffer = flag_seq, ._release = true },
      }
    };
    get_typeid (&ti_f1, to_bitmask);
  }

  /* f2 type identifier */
  {
    struct DDS_XTypes_CompleteEnumeratedLiteral *literal_seq = calloc_no_fail (2, sizeof (*literal_seq));
    literal_seq[0] = (DDS_XTypes_CompleteEnumeratedLiteral) { .common = { .value = 0, .flags = 0 }, .detail.name = "en0" };
    literal_seq[1] = (DDS_XTypes_CompleteEnumeratedLiteral) { .common = { .value = 3, .flags = DDS_XTypes_IS_DEFAULT }, .detail.name = "en3" };

    DDS_XTypes_TypeObject *to_enum = calloc_no_fail (1, sizeof (*to_enum));
    to_enum->_d = DDS_XTypes_EK_COMPLETE;
    to_enum->_u.complete = (DDS_XTypes_CompleteTypeObject) {
      ._d = DDS_XTypes_TK_ENUM,
      ._u.enumerated_type = (DDS_XTypes_CompleteEnumeratedType) {
        .enum_flags = DDS_XTypes_IS_FINAL,
        .header = { .common.bit_bound = 32, .detail.type_name = "t7::x::en" },
        .literal_seq = { ._maximum = 2, ._length = 2, ._buffer = literal_seq, ._release = true },
      }
    };
    get_typeid (&ti_f2, to_enum);
  }

  return get_typeobj_struct (
    "t7::x::test_struct",
    DDS_XTypes_IS_FINAL,
    (DDS_XTypes_TypeIdentifier) { ._d = DDS_XTypes_TK_NONE },
    2, (smember_t[]) {
      { 0, DDS_XTypes_TRY_CONSTRUCT_DISCARD, ti_f1, "f1" },
      { 1, DDS_XTypes_TRY_CONSTRUCT_DISCARD, ti_f2, "f2" }
    });
}

static DDS_XTypes_TypeObject *get_typeobj8 (void)
{
  DDS_XTypes_TypeIdentifier ti_f1;

  /* f1 type identifier: unsigned long long f1[1][1] */
  {
    DDS_XTypes_TypeIdentifier *ti_f1_el = calloc_no_fail (1, sizeof (*ti_f1_el));
    ti_f1_el->_d = DDS_XTypes_TK_UINT64;

    uint8_t *f1bound_seq = calloc_no_fail (2, sizeof (*f1bound_seq));
    f1bound_seq[0] = 1;
    f1bound_seq[1] = 1;
    ti_f1 = (DDS_XTypes_TypeIdentifier) {
      ._d = DDS_XTypes_TI_PLAIN_ARRAY_SMALL,
      ._u.array_sdefn = {
        .header = { .equiv_kind = DDS_XTypes_EK_BOTH, .element_flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD },
        .array_bound_seq = { ._maximum = 2, ._length = 2, ._buffer = f1bound_seq, ._release = true },
        .element_identifier = ti_f1_el
      }
    };
  }

  return get_typeobj_struct (
    "t8::test_struct",
    DDS_XTypes_IS_FINAL,
    (DDS_XTypes_TypeIdentifier) { ._d = DDS_XTypes_TK_NONE },
    1, (smember_t[]) {
      { 0, DDS_XTypes_TRY_CONSTRUCT_DISCARD, ti_f1, "f1" }
    });
}

static DDS_XTypes_TypeObject *get_typeobj9 (void)
{
  DDS_XTypes_TypeIdentifier ti_f;

  /* f1 and f2 type identifier */
  {
    struct DDS_XTypes_CompleteBitflag *flag_seq = calloc_no_fail (2, sizeof (*flag_seq));
    flag_seq[0] = (DDS_XTypes_CompleteBitflag) { .common = { .position = 0, .flags = 0 }, .detail.name = "bm0" };
    flag_seq[1] = (DDS_XTypes_CompleteBitflag) { .common = { .position = 1, .flags = 0 }, .detail.name = "bm1" };

    DDS_XTypes_TypeObject *to_bitmask = calloc_no_fail (1, sizeof (*to_bitmask));
    to_bitmask->_d = DDS_XTypes_EK_COMPLETE;
    to_bitmask->_u.complete = (DDS_XTypes_CompleteTypeObject) {
      ._d = DDS_XTypes_TK_BITMASK,
      ._u.bitmask_type = (DDS_XTypes_CompleteBitmaskType) {
        .bitmask_flags = DDS_XTypes_IS_FINAL,
        .header = { .common.bit_bound = 2, .detail.type_name = "t9::bm" },
        .flag_seq = { ._maximum = 2, ._length = 2, ._buffer = flag_seq, ._release = true },
      }
    };
    get_typeid (&ti_f, to_bitmask);
  }

  return get_typeobj_struct (
    "t9::test_struct",
    DDS_XTypes_IS_FINAL,
    (DDS_XTypes_TypeIdentifier) { ._d = DDS_XTypes_TK_NONE },
    2, (smember_t[]) {
      { 0, DDS_XTypes_TRY_CONSTRUCT_DISCARD, ti_f, "f1" },
      { 1, DDS_XTypes_TRY_CONSTRUCT_DISCARD, ti_f, "f2" }
    });
}

static DDS_XTypes_TypeObject *get_typeobj10 (void)
{
  DDS_XTypes_TypeIdentifier ti_f;

  /* f1 and f2 type identifier */
  {
    struct DDS_XTypes_CompleteEnumeratedLiteral *literal_seq = calloc_no_fail (2, sizeof (*literal_seq));
    literal_seq[0] = (DDS_XTypes_CompleteEnumeratedLiteral) { .common = { .value = 0, .flags = 0 }, .detail.name = "en0" };
    literal_seq[1] = (DDS_XTypes_CompleteEnumeratedLiteral) { .common = { .value = 1, .flags = DDS_XTypes_IS_DEFAULT }, .detail.name = "en1" };

    DDS_XTypes_TypeObject *to_enum = calloc_no_fail (1, sizeof (*to_enum));
    to_enum->_d = DDS_XTypes_EK_COMPLETE;
    to_enum->_u.complete = (DDS_XTypes_CompleteTypeObject) {
      ._d = DDS_XTypes_TK_ENUM,
      ._u.enumerated_type = (DDS_XTypes_CompleteEnumeratedType) {
        .enum_flags = DDS_XTypes_IS_FINAL,
        .header = { .common.bit_bound = 32, .detail.type_name = "t10::en" },
        .literal_seq = { ._maximum = 2, ._length = 2, ._buffer = literal_seq, ._release = true },
      }
    };
    get_typeid (&ti_f, to_enum);
  }

  return get_typeobj_struct (
    "t10::test_struct",
    DDS_XTypes_IS_FINAL,
    (DDS_XTypes_TypeIdentifier) { ._d = DDS_XTypes_TK_NONE },
    2, (smember_t[]) {
      { 0, DDS_XTypes_TRY_CONSTRUCT_DISCARD, ti_f, "f1" },
      { 1, DDS_XTypes_TRY_CONSTRUCT_DISCARD, ti_f, "f2" }
    });
}

static DDS_XTypes_TypeObject *get_typeobj11 (void)
{
  return get_typeobj_union (
    "t11::test_union",
    DDS_XTypes_IS_FINAL,
    (DDS_XTypes_TypeIdentifier) { ._d = DDS_XTypes_TK_CHAR8 },
    2, (umember_t[]) {
      { 99, DDS_XTypes_TRY_CONSTRUCT_DISCARD, { ._d = DDS_XTypes_TK_INT32 }, "f1", 1, (int32_t[]) { 'a' } },
      { 5, DDS_XTypes_IS_DEFAULT | DDS_XTypes_TRY_CONSTRUCT_DISCARD, { ._d = DDS_XTypes_TK_UINT16 }, "f2", 0, (int32_t[]) { 0 } }
    });
}


static DDS_XTypes_TypeObject *get_typeobj12 (void)
{
  DDS_XTypes_TypeIdentifier ti_f1;

  /* f1 type identifier */
  {
    DDS_XTypes_TypeIdentifier *ti_long = calloc_no_fail (1, sizeof (*ti_long));
    ti_long->_d = DDS_XTypes_TK_INT32;

    /* typedef sequence<long> td_seq */
    DDS_XTypes_TypeIdentifier *ti_alias_seq = calloc_no_fail (1, sizeof (*ti_alias_seq));

    DDS_XTypes_TypeObject *to_alias_seq = calloc_no_fail (1, sizeof (*to_alias_seq));
    to_alias_seq->_d = DDS_XTypes_EK_COMPLETE;
    to_alias_seq->_u.complete = (DDS_XTypes_CompleteTypeObject) {
      ._d = DDS_XTypes_TK_ALIAS,
      ._u.alias_type = (DDS_XTypes_CompleteAliasType) {
        .alias_flags = 0,
        .header = { .detail = { .type_name = "t12::td_seq" } },
        .body = { .common = { .related_flags = 0, .related_type = (DDS_XTypes_TypeIdentifier) {
          ._d = DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL,
          ._u.seq_sdefn = {
            .header = { .equiv_kind = DDS_XTypes_EK_BOTH, .element_flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD },
            .bound = 0,
            .element_identifier = ti_long
          }
        } } }
      }
    };
    get_typeid (ti_alias_seq, to_alias_seq);

    /* typedef td_seq td_array[2] */
    uint8_t *bound_seq = calloc_no_fail (1, sizeof (*bound_seq));
    bound_seq[0] = 2;
    DDS_XTypes_TypeObject *to_alias_arr = calloc_no_fail (1, sizeof (*to_alias_arr));
    to_alias_arr->_d = DDS_XTypes_EK_COMPLETE;
    to_alias_arr->_u.complete = (DDS_XTypes_CompleteTypeObject) {
      ._d = DDS_XTypes_TK_ALIAS,
      ._u.alias_type = (DDS_XTypes_CompleteAliasType) {
        .alias_flags = 0,
        .header = { .detail = { .type_name = "t12::td_array" } },
        .body = { .common = { .related_flags = 0, .related_type = (DDS_XTypes_TypeIdentifier) {
          ._d = DDS_XTypes_TI_PLAIN_ARRAY_SMALL,
          ._u.array_sdefn = {
            .header = { .equiv_kind = DDS_XTypes_EK_COMPLETE, .element_flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD },
            .array_bound_seq = { ._maximum = 1, ._length = 1, ._buffer = bound_seq, ._release = true },
            .element_identifier = ti_alias_seq
          }
        } } }
      }
    };
    get_typeid (&ti_f1, to_alias_arr);
  }

  return get_typeobj_struct (
    "t12::test_struct",
    DDS_XTypes_IS_FINAL,
    (DDS_XTypes_TypeIdentifier) { ._d = DDS_XTypes_TK_NONE },
    1, (smember_t[]) {
      { 0, DDS_XTypes_TRY_CONSTRUCT_DISCARD, ti_f1, "f1" },
    });
}

static DDS_XTypes_TypeObject *get_typeobj13 (void)
{
  DDS_XTypes_TypeIdentifier ti_f1;

  /* f1 type identifier */
  {
    DDS_XTypes_TypeIdentifier *ti_long = calloc_no_fail (1, sizeof (*ti_long));
    ti_long->_d = DDS_XTypes_TK_INT32;

    /* typedef long td_arr[3] */
    DDS_XTypes_TypeObject *to_alias_arr = calloc_no_fail (1, sizeof (*to_alias_arr));
    uint8_t *bound_seq = calloc_no_fail (1, sizeof (*bound_seq));
    bound_seq[0] = 3;
    to_alias_arr->_d = DDS_XTypes_EK_COMPLETE;
    to_alias_arr->_u.complete = (DDS_XTypes_CompleteTypeObject) {
      ._d = DDS_XTypes_TK_ALIAS,
      ._u.alias_type = (DDS_XTypes_CompleteAliasType) {
        .alias_flags = 0,
        .header = { .detail = { .type_name = "t13::td_arr" } },
        .body = { .common = { .related_flags = 0, .related_type = (DDS_XTypes_TypeIdentifier) {
          ._d = DDS_XTypes_TI_PLAIN_ARRAY_SMALL,
          ._u.array_sdefn = {
            .header = { .equiv_kind = DDS_XTypes_EK_BOTH, .element_flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD },
            .array_bound_seq = { ._maximum = 1, ._length = 1, ._buffer = bound_seq, ._release = true },
            .element_identifier = ti_long
          }
        } } }
      }
    };

    /* typedef td_seq td */
    DDS_XTypes_TypeObject *to_alias = calloc_no_fail (1, sizeof (*to_alias));
    to_alias->_d = DDS_XTypes_EK_COMPLETE;
    to_alias->_u.complete = (DDS_XTypes_CompleteTypeObject) {
      ._d = DDS_XTypes_TK_ALIAS,
      ._u.alias_type = (DDS_XTypes_CompleteAliasType) {
        .alias_flags = 0,
        .header = { .detail = { .type_name = "t13::td" } },
        .body = { .common = { .related_flags = 0 } }
      }
    };
    get_typeid (&to_alias->_u.complete._u.alias_type.body.common.related_type, to_alias_arr);
    get_typeid (&ti_f1, to_alias);
  }


  return get_typeobj_struct (
    "t13::test_struct",
    DDS_XTypes_IS_FINAL,
    (DDS_XTypes_TypeIdentifier) { ._d = DDS_XTypes_TK_NONE },
    1, (smember_t[]) {
      { 0, DDS_XTypes_TRY_CONSTRUCT_DISCARD, ti_f1, "f1" },
    });
}

static DDS_XTypes_TypeObject *get_typeobj14 (void)
{
  DDS_XTypes_TypeIdentifier ti_f1;

  /* f1 type identifier */
  {
    DDS_XTypes_TypeIdentifier *ti_long = calloc_no_fail (1, sizeof (*ti_long));
    ti_long->_d = DDS_XTypes_TK_INT32;

    DDS_XTypes_TypeIdentifier *ti_seq = calloc_no_fail (1, sizeof (*ti_seq));
    ti_seq->_d = DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL;
    ti_seq->_u.seq_sdefn = (struct DDS_XTypes_PlainSequenceSElemDefn) {
      .header = { .equiv_kind = DDS_XTypes_EK_BOTH, .element_flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD },
      .bound = 0,
      .element_identifier = ti_long
    };

    /* typedef sequence<long> td_seq_arr[2] */
    uint8_t *bound_seq = calloc_no_fail (1, sizeof (*bound_seq));
    bound_seq[0] = 3;
    DDS_XTypes_TypeObject *to_alias_seq_arr = calloc_no_fail (1, sizeof (*to_alias_seq_arr));
    to_alias_seq_arr->_d = DDS_XTypes_EK_COMPLETE;
    to_alias_seq_arr->_u.complete = (DDS_XTypes_CompleteTypeObject) {
      ._d = DDS_XTypes_TK_ALIAS,
      ._u.alias_type = (DDS_XTypes_CompleteAliasType) {
        .alias_flags = 0,
        .header = { .detail = { .type_name = "t14::td_seq_arr" } },
        .body = { .common = { .related_flags = 0, .related_type = (DDS_XTypes_TypeIdentifier) {
          ._d = DDS_XTypes_TI_PLAIN_ARRAY_SMALL,
          ._u.array_sdefn = {
            .header = { .equiv_kind = DDS_XTypes_EK_BOTH, .element_flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD },
            .array_bound_seq = { ._maximum = 1, ._length = 1, ._buffer = bound_seq, ._release = true },
            .element_identifier = ti_seq
          }
        } } }
      }
    };
    get_typeid (&ti_f1, to_alias_seq_arr);
  }

  return get_typeobj_struct (
    "t14::test_struct",
    DDS_XTypes_IS_FINAL,
    (DDS_XTypes_TypeIdentifier) { ._d = DDS_XTypes_TK_NONE },
    1, (smember_t[]) {
      { 0, DDS_XTypes_TRY_CONSTRUCT_DISCARD, ti_f1, "f1" },
    });
}

static DDS_XTypes_TypeObject *get_typeobj15 (void)
{
  DDS_XTypes_TypeIdentifier ti_f1;

  /* f1 type identifier */
  {
    DDS_XTypes_TypeObject *to_s = get_typeobj_struct (
      "t15::s",
      DDS_XTypes_IS_FINAL | DDS_XTypes_IS_NESTED,
      (DDS_XTypes_TypeIdentifier) { ._d = DDS_XTypes_TK_NONE },
      1, (smember_t[]) {
        { 0, DDS_XTypes_TRY_CONSTRUCT_DISCARD, { ._d = DDS_XTypes_TK_INT32 }, "s1" }
      }
    );

    /* typedef s x */
    DDS_XTypes_TypeObject *to_alias = calloc_no_fail (1, sizeof (*to_alias));
    to_alias->_d = DDS_XTypes_EK_COMPLETE;
    to_alias->_u.complete = (DDS_XTypes_CompleteTypeObject) {
      ._d = DDS_XTypes_TK_ALIAS,
      ._u.alias_type = (DDS_XTypes_CompleteAliasType) {
        .alias_flags = 0,
        .header = { .detail = { .type_name = "t15::td_s" } },
        .body = { .common = { .related_flags = 0 } }
      }
    };
    get_typeid (&to_alias->_u.complete._u.alias_type.body.common.related_type, to_s);
    get_typeid (&ti_f1, to_alias);
  }

  return get_typeobj_struct (
    "t15::test_struct",
    DDS_XTypes_IS_FINAL,
    (DDS_XTypes_TypeIdentifier) { ._d = DDS_XTypes_TK_NONE },
    1, (smember_t[]) {
      { 0, DDS_XTypes_IS_EXTERNAL | DDS_XTypes_TRY_CONSTRUCT_DISCARD, ti_f1, "f1" },
    });
}

static DDS_XTypes_TypeObject *get_typeobj16 (void)
{
  return get_typeobj_union (
    "t16::test_union",
    DDS_XTypes_IS_FINAL,
    (DDS_XTypes_TypeIdentifier) { ._d = DDS_XTypes_TK_CHAR8 },
    1, (umember_t[]) {
      { 1, DDS_XTypes_TRY_CONSTRUCT_DISCARD, { ._d = DDS_XTypes_TK_INT32 }, "f1", 2, (int32_t[]) { 128, 255 } }
    });
}

typedef DDS_XTypes_TypeObject * (*get_typeobj_t) (void);

CU_Test(idlc_type_meta, type_obj_serdes)
{
  idl_retcode_t ret;
  static const struct {
    char idl[256];
    get_typeobj_t get_typeobj_fn;
  } tests[] = {
    { "module t1 { @appendable struct test_struct { @key long long f1; @optional string f2; @external @id(4) char f3; @id(3) int8 f4; @id(8) uint32 f5; @id(7) int64 f6; @id(10) uint8 f7; octet f8; }; };", get_typeobj1 },
    { "module t2 { @mutable struct test_struct { @optional @external unsigned long f1, f2; }; };", get_typeobj2 },
    { "module t3 { @final union test_union switch (short) { case 1: long f1; case 2: case 3: default: @external string f2; }; };", get_typeobj3 },
    { "module t4 { @mutable @nested struct a { @id(5) long a1; }; @mutable @topic struct test_struct : a { @id(10) long f1; }; };", get_typeobj4 },
    { "module t5 { typedef sequence<long> seqshort_t; @final struct test_struct { sequence<seqshort_t> f1; seqshort_t f2; }; };", get_typeobj5 },
    { "module t6 { @final @nested struct a { long a1; }; @final struct test_struct { long f1[5]; string<555> f2[999][3]; a f3[3]; }; };", get_typeobj6 },
    { "module t7 { module x { @bit_bound(6) bitmask bm { @position(5) bm5, @position(0) bm0 }; enum en { @value(3) en3, @value(0) en0 }; @topic @final struct test_struct { bm f1; en f2; }; }; };", get_typeobj7 },
    { "module t8 { @topic struct test_struct { unsigned long long f1[1][1]; }; };", get_typeobj8 },
    { "module t9 { @bit_bound(2) bitmask bm { bm0, bm1 }; @topic @final struct test_struct { bm f1; bm f2; }; };", get_typeobj9 },
    { "module t10 { enum en { en0, @default_literal en1 }; @topic @final struct test_struct { en f1; en f2; }; };", get_typeobj10 },
    { "module t11 { @final union test_union switch (char) { case 'a': @id(99) long f1; default: @id(5) unsigned short f2; }; };", get_typeobj11 },
    { "module t12 { typedef sequence<long> td_seq; typedef td_seq td_array[2]; struct test_struct { td_array f1; }; };", get_typeobj12 },
    { "module t13 { typedef long td_arr[3]; typedef td_arr td; @topic @final struct test_struct { td f1; }; };", get_typeobj13 },
    { "module t14 { typedef sequence<long> td_seq_arr[3]; @final struct test_struct { td_seq_arr f1; }; };", get_typeobj14 },
    { "module t15 { struct s; typedef s td_s; @final struct test_struct { @external td_s f1; }; @final @nested struct s { long s1; }; };", get_typeobj15 },
    { "module t16 { @final union test_union switch(char) { case '\\200': case '\\377': long f1; }; };", get_typeobj16 }
  };

  uint32_t flags = IDL_FLAG_EXTENDED_DATA_TYPES |
                   IDL_FLAG_ANONYMOUS_TYPES |
                   IDL_FLAG_ANNOTATIONS;

  for (size_t i = 0, n = sizeof (tests) / sizeof (tests[0]); i < n; i++) {
    static idl_pstate_t *pstate = NULL;
    struct descriptor descriptor;
    struct descriptor_type_meta dtm;

    printf ("running test for idl: %s\n", tests[i].idl);

    ret = idl_create_pstate (flags, NULL, &pstate);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);

    memset (&descriptor, 0, sizeof (descriptor)); /* static analyzer */
    ret = generate_test_descriptor (pstate, tests[i].idl, &descriptor);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);

    ret = generate_descriptor_type_meta (pstate, descriptor.topic, &dtm);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);

    for (struct type_meta *tm = dtm.admin; tm; tm = tm->admin_next)
    {
      struct ddsi_typeid_str tidstr;
      const char *type_name = idl_identifier(tm->node);
      printf ("test type %s %s\n", type_name ? type_name : "<anonymous>", ddsi_make_typeid_str_impl (&tidstr, tm->ti_complete));

      // serialize the generated type object
      dds_ostreamLE_t os;
      xcdr2_ser (tm->to_complete, &DDS_XTypes_TypeObject_cdrstream_desc, &os);

      if (tm->node == descriptor.topic)
      {
        dds_ostreamLE_t os_test;
        // serializer the reference type object
        DDS_XTypes_TypeObject *to_test = tests[i].get_typeobj_fn();
        xcdr2_ser (to_test, &DDS_XTypes_TypeObject_cdrstream_desc, &os_test);

        // compare serialized blobs
        CU_ASSERT_EQ_FATAL (os.x.m_index, os_test.x.m_index);
        int cmp = memcmp (os.x.m_buffer, os_test.x.m_buffer, os.x.m_index);
        CU_ASSERT_EQ_FATAL (cmp, 0);

        dds_stream_free_sample (to_test, &dds_cdrstream_default_allocator, DDS_XTypes_TypeObject_desc.m_ops);
        free (to_test);
        dds_ostreamLE_fini (&os_test, &dds_cdrstream_default_allocator);
      }

      // test that generated type object can be serialized
      DDS_XTypes_TypeObject *to;
      xcdr2_deser (os.x.m_buffer, os.x.m_index, (void **)&to, &DDS_XTypes_TypeObject_cdrstream_desc);

      // cleanup
      dds_stream_free_sample (to, &dds_cdrstream_default_allocator, DDS_XTypes_TypeObject_desc.m_ops);
      free (to);
      dds_ostreamLE_fini (&os, &dds_cdrstream_default_allocator);
    }

    descriptor_type_meta_fini (&dtm);
    descriptor_fini (&descriptor);
    idl_delete_pstate (pstate);
  }
}

typedef struct member_annotation_test {
  char *hash_id;
  bool min_present;
  int min;
  bool max_present;
  int max;
  char *unit;
} m_a_t;

typedef struct struct_annotation_test {
  char *idl;
  m_a_t members[8];
} s_a_t;

static void test_annotation_meta_info(const s_a_t *test)
{
  uint32_t flags = IDL_FLAG_EXTENDED_DATA_TYPES |
                   IDL_FLAG_ANONYMOUS_TYPES |
                   IDL_FLAG_ANNOTATIONS;

  static idl_pstate_t *pstate = NULL;
  struct descriptor descriptor;
  struct descriptor_type_meta dtm;

  idl_retcode_t ret = idl_create_pstate (flags, NULL, &pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);

  memset (&descriptor, 0, sizeof (descriptor)); /* static analyzer */
  ret = generate_test_descriptor (pstate, test->idl, &descriptor);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);

  ret = generate_descriptor_type_meta (pstate, descriptor.topic, &dtm);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);

  assert(NULL == dtm.admin->admin_next);  /*only one struct allowed*/
  for (struct type_meta *tm = dtm.admin; tm; tm = tm->admin_next)
  {
    DDS_XTypes_CompleteStructMemberSeq mseq = tm->to_complete->_u.complete._u.struct_type.member_seq;
    for (size_t i = 0; i < mseq._length; i++)
    {
      //CU_ASSERT_NEQ_FATAL (i < sizeof(test->members)/sizeof(test->members[0]), 0);
      m_a_t m = test->members[i];
      CU_ASSERT_NEQ_FATAL (mseq._buffer, NULL);
      if (!mseq._buffer)
        continue;
      struct DDS_XTypes_CompleteStructMember csm = mseq._buffer[i];
      DDS_XTypes_AppliedBuiltinMemberAnnotations *annptr = csm.detail.ann_builtin;
      CU_ASSERT_NEQ_FATAL (annptr, NULL);
      if (!annptr)
        continue;

      //check hashid (if any)
      if (m.hash_id) {
        CU_ASSERT_NEQ_FATAL (annptr->hash_id, NULL);
        if (annptr->hash_id)
          CU_ASSERT_STREQ (m.hash_id, annptr->hash_id);
      } else {
        CU_ASSERT_EQ (annptr->hash_id, NULL);
      }

      //check max (if any)
      if (m.max_present) {
        CU_ASSERT_NEQ_FATAL (annptr->max, NULL);
        if (annptr->max)
          CU_ASSERT_EQ (annptr->max->_u.int32_value, m.max);
      } else {
        CU_ASSERT_EQ (annptr->max, NULL);
      }

      //check min (if any)
      if (m.min_present) {
        CU_ASSERT_NEQ_FATAL (annptr->min, NULL);
        if (annptr->min)
          CU_ASSERT_EQ (annptr->min->_u.int32_value, m.min);
      } else {
        CU_ASSERT_EQ (annptr->min, NULL);
      }

      //check unit (if any)
      if (m.unit) {
        CU_ASSERT_NEQ_FATAL (annptr->unit, NULL);
        if (annptr->unit)
          CU_ASSERT_STREQ (m.unit, annptr->unit);
      } else {
        CU_ASSERT_EQ (annptr->unit, NULL);
      }
    }
  }

  descriptor_type_meta_fini (&dtm);
  descriptor_fini (&descriptor);
  idl_delete_pstate (pstate);
}

CU_Test(idlc_type_meta, type_obj_annotations)
{
  s_a_t tests[] = {
    //min/max/range
    {"struct test_struct {\n"
      "@max(123456) long f1;\n"
      "@min(654321) long f2;\n"
      "@range(min = 123456, max = 654321) long f3;\n"
      "};",
      {{ NULL, false, 0, true, 123456, NULL},
       { NULL, true, 654321, false, 0, NULL},
       { NULL, true, 123456, true, 654321, NULL},
       }},
    //hashid
    {"struct test_struct {\n"
      "@hashid long f1;\n"
      "@hashid(\"abc\") long f2;\n"
      "@hashid(\"def\") long f3;\n"
      "};",
      {{ "" },
       { "abc" },
       { "def" },
        }},
    //unit
    {"struct test_struct {\n"
      "@unit(\"Cubits\") long f1;\n"
      "@unit(\"Heqats\") long f2;\n"
      "@unit(\"Zolotniks\") long f3;\n"
      "};",
      {{ NULL, false, 0, false, 0, "Cubits" },
       { NULL, false, 0, false, 0, "Heqats" },
       { NULL, false, 0, false, 0, "Zolotniks" },
        }},
    //mixing annotations
    {"struct test_struct {\n"
      "@max(123456) @hashid @unit(\"Cubits\") long f1;\n"
      "@min(654321) @hashid(\"abc\") @unit(\"Heqats\") long f2;\n"
      "@range(min = 123456, max = 654321) @hashid(\"def\") @unit(\"Zolotniks\") long f3;\n"
      "};",
      {{ "", false, 0, true, 123456, "Cubits"},
       { "abc", true, 654321, false, 0, "Heqats"},
       { "def", true, 123456, true, 654321, "Zolotniks"},
       }},
    };

  for (size_t i = 0; i < sizeof(tests)/sizeof(tests[0]); i++)
    test_annotation_meta_info(tests + i);
}



/* Types with fixed identifiers, as in src/core/ddsc/tests/RecursiveVectors.idl */
static const char *recursive_vectors_idl =
  "module M {\n"
  "  struct TreeNode;\n"
  "  @final struct TreeNode { long data; sequence<TreeNode> children; };\n"
  "  struct B;\n"
  "  @final struct A { @key long id; sequence<B> bs; };\n"
  "  @final struct B { sequence<A> as; long x; };\n"
  "};\n"
  "module M2 { @final struct Holder { long k; M::TreeNode t; }; };\n";

/* Finds the struct NAME in module MODULE */
static const idl_node_t *find_struct_node (const idl_pstate_t *pstate, const char *module, const char *name)
{
  for (const idl_node_t *m = pstate->root; m; m = idl_next (m))
  {
    if (idl_mask (m) != IDL_MODULE || !idl_identifier_is (m, module))
      continue;
    for (const idl_node_t *d = ((const idl_module_t *) m)->definitions; d; d = idl_next (d))
      if (idl_mask (d) == IDL_STRUCT && idl_identifier_is (d, name))
        return d;
  }
  CU_FAIL_FATAL ("struct not found");
  return NULL;
}

static void check_scc_vector (const DDS_XTypes_TypeIdentifier *ti, DDS_XTypes_EquivalenceKind kind, int32_t length, int32_t index, const uint8_t hash[14])
{
  check_scc_type_id (ti, kind, length, index);
  CU_ASSERT_EQ (memcmp (ti->_u.sc_component_id.sc_component_id._u.hash, hash, 14), 0);
}

/* The identifiers of recursive types are as in XTypes 1.3 7.3.4.9.2: the
   MD5 hash of the TypeObjectSeq, including its DHEADER. These values are
   fixed; the library has the same ones in the ddsc_typewrap tests. */
CU_Test(idlc_type_meta, recursive_scc_hash_vectors)
{
  static const struct {
    const char *module, *name;
    int32_t length, index;
    uint8_t minimal[14], complete[14];
  } vectors[] = {
    { "M", "TreeNode", 1, 1,
      { 0xe3, 0x5c, 0xe6, 0x5b, 0x37, 0x26, 0x18, 0x65, 0x6c, 0x79, 0x9d, 0xdc, 0xe0, 0x08 },
      { 0x93, 0xc2, 0x8e, 0xa7, 0x20, 0xc6, 0x3b, 0xc1, 0xe5, 0x7d, 0x85, 0x81, 0xea, 0xe4 } },
    { "M", "A", 2, 1,
      { 0x00, 0x47, 0x7e, 0x77, 0xd4, 0x0b, 0x93, 0x72, 0xe9, 0x6e, 0x87, 0xe5, 0xce, 0xb0 },
      { 0x4b, 0x68, 0x6c, 0x98, 0xed, 0xfe, 0x1e, 0x6a, 0x15, 0xc3, 0xcc, 0x76, 0x2c, 0xa1 } },
    { "M", "B", 2, 2,
      { 0x00, 0x47, 0x7e, 0x77, 0xd4, 0x0b, 0x93, 0x72, 0xe9, 0x6e, 0x87, 0xe5, 0xce, 0xb0 },
      { 0x4b, 0x68, 0x6c, 0x98, 0xed, 0xfe, 0x1e, 0x6a, 0x15, 0xc3, 0xcc, 0x76, 0x2c, 0xa1 } }
  };
  const uint32_t flags = IDL_FLAG_EXTENDED_DATA_TYPES | IDL_FLAG_ANONYMOUS_TYPES | IDL_FLAG_ANNOTATIONS;
  idl_pstate_t *pstate = NULL;
  idl_retcode_t ret = idl_create_pstate (flags, NULL, &pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  ret = idl_parse_string (pstate, recursive_vectors_idl);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  for (size_t i = 0; i < sizeof (vectors) / sizeof (vectors[0]); i++)
  {
    struct descriptor_type_meta dtm;
    ret = generate_descriptor_type_meta (pstate, find_struct_node (pstate, vectors[i].module, vectors[i].name), &dtm);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
    char scoped_name[32];
    (void) snprintf (scoped_name, sizeof (scoped_name), "%s::%s", vectors[i].module, vectors[i].name);
    const struct type_meta *tm = find_type_meta (&dtm, scoped_name);
    check_scc_vector (tm->ti_minimal, DDS_XTypes_EK_MINIMAL, vectors[i].length, vectors[i].index, vectors[i].minimal);
    check_scc_vector (tm->ti_complete, DDS_XTypes_EK_COMPLETE, vectors[i].length, vectors[i].index, vectors[i].complete);
    descriptor_type_meta_fini (&dtm);
  }

  /* A type containing a recursive type refers to it by that identifier */
  struct descriptor_type_meta dtm;
  ret = generate_descriptor_type_meta (pstate, find_struct_node (pstate, "M2", "Holder"), &dtm);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  const struct type_meta *tm = find_type_meta (&dtm, "M2::Holder");
  CU_ASSERT_EQ_FATAL (tm->ti_minimal->_d, DDS_XTypes_EK_MINIMAL);
  CU_ASSERT_EQ_FATAL (tm->to_minimal->_u.minimal._u.struct_type.member_seq._length, 2);
  CU_ASSERT_EQ_FATAL (tm->to_complete->_u.complete._u.struct_type.member_seq._length, 2);
  check_scc_vector (&tm->to_minimal->_u.minimal._u.struct_type.member_seq._buffer[1].common.member_type_id,
                    DDS_XTypes_EK_MINIMAL, 1, 1, vectors[0].minimal);
  check_scc_vector (&tm->to_complete->_u.complete._u.struct_type.member_seq._buffer[1].common.member_type_id,
                    DDS_XTypes_EK_COMPLETE, 1, 1, vectors[0].complete);
  descriptor_type_meta_fini (&dtm);
  idl_delete_pstate (pstate);
}

static void check_scc_identifier_dep (const DDS_XTypes_TypeIdentifierWithDependencies *x, DDS_XTypes_EquivalenceKind kind, int32_t length, const uint8_t hash[14], uint32_t seq_size)
{
  CU_ASSERT_EQ_FATAL (x->dependent_typeid_count, 1);
  CU_ASSERT_EQ_FATAL (x->dependent_typeids._length, 1);
  check_scc_vector (&x->dependent_typeids._buffer[0].type_id, kind, length, 0, hash);
  CU_ASSERT_EQ (x->dependent_typeids._buffer[0].typeobject_serialized_size, seq_size);
}

/* The dependencies in TypeInformation list the SCCIdentifier (scc_index 0) of a
   component of recursive types, once, with the size of the TypeObjectSeq of
   the component (XTypes 1.3 7.6.3.2.1), also for the topic type's own
   component */
CU_Test(idlc_type_meta, typeinfo_scc_identifier_deps)
{
  static const struct {
    const char *module, *name;
    int32_t length;
    uint8_t minimal[14], complete[14];
    uint32_t minimal_seq_size, complete_seq_size;
  } vectors[] = {
    { "M", "TreeNode", 1,
      { 0xe3, 0x5c, 0xe6, 0x5b, 0x37, 0x26, 0x18, 0x65, 0x6c, 0x79, 0x9d, 0xdc, 0xe0, 0x08 },
      { 0x93, 0xc2, 0x8e, 0xa7, 0x20, 0xc6, 0x3b, 0xc1, 0xe5, 0x7d, 0x85, 0x81, 0xea, 0xe4 },
      96, 131 },
    { "M", "A", 2,
      { 0x00, 0x47, 0x7e, 0x77, 0xd4, 0x0b, 0x93, 0x72, 0xe9, 0x6e, 0x87, 0xe5, 0xce, 0xb0 },
      { 0x4b, 0x68, 0x6c, 0x98, 0xed, 0xfe, 0x1e, 0x6a, 0x15, 0xc3, 0xcc, 0x76, 0x2c, 0xa1 },
      183, 236 },
    { "M2", "Holder", 1,
      { 0xe3, 0x5c, 0xe6, 0x5b, 0x37, 0x26, 0x18, 0x65, 0x6c, 0x79, 0x9d, 0xdc, 0xe0, 0x08 },
      { 0x93, 0xc2, 0x8e, 0xa7, 0x20, 0xc6, 0x3b, 0xc1, 0xe5, 0x7d, 0x85, 0x81, 0xea, 0xe4 },
      96, 131 }
  };
  const uint32_t flags = IDL_FLAG_EXTENDED_DATA_TYPES | IDL_FLAG_ANONYMOUS_TYPES | IDL_FLAG_ANNOTATIONS;
  idl_pstate_t *pstate = NULL;
  idl_retcode_t ret = idl_create_pstate (flags, NULL, &pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  ret = idl_parse_string (pstate, recursive_vectors_idl);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  for (size_t i = 0; i < sizeof (vectors) / sizeof (vectors[0]); i++)
  {
    idl_typeinfo_typemap_t meta;
    ret = generate_type_meta_ser (pstate, find_struct_node (pstate, vectors[i].module, vectors[i].name), &meta);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
    DDS_XTypes_TypeInformation *ti;
    xcdr2_deser (meta.typeinfo, (uint32_t) meta.typeinfo_size, (void **) &ti, &DDS_XTypes_TypeInformation_cdrstream_desc);
    check_scc_identifier_dep (&ti->minimal, DDS_XTypes_EK_MINIMAL, vectors[i].length, vectors[i].minimal, vectors[i].minimal_seq_size);
    check_scc_identifier_dep (&ti->complete, DDS_XTypes_EK_COMPLETE, vectors[i].length, vectors[i].complete, vectors[i].complete_seq_size);
    /* The topic type keeps its own identifier */
    if (ti->minimal.typeid_with_size.type_id._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
      CU_ASSERT_EQ (ti->minimal.typeid_with_size.type_id._u.sc_component_id.scc_index, 1);
    if (ti->complete.typeid_with_size.type_id._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
      CU_ASSERT_EQ (ti->complete.typeid_with_size.type_id._u.sc_component_id.scc_index, 1);
    dds_stream_free_sample (ti, &dds_cdrstream_default_allocator, DDS_XTypes_TypeInformation_desc.m_ops);
    free (ti);
    idl_free (meta.typeinfo);
    idl_free (meta.typemap);
  }
  idl_delete_pstate (pstate);
}

#endif /* DDS_HAS_TYPELIB */
