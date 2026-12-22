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
#include <inttypes.h>

#include "dds/ddsrt/misc.h"
#include "dds/ddsc/dds_opcodes.h"
#include "idl/string.h"
#include "libidlc__descriptor.h"
#include "idlc/generator.h"
#include "test_common.h"
#include "data_representation_cases_expected.h"
#include "compiled_descriptors.h"
#include "dds/cdr/dds_cdrstream.h"

#include "CUnit/Theory.h"

#define TEST_MAX_KEYS 10
#define TEST_MAX_KEY_OFFS 10
CU_Test(idlc_descriptor, keys_nested)
{
  static const struct {
    const char *idl;
    uint32_t n_keys;
    uint32_t n_key_offs; // number of key offset: the sum of (1 + number of nesting levels) for all keys
    bool keylist; // indicates if pragma keylist is used
    uint32_t key_order[TEST_MAX_KEYS][TEST_MAX_KEY_OFFS]; // key order scoped to containing type
    const char *key_name[TEST_MAX_KEYS];
    uint32_t key_index[TEST_MAX_KEYS]; // key index as printed in the dds key descriptor, indicates the index (order 0..n) of the key in the CDR
  } tests[] = {
    { "struct test { @key @id(2) long a; short b; }; ",
      1, 2, false, { { 2 } }, { "a" }, { 0 } },
    { "struct test { @key long a; @key short b; }; ",
      2, 4, false, { { 0 }, { 1 } }, { "a", "b" }, { 0, 1 } },
    { "@nested struct empty {}; struct test { @key empty e; @key short b; };",
      1, 2, false, { { 1 } }, { "b" }, { 0 } },
    { "@nested struct empty {}; @nested struct inner { @key empty e; long payload; }; "
      "@nested struct mid { @key inner i; }; "
      "struct test { @key short a; @key mid m; @key short b; };",
      2, 4, false, { { 0 }, { 2 } }, { "a", "b" }, { 0, 1 } },
    { "@nested struct empty {}; @nested struct inner { @key empty e; long payload; }; "
      "@nested struct mid { @key inner i; @key short b; }; struct test { @key mid m; };",
      1, 3, false, { { 0, 1 } }, { "m.b" }, { 0 } },
    { "@nested struct inner { @id(3) long i1; @id(1) short i2; }; struct outer { @key inner o1; }; ",
      2, 6, false, { { 0, 1 }, { 0, 3 } }, { "o1.i2", "o1.i1" }, { 1, 0 } },
    { "@nested struct inner { long i1; @key short i2; }; struct outer { @key inner o1; }; ",
      1, 3, false, { { 0, 1 } }, { "o1.i2" }, { 0 } },
    { "@nested struct inner { @key @id(5) short i1; }; struct outer { @key @id(0) inner o1; @key @id(10) inner o2; }; ",
      2, 6, false, { { 0, 5 }, { 10, 5 } }, { "o1.i1", "o2.i1" }, { 0, 1 } },
    { "@nested struct inner { @key short i1; }; @nested struct mid { @key @id(3) char m1; @key @id(2) inner m2; @id(1) long m3; }; struct outer { @key @id(0) mid o1; @key @id(1) inner o2; }; ",
      3, 10, false, { { 0, 2, 0 }, { 0, 3 }, { 1, 0 } }, { "o1.m2.i1", "o1.m1", "o2.i1" }, { 1, 0, 2 } },
    { "@nested struct inner { char i1; @key char i2; }; struct outer { @key @id(3) inner o1; @key @id(2) short o2; }; ",
      2, 5, false, { { 2 }, { 3, 1 } }, { "o2", "o1.i2" }, { 1, 0 } },

    // Visit inner through a non-key member before reusing it as a key.
    { "@nested struct inner { @key @id(7) sequence<long> s; @key @id(3) long a[2]; }; "
      "struct outer { inner plain; @key inner k; };",
      2, 6, false, { { 1, 3 }, { 1, 7 } }, { "k.a", "k.s" }, { 1, 0 } },
    { "typedef sequence<long> seq; typedef long arr[2]; "
      "@nested struct inner { @id(7) seq s; @id(3) arr a; }; "
      "struct outer { inner plain; @key inner k; };",
      2, 6, false, { { 1, 3 }, { 1, 7 } }, { "k.a", "k.s" }, { 1, 0 } },

    { "struct test { long a; short b; }; \n#pragma keylist test a",
      1, 2, true, { { 0 } }, { "a" }, { 0 } },
    { "struct test { long a; short b; }; \n#pragma keylist test a b",
      2, 4, true, { { 0 }, { 1 } }, { "a", "b" }, { 0, 1 } },
    { "struct inner { long i1; short i2; }; struct outer { inner o1; inner o2; }; \n#pragma keylist outer o1.i1",
      1, 3, true, { { 0, 0 } }, { "o1.i1" }, { 0 } },
    { "struct inner { long i1; short i2; }; struct outer { inner o1; inner o2; }; \n#pragma keylist outer o1.i1 o2.i1",
      2, 6, true, { { 0, 0 }, { 1, 0 } }, { "o1.i1", "o2.i1" }, { 0, 1 } },
    { "struct inner { long i1; long i2; }; struct mid { inner m1; }; struct outer { inner o1, o2; inner o3[3]; mid o4; double o5; }; \n#pragma keylist outer o4.m1.i2",
      1, 4, true, { { 3, 0, 1 } }, { "o4.m1.i2" }, { 0 } },

    // type 'outer' should not get keys of other types using the same type 'inner' */
    { "struct inner { long i1; short i2; }; struct outer { inner o1; inner o2; }; \n"
      "#pragma keylist outer o1.i1 \n "
      "struct p { inner p1; }; \n"
      "#pragma keylist p p1.i1 \n",
      1, 3, true, { { 0, 0 } }, { "o1.i1" }, { 0 } },
    { "struct inner { long i1; short i2; }; struct outer { inner o1; inner o2; }; \n"
      "#pragma keylist outer \n"
      "struct p { inner p1; }; \n"
      "#pragma keylist p p1.i1 \n",
      0, 0, true, { { 0 } }, { "" }, { 0 } },

    // key fields ordered by member id, not by order used in keylist
    { "struct inner { long long i1; }; struct outer { inner o1; inner o2; }; \n#pragma keylist outer o2.i1 o1.i1",
      2, 6, true, { { 0, 0 }, { 1, 0 } }, { "o1.i1", "o2.i1" }, { 0, 1 } },
    { "struct inner { char i1; }; struct mid { short m1; inner m2; long m3; }; struct outer { mid o1; inner o2; }; \n#pragma keylist outer o1.m1 o2.i1 o1.m2.i1",
      3, 10, true, { { 0, 0 }, { 0, 1, 0 }, { 1, 0 } }, { "o1.m1", "o1.m2.i1", "o2.i1" }, { 0, 1, 2 } },
  };

  idl_retcode_t ret;
  uint32_t flags = IDL_FLAG_EXTENDED_DATA_TYPES |
                   IDL_FLAG_ANONYMOUS_TYPES |
                   IDL_FLAG_ANNOTATIONS;
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++) {
    static idl_pstate_t *pstate = NULL;
    struct descriptor descriptor;

    printf ("running test for idl: %s\n", tests[i].idl);

    ret = idl_create_pstate (flags | (tests[i].keylist ? IDL_FLAG_KEYLIST : 0), NULL, &pstate);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);

    memset (&descriptor, 0, sizeof (descriptor)); /* static analyzer */
    ret = generate_test_descriptor (pstate, tests[i].idl, &descriptor);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);

    CU_ASSERT_EQ_FATAL (descriptor.n_keys, tests[i].n_keys);
    CU_ASSERT_EQ_FATAL (descriptor.key_offsets.count, tests[i].n_key_offs);
    CU_ASSERT_EQ_FATAL (pstate->keylists, tests[i].keylist);

    for (uint32_t k = 0; k < descriptor.n_keys; k++) {
      for (uint32_t j = 0; j < descriptor.keys[k].n_order; j++)
        CU_ASSERT_EQ_FATAL (descriptor.keys[k].order[j], tests[i].key_order[k][j]);
      CU_ASSERT_NEQ_FATAL (descriptor.keys[k].name, NULL);
      CU_ASSERT_STREQ_FATAL (descriptor.keys[k].name, tests[i].key_name[k]);
      CU_ASSERT_EQ_FATAL (descriptor.keys[k].key_idx, tests[i].key_index[k]);
    }

    descriptor_fini (&descriptor);
    idl_delete_pstate (pstate);
  }
}
#undef TEST_MAX_KEYS
#undef TEST_MAX_KEY_OFFS

CU_Test(idlc_descriptor, keylist_implicit_mutable_keys)
{
  const char * const members[] = {
    "Inner ordinary; @key Inner selected;",
    "@key Inner selected; Inner ordinary;"
  };
  const char * const keylists[] = { "extra", "extra selected.a" };
  for (size_t i = 0; i < sizeof (members) / sizeof (members[0]); i++) {
    for (size_t k = 0; k < sizeof (keylists) / sizeof (keylists[0]); k++) {
      char idl[256];
      snprintf (idl, sizeof (idl),
        "@mutable struct Inner { long a; long b; }; "
        "@final struct Topic { %s long extra; };\n#pragma keylist Topic %s\n",
        members[i], keylists[k]);
      idl_pstate_t *pstate;
      struct descriptor descriptor;
      CU_ASSERT_EQ_FATAL (idl_create_pstate (IDL_FLAG_ANNOTATIONS | IDL_FLAG_KEYLIST, NULL, &pstate), IDL_RETCODE_OK);
      CU_ASSERT_EQ_FATAL (generate_test_descriptor (pstate, idl, &descriptor), IDL_RETCODE_OK);
      const struct constructed_type *inner = descriptor.constructed_types->next;
      CU_ASSERT_NEQ_FATAL (inner, NULL);
      CU_ASSERT_STREQ_FATAL (idl_identifier (inner->node), "Inner");
      CU_ASSERT_EQ (descriptor.n_keys, k == 0 ? 3u : 2u);
      uint32_t n_members = 0;
      for (uint32_t n = 0; n < inner->instructions.count; n++) {
        const struct instruction *inst = &inner->instructions.table[n];
        if (inst->type == MEMBER_OFFSET) {
          const uint32_t flags = DDS_PLM_FLAGS (inst->data.inst_offset.inst.opcode);
          CU_ASSERT_EQ (flags & DDS_PLM_FLAG_IMPLICIT_KEY, k == 0 ? DDS_PLM_FLAG_IMPLICIT_KEY : 0u);
          n_members++;
        }
      }
      CU_ASSERT_EQ (n_members, 2u);
      descriptor_fini (&descriptor);
      idl_delete_pstate (pstate);
    }
  }
}

#define S(ann) ann " struct s { char f; };"
#define U(ann) ann " union u switch(short) { case 1: char f; };"
CU_Test(idlc_descriptor, default_extensibility)
{
  idl_retcode_t ret;
  static const struct {
    const char *idl;
    idl_extensibility_t default_ext;
    idl_extensibility_t exp_ext;
  } tests[] = {
    { S(""), IDL_FINAL, IDL_FINAL },
    { S(""), IDL_APPENDABLE, IDL_APPENDABLE },
    { S(""), IDL_MUTABLE, IDL_MUTABLE },
    { U(""), IDL_FINAL, IDL_FINAL },
    { U(""), IDL_APPENDABLE, IDL_APPENDABLE },
    { U(""), IDL_MUTABLE, IDL_MUTABLE },
    { S("@appendable"), IDL_MUTABLE, IDL_APPENDABLE },
    { S("@extensibility(MUTABLE)"), IDL_APPENDABLE, IDL_MUTABLE },
    { U("@appendable"), IDL_FINAL, IDL_APPENDABLE },
    { U("@extensibility(APPENDABLE)"), IDL_MUTABLE, IDL_APPENDABLE },
    { U("@extensibility(MUTABLE)"), IDL_APPENDABLE, IDL_MUTABLE },
  };

  uint32_t flags = IDL_FLAG_EXTENDED_DATA_TYPES |
                   IDL_FLAG_ANONYMOUS_TYPES |
                   IDL_FLAG_ANNOTATIONS;

  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++) {
    static idl_pstate_t *pstate = NULL;
    struct descriptor descriptor;

    printf ("running test for idl: %s\n", tests[i].idl);
    ret = idl_create_pstate (flags, NULL, &pstate);
    pstate->config.default_extensibility = (int) tests[i].default_ext;
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
    memset (&descriptor, 0, sizeof (descriptor)); /* static analyzer */
    ret = idl_parse_string(pstate, tests[i].idl);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
    CU_ASSERT_NEQ_FATAL (pstate->root, NULL);
    ret = generate_descriptor_impl(pstate, pstate->root, &descriptor);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);

    uint32_t instr1 = 0;
    assert (descriptor.constructed_types);
    assert (descriptor.constructed_types->instructions.table);
    if (descriptor.constructed_types->instructions.table[0].type == OPCODE)
      instr1 = descriptor.constructed_types->instructions.table[0].data.opcode.code;
    const bool is_union = idl_is_union (descriptor.constructed_types->node);
    switch (tests[i].exp_ext) {
      case IDL_FINAL:
        CU_ASSERT_FATAL (DDS_OP (instr1) != DDS_OP_DLC && DDS_OP (instr1) != DDS_OP_PLC);
        break;
      case IDL_APPENDABLE:
        CU_ASSERT_EQ_FATAL (DDS_OP (instr1), DDS_OP_DLC);
        CU_ASSERT_FATAL (DDS_OP_DLC_REQUIRED_PREFIX (instr1) != 0);
        break;
      case IDL_MUTABLE:
        CU_ASSERT_EQ_FATAL (instr1, DDS_OP_PLC);
        if (is_union) {
          const uint32_t instr2 = descriptor.constructed_types->instructions.table[1].data.opcode.code;
          CU_ASSERT_EQ_FATAL (DDS_OP (instr2), DDS_OP_ADR);
          CU_ASSERT_EQ_FATAL (DDS_OP_TYPE (instr2), DDS_OP_VAL_UNI);
        }
        break;
    }
    descriptor_fini (&descriptor);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
    idl_delete_pstate (pstate);
  }
}

#undef S
#undef U

static const struct instruction *instruction_at_absolute_offset (const struct descriptor *descriptor, uint32_t offs)
{
  for (const struct constructed_type *ctype = descriptor->constructed_types; ctype; ctype = ctype->next)
  {
    if (offs >= ctype->offset && offs < ctype->offset + ctype->instructions.count)
      return &ctype->instructions.table[offs - ctype->offset];
  }
  return NULL;
}

static bool instruction_uses_enum_value_metadata (const struct instruction *inst)
{
  if (inst == NULL || inst->type != OPCODE)
    return false;

  const uint32_t op = inst->data.opcode.code;
  switch (DDS_OP (op))
  {
    case DDS_OP_ADR:
      switch (DDS_OP_TYPE (op))
      {
        case DDS_OP_VAL_ENU:
          return true;
        case DDS_OP_VAL_UNI:
          return DDS_OP_SUBTYPE (op) == DDS_OP_VAL_ENU;
        case DDS_OP_VAL_SEQ:
        case DDS_OP_VAL_BSQ:
        case DDS_OP_VAL_ARR:
          return DDS_OP_SUBTYPE (op) == DDS_OP_VAL_ENU;
        default:
          return false;
      }
    case DDS_OP_JEQ4:
      return DDS_OP_TYPE (op) == DDS_OP_VAL_ENU;
    default:
      return false;
  }
}

CU_Test(idlc_descriptor, enum_value_metadata_union_case_sequence)
{
  idl_retcode_t ret;
  idl_pstate_t *pstate = NULL;
  struct descriptor descriptor;
  uint32_t flags = IDL_FLAG_EXTENDED_DATA_TYPES |
                   IDL_FLAG_ANONYMOUS_TYPES |
                   IDL_FLAG_ANNOTATIONS;
  const char *idl =
    "enum e { A, @default_literal B, @value(4) C }; "
    "@nested union u switch(long) { "
    "case 1: sequence<long> a; "
    "case 4: default: e d; "
    "case 2: sequence<e> b; "
    "case 3: string c; "
    "}; "
    "@topic struct s { sequence<u, 4> us; };";

  ret = idl_create_pstate (flags, NULL, &pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  memset (&descriptor, 0, sizeof (descriptor));
  ret = generate_test_descriptor (pstate, idl, &descriptor);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);

  uint32_t evm_offsets[3];
  uint32_t evm_count = 0;
  for (uint32_t n = 0; n + 1 < descriptor.member_ids.count; n++)
  {
    const struct instruction *evm = &descriptor.member_ids.table[n];
    if (evm->type != OPCODE || DDS_OP (evm->data.opcode.code) != DDS_OP_EVM)
      continue;

    const uint32_t offs = evm->data.opcode.code & DDS_MID_OFFSET_MASK;
    CU_ASSERT_FATAL (instruction_uses_enum_value_metadata (instruction_at_absolute_offset (&descriptor, offs)));
    CU_ASSERT_LT_FATAL (evm_count, 3);
    for (uint32_t i = 0; i < evm_count; i++)
      CU_ASSERT_NEQ_FATAL (evm_offsets[i], offs);
    evm_offsets[evm_count++] = offs;
  }
  CU_ASSERT_EQ_FATAL (evm_count, 3);

  descriptor_fini (&descriptor);
  idl_delete_pstate (pstate);
}

CU_Test(idlc_descriptor, mutable_union_member_ids)
{
  idl_retcode_t ret;
  idl_pstate_t *pstate = NULL;
  struct descriptor descriptor;
  uint32_t flags = IDL_FLAG_EXTENDED_DATA_TYPES |
                   IDL_FLAG_ANONYMOUS_TYPES |
                   IDL_FLAG_ANNOTATIONS;
  const char *idl =
    "@topic @mutable union test switch(long) { "
    "default: @id(41) long fallback; "
    "case 1: case 2: @id(7) long a; "
    "case 3: @id(8) short b; "
    "};";

  ret = idl_create_pstate (flags, NULL, &pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  memset (&descriptor, 0, sizeof (descriptor));
  ret = generate_test_descriptor (pstate, idl, &descriptor);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);

  const struct constructed_type *ctype = descriptor.constructed_types;
  CU_ASSERT_FATAL (ctype != NULL);
  CU_ASSERT_FATAL (ctype->instructions.table != NULL);
  CU_ASSERT_EQ_FATAL (ctype->instructions.table[0].type, OPCODE);
  CU_ASSERT_EQ_FATAL (ctype->instructions.table[0].data.opcode.code, DDS_OP_PLC);
  CU_ASSERT_EQ_FATAL (ctype->instructions.table[1].type, OPCODE);
  CU_ASSERT_EQ_FATAL (DDS_OP (ctype->instructions.table[1].data.opcode.code), DDS_OP_ADR);
  CU_ASSERT_EQ_FATAL (DDS_OP_TYPE (ctype->instructions.table[1].data.opcode.code), DDS_OP_VAL_UNI);

  uint32_t jeq_count = 0;
  uint32_t mid_count = 0;
  uint32_t mid_7_count = 0;
  uint32_t mid_8_count = 0;
  for (uint32_t n = 0; n < ctype->instructions.count; n++)
    if (ctype->instructions.table[n].type == OPCODE &&
        DDS_OP (ctype->instructions.table[n].data.opcode.code) == DDS_OP_JEQ4)
      jeq_count++;
  for (uint32_t n = 0; n + 1 < descriptor.member_ids.count; n++)
  {
    const struct instruction *mid = &descriptor.member_ids.table[n];
    if (mid->type != MEMBER_ID)
      continue;
    CU_ASSERT_EQ_FATAL (descriptor.member_ids.table[n + 1].type, SINGLE);
    CU_ASSERT_LT_FATAL ((uint32_t) mid->data.member_id.addr_offs, ctype->instructions.count);
    CU_ASSERT_EQ_FATAL (ctype->instructions.table[mid->data.member_id.addr_offs].type, OPCODE);
    CU_ASSERT_EQ_FATAL (DDS_OP (ctype->instructions.table[mid->data.member_id.addr_offs].data.opcode.code), DDS_OP_JEQ4);
    mid_count++;
    const struct instruction *label = &ctype->instructions.table[mid->data.member_id.addr_offs + 1];
    CU_ASSERT_EQ_FATAL (label->type, CONSTANT);
    if (label->data.constant.value == NULL) {
      CU_ASSERT_EQ_FATAL (descriptor.member_ids.table[n + 1].data.single, 41);
      continue;
    }
    switch (descriptor.member_ids.table[n + 1].data.single) {
      case 7: mid_7_count++; break;
      case 8: mid_8_count++; break;
      default: CU_FAIL_FATAL ("unexpected mutable union member id");
    }
  }
  CU_ASSERT_EQ_FATAL (jeq_count, 4);
  CU_ASSERT_EQ_FATAL (mid_count, 4);
  CU_ASSERT_EQ_FATAL (mid_7_count, 2);
  CU_ASSERT_EQ_FATAL (mid_8_count, 1);

  descriptor_fini (&descriptor);
  idl_delete_pstate (pstate);
}

static void assert_union_case_labels (const char *idl, uint32_t nlabels, const char * const *labels)
{
  idl_retcode_t ret;
  idl_pstate_t *pstate = NULL;
  struct descriptor descriptor;
  uint32_t flags = IDL_FLAG_EXTENDED_DATA_TYPES |
                   IDL_FLAG_ANONYMOUS_TYPES |
                   IDL_FLAG_ANNOTATIONS;

  ret = idl_create_pstate (flags, NULL, &pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  memset (&descriptor, 0, sizeof (descriptor));
  ret = generate_test_descriptor (pstate, idl, &descriptor);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);

  const struct constructed_type *ctype = descriptor.constructed_types;
  CU_ASSERT_FATAL (ctype != NULL);
  CU_ASSERT_FATAL (ctype->instructions.table != NULL);

  uint32_t union_offs = (uint32_t) -1;
  for (uint32_t n = 0; n < ctype->instructions.count; n++)
  {
    const struct instruction *inst = &ctype->instructions.table[n];
    if (inst->type == OPCODE &&
        DDS_OP (inst->data.opcode.code) == DDS_OP_ADR &&
        DDS_OP_TYPE (inst->data.opcode.code) == DDS_OP_VAL_UNI)
    {
      union_offs = n;
      break;
    }
  }
  CU_ASSERT_NEQ_FATAL (union_offs, (uint32_t) -1);
  CU_ASSERT_EQ_FATAL (ctype->instructions.table[union_offs + 2].type, SINGLE);
  CU_ASSERT_EQ_FATAL (ctype->instructions.table[union_offs + 2].data.single, nlabels);
  CU_ASSERT_EQ_FATAL (ctype->instructions.table[union_offs + 3].type, COUPLE);

  uint32_t jeq_offs = union_offs + ctype->instructions.table[union_offs + 3].data.couple.low;
  for (uint32_t n = 0; n < nlabels; n++)
  {
    CU_ASSERT_LT_FATAL (jeq_offs + 3, ctype->instructions.count);
    const struct instruction *jeq = &ctype->instructions.table[jeq_offs];
    CU_ASSERT_FATAL ((jeq->type == OPCODE && DDS_OP (jeq->data.opcode.code) == DDS_OP_JEQ4) || jeq->type == JEQ_OFFSET);
    if (jeq->type == JEQ_OFFSET) {
      const struct constructed_type *target = descriptor.constructed_types;
      while (target && target->node != jeq->data.inst_offset.node)
        target = target->next;
      CU_ASSERT_FATAL (target != NULL);
      CU_ASSERT_EQ_FATAL ((int32_t) (ctype->offset + jeq_offs) + jeq->data.inst_offset.elem_offs, (int32_t) target->offset);
    }
    CU_ASSERT_EQ_FATAL (ctype->instructions.table[jeq_offs + 1].type, CONSTANT);
    const char *value = ctype->instructions.table[jeq_offs + 1].data.constant.value;
    if (labels[n])
      CU_ASSERT_STREQ_FATAL (value, labels[n]);
    else
      CU_ASSERT_EQ_FATAL (value, NULL);
    jeq_offs += 4;
  }

  descriptor_fini (&descriptor);
  idl_delete_pstate (pstate);
}

CU_Test(idlc_descriptor, union_char8_case_labels)
{
  static const char * const labels[] = { "128", "255" };
  assert_union_case_labels (
      "@topic union test switch(char) { case '\\200': long a; case '\\377': long b; };",
      2, labels);
}

CU_Test(idlc_descriptor, union_default_case_last)
{
  static const char * const default_first[] = { "1", "2", NULL };
  assert_union_case_labels (
      "@topic union test switch(long) { "
      "default: long d; "
      "case 1: long a; "
      "case 2: long b; "
      "};",
      3, default_first);

  static const char * const default_with_explicit_label[] = { "10", "1", NULL };
  assert_union_case_labels (
      "@topic union test switch(long) { "
      "case 10: default: sequence<long> d; "
      "case 1: long a; "
      "};",
      3, default_with_explicit_label);

  assert_union_case_labels (
      "@nested struct arm { long value; }; "
      "@topic union test switch(long) { "
      "case 10: default: arm d; "
      "case 1: long a; "
      "};",
      3, default_with_explicit_label);
}

CU_Test(idlc_descriptor, union_early_default_array_targets)
{
  idl_pstate_t *pstate = NULL;
  struct descriptor descriptor = { 0 };
  const char *idl =
    "enum e { A, B, C, D }; typedef e disc; "
    "@topic @final union test switch(disc) { "
    "case A: octet first[3]; "
    "case B: default: octet fallback[4]; "
    "case C: octet last[5]; "
    "};";
  CU_ASSERT_EQ_FATAL (idl_create_pstate (IDL_FLAG_ANNOTATIONS, NULL, &pstate), IDL_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (generate_test_descriptor (pstate, idl, &descriptor), IDL_RETCODE_OK);
  const struct instructions *ops = &descriptor.constructed_types->instructions;
  CU_ASSERT_EQ_FATAL (ops->table[2].type, SINGLE);
  CU_ASSERT_EQ_FATAL (ops->table[2].data.single, 4);
  CU_ASSERT_EQ_FATAL (ops->table[3].type, COUPLE);
  uint32_t jeq = ops->table[3].data.couple.low;
  static const uint32_t expected_bounds[] = { 3, 4, 5, 4 };
  for (size_t i = 0; i < 4; i++, jeq += 4) {
    CU_ASSERT_LT_FATAL (jeq + 3, ops->count);
    CU_ASSERT_EQ_FATAL (ops->table[jeq].type, OPCODE);
    const uint32_t code = ops->table[jeq].data.opcode.code;
    CU_ASSERT_EQ_FATAL (DDS_OP (code), DDS_OP_JEQ4);
    CU_ASSERT_EQ_FATAL (DDS_OP_TYPE (code), DDS_OP_VAL_ARR);
    const uint32_t target = jeq + (uint16_t) DDS_OP_JUMP (code);
    CU_ASSERT_LT_FATAL (target + 2, ops->count);
    CU_ASSERT_EQ_FATAL (ops->table[target].type, OPCODE);
    CU_ASSERT_EQ_FATAL (DDS_OP (ops->table[target].data.opcode.code), DDS_OP_ADR);
    CU_ASSERT_EQ_FATAL (DDS_OP_TYPE (ops->table[target].data.opcode.code), DDS_OP_VAL_ARR);
    CU_ASSERT_EQ_FATAL (ops->table[target + 2].type, SINGLE);
    CU_ASSERT_EQ_FATAL (ops->table[target + 2].data.single, expected_bounds[i]);
  }

  descriptor_fini (&descriptor);
  idl_delete_pstate (pstate);
}

CU_Test(idlc_descriptor, key_valid_types)
{
  static const struct {
    bool valid;
    const char *idl;
  } tests[] = {
    { true, "@topic struct test { @key boolean a; @key boolean b[3]; }; " },
    { true, "@topic struct test { @key char a; @key octet b; @key char c[3]; }; " },
    { true, "@topic struct test { @key short a; @key unsigned short b; @key short c[3]; }; " },
    { true, "@topic struct test { @key long a; @key unsigned long b; @key long c[3]; }; " },
    { true, "@topic struct test { @key long long a; @key unsigned long long b; @key long long c[3]; }; " },
    { true, "@topic struct test { @key float a; @key double b; @key float c[3]; }; " },
    { true, "@topic struct test { @key long double a; @key long double b[3]; }; " },
    { true, "@topic struct test { @key sequence<long double> a; }; " },
    { true, "@nested struct sub { long double a; }; @topic struct test { @key sub a; }; " },
    { true, "enum e { E1, E2 }; @topic struct test { @key e a; @key e b[3]; }; " },
    { true, "bitmask bm { BM1, BM2 }; @topic struct test { @key bm a; @key bm b[3]; }; " },
    { true, "@topic struct test { @key string a; @key string<5> b; @key string c[3]; }; " },
    { true, "@topic struct test { @key string<5> a[2]; }; " },
    { true, "@topic struct test { @key sequence<long> a; }; " },
    { true, "@topic struct test { @key sequence<long> a[2]; }; " },
    { true, "@nested struct sub { long a; long b; }; @topic struct test { @key sub a; }; " },
    { true, "@nested struct sub { long a; }; @topic struct test { @key sub a[2]; }; " },
    { true, "@nested struct sub { @key long a; long b; }; @topic struct test { @key sub a; }; " },
    { true, "@nested struct sub { long a; sequence<long> b; }; @topic struct test { @key sub a; }; " },
    { true, "typedef sequence<long> seqlong; @nested struct sub { seqlong a; sequence<long> b; }; @topic struct test { @key sequence<sub> a; }; " },
    { true, "typedef sequence<long> seqlong; @nested @final struct sub { sequence<seqlong, 8> a[4]; sequence<float> b[5]; }; @topic @final struct test { @key sub a[2][3]; };" },
    { true, "typedef long arrlong[5][6]; @nested @final struct sub { sequence<arrlong, 8> a[4]; arrlong b[5]; }; @topic @final struct test { @key sub a[2][3]; };" },
    { true, "@topic union test switch(@key long) { case 1: long a; }; " },
    { true, "@nested union u switch(char) { case 'a': char value; }; @topic struct test { @key u a; }; " },
    { true, "@nested union u switch(char) { case 'a': char value; }; @topic struct test { @key sequence<u> a; }; " },
    { true, "@nested union u switch(@key long) { case 1: long a; }; @topic struct test { @key u a; }; " },
    { true, "@nested union u switch(@key long) { case 1: long a; }; @topic struct test { @key sequence<u> a; }; " },
    { true, "@nested union u switch(@key long) { case 1: long a; }; @topic struct test { @key u a[2]; }; " }
  };

  idl_retcode_t ret;
  uint32_t flags = IDL_FLAG_EXTENDED_DATA_TYPES |
                   IDL_FLAG_ANONYMOUS_TYPES |
                   IDL_FLAG_ANNOTATIONS;
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++) {
    static idl_pstate_t *pstate = NULL;
    struct descriptor descriptor;

    printf ("running test for idl: %s\n", tests[i].idl);
    ret = idl_create_pstate (flags, NULL, &pstate);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
    memset (&descriptor, 0, sizeof (descriptor)); /* static analyzer */
    ret = generate_test_descriptor (pstate, tests[i].idl, &descriptor);
    CU_ASSERT_EQ_FATAL (ret, tests[i].valid ? IDL_RETCODE_OK : IDL_RETCODE_UNSUPPORTED);
    if (tests[i].valid)
      descriptor_fini (&descriptor);
    idl_delete_pstate (pstate);
  }
}

/* A wchar discriminator is a wchar_t, with the labels the UTF-16 code
   units in the JEQ4 instructions */
CU_Test(idlc_descriptor, union_wchar_discriminator)
{
  static const struct {
    const char *idl;
    uint32_t labels[2];
  } tests[] = {
    { "@topic union test switch(wchar) { default: long a; }; ", { 0 } },
    { "@topic union test switch(wchar) { case L'a': long a; case L'\\u20ac': short b; }; ", { 0x61, 0x20ac } },
    { "@nested union u switch(wchar) { case L'\\uffff': long a; }; @topic struct test { u a; }; ", { 0xffff } },
    { "typedef wchar w; @nested union u switch(w) { case 'a': long a; default: short b; }; @topic struct test { sequence<u> a; }; ", { 0x61, 0 } }
  };
  uint32_t flags = IDL_FLAG_EXTENDED_DATA_TYPES |
                   IDL_FLAG_ANONYMOUS_TYPES |
                   IDL_FLAG_ANNOTATIONS;
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++) {
    idl_pstate_t *pstate = NULL;
    struct descriptor descriptor;
    printf ("running test for idl: %s\n", tests[i].idl);
    idl_retcode_t ret = idl_create_pstate (flags, NULL, &pstate);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
    memset (&descriptor, 0, sizeof (descriptor));
    ret = generate_test_descriptor (pstate, tests[i].idl, &descriptor);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
    size_t n = 0, nuni = 0;
    for (const struct constructed_type *ctype = descriptor.constructed_types; ctype; ctype = ctype->next) {
      for (uint32_t op = 0; op < ctype->instructions.count; op++) {
        const struct instruction *inst = &ctype->instructions.table[op];
        if (inst->type != OPCODE)
          continue;
        if (DDS_OP (inst->data.opcode.code) == DDS_OP_ADR && DDS_OP_TYPE (inst->data.opcode.code) == DDS_OP_VAL_UNI) {
          CU_ASSERT_EQ (DDS_OP_SUBTYPE (inst->data.opcode.code), DDS_OP_VAL_WCHAR);
          nuni++;
        } else if (DDS_OP (inst->data.opcode.code) == DDS_OP_JEQ4) {
          CU_ASSERT_FATAL (n < sizeof (tests[i].labels) / sizeof (tests[i].labels[0]));
          const struct instruction *label = &ctype->instructions.table[op + 1];
          CU_ASSERT_EQ_FATAL (label->type, CONSTANT);
          const char *value = label->data.constant.value ? label->data.constant.value : "0";
          CU_ASSERT_EQ (strtoul (value, NULL, 10), tests[i].labels[n]);
          n++;
        }
      }
    }
    CU_ASSERT_EQ (nuni, 1);
    descriptor_fini (&descriptor);
    idl_delete_pstate (pstate);
  }
}

/* IDL long double is binary128 in 16 bytes: DDS_OP_VAL_16BY with the
   floating-point flag, as the type builder gives it */
CU_Test(idlc_descriptor, long_double)
{
  static const char *idl =
    "typedef long double ld; "
    "@nested union u switch (long) { case 1: long double v; case 2: ld a[2]; case 3: sequence<ld> s; }; "
    "@topic @final struct test { long double v; long double a[3]; sequence<long double> s; sequence<ld, 2> b; @key ld k; u x; };";
  uint32_t flags = IDL_FLAG_EXTENDED_DATA_TYPES | IDL_FLAG_ANONYMOUS_TYPES | IDL_FLAG_ANNOTATIONS;
  idl_pstate_t *pstate = NULL;
  struct descriptor descriptor;
  CU_ASSERT_EQ_FATAL (idl_create_pstate (flags, NULL, &pstate), IDL_RETCODE_OK);
  memset (&descriptor, 0, sizeof (descriptor));
  CU_ASSERT_EQ_FATAL (generate_test_descriptor (pstate, idl, &descriptor), IDL_RETCODE_OK);
  uint32_t nadr = 0, nkey = 0, njeq = 0, ncoll = 0;
  for (const struct constructed_type *ctype = descriptor.constructed_types; ctype; ctype = ctype->next) {
    for (uint32_t op = 0; op < ctype->instructions.count; op++) {
      const struct instruction *inst = &ctype->instructions.table[op];
      if (inst->type != OPCODE)
        continue;
      const uint32_t code = inst->data.opcode.code;
      if (DDS_OP (code) == DDS_OP_ADR && DDS_OP_TYPE (code) == DDS_OP_VAL_16BY) {
        CU_ASSERT (code & DDS_OP_FLAG_FP);
        CU_ASSERT (!(code & DDS_OP_FLAG_SGN));
        nadr++;
        if (code & DDS_OP_FLAG_KEY)
          nkey++;
      } else if (DDS_OP (code) == DDS_OP_ADR && (DDS_OP_TYPE (code) == DDS_OP_VAL_ARR || DDS_OP_TYPE (code) == DDS_OP_VAL_SEQ || DDS_OP_TYPE (code) == DDS_OP_VAL_BSQ)) {
        CU_ASSERT_EQ (DDS_OP_SUBTYPE (code), DDS_OP_VAL_16BY);
        CU_ASSERT (code & DDS_OP_FLAG_FP);
        ncoll++;
      } else if (DDS_OP (code) == DDS_OP_JEQ4 && DDS_OP_TYPE (code) == DDS_OP_VAL_16BY) {
        njeq++;
      }
    }
  }
  CU_ASSERT_EQ (nadr, 2);
  CU_ASSERT_EQ (nkey, 1);
  CU_ASSERT_EQ (ncoll, 5);
  CU_ASSERT_EQ (njeq, 1);
  CU_ASSERT_EQ (descriptor.n_keys, 1);
  descriptor_fini (&descriptor);
  idl_delete_pstate (pstate);
}

/* Appends "@nested @final struct NAME { sequence<...<long>...> m0; ...
   LAST };" to IDL, with 200 members of 10 nested sequences, of which the
   instructions number 48 for each member */
static void append_many_instructions_struct (char **idl, size_t *len, const char *name, const char *last)
{
  const size_t end = *len + strlen (name) + strlen (last) + 64 + 200 * 128;
  *idl = realloc (*idl, end);
  CU_ASSERT_NEQ_FATAL (*idl, NULL);
  *len += (size_t) snprintf (*idl + *len, end - *len, "@nested @final struct %s { ", name);
  for (uint32_t i = 0; i < 200; i++)
  {
    for (uint32_t k = 0; k < 10; k++)
      *len += (size_t) snprintf (*idl + *len, end - *len, "sequence<");
    *len += (size_t) snprintf (*idl + *len, end - *len, "long");
    for (uint32_t k = 0; k < 10; k++)
      *len += (size_t) snprintf (*idl + *len, end - *len, ">");
    *len += (size_t) snprintf (*idl + *len, end - *len, " m%"PRIu32"; ", i);
  }
  *len += (size_t) snprintf (*idl + *len, end - *len, "%s }; ", last);
  CU_ASSERT_LT_FATAL (*len, end);
}

/* The instructions of a type refer to those of other types with signed 16-bit
   offsets, and the member id table and the enum value metadata to the
   instructions with unsigned 16-bit indices: other references are refused,
   rather than abort on an assertion or give an offset that is cut off. The
   instructions can number more than 65535 in all. */
CU_Test(idlc_descriptor, far_instructions, .timeout = 180)
{
  static const struct {
    uint32_t nstructs; /* s0 .. s(n-1) */
    const char *last; /* last member of the last struct */
    const char *idl; /* following the structs */
    idl_retcode_t ret;
    bool mid; /* the member id table refers to the optional member z */
  } tests[] = {
    /* more than 32767 instructions, but no reference spans more than 32767 */
    { 4, "", "@topic @final struct top { s0 a; s1 b; s2 c; s3 d; };", IDL_RETCODE_OK, false },
    /* the member id table refers to the optional member at the end of s3,
       beyond instruction 32767 */
    { 4, "@optional long z;", "@topic @final struct top { s0 a; s1 b; s2 c; s3 d; };", IDL_RETCODE_OK, true },
    /* the jump to x spans all four structs */
    { 4, "", "@nested @final struct x { long z; }; @topic @final struct top { s0 a; s1 b; s2 c; s3 d; x e; };", IDL_RETCODE_OUT_OF_RANGE, false },
    /* more than 65535 instructions in a chain of structs, with short jumps */
    { 7, "",
      "@nested @final struct t6 { s6 a; }; @nested @final struct t5 { s5 a; t6 b; }; @nested @final struct t4 { s4 a; t5 b; }; "
      "@nested @final struct t3 { s3 a; t4 b; }; @nested @final struct t2 { s2 a; t3 b; }; @nested @final struct t1 { s1 a; t2 b; }; "
      "@topic @final struct top { s0 a; t1 b; };", IDL_RETCODE_OK, false },
    /* and then an optional member beyond instruction 65535 */
    { 7, "@optional long z;",
      "@nested @final struct t6 { s6 a; }; @nested @final struct t5 { s5 a; t6 b; }; @nested @final struct t4 { s4 a; t5 b; }; "
      "@nested @final struct t3 { s3 a; t4 b; }; @nested @final struct t2 { s2 a; t3 b; }; @nested @final struct t1 { s1 a; t2 b; }; "
      "@topic @final struct top { s0 a; t1 b; };", IDL_RETCODE_OUT_OF_RANGE, false },
    /* or an enum with value metadata */
    { 7, "e z;",
      "@nested @final struct t6 { s6 a; }; @nested @final struct t5 { s5 a; t6 b; }; @nested @final struct t4 { s4 a; t5 b; }; "
      "@nested @final struct t3 { s3 a; t4 b; }; @nested @final struct t2 { s2 a; t3 b; }; @nested @final struct t1 { s1 a; t2 b; }; "
      "@topic @final struct top { s0 a; t1 b; };", IDL_RETCODE_OUT_OF_RANGE, false }
  };
  uint32_t flags = IDL_FLAG_EXTENDED_DATA_TYPES |
                   IDL_FLAG_ANONYMOUS_TYPES |
                   IDL_FLAG_ANNOTATIONS;
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++) {
    static const char enum_idl[] = "enum e { @value(1) e1, @value(3) e3 }; ";
    char *idl = strdup (enum_idl);
    CU_ASSERT_NEQ_FATAL (idl, NULL);
    size_t len = strlen (idl);
    for (uint32_t k = 0; k < tests[i].nstructs; k++)
    {
      char name[8];
      (void) snprintf (name, sizeof (name), "s%"PRIu32, k);
      append_many_instructions_struct (&idl, &len, name, k + 1 == tests[i].nstructs ? tests[i].last : "");
    }
    idl = realloc (idl, len + strlen (tests[i].idl) + 1);
    CU_ASSERT_NEQ_FATAL (idl, NULL);
    memcpy (idl + len, tests[i].idl, strlen (tests[i].idl) + 1);
    printf ("running test %zu: %s\n", i, tests[i].idl);
    idl_pstate_t *pstate = NULL;
    struct descriptor descriptor;
    idl_retcode_t ret = idl_create_pstate (flags, NULL, &pstate);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
    memset (&descriptor, 0, sizeof (descriptor));
    ret = generate_test_descriptor (pstate, idl, &descriptor);
    CU_ASSERT_EQ (ret, tests[i].ret);
    if (ret == IDL_RETCODE_OK)
    {
      uint32_t ninsn = 0;
      for (struct constructed_type *ctype = descriptor.constructed_types; ctype; ctype = ctype->next)
        ninsn += ctype->instructions.count;
      CU_ASSERT_GT (ninsn, tests[i].nstructs > 4 ? UINT16_MAX : INT16_MAX);
      if (tests[i].mid)
      {
        /* the index is that of the instruction for z in the last struct */
        CU_ASSERT_EQ_FATAL (descriptor.member_ids.table[0].type, MEMBER_ID);
        const uint32_t mid = descriptor.member_ids.table[0].data.member_id.addr_offs;
        CU_ASSERT_GT (mid, INT16_MAX);
        const struct constructed_type *ctype = descriptor.constructed_types;
        while (ctype && !(ctype->offset <= mid && mid < ctype->offset + ctype->instructions.count))
          ctype = ctype->next;
        CU_ASSERT_NEQ_FATAL (ctype, NULL);
        CU_ASSERT_STREQ (idl_identifier (ctype->node), "s3");
        const struct instruction *inst = &ctype->instructions.table[mid - ctype->offset];
        CU_ASSERT_EQ_FATAL (inst->type, OPCODE);
        CU_ASSERT_EQ (DDS_OP (inst->data.opcode.code), DDS_OP_ADR);
        CU_ASSERT_NEQ (inst->data.opcode.code & DDS_OP_FLAG_OPT, 0);
      }
      descriptor_fini (&descriptor);
    }
    idl_delete_pstate (pstate);
    free (idl);
  }
}

/* Appends "@nested @final struct l0 { long v; }; ... @topic @final struct
   top { @key lDEPTH k; };" with lk { l(k-1) a; l(k-1) b; } to IDL, a key of
   2^DEPTH fields, each of which needs DEPTH + 3 instructions */
/* IDL for nested structs lk { l(k-1) a; l(k-1) b; } for 0 < k <= depth, with
   l0 { long v; }, and a topic type with the given members or else a key of
   type l(depth) */
static char *make_many_keys_idl (uint32_t depth, const char *top_members)
{
  const size_t size = 64 + 64 * (size_t) depth + (top_members ? strlen (top_members) : 0);
  char *idl = malloc (size);
  CU_ASSERT_NEQ_FATAL (idl, NULL);
  size_t len = (size_t) snprintf (idl, size, "@nested @final struct l0 { long v; }; ");
  for (uint32_t k = 1; k <= depth; k++)
    len += (size_t) snprintf (idl + len, size - len, "@nested @final struct l%"PRIu32" { l%"PRIu32" a; l%"PRIu32" b; }; ", k, k - 1, k - 1);
  if (top_members)
    len += (size_t) snprintf (idl + len, size - len, "@topic @final struct top { %s };", top_members);
  else
    len += (size_t) snprintf (idl + len, size - len, "@topic @final struct top { @key l%"PRIu32" k; };", depth);
  CU_ASSERT_LT_FATAL (len, size);
  return idl;
}

/* The instructions for the key may number up to 65535, as in the type
   builder, more than for a type: 4096 key fields of 15 instructions each are
   fine, 8192 of 16 are not. Too many key fields for the descriptor is an
   error that releases the keys once, also when the limit is reached at the
   first instruction of a key field. */
CU_Test(idlc_descriptor, too_many_keys)
{
#define MANY_KEYS_LAST "@key l12 k12; @key l8 k8; @key l6 k6a; @key l6 k6b; @key l4 k4; @key l1 k1; @key l0 k0; @key long f0; @key long f1;"
  static const struct {
    uint32_t depth;
    const char *top_members;
    idl_retcode_t ret;
    uint32_t n_keys, n_key_offsets;
  } tests[] = {
    { 12, NULL, IDL_RETCODE_OK, 1u << 12, 15u << 12 },
    { 13, NULL, IDL_RETCODE_OUT_OF_RANGE, 0, 0 },
    /* 65535 instructions exactly */
    { 12, MANY_KEYS_LAST, IDL_RETCODE_OK, 4501, 65535 },
    /* then with no room for the first instruction of another key field */
    { 12, MANY_KEYS_LAST " @key long f2;", IDL_RETCODE_OUT_OF_RANGE, 0, 0 }
  };
#undef MANY_KEYS_LAST
  uint32_t flags = IDL_FLAG_EXTENDED_DATA_TYPES |
                   IDL_FLAG_ANONYMOUS_TYPES |
                   IDL_FLAG_ANNOTATIONS;
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++) {
    printf ("running test %zu: depth %"PRIu32"\n", i, tests[i].depth);
    char *idl = make_many_keys_idl (tests[i].depth, tests[i].top_members);
    idl_pstate_t *pstate = NULL;
    struct descriptor descriptor;
    idl_retcode_t ret = idl_create_pstate (flags, NULL, &pstate);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
    memset (&descriptor, 0, sizeof (descriptor));
    ret = generate_test_descriptor (pstate, idl, &descriptor);
    CU_ASSERT_EQ (ret, tests[i].ret);
    if (ret == IDL_RETCODE_OK)
    {
      CU_ASSERT_EQ (descriptor.n_keys, tests[i].n_keys);
      CU_ASSERT_EQ (descriptor.key_offsets.count, tests[i].n_key_offsets);
      descriptor_fini (&descriptor);
    }
    idl_delete_pstate (pstate);
    free (idl);
  }
}

CU_Test(idlc_descriptor, enum_bit_bound_one)
{
  idl_pstate_t *pstate = NULL;
  struct descriptor descriptor;
  uint32_t flags = IDL_FLAG_EXTENDED_DATA_TYPES |
                   IDL_FLAG_ANONYMOUS_TYPES |
                   IDL_FLAG_ANNOTATIONS;

  idl_retcode_t ret = idl_create_pstate (flags, NULL, &pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  memset (&descriptor, 0, sizeof (descriptor));
  ret = generate_test_descriptor (pstate, "@bit_bound(1) enum e { @value(-1) E_NEG1, E_0 }; @topic struct test { e f; };", &descriptor);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);

  bool saw_evs = false;
  for (uint32_t n = 0; n + 4 < descriptor.member_ids.count; n++)
  {
    const struct instruction *inst = &descriptor.member_ids.table[n];
    if (inst->type != OPCODE || DDS_OP (inst->data.opcode.code) != DDS_OP_EVS)
      continue;
    CU_ASSERT_EQ_FATAL (descriptor.member_ids.table[n + 1].type, SINGLE);
    CU_ASSERT_EQ_FATAL (descriptor.member_ids.table[n + 2].type, SINGLE);
    CU_ASSERT_EQ_FATAL (descriptor.member_ids.table[n + 3].type, SINGLE);
    CU_ASSERT_EQ_FATAL (descriptor.member_ids.table[n + 4].type, SINGLE);
    CU_ASSERT_EQ_FATAL (descriptor.member_ids.table[n + 1].data.single, UINT32_MAX);
    CU_ASSERT_EQ_FATAL (descriptor.member_ids.table[n + 2].data.single, 2);
    CU_ASSERT_EQ_FATAL (descriptor.member_ids.table[n + 3].data.single, 0);
    CU_ASSERT_EQ_FATAL (descriptor.member_ids.table[n + 4].data.single, 0xff);
    saw_evs = true;
    break;
  }
  CU_ASSERT_FATAL (saw_evs);
  descriptor_fini (&descriptor);
  idl_delete_pstate (pstate);

  pstate = NULL;
  ret = idl_create_pstate (flags, NULL, &pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  memset (&descriptor, 0, sizeof (descriptor));
  ret = generate_test_descriptor (pstate, "@bit_bound(1) enum e { E_0, E_1 }; @topic struct test { e f; };", &descriptor);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OUT_OF_RANGE);
  idl_delete_pstate (pstate);
}

/* An expected entry in the instructions of a type: an opcode, a member
   offset (by name, NULL for offset 0), the size of an element (by C type),
   a pair of 16-bit values or a single value, and the final RTS of the type */
enum expected_kind { EXP_OP, EXP_OFF, EXP_SIZE, EXP_COUPLE, EXP_SINGLE, EXP_END };
struct expected_insn {
  enum expected_kind kind;
  uint32_t value;
  const char *str;
};
#define E_OP(v) { EXP_OP, (v), NULL }
#define E_OFF(m) { EXP_OFF, 0, (m) }
#define E_SIZE(t) { EXP_SIZE, 0, (t) }
#define E_COUPLE(h, l) { EXP_COUPLE, ((uint32_t) (h) << 16) | (uint32_t) (l), NULL }
#define E_SINGLE(v) { EXP_SINGLE, (v), NULL }
#define E_END { EXP_END, DDS_OP_RTS, NULL }

static void check_instruction (const struct instruction *inst, const struct expected_insn *exp)
{
  switch (exp->kind)
  {
    case EXP_OP: case EXP_END:
      CU_ASSERT_EQ_FATAL (inst->type, OPCODE);
      CU_ASSERT_EQ (inst->data.opcode.code, exp->value);
      break;
    case EXP_OFF:
      CU_ASSERT_EQ_FATAL (inst->type, OFFSET);
      if (exp->str == NULL)
        CU_ASSERT_EQ (inst->data.offset.member, NULL);
      else
      {
        CU_ASSERT_NEQ_FATAL (inst->data.offset.member, NULL);
        CU_ASSERT_STREQ (inst->data.offset.member, exp->str);
      }
      break;
    case EXP_SIZE:
      CU_ASSERT_EQ_FATAL (inst->type, MEMBER_SIZE);
      CU_ASSERT_STREQ (inst->data.size.type, exp->str);
      break;
    case EXP_COUPLE:
      CU_ASSERT_EQ_FATAL (inst->type, COUPLE);
      CU_ASSERT_EQ (((uint32_t) inst->data.couple.high << 16) | inst->data.couple.low, exp->value);
      break;
    case EXP_SINGLE:
      CU_ASSERT_EQ_FATAL (inst->type, SINGLE);
      CU_ASSERT_EQ (inst->data.single, exp->value);
      break;
  }
}

static void check_instructions (const struct instructions *ops, const struct expected_insn *exp)
{
  uint32_t n = 0;
  do {
    CU_ASSERT_LT_FATAL (n, ops->count);
    check_instruction (&ops->table[n], &exp[n]);
  } while (exp[n++].kind != EXP_END);
  CU_ASSERT_EQ (n, ops->count);
}

#define ADR_ARR (DDS_OP_ADR | DDS_OP_TYPE_ARR)
#define AOA (ADR_ARR | DDS_OP_SUBTYPE_ARR)
#define ARR_I32 (ADR_ARR | DDS_OP_SUBTYPE_4BY | DDS_OP_FLAG_SGN)
#define KEY DDS_OP_FLAG_KEY

/* An array of a typedef'd array is an array of arrays: one ARR for each
   array type, with an element program for each level, and the C type of
   its direct element as the size of the elements of a level. A
   multi-dimensional array is one array. With -f legacy-flat-typedef-arrays,
   an array of typedef'd arrays is one array of the innermost elements
   instead, as in Cyclone DDS 11.1 and earlier, also for a key. */
CU_Test(idlc_descriptor, arrays_of_typedef_arrays)
{
#define T "typedef long i2[2]; typedef i2 i2b; typedef i2 i2x3[3]; typedef string<4> s2[2]; " \
          "typedef sequence<long> q2[2]; "
  static const struct {
    const char *idl;
    const char *type; // of which the ops are checked
    struct expected_insn ops[32];
    uint32_t key_insn;
    struct expected_insn legacy_ops[32];
    uint32_t legacy_key_insn;
  } tests[] = {
    { T "@topic @final struct t { i2 x[3]; };", "t", {
        E_OP (AOA), E_OFF ("x"), E_SINGLE (3), E_COUPLE (9, 5), E_SIZE ("i2"),
        E_OP (ARR_I32), E_OFF (NULL), E_SINGLE (2),
        E_OP (DDS_OP_RTS), E_END }, 0, {
        E_OP (ARR_I32), E_OFF ("x"), E_SINGLE (6), E_END }, 0 },
    { T "@topic @final struct t { s2 x[3]; };", "t", {
        E_OP (AOA), E_OFF ("x"), E_SINGLE (3), E_COUPLE (11, 5), E_SIZE ("s2"),
        E_OP (ADR_ARR | DDS_OP_SUBTYPE_BST), E_OFF (NULL), E_SINGLE (2), E_SINGLE (0), E_SINGLE (5),
        E_OP (DDS_OP_RTS), E_END }, 0, {
        E_OP (ADR_ARR | DDS_OP_SUBTYPE_BST), E_OFF ("x"), E_SINGLE (6), E_SINGLE (0), E_SINGLE (5), E_END }, 0 },
    // an alias of a typedef'd array names the elements
    { T "@topic @final struct t { i2b x[3]; };", "t", {
        E_OP (AOA), E_OFF ("x"), E_SINGLE (3), E_COUPLE (9, 5), E_SIZE ("i2b"),
        E_OP (ARR_I32), E_OFF (NULL), E_SINGLE (2),
        E_OP (DDS_OP_RTS), E_END }, 0, {
        E_OP (ARR_I32), E_OFF ("x"), E_SINGLE (6), E_END }, 0 },
    // three levels
    { T "@topic @final struct t { i2x3 x[4]; };", "t", {
        E_OP (AOA), E_OFF ("x"), E_SINGLE (4), E_COUPLE (15, 5), E_SIZE ("i2x3"),
        E_OP (AOA), E_OFF (NULL), E_SINGLE (3), E_COUPLE (9, 5), E_SIZE ("i2"),
        E_OP (ARR_I32), E_OFF (NULL), E_SINGLE (2),
        E_OP (DDS_OP_RTS), E_OP (DDS_OP_RTS), E_END }, 0, {
        E_OP (ARR_I32), E_OFF ("x"), E_SINGLE (24), E_END }, 0 },
    // a multi-dimensional array of a typedef'd array
    { T "@topic @final struct t { i2 x[2][2]; };", "t", {
        E_OP (AOA), E_OFF ("x"), E_SINGLE (4), E_COUPLE (9, 5), E_SIZE ("i2"),
        E_OP (ARR_I32), E_OFF (NULL), E_SINGLE (2),
        E_OP (DDS_OP_RTS), E_END }, 0, {
        E_OP (ARR_I32), E_OFF ("x"), E_SINGLE (8), E_END }, 0 },
    // a member that is a typedef'd array of typedef'd arrays
    { T "@topic @final struct t { i2x3 m; };", "t", {
        E_OP (AOA), E_OFF ("m"), E_SINGLE (3), E_COUPLE (9, 5), E_SIZE ("i2"),
        E_OP (ARR_I32), E_OFF (NULL), E_SINGLE (2),
        E_OP (DDS_OP_RTS), E_END }, 0, {
        E_OP (ARR_I32), E_OFF ("m"), E_SINGLE (6), E_END }, 0 },
    // a sequence of a typedef'd array nests at the sequence in both modes
    { T "@topic @final struct t { sequence<i2x3> q; };", "t", {
        E_OP (DDS_OP_ADR | DDS_OP_TYPE_SEQ | DDS_OP_SUBTYPE_ARR), E_OFF ("q"), E_SIZE ("i2x3"), E_COUPLE (14, 4),
        E_OP (AOA), E_OFF (NULL), E_SINGLE (3), E_COUPLE (9, 5), E_SIZE ("i2"),
        E_OP (ARR_I32), E_OFF (NULL), E_SINGLE (2),
        E_OP (DDS_OP_RTS), E_OP (DDS_OP_RTS), E_END }, 0, {
        E_OP (DDS_OP_ADR | DDS_OP_TYPE_SEQ | DDS_OP_SUBTYPE_ARR), E_OFF ("q"), E_SIZE ("i2x3"), E_COUPLE (8, 4),
        E_OP (ARR_I32), E_OFF (NULL), E_SINGLE (6),
        E_OP (DDS_OP_RTS), E_END }, 0 },
    { T "@topic @final struct t { q2 x[3]; };", "t", {
        E_OP (AOA), E_OFF ("x"), E_SINGLE (3), E_COUPLE (14, 5), E_SIZE ("q2"),
        E_OP (ADR_ARR | DDS_OP_SUBTYPE_SEQ), E_OFF (NULL), E_SINGLE (2), E_COUPLE (8, 5), E_SIZE ("struct q2"),
        E_OP (DDS_OP_ADR | DDS_OP_TYPE_SEQ | DDS_OP_SUBTYPE_4BY | DDS_OP_FLAG_SGN), E_OFF (NULL),
        E_OP (DDS_OP_RTS), E_OP (DDS_OP_RTS), E_END }, 0, {
        E_OP (ADR_ARR | DDS_OP_SUBTYPE_SEQ), E_OFF ("x"), E_SINGLE (6), E_COUPLE (8, 5), E_SIZE ("struct q2"),
        E_OP (DDS_OP_ADR | DDS_OP_TYPE_SEQ | DDS_OP_SUBTYPE_4BY | DDS_OP_FLAG_SGN), E_OFF (NULL),
        E_OP (DDS_OP_RTS), E_END }, 0 },
    // the inner arrays of a key are part of it; the key points at the outer array
    { T "@topic @final struct t { long v; @key i2 k[2]; };", "t", {
        E_OP (DDS_OP_ADR | DDS_OP_TYPE_4BY | DDS_OP_FLAG_SGN), E_OFF ("v"),
        E_OP (AOA | KEY), E_OFF ("k"), E_SINGLE (2), E_COUPLE (9, 5), E_SIZE ("i2"),
        E_OP (ARR_I32 | KEY), E_OFF (NULL), E_SINGLE (2),
        E_OP (DDS_OP_RTS), E_END }, 2, {
        E_OP (DDS_OP_ADR | DDS_OP_TYPE_4BY | DDS_OP_FLAG_SGN), E_OFF ("v"),
        E_OP (ARR_I32 | KEY), E_OFF ("k"), E_SINGLE (4), E_END }, 2 },
    { T "@topic @final struct t { @key i2x3 k; };", "t", {
        E_OP (AOA | KEY), E_OFF ("k"), E_SINGLE (3), E_COUPLE (9, 5), E_SIZE ("i2"),
        E_OP (ARR_I32 | KEY), E_OFF (NULL), E_SINGLE (2),
        E_OP (DDS_OP_RTS), E_END }, 0, {
        E_OP (ARR_I32 | KEY), E_OFF ("k"), E_SINGLE (6), E_END }, 0 },
    // the arrays of a key member of a struct that is not part of the topic key
    { T "@nested @final struct n { @key q2 z[2]; long a; }; @topic @final struct t { @key long k; n x; };", "n", {
        E_OP (AOA | KEY), E_OFF ("z"), E_SINGLE (2), E_COUPLE (14, 5), E_SIZE ("q2"),
        E_OP (ADR_ARR | DDS_OP_SUBTYPE_SEQ | KEY), E_OFF (NULL), E_SINGLE (2), E_COUPLE (8, 5), E_SIZE ("struct q2"),
        E_OP (DDS_OP_ADR | DDS_OP_TYPE_SEQ | DDS_OP_SUBTYPE_4BY | DDS_OP_FLAG_SGN | KEY), E_OFF (NULL),
        E_OP (DDS_OP_RTS), E_OP (DDS_OP_RTS),
        E_OP (DDS_OP_ADR | DDS_OP_TYPE_4BY | DDS_OP_FLAG_SGN), E_OFF ("a"), E_END }, 0, {
        E_OP (ADR_ARR | DDS_OP_SUBTYPE_SEQ | KEY), E_OFF ("z"), E_SINGLE (4), E_COUPLE (8, 5), E_SIZE ("struct q2"),
        E_OP (DDS_OP_ADR | DDS_OP_TYPE_SEQ | DDS_OP_SUBTYPE_4BY | DDS_OP_FLAG_SGN | KEY), E_OFF (NULL),
        E_OP (DDS_OP_RTS),
        E_OP (DDS_OP_ADR | DDS_OP_TYPE_4BY | DDS_OP_FLAG_SGN), E_OFF ("a"), E_END }, 0 },
    // an array that is not an array of arrays
    { T "@topic @final struct t { long x[3][2]; };", "t", {
        E_OP (ARR_I32), E_OFF ("x"), E_SINGLE (6), E_END }, 0, {
        E_OP (ARR_I32), E_OFF ("x"), E_SINGLE (6), E_END }, 0 }
  };
#undef T
  uint32_t flags = IDL_FLAG_EXTENDED_DATA_TYPES |
                   IDL_FLAG_ANONYMOUS_TYPES |
                   IDL_FLAG_ANNOTATIONS;
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++) {
    for (int legacy = 0; legacy <= 1; legacy++) {
      const struct descriptor_opts opts = { .legacy_flat_typedef_arrays = legacy };
      idl_pstate_t *pstate = NULL;
      struct descriptor descriptor;
      printf ("running test for idl%s: %s\n", legacy ? " (legacy)" : "", tests[i].idl);
      CU_ASSERT_EQ_FATAL (idl_create_pstate (flags, NULL, &pstate), IDL_RETCODE_OK);
      memset (&descriptor, 0, sizeof (descriptor));
      CU_ASSERT_EQ_FATAL (generate_test_descriptor_opts (pstate, tests[i].idl, &descriptor, &opts), IDL_RETCODE_OK);
      const struct constructed_type *ctype;
      for (ctype = descriptor.constructed_types; ctype && strcmp (idl_identifier (ctype->node), tests[i].type) != 0; ctype = ctype->next)
        ;
      CU_ASSERT_NEQ_FATAL (ctype, NULL);
      check_instructions (&ctype->instructions, legacy ? tests[i].legacy_ops : tests[i].ops);
      if (descriptor.n_keys > 0)
      {
        CU_ASSERT_EQ_FATAL (descriptor.n_keys, 1);
        const struct instruction *kof = &descriptor.key_offsets.table[descriptor.keys[0].inst_offs];
        CU_ASSERT_EQ_FATAL (kof->type, KEY_OFFSET);
        CU_ASSERT_EQ_FATAL (kof->data.key_offset.len, 1);
        CU_ASSERT_EQ_FATAL (kof[1].type, KEY_OFFSET_VAL);
        CU_ASSERT_EQ (kof[1].data.key_offset_val.offs, legacy ? tests[i].legacy_key_insn : tests[i].key_insn);
      }
      descriptor_fini (&descriptor);
      idl_delete_pstate (pstate);
    }
  }
}

static void check_same_instructions (const struct instructions *a, const struct instructions *b)
{
  CU_ASSERT_EQ_FATAL (a->count, b->count);
  for (uint32_t n = 0; n < a->count; n++)
  {
    const struct instruction *x = &a->table[n], *y = &b->table[n];
    CU_ASSERT_EQ_FATAL (x->type, y->type);
    switch (x->type)
    {
      case OPCODE:
        CU_ASSERT_EQ (x->data.opcode.code, y->data.opcode.code);
        break;
      case OFFSET:
        CU_ASSERT_EQ_FATAL (x->data.offset.member == NULL, y->data.offset.member == NULL);
        if (x->data.offset.member)
          CU_ASSERT_STREQ (x->data.offset.member, y->data.offset.member);
        break;
      case MEMBER_SIZE:
        CU_ASSERT_STREQ (x->data.size.type, y->data.size.type);
        break;
      case COUPLE:
        CU_ASSERT_EQ (x->data.couple.high, y->data.couple.high);
        CU_ASSERT_EQ (x->data.couple.low, y->data.couple.low);
        break;
      case SINGLE:
        CU_ASSERT_EQ (x->data.single, y->data.single);
        break;
      case KEY_OFFSET:
        CU_ASSERT_EQ (x->data.key_offset.len, y->data.key_offset.len);
        break;
      case KEY_OFFSET_VAL:
        CU_ASSERT_EQ (x->data.key_offset_val.offs, y->data.key_offset_val.offs);
        break;
      default:
        CU_FAIL ("unexpected instruction type");
        break;
    }
  }
}

/* With -f legacy-flat-typedef-arrays, an array of typedef'd arrays has the
   instructions of the multi-dimensional array with the same layout, as in
   Cyclone DDS 11.1 and earlier, also with a mode for the elements of an
   inner level */
CU_Test(idlc_descriptor, legacy_flat_typedef_arrays_multidim)
{
#define T "typedef long i2[2]; typedef i2 i2x3[3]; typedef string<4> s2[2]; " \
          "typedef string<4> s2d @try_construct(USE_DEFAULT) [2]; "
  static const struct {
    const char *aoa, *md;
  } tests[] = {
    { T "@topic @final struct t { i2 x[3]; };", T "@topic @final struct t { long x[3][2]; };" },
    { T "@topic @final struct t { i2x3 x[4]; };", T "@topic @final struct t { long x[4][3][2]; };" },
    { T "@topic @final struct t { i2 x[2][2]; };", T "@topic @final struct t { long x[2][2][2]; };" },
    { T "@topic @final struct t { s2 x[3]; };", T "@topic @final struct t { string<4> x[3][2]; };" },
    { T "@topic @final struct t { s2d x[3]; };", T "@topic @final struct t { string<4> x @try_construct(USE_DEFAULT) [3][2]; };" },
    { T "@topic @final struct t { @key i2 k[3]; };", T "@topic @final struct t { @key long k[3][2]; };" }
  };
#undef T
  const struct descriptor_opts opts = { .legacy_flat_typedef_arrays = true };
  const uint32_t flags = IDL_FLAG_EXTENDED_DATA_TYPES | IDL_FLAG_ANONYMOUS_TYPES | IDL_FLAG_ANNOTATIONS;
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    idl_pstate_t *pstate_aoa = NULL, *pstate_md = NULL;
    struct descriptor aoa, md;
    printf ("running test for idl: %s\n", tests[i].aoa);
    CU_ASSERT_EQ_FATAL (idl_create_pstate (flags, NULL, &pstate_aoa), IDL_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (idl_create_pstate (flags, NULL, &pstate_md), IDL_RETCODE_OK);
    memset (&aoa, 0, sizeof (aoa));
    memset (&md, 0, sizeof (md));
    CU_ASSERT_EQ_FATAL (generate_test_descriptor_opts (pstate_aoa, tests[i].aoa, &aoa, &opts), IDL_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (generate_test_descriptor_opts (pstate_md, tests[i].md, &md, &opts), IDL_RETCODE_OK);
    check_same_instructions (&aoa.constructed_types->instructions, &md.constructed_types->instructions);
    CU_ASSERT_EQ (aoa.flags, md.flags);
    CU_ASSERT_EQ_FATAL (aoa.n_keys, md.n_keys);
    check_same_instructions (&aoa.key_offsets, &md.key_offsets);
    descriptor_fini (&aoa);
    descriptor_fini (&md);
    idl_delete_pstate (pstate_aoa);
    idl_delete_pstate (pstate_md);
  }
}

/* A union case that is an array of typedef'd arrays has its ops in the
   union, and the size of its elements is that of the typedef'd array, also
   for an external case. With -f legacy-flat-typedef-arrays it is one array,
   and the external case still has the size of the typedef'd array. */
static void check_union_case_array_of_typedef_arrays (bool legacy)
{
  const struct descriptor_opts opts = { .legacy_flat_typedef_arrays = legacy };
  idl_pstate_t *pstate = NULL;
  struct descriptor descriptor;
  const char *idl =
    "typedef long i2[2]; "
    "@topic @final union u switch (long) { case 1: i2 a[3]; case 2: @external i2 b[3]; };";
  CU_ASSERT_EQ_FATAL (idl_create_pstate (IDL_FLAG_ANNOTATIONS, NULL, &pstate), IDL_RETCODE_OK);
  memset (&descriptor, 0, sizeof (descriptor));
  CU_ASSERT_EQ_FATAL (generate_test_descriptor_opts (pstate, idl, &descriptor, &opts), IDL_RETCODE_OK);
  const struct instructions *ops = &descriptor.constructed_types->instructions;
  uint32_t jeq = ops->table[3].data.couple.low;
  for (uint32_t c = 0; c < 2; c++, jeq += 4)
  {
    CU_ASSERT_EQ_FATAL (ops->table[jeq].type, OPCODE);
    const uint32_t code = ops->table[jeq].data.opcode.code;
    CU_ASSERT_EQ_FATAL (DDS_OP (code), DDS_OP_JEQ4);
    CU_ASSERT_EQ_FATAL (DDS_OP_TYPE (code), DDS_OP_VAL_ARR);
    if (c == 0)
    {
      CU_ASSERT_EQ (ops->table[jeq + 3].type, SINGLE);
    }
    else
    {
      /* the size of the elements of the array, as in its ops */
      CU_ASSERT_EQ_FATAL (ops->table[jeq + 3].type, MEMBER_SIZE);
      CU_ASSERT_STREQ (ops->table[jeq + 3].data.size.type, legacy ? "int32_t" : "i2");
    }
    const uint32_t target = jeq + (uint16_t) DDS_OP_JUMP (code);
    const struct expected_insn exp[] = {
      E_OP (AOA), E_OFF (NULL), E_SINGLE (3), E_COUPLE (9, 5), E_SIZE ("i2"),
      E_OP (ARR_I32), E_OFF (NULL), E_SINGLE (2), E_OP (DDS_OP_RTS)
    };
    const struct expected_insn exp_legacy[] = {
      E_OP (ARR_I32), E_OFF (NULL), E_SINGLE (6), E_OP (DDS_OP_RTS)
    };
    if (legacy)
    {
      for (uint32_t n = 0; n < sizeof (exp_legacy) / sizeof (exp_legacy[0]); n++)
        check_instruction (&ops->table[target + n], &exp_legacy[n]);
    }
    else
    {
      for (uint32_t n = 0; n < sizeof (exp) / sizeof (exp[0]); n++)
        check_instruction (&ops->table[target + n], &exp[n]);
    }
  }
  descriptor_fini (&descriptor);
  idl_delete_pstate (pstate);
}

CU_Test(idlc_descriptor, union_case_array_of_typedef_arrays)
{
  check_union_case_array_of_typedef_arrays (false);
  check_union_case_array_of_typedef_arrays (true);
}

#undef KEY
#undef ARR_I32
#undef AOA
#undef ADR_ARR
#undef E_END
#undef E_SINGLE
#undef E_COUPLE
#undef E_SIZE
#undef E_OFF
#undef E_OP

#define TEST_MAX_KEYS 10
CU_Test(idlc_descriptor, keys_inheritance)
{
  static const struct {
    const char *idl;
    uint32_t n_keys;
    const char *key_name[TEST_MAX_KEYS];
  } tests[] = {
    /* no keys */
    { "@nested struct test_base { long a; }; @topic struct test : test_base { long c; };",
      0, { "" } },
    /* single inheritance, one key field */
    { "@nested struct test_base { @key long a; short b; }; @topic struct test : test_base { };",
      1, { "parent.a" } },
    /* two levels of inheritance */
    { "@nested struct test_base2 { @key long a2; }; @nested struct test_base1 : test_base2 { long a1; }; @topic struct test : test_base1 { long a; };",
      1, { "parent.parent.a2" } },
    /* base type has (all members of) struct type test_base2 as key */
    { "@nested struct test_base2 { long a2; long b2; }; @nested struct test_base1 { @key long a1; @key test_base2 b1; }; @topic struct test : test_base1 { long c; };",
      3, { "parent.a1", "parent.b1.a2", "parent.b1.b2" } },
    /* single inheritance, key fields reversed by @id */
    { "@nested struct test_base { @key @id(1) long a; @key @id(0) short b; }; @topic struct test : test_base { @id(2) long c; };",
      2, { "parent.b", "parent.a" } },
    /* single inheritance appendable struct, one key field */
    { "@nested @appendable struct test_base { @key long a; short b; }; @topic @appendable struct test : test_base { long c; };",
      1, { "parent.a" } },
    /* single inheritance mutable struct, one key field */
    { "@nested @mutable struct test_base { @key long a; short b; }; @topic @mutable struct test : test_base { long c; };",
      1, { "a" } },
    /* two levels of inheritance, mutable struct */
    { "@nested @mutable struct test_base2 { @key long a2; @key long b2; }; @nested @mutable struct test_base1 : test_base2 { long a1; }; @topic @mutable struct test : test_base1 { long a; };",
      2, { "a2", "b2" } },
    /* base type has (all members of) struct type test_base2 as key, mutable struct */
    { "@nested @appendable struct test_base2 { long a2; long b2; }; @nested @mutable struct test_base1 { @key long a1; @key test_base2 b1; }; @topic @mutable struct test : test_base1 { long c; };",
      3, { "a1", "b1.a2", "b1.b2" } },
    /* single inheritance, mutable types, key fields reversed by @id */
    { "@nested @mutable struct test_base { @key @id(1) long a; @key @id(0) short b; }; @topic @mutable struct test : test_base { @id(2) long c; };",
      2, { "b", "a" } },
  };

  idl_retcode_t ret;
  uint32_t flags = IDL_FLAG_EXTENDED_DATA_TYPES |
                   IDL_FLAG_ANONYMOUS_TYPES |
                   IDL_FLAG_ANNOTATIONS;
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++) {
    static idl_pstate_t *pstate = NULL;
    struct descriptor descriptor;

    printf ("running test for idl: %s\n", tests[i].idl);

    ret = idl_create_pstate (flags, NULL, &pstate);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);

    memset (&descriptor, 0, sizeof (descriptor)); /* static analyzer */
    ret = generate_test_descriptor (pstate, tests[i].idl, &descriptor);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (descriptor.n_keys, tests[i].n_keys);

    for (uint32_t k = 0; k < descriptor.n_keys; k++) {
      CU_ASSERT_NEQ_FATAL (descriptor.keys[k].name, NULL);
      CU_ASSERT_STREQ_FATAL (descriptor.keys[k].name, tests[i].key_name[k]);
    }

    descriptor_fini (&descriptor);
    idl_delete_pstate (pstate);
  }
}
#undef TEST_MAX_KEYS

/* Key names without the "parent." of members of a base of a final or
   appendable struct */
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

/* The IDL in src with every $ replaced by the extensibility */
static void expand_extensibility (char *dst, size_t size, const char *src, const char *extensibility)
{
  size_t i = 0;
  for (; *src; src++) {
    const char *part = (*src == '$') ? extensibility : (const char[]) { *src, 0 };
    const size_t len = strlen (part);
    CU_ASSERT_FATAL (i + len < size);
    memcpy (dst + i, part, len);
    i += len;
  }
  dst[i] = 0;
}

/* A derived struct with a key member of its own has the key of the struct
   with the members of its bases inlined. Its bases may be keyless and also
   be a key elsewhere in the topic type, in which case their members are keys
   only there. Such key members need -f derived-keys. */
static void check_derived_keys (const char *derived, const char *flat, bool keylist)
{
  static const char *extensibility[] = { "final", "appendable", "mutable" };
  const uint32_t flags = IDL_FLAG_EXTENDED_DATA_TYPES | IDL_FLAG_ANONYMOUS_TYPES | IDL_FLAG_ANNOTATIONS;
  for (size_t e = 0; e < sizeof (extensibility) / sizeof (extensibility[0]); e++) {
    char idl[2][1024];
    expand_extensibility (idl[0], sizeof (idl[0]), derived, extensibility[e]);
    expand_extensibility (idl[1], sizeof (idl[1]), flat, extensibility[e]);
    struct descriptor descriptor[2];
    idl_pstate_t *pstate[2];

    /* refused without -f derived-keys */
    printf ("running test for idl without -f derived-keys: %s\n", idl[0]);
    CU_ASSERT_EQ_FATAL (idl_create_pstate (flags | (keylist ? IDL_FLAG_KEYLIST : 0), NULL, &pstate[0]), IDL_RETCODE_OK);
    CU_ASSERT_EQ (idl_parse_string (pstate[0], idl[0]), IDL_RETCODE_SEMANTIC_ERROR);
    idl_delete_pstate (pstate[0]);

    for (int k = 0; k < 2; k++) {
      printf ("running test for idl: %s\n", idl[k]);
      CU_ASSERT_EQ_FATAL (idl_create_pstate (flags | (k == 0 && keylist ? IDL_FLAG_KEYLIST : 0), NULL, &pstate[k]), IDL_RETCODE_OK);
      pstate[k]->config.flags |= IDL_FLAG_DERIVED_KEYS;
      memset (&descriptor[k], 0, sizeof (descriptor[k])); /* static analyzer */
      CU_ASSERT_EQ_FATAL (generate_test_descriptor (pstate[k], idl[k], &descriptor[k]), IDL_RETCODE_OK);
    }
    CU_ASSERT_EQ_FATAL (descriptor[0].n_keys, descriptor[1].n_keys);
    for (uint32_t k = 0; k < descriptor[1].n_keys; k++) {
      char name[2][64];
      strip_parent (name[0], sizeof (name[0]), descriptor[0].keys[k].name);
      strip_parent (name[1], sizeof (name[1]), descriptor[1].keys[k].name);
      CU_ASSERT_STREQ (name[0], name[1]);
      CU_ASSERT_EQ (descriptor[0].keys[k].key_idx, descriptor[1].keys[k].key_idx);
    }
    for (int k = 0; k < 2; k++) {
      descriptor_fini (&descriptor[k]);
      idl_delete_pstate (pstate[k]);
    }
  }
}

#define TB "@$ @nested struct TB { long a; octet b; }; "
#define FLAT_TB "@$ @nested struct TB { long a; octet b; }; "
#define FLAT_TD "@$ @nested struct TD { long a; octet b; @key octet k; long d; }; "

/* Through #pragma keylist */
CU_Test(idlc_descriptor, keys_derived_keylist)
{
#define TD "@$ @nested struct TD : TB { octet k; long d; }; "
  static const struct {
    const char *derived, *flat;
  } tests[] = {
    { TB "@$ struct TD : TB { octet k; long d; };\n#pragma keylist TD k\n",
      "@$ struct TD { long a; octet b; @key octet k; long d; };" },
    { TB TD "@$ struct TO { octet p; TD o; long long q; };\n#pragma keylist TO o.k\n",
      FLAT_TD "@$ struct TO { octet p; @key TD o; long long q; };" },
    { TB TD "@$ struct TO { octet p; @key TB x; TD o; };\n#pragma keylist TO o.k\n",
      FLAT_TB FLAT_TD "@$ struct TO { octet p; @key TB x; @key TD o; };" },
    { TB TD "@$ struct TO { octet p; TD o; @key TB x; };\n#pragma keylist TO o.k\n",
      FLAT_TB FLAT_TD "@$ struct TO { octet p; @key TD o; @key TB x; };" },
    { TB "@$ @nested struct TE : TB { short e; }; " TD "@$ struct TO { octet p; @key TE y; TD o; };\n#pragma keylist TO o.k\n",
      "@$ @nested struct TE { long a; octet b; short e; }; " FLAT_TD "@$ struct TO { octet p; @key TE y; @key TD o; };" },
    { "@$ @nested struct TB { @key @id(10) long a; @id(11) octet b; }; @$ @nested struct TD : TB { @id(5) octet k; @id(6) long d; }; "
      "@$ struct TO { octet p; TD o; long long q; };\n#pragma keylist TO o.k\n",
      "@$ @nested struct TD { @key @id(10) long a; @id(11) octet b; @key @id(5) octet k; @id(6) long d; }; @$ struct TO { octet p; @key TD o; long long q; };" },
    /* an optional member of a keyless base is not in the key */
    { "@$ @nested struct TB { @optional long a; octet b; }; " TD "@$ struct TO { octet p; TD o; long long q; };\n#pragma keylist TO o.k\n",
      "@$ @nested struct TD { @optional long a; octet b; @key octet k; long d; }; @$ struct TO { octet p; @key TD o; long long q; };" }
  };
#undef TD
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
    check_derived_keys (tests[i].derived, tests[i].flat, true);
}

/* Through @key, also in the positions #pragma keylist cannot express */
CU_Test(idlc_descriptor, keys_derived)
{
#define TD "@$ @nested struct TD : TB { @key octet k; long d; }; "
  static const struct {
    const char *derived, *flat;
  } tests[] = {
    { TB "@$ struct TD : TB { @key octet k; long d; };",
      "@$ struct TD { long a; octet b; @key octet k; long d; };" },
    { TB TD "@$ struct TO { octet p; @key TD o; long long q; };",
      FLAT_TD "@$ struct TO { octet p; @key TD o; long long q; };" },
    { TB TD "@$ struct TO { octet p; @key sequence<TD> o; long long q; };",
      FLAT_TD "@$ struct TO { octet p; @key sequence<TD> o; long long q; };" },
    { TB TD "@$ struct TO { octet p; @key TB x; @key TD o; };",
      FLAT_TB FLAT_TD "@$ struct TO { octet p; @key TB x; @key TD o; };" },
    { TB TD "@$ struct TO { octet p; @key TD o; @key TB x; };",
      FLAT_TB FLAT_TD "@$ struct TO { octet p; @key TD o; @key TB x; };" },
    { TB "@$ struct TD : TB { @key TB x; long d; };",
      FLAT_TB "@$ struct TD { long a; octet b; @key TB x; long d; };" },
    { TB "@$ @nested struct TE : TB { short e; }; " TD "@$ struct TO { octet p; @key TE y; @key TD o; };",
      "@$ @nested struct TE { long a; octet b; short e; }; " FLAT_TD "@$ struct TO { octet p; @key TE y; @key TD o; };" },
    { "@$ @nested struct TB { @key @id(10) long a; @id(11) octet b; }; @$ struct TD : TB { @key @id(5) octet k; @id(6) long d; };",
      "@$ struct TD { @key @id(10) long a; @id(11) octet b; @key @id(5) octet k; @id(6) long d; };" },
    { "@$ @nested struct TB { @key @id(10) long a; @id(11) octet b; }; @$ @nested struct TD : TB { @key @id(5) octet k; @id(6) long d; }; "
      "@$ struct TO { octet p; @key TD o; long long q; };",
      "@$ @nested struct TD { @key @id(10) long a; @id(11) octet b; @key @id(5) octet k; @id(6) long d; }; @$ struct TO { octet p; @key TD o; long long q; };" },
    /* three levels, with the key in the middle and at the top */
    { TB TD "@$ struct TC : TD { short c; };",
      "@$ struct TC { long a; octet b; @key octet k; long d; short c; };" },
    { TB "@$ @nested struct TD : TB { octet k; long d; }; @$ struct TC : TD { @key short c; };",
      "@$ struct TC { long a; octet b; octet k; long d; @key short c; };" },
    /* an optional member of a keyless base is not in the key */
    { "@$ @nested struct TB { @optional long a; octet b; }; " TD "@$ struct TO { octet p; @key TD o; long long q; };",
      "@$ @nested struct TD { @optional long a; octet b; @key octet k; long d; }; @$ struct TO { octet p; @key TD o; long long q; };" }
  };
#undef TD
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
    check_derived_keys (tests[i].derived, tests[i].flat, false);
}

#undef FLAT_TD
#undef FLAT_TB
#undef TB

/* A topic type allows only the data representations that every type it
   contains allows, and idlc warns when that is fewer than the type allows
   itself, as earlier versions used the type's own representations */
static uint32_t nested_data_representation_warnings;

static bool count_nested_data_representation_warning (idl_warning_t warning)
{
  if (warning == IDL_WARN_NESTED_DATA_REPRESENTATION)
    nested_data_representation_warnings++;
  return false;
}

CU_Test(idlc_descriptor, restrict_effective_mask)
{
#define XCDR1 IDL_DATAREPRESENTATION_FLAG_XCDR1
#define XML IDL_DATAREPRESENTATION_FLAG_XML
#define XCDR2 IDL_DATAREPRESENTATION_FLAG_XCDR2
  static const struct {
    const char *idl;
    bool restricted;
    uint32_t data_representations;
    uint32_t warnings;
  } tests[] = {
    { "@final struct Out { long x; };", false, 0, 0 },
    { "@final @data_representation(XCDR1) struct Out { long x; };", true, XCDR1, 0 },
    /* the restriction of a member type applies to the topic */
    { "@final @nested @data_representation(XCDR2) struct In { long x; }; @final struct Out { In i; };", true, XCDR2, 1 },
    /* no warning if only XML is lost, which does not change what a topic of
       the type does */
    { "@final @nested @data_representation(XCDR1|XCDR2) struct In { long x; }; @final @data_representation(XCDR2|XML) struct Out { In i; };", true, XCDR2, 0 },
    { "@final @nested @data_representation(XCDR1|XCDR2) struct In { long x; }; @final struct Out { In i; };", true, XCDR1 | XCDR2, 0 },
    { "@data_representation(XCDR2) module m { @final @nested struct In { long x; }; }; @final struct Out { sequence<m::In> s; };", true, XCDR2, 1 },
    { "@final @nested @data_representation(XCDR2) struct In { long x; }; @final union Out switch (long) { case 1: In i; };", true, XCDR2, 1 },
    { "@final @nested @data_representation(XCDR2) struct In { long x; }; @final @data_representation(XCDR2) struct Out { In i; };", true, XCDR2, 0 },
    /* also when no remaining representation is one that the C binding
       supports, or none is a known one: the topic then cannot be used */
    { "@final @data_representation(XML) struct Out { long x; };", true, XML, 0 },
    { "@appendable @data_representation(XML) struct Out { long x; };", true, XML, 0 },
    { "@final @nested @data_representation(XML) struct In { long x; }; @final struct Out { In i; };", true, XML, 1 },
    { "@final @data_representation(XCDR1|0xfffffff8) struct Out { long x; };", true, XCDR1 | 0xfffffff8, 0 }
  };
#undef XCDR1
#undef XML
#undef XCDR2

  uint32_t flags = IDL_FLAG_EXTENDED_DATA_TYPES |
                   IDL_FLAG_ANONYMOUS_TYPES |
                   IDL_FLAG_ANNOTATIONS;
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++) {
    idl_pstate_t *pstate = NULL;
    struct descriptor descriptor;

    printf ("running test for idl: %s\n", tests[i].idl);
    idl_retcode_t ret = idl_create_pstate (flags, NULL, &pstate);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
    pstate->track_warning = &count_nested_data_representation_warning;
    nested_data_representation_warnings = 0;
    memset (&descriptor, 0, sizeof (descriptor)); /* static analyzer */
    ret = generate_test_descriptor (pstate, tests[i].idl, &descriptor);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
    CU_ASSERT_EQ (nested_data_representation_warnings, tests[i].warnings);
    CU_ASSERT_EQ ((descriptor.flags & DDS_TOPIC_RESTRICT_DATA_REPRESENTATION) != 0, tests[i].restricted);
    if (tests[i].restricted)
      CU_ASSERT_EQ (descriptor.data_representations, tests[i].data_representations);
    descriptor_fini (&descriptor);
    idl_delete_pstate (pstate);
  }
}

/* Whether the C binding can encode a type in a data representation the IDL
   allows is decided by the serializer, on the instructions idlc generates.
   The ddsc test data_representation checks the same table on the compiled
   descriptors. */
static uint32_t unsupported_data_representation_warnings;

static bool count_data_representation_warnings (idl_warning_t warning)
{
  if (warning == IDL_WARN_NESTED_DATA_REPRESENTATION)
    nested_data_representation_warnings++;
  else if (warning == IDL_WARN_UNSUPPORTED_DATA_REPRESENTATION)
    unsupported_data_representation_warnings++;
  return false;
}

static char *read_file (const char *path)
{
  FILE *fp;
  char *buf = NULL;
  long size;
  DDSRT_WARNING_MSVC_OFF(4996)
  if ((fp = fopen (path, "rb")) == NULL)
    return NULL;
  DDSRT_WARNING_MSVC_ON(4996)
  if (fseek (fp, 0, SEEK_END) == 0 && (size = ftell (fp)) >= 0 && fseek (fp, 0, SEEK_SET) == 0)
  {
    if ((buf = malloc ((size_t) size + 1)) != NULL)
    {
      if (fread (buf, 1, (size_t) size, fp) == (size_t) size)
        buf[size] = '\0';
      else
      {
        free (buf);
        buf = NULL;
      }
    }
  }
  fclose (fp);
  return buf;
}

static const idl_node_t *find_type (const idl_node_t *list, const char *name)
{
  for (; list; list = idl_next (list))
  {
    if (idl_is_module (list))
    {
      const idl_node_t *n = find_type (((const idl_module_t *) list)->definitions, name);
      if (n)
        return n;
    }
    else if ((idl_is_struct (list) || idl_is_union (list)) && strcmp (idl_identifier (list), name) == 0)
      return list;
  }
  return NULL;
}

CU_Test(idlc_descriptor, unencodable_warning)
{
  static const struct {
    const char *name;
    uint32_t restricted;
    uint32_t supported;
    bool unencodable;
    bool narrowed;
  } tests[] = {
#define X(name_, restricted_, supported_, unencodable_, narrowed_) \
    { #name_, restricted_, supported_, unencodable_, narrowed_ },
    DATA_REPRESENTATION_CASES (X)
#undef X
  };

  char *idl = read_file (DATA_REPRESENTATION_CASES_IDL);
  CU_ASSERT_NEQ_FATAL (idl, NULL);
  idl_pstate_t *pstate = NULL;
  idl_retcode_t ret = idl_create_pstate (IDL_FLAG_ANNOTATIONS, NULL, &pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  pstate->track_warning = &count_data_representation_warnings;
  nested_data_representation_warnings = 0;
  unsupported_data_representation_warnings = 0;
  ret = idl_parse_string (pstate, idl);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);

  /* libidl warns about the topic types that the types they contain restrict
     further, the C generator about those it cannot encode */
  uint32_t narrowed = 0;
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
    narrowed += tests[i].narrowed;
  CU_ASSERT_EQ (nested_data_representation_warnings, narrowed);
  CU_ASSERT_EQ (unsupported_data_representation_warnings, 0);

  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    struct descriptor descriptor;
    const idl_node_t *node = find_type (pstate->root, tests[i].name);
    printf ("type %s\n", tests[i].name);
    CU_ASSERT_NEQ_FATAL (node, NULL);
    unsupported_data_representation_warnings = 0;
    memset (&descriptor, 0, sizeof (descriptor)); /* static analyzer */
    ret = generate_descriptor_impl (pstate, node, &descriptor);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
    CU_ASSERT_EQ (unsupported_data_representation_warnings, tests[i].unencodable ? 1u : 0u);
    CU_ASSERT_EQ ((descriptor.flags & DDS_TOPIC_RESTRICT_DATA_REPRESENTATION) != 0, tests[i].restricted != 0);
    if (tests[i].restricted)
      CU_ASSERT_EQ (descriptor.data_representations, tests[i].restricted);
    CU_ASSERT_EQ (descriptor.supported_data_representations, tests[i].supported);

    /* the member offsets and sizes that the C compiler fills in do not
       affect the outcome */
    uint32_t supported;
    ret = descriptor_supported_reprs (&descriptor, 0x1234, &supported);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
    CU_ASSERT_EQ (supported, descriptor.supported_data_representations);
    descriptor_fini (&descriptor);
  }

  idl_delete_pstate (pstate);
  free (idl);
}

static bool no_warnings (idl_warning_t warning)
{
  (void) warning;
  return false;
}

/* The struct or union with the scoped name NAME ("m::n::t"), in modules
   that may be reopened */
static const idl_node_t *find_scoped_type (const idl_node_t *list, const char *name)
{
  const char *sep = strstr (name, "::");
  const size_t len = sep ? (size_t) (sep - name) : strlen (name);
  for (; list; list = idl_next (list))
  {
    if (!(idl_is_module (list) || idl_is_struct (list) || idl_is_union (list)))
      continue;
    const char *identifier = idl_identifier (list);
    if (strlen (identifier) != len || strncmp (identifier, name, len) != 0)
      continue;
    if (sep == NULL && !idl_is_module (list))
      return list;
    else if (sep != NULL && idl_is_module (list))
    {
      const idl_node_t *n = find_scoped_type (((const idl_module_t *) list)->definitions, sep + 2);
      if (n)
        return n;
    }
  }
  return NULL;
}

/* What idlc concludes from the instructions it generates for a topic type,
   with member offsets and sizes that only the C compiler knows, about the
   data representations the serializer supports for it, is what the
   serializer concludes from the descriptor that the C compiler made of the
   generated code, for every topic type of the IDL files of the ddsc tests
   that compiled_descriptors.cmake lists. The restriction is the same as
   well. */
CU_Test(idlc_descriptor, supported_reprs_compiled)
{
  const uint32_t flags = IDL_FLAG_EXTENDED_DATA_TYPES | IDL_FLAG_ANONYMOUS_TYPES | IDL_FLAG_ANNOTATIONS;
  const char *path = NULL;
  char *idl = NULL;
  idl_pstate_t *pstate = NULL;
  uint32_t count = 0;
  for (const struct compiled_descriptor *cd = compiled_descriptors; cd->idl; cd++)
  {
    idl_retcode_t ret;
    if (path == NULL || strcmp (path, cd->idl) != 0)
    {
      if (pstate)
        idl_delete_pstate (pstate);
      free (idl);
      path = cd->idl;
      printf ("%s\n", path);
      idl = read_file (path);
      CU_ASSERT_NEQ_FATAL (idl, NULL);
      ret = idl_create_pstate (flags, NULL, &pstate);
      CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
      pstate->track_warning = &no_warnings;
      pstate->config.flags |= IDL_FLAG_DERIVED_KEYS; /* as the files are compiled */
      ret = idl_parse_string (pstate, idl);
      CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
    }
    const idl_node_t *node = find_scoped_type (pstate->root, cd->desc->m_typename);
    CU_ASSERT_NEQ_FATAL (node, NULL);
    struct descriptor descriptor;
    memset (&descriptor, 0, sizeof (descriptor)); /* static analyzer */
    ret = generate_descriptor_impl (pstate, node, &descriptor);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
    const uint32_t supported = dds_stream_supported_data_representations (cd->desc->m_ops);
    if (descriptor.supported_data_representations != supported)
      printf ("%s: idlc %"PRIx32" runtime %"PRIx32"\n", cd->desc->m_typename, descriptor.supported_data_representations, supported);
    CU_ASSERT_EQ (descriptor.supported_data_representations, supported);
    CU_ASSERT_EQ (descriptor.flags & DDS_TOPIC_RESTRICT_DATA_REPRESENTATION, cd->desc->m_flagset & DDS_TOPIC_RESTRICT_DATA_REPRESENTATION);
    if ((descriptor.flags & DDS_TOPIC_RESTRICT_DATA_REPRESENTATION) && (cd->desc->m_flagset & DDS_TOPIC_RESTRICT_DATA_REPRESENTATION))
    {
      /* the generated code has only the known representations */
      const uint32_t known = DRC_XCDR1 | DRC_XML | DRC_XCDR2;
      CU_ASSERT_EQ (descriptor.data_representations & known, cd->desc->restrict_data_representation);
    }
    descriptor_fini (&descriptor);
    count++;
  }
  if (pstate)
    idl_delete_pstate (pstate);
  free (idl);
  printf ("%"PRIu32" topic types\n", count);
  /* the files hold many more, but a mistake in the list must not go
     unnoticed */
  CU_ASSERT_GEQ (count, 100);
}
