// Copyright(c) 2026 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "CUnit/Theory.h"
#include "dds/dds.h"
#include "dds/ddsrt/heap.h"
#include "dds/ddsrt/md5.h"
#include "dds/ddsrt/string.h"
#include "dds/ddsrt/threads.h"
#include "dds/ddsi/ddsi_domaingv.h"
#include "dds/cdr/dds_cdrstream.h"
#include "ddsi__dynamic_type.h"
#include "ddsi__typelib.h"
#include "ddsi__typewrap.h"
#include "ddsi__xt_impl.h"
#include "test_util.h"
#include "typewrap_common.h"
#include "TypeBuilderTypes.h"
#include "RecursiveVectors.h"
#include "recursive_vectors.h"

static bool fail_realloc_enabled = false;
static size_t fail_realloc_size = 0;

static void *test_malloc (size_t size)
{
  return malloc (size);
}

static void *test_calloc (size_t count, size_t size)
{
  return calloc (count, size);
}

static void *test_realloc (void *ptr, size_t size)
{
  if (fail_realloc_enabled && size == fail_realloc_size)
    return NULL;
  return realloc (ptr, size);
}

static void test_free (void *ptr)
{
  free (ptr);
}

static void install_realloc_failure (size_t size)
{
  fail_realloc_size = size;
  fail_realloc_enabled = true;
  ddsrt_set_allocator ((ddsrt_allocation_ops_t) {
    .malloc = test_malloc,
    .calloc = test_calloc,
    .realloc = test_realloc,
    .free = test_free
  });
}

static void restore_allocator (void)
{
  ddsrt_set_allocator ((ddsrt_allocation_ops_t) { 0 });
  fail_realloc_enabled = false;
  fail_realloc_size = 0;
}

static void typewrap_no_recursive_init (void)
{
  typewrap_init_with_config (TYPEWRAP_CONFIG ",<Compatibility><AllowRecursiveTypes>false</AllowRecursiveTypes></Compatibility>");
}

static void init_struct_dependency_typeobject (
    struct DDS_XTypes_TypeObject *typeobj,
    struct DDS_XTypes_CompleteStructMember *member,
    const char *type_name,
    const char *member_name,
    uint32_t member_id,
    const ddsi_typeid_t *member_typeid)
{
  memset (member, 0, sizeof (*member));
  member->common.member_id = member_id;
  member->common.member_flags = DDS_XTypes_TRY_CONSTRUCT1;
  member->common.member_type_id = member_typeid->x;
  ddsrt_strlcpy (member->detail.name, member_name, sizeof (member->detail.name));

  *typeobj = (struct DDS_XTypes_TypeObject) {
    ._d = DDS_XTypes_EK_COMPLETE,
    ._u.complete = {
      ._d = DDS_XTypes_TK_STRUCTURE,
      ._u.struct_type = {
        .struct_flags = DDS_XTypes_IS_FINAL,
        .member_seq = {
          ._maximum = 1,
          ._length = 1,
          ._buffer = member,
          ._release = false
        }
      }
    }
  };
  ddsrt_strlcpy (typeobj->_u.complete._u.struct_type.header.detail.type_name, type_name,
      sizeof (typeobj->_u.complete._u.struct_type.header.detail.type_name));
}

CU_Test (ddsc_typewrap, recursive_type_validation, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);

  struct ddsi_type self_alias = {0};
  init_test_hash_id (&self_alias.xt.id, 1);
  self_alias.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  self_alias.xt._d = DDS_XTypes_TK_ALIAS;
  self_alias.xt._u.alias.related_type = &self_alias;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &self_alias), DDS_RETCODE_BAD_PARAMETER);

  struct ddsi_type direct_recursive_struct = {0};
  struct xt_struct_member direct_recursive_member = {
    .id = 1,
    .flags = DDS_XTypes_TRY_CONSTRUCT1,
    .type = &direct_recursive_struct
  };
  init_test_hash_id (&direct_recursive_struct.xt.id, 2);
  direct_recursive_struct.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  direct_recursive_struct.xt._d = DDS_XTypes_TK_STRUCTURE;
  direct_recursive_struct.xt._u.structure.flags = DDS_XTypes_IS_FINAL;
  direct_recursive_struct.xt._u.structure.members.length = 1;
  direct_recursive_struct.xt._u.structure.members.seq = &direct_recursive_member;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &direct_recursive_struct), DDS_RETCODE_BAD_PARAMETER);

  struct ddsi_type sequence_recursive_struct = {0}, sequence = {0};
  struct xt_struct_member sequence_recursive_member = {
    .id = 1,
    .flags = DDS_XTypes_TRY_CONSTRUCT1,
    .type = &sequence
  };
  init_test_hash_id (&sequence_recursive_struct.xt.id, 3);
  sequence_recursive_struct.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  sequence_recursive_struct.xt._d = DDS_XTypes_TK_STRUCTURE;
  sequence_recursive_struct.xt._u.structure.flags = DDS_XTypes_IS_FINAL;
  sequence_recursive_struct.xt._u.structure.members.length = 1;
  sequence_recursive_struct.xt._u.structure.members.seq = &sequence_recursive_member;
  init_test_hash_id (&sequence.xt.id, 4);
  sequence.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  sequence.xt._d = DDS_XTypes_TK_SEQUENCE;
  sequence.xt._u.seq.c.element_flags = DDS_XTypes_TRY_CONSTRUCT1;
  sequence.xt._u.seq.c.element_type = &sequence_recursive_struct;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &sequence_recursive_struct), DDS_RETCODE_OK);

  struct ddsi_type alias_element_recursive_struct = {0}, alias_element_sequence = {0}, alias_element = {0};
  struct xt_struct_member alias_element_member = {
    .id = 1,
    .flags = DDS_XTypes_TRY_CONSTRUCT1,
    .type = &alias_element_sequence
  };
  init_test_hash_id (&alias_element_recursive_struct.xt.id, 5);
  alias_element_recursive_struct.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  alias_element_recursive_struct.xt._d = DDS_XTypes_TK_STRUCTURE;
  alias_element_recursive_struct.xt._u.structure.flags = DDS_XTypes_IS_FINAL;
  alias_element_recursive_struct.xt._u.structure.members.length = 1;
  alias_element_recursive_struct.xt._u.structure.members.seq = &alias_element_member;
  init_test_hash_id (&alias_element_sequence.xt.id, 6);
  alias_element_sequence.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  alias_element_sequence.xt._d = DDS_XTypes_TK_SEQUENCE;
  alias_element_sequence.xt._u.seq.c.element_flags = DDS_XTypes_TRY_CONSTRUCT1;
  alias_element_sequence.xt._u.seq.c.element_type = &alias_element;
  init_test_hash_id (&alias_element.xt.id, 7);
  alias_element.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  alias_element.xt._d = DDS_XTypes_TK_ALIAS;
  alias_element.xt._u.alias.related_type = &alias_element_recursive_struct;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &alias_element_recursive_struct), DDS_RETCODE_OK);

  struct ddsi_type top_alias = {0}, top_alias_recursive_struct = {0}, top_alias_sequence = {0};
  struct xt_struct_member top_alias_member = {
    .id = 1,
    .flags = DDS_XTypes_TRY_CONSTRUCT1,
    .type = &top_alias_sequence
  };
  init_test_hash_id (&top_alias.xt.id, 8);
  top_alias.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  top_alias.xt._d = DDS_XTypes_TK_ALIAS;
  top_alias.xt._u.alias.related_type = &top_alias_recursive_struct;
  init_test_hash_id (&top_alias_recursive_struct.xt.id, 9);
  top_alias_recursive_struct.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  top_alias_recursive_struct.xt._d = DDS_XTypes_TK_STRUCTURE;
  top_alias_recursive_struct.xt._u.structure.flags = DDS_XTypes_IS_FINAL;
  top_alias_recursive_struct.xt._u.structure.members.length = 1;
  top_alias_recursive_struct.xt._u.structure.members.seq = &top_alias_member;
  init_test_hash_id (&top_alias_sequence.xt.id, 10);
  top_alias_sequence.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  top_alias_sequence.xt._d = DDS_XTypes_TK_SEQUENCE;
  top_alias_sequence.xt._u.seq.c.element_flags = DDS_XTypes_TRY_CONSTRUCT1;
  top_alias_sequence.xt._u.seq.c.element_type = &top_alias;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &top_alias), DDS_RETCODE_OK);

  /* Start at the typedef-like alias to verify cycle validity is independent of
     the root and of which edge closes the cycle. */
  struct ddsi_type sequence_alias = {0}, alias_sequence = {0}, alias_sequence_recursive_struct = {0};
  struct xt_struct_member sequence_alias_member = {
    .id = 1,
    .flags = DDS_XTypes_TRY_CONSTRUCT1,
    .type = &sequence_alias
  };
  init_test_hash_id (&sequence_alias.xt.id, 11);
  sequence_alias.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  sequence_alias.xt._d = DDS_XTypes_TK_ALIAS;
  sequence_alias.xt._u.alias.related_type = &alias_sequence;
  init_test_hash_id (&alias_sequence.xt.id, 12);
  alias_sequence.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  alias_sequence.xt._d = DDS_XTypes_TK_SEQUENCE;
  alias_sequence.xt._u.seq.c.element_flags = DDS_XTypes_TRY_CONSTRUCT1;
  alias_sequence.xt._u.seq.c.element_type = &alias_sequence_recursive_struct;
  init_test_hash_id (&alias_sequence_recursive_struct.xt.id, 13);
  alias_sequence_recursive_struct.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  alias_sequence_recursive_struct.xt._d = DDS_XTypes_TK_STRUCTURE;
  alias_sequence_recursive_struct.xt._u.structure.flags = DDS_XTypes_IS_FINAL;
  alias_sequence_recursive_struct.xt._u.structure.members.length = 1;
  alias_sequence_recursive_struct.xt._u.structure.members.seq = &sequence_alias_member;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &sequence_alias), DDS_RETCODE_OK);

  struct ddsi_type int32_type = { .xt = { ._d = DDS_XTypes_TK_INT32 } };
  struct ddsi_type optional_child = {0}, key_context_parent = {0};
  struct xt_struct_member optional_child_member = {
    .id = 1,
    .flags = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_IS_OPTIONAL,
    .type = &int32_type
  };
  struct xt_struct_member key_context_members[] = {
    { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &optional_child },
    { .id = 2, .flags = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_IS_KEY, .type = &optional_child }
  };
  init_test_hash_id (&optional_child.xt.id, 14);
  optional_child.state = DDSI_TYPE_RESOLVED;
  optional_child.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  optional_child.xt._d = DDS_XTypes_TK_STRUCTURE;
  optional_child.xt._u.structure.flags = DDS_XTypes_IS_FINAL;
  optional_child.xt._u.structure.members.length = 1;
  optional_child.xt._u.structure.members.seq = &optional_child_member;
  init_test_hash_id (&key_context_parent.xt.id, 15);
  key_context_parent.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  key_context_parent.xt._d = DDS_XTypes_TK_STRUCTURE;
  key_context_parent.xt._u.structure.flags = DDS_XTypes_IS_FINAL;
  key_context_parent.xt._u.structure.members.length = sizeof (key_context_members) / sizeof (key_context_members[0]);
  key_context_parent.xt._u.structure.members.seq = key_context_members;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &key_context_parent), DDS_RETCODE_BAD_PARAMETER);
}

CU_Test (ddsc_typewrap, recursive_type_validation_disabled, .init = typewrap_no_recursive_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  CU_ASSERT_EQ_FATAL (gv->config.allow_recursive_types, 0);

  struct ddsi_type recursive_struct = {0}, sequence = {0};
  struct xt_struct_member recursive_member = {
    .id = 1,
    .flags = DDS_XTypes_TRY_CONSTRUCT1,
    .type = &sequence
  };
  init_test_hash_id (&recursive_struct.xt.id, 1);
  recursive_struct.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  recursive_struct.xt._d = DDS_XTypes_TK_STRUCTURE;
  recursive_struct.xt._u.structure.flags = DDS_XTypes_IS_FINAL;
  recursive_struct.xt._u.structure.members.length = 1;
  recursive_struct.xt._u.structure.members.seq = &recursive_member;
  init_test_hash_id (&sequence.xt.id, 2);
  sequence.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  sequence.xt._d = DDS_XTypes_TK_SEQUENCE;
  sequence.xt._u.seq.c.element_flags = DDS_XTypes_TRY_CONSTRUCT1;
  sequence.xt._u.seq.c.element_type = &recursive_struct;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &recursive_struct), DDS_RETCODE_BAD_PARAMETER);

  struct ddsi_type int32_type = { .xt = { ._d = DDS_XTypes_TK_INT32 } };
  struct ddsi_type non_recursive_struct = {0};
  struct xt_struct_member non_recursive_member = {
    .id = 1,
    .flags = DDS_XTypes_TRY_CONSTRUCT1,
    .type = &int32_type
  };
  init_test_hash_id (&non_recursive_struct.xt.id, 3);
  non_recursive_struct.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  non_recursive_struct.xt._d = DDS_XTypes_TK_STRUCTURE;
  non_recursive_struct.xt._u.structure.flags = DDS_XTypes_IS_FINAL;
  non_recursive_struct.xt._u.structure.members.length = 1;
  non_recursive_struct.xt._u.structure.members.seq = &non_recursive_member;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &non_recursive_struct), DDS_RETCODE_OK);
}

CU_Test (ddsc_typewrap, recursive_type_assignability, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type rd_struct = { .refc = 1 }, rd_sequence = { .refc = 1 },
    wr_struct = { .refc = 1 }, wr_sequence = { .refc = 1 };
  struct xt_struct_member rd_member = {
    .id = 1,
    .flags = DDS_XTypes_TRY_CONSTRUCT1,
    .type = &rd_sequence
  };
  struct xt_struct_member wr_member = {
    .id = 1,
    .flags = DDS_XTypes_TRY_CONSTRUCT1,
    .type = &wr_sequence
  };
  init_test_hash_id (&rd_struct.xt.id, 10);
  rd_struct.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  rd_struct.xt._d = DDS_XTypes_TK_STRUCTURE;
  rd_struct.xt._u.structure.flags = DDS_XTypes_IS_MUTABLE;
  rd_struct.xt._u.structure.members.length = 1;
  rd_struct.xt._u.structure.members.seq = &rd_member;
  init_test_hash_id (&rd_sequence.xt.id, 11);
  rd_sequence.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  rd_sequence.xt._d = DDS_XTypes_TK_SEQUENCE;
  rd_sequence.xt._u.seq.c.element_flags = DDS_XTypes_TRY_CONSTRUCT1;
  rd_sequence.xt._u.seq.c.element_type = &rd_struct;

  init_test_hash_id (&wr_struct.xt.id, 12);
  wr_struct.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  wr_struct.xt._d = DDS_XTypes_TK_STRUCTURE;
  wr_struct.xt._u.structure.flags = DDS_XTypes_IS_MUTABLE;
  wr_struct.xt._u.structure.members.length = 1;
  wr_struct.xt._u.structure.members.seq = &wr_member;
  init_test_hash_id (&wr_sequence.xt.id, 13);
  wr_sequence.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  wr_sequence.xt._d = DDS_XTypes_TK_SEQUENCE;
  wr_sequence.xt._u.seq.c.element_flags = DDS_XTypes_TRY_CONSTRUCT1;
  wr_sequence.xt._u.seq.c.element_type = &wr_struct;
  /* The reader accepts this bound. The different minimal definitions still
     require structural comparison around the recursion. */
  wr_sequence.xt._u.seq.bound = 1;

  dds_type_consistency_enforcement_qospolicy_t tce = {
    .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION,
    .ignore_sequence_bounds = true,
    .ignore_string_bounds = true
  };
  struct ddsi_non_assignability_reason reason;
  CU_ASSERT_EQ_FATAL (ddsi_xt_validate (gv, &rd_struct), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_xt_validate (gv, &wr_struct), DDS_RETCODE_OK);
  CU_ASSERT (ddsi_xt_is_assignable_from (gv, &rd_struct.xt, &wr_struct.xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));

  struct ddsi_type rd_sequence_a = {0}, rd_sequence_b = {0}, wr_sequence_a = {0}, wr_sequence_b = {0};
  init_test_hash_id (&rd_sequence_a.xt.id, 14);
  rd_sequence_a.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  rd_sequence_a.xt._d = DDS_XTypes_TK_SEQUENCE;
  rd_sequence_a.xt._u.seq.c.element_flags = DDS_XTypes_TRY_CONSTRUCT1;
  rd_sequence_a.xt._u.seq.c.element_type = &rd_sequence_b;
  init_test_hash_id (&rd_sequence_b.xt.id, 15);
  rd_sequence_b.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  rd_sequence_b.xt._d = DDS_XTypes_TK_SEQUENCE;
  rd_sequence_b.xt._u.seq.c.element_flags = DDS_XTypes_TRY_CONSTRUCT1;
  rd_sequence_b.xt._u.seq.c.element_type = &rd_sequence_a;

  init_test_hash_id (&wr_sequence_a.xt.id, 16);
  wr_sequence_a.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  wr_sequence_a.xt._d = DDS_XTypes_TK_SEQUENCE;
  wr_sequence_a.xt._u.seq.c.element_flags = DDS_XTypes_TRY_CONSTRUCT1;
  wr_sequence_a.xt._u.seq.c.element_type = &wr_sequence_b;
  init_test_hash_id (&wr_sequence_b.xt.id, 17);
  wr_sequence_b.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  wr_sequence_b.xt._d = DDS_XTypes_TK_SEQUENCE;
  wr_sequence_b.xt._u.seq.c.element_flags = DDS_XTypes_TRY_CONSTRUCT1;
  wr_sequence_b.xt._u.seq.c.element_type = &wr_sequence_a;

  CU_ASSERT_EQ (ddsi_xt_validate (gv, &rd_sequence_a), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &wr_sequence_a), DDS_RETCODE_BAD_PARAMETER);
}

/* The key path copies a nested key struct, annotations included, to expand
   its base types. Leak checking verifies that the copy is released. */
CU_Test (ddsc_typewrap, key_path_releases_member_annotations, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type int32_type = { .refc = 1 };
  int32_type.xt._d = DDS_XTypes_TK_INT32;

  struct DDS_XTypes_AnnotationParameterValue rd_min = {0}, rd_max = {0}, wr_min = {0}, wr_max = {0};
  struct DDS_XTypes_AppliedBuiltinMemberAnnotations rd_nonkey_annotations = {
    .unit = "rd",
    .min = &rd_min,
    .max = &rd_max,
    .hash_id = "rd_hash"
  };
  struct DDS_XTypes_AppliedBuiltinMemberAnnotations wr_nonkey_annotations = {
    .unit = "wr",
    .min = &wr_min,
    .max = &wr_max,
    .hash_id = "wr_hash"
  };

  struct xt_struct_member rd_nested_members[] = {
    { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_IS_KEY, .type = &int32_type },
    { .id = 2, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &int32_type,
      .detail = { .annotations = { .ann_builtin = &rd_nonkey_annotations } } }
  };
  struct xt_struct_member wr_nested_members[] = {
    /* A distinct try-construct setting on the key keeps the nested
       definitions distinct, so the key path compares them. */
    { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT2 | DDS_XTypes_IS_KEY, .type = &int32_type },
    { .id = 2, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &int32_type,
      .detail = { .annotations = { .ann_builtin = &wr_nonkey_annotations } } }
  };
  struct ddsi_type rd_nested = { .refc = 1 }, wr_nested = { .refc = 1 };
  init_test_hash_id (&rd_nested.xt.id, 20);
  rd_nested.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  rd_nested.xt._d = DDS_XTypes_TK_STRUCTURE;
  rd_nested.xt._u.structure.flags = DDS_XTypes_IS_MUTABLE;
  rd_nested.xt._u.structure.members.length = 2;
  rd_nested.xt._u.structure.members.seq = rd_nested_members;
  init_test_hash_id (&wr_nested.xt.id, 21);
  wr_nested.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  wr_nested.xt._d = DDS_XTypes_TK_STRUCTURE;
  wr_nested.xt._u.structure.flags = DDS_XTypes_IS_MUTABLE;
  wr_nested.xt._u.structure.members.length = 2;
  wr_nested.xt._u.structure.members.seq = wr_nested_members;

  struct xt_struct_member rd_top_member = {
    .id = 1,
    .flags = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_IS_KEY,
    .type = &rd_nested
  };
  struct xt_struct_member wr_top_member = {
    .id = 1,
    .flags = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_IS_KEY,
    .type = &wr_nested
  };
  struct ddsi_type rd_top = { .refc = 1 }, wr_top = { .refc = 1 };
  init_test_hash_id (&rd_top.xt.id, 22);
  rd_top.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  rd_top.xt._d = DDS_XTypes_TK_STRUCTURE;
  rd_top.xt._u.structure.flags = DDS_XTypes_IS_MUTABLE;
  rd_top.xt._u.structure.members.length = 1;
  rd_top.xt._u.structure.members.seq = &rd_top_member;
  init_test_hash_id (&wr_top.xt.id, 23);
  wr_top.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  wr_top.xt._d = DDS_XTypes_TK_STRUCTURE;
  wr_top.xt._u.structure.flags = DDS_XTypes_IS_MUTABLE;
  wr_top.xt._u.structure.members.length = 1;
  wr_top.xt._u.structure.members.seq = &wr_top_member;

  dds_type_consistency_enforcement_qospolicy_t tce = {
    .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION,
    .ignore_member_names = true
  };
  struct ddsi_non_assignability_reason reason;
  CU_ASSERT (ddsi_xt_is_assignable_from (gv, &rd_top.xt, &wr_top.xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
}

CU_TheoryDataPoints (ddsc_typewrap, strong_assignability_minimal_equivalence) = {
  CU_DataPoints (bool, false, true), /* recursive */
  CU_DataPoints (bool, false, true), /* equal minimal definitions */
  CU_DataPoints (bool, false, true), /* minimal reader */
  CU_DataPoints (bool, false, true)  /* minimal writer */
};

CU_Theory ((bool recursive, bool equivalent, bool minimal_reader, bool minimal_writer), ddsc_typewrap,
    strong_assignability_minimal_equivalence, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type integer = { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE,
    ._d = DDS_XTypes_TK_INT32, .id.x._d = DDS_XTypes_TK_INT32 } };
  struct ddsi_type payload[2], strings[2], children[2], outer[2];
  struct xt_union_member cases[2][2];
  struct DDS_XTypes_TypeIdentifier minimal_id[2] = {0}, complete_id[2] = {0};
  int32_t labels[] = { 0, 1 };
  const bool minimal[] = { minimal_reader, minimal_writer };

  for (uint8_t i = 0; i < 2; i++)
  {
    /* Reader bound 8 accepts both writer bounds. The qualified type names
       differ in every case and appear only in the complete definition. */
    const uint8_t bound = equivalent || i == 0 ? 8 : 4;
    strings[i] = (struct ddsi_type) { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE,
      ._d = DDS_XTypes_TK_STRING8, ._u.str8.bound = bound,
      .id.x = { ._d = DDS_XTypes_TI_STRING8_SMALL, ._u.string_sdefn.bound = bound } } };
    init_assignability_sequence (&children[i], &payload[i], 0, false);
    for (uint8_t j = 0; j < 2; j++)
    {
      cases[i][j] = (struct xt_union_member) { .id = j, .flags = DDS_XTypes_TRY_CONSTRUCT1,
        .label_seq = { ._length = 1, ._maximum = 1, ._buffer = &labels[j] }, .type = j == 0 ? &strings[i] : &children[i] };
      ddsrt_strlcpy (cases[i][j].detail.name, j == 0 ? "value" : "next", sizeof (cases[i][j].detail.name));
      ddsi_xt_get_namehash (cases[i][j].detail.name_hash, cases[i][j].detail.name);
    }
    payload[i] = (struct ddsi_type) { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_COMPLETE,
      ._d = DDS_XTypes_TK_UNION, ._u.union_type = { .flags = DDS_XTypes_IS_FINAL,
        .disc_type = &integer, .disc_flags = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_IS_KEY,
        .members = { .length = recursive ? 2u : 1u, .seq = cases[i] } } } };
    struct xt_type_detail *detail = &payload[i].xt._u.union_type.detail;
    ddsrt_strlcpy (detail->type_name, i == 0 ? "ReaderPayload" : "WriterPayload", sizeof (detail->type_name));
    ddsi_xt_get_typeid_impl (&payload[i].xt, &complete_id[i], DDSI_TYPEID_KIND_COMPLETE);
    ddsi_xt_get_typeid_impl (&payload[i].xt, &minimal_id[i], DDSI_TYPEID_KIND_MINIMAL);
    CU_ASSERT_EQ (minimal_id[i]._d, recursive ? DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT : DDS_XTypes_EK_MINIMAL);

    if (minimal[i])
    {
      payload[i].xt.kind = DDSI_TYPEID_KIND_MINIMAL;
      detail->type_name[0] = 0;
      cases[i][0].detail.name[0] = cases[i][1].detail.name[0] = 0;
      init_assignability_sequence (&children[i], &payload[i], 0, true);
    }
    payload[i].xt.id.x = minimal[i] ? minimal_id[i] : complete_id[i];
    /* Different outer bounds require the sequence to check its element types. */
    init_assignability_sequence (&outer[i], &payload[i], i == 0 ? 8 : 4, minimal[i]);
  }
  CU_ASSERT_NEQ (ddsi_typeid_compare_impl (&complete_id[0], &complete_id[1]), 0);
  CU_ASSERT_EQ (ddsi_typeid_compare_impl (&minimal_id[0], &minimal_id[1]) == 0, equivalent);

  const dds_type_consistency_enforcement_qospolicy_t tce = { .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION };
  struct ddsi_non_assignability_reason reason;
  /* Direct ordinary comparison reaches the same strong check through the
     'next' case of a recursive union. Being active cannot grant equivalence. */
  CU_ASSERT_EQ (ddsi_xt_is_assignable_from (gv, &payload[0].xt, &payload[1].xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason,
      DDSI_NONASSIGN_REASON_DETAIL_PATH), !recursive || equivalent);
  if (recursive && !equivalent)
  {
    CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_WR_TYPE_NOT_DELIMITED);
    CU_ASSERT (strstr (reason.path, "[] <= writer ") != NULL);
  }

  CU_ASSERT_EQ (ddsi_xt_is_assignable_from (gv, &outer[0].xt, &outer[1].xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason,
      DDSI_NONASSIGN_REASON_DETAIL_PATH), equivalent);
  CU_ASSERT_EQ (reason.code, equivalent ? DDSI_NONASSIGN_ASSIGNABLE : DDSI_NONASSIGN_WR_TYPE_NOT_DELIMITED);
  if (!equivalent)
  {
    CU_ASSERT_EQ (reason.t1_typekind, DDS_XTypes_TK_UNION);
    CU_ASSERT_EQ (reason.t2_typekind, DDS_XTypes_TK_UNION);
    CU_ASSERT_EQ (strcmp (reason.path, "reader [] <= writer []"), 0);
  }

  if (!recursive && !equivalent)
  {
    /* With a key discriminator, only the discriminator of the union is
       part of the topic key, so the key path compares only the
       discriminators. The cases have distinct string bounds, which the
       ordinary rules accept. */
    struct ddsi_type keyed[2];
    struct xt_struct_member field[2];
    for (uint8_t i = 0; i < 2; i++)
    {
      field[i] = (struct xt_struct_member) { .id = 1,
        .flags = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_IS_KEY, .type = &payload[i] };
      init_assignability_struct (&keyed[i], (uint8_t) (1 + i), DDS_XTypes_IS_MUTABLE, 1, &field[i]);
      keyed[i].xt.kind = minimal[i] ? DDSI_TYPEID_KIND_MINIMAL : DDSI_TYPEID_KIND_COMPLETE;
      ddsi_xt_get_typeid_impl (&keyed[i].xt, &keyed[i].xt.id.x, keyed[i].xt.kind);
    }
    CU_ASSERT (ddsi_xt_is_assignable_from (gv, &keyed[0].xt, &keyed[1].xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
  }
}

static ddsrt_thread_local size_t assignability_callocs;

static void *count_assignability_calloc (size_t count, size_t size)
{
  assignability_callocs++;
  return calloc (count, size);
}

static void counting_typewrap_init (void)
{
  ddsrt_set_allocator ((ddsrt_allocation_ops_t) { .calloc = count_assignability_calloc });
  typewrap_init ();
}

static void typewrap_allocator_fini (void)
{
  typewrap_fini ();
  restore_allocator ();
}

CU_Test (ddsc_typewrap, shared_key_member_assignability, .init = counting_typewrap_init, .fini = typewrap_allocator_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type strings[2], nested[2], second[2], outer[2];
  struct xt_struct_member key[2], fields[2][2];
  for (uint8_t i = 0; i < 2; i++)
  {
    /* Compatible, distinct bounds keep both aggregates from taking the
       minimal-equivalence shortcut before their members are compared. */
    const uint8_t bound = i == 0 ? 8 : 4;
    strings[i] = (struct ddsi_type) { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE,
      ._d = DDS_XTypes_TK_STRING8, .id.x = { ._d = DDS_XTypes_TI_STRING8_SMALL, ._u.string_sdefn.bound = bound },
      ._u.str8.bound = bound } };
    key[i] = (struct xt_struct_member) { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_IS_KEY, .type = &strings[i] };
    init_assignability_struct (&nested[i], (uint8_t) (1 + i), DDS_XTypes_IS_MUTABLE, 1, &key[i]);
    refresh_minimal_struct_id (&nested[i]);
    second[i] = nested[i];
    for (uint8_t j = 0; j < 2; j++)
      fields[i][j] = (struct xt_struct_member) { .id = j, .flags = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_IS_KEY, .type = &nested[i] };
    init_assignability_struct (&outer[i], (uint8_t) (5 + i), DDS_XTypes_IS_MUTABLE, 2, fields[i]);
    refresh_minimal_struct_id (&outer[i]);
  }
  const dds_type_consistency_enforcement_qospolicy_t tce = {
    .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION, .ignore_string_bounds = true, .ignore_member_names = true
  };
  struct ddsi_non_assignability_reason reason;
  /* All minimal IDs are stored. Replacing the second field's type with an
     identical copy changes only whether its type pair was visited before. */
  assignability_callocs = 0;
  const bool shared = ddsi_xt_is_assignable_from (gv, &outer[0].xt, &outer[1].xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0);
  const size_t n_shared = assignability_callocs;
  fields[0][1].type = &second[0];
  fields[1][1].type = &second[1];
  assignability_callocs = 0;
  const bool separate = ddsi_xt_is_assignable_from (gv, &outer[0].xt, &outer[1].xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0);
  const size_t n_separate = assignability_callocs;
  CU_ASSERT (shared && separate);
  CU_ASSERT_LT (n_shared, n_separate);

  /* The same nested pair passes the ordinary rules with bounds ignored. The
     key path must still enforce the bound on its string key. */
  strings[1].xt.id.x._u.string_sdefn.bound = 16;
  strings[1].xt._u.str8.bound = 16;
  refresh_minimal_struct_id (&nested[1]);
  second[1] = nested[1];
  for (uint8_t i = 0; i < 2; i++)
  {
    outer[i].xt._u.structure.members.length = 1;
    fields[i][0].flags = DDS_XTypes_TRY_CONSTRUCT1;
    refresh_minimal_struct_id (&outer[i]);
  }
  CU_ASSERT (ddsi_xt_is_assignable_from (gv, &outer[0].xt, &outer[1].xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
  for (uint8_t i = 0; i < 2; i++)
  {
    fields[i][0].flags = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_IS_KEY;
    refresh_minimal_struct_id (&outer[i]);
  }
  CU_ASSERT (!ddsi_xt_is_assignable_from (gv, &outer[0].xt, &outer[1].xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
  CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_KEY_INCOMPATIBLE);
}

/* The topic key rules apply to the topic types themselves, whether they
   have complete or minimal identifiers. Generating minimal identifiers
   for complete types during the check must not hide the topic. */
CU_Test (ddsc_typewrap, topic_key_with_complete_ids, .init = counting_typewrap_init, .fini = typewrap_allocator_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type int32_type = { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE,
    ._d = DDS_XTypes_TK_INT32, .id.x = { ._d = DDS_XTypes_TK_INT32 } } };
  struct ddsi_type strings[2];
  struct xt_struct_member swapped[2][2], bounded[2];
  struct ddsi_type swapped_type[2], bounded_type[2];
  for (uint8_t i = 0; i < 2; i++)
  {
    /* The reader (0) is keyed on a, the writer (1) on b. */
    swapped[i][0] = (struct xt_struct_member) { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT1 | (i == 0 ? DDS_XTypes_IS_KEY : 0), .type = &int32_type };
    swapped[i][1] = (struct xt_struct_member) { .id = 2, .flags = DDS_XTypes_TRY_CONSTRUCT1 | (i == 1 ? DDS_XTypes_IS_KEY : 0), .type = &int32_type };
    init_assignability_struct (&swapped_type[i], (uint8_t) (30 + i), DDS_XTypes_IS_MUTABLE, 2, swapped[i]);
    /* The reader's string key is shorter than the writer's. */
    const uint8_t bound = i == 0 ? 8 : 16;
    strings[i] = (struct ddsi_type) { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE,
      ._d = DDS_XTypes_TK_STRING8, .id.x = { ._d = DDS_XTypes_TI_STRING8_SMALL, ._u.string_sdefn.bound = bound },
      ._u.str8.bound = bound } };
    bounded[i] = (struct xt_struct_member) { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_IS_KEY, .type = &strings[i] };
    init_assignability_struct (&bounded_type[i], (uint8_t) (32 + i), DDS_XTypes_IS_MUTABLE, 1, &bounded[i]);
  }
  const dds_type_consistency_enforcement_qospolicy_t tce = {
    .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION, .ignore_string_bounds = true, .ignore_member_names = true
  };
  struct ddsi_non_assignability_reason reason;
  for (int minimal = 0; minimal < 2; minimal++)
  {
    if (minimal)
    {
      for (uint8_t i = 0; i < 2; i++)
      {
        refresh_minimal_struct_id (&swapped_type[i]);
        refresh_minimal_struct_id (&bounded_type[i]);
      }
    }
    CU_ASSERT (!ddsi_xt_is_assignable_from (gv, &swapped_type[0].xt, &swapped_type[1].xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
    CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_KEY_DIFFERS);
    CU_ASSERT (!ddsi_xt_is_assignable_from (gv, &bounded_type[0].xt, &bounded_type[1].xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
    CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_KEY_INCOMPATIBLE);
    /* The reverse directions are fine for the bounded key only. */
    CU_ASSERT (!ddsi_xt_is_assignable_from (gv, &swapped_type[1].xt, &swapped_type[0].xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
    CU_ASSERT (ddsi_xt_is_assignable_from (gv, &bounded_type[1].xt, &bounded_type[0].xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
  }
}

CU_Test (ddsc_typewrap, typeobject_fini_walks_mutated_owned_sequences)
{
  struct DDS_XTypes_AnnotationParameterValue ann_min = { ._d = DDS_XTypes_TK_INT32 };
  struct DDS_XTypes_AnnotationParameterValue ann_max = { ._d = DDS_XTypes_TK_INT32 };
  struct DDS_XTypes_AppliedBuiltinMemberAnnotations ann_builtin = {
    .unit = "octets",
    .min = &ann_min,
    .max = &ann_max,
    .hash_id = "owned-seq"
  };
  struct DDS_XTypes_AppliedAnnotationParameter ann_param = {
    .value = { ._d = DDS_XTypes_TK_INT32 }
  };
  struct DDS_XTypes_AppliedAnnotationParameterSeq ann_params = {
    ._maximum = 1,
    ._length = 1,
    ._buffer = &ann_param,
    ._release = false
  };
  struct DDS_XTypes_AppliedAnnotation ann_custom = {
    .annotation_typeid = { ._d = DDS_XTypes_TK_INT32 },
    .param_seq = &ann_params
  };
  struct DDS_XTypes_AppliedAnnotationSeq ann_custom_seq = {
    ._maximum = 1,
    ._length = 1,
    ._buffer = &ann_custom,
    ._release = false
  };

  struct xt_enum_literal enum_literal = {
    .value = 0,
    .detail = { .annotations = { .ann_builtin = &ann_builtin, .ann_custom = &ann_custom_seq } }
  };
  ddsrt_strlcpy (enum_literal.detail.name, "literal", sizeof (enum_literal.detail.name));
  struct ddsi_type enum_type = { .refc = 1 };
  enum_type.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  enum_type.xt._d = DDS_XTypes_TK_ENUM;
  enum_type.xt._u.enum_type.bit_bound = 32;
  enum_type.xt._u.enum_type.literals.length = 1;
  enum_type.xt._u.enum_type.literals.seq = &enum_literal;
  ddsrt_strlcpy (enum_type.xt._u.enum_type.detail.type_name, "AnnotatedEnum", sizeof (enum_type.xt._u.enum_type.detail.type_name));

  struct DDS_XTypes_TypeObject enum_object;
  ddsi_xt_get_typeobject_kind_impl (&enum_type.xt, &enum_object, DDSI_TYPEID_KIND_COMPLETE);
  DDS_XTypes_CompleteEnumeratedLiteralSeq *literal_seq = &enum_object._u.complete._u.enumerated_type.literal_seq;
  CU_ASSERT_EQ_FATAL (literal_seq->_length, 1);
  CU_ASSERT_EQ_FATAL (literal_seq->_maximum, literal_seq->_length);
  CU_ASSERT_NEQ_FATAL (literal_seq->_buffer, NULL);
  CU_ASSERT_NEQ_FATAL (literal_seq->_buffer[0].detail.ann_builtin, NULL);
  CU_ASSERT_NEQ_FATAL (literal_seq->_buffer[0].detail.ann_custom, NULL);
  literal_seq->_length = 0;
  ddsi_typeobj_fini_impl (&enum_object);

  struct xt_bitflag bitflag = {
    .position = 0,
    .detail = { .annotations = { .ann_builtin = &ann_builtin, .ann_custom = &ann_custom_seq } }
  };
  ddsrt_strlcpy (bitflag.detail.name, "flag", sizeof (bitflag.detail.name));
  struct ddsi_type bitmask_type = { .refc = 1 };
  bitmask_type.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  bitmask_type.xt._d = DDS_XTypes_TK_BITMASK;
  bitmask_type.xt._u.bitmask.bit_bound = 32;
  bitmask_type.xt._u.bitmask.bitflags.length = 1;
  bitmask_type.xt._u.bitmask.bitflags.seq = &bitflag;
  ddsrt_strlcpy (bitmask_type.xt._u.bitmask.detail.type_name, "AnnotatedBitmask", sizeof (bitmask_type.xt._u.bitmask.detail.type_name));

  struct DDS_XTypes_TypeObject bitmask_object;
  ddsi_xt_get_typeobject_kind_impl (&bitmask_type.xt, &bitmask_object, DDSI_TYPEID_KIND_COMPLETE);
  DDS_XTypes_CompleteBitflagSeq *flag_seq = &bitmask_object._u.complete._u.bitmask_type.flag_seq;
  CU_ASSERT_EQ_FATAL (flag_seq->_length, 1);
  CU_ASSERT_EQ_FATAL (flag_seq->_maximum, flag_seq->_length);
  CU_ASSERT_NEQ_FATAL (flag_seq->_buffer, NULL);
  CU_ASSERT_NEQ_FATAL (flag_seq->_buffer[0].detail.ann_builtin, NULL);
  CU_ASSERT_NEQ_FATAL (flag_seq->_buffer[0].detail.ann_custom, NULL);
  flag_seq->_length = 0;
  ddsi_typeobj_fini_impl (&bitmask_object);
}

CU_Test (ddsc_typewrap, non_assignability_reason_member_path, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);

  struct ddsi_type rd_string = {0}, wr_string = {0};
  rd_string.xt.id.x._d = DDS_XTypes_TI_STRING8_SMALL;
  rd_string.xt.id.x._u.string_sdefn.bound = 4;
  rd_string.xt.kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE;
  rd_string.xt._d = DDS_XTypes_TK_STRING8;
  rd_string.xt._u.str8.bound = 4;
  wr_string.xt.id.x._d = DDS_XTypes_TI_STRING8_SMALL;
  wr_string.xt.id.x._u.string_sdefn.bound = 8;
  wr_string.xt.kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE;
  wr_string.xt._d = DDS_XTypes_TK_STRING8;
  wr_string.xt._u.str8.bound = 8;

  struct xt_struct_member rd_member = {
    .id = 1,
    .flags = DDS_XTypes_TRY_CONSTRUCT1,
    .type = &rd_string
  };
  struct xt_struct_member wr_member = {
    .id = 1,
    .flags = DDS_XTypes_TRY_CONSTRUCT1,
    .type = &wr_string
  };
  ddsrt_strlcpy (rd_member.detail.name, "payload", sizeof (rd_member.detail.name));
  ddsi_xt_get_namehash (rd_member.detail.name_hash, rd_member.detail.name);
  ddsrt_strlcpy (wr_member.detail.name, "payload", sizeof (wr_member.detail.name));
  ddsi_xt_get_namehash (wr_member.detail.name_hash, wr_member.detail.name);

  struct ddsi_type rd_struct = {0}, wr_struct = {0};
  init_test_hash_id (&rd_struct.xt.id, 18);
  rd_struct.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  rd_struct.xt._d = DDS_XTypes_TK_STRUCTURE;
  rd_struct.xt._u.structure.flags = DDS_XTypes_IS_MUTABLE;
  rd_struct.xt._u.structure.members.length = 1;
  rd_struct.xt._u.structure.members.seq = &rd_member;
  init_test_hash_id (&wr_struct.xt.id, 19);
  wr_struct.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  wr_struct.xt._d = DDS_XTypes_TK_STRUCTURE;
  wr_struct.xt._u.structure.flags = DDS_XTypes_IS_MUTABLE;
  wr_struct.xt._u.structure.members.length = 1;
  wr_struct.xt._u.structure.members.seq = &wr_member;

  dds_type_consistency_enforcement_qospolicy_t tce = {
    .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION
  };
  struct ddsi_non_assignability_reason reason;
  CU_ASSERT (!ddsi_xt_is_assignable_from (gv, &rd_struct.xt, &wr_struct.xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, DDSI_NONASSIGN_REASON_DETAIL_PATH));
  CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_BOUND);
  CU_ASSERT (reason.detailed);
  CU_ASSERT (!reason.path_truncated);
  CU_ASSERT (strstr (reason.detail, "bounds are incompatible") != NULL);
  CU_ASSERT (strstr (reason.detail, "reader member payload[id=1]") != NULL);
  CU_ASSERT (strstr (reason.detail, "writer member payload[id=1]") != NULL);
  CU_ASSERT (strstr (reason.path, "reader .payload[id=1] <= writer .payload[id=1]") != NULL);
}

/* With prevent_type_widening, a non-optional reader member is widening if
   the writer lacks it or has it as an optional member: either way the
   writer may leave out a value that the reader then gives its default. An
   optional reader member opposite a writer member that is not optional is
   fine. */
CU_Test (ddsc_typewrap, struct_prevent_widening_optional, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type int32_type = { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE, ._d = DDS_XTypes_TK_INT32, .id.x._d = DDS_XTypes_TK_INT32 } };
  struct xt_struct_member wm[2] = {
    { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &int32_type },
    { .id = 2, .flags = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_IS_OPTIONAL, .type = &int32_type }
  };
  struct xt_struct_member rm[2] = {
    { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &int32_type },
    { .id = 2, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &int32_type }
  };
  static const char *names[2] = { "a", "b" };
  for (int i = 0; i < 2; i++)
  {
    ddsrt_strlcpy (wm[i].detail.name, names[i], sizeof (wm[i].detail.name));
    ddsi_xt_get_namehash (wm[i].detail.name_hash, names[i]);
    rm[i].detail = wm[i].detail;
  }
  struct ddsi_type wr, rd;
  init_assignability_struct (&wr, 1, DDS_XTypes_IS_MUTABLE, 2, wm);
  init_assignability_struct (&rd, 2, DDS_XTypes_IS_MUTABLE, 2, rm);
  dds_type_consistency_enforcement_qospolicy_t tce = { .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION, .prevent_type_widening = true };
  struct ddsi_non_assignability_reason reason;
  CU_ASSERT (!ddsi_xt_is_assignable_from (gv, &rd.xt, &wr.xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, DDSI_NONASSIGN_REASON_DETAIL_PATH));
  CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_WIDENING);
  printf ("%s: %s\n", reason.path, reason.detail);
  CU_ASSERT (strstr (reason.detail, "reader member would take a default the writer did not send") != NULL);
  CU_ASSERT (strstr (reason.detail, "reader member b[id=2]") != NULL);
  CU_ASSERT (strstr (reason.detail, "writer member b[id=2]") != NULL);
  /* The other way around, the reader member is optional and the writer
     always sends a value */
  CU_ASSERT (ddsi_xt_is_assignable_from (gv, &wr.xt, &rd.xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
  /* An optional member on both sides is never widening */
  rm[1].flags |= DDS_XTypes_IS_OPTIONAL;
  CU_ASSERT (ddsi_xt_is_assignable_from (gv, &rd.xt, &wr.xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
  rm[1].flags &= (DDS_XTypes_StructMemberFlag) ~DDS_XTypes_IS_OPTIONAL;

  /* A reader member that the writer lacks gets the same reason code, with
     the writer member missing in the detail */
  wr.xt._u.structure.members.length = 1;
  CU_ASSERT (!ddsi_xt_is_assignable_from (gv, &rd.xt, &wr.xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, DDSI_NONASSIGN_REASON_DETAIL_PATH));
  CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_WIDENING);
  CU_ASSERT (strstr (reason.detail, "writer member <missing>") != NULL);
  wr.xt._u.structure.members.length = 2;

  /* No widening check without the flag */
  tce.prevent_type_widening = false;
  CU_ASSERT (ddsi_xt_is_assignable_from (gv, &rd.xt, &wr.xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
}

struct test_enum_literal {
  const char *name;
  int32_t value;
};

/* An enum for direct calls to the assignability check, with at most 4 literals */
static void init_assignability_enum (struct ddsi_type *type, struct xt_enum_literal *buf, uint8_t id, DDS_XTypes_EnumTypeFlag flags,
    uint32_t n_literals, const struct test_enum_literal *literals)
{
  CU_ASSERT_LEQ_FATAL (n_literals, 4);
  memset (type, 0, sizeof (*type));
  type->refc = 1;
  init_test_hash_id (&type->xt.id, id);
  type->xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  type->xt._d = DDS_XTypes_TK_ENUM;
  type->xt._u.enum_type.flags = flags;
  type->xt._u.enum_type.bit_bound = 32;
  type->xt._u.enum_type.literals.length = n_literals;
  type->xt._u.enum_type.literals.seq = buf;
  for (uint32_t n = 0; n < n_literals; n++)
  {
    buf[n] = (struct xt_enum_literal) { .value = literals[n].value };
    ddsrt_strlcpy (buf[n].detail.name, literals[n].name, sizeof (buf[n].detail.name));
    ddsi_xt_get_namehash (buf[n].detail.name_hash, buf[n].detail.name);
  }
}

CU_Test (ddsc_typewrap, enum_literal_name_value_consistency, .init = typewrap_init, .fini = typewrap_fini)
{
  /* XTypes 1.3 Table 18: literals with the same name have the same value and
     literals with the same value the same name, also for appendable enums */
  static const struct test_enum_literal a0b1[] = { { "A", 0 }, { "B", 1 } };
  static const struct test_enum_literal a0b2[] = { { "A", 0 }, { "B", 2 } };
  static const struct test_enum_literal a0x1[] = { { "A", 0 }, { "X", 1 } };
  static const struct test_enum_literal a0b1c5[] = { { "A", 0 }, { "B", 1 }, { "C", 5 } };
  static const struct test_enum_literal a0b5[] = { { "A", 0 }, { "B", 5 } };
  static const struct test_enum_literal a0c3b5[] = { { "A", 0 }, { "C", 3 }, { "B", 5 } };
  static const struct test_enum_literal a0x1b2[] = { { "A", 0 }, { "X", 1 }, { "B", 2 } };
  static const struct {
    DDS_XTypes_EnumTypeFlag ext;
    uint32_t n_rd; const struct test_enum_literal *rd;
    uint32_t n_wr; const struct test_enum_literal *wr;
    bool assignable;
    enum ddsi_non_assignability_code code;
    uint32_t id;
  } tests[] = {
    /* B has another value: the reader's value of B is reported, 1 in one
       direction and 2 in the other */
    { DDS_XTypes_IS_APPENDABLE, 2, a0b1, 2, a0b2, false, DDSI_NONASSIGN_LITERAL_VALUE_DIFFERS, 1 },
    { DDS_XTypes_IS_APPENDABLE, 2, a0b2, 2, a0b1, false, DDSI_NONASSIGN_LITERAL_VALUE_DIFFERS, 2 },
    /* Value 1 has another name */
    { DDS_XTypes_IS_APPENDABLE, 2, a0b1, 2, a0x1, false, DDSI_NONASSIGN_LITERAL_NAME_DIFFERS, 1 },
    { DDS_XTypes_IS_APPENDABLE, 3, a0x1b2, 2, a0b1, false, DDSI_NONASSIGN_LITERAL_NAME_DIFFERS, 1 },
    /* Additional literals are fine, also between common ones */
    { DDS_XTypes_IS_APPENDABLE, 2, a0b1, 3, a0b1c5, true, DDSI_NONASSIGN_ASSIGNABLE, 0 },
    { DDS_XTypes_IS_APPENDABLE, 3, a0b1c5, 2, a0b1, true, DDSI_NONASSIGN_ASSIGNABLE, 0 },
    { DDS_XTypes_IS_APPENDABLE, 2, a0b5, 3, a0c3b5, true, DDSI_NONASSIGN_ASSIGNABLE, 0 },
    { DDS_XTypes_IS_APPENDABLE, 3, a0c3b5, 2, a0b5, true, DDSI_NONASSIGN_ASSIGNABLE, 0 },
    /* A final enum requires the same literals */
    { DDS_XTypes_IS_FINAL, 2, a0b1, 2, a0b2, false, DDSI_NONASSIGN_MISSING_CASE, 1 }
  };
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  const dds_type_consistency_enforcement_qospolicy_t tce = { .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    struct xt_enum_literal rd_buf[4], wr_buf[4];
    struct ddsi_type rd, wr;
    init_assignability_enum (&rd, rd_buf, 1, tests[i].ext, tests[i].n_rd, tests[i].rd);
    init_assignability_enum (&wr, wr_buf, 2, tests[i].ext, tests[i].n_wr, tests[i].wr);
    CU_ASSERT_EQ_FATAL (ddsi_xt_validate (gv, &rd), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (ddsi_xt_validate (gv, &wr), DDS_RETCODE_OK);
    struct ddsi_non_assignability_reason reason;
    const bool assignable = ddsi_xt_is_assignable_from (gv, &rd.xt, &wr.xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, DDSI_NONASSIGN_REASON_DETAIL_PATH);
    tprintf ("test %zu: assignable %d\n", i, assignable);
    CU_ASSERT_EQ (assignable, tests[i].assignable);
    if (assignable || tests[i].assignable)
      continue;
    tprintf ("code %d id %"PRIu32" detail %s\n", (int) reason.code, reason.id, reason.detail);
    CU_ASSERT_EQ (reason.code, tests[i].code);
    CU_ASSERT_EQ (reason.id, tests[i].id);
    if (tests[i].code == DDSI_NONASSIGN_LITERAL_VALUE_DIFFERS)
      CU_ASSERT (strstr (reason.detail, "same literal name has different values") != NULL);
    else if (tests[i].code == DDSI_NONASSIGN_LITERAL_NAME_DIFFERS)
      CU_ASSERT (strstr (reason.detail, "same literal value has different names") != NULL);
  }
}

CU_Test (ddsc_typewrap, alias_base_validation, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type int32_type = { .xt = { ._d = DDS_XTypes_TK_INT32 } };
  struct ddsi_type base = {0}, base_alias = {0}, derived = {0};
  struct xt_struct_member base_member = {
    .id = 1,
    .flags = DDS_XTypes_TRY_CONSTRUCT1,
    .type = &int32_type,
    .detail.name = "a"
  };
  struct xt_struct_member derived_member = {
    .id = 2,
    .flags = DDS_XTypes_TRY_CONSTRUCT1,
    .type = &int32_type,
    .detail.name = "b"
  };

  init_test_hash_id (&base.xt.id, 7);
  base.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  base.xt._d = DDS_XTypes_TK_STRUCTURE;
  base.xt._u.structure.flags = DDS_XTypes_IS_FINAL;
  base.xt._u.structure.members.length = 1;
  base.xt._u.structure.members.seq = &base_member;

  init_test_hash_id (&base_alias.xt.id, 8);
  base_alias.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  base_alias.xt._d = DDS_XTypes_TK_ALIAS;
  base_alias.xt._u.alias.related_type = &base;

  init_test_hash_id (&derived.xt.id, 9);
  derived.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  derived.xt._d = DDS_XTypes_TK_STRUCTURE;
  derived.xt._u.structure.flags = DDS_XTypes_IS_FINAL;
  derived.xt._u.structure.base_type = &base_alias;
  derived.xt._u.structure.members.length = 1;
  derived.xt._u.structure.members.seq = &derived_member;

  CU_ASSERT_EQ (ddsi_xt_validate (gv, &derived), DDS_RETCODE_OK);

  /* A key of the derived type can contain an optional non-key member if its
     base supplies an explicit key. The alias can arrive before that base. */
  struct xt_struct_member key_member = {
    .id = 0, .flags = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_IS_KEY, .type = &derived
  };
  struct ddsi_type key_owner = { .xt = {
    .kind = DDSI_TYPEID_KIND_COMPLETE, ._d = DDS_XTypes_TK_STRUCTURE,
    ._u.structure = { .flags = DDS_XTypes_IS_FINAL, .members = { .length = 1, .seq = &key_member } }
  } };
  derived_member.flags |= DDS_XTypes_IS_OPTIONAL;
  base.xt._d = DDS_XTypes_TK_NONE;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &key_owner), DDS_RETCODE_OK);
  base.xt._d = DDS_XTypes_TK_STRUCTURE;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &key_owner), DDS_RETCODE_BAD_PARAMETER);
  base_member.flags |= DDS_XTypes_IS_KEY;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &key_owner), DDS_RETCODE_OK);

  derived_member.id = base_member.id;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &derived), DDS_RETCODE_BAD_PARAMETER);

  derived_member.id = 2;
  base.state = DDSI_TYPE_RESOLVED;
  base.xt._u.structure.base_type = &int32_type;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &derived), DDS_RETCODE_BAD_PARAMETER);
}

/* A derived type is compared as if it declared the members of its base itself,
   which makes sense only if both have the same extensibility. Validation sees
   to that, but not before it has both definitions. */
CU_Test (ddsc_typewrap, expand_base_extensibility_mismatch, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  const dds_type_consistency_enforcement_qospolicy_t tce = { .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION };
  struct ddsi_type int32_type = { .refc = 1, .xt = { ._d = DDS_XTypes_TK_INT32 } };

  /* Two structs derived from the same base, "plain" without members of its own */
  struct xt_struct_member base_member = { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_IS_KEY, .type = &int32_type };
  struct xt_struct_member derived_member = { .id = 2, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &int32_type, .detail.name_hash = { 1 } };
  struct ddsi_type base, plain, derived;
  init_assignability_struct (&base, 1, DDS_XTypes_IS_MUTABLE, 1, &base_member);
  init_assignability_struct (&plain, 2, DDS_XTypes_IS_MUTABLE, 0, NULL);
  init_assignability_struct (&derived, 3, DDS_XTypes_IS_MUTABLE, 1, &derived_member);
  plain.xt._u.structure.base_type = derived.xt._u.structure.base_type = &base;

  /* These use them as a key member */
  struct xt_struct_member plain_owner_member = { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_IS_KEY, .type = &plain };
  struct xt_struct_member derived_owner_member = { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_IS_KEY, .type = &derived };
  struct ddsi_type plain_owner, derived_owner;
  init_assignability_struct (&plain_owner, 4, DDS_XTypes_IS_FINAL, 1, &plain_owner_member);
  init_assignability_struct (&derived_owner, 5, DDS_XTypes_IS_FINAL, 1, &derived_owner_member);

  const struct { const struct ddsi_type *rd, *wr; } tests[] = {
    { &plain, &derived }, { &derived, &plain }, { &plain_owner, &derived_owner }, { &derived_owner, &plain_owner }
  };
  struct ddsi_non_assignability_reason reason;
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("test %zu\n", i);
    derived.xt._u.structure.flags = plain.xt._u.structure.flags = DDS_XTypes_IS_MUTABLE;
    CU_ASSERT (ddsi_xt_is_assignable_from (gv, &tests[i].rd->xt, &tests[i].wr->xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
    derived.xt._u.structure.flags = plain.xt._u.structure.flags = DDS_XTypes_IS_APPENDABLE;
    CU_ASSERT (!ddsi_xt_is_assignable_from (gv, &tests[i].rd->xt, &tests[i].wr->xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
    CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_DIFFERENT_EXTENSIBILITY);
  }
}

CU_Test (ddsc_typewrap, deferred_discriminator_alias, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type enumeration = { .xt = { .kind = DDSI_TYPEID_KIND_COMPLETE } };
  struct ddsi_type alias = { .xt = {
    .kind = DDSI_TYPEID_KIND_COMPLETE, ._d = DDS_XTypes_TK_ALIAS, ._u.alias.related_type = &enumeration
  } };
  struct ddsi_type int32_type = { .xt = { ._d = DDS_XTypes_TK_INT32 } };
  int32_t label = 1;
  struct xt_union_member member = {
    .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &int32_type,
    .label_seq = { ._length = 1, ._buffer = &label }
  };
  struct ddsi_type un = { .xt = {
    .kind = DDSI_TYPEID_KIND_COMPLETE, ._d = DDS_XTypes_TK_UNION,
    ._u.union_type = { .flags = DDS_XTypes_IS_FINAL, .disc_type = &alias, .disc_flags = DDS_XTypes_TRY_CONSTRUCT1,
                       .members = { .length = 1, .seq = &member } }
  } };
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &un), DDS_RETCODE_OK);
  struct xt_enum_literal literal = { .value = 0 };
  enumeration.xt._d = DDS_XTypes_TK_ENUM;
  enumeration.xt._u.enum_type = (struct xt_enum) {
    .flags = DDS_XTypes_IS_FINAL, .bit_bound = 8, .literals = { .length = 1, .seq = &literal }
  };
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &un), DDS_RETCODE_BAD_PARAMETER);
  label = literal.value;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &un), DDS_RETCODE_OK);
}

/* A chain of aliases, of which the last is missing at first, so the chain
   nests at least as deep as the number of aliases that are there, and
   adding definitions only makes it deeper. Validation follows a partially
   resolved or resolved type only for its depth, which the type library
   records, as is done here, when it validates it. */
CU_Test (ddsc_typewrap, deferred_validation_depth, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type integer = { .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE, ._d = DDS_XTypes_TK_INT32 } };
  const uint32_t count = DDS_MAX_TYPE_NESTING_DEPTH + 2;
  struct ddsi_type *chain = ddsrt_calloc (count, sizeof (*chain));
  for (uint32_t i = 0; i < count; i++)
  {
    init_test_hash_id (&chain[i].xt.id, (uint8_t) i);
    chain[i].xt.kind = DDSI_TYPEID_KIND_COMPLETE;
    if (i + 1 < count)
    {
      chain[i].state = DDSI_TYPE_PARTIAL_RESOLVED;
      chain[i].xt._d = DDS_XTypes_TK_ALIAS;
      chain[i].xt._u.alias.related_type = &chain[i + 1];
    }
  }
  uint32_t depth = 0;
  /* count - 1 aliases are too many, count - 2 just fit */
  for (uint32_t i = count - 1; i > 1; i--)
  {
    CU_ASSERT_EQ_FATAL (ddsi_xt_validate_for_resolution (gv, &chain[i - 1], &depth), DDS_RETCODE_OK);
    CU_ASSERT_EQ (depth, count - i);
    chain[i - 1].nesting_depth = depth;
  }
  CU_ASSERT_EQ (depth, DDS_MAX_TYPE_NESTING_DEPTH);
  CU_ASSERT_EQ (ddsi_xt_validate_for_resolution (gv, &chain[0], &depth), DDS_RETCODE_BAD_PARAMETER);
  /* with the last one an alias of a long, that one is too many */
  chain[count - 1].state = DDSI_TYPE_PARTIAL_RESOLVED;
  chain[count - 1].xt._d = DDS_XTypes_TK_ALIAS;
  chain[count - 1].xt._u.alias.related_type = &integer;
  for (uint32_t i = count; i > 0; i--)
  {
    const uint32_t expected = count - i + 1;
    const dds_return_t ret = ddsi_xt_validate_for_resolution (gv, &chain[i - 1], &depth);
    CU_ASSERT_EQ (ret, (expected <= DDS_MAX_TYPE_NESTING_DEPTH) ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER);
    if (ret == DDS_RETCODE_OK)
    {
      CU_ASSERT_EQ (depth, expected);
      chain[i - 1].state = DDSI_TYPE_RESOLVED;
      chain[i - 1].nesting_depth = depth;
    }
  }
  ddsrt_free (chain);
}

CU_Test (ddsc_typewrap, install_deep_partial_chain, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  const ddsi_typeid_t integer = { .x._d = DDS_XTypes_TK_INT32 };
  struct DDS_XTypes_TypeObject leaf_obj;
  struct DDS_XTypes_CompleteStructMember leaf_member;
  init_struct_dependency_typeobject (&leaf_obj, &leaf_member, "Leaf", "value", 1, &integer);
  ddsi_typeid_t child_id;
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&leaf_obj, &child_id), DDS_RETCODE_OK);

  /* Retain the leaf's identifier but install its definition last. Each
     successive struct arrives with a deeper chain of partial dependencies,
     up to the sequence of the last nesting as deep as possible. */
  struct ddsi_type *types[DDS_MAX_TYPE_NESTING_DEPTH - 1] = { NULL }, *sequence = NULL;
  ddsrt_mutex_lock (&gv->typelib_lock);
  dds_return_t ret = ddsi_type_ref_id_locked (gv, &types[0], &child_id);
  for (size_t i = 1; ret == DDS_RETCODE_OK && i < sizeof (types) / sizeof (types[0]); i++)
  {
    char name[32];
    (void) snprintf (name, sizeof (name), "Nested%zu", i);
    struct DDS_XTypes_TypeObject obj;
    struct DDS_XTypes_CompleteStructMember member;
    init_struct_dependency_typeobject (&obj, &member, name, "child", 1, &child_id);
    if ((ret = ddsi_typeobj_get_hash_id (&obj, &child_id)) == DDS_RETCODE_OK &&
        (ret = ddsi_type_ref_id_locked (gv, &types[i], &child_id)) == DDS_RETCODE_OK)
      ret = ddsi_type_add_typeobj (gv, types[i], &obj);
  }
  CU_ASSERT_EQ (ret, DDS_RETCODE_OK);
  if (ret == DDS_RETCODE_OK)
  {
    /* Plain collections are decoded by the new-type path. */
    const ddsi_typeid_t sequence_id = { .x = {
      ._d = DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL, ._u.seq_sdefn = {
        .header = { .equiv_kind = DDS_XTypes_EK_COMPLETE, .element_flags = DDS_XTypes_TRY_CONSTRUCT1 },
        .element_identifier = &child_id.x
      }
    } };
    ret = ddsi_type_ref_id_locked (gv, &sequence, &sequence_id);
    CU_ASSERT_EQ (ret, DDS_RETCODE_OK);
    if (ret == DDS_RETCODE_OK)
    {
      CU_ASSERT_EQ (sequence->state, DDSI_TYPE_PARTIAL_RESOLVED);
      CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, types[0], &leaf_obj), DDS_RETCODE_OK);
      CU_ASSERT_EQ (sequence->state, DDSI_TYPE_RESOLVED);
    }
  }
  ddsi_type_unref_locked (gv, sequence);
  for (size_t i = 0; i < sizeof (types) / sizeof (types[0]); i++)
    ddsi_type_unref_locked (gv, types[i]);
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

CU_Test (ddsc_typewrap, invalid_dependency_state, .init = typewrap_init, .fini = typewrap_fini)
{
  struct DDS_XTypes_TypeObject invalid_dep_typeobj = {
    ._d = DDS_XTypes_EK_COMPLETE,
    ._u.complete = {
      ._d = DDS_XTypes_TK_ENUM,
      ._u.enumerated_type = {
        .enum_flags = DDS_XTypes_IS_FINAL,
        .header = { .common = { .bit_bound = 8 } }
      }
    }
  };
  ddsrt_strlcpy (invalid_dep_typeobj._u.complete._u.enumerated_type.header.detail.type_name, "InvalidDep",
      sizeof (invalid_dep_typeobj._u.complete._u.enumerated_type.header.detail.type_name));

  ddsi_typeid_t dep_typeid, parent_typeid, late_parent_typeid;
  dds_return_t ret = ddsi_typeobj_get_hash_id (&invalid_dep_typeobj, &dep_typeid);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  struct DDS_XTypes_TypeObject parent_typeobj, late_parent_typeobj;
  struct DDS_XTypes_CompleteStructMember parent_member, late_parent_member;
  init_struct_dependency_typeobject (&parent_typeobj, &parent_member, "InvalidDepParent", "dep", 1, &dep_typeid);
  init_struct_dependency_typeobject (&late_parent_typeobj, &late_parent_member, "LateInvalidDepParent", "late_dep", 2, &dep_typeid);
  ret = ddsi_typeobj_get_hash_id (&parent_typeobj, &parent_typeid);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = ddsi_typeobj_get_hash_id (&late_parent_typeobj, &late_parent_typeid);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type *dep = NULL, *parent = NULL, *late_parent = NULL;
  ddsrt_mutex_lock (&gv->typelib_lock);
  ret = ddsi_type_ref_id_locked (gv, &dep, &dep_typeid);
  CU_ASSERT_EQ (ret, DDS_RETCODE_OK);
  ret = ddsi_type_ref_id_locked (gv, &parent, &parent_typeid);
  CU_ASSERT_EQ (ret, DDS_RETCODE_OK);
  if (dep != NULL && parent != NULL)
  {
    ret = ddsi_type_add_typeobj (gv, parent, &parent_typeobj);
    CU_ASSERT_EQ (ret, DDS_RETCODE_OK);
    CU_ASSERT_NEQ (parent->state, DDSI_TYPE_INVALID);

    ret = ddsi_type_add_typeobj (gv, dep, &invalid_dep_typeobj);
    CU_ASSERT_EQ (ret, DDS_RETCODE_BAD_PARAMETER);
    CU_ASSERT_EQ (dep->state, DDSI_TYPE_INVALID);
    CU_ASSERT_EQ (parent->state, DDSI_TYPE_INVALID);
  }

  ret = ddsi_type_ref_id_locked (gv, &late_parent, &late_parent_typeid);
  CU_ASSERT_EQ (ret, DDS_RETCODE_OK);
  if (late_parent != NULL)
  {
    ret = ddsi_type_add_typeobj (gv, late_parent, &late_parent_typeobj);
    CU_ASSERT_EQ (ret, DDS_RETCODE_BAD_PARAMETER);
    CU_ASSERT_EQ (late_parent->state, DDSI_TYPE_INVALID);
  }
  if (late_parent != NULL)
    ddsi_type_unref_locked (gv, late_parent);
  if (parent != NULL)
    ddsi_type_unref_locked (gv, parent);
  if (dep != NULL)
    ddsi_type_unref_locked (gv, dep);
  ddsrt_mutex_unlock (&gv->typelib_lock);

  ddsi_typeid_fini (&late_parent_typeid);
  ddsi_typeid_fini (&parent_typeid);
  ddsi_typeid_fini (&dep_typeid);
}

CU_TheoryDataPoints (ddsc_typewrap, deferred_inherited_member_ids) = {
  CU_DataPoints (bool, false, true),
  CU_DataPoints (bool, false, true)
};

CU_Theory ((bool base_first, bool member_pending), ddsc_typewrap, deferred_inherited_member_ids,
    .init = typewrap_init, .fini = typewrap_fini)
{
  enum { BASE, DERIVED, SIBLING, OUTER, NTYPES };
  const ddsi_typeid_t integer = { .x = { ._d = DDS_XTypes_TK_INT32 } };
  struct DDS_XTypes_TypeObject objects[NTYPES];
  struct DDS_XTypes_CompleteStructMember members[NTYPES];
  ddsi_typeid_t ids[NTYPES];
  init_struct_dependency_typeobject (&objects[BASE], &members[BASE], "Base", "first", 1, &integer);
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[BASE], &ids[BASE]), DDS_RETCODE_OK);

  /* Both derived types use the same base. Only one introduces a duplicate member id. */
  ddsi_typeid_t member_typeid = integer;
  if (member_pending)
    init_test_hash_id (&member_typeid, 42); /* This definition never arrives. */
  init_struct_dependency_typeobject (&objects[DERIVED], &members[DERIVED], "Duplicate", "second", 1, &member_typeid);
  objects[DERIVED]._u.complete._u.struct_type.header.base_type = ids[BASE].x;
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[DERIVED], &ids[DERIVED]), DDS_RETCODE_OK);
  init_struct_dependency_typeobject (&objects[SIBLING], &members[SIBLING], "Distinct", "second", 2, &integer);
  objects[SIBLING]._u.complete._u.struct_type.header.base_type = ids[BASE].x;
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[SIBLING], &ids[SIBLING]), DDS_RETCODE_OK);
  init_struct_dependency_typeobject (&objects[OUTER], &members[OUTER], "Outer", "child", 1, &ids[DERIVED]);
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[OUTER], &ids[OUTER]), DDS_RETCODE_OK);

  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type *types[NTYPES];
  /* Create the genuine DERIVED -> BASE edge first through TypeInformation. */
  struct DDS_XTypes_TypeIdentifierWithSize advertised = { .type_id = ids[BASE].x };
  ddsi_typeinfo_t info = { .x.complete = {
    .typeid_with_size.type_id = ids[DERIVED].x, .dependent_typeid_count = 1,
    .dependent_typeids = { ._maximum = 1, ._length = 1, ._buffer = &advertised }
  } };
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_proxy (gv, &types[DERIVED], &info, DDSI_TYPEID_KIND_COMPLETE, NULL), DDS_RETCODE_OK);
  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &types[BASE], &ids[BASE]), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &types[SIBLING], &ids[SIBLING]), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &types[OUTER], &ids[OUTER]), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, types[OUTER], &objects[OUTER]), DDS_RETCODE_OK);
  if (base_first)
    CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, types[BASE], &objects[BASE]), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, types[SIBLING], &objects[SIBLING]), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, types[DERIVED], &objects[DERIVED]),
      base_first ? DDS_RETCODE_BAD_PARAMETER : DDS_RETCODE_OK);
  if (!base_first)
  {
    CU_ASSERT_EQ (types[OUTER]->state, DDSI_TYPE_PARTIAL_RESOLVED);
    CU_ASSERT_EQ (types[SIBLING]->state, DDSI_TYPE_PARTIAL_RESOLVED);
    CU_ASSERT_EQ (types[DERIVED]->state, DDSI_TYPE_PARTIAL_RESOLVED);
    CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, types[BASE], &objects[BASE]), DDS_RETCODE_OK);
  }
  CU_ASSERT_EQ (types[BASE]->state, DDSI_TYPE_RESOLVED);
  CU_ASSERT_EQ (types[SIBLING]->state, DDSI_TYPE_RESOLVED);
  CU_ASSERT_EQ (types[DERIVED]->state, DDSI_TYPE_INVALID);
  CU_ASSERT_EQ (types[OUTER]->state, DDSI_TYPE_INVALID);
  /* Neither a mismatched object nor a repeated definition can revive an invalid type. */
  CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, types[DERIVED], &objects[BASE]), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, types[DERIVED], &objects[DERIVED]), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (types[DERIVED]->state, DDSI_TYPE_INVALID);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  struct ddsi_type *resolved;
  CU_ASSERT_EQ (ddsi_wait_for_type_resolved (gv, &ids[OUTER], (ddsrt_etime_t) { 0 }, &resolved, DDSI_TYPE_INCLUDE_DEPS, DDSI_TYPE_NO_REQUEST),
      DDS_RETCODE_BAD_PARAMETER);
#ifdef DDS_HAS_TYPE_DISCOVERY
  dds_typeobj_t *snapshot = NULL;
  CU_ASSERT_EQ (dds_get_typeobj (typewrap_participant, &ids[DERIVED], 0, &snapshot), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (snapshot, NULL);
#endif
  for (size_t n = 0; n < NTYPES; n++)
    ddsi_type_unref (gv, types[n]);
}

CU_TheoryDataPoints (ddsc_typewrap, deferred_topic_key) = {
  CU_DataPoints (bool, false, true),
  CU_DataPoints (bool, false, true)
};

CU_Theory ((bool disc_is_key, bool dependencies_first), ddsc_typewrap, deferred_topic_key,
    .init = typewrap_init, .fini = typewrap_fini)
{
  enum { MAP, UNION, KEY_MAP, KEY_UNION, OUTER, NTYPES };
  struct DDS_XTypes_TypeObject objects[NTYPES];
  ddsi_typeid_t ids[NTYPES];
  objects[MAP] = (struct DDS_XTypes_TypeObject) {
    ._d = DDS_XTypes_EK_COMPLETE,
    ._u.complete = { ._d = DDS_XTypes_TK_MAP, ._u.map_type = {
      .key.common = { .element_flags = DDS_XTypes_TRY_CONSTRUCT1, .type._d = DDS_XTypes_TK_INT32 },
      .element.common = { .element_flags = DDS_XTypes_TRY_CONSTRUCT1, .type._d = DDS_XTypes_TK_BYTE }
    } }
  };
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[MAP], &ids[MAP]), DDS_RETCODE_OK);

  /* The map is an ordinary union arm until its unkeyed union is used in a key. */
  struct DDS_XTypes_CompleteUnionMember arm = {
    .common = { .member_id = 1, .member_flags = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_IS_DEFAULT,
        .type_id = ids[MAP].x }, .detail.name = "payload"
  };
  objects[UNION] = (struct DDS_XTypes_TypeObject) {
    ._d = DDS_XTypes_EK_COMPLETE,
    ._u.complete = { ._d = DDS_XTypes_TK_UNION, ._u.union_type = {
      .union_flags = DDS_XTypes_IS_FINAL, .header.detail.type_name = "Choice",
      .discriminator.common = { .member_flags = DDS_XTypes_TRY_CONSTRUCT1 | (disc_is_key ? DDS_XTypes_IS_KEY : 0),
          .type_id._d = DDS_XTypes_TK_BOOLEAN },
      .member_seq = { ._length = 1, ._buffer = &arm }
    } }
  };
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[UNION], &ids[UNION]), DDS_RETCODE_OK);
  struct DDS_XTypes_CompleteStructMember map_key, union_key, outer_member;
  init_struct_dependency_typeobject (&objects[KEY_MAP], &map_key, "MapKey", "k", 1, &ids[MAP]);
  map_key.common.member_flags |= DDS_XTypes_IS_KEY;
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[KEY_MAP], &ids[KEY_MAP]), DDS_RETCODE_OK);
  init_struct_dependency_typeobject (&objects[KEY_UNION], &union_key, "UnionKey", "k", 1, &ids[UNION]);
  union_key.common.member_flags |= DDS_XTypes_IS_KEY;
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[KEY_UNION], &ids[KEY_UNION]), DDS_RETCODE_OK);
  init_struct_dependency_typeobject (&objects[OUTER], &outer_member, "Outer", "child", 1, &ids[KEY_UNION]);
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[OUTER], &ids[OUTER]), DDS_RETCODE_OK);

  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type *types[NTYPES];
  ddsrt_mutex_lock (&gv->typelib_lock);
  for (size_t i = 0; i < NTYPES; i++)
    CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &types[i], &ids[i]), DDS_RETCODE_OK);
  bool installed[NTYPES] = { false };
  for (size_t step = 0; step < NTYPES; step++)
  {
    const size_t next = dependencies_first ? step : NTYPES - 1 - step;
    installed[next] = true;
    const bool illegal_union_key = !disc_is_key && installed[UNION] && installed[MAP] && installed[KEY_UNION];
    const bool invalid[NTYPES] = { false, false, installed[MAP], illegal_union_key, illegal_union_key };
    const bool ready[NTYPES] = { true, installed[MAP], installed[MAP], installed[MAP] && installed[UNION],
      installed[MAP] && installed[UNION] && installed[KEY_UNION] };
    CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, types[next], &objects[next]),
        invalid[next] ? DDS_RETCODE_BAD_PARAMETER : DDS_RETCODE_OK);
    for (size_t i = 0; i < NTYPES; i++)
    {
      if (!installed[i])
        CU_ASSERT_EQ (types[i]->state, DDSI_TYPE_UNRESOLVED);
      else if (invalid[i])
        CU_ASSERT_EQ (types[i]->state, DDSI_TYPE_INVALID);
      else
        CU_ASSERT_EQ (types[i]->state, ready[i] ? DDSI_TYPE_RESOLVED : DDSI_TYPE_PARTIAL_RESOLVED);
    }
  }
  for (size_t i = 0; i < NTYPES; i++)
    ddsi_type_unref_locked (gv, types[i]);
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

CU_TheoryDataPoints (ddsc_typewrap, diamond_install_order) = {
  CU_DataPoints (bool, false, true),
  CU_DataPoints (uint32_t, 0, 1, 2, 3),
  CU_DataPoints (uint32_t, 0, 1, 2),
  CU_DataPoints (uint32_t, 0, 1)
};

CU_Theory ((bool duplicate, uint32_t first, uint32_t second, uint32_t third),
    ddsc_typewrap, diamond_install_order, .init = typewrap_init, .fini = typewrap_fini)
{
  enum { BASE, LEFT, RIGHT, ROOT, NTYPES };
  const ddsi_typeid_t integer = { .x = { ._d = DDS_XTypes_TK_INT32 } };
  ddsi_typeid_t ids[NTYPES];
  struct DDS_XTypes_TypeObject objects[NTYPES];
  struct DDS_XTypes_CompleteStructMember members[NTYPES];
  init_struct_dependency_typeobject (&objects[BASE], &members[BASE], "DiamondBase", "value", 1, &integer);
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[BASE], &ids[BASE]), DDS_RETCODE_OK);
  init_struct_dependency_typeobject (&objects[LEFT], &members[LEFT], "DiamondLeft", "left", duplicate ? 1 : 2, &integer);
  init_struct_dependency_typeobject (&objects[RIGHT], &members[RIGHT], "DiamondRight", "right", 2, &integer);
  for (uint32_t i = LEFT; i <= RIGHT; i++)
  {
    objects[i]._u.complete._u.struct_type.header.base_type = ids[BASE].x;
    CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[i], &ids[i]), DDS_RETCODE_OK);
  }
  /* Root inherits Right and has a field of type Left. Only Left can conflict
     with Base, so detecting the conflict must leave Right usable. */
  init_struct_dependency_typeobject (&objects[ROOT], &members[ROOT], "DiamondRoot", "child", 3, &ids[LEFT]);
  objects[ROOT]._u.complete._u.struct_type.header.base_type = ids[RIGHT].x;
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[ROOT], &ids[ROOT]), DDS_RETCODE_OK);

  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type *types[NTYPES];
  ddsrt_mutex_lock (&gv->typelib_lock);
  for (uint32_t i = 0; i < NTYPES; i++)
  {
    CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &types[i], &ids[i]), DDS_RETCODE_OK);
    CU_ASSERT_EQ (types[i]->state, DDSI_TYPE_UNRESOLVED);
  }

  /* Choosing among the remaining 4, 3, 2 and 1 objects covers all 24 orders. */
  const uint32_t picks[NTYPES] = { first, second, third, 0 };
  uint32_t remaining[NTYPES] = { BASE, LEFT, RIGHT, ROOT };
  bool installed[NTYPES] = { false };
  for (uint32_t step = 0; step < NTYPES; step++)
  {
    const uint32_t next = remaining[picks[step]];
    remaining[picks[step]] = remaining[NTYPES - 1 - step];
    installed[next] = true;
    const bool conflict = duplicate && installed[BASE] && installed[LEFT];
    const bool deps_present[NTYPES] = {
      true, installed[BASE], installed[BASE], installed[BASE] && installed[LEFT] && installed[RIGHT]
    };
    const dds_return_t ret = ddsi_type_add_typeobj (gv, types[next], &objects[next]);
    CU_ASSERT_EQ (ret, (conflict && (next == LEFT || next == ROOT)) ? DDS_RETCODE_BAD_PARAMETER : DDS_RETCODE_OK);
    for (uint32_t i = 0; i < NTYPES; i++)
    {
      if (!installed[i])
        CU_ASSERT_EQ (types[i]->state, DDSI_TYPE_UNRESOLVED);
      else if (conflict && (i == LEFT || i == ROOT))
        CU_ASSERT_EQ (types[i]->state, DDSI_TYPE_INVALID);
      else
        CU_ASSERT_EQ (types[i]->state, deps_present[i] ? DDSI_TYPE_RESOLVED : DDSI_TYPE_PARTIAL_RESOLVED);
    }
  }
  for (uint32_t i = 0; i < NTYPES; i++)
    ddsi_type_unref_locked (gv, types[i]);
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

static ddsrt_thread_local const struct ddsi_type *fail_after_type_resolved;
static ddsrt_thread_local bool keep_failing_validation;
static ddsrt_thread_local unsigned validation_failures;

static void *fail_validation_after_dependency_malloc (size_t size)
{
  /* Only fail the allocation for a validation after the selected
     dependency has finished validation, which is then that of the type
     derived from it. */
  if (fail_after_type_resolved != NULL && fail_after_type_resolved->state == DDSI_TYPE_RESOLVED &&
      size == ddsi_xt_validate_context_size ())
  {
    validation_failures++;
    if (!keep_failing_validation)
      fail_after_type_resolved = NULL;
    return NULL;
  }
  return malloc (size);
}

static void typewrap_validation_retry_init (void)
{
  ddsrt_set_allocator ((ddsrt_allocation_ops_t) { .malloc = fail_validation_after_dependency_malloc });
  typewrap_init ();
}

static void local_topic_validation_retry (bool fail_retry)
{
  const dds_topic_descriptor_t *base_desc = &TypeBuilderTypes_BaseBaseSample_desc;
  const dds_topic_descriptor_t *derived_desc = &TypeBuilderTypes_BaseSample_desc;
  dds_typeinfo_t *base_info = ddsi_typeinfo_deser (base_desc->type_information.data, base_desc->type_information.sz);
  dds_typeinfo_t *derived_info = ddsi_typeinfo_deser (derived_desc->type_information.data, derived_desc->type_information.sz);
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type *base;
  ddsrt_mutex_lock (&gv->typelib_lock);
  const dds_return_t rc = ddsi_type_ref_id_locked (gv, &base, ddsi_typeinfo_complete_typeid (base_info));
  ddsrt_mutex_unlock (&gv->typelib_lock);
  CU_ASSERT_EQ_FATAL (rc, DDS_RETCODE_OK);

  /* Installing the base can succeed while validation of its derived type
     runs out of scratch space. Topic creation must finish that validation. */
  fail_after_type_resolved = base;
  keep_failing_validation = fail_retry;
  validation_failures = 0;
  dds_entity_t topic = dds_create_topic (typewrap_participant, derived_desc, "LocalValidationRetry", NULL, NULL);
  fail_after_type_resolved = NULL;
  keep_failing_validation = false;
  CU_ASSERT_GEQ (validation_failures, fail_retry ? 2u : 1u);
  if (fail_retry)
  {
    CU_ASSERT_EQ (topic, DDS_RETCODE_OUT_OF_RESOURCES);
    topic = dds_create_topic (typewrap_participant, derived_desc, "LocalValidationRetry", NULL, NULL);
  }
  CU_ASSERT_GT_FATAL (topic, 0);
  ddsrt_mutex_lock (&gv->typelib_lock);
  const struct ddsi_type *derived = ddsi_type_lookup_locked (gv, ddsi_typeinfo_complete_typeid (derived_info));
  CU_ASSERT (derived != NULL && derived->state == DDSI_TYPE_RESOLVED);
  ddsi_type_unref_locked (gv, base);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  CU_ASSERT_EQ (dds_delete (topic), DDS_RETCODE_OK);
  dds_free_typeinfo (derived_info);
  dds_free_typeinfo (base_info);
}

CU_Test (ddsc_typewrap, local_topic_validation_retry, .init = typewrap_validation_retry_init, .fini = typewrap_allocator_fini)
{
  local_topic_validation_retry (false);
}

CU_Test (ddsc_typewrap, local_topic_validation_out_of_resources, .init = typewrap_validation_retry_init, .fini = typewrap_allocator_fini)
{
  local_topic_validation_retry (true);
}

struct validation_waiter {
  struct ddsi_domaingv *gv;
  const ddsi_typeid_t *id;
  ddsrt_etime_t deadline;
  struct ddsi_type *resolved;
  dds_return_t ret;
};

static uint32_t validation_wait (void *arg)
{
  struct validation_waiter *w = arg;
  w->ret = ddsi_wait_for_type_resolved (w->gv, w->id, w->deadline, &w->resolved, DDSI_TYPE_INCLUDE_DEPS, DDSI_TYPE_NO_REQUEST);
  return 0;
}

CU_TheoryDataPoints (ddsc_typewrap, retry_dependent_validation) = {
  CU_DataPoints (bool, false, true),
  CU_DataPoints (bool, false, true)
};

CU_Theory ((bool wait_outer, bool wait_before_install), ddsc_typewrap, retry_dependent_validation,
    .init = typewrap_validation_retry_init, .fini = typewrap_allocator_fini)
{
  const ddsi_typeid_t integer = { .x = { ._d = DDS_XTypes_TK_INT32 } };
  struct DDS_XTypes_TypeObject base_obj, derived_obj, outer_obj;
  struct DDS_XTypes_CompleteStructMember base_member, derived_members[2], outer_member;
  ddsi_typeid_t base_id, derived_id, outer_id;
  init_struct_dependency_typeobject (&base_obj, &base_member, "Base", "first", 1, &integer);
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&base_obj, &base_id), DDS_RETCODE_OK);
  init_struct_dependency_typeobject (&derived_obj, derived_members, "Derived", "second", 2, &integer);
  derived_members[1] = derived_members[0];
  derived_members[1].common.member_id = 3;
  strcpy (derived_members[1].detail.name, "third");
  derived_obj._u.complete._u.struct_type.member_seq._maximum = 2;
  derived_obj._u.complete._u.struct_type.member_seq._length = 2;
  derived_obj._u.complete._u.struct_type.header.base_type = base_id.x;
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&derived_obj, &derived_id), DDS_RETCODE_OK);
  init_struct_dependency_typeobject (&outer_obj, &outer_member, "Outer", "nested", 1, &derived_id);
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&outer_obj, &outer_id), DDS_RETCODE_OK);

  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type *base, *derived, *outer;
  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &base, &base_id), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &derived, &derived_id), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &outer, &outer_id), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_type_add_typeobj (gv, outer, &outer_obj), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_type_add_typeobj (gv, derived, &derived_obj), DDS_RETCODE_OK);
  struct validation_waiter w = { .gv = gv, .id = wait_outer ? &outer_id : &derived_id };
  ddsrt_thread_t thread = { 0 };
  if (wait_before_install)
  {
    struct ddsi_type *target = wait_outer ? outer : derived;
    const uint32_t refc = target->refc;
    w.deadline = ddsrt_etime_add_duration (ddsrt_time_elapsed (), DDS_SECS (2));
    ddsrt_threadattr_t attr;
    ddsrt_threadattr_init (&attr);
    CU_ASSERT_EQ_FATAL (ddsrt_thread_create (&thread, "type_wait", &attr, validation_wait, &w), DDS_RETCODE_OK);
    /* The waiter retains its target under typelib_lock before sleeping. */
    while (target->refc == refc && ddsrt_time_elapsed ().v < w.deadline.v)
    {
      ddsrt_mutex_unlock (&gv->typelib_lock);
      dds_sleepfor (DDS_MSECS (1));
      ddsrt_mutex_lock (&gv->typelib_lock);
    }
    CU_ASSERT_GT (target->refc, refc);
  }
  fail_after_type_resolved = base;
  const dds_return_t ret = ddsi_type_add_typeobj (gv, base, &base_obj);
  const bool allocation_failed = fail_after_type_resolved == NULL;
  fail_after_type_resolved = NULL;
  CU_ASSERT (allocation_failed);
  CU_ASSERT_EQ (ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ (base->state, DDSI_TYPE_RESOLVED);
  CU_ASSERT_EQ (derived->state, DDSI_TYPE_PARTIAL_RESOLVED);
  CU_ASSERT_EQ (outer->state, DDSI_TYPE_PARTIAL_RESOLVED);
  ddsrt_mutex_unlock (&gv->typelib_lock);

  if (wait_before_install)
  {
    CU_ASSERT_EQ_FATAL (ddsrt_thread_join (thread, NULL), DDS_RETCODE_OK);
  }
  else
    (void) validation_wait (&w);
  CU_ASSERT_EQ (w.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ (w.resolved, wait_outer ? outer : derived);
  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT_EQ (derived->state, DDSI_TYPE_RESOLVED);
  CU_ASSERT_EQ (outer->state, DDSI_TYPE_RESOLVED);
  ddsi_type_unref_locked (gv, w.resolved);
  ddsi_type_unref_locked (gv, outer);
  ddsi_type_unref_locked (gv, derived);
  ddsi_type_unref_locked (gv, base);
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

CU_Test (ddsc_typewrap, validate_partial_after_promotion, .init = typewrap_validation_retry_init, .fini = typewrap_allocator_fini)
{
  enum { BASE, INNER, ARM, MISSING, PARENT, NTYPES };
  const char *const names[] = { "Base", "Inner", "Arm", "Missing" };
  const ddsi_typeid_t integer = { .x = { ._d = DDS_XTypes_TK_INT32 } };
  struct DDS_XTypes_TypeObject objects[NTYPES];
  struct DDS_XTypes_CompleteStructMember members[PARENT], parent_members[2];
  ddsi_typeid_t ids[NTYPES];
  const ddsi_typeid_t *child = &integer;
  for (size_t i = 0; i < PARENT; i++)
  {
    init_struct_dependency_typeobject (&objects[i], &members[i], names[i], "value", 1, child);
    CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[i], &ids[i]), DDS_RETCODE_OK);
    child = &ids[i];
  }

  /* Parent reaches Base directly by inheritance and indirectly through Arm
     and Inner. Its other member keeps it partial throughout Base's install. */
  init_struct_dependency_typeobject (&objects[PARENT], parent_members, "Parent", "arm", 2, &ids[ARM]);
  parent_members[1] = parent_members[0];
  parent_members[1].common.member_id = 3;
  parent_members[1].common.member_type_id = ids[MISSING].x;
  strcpy (parent_members[1].detail.name, "pending");
  objects[PARENT]._u.complete._u.struct_type.header.base_type = ids[BASE].x;
  objects[PARENT]._u.complete._u.struct_type.member_seq._length = 2;
  objects[PARENT]._u.complete._u.struct_type.member_seq._maximum = 2;
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[PARENT], &ids[PARENT]), DDS_RETCODE_OK);

  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type *types[NTYPES];
  ddsrt_mutex_lock (&gv->typelib_lock);
  for (size_t i = 0; i < NTYPES; i++)
    CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &types[i], &ids[i]), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_type_add_typeobj (gv, types[PARENT], &objects[PARENT]), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_type_add_typeobj (gv, types[ARM], &objects[ARM]), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_type_add_typeobj (gv, types[INNER], &objects[INNER]), DDS_RETCODE_OK);

  /* Observe the parent's provisional validation after the longer arm resolves.
     Only Parent has three member IDs to check. */
  fail_after_type_resolved = types[ARM];
  const dds_return_t ret = ddsi_type_add_typeobj (gv, types[BASE], &objects[BASE]);
  const bool allocation_failed = fail_after_type_resolved == NULL;
  fail_after_type_resolved = NULL;
  CU_ASSERT_EQ (ret, DDS_RETCODE_OK);
  CU_ASSERT (allocation_failed);
  CU_ASSERT_EQ (types[ARM]->state, DDSI_TYPE_RESOLVED);
  CU_ASSERT_EQ (types[PARENT]->state, DDSI_TYPE_PARTIAL_RESOLVED);
  CU_ASSERT (types[PARENT]->retry_validation);

  CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, types[MISSING], &objects[MISSING]), DDS_RETCODE_OK);
  CU_ASSERT_EQ (types[PARENT]->state, DDSI_TYPE_RESOLVED);
  for (size_t i = 0; i < NTYPES; i++)
    ddsi_type_unref_locked (gv, types[i]);
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

CU_Test (ddsc_typewrap, advertised_only_dependency, .init = typewrap_init, .fini = typewrap_fini)
{
  const ddsi_typeid_t integer = { .x = { ._d = DDS_XTypes_TK_INT32 } };
  struct DDS_XTypes_TypeObject parent_obj, extra_obj;
  struct DDS_XTypes_CompleteStructMember parent_member, extra_member;
  init_struct_dependency_typeobject (&parent_obj, &parent_member, "Simple", "value", 1, &integer);
  init_struct_dependency_typeobject (&extra_obj, &extra_member, "InvalidExtra", "value", 1, &integer);
  extra_obj._u.complete._u.struct_type.struct_flags = 0;
  ddsi_typeid_t parent_id, extra_id;
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&parent_obj, &parent_id), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&extra_obj, &extra_id), DDS_RETCODE_OK);

  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type *parent, *extra, *proxy;
  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &parent, &parent_id), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &extra, &extra_id), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_type_add_typeobj (gv, parent, &parent_obj), DDS_RETCODE_OK);
  CU_ASSERT_EQ (parent->state, DDSI_TYPE_RESOLVED);
  ddsrt_mutex_unlock (&gv->typelib_lock);

  struct DDS_XTypes_TypeIdentifierWithSize advertised = { .type_id = extra_id.x };
  ddsi_typeinfo_t info = { .x.complete = {
    .typeid_with_size.type_id = parent_id.x, .dependent_typeid_count = 1,
    .dependent_typeids = { ._maximum = 1, ._length = 1, ._buffer = &advertised }
  } };
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_proxy (gv, &proxy, &info, DDSI_TYPEID_KIND_COMPLETE, NULL), DDS_RETCODE_OK);
  CU_ASSERT_EQ (proxy, parent);
  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT_EQ (parent->state, DDSI_TYPE_RESOLVED);
  CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, extra, &extra_obj), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (extra->state, DDSI_TYPE_INVALID);
  CU_ASSERT_EQ (parent->state, DDSI_TYPE_RESOLVED);
  ddsi_type_unref_locked (gv, proxy);
  ddsrt_mutex_unlock (&gv->typelib_lock);

  CU_ASSERT_EQ (ddsi_type_ref_proxy (gv, &proxy, &info, DDSI_TYPEID_KIND_COMPLETE, NULL), DDS_RETCODE_BAD_PARAMETER);
  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT_EQ (parent->state, DDSI_TYPE_RESOLVED);
  ddsi_type_unref_locked (gv, parent);
  ddsi_type_unref_locked (gv, extra);
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

static void init_scc_typeid (ddsi_typeid_t *typeid, int32_t length, int32_t index)
{
  memset (typeid, 0, sizeof (*typeid));
  typeid->x._d = DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT;
  typeid->x._u.sc_component_id.sc_component_id._d = DDS_XTypes_EK_COMPLETE;
  typeid->x._u.sc_component_id.sc_component_id._u.hash[0] = 1;
  typeid->x._u.sc_component_id.scc_length = length;
  typeid->x._u.sc_component_id.scc_index = index;
}

static void fill_equivalence_hash (DDS_XTypes_EquivalenceHash hash, uint8_t seed)
{
  for (size_t n = 0; n < sizeof (DDS_XTypes_EquivalenceHash); n++)
    hash[n] = (uint8_t) (seed + n);
}

struct scc_suffix_closure_case {
  ddsi_typeid_t scc_typeid;
  ddsi_typeid_t first_path_typeid;
  ddsi_typeid_t missed_side_typeid;
  struct DDS_XTypes_PlainCollectionHeader collection_header;
  DDS_XTypes_SBound missed_side_bound;
  struct DDS_XTypes_TypeIdentifier first_path_identifier;
  struct DDS_XTypes_TypeIdentifier missed_side_identifier;
  struct DDS_XTypes_TypeIdentifier branch_map_identifier;
  ddsi_typeid_t member_typeid;
  struct DDS_XTypes_CompleteStructMember member;
  struct DDS_XTypes_TypeObject typeobj;
  DDS_XTypes_TypeIdentifierTypeObjectPair pair;
  dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair pairseq;
};

static void init_scc_suffix_closure_case (struct scc_suffix_closure_case *c)
{
  memset (c, 0, sizeof (*c));
  init_scc_typeid (&c->scc_typeid, 1, 1);
  memset (c->scc_typeid.x._u.sc_component_id.sc_component_id._u.hash, 0,
          sizeof (c->scc_typeid.x._u.sc_component_id.sc_component_id._u.hash));

  const uint16_t collection_flags = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_IS_EXTERNAL;
  c->collection_header = (struct DDS_XTypes_PlainCollectionHeader) {
    .equiv_kind = DDS_XTypes_EK_COMPLETE,
    .element_flags = collection_flags
  };
  c->first_path_identifier = (struct DDS_XTypes_TypeIdentifier) {
    ._d = DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL,
    ._u.seq_sdefn = {
      .header = c->collection_header,
      .bound = 1,
      .element_identifier = &c->scc_typeid.x
    }
  };
  c->first_path_typeid = (ddsi_typeid_t) { .x = c->first_path_identifier };
  c->missed_side_bound = 1;
  c->missed_side_identifier = (struct DDS_XTypes_TypeIdentifier) {
    ._d = DDS_XTypes_TI_PLAIN_ARRAY_SMALL,
    ._u.array_sdefn = {
      .header = c->collection_header,
      .array_bound_seq = {
        ._maximum = 1,
        ._length = 1,
        ._buffer = &c->missed_side_bound,
        ._release = false
      },
      .element_identifier = &c->scc_typeid.x
    }
  };
  c->missed_side_typeid = (ddsi_typeid_t) { .x = c->missed_side_identifier };
  c->branch_map_identifier = (struct DDS_XTypes_TypeIdentifier) {
    ._d = DDS_XTypes_TI_PLAIN_MAP_LARGE,
    ._u.map_ldefn = {
      .header = c->collection_header,
      .bound = 1,
      .element_identifier = &c->first_path_identifier,
      .key_flags = collection_flags,
      .key_identifier = &c->missed_side_identifier
    }
  };
  c->member_typeid = (ddsi_typeid_t) { .x = c->branch_map_identifier };

  init_struct_dependency_typeobject (&c->typeobj, &c->member, "SccSuffixClosure", "value", 1, &c->member_typeid);

  DDS_XTypes_EquivalenceHash hash;
  dds_return_t ret = ddsi_typeobj_get_scc_hash (hash, &c->typeobj, 1);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  memcpy (c->scc_typeid.x._u.sc_component_id.sc_component_id._u.hash, hash, sizeof (hash));

  c->pair = (DDS_XTypes_TypeIdentifierTypeObjectPair) {
    .type_identifier = c->scc_typeid.x,
    .type_object = c->typeobj
  };
  c->pairseq = (dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair) {
    ._maximum = 1,
    ._length = 1,
    ._buffer = &c->pair,
    ._release = false
  };
}

struct typeid_compare_case {
  const char *name;
  const ddsi_typeid_t *low;
  const ddsi_typeid_t *mid;
  const ddsi_typeid_t *high;
};

static int cmp_sign (int cmp)
{
  return (cmp > 0) - (cmp < 0);
}

static void assert_cmp_sign (const char *name, int actual, int expected)
{
  const int actual_sign = cmp_sign (actual);
  if (actual_sign != expected)
    tprintf ("typeid compare law %s: got sign %d from %d, expected %d\n",
             name, actual_sign, actual, expected);
  CU_ASSERT_EQ (actual_sign, expected);
}

static void assert_typeid_compare_laws (const struct typeid_compare_case *c)
{
  assert_cmp_sign (c->name, ddsi_typeid_compare (c->low, c->low), 0);
  assert_cmp_sign (c->name, ddsi_typeid_compare (c->mid, c->mid), 0);
  assert_cmp_sign (c->name, ddsi_typeid_compare (c->high, c->high), 0);

  assert_cmp_sign (c->name, ddsi_typeid_compare (c->low, c->mid), -1);
  assert_cmp_sign (c->name, ddsi_typeid_compare (c->mid, c->low), 1);
  assert_cmp_sign (c->name, ddsi_typeid_compare (c->mid, c->high), -1);
  assert_cmp_sign (c->name, ddsi_typeid_compare (c->high, c->mid), 1);
  assert_cmp_sign (c->name, ddsi_typeid_compare (c->low, c->high), -1);
  assert_cmp_sign (c->name, ddsi_typeid_compare (c->high, c->low), 1);
}

CU_Test (ddsc_typewrap, scc_identifier_hashes_slot_and_component_identity)
{
  ddsi_typeid_t slot1, slot2, different_length, different_component;
  init_scc_typeid (&slot1, 2, 1);
  fill_equivalence_hash (slot1.x._u.sc_component_id.sc_component_id._u.hash, 0x10);
  slot2 = slot1;
  slot2.x._u.sc_component_id.scc_index = 2;
  different_length = slot1;
  different_length.x._u.sc_component_id.scc_length = 3;
  different_component = slot1;
  different_component.x._u.sc_component_id.sc_component_id._u.hash[0] ^= 0x80;

  CU_ASSERT_NEQ (ddsi_typeid_compare (&slot1, &slot2), 0);
  CU_ASSERT_NEQ (ddsi_typeid_hash (&slot1), ddsi_typeid_hash (&slot2));
  CU_ASSERT (ddsi_type_scc_id_same_component_impl (
    &slot1.x._u.sc_component_id, &slot2.x._u.sc_component_id));
  CU_ASSERT_EQ (ddsi_type_scc_id_component_hash_impl (&slot1.x._u.sc_component_id),
                ddsi_type_scc_id_component_hash_impl (&slot2.x._u.sc_component_id));

  CU_ASSERT (!ddsi_type_scc_id_same_component_impl (
    &slot1.x._u.sc_component_id, &different_length.x._u.sc_component_id));
  CU_ASSERT (!ddsi_type_scc_id_same_component_impl (
    &slot1.x._u.sc_component_id, &different_component.x._u.sc_component_id));
}

CU_Test (ddsc_typewrap, equivalence_hash_getter_handles_scc_identifier)
{
  ddsi_typeid_t scc_typeid;
  DDS_XTypes_EquivalenceHash expected_scc_hash, actual_hash;
  init_scc_typeid (&scc_typeid, 2, 1);
  fill_equivalence_hash (expected_scc_hash, 0x20);
  memcpy (scc_typeid.x._u.sc_component_id.sc_component_id._u.hash,
          expected_scc_hash, sizeof (expected_scc_hash));
  ddsi_typeid_get_equivalence_hash (&scc_typeid, &actual_hash);
  CU_ASSERT_MEMEQ (&actual_hash, sizeof (actual_hash), &expected_scc_hash, sizeof (expected_scc_hash));

  ddsi_typeid_t complete_typeid = { .x = { ._d = DDS_XTypes_EK_COMPLETE } };
  DDS_XTypes_EquivalenceHash expected_complete_hash;
  fill_equivalence_hash (expected_complete_hash, 0x40);
  memcpy (complete_typeid.x._u.equivalence_hash,
          expected_complete_hash, sizeof (expected_complete_hash));
  ddsi_typeid_get_equivalence_hash (&complete_typeid, &actual_hash);
  CU_ASSERT_MEMEQ (&actual_hash, sizeof (actual_hash), &expected_complete_hash, sizeof (expected_complete_hash));
}

CU_Test (ddsc_typewrap, scc_identifier_bounds, .init = typewrap_init, .fini = typewrap_fini)
{
  ddsi_typeid_t typeid;
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type *type = NULL;

  ddsrt_mutex_lock (&gv->typelib_lock);
  init_scc_typeid (&typeid, 0, 1);
  const dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair pairs = { 0 };
  bool complete = true;
  dds_return_t ret = ddsi_type_add_scc_typeobjs_locked (gv, &pairs, &typeid.x, false, &complete);
  CU_ASSERT_EQ (ret, DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT (!complete);

  init_scc_typeid (&typeid, 1, 2);
  ret = ddsi_type_ref_id_locked (gv, &type, &typeid);
  CU_ASSERT_EQ (ret, DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (type, NULL);

  init_scc_typeid (&typeid, 101, 1);
  ret = ddsi_type_ref_id_locked (gv, &type, &typeid);
  CU_ASSERT_EQ (ret, DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (type, NULL);

  init_scc_typeid (&typeid, 2, 1);
  ret = ddsi_type_ref_id_locked (gv, &type, &typeid);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  CU_ASSERT_NEQ_FATAL (type, NULL);
  CU_ASSERT_NEQ_FATAL (type->scc, NULL);
  CU_ASSERT_EQ (type->scc->n_wire_types, 2);
  CU_ASSERT_FATAL (type->scc->types[0] == type);
  CU_ASSERT_EQ (type->scc->types[1], NULL);

  struct DDS_XTypes_CompleteStructMember member;
  struct DDS_XTypes_TypeObject typeobj;
  const ddsi_typeid_t int32_typeid = { .x = { ._d = DDS_XTypes_TK_INT32 } };
  init_struct_dependency_typeobject (&typeobj, &member, "IncompleteScc", "value", 1, &int32_typeid);
  ret = ddsi_type_add_typeobj (gv, type, &typeobj);
  CU_ASSERT_EQ (ret, DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (type->state, DDSI_TYPE_UNRESOLVED);

  ddsi_type_unref_locked (gv, type);
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

/* An SCCIdentifier (scc_index 0) names a component, a member id (1 to
   scc_length) a type in it. Type records and component imports exist only
   for members. */
CU_Test (ddsc_typewrap, scc_identifier_not_a_member, .init = typewrap_init, .fini = typewrap_fini)
{
  static const struct { int32_t length, index; bool member, identifier; } cases[] = {
    { 2, 0, false, true }, { 2, 1, true, false }, { 2, 2, true, false }, { 2, 3, false, false },
    { 2, -1, false, false }, { 0, 0, false, false }, { 100, 0, false, true }, { 101, 0, false, false }
  };
  for (size_t n = 0; n < sizeof (cases) / sizeof (cases[0]); n++)
  {
    ddsi_typeid_t typeid;
    init_scc_typeid (&typeid, cases[n].length, cases[n].index);
    const struct DDS_XTypes_StronglyConnectedComponentId *id = &typeid.x._u.sc_component_id;
    CU_ASSERT_EQ (ddsi_type_scc_id_is_valid_impl (id), cases[n].member);
    CU_ASSERT_EQ (ddsi_type_scc_identifier_is_valid_impl (id), cases[n].identifier);
    CU_ASSERT_EQ (ddsi_type_scc_ref_is_valid_impl (id), cases[n].member || cases[n].identifier);
  }
  ddsi_typeid_t typeid;
  init_scc_typeid (&typeid, 2, 0);
  typeid.x._u.sc_component_id.sc_component_id._d = DDS_XTypes_EK_BOTH;
  CU_ASSERT (!ddsi_type_scc_identifier_is_valid_impl (&typeid.x._u.sc_component_id));

  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type *type = NULL;
  init_scc_typeid (&typeid, 2, 0);
  ddsrt_mutex_lock (&gv->typelib_lock);
  const dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair pairs = { 0 };
  bool complete = true;
  dds_return_t ret = ddsi_type_add_scc_typeobjs_locked (gv, &pairs, &typeid.x, false, &complete);
  CU_ASSERT_EQ (ret, DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT (!complete);
  ret = ddsi_type_ref_id_locked (gv, &type, &typeid);
  CU_ASSERT_EQ (ret, DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (type, NULL);
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typelib));
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

/* The members of a component share it whichever of them exist, and the
   component is gone once none do */
CU_Test (ddsc_typewrap, scc_members_share_component, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  ddsi_typeid_t ids[3];
  struct ddsi_type *types[3] = { NULL, NULL, NULL };
  for (int32_t n = 0; n < 3; n++)
    init_scc_typeid (&ids[n], 3, n + 1);
  ddsrt_mutex_lock (&gv->typelib_lock);
  /* the last one first, then the first: found through the last one */
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &types[2], &ids[2]), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &types[0], &ids[0]), DDS_RETCODE_OK);
  CU_ASSERT_NEQ_FATAL (types[2]->scc, NULL);
  CU_ASSERT_EQ (types[0]->scc, types[2]->scc);
  /* without the last one, the middle one is found through the first */
  ddsi_type_unref_locked (gv, types[2]);
  types[2] = NULL;
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &types[1], &ids[1]), DDS_RETCODE_OK);
  CU_ASSERT_NEQ_FATAL (types[0]->scc, NULL);
  CU_ASSERT_EQ (types[1]->scc, types[0]->scc);
  struct ddsi_type_scc * const scc = types[0]->scc;
  CU_ASSERT_EQ (scc->types[0], types[0]);
  CU_ASSERT_EQ (scc->types[1], types[1]);
  CU_ASSERT_EQ (scc->types[2], NULL);
  ddsi_type_unref_locked (gv, types[0]);
  CU_ASSERT_EQ (scc->types[0], NULL);
  CU_ASSERT_EQ (types[1]->scc, scc);
  /* and once none exist, a new one gets a new component */
  ddsi_type_unref_locked (gv, types[1]);
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typelib));
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &types[1], &ids[1]), DDS_RETCODE_OK);
  CU_ASSERT_NEQ (types[1]->scc, NULL);
  CU_ASSERT_EQ (types[1]->scc->types[1], types[1]);
  ddsi_type_unref_locked (gv, types[1]);
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typelib));
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

/* Replaces the hash of component ID in references to its own members by
   zeros, as the TypeObjects are when their hash is computed */
static void zero_own_scc_hash (struct DDS_XTypes_TypeIdentifier *ti, const struct DDS_XTypes_StronglyConnectedComponentId *id)
{
  switch (ti->_d)
  {
    case DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT:
      if (ddsi_typeobject_hashid_equal_impl (&ti->_u.sc_component_id.sc_component_id, &id->sc_component_id))
        memset (ti->_u.sc_component_id.sc_component_id._u.hash, 0, sizeof (ti->_u.sc_component_id.sc_component_id._u.hash));
      break;
    case DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL:
      zero_own_scc_hash (ti->_u.seq_sdefn.element_identifier, id);
      break;
    case DDS_XTypes_TI_PLAIN_SEQUENCE_LARGE:
      zero_own_scc_hash (ti->_u.seq_ldefn.element_identifier, id);
      break;
    default:
      break;
  }
}

/* Gets the TypeObjects of the members of the SCC of TOPIC's type of kind
   KIND in index order, as they are hashed. Only for components of structs,
   which is all RecursiveVectors.idl has. */
static uint32_t get_scc_hash_input (dds_entity_t topic, ddsi_typeid_kind_t kind, struct DDS_XTypes_StronglyConnectedComponentId *id, dds_typeobj_t *tos[], struct DDS_XTypes_TypeObject *objs)
{
  dds_typeinfo_t *type_info;
  dds_return_t ret = dds_get_typeinfo (topic, &type_info);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  const ddsi_typeid_t *root = (kind == DDSI_TYPEID_KIND_MINIMAL) ? ddsi_typeinfo_minimal_typeid (type_info) : ddsi_typeinfo_complete_typeid (type_info);
  CU_ASSERT_EQ_FATAL (root->x._d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
  *id = root->x._u.sc_component_id;
  const uint32_t n = (uint32_t) id->scc_length;
  for (uint32_t i = 0; i < n; i++)
  {
    ddsi_typeid_t member = *root;
    member.x._u.sc_component_id.scc_index = (int32_t) i + 1;
    ret = dds_get_typeobj (topic, (dds_typeid_t *) &member, 0, &tos[i]);
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
    objs[i] = ((struct ddsi_typeobj *) tos[i])->x;
    if (kind == DDSI_TYPEID_KIND_MINIMAL)
    {
      struct DDS_XTypes_MinimalStructMemberSeq *ms = &objs[i]._u.minimal._u.struct_type.member_seq;
      for (uint32_t m = 0; m < ms->_length; m++)
        zero_own_scc_hash (&ms->_buffer[m].common.member_type_id, id);
    }
    else
    {
      struct DDS_XTypes_CompleteStructMemberSeq *ms = &objs[i]._u.complete._u.struct_type.member_seq;
      for (uint32_t m = 0; m < ms->_length; m++)
        zero_own_scc_hash (&ms->_buffer[m].common.member_type_id, id);
    }
  }
  dds_free_typeinfo (type_info);
  return n;
}

/* The identifiers of recursive types are as in XTypes 1.3 7.3.4.9.2, with
   the DHEADER of the TypeObjectSeq in the hash. These are fixed values: if
   idlc and the library would both change, the derived tests would not
   notice. The library's hash function is checked on the TypeObjects too, so
   that a failure shows which of the two is wrong. */
CU_Test (ddsc_typewrap, scc_hash_rule12_vectors, .init = typewrap_init, .fini = typewrap_fini)
{
  static const struct { const dds_topic_descriptor_t *desc; const struct recursive_vector *v; } cases[] = {
    { &M_TreeNode_desc, &recursive_vector_treenode },
    { &M_A_desc, &recursive_vector_a }
  };
  for (size_t c = 0; c < sizeof (cases) / sizeof (cases[0]); c++)
  {
    dds_entity_t topic = dds_create_topic (typewrap_participant, cases[c].desc, cases[c].v->type_name, NULL, NULL);
    CU_ASSERT_GT_FATAL (topic, 0);
    for (int k = 0; k < 2; k++)
    {
      const ddsi_typeid_kind_t kind = k ? DDSI_TYPEID_KIND_COMPLETE : DDSI_TYPEID_KIND_MINIMAL;
      const uint8_t *expected = k ? cases[c].v->complete : cases[c].v->minimal;
      struct DDS_XTypes_StronglyConnectedComponentId id;
      dds_typeobj_t *tos[2];
      struct DDS_XTypes_TypeObject objs[2];
      const uint32_t n = get_scc_hash_input (topic, kind, &id, tos, objs);
      CU_ASSERT_EQ (id.sc_component_id._d, k ? DDS_XTypes_EK_COMPLETE : DDS_XTypes_EK_MINIMAL);
      CU_ASSERT_EQ (id.scc_length, cases[c].v->scc_length);
      CU_ASSERT_EQ (id.scc_index, cases[c].v->scc_index);
      CU_ASSERT_EQ (memcmp (id.sc_component_id._u.hash, expected, 14), 0);

      DDS_XTypes_EquivalenceHash hash;
      CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_scc_hash (hash, objs, n), DDS_RETCODE_OK);
      CU_ASSERT_EQ (memcmp (hash, expected, 14), 0);
      for (uint32_t i = 0; i < n; i++)
        dds_free_typeobj (tos[i]);
    }
  }
}

/* The serialized TypeObjectSeq starts with the DHEADER, the size of the rest
   of it, and then the length, both little-endian whatever the host is */
CU_Test (ddsc_typewrap, scc_seq_serialize_layout, .init = typewrap_init, .fini = typewrap_fini)
{
  static const struct { const dds_topic_descriptor_t *desc; const struct recursive_vector *v; } cases[] = {
    { &M_TreeNode_desc, &recursive_vector_treenode },
    { &M_A_desc, &recursive_vector_a }
  };
  for (size_t c = 0; c < sizeof (cases) / sizeof (cases[0]); c++)
  {
    dds_entity_t topic = dds_create_topic (typewrap_participant, cases[c].desc, cases[c].v->type_name, NULL, NULL);
    CU_ASSERT_GT_FATAL (topic, 0);
    for (int k = 0; k < 2; k++)
    {
      const ddsi_typeid_kind_t kind = k ? DDSI_TYPEID_KIND_COMPLETE : DDSI_TYPEID_KIND_MINIMAL;
      struct DDS_XTypes_StronglyConnectedComponentId id;
      dds_typeobj_t *tos[2];
      struct DDS_XTypes_TypeObject objs[2];
      const uint32_t n = get_scc_hash_input (topic, kind, &id, tos, objs);
      const struct DDS_XTypes_TypeObject *ptrs[2] = { &objs[0], &objs[1] };
      dds_ostreamLE_t os;
      CU_ASSERT_FATAL (ddsi_typeobj_seq_serializeLE (&os, &dds_cdrstream_default_allocator, ptrs, n));
      const unsigned char *b = (const unsigned char *) os.x.m_buffer;
      const uint32_t total = os.x.m_index;
      CU_ASSERT_EQ (total, k ? cases[c].v->complete_seq_size : cases[c].v->minimal_seq_size);
      const uint32_t dheader = (uint32_t) b[0] | ((uint32_t) b[1] << 8) | ((uint32_t) b[2] << 16) | ((uint32_t) b[3] << 24);
      const uint32_t length = (uint32_t) b[4] | ((uint32_t) b[5] << 8) | ((uint32_t) b[6] << 16) | ((uint32_t) b[7] << 24);
      CU_ASSERT_EQ (dheader, total - 4);
      CU_ASSERT_EQ (length, n);

      /* The hash is that of exactly these bytes */
      DDS_XTypes_EquivalenceHash hash;
      unsigned char md5[16];
      ddsrt_md5_state_t st;
      ddsrt_md5_init (&st);
      ddsrt_md5_append (&st, b, total);
      ddsrt_md5_finish (&st, md5);
      CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_scc_hash (hash, objs, n), DDS_RETCODE_OK);
      CU_ASSERT_EQ (memcmp (hash, md5, 14), 0);

      dds_ostreamLE_fini (&os, &dds_cdrstream_default_allocator);
      for (uint32_t i = 0; i < n; i++)
        dds_free_typeobj (tos[i]);
    }
  }

  /* An empty sequence is just the two words */
  dds_ostreamLE_t os;
  CU_ASSERT_FATAL (ddsi_typeobj_seq_serializeLE (&os, &dds_cdrstream_default_allocator, NULL, 0));
  static const unsigned char empty[] = { 4, 0, 0, 0, 0, 0, 0, 0 };
  CU_ASSERT_EQ (os.x.m_index, sizeof (empty));
  CU_ASSERT_EQ (memcmp (os.x.m_buffer, empty, sizeof (empty)), 0);
  dds_ostreamLE_fini (&os, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_typewrap, scc_component_must_be_strongly_connected, .init = typewrap_init, .fini = typewrap_fini)
{
  const ddsi_typeid_t int32_typeid = { .x = { ._d = DDS_XTypes_TK_INT32 } };
  ddsi_typeid_t scc_ref_typeid = {
    .x = {
      ._d = DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT,
      ._u.sc_component_id = {
        .sc_component_id = { ._d = DDS_XTypes_EK_COMPLETE },
        .scc_length = 2,
        .scc_index = 2
      }
    }
  };
  struct DDS_XTypes_CompleteStructMember member_a, member_b;
  struct DDS_XTypes_TypeObject typeobjs[2];
  init_struct_dependency_typeobject (&typeobjs[0], &member_a, "SccButNotStrongA", "next", 1, &scc_ref_typeid);
  init_struct_dependency_typeobject (&typeobjs[1], &member_b, "SccButIndependentB", "value", 1, &int32_typeid);

  DDS_XTypes_EquivalenceHash hash;
  dds_return_t ret = ddsi_typeobj_get_scc_hash (hash, typeobjs, 2);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  memcpy (member_a.common.member_type_id._u.sc_component_id.sc_component_id._u.hash, hash, sizeof (hash));

  DDS_XTypes_TypeIdentifierTypeObjectPair pairs[2] = { 0 };
  dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair pairseq = {
    ._maximum = 2,
    ._length = 2,
    ._buffer = pairs,
    ._release = false
  };
  for (uint32_t n = 0; n < 2; n++)
  {
    pairs[n].type_identifier._d = DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT;
    pairs[n].type_identifier._u.sc_component_id.sc_component_id._d = DDS_XTypes_EK_COMPLETE;
    memcpy (pairs[n].type_identifier._u.sc_component_id.sc_component_id._u.hash, hash, sizeof (hash));
    pairs[n].type_identifier._u.sc_component_id.scc_length = 2;
    pairs[n].type_identifier._u.sc_component_id.scc_index = (int32_t) n + 1;
    pairs[n].type_object = typeobjs[n];
  }

  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  bool complete = false;
  ddsrt_mutex_lock (&gv->typelib_lock);
  ret = ddsi_type_add_scc_typeobjs_locked (gv, &pairseq, &pairs[0].type_identifier, true, &complete);
  CU_ASSERT_EQ (ret, DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT (!complete);
  CU_ASSERT_EQ (ddsi_type_lookup_locked_impl (gv, &pairs[0].type_identifier), NULL);
  CU_ASSERT_EQ (ddsi_type_lookup_locked_impl (gv, &pairs[1].type_identifier), NULL);
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

CU_TheoryDataPoints (ddsc_typewrap, mismatching_typeid_dependencies) = {
  CU_DataPoints (bool, false, true)
};

CU_Theory ((bool cycle), ddsc_typewrap, mismatching_typeid_dependencies, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  ddsi_typeid_t a_id, b_id, integer = { .x = { ._d = DDS_XTypes_TK_INT32 } };
  init_test_hash_id (&a_id, 1);
  init_test_hash_id (&b_id, 2);
  struct DDS_XTypes_TypeObject a_obj, b_obj;
  struct DDS_XTypes_CompleteStructMember a_member, b_member;
  init_struct_dependency_typeobject (&a_obj, &a_member, "A", "b", 1, &b_id);
  init_struct_dependency_typeobject (&b_obj, &b_member, "B", "value", 1, cycle ? &a_id : &integer);
  b_member.common.member_flags |= DDS_XTypes_IS_OPTIONAL;

  ddsrt_mutex_lock (&gv->typelib_lock);
  const bool saved = gv->config.allow_mismatching_typeid;
  gv->config.allow_mismatching_typeid = true;
  struct ddsi_type *a, *b;
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &a, &a_id), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &b, &b_id), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, a, &a_obj), DDS_RETCODE_OK);
  CU_ASSERT_EQ (a->state, DDSI_TYPE_PARTIAL_RESOLVED);
  CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, b, &b_obj), cycle ? DDS_RETCODE_BAD_PARAMETER : DDS_RETCODE_OK);
  CU_ASSERT_EQ (a->state, cycle ? DDSI_TYPE_INVALID : DDSI_TYPE_RESOLVED);
  CU_ASSERT_EQ (b->state, a->state);
  ddsi_type_unref_locked (gv, a);
  ddsi_type_unref_locked (gv, b);
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typelib));
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typedeps));
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typedeps_reverse));
  gv->config.allow_mismatching_typeid = saved;
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

CU_TheoryDataPoints (ddsc_typewrap, scc_import_closes_suffix_cycles) = {
  CU_DataPoints (bool, false, true)
};

CU_Theory ((bool allow_mismatching_typeid), ddsc_typewrap, scc_import_closes_suffix_cycles, .init = typewrap_init, .fini = typewrap_fini)
{
  struct scc_suffix_closure_case c;
  init_scc_suffix_closure_case (&c);

  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type *type = NULL;
  struct ddsi_type *first_path_type = NULL;
  struct ddsi_type *missed_side_type = NULL;
  bool complete = false;
  ddsrt_mutex_lock (&gv->typelib_lock);
  const bool saved = gv->config.allow_mismatching_typeid;
  gv->config.allow_mismatching_typeid = allow_mismatching_typeid;
  dds_return_t ret = ddsi_type_ref_id_locked (gv, &type, &c.scc_typeid);
  CU_ASSERT_EQ (ret, DDS_RETCODE_OK);
  CU_ASSERT_NEQ (type, NULL);
  ret = ddsi_type_ref_id_locked (gv, &first_path_type, &c.first_path_typeid);
  CU_ASSERT_EQ (ret, DDS_RETCODE_OK);
  CU_ASSERT_NEQ (first_path_type, NULL);
  ret = ddsi_type_ref_id_locked (gv, &missed_side_type, &c.missed_side_typeid);
  CU_ASSERT_EQ (ret, DDS_RETCODE_OK);
  CU_ASSERT_NEQ (missed_side_type, NULL);
  if (first_path_type != NULL)
  {
    /* Pre-creating the side branches should only install branch -> SCC; if
       either is already in the SCC, the import below no longer tests suffix
       closure from the branch-map dependency. */
    CU_ASSERT_EQ (first_path_type->scc, NULL);
  }
  if (missed_side_type != NULL)
    CU_ASSERT_EQ (missed_side_type->scc, NULL);
  if (type != NULL && first_path_type != NULL && missed_side_type != NULL)
  {
    ret = ddsi_type_add_scc_typeobjs_locked (gv, &c.pairseq, &c.pair.type_identifier, true, &complete);
    CU_ASSERT_EQ (ret, DDS_RETCODE_OK);
    CU_ASSERT_EQ (complete, true);
    CU_ASSERT_NEQ (type->scc, NULL);
    if (type->scc != NULL)
      CU_ASSERT_EQ (type->scc->n_types, 4u);
  }
  ddsi_type_unref_locked (gv, missed_side_type);
  ddsi_type_unref_locked (gv, first_path_type);
  ddsi_type_unref_locked (gv, type);
  CU_ASSERT_EQ (ddsrt_avl_is_empty (&gv->typelib), true);
  CU_ASSERT_EQ (ddsrt_avl_is_empty (&gv->typedeps), true);
  CU_ASSERT_EQ (ddsrt_avl_is_empty (&gv->typedeps_reverse), true);
  gv->config.allow_mismatching_typeid = saved;
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

CU_Test (ddsc_typewrap, scc_import_rolls_back_suffix_cycle_on_realloc_failure, .init = typewrap_init, .fini = typewrap_fini)
{
  struct scc_suffix_closure_case c;
  init_scc_suffix_closure_case (&c);

  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type *type = NULL;
  struct ddsi_type *first_path_type = NULL;
  struct ddsi_type *missed_side_type = NULL;
  bool complete = false;
  ddsrt_mutex_lock (&gv->typelib_lock);
  dds_return_t ret = ddsi_type_ref_id_locked (gv, &type, &c.scc_typeid);
  CU_ASSERT_EQ (ret, DDS_RETCODE_OK);
  CU_ASSERT_NEQ (type, NULL);
  ret = ddsi_type_ref_id_locked (gv, &first_path_type, &c.first_path_typeid);
  CU_ASSERT_EQ (ret, DDS_RETCODE_OK);
  CU_ASSERT_NEQ (first_path_type, NULL);
  ret = ddsi_type_ref_id_locked (gv, &missed_side_type, &c.missed_side_typeid);
  CU_ASSERT_EQ (ret, DDS_RETCODE_OK);
  CU_ASSERT_NEQ (missed_side_type, NULL);
  if (first_path_type != NULL)
  {
    /* Pre-creating the side branches should only install branch -> SCC; if
       either is already in the SCC, the import below no longer tests suffix
       closure from the branch-map dependency. */
    CU_ASSERT_EQ (first_path_type->scc, NULL);
  }
  if (missed_side_type != NULL)
    CU_ASSERT_EQ (missed_side_type->scc, NULL);
  if (type != NULL && first_path_type != NULL && missed_side_type != NULL)
  {
    CU_ASSERT_NEQ (type->scc, NULL);
    if (type->scc != NULL)
      CU_ASSERT_EQ (type->scc->n_types, 1u);

    install_realloc_failure (4 * sizeof (struct ddsi_type *));
    ret = ddsi_type_add_scc_typeobjs_locked (gv, &c.pairseq, &c.pair.type_identifier, true, &complete);
    restore_allocator ();

    CU_ASSERT_EQ (ret, DDS_RETCODE_OUT_OF_RESOURCES);
    CU_ASSERT_EQ (complete, true);
    CU_ASSERT_NEQ (type->scc, NULL);
    if (type->scc != NULL)
    {
      CU_ASSERT_EQ (type->scc->n_types, 1u);
      CU_ASSERT_EQ (type->scc->types[0], type);
    }
    CU_ASSERT_EQ (type->state, DDSI_TYPE_UNRESOLVED);
    ret = ddsi_type_add_scc_typeobjs_locked (gv, &c.pairseq, &c.pair.type_identifier, true, &complete);
    CU_ASSERT_EQ (ret, DDS_RETCODE_OK);
    CU_ASSERT_EQ (type->state, DDSI_TYPE_RESOLVED);
  }
  ddsi_type_unref_locked (gv, missed_side_type);
  ddsi_type_unref_locked (gv, first_path_type);
  ddsi_type_unref_locked (gv, type);
  CU_ASSERT_EQ (ddsrt_avl_is_empty (&gv->typelib), true);
  CU_ASSERT_EQ (ddsrt_avl_is_empty (&gv->typedeps), true);
  CU_ASSERT_EQ (ddsrt_avl_is_empty (&gv->typedeps_reverse), true);
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

/* A recursive type of a single struct S, of which the members refer to S
   through plain collections and possibly through an alias A outside its
   component (the type identifier of which then does not match its type
   object). With the alias, S also refers to itself, through a sequence or
   through an optional member. */
struct scc_suffix_case {
  struct DDS_XTypes_TypeIdentifier self, int32;
  struct DDS_XTypes_TypeIdentifier seq_s, map_seq_s, seq_seq_s, seq_int32, arr_s, seq_a;
  ddsi_typeid_t alias_id;
  struct DDS_XTypes_TypeObject alias_obj;
  struct DDS_XTypes_CompleteStructMember members[4];
  struct DDS_XTypes_TypeObject obj;
  DDS_XTypes_TypeIdentifierTypeObjectPair pair;
  dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair pairseq;
};

static struct DDS_XTypes_TypeIdentifier plain_seq (const struct DDS_XTypes_TypeIdentifier *element)
{
  return (struct DDS_XTypes_TypeIdentifier) {
    ._d = DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL,
    ._u.seq_sdefn = {
      .header = { .equiv_kind = DDS_XTypes_EK_COMPLETE, .element_flags = DDS_XTypes_TRY_CONSTRUCT1 },
      .bound = 0,
      .element_identifier = (struct DDS_XTypes_TypeIdentifier *) element
    }
  };
}

enum scc_suffix_shape {
  SCC_SUFFIX_MAPS,          /* map<int32, sequence<S>>, sequence<sequence<S>>, sequence<int32> */
  SCC_SUFFIX_ALIAS,         /* sequence<A>, sequence<S> */
  SCC_SUFFIX_ALIAS_OPTIONAL /* sequence<A>, @optional S */
};

static void init_scc_suffix_case (struct scc_suffix_case *c, enum scc_suffix_shape shape)
{
  const bool with_alias = (shape != SCC_SUFFIX_MAPS);
  static DDS_XTypes_SBound arr_bound = 2;
  memset (c, 0, sizeof (*c));
  c->self._d = DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT;
  c->self._u.sc_component_id.sc_component_id._d = DDS_XTypes_EK_COMPLETE;
  c->self._u.sc_component_id.scc_length = 1;
  c->self._u.sc_component_id.scc_index = 1;
  c->int32._d = DDS_XTypes_TK_INT32;
  c->seq_s = plain_seq (&c->self);
  c->seq_seq_s = plain_seq (&c->seq_s);
  c->seq_int32 = plain_seq (&c->int32);
  c->seq_int32._u.seq_sdefn.header.equiv_kind = DDS_XTypes_EK_BOTH;
  c->map_seq_s = (struct DDS_XTypes_TypeIdentifier) {
    ._d = DDS_XTypes_TI_PLAIN_MAP_SMALL,
    ._u.map_sdefn = {
      .header = { .equiv_kind = DDS_XTypes_EK_COMPLETE, .element_flags = DDS_XTypes_TRY_CONSTRUCT1 },
      .bound = 0,
      .element_identifier = &c->seq_s,
      .key_flags = DDS_XTypes_TRY_CONSTRUCT1,
      .key_identifier = &c->int32
    }
  };
  c->arr_s = (struct DDS_XTypes_TypeIdentifier) {
    ._d = DDS_XTypes_TI_PLAIN_ARRAY_SMALL,
    ._u.array_sdefn = {
      .header = { .equiv_kind = DDS_XTypes_EK_COMPLETE, .element_flags = DDS_XTypes_TRY_CONSTRUCT1 },
      .array_bound_seq = { ._maximum = 1, ._length = 1, ._buffer = &arr_bound, ._release = false },
      .element_identifier = &c->self
    }
  };

  uint32_t n = 0;
  if (with_alias)
  {
    init_test_hash_id (&c->alias_id, 7);
    c->seq_a = plain_seq (&c->alias_id.x);
    c->alias_obj._d = DDS_XTypes_EK_COMPLETE;
    c->alias_obj._u.complete._d = DDS_XTypes_TK_ALIAS;
    ddsrt_strlcpy (c->alias_obj._u.complete._u.alias_type.header.detail.type_name, "A",
        sizeof (c->alias_obj._u.complete._u.alias_type.header.detail.type_name));
    c->members[n++].common.member_type_id = c->seq_a;
    /* it must refer to itself without A, too, for A need not be known */
    c->members[n++].common.member_type_id = (shape == SCC_SUFFIX_ALIAS_OPTIONAL) ? c->self : c->seq_s;
  }
  else
  {
    c->members[n++].common.member_type_id = c->map_seq_s;
    c->members[n++].common.member_type_id = c->seq_seq_s;
    c->members[n++].common.member_type_id = c->seq_int32;
  }
  for (uint32_t i = 0; i < n; i++)
  {
    c->members[i].common.member_id = i;
    c->members[i].common.member_flags = DDS_XTypes_TRY_CONSTRUCT1;
    if (shape == SCC_SUFFIX_ALIAS_OPTIONAL && i == 1)
      c->members[i].common.member_flags |= DDS_XTypes_IS_OPTIONAL;
    (void) snprintf (c->members[i].detail.name, sizeof (c->members[i].detail.name), "m%"PRIu32, i);
  }
  c->obj._d = DDS_XTypes_EK_COMPLETE;
  c->obj._u.complete._d = DDS_XTypes_TK_STRUCTURE;
  c->obj._u.complete._u.struct_type.struct_flags = DDS_XTypes_IS_FINAL;
  c->obj._u.complete._u.struct_type.member_seq = (DDS_XTypes_CompleteStructMemberSeq) { ._maximum = n, ._length = n, ._buffer = c->members, ._release = false };
  ddsrt_strlcpy (c->obj._u.complete._u.struct_type.header.detail.type_name, "S",
      sizeof (c->obj._u.complete._u.struct_type.header.detail.type_name));

  /* The hash is over the type objects with the references to the component
     itself without a hash, and those refer to c->self */
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_scc_hash (c->self._u.sc_component_id.sc_component_id._u.hash, &c->obj, 1), DDS_RETCODE_OK);
  c->pair.type_identifier = c->self;
  if (shape == SCC_SUFFIX_ALIAS_OPTIONAL)
    c->members[1].common.member_type_id = c->self;
  if (with_alias)
    c->alias_obj._u.complete._u.alias_type.body.common.related_type = c->self;
  c->pair.type_object = c->obj;
  c->pairseq = (dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair) { ._maximum = 1, ._length = 1, ._buffer = &c->pair, ._release = false };
}

static struct ddsi_type *lookup_tid (struct ddsi_domaingv *gv, const struct DDS_XTypes_TypeIdentifier *tid)
{
  ddsi_typeid_t id = { .x = *tid };
  return ddsi_type_lookup_locked (gv, &id);
}

static void check_typelib_empty (struct ddsi_domaingv *gv)
{
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typelib));
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typedeps));
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typedeps_reverse));
}

/* The collections on cycles through S are in its component, also through a
   map and nested collections, and others are not */
static void check_scc_suffix_types (struct ddsi_domaingv *gv, const struct scc_suffix_case *c, const struct ddsi_type *type)
{
  CU_ASSERT_EQ_FATAL (type->state, DDSI_TYPE_RESOLVED);
  CU_ASSERT_NEQ_FATAL (type->scc, NULL);
  CU_ASSERT (type->scc->active);
  CU_ASSERT_EQ (type->scc->n_types, 4u);
  const struct DDS_XTypes_TypeIdentifier *in[] = { &c->seq_s, &c->map_seq_s, &c->seq_seq_s };
  for (size_t i = 0; i < sizeof (in) / sizeof (in[0]); i++)
  {
    const struct ddsi_type *t = lookup_tid (gv, in[i]);
    CU_ASSERT_NEQ_FATAL (t, NULL);
    CU_ASSERT_EQ (t->scc, type->scc);
    CU_ASSERT_EQ (t->state, DDSI_TYPE_RESOLVED);
  }
  const struct ddsi_type *t = lookup_tid (gv, &c->seq_int32);
  CU_ASSERT_NEQ_FATAL (t, NULL);
  CU_ASSERT_EQ (t->scc, NULL);
}

CU_Test (ddsc_typewrap, scc_suffix_types_through_maps, .init = typewrap_init, .fini = typewrap_fini)
{
  struct scc_suffix_case c;
  init_scc_suffix_case (&c, SCC_SUFFIX_MAPS);
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type *type = NULL;
  bool complete = false;
  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &type, &(ddsi_typeid_t) { .x = c.self }), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsi_type_add_scc_typeobjs_locked (gv, &c.pairseq, &c.self, true, &complete), DDS_RETCODE_OK);
  CU_ASSERT (complete);
  check_scc_suffix_types (gv, &c, type);
  ddsi_type_unref_locked (gv, type);
  check_typelib_empty (gv);
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

CU_Test (ddsc_typewrap, scc_suffix_types_search_out_of_resources, .init = typewrap_init, .fini = typewrap_fini)
{
  struct scc_suffix_case c;
  init_scc_suffix_case (&c, SCC_SUFFIX_MAPS);
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type *type = NULL;
  bool complete = false;
  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &type, &(ddsi_typeid_t) { .x = c.self }), DDS_RETCODE_OK);
  /* the first allocation of the list of types visited in looking for the
     suffix types */
  install_realloc_failure (16 * sizeof (struct ddsi_type *));
  dds_return_t ret = ddsi_type_add_scc_typeobjs_locked (gv, &c.pairseq, &c.self, true, &complete);
  restore_allocator ();
  CU_ASSERT_EQ (ret, DDS_RETCODE_OUT_OF_RESOURCES);
  CU_ASSERT_EQ (type->state, DDSI_TYPE_UNRESOLVED);
  CU_ASSERT_NEQ_FATAL (type->scc, NULL);
  CU_ASSERT_EQ (type->scc->n_types, 1u);
  CU_ASSERT_EQ (lookup_tid (gv, &c.seq_s), NULL);
  CU_ASSERT_EQ (lookup_tid (gv, &c.map_seq_s), NULL);
  /* and it can be retried */
  CU_ASSERT_EQ (ddsi_type_add_scc_typeobjs_locked (gv, &c.pairseq, &c.self, true, &complete), DDS_RETCODE_OK);
  check_scc_suffix_types (gv, &c, type);
  ddsi_type_unref_locked (gv, type);
  check_typelib_empty (gv);
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

/* An active component can no longer get suffix types */
CU_Test (ddsc_typewrap, scc_active_rejects_suffix_types, .init = typewrap_init, .fini = typewrap_fini)
{
  struct scc_suffix_case c;
  init_scc_suffix_case (&c, SCC_SUFFIX_MAPS);
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type *type = NULL, *arr = NULL, *seq_int32 = NULL;
  bool complete = false;
  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &type, &(ddsi_typeid_t) { .x = c.self }), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsi_type_add_scc_typeobjs_locked (gv, &c.pairseq, &c.self, true, &complete), DDS_RETCODE_OK);
  check_scc_suffix_types (gv, &c, type);
  /* a new array of S would be on a cycle through S */
  CU_ASSERT_EQ (ddsi_type_register_dep (gv, &type->xt.id, &arr, &c.arr_s), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (arr, NULL);
  CU_ASSERT_EQ (lookup_tid (gv, &c.arr_s), NULL);
  /* that of a type that does not lead back is fine */
  CU_ASSERT_EQ (ddsi_type_register_dep (gv, &type->xt.id, &seq_int32, &c.seq_int32), DDS_RETCODE_OK);
  CU_ASSERT_EQ (type->scc->n_types, 4u);
  CU_ASSERT (type->scc->active);
  ddsi_type_unref_locked (gv, seq_int32);
  ddsi_type_unref_locked (gv, type);
  check_typelib_empty (gv);
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

CU_TheoryDataPoints (ddsc_typewrap, scc_suffix_alias_definition) = {
  CU_DataPoints (bool, false, true)
};

/* An alias outside the component on a cycle through it becomes part of it
   if it is defined before the component, and so do the collections on that
   cycle. The component is complete once it has been imported, so an alias
   defined later can no longer become part of it, and then neither type is
   valid. */
CU_Theory ((bool alias_first), ddsc_typewrap, scc_suffix_alias_definition, .init = typewrap_init, .fini = typewrap_fini)
{
  struct scc_suffix_case c;
  init_scc_suffix_case (&c, SCC_SUFFIX_ALIAS);
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type *type = NULL, *alias = NULL;
  bool complete = false;
  ddsrt_mutex_lock (&gv->typelib_lock);
  const bool saved = gv->config.allow_mismatching_typeid;
  gv->config.allow_mismatching_typeid = true;
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &type, &(ddsi_typeid_t) { .x = c.self }), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &alias, &c.alias_id), DDS_RETCODE_OK);
  if (alias_first)
  {
    CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, alias, &c.alias_obj), DDS_RETCODE_OK);
    CU_ASSERT_EQ (alias->scc, NULL);
    CU_ASSERT_EQ (ddsi_type_add_scc_typeobjs_locked (gv, &c.pairseq, &c.self, true, &complete), DDS_RETCODE_OK);
  }
  else
  {
    CU_ASSERT_EQ (ddsi_type_add_scc_typeobjs_locked (gv, &c.pairseq, &c.self, true, &complete), DDS_RETCODE_OK);
    CU_ASSERT_EQ (type->state, DDSI_TYPE_PARTIAL_RESOLVED);
    CU_ASSERT_NEQ_FATAL (type->scc, NULL);
    CU_ASSERT (type->scc->active);
    CU_ASSERT_EQ (type->scc->n_types, 2u);
    CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, alias, &c.alias_obj), DDS_RETCODE_BAD_PARAMETER);
    CU_ASSERT_EQ (alias->scc, NULL);
    CU_ASSERT_EQ (type->scc->n_types, 2u);
    CU_ASSERT_EQ (type->state, DDSI_TYPE_INVALID);
    CU_ASSERT_EQ (alias->state, DDSI_TYPE_INVALID);
    goto done;
  }
  CU_ASSERT_EQ (type->state, DDSI_TYPE_RESOLVED);
  CU_ASSERT_EQ (alias->state, DDSI_TYPE_RESOLVED);
  CU_ASSERT_NEQ_FATAL (type->scc, NULL);
  CU_ASSERT (type->scc->active);
  CU_ASSERT_EQ (type->scc->n_types, 4u);
  CU_ASSERT_EQ (alias->scc, type->scc);
  const struct ddsi_type *seq_a = lookup_tid (gv, &c.seq_a);
  CU_ASSERT_NEQ_FATAL (seq_a, NULL);
  CU_ASSERT_EQ (seq_a->scc, type->scc);
done:
  ddsi_type_unref_locked (gv, alias);
  ddsi_type_unref_locked (gv, type);
  check_typelib_empty (gv);
  gv->config.allow_mismatching_typeid = saved;
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

static ddsrt_thread_local bool fail_import_validation;

static void *fail_import_validation_malloc (size_t size)
{
  if (fail_import_validation && size == ddsi_xt_validate_context_size ())
  {
    fail_import_validation = false;
    return NULL;
  }
  return malloc (size);
}

/* The suffix types are found incrementally, remembering the free types
   found not to lead back to the component. That no longer holds once an
   alias gets its definition: S { sequence<A> m0; @optional S m1; } with A
   an alias of S fails to import for lack of memory after finding that
   sequence<A> does not lead back to S, then A gets its definition, and
   importing S again must find sequence<A> and A after all, which only a
   new search from all of S does. */
CU_Test (ddsc_typewrap, scc_suffix_types_after_alias_definition_between_imports, .init = typewrap_init, .fini = typewrap_fini)
{
  struct scc_suffix_case c;
  init_scc_suffix_case (&c, SCC_SUFFIX_ALIAS_OPTIONAL);
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type *type = NULL, *alias = NULL, *seq_a = NULL;
  bool complete = false;
  ddsrt_mutex_lock (&gv->typelib_lock);
  const bool saved = gv->config.allow_mismatching_typeid;
  gv->config.allow_mismatching_typeid = true;
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &type, &(ddsi_typeid_t) { .x = c.self }), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &alias, &c.alias_id), DDS_RETCODE_OK);
  /* sequence<A> outlives the failed import */
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &seq_a, &(ddsi_typeid_t) { .x = c.seq_a }), DDS_RETCODE_OK);

  ddsrt_set_allocator ((ddsrt_allocation_ops_t) { .malloc = fail_import_validation_malloc });
  fail_import_validation = true;
  dds_return_t ret = ddsi_type_add_scc_typeobjs_locked (gv, &c.pairseq, &c.self, true, &complete);
  fail_import_validation = false;
  restore_allocator ();
  CU_ASSERT_EQ (ret, DDS_RETCODE_OUT_OF_RESOURCES);
  CU_ASSERT_EQ (type->state, DDSI_TYPE_UNRESOLVED);
  CU_ASSERT_NEQ_FATAL (type->scc, NULL);
  CU_ASSERT_EQ (type->scc->n_types, 1u);
  CU_ASSERT_EQ (seq_a->scc, NULL);

  CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, alias, &c.alias_obj), DDS_RETCODE_OK);
  CU_ASSERT_EQ (alias->scc, NULL);
  CU_ASSERT_EQ (alias->state, DDSI_TYPE_PARTIAL_RESOLVED);

  CU_ASSERT_EQ (ddsi_type_add_scc_typeobjs_locked (gv, &c.pairseq, &c.self, true, &complete), DDS_RETCODE_OK);
  CU_ASSERT_EQ (type->state, DDSI_TYPE_RESOLVED);
  CU_ASSERT (type->scc->active);
  CU_ASSERT_EQ (type->scc->n_types, 3u);
  CU_ASSERT_EQ (seq_a->scc, type->scc);
  CU_ASSERT_EQ (alias->scc, type->scc);
  CU_ASSERT_EQ (alias->state, DDSI_TYPE_RESOLVED);

  ddsi_type_unref_locked (gv, seq_a);
  ddsi_type_unref_locked (gv, alias);
  ddsi_type_unref_locked (gv, type);
  check_typelib_empty (gv);
  gv->config.allow_mismatching_typeid = saved;
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

CU_TheoryDataPoints (ddsc_typewrap, ref_id_owns_reference) = {
  CU_DataPoints (bool, false, true)
};

CU_Theory ((bool collection), ddsc_typewrap, ref_id_owns_reference, .init = typewrap_init, .fini = typewrap_fini)
{
  struct DDS_XTypes_TypeIdentifier int32_id = { ._d = DDS_XTypes_TK_INT32 };
  ddsi_typeid_t id = { .x = int32_id };
  if (collection)
  {
    id.x._d = DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL;
    id.x._u.seq_sdefn = (struct DDS_XTypes_PlainSequenceSElemDefn) {
      .header = { .equiv_kind = DDS_XTypes_EK_BOTH, .element_flags = DDS_XTypes_TRY_CONSTRUCT1 },
      .bound = 1,
      .element_identifier = &int32_id
    };
  }
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type *type, *again;
  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &type, &id), DDS_RETCODE_OK);
  CU_ASSERT_EQ (type->refc, 1);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &again, &id), DDS_RETCODE_OK);
  CU_ASSERT_EQ (again, type);
  CU_ASSERT_EQ (type->refc, 2);
  /* A NULL output still acquires a reference, as required by this API. */
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, NULL, &id), DDS_RETCODE_OK);
  CU_ASSERT_EQ (type->refc, 3);
  ddsi_type_unref_locked (gv, type);
  ddsi_type_unref_locked (gv, again);
  CU_ASSERT_EQ (type->refc, 1);
  ddsi_type_unref_locked (gv, type);
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typelib));
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typedeps));
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typedeps_reverse));
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

CU_TheoryDataPoints (ddsc_typewrap, scc_new_type_ownership) = {
  CU_DataPoints (uint8_t, DDS_XTypes_EK_MINIMAL, DDS_XTypes_EK_COMPLETE),
  CU_DataPoints (bool, false, true),
  CU_DataPoints (bool, false, true)
};

CU_Theory ((uint8_t kind, bool keep_sibling, bool fail_second_slot), ddsc_typewrap, scc_new_type_ownership,
    .init = typewrap_init, .fini = typewrap_fini)
{
  ddsi_typeid_t ids[2];
  struct DDS_XTypes_TypeObject objects[2] = { 0 };
  struct DDS_XTypes_CompleteStructMember complete_members[2] = { 0 };
  struct DDS_XTypes_MinimalStructMember minimal_members[2] = { 0 };
  for (uint32_t n = 0; n < 2; n++)
  {
    init_scc_typeid (&ids[n], 2, (int32_t) n + 1);
    ids[n].x._u.sc_component_id.sc_component_id._d = kind;
    memset (ids[n].x._u.sc_component_id.sc_component_id._u.hash, 0, sizeof (DDS_XTypes_EquivalenceHash));
  }
  for (uint32_t n = 0; n < 2; n++)
  {
    const uint16_t flags = (n == 1 && fail_second_slot) ? 0 : DDS_XTypes_IS_FINAL;
    struct DDS_XTypes_CommonStructMember common = {
      .member_id = n,
      .member_flags = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_IS_EXTERNAL,
      .member_type_id = ids[1 - n].x
    };
    complete_members[n].common = minimal_members[n].common = common;
    strcpy (complete_members[n].detail.name, "next");
    ddsi_xt_get_namehash (minimal_members[n].detail.name_hash, "next");
    objects[n]._d = kind;
    if (kind == DDS_XTypes_EK_COMPLETE)
    {
      objects[n]._u.complete._d = DDS_XTypes_TK_STRUCTURE;
      objects[n]._u.complete._u.struct_type.struct_flags = flags;
      snprintf (objects[n]._u.complete._u.struct_type.header.detail.type_name,
                sizeof (objects[n]._u.complete._u.struct_type.header.detail.type_name), "OwnedScc%u", n);
      objects[n]._u.complete._u.struct_type.member_seq._length = 1;
      objects[n]._u.complete._u.struct_type.member_seq._buffer = &complete_members[n];
    }
    else
    {
      objects[n]._u.minimal._d = DDS_XTypes_TK_STRUCTURE;
      objects[n]._u.minimal._u.struct_type.struct_flags = flags;
      objects[n]._u.minimal._u.struct_type.member_seq._length = 1;
      objects[n]._u.minimal._u.struct_type.member_seq._buffer = &minimal_members[n];
    }
  }
  DDS_XTypes_EquivalenceHash hash;
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_scc_hash (hash, objects, 2), DDS_RETCODE_OK);
  DDS_XTypes_TypeIdentifierTypeObjectPair pairs[2];
  for (uint32_t n = 0; n < 2; n++)
  {
    memcpy (ids[n].x._u.sc_component_id.sc_component_id._u.hash, hash, sizeof (hash));
    memcpy (complete_members[n].common.member_type_id._u.sc_component_id.sc_component_id._u.hash, hash, sizeof (hash));
    memcpy (minimal_members[n].common.member_type_id._u.sc_component_id.sc_component_id._u.hash, hash, sizeof (hash));
    pairs[n] = (DDS_XTypes_TypeIdentifierTypeObjectPair) { .type_identifier = ids[n].x, .type_object = objects[n] };
  }
  dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair pairseq = { ._length = 2, ._buffer = pairs };
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type *sibling = NULL;
  ddsrt_mutex_lock (&gv->typelib_lock);
  if (keep_sibling)
    CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &sibling, &ids[1]), DDS_RETCODE_OK);
  for (uint32_t attempt = 0; attempt < 2; attempt++)
  {
    bool complete = false;
    const dds_return_t expected = fail_second_slot ? DDS_RETCODE_BAD_PARAMETER : DDS_RETCODE_OK;
    CU_ASSERT_EQ_FATAL (ddsi_type_add_scc_typeobjs_locked (gv, &pairseq, &ids[0].x, true, &complete), expected);
    CU_ASSERT (complete);
    if (fail_second_slot)
    {
      /* The first slot was successfully constructed before the second failed.
         Its construction reference must be released after unwinding the cycle. */
      CU_ASSERT_EQ (ddsi_type_lookup_locked (gv, &ids[0]), NULL);
      CU_ASSERT (ddsrt_avl_is_empty (&gv->typedeps));
      CU_ASSERT (ddsrt_avl_is_empty (&gv->typedeps_reverse));
      if (keep_sibling)
      {
        CU_ASSERT_EQ (sibling->refc, 1);
        CU_ASSERT_EQ (sibling->state, DDSI_TYPE_INVALID);
        CU_ASSERT (!sibling->scc->active);
        CU_ASSERT_EQ (sibling->scc->types[0], NULL);
        CU_ASSERT_EQ (sibling->scc->types[1], sibling);
      }
      else
        CU_ASSERT (ddsrt_avl_is_empty (&gv->typelib));
    }
    else if (keep_sibling)
    {
      struct ddsi_type *type = ddsi_type_lookup_locked (gv, &ids[0]);
      CU_ASSERT_NEQ_FATAL (type, NULL);
      CU_ASSERT_EQ (type->scc, sibling->scc);
      CU_ASSERT (type->scc->active);
      CU_ASSERT_EQ (type->refc, 0);
      CU_ASSERT_EQ (sibling->refc, 0);
      CU_ASSERT_EQ (type->scc->refc, 1);
      if (kind == DDS_XTypes_EK_COMPLETE)
      {
        /* Export twice to cover creating and reusing the minimal SCC cache.
           Only the cache and the returned reference should own that SCC. */
        struct ddsi_typeinfo info;
        struct ddsi_type *minimal;
        CU_ASSERT_EQ_FATAL (ddsi_type_get_typeinfo_locked (gv, type, &info, &minimal), DDS_RETCODE_OK);
        CU_ASSERT (minimal->scc->active);
        CU_ASSERT_EQ (minimal->scc->refc, 2);
        CU_ASSERT_EQ (type->scc->refc, 2);
        ddsi_typeinfo_fini (&info);
        ddsi_type_unref_locked (gv, minimal);
        ddsi_type_unref_locked (gv, type);
        CU_ASSERT_EQ (type->scc->refc, 1);
        CU_ASSERT_EQ (type->scc->generated_minimal_ref->scc->refc, 1);
      }
    }
    else
      CU_ASSERT (ddsrt_avl_is_empty (&gv->typelib));
  }
  ddsi_type_unref_locked (gv, sibling);
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typelib));
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typedeps));
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typedeps_reverse));
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

CU_TheoryDataPoints (ddsc_typewrap, scc_new_type_failure) = {
  CU_DataPoints (uint8_t, DDS_XTypes_EK_MINIMAL, DDS_XTypes_EK_COMPLETE),
  CU_DataPoints (bool, false, true),
  CU_DataPoints (bool, false, true)
};

CU_Theory ((uint8_t kind, bool fail_registration, bool keep_sibling), ddsc_typewrap, scc_new_type_failure,
    .init = typewrap_init, .fini = typewrap_fini)
{
  /* Reproduce failed construction after installing both an ordinary dependency
     and a map back to the new type. Finalizing the map must not recursively
     finalize the owner and release its earlier members a second time. */
  const uint32_t nslots = keep_sibling ? 2 : 1;
  ddsi_typeid_t ids[2];
  for (uint32_t n = 0; n < nslots; n++)
  {
    init_scc_typeid (&ids[n], (int32_t) nslots, (int32_t) n + 1);
    ids[n].x._u.sc_component_id.sc_component_id._d = kind;
    memset (ids[n].x._u.sc_component_id.sc_component_id._u.hash, 0, sizeof (DDS_XTypes_EquivalenceHash));
  }
  struct DDS_XTypes_TypeIdentifier int32_id = { ._d = DDS_XTypes_TK_INT32 };
  struct DDS_XTypes_TypeIdentifier map_id = {
    ._d = DDS_XTypes_TI_PLAIN_MAP_SMALL,
    ._u.map_sdefn = {
      .header = { .equiv_kind = kind, .element_flags = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_IS_EXTERNAL },
      .bound = 1,
      .element_identifier = &ids[0].x,
      .key_flags = DDS_XTypes_TRY_CONSTRUCT1,
      .key_identifier = &int32_id
    }
  };
  struct DDS_XTypes_TypeObject objects[2] = { 0 };
  struct DDS_XTypes_CompleteStructMember complete_members[2][4] = { 0 };
  struct DDS_XTypes_MinimalStructMember minimal_members[2][4] = { 0 };
  for (uint32_t n = 0; n < nslots; n++)
  {
    const uint32_t nmembers = n == 0 ? 4 : 1;
    for (uint32_t m = 0; m < nmembers; m++)
    {
      struct DDS_XTypes_CommonStructMember common = {
        .member_id = m,
        .member_flags = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_IS_EXTERNAL,
        .member_type_id = { ._d = DDS_XTypes_TK_INT64 }
      };
      if (n == 1 || m == 1)
        common.member_type_id = map_id;
      else if (m == 2 && keep_sibling)
        common.member_type_id = ids[1].x;
      else if (m == 3)
      {
        if (fail_registration)
          common.member_type_id._d = DDS_XTypes_TK_NONE;
        else
          common.member_id = 0; /* Reject only after all dependencies are installed. */
      }
      complete_members[n][m].common = common;
      snprintf (complete_members[n][m].detail.name, sizeof (complete_members[n][m].detail.name), "m%u", m);
      minimal_members[n][m].common = common;
      ddsi_xt_get_namehash (minimal_members[n][m].detail.name_hash, complete_members[n][m].detail.name);
    }
    objects[n]._d = kind;
    if (kind == DDS_XTypes_EK_COMPLETE)
    {
      objects[n]._u.complete._d = DDS_XTypes_TK_STRUCTURE;
      objects[n]._u.complete._u.struct_type.struct_flags = DDS_XTypes_IS_FINAL;
      objects[n]._u.complete._u.struct_type.member_seq._length = nmembers;
      objects[n]._u.complete._u.struct_type.member_seq._buffer = complete_members[n];
    }
    else
    {
      objects[n]._u.minimal._d = DDS_XTypes_TK_STRUCTURE;
      objects[n]._u.minimal._u.struct_type.struct_flags = DDS_XTypes_IS_FINAL;
      objects[n]._u.minimal._u.struct_type.member_seq._length = nmembers;
      objects[n]._u.minimal._u.struct_type.member_seq._buffer = minimal_members[n];
    }
  }
  DDS_XTypes_EquivalenceHash hash;
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_scc_hash (hash, objects, nslots), DDS_RETCODE_OK);
  DDS_XTypes_TypeIdentifierTypeObjectPair pairs[2];
  for (uint32_t n = 0; n < nslots; n++)
  {
    memcpy (ids[n].x._u.sc_component_id.sc_component_id._u.hash, hash, sizeof (hash));
    pairs[n] = (DDS_XTypes_TypeIdentifierTypeObjectPair) { .type_identifier = ids[n].x, .type_object = objects[n] };
  }
  if (keep_sibling)
  {
    complete_members[0][2].common.member_type_id = ids[1].x;
    minimal_members[0][2].common.member_type_id = ids[1].x;
  }
  dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair pairseq = { ._length = nslots, ._buffer = pairs };
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type *sibling = NULL;
  ddsrt_mutex_lock (&gv->typelib_lock);
  if (keep_sibling)
    CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &sibling, &ids[1]), DDS_RETCODE_OK);
  CU_ASSERT_FATAL (sibling == NULL || sibling->scc != NULL);
  struct ddsi_type_scc *scc = sibling ? sibling->scc : NULL;
  for (uint32_t attempt = 0; attempt < 2; attempt++)
  {
    bool complete = false;
    CU_ASSERT_EQ (ddsi_type_add_scc_typeobjs_locked (gv, &pairseq, &ids[0].x, true, &complete), DDS_RETCODE_BAD_PARAMETER);
    CU_ASSERT (complete);
    CU_ASSERT_EQ (ddsi_type_lookup_locked (gv, &ids[0]), NULL);
    CU_ASSERT (ddsrt_avl_is_empty (&gv->typedeps));
    CU_ASSERT (ddsrt_avl_is_empty (&gv->typedeps_reverse));
    if (sibling != NULL)
    {
      CU_ASSERT_EQ (ddsi_type_lookup_locked (gv, &ids[1]), sibling);
      CU_ASSERT_EQ (sibling->refc, 1);
      CU_ASSERT_EQ (sibling->state, DDSI_TYPE_INVALID);
      CU_ASSERT_EQ (sibling->scc, scc);
      CU_ASSERT_NEQ_FATAL (scc, NULL);
      CU_ASSERT (!scc->active);
      CU_ASSERT_EQ (scc->n_types, nslots);
      CU_ASSERT_EQ (scc->types[0], NULL);
      CU_ASSERT_EQ (scc->types[1], sibling);
    }
    else
      CU_ASSERT (ddsrt_avl_is_empty (&gv->typelib));
  }
  ddsi_type_unref_locked (gv, sibling);
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typelib));
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

CU_Test (ddsc_typewrap, small_map_key_flags_compare_orders)
{
  struct DDS_XTypes_TypeIdentifier key_typeid = { ._d = DDS_XTypes_TK_INT32 };
  struct DDS_XTypes_TypeIdentifier element_typeid = { ._d = DDS_XTypes_TK_INT64 };
  ddsi_typeid_t map_a = {
    .x = {
      ._d = DDS_XTypes_TI_PLAIN_MAP_SMALL,
      ._u.map_sdefn = {
        .header = { .equiv_kind = DDS_XTypes_EK_MINIMAL },
        .bound = 1,
        .element_identifier = &element_typeid,
        .key_flags = 1,
        .key_identifier = &key_typeid
      }
    }
  };
  ddsi_typeid_t map_b = map_a;
  map_b.x._u.map_sdefn.key_flags = 2;

  CU_ASSERT (ddsi_typeid_compare (&map_a, &map_b) < 0);
  CU_ASSERT (ddsi_typeid_compare (&map_b, &map_a) > 0);
}

CU_Test (ddsc_typewrap, typeid_compare_laws)
{
  struct DDS_XTypes_TypeIdentifier tid_i16 = { ._d = DDS_XTypes_TK_INT16 };
  struct DDS_XTypes_TypeIdentifier tid_i32 = { ._d = DDS_XTypes_TK_INT32 };
  struct DDS_XTypes_TypeIdentifier tid_i64 = { ._d = DDS_XTypes_TK_INT64 };

  ddsi_typeid_t prim_low = { .x = { ._d = DDS_XTypes_TK_BOOLEAN } };
  ddsi_typeid_t prim_mid = { .x = { ._d = DDS_XTypes_TK_INT32 } };
  ddsi_typeid_t prim_high = { .x = { ._d = DDS_XTypes_TK_INT64 } };

  ddsi_typeid_t str8s_low = { .x = { ._d = DDS_XTypes_TI_STRING8_SMALL, ._u.string_sdefn = { .bound = 1 } } };
  ddsi_typeid_t str8s_mid = str8s_low, str8s_high = str8s_low;
  str8s_mid.x._u.string_sdefn.bound = 2;
  str8s_high.x._u.string_sdefn.bound = 3;

  ddsi_typeid_t str8l_low = { .x = { ._d = DDS_XTypes_TI_STRING8_LARGE, ._u.string_ldefn = { .bound = 1 } } };
  ddsi_typeid_t str8l_mid = str8l_low, str8l_high = str8l_low;
  str8l_mid.x._u.string_ldefn.bound = 2;
  str8l_high.x._u.string_ldefn.bound = 3;

  ddsi_typeid_t str16s_low = { .x = { ._d = DDS_XTypes_TI_STRING16_SMALL, ._u.string_sdefn = { .bound = 1 } } };
  ddsi_typeid_t str16s_mid = str16s_low, str16s_high = str16s_low;
  str16s_mid.x._u.string_sdefn.bound = 2;
  str16s_high.x._u.string_sdefn.bound = 3;

  ddsi_typeid_t str16l_low = { .x = { ._d = DDS_XTypes_TI_STRING16_LARGE, ._u.string_ldefn = { .bound = 1 } } };
  ddsi_typeid_t str16l_mid = str16l_low, str16l_high = str16l_low;
  str16l_mid.x._u.string_ldefn.bound = 2;
  str16l_high.x._u.string_ldefn.bound = 3;

  ddsi_typeid_t hash_low = { .x = { ._d = DDS_XTypes_EK_MINIMAL } };
  ddsi_typeid_t hash_mid = hash_low, hash_high = hash_low;
  fill_equivalence_hash (hash_low.x._u.equivalence_hash, 0x10);
  fill_equivalence_hash (hash_mid.x._u.equivalence_hash, 0x20);
  fill_equivalence_hash (hash_high.x._u.equivalence_hash, 0x30);

  ddsi_typeid_t equiv_kind_low = hash_low;
  ddsi_typeid_t equiv_kind_mid = hash_low;
  ddsi_typeid_t equiv_kind_high = hash_mid;
  equiv_kind_mid.x._d = DDS_XTypes_EK_COMPLETE;
  equiv_kind_high.x._d = DDS_XTypes_EK_COMPLETE;

  ddsi_typeid_t scc_len_low, scc_len_mid, scc_len_high;
  init_scc_typeid (&scc_len_low, 1, 1);
  init_scc_typeid (&scc_len_mid, 2, 1);
  init_scc_typeid (&scc_len_high, 3, 1);

  ddsi_typeid_t scc_index_low, scc_index_mid, scc_index_high;
  init_scc_typeid (&scc_index_low, 3, 1);
  init_scc_typeid (&scc_index_mid, 3, 2);
  init_scc_typeid (&scc_index_high, 3, 3);

  ddsi_typeid_t scc_hash_low, scc_hash_mid, scc_hash_high;
  init_scc_typeid (&scc_hash_low, 3, 1);
  init_scc_typeid (&scc_hash_mid, 3, 1);
  init_scc_typeid (&scc_hash_high, 3, 1);
  fill_equivalence_hash (scc_hash_low.x._u.sc_component_id.sc_component_id._u.hash, 0x10);
  fill_equivalence_hash (scc_hash_mid.x._u.sc_component_id.sc_component_id._u.hash, 0x20);
  fill_equivalence_hash (scc_hash_high.x._u.sc_component_id.sc_component_id._u.hash, 0x30);

  ddsi_typeid_t scc_kind_low = scc_hash_low;
  ddsi_typeid_t scc_kind_mid = scc_hash_low;
  ddsi_typeid_t scc_kind_high = scc_hash_mid;
  scc_kind_low.x._u.sc_component_id.sc_component_id._d = DDS_XTypes_EK_MINIMAL;
  scc_kind_mid.x._u.sc_component_id.sc_component_id._d = DDS_XTypes_EK_COMPLETE;
  scc_kind_high.x._u.sc_component_id.sc_component_id._d = DDS_XTypes_EK_COMPLETE;

  ddsi_typeid_t seq_s_base = {
    .x = {
      ._d = DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL,
      ._u.seq_sdefn = {
        .header = { .equiv_kind = DDS_XTypes_EK_COMPLETE, .element_flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD },
        .bound = 1,
        .element_identifier = &tid_i32
      }
    }
  };
  ddsi_typeid_t seq_s_header_kind_low = seq_s_base, seq_s_header_kind_mid = seq_s_base, seq_s_header_kind_high = seq_s_base;
  seq_s_header_kind_low.x._u.seq_sdefn.header.equiv_kind = DDS_XTypes_EK_MINIMAL;
  seq_s_header_kind_high.x._u.seq_sdefn.header.element_flags = DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT;
  ddsi_typeid_t seq_s_header_flags_low = seq_s_base, seq_s_header_flags_mid = seq_s_base, seq_s_header_flags_high = seq_s_base;
  seq_s_header_flags_mid.x._u.seq_sdefn.header.element_flags = DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT;
  seq_s_header_flags_high.x._u.seq_sdefn.header.element_flags = DDS_XTypes_TRY_CONSTRUCT_TRIM;
  ddsi_typeid_t seq_s_element_low = seq_s_base, seq_s_element_mid = seq_s_base, seq_s_element_high = seq_s_base;
  seq_s_element_low.x._u.seq_sdefn.element_identifier = &tid_i16;
  seq_s_element_high.x._u.seq_sdefn.element_identifier = &tid_i64;
  ddsi_typeid_t seq_s_bound_low = seq_s_base, seq_s_bound_mid = seq_s_base, seq_s_bound_high = seq_s_base;
  seq_s_bound_mid.x._u.seq_sdefn.bound = 2;
  seq_s_bound_high.x._u.seq_sdefn.bound = 3;

  ddsi_typeid_t seq_l_base = {
    .x = {
      ._d = DDS_XTypes_TI_PLAIN_SEQUENCE_LARGE,
      ._u.seq_ldefn = {
        .header = { .equiv_kind = DDS_XTypes_EK_COMPLETE, .element_flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD },
        .bound = 1,
        .element_identifier = &tid_i32
      }
    }
  };
  ddsi_typeid_t seq_l_header_kind_low = seq_l_base, seq_l_header_kind_mid = seq_l_base, seq_l_header_kind_high = seq_l_base;
  seq_l_header_kind_low.x._u.seq_ldefn.header.equiv_kind = DDS_XTypes_EK_MINIMAL;
  seq_l_header_kind_high.x._u.seq_ldefn.header.element_flags = DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT;
  ddsi_typeid_t seq_l_header_flags_low = seq_l_base, seq_l_header_flags_mid = seq_l_base, seq_l_header_flags_high = seq_l_base;
  seq_l_header_flags_mid.x._u.seq_ldefn.header.element_flags = DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT;
  seq_l_header_flags_high.x._u.seq_ldefn.header.element_flags = DDS_XTypes_TRY_CONSTRUCT_TRIM;
  ddsi_typeid_t seq_l_element_low = seq_l_base, seq_l_element_mid = seq_l_base, seq_l_element_high = seq_l_base;
  seq_l_element_low.x._u.seq_ldefn.element_identifier = &tid_i16;
  seq_l_element_high.x._u.seq_ldefn.element_identifier = &tid_i64;
  ddsi_typeid_t seq_l_bound_low = seq_l_base, seq_l_bound_mid = seq_l_base, seq_l_bound_high = seq_l_base;
  seq_l_bound_mid.x._u.seq_ldefn.bound = 2;
  seq_l_bound_high.x._u.seq_ldefn.bound = 3;

  DDS_XTypes_SBound sbounds_1[] = { 1 };
  DDS_XTypes_SBound sbounds_2[] = { 2 };
  DDS_XTypes_SBound sbounds_3[] = { 3 };
  DDS_XTypes_SBound sbounds_len2[] = { 1, 1 };
  DDS_XTypes_SBound sbounds_len3[] = { 1, 1, 1 };
  DDS_XTypes_LBound lbounds_1[] = { 1 };
  DDS_XTypes_LBound lbounds_2[] = { 2 };
  DDS_XTypes_LBound lbounds_3[] = { 3 };
  DDS_XTypes_LBound lbounds_len2[] = { 1, 1 };
  DDS_XTypes_LBound lbounds_len3[] = { 1, 1, 1 };

  ddsi_typeid_t array_s_base = {
    .x = {
      ._d = DDS_XTypes_TI_PLAIN_ARRAY_SMALL,
      ._u.array_sdefn = {
        .header = { .equiv_kind = DDS_XTypes_EK_COMPLETE, .element_flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD },
        .array_bound_seq = { ._maximum = 1, ._length = 1, ._buffer = sbounds_1, ._release = false },
        .element_identifier = &tid_i32
      }
    }
  };
  ddsi_typeid_t array_s_header_kind_low = array_s_base, array_s_header_kind_mid = array_s_base, array_s_header_kind_high = array_s_base;
  array_s_header_kind_low.x._u.array_sdefn.header.equiv_kind = DDS_XTypes_EK_MINIMAL;
  array_s_header_kind_high.x._u.array_sdefn.header.element_flags = DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT;
  ddsi_typeid_t array_s_header_flags_low = array_s_base, array_s_header_flags_mid = array_s_base, array_s_header_flags_high = array_s_base;
  array_s_header_flags_mid.x._u.array_sdefn.header.element_flags = DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT;
  array_s_header_flags_high.x._u.array_sdefn.header.element_flags = DDS_XTypes_TRY_CONSTRUCT_TRIM;
  ddsi_typeid_t array_s_len_low = array_s_base, array_s_len_mid = array_s_base, array_s_len_high = array_s_base;
  array_s_len_mid.x._u.array_sdefn.array_bound_seq = (DDS_XTypes_SBoundSeq) { ._maximum = 2, ._length = 2, ._buffer = sbounds_len2, ._release = false };
  array_s_len_high.x._u.array_sdefn.array_bound_seq = (DDS_XTypes_SBoundSeq) { ._maximum = 3, ._length = 3, ._buffer = sbounds_len3, ._release = false };
  ddsi_typeid_t array_s_bound_low = array_s_base, array_s_bound_mid = array_s_base, array_s_bound_high = array_s_base;
  array_s_bound_mid.x._u.array_sdefn.array_bound_seq._buffer = sbounds_2;
  array_s_bound_high.x._u.array_sdefn.array_bound_seq._buffer = sbounds_3;
  ddsi_typeid_t array_s_element_low = array_s_base, array_s_element_mid = array_s_base, array_s_element_high = array_s_base;
  array_s_element_low.x._u.array_sdefn.element_identifier = &tid_i16;
  array_s_element_high.x._u.array_sdefn.element_identifier = &tid_i64;

  ddsi_typeid_t array_l_base = {
    .x = {
      ._d = DDS_XTypes_TI_PLAIN_ARRAY_LARGE,
      ._u.array_ldefn = {
        .header = { .equiv_kind = DDS_XTypes_EK_COMPLETE, .element_flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD },
        .array_bound_seq = { ._maximum = 1, ._length = 1, ._buffer = lbounds_1, ._release = false },
        .element_identifier = &tid_i32
      }
    }
  };
  ddsi_typeid_t array_l_header_kind_low = array_l_base, array_l_header_kind_mid = array_l_base, array_l_header_kind_high = array_l_base;
  array_l_header_kind_low.x._u.array_ldefn.header.equiv_kind = DDS_XTypes_EK_MINIMAL;
  array_l_header_kind_high.x._u.array_ldefn.header.element_flags = DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT;
  ddsi_typeid_t array_l_header_flags_low = array_l_base, array_l_header_flags_mid = array_l_base, array_l_header_flags_high = array_l_base;
  array_l_header_flags_mid.x._u.array_ldefn.header.element_flags = DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT;
  array_l_header_flags_high.x._u.array_ldefn.header.element_flags = DDS_XTypes_TRY_CONSTRUCT_TRIM;
  ddsi_typeid_t array_l_len_low = array_l_base, array_l_len_mid = array_l_base, array_l_len_high = array_l_base;
  array_l_len_mid.x._u.array_ldefn.array_bound_seq = (DDS_XTypes_LBoundSeq) { ._maximum = 2, ._length = 2, ._buffer = lbounds_len2, ._release = false };
  array_l_len_high.x._u.array_ldefn.array_bound_seq = (DDS_XTypes_LBoundSeq) { ._maximum = 3, ._length = 3, ._buffer = lbounds_len3, ._release = false };
  ddsi_typeid_t array_l_bound_low = array_l_base, array_l_bound_mid = array_l_base, array_l_bound_high = array_l_base;
  array_l_bound_mid.x._u.array_ldefn.array_bound_seq._buffer = lbounds_2;
  array_l_bound_high.x._u.array_ldefn.array_bound_seq._buffer = lbounds_3;
  ddsi_typeid_t array_l_element_low = array_l_base, array_l_element_mid = array_l_base, array_l_element_high = array_l_base;
  array_l_element_low.x._u.array_ldefn.element_identifier = &tid_i16;
  array_l_element_high.x._u.array_ldefn.element_identifier = &tid_i64;

  ddsi_typeid_t map_s_base = {
    .x = {
      ._d = DDS_XTypes_TI_PLAIN_MAP_SMALL,
      ._u.map_sdefn = {
        .header = { .equiv_kind = DDS_XTypes_EK_COMPLETE, .element_flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD },
        .bound = 1,
        .element_identifier = &tid_i32,
        .key_flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD,
        .key_identifier = &tid_i32
      }
    }
  };
  ddsi_typeid_t map_s_header_low = map_s_base, map_s_header_mid = map_s_base, map_s_header_high = map_s_base;
  map_s_header_low.x._u.map_sdefn.header.equiv_kind = DDS_XTypes_EK_MINIMAL;
  map_s_header_high.x._u.map_sdefn.header.element_flags = DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT;
  ddsi_typeid_t map_s_bound_low = map_s_base, map_s_bound_mid = map_s_base, map_s_bound_high = map_s_base;
  map_s_bound_mid.x._u.map_sdefn.bound = 2;
  map_s_bound_high.x._u.map_sdefn.bound = 3;
  ddsi_typeid_t map_s_element_low = map_s_base, map_s_element_mid = map_s_base, map_s_element_high = map_s_base;
  map_s_element_low.x._u.map_sdefn.element_identifier = &tid_i16;
  map_s_element_high.x._u.map_sdefn.element_identifier = &tid_i64;
  ddsi_typeid_t map_s_key_flags_low = map_s_base, map_s_key_flags_mid = map_s_base, map_s_key_flags_high = map_s_base;
  map_s_key_flags_mid.x._u.map_sdefn.key_flags = DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT;
  map_s_key_flags_high.x._u.map_sdefn.key_flags = DDS_XTypes_TRY_CONSTRUCT_TRIM;
  ddsi_typeid_t map_s_key_low = map_s_base, map_s_key_mid = map_s_base, map_s_key_high = map_s_base;
  map_s_key_low.x._u.map_sdefn.key_identifier = &tid_i16;
  map_s_key_high.x._u.map_sdefn.key_identifier = &tid_i64;

  ddsi_typeid_t map_l_base = {
    .x = {
      ._d = DDS_XTypes_TI_PLAIN_MAP_LARGE,
      ._u.map_ldefn = {
        .header = { .equiv_kind = DDS_XTypes_EK_COMPLETE, .element_flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD },
        .bound = 1,
        .element_identifier = &tid_i32,
        .key_flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD,
        .key_identifier = &tid_i32
      }
    }
  };
  ddsi_typeid_t map_l_header_low = map_l_base, map_l_header_mid = map_l_base, map_l_header_high = map_l_base;
  map_l_header_low.x._u.map_ldefn.header.equiv_kind = DDS_XTypes_EK_MINIMAL;
  map_l_header_high.x._u.map_ldefn.header.element_flags = DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT;
  ddsi_typeid_t map_l_bound_low = map_l_base, map_l_bound_mid = map_l_base, map_l_bound_high = map_l_base;
  map_l_bound_mid.x._u.map_ldefn.bound = 2;
  map_l_bound_high.x._u.map_ldefn.bound = 3;
  ddsi_typeid_t map_l_element_low = map_l_base, map_l_element_mid = map_l_base, map_l_element_high = map_l_base;
  map_l_element_low.x._u.map_ldefn.element_identifier = &tid_i16;
  map_l_element_high.x._u.map_ldefn.element_identifier = &tid_i64;
  ddsi_typeid_t map_l_key_flags_low = map_l_base, map_l_key_flags_mid = map_l_base, map_l_key_flags_high = map_l_base;
  map_l_key_flags_mid.x._u.map_ldefn.key_flags = DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT;
  map_l_key_flags_high.x._u.map_ldefn.key_flags = DDS_XTypes_TRY_CONSTRUCT_TRIM;
  ddsi_typeid_t map_l_key_low = map_l_base, map_l_key_mid = map_l_base, map_l_key_high = map_l_base;
  map_l_key_low.x._u.map_ldefn.key_identifier = &tid_i16;
  map_l_key_high.x._u.map_ldefn.key_identifier = &tid_i64;

  const struct typeid_compare_case cases[] = {
    { "null identifier", NULL, &prim_low, &prim_mid },
    { "primitive kind", &prim_low, &prim_mid, &prim_high },
    { "string8 small bound", &str8s_low, &str8s_mid, &str8s_high },
    { "string8 large bound", &str8l_low, &str8l_mid, &str8l_high },
    { "string16 small bound", &str16s_low, &str16s_mid, &str16s_high },
    { "string16 large bound", &str16l_low, &str16l_mid, &str16l_high },
    { "equivalence kind", &equiv_kind_low, &equiv_kind_mid, &equiv_kind_high },
    { "equivalence hash", &hash_low, &hash_mid, &hash_high },
    { "scc kind", &scc_kind_low, &scc_kind_mid, &scc_kind_high },
    { "scc length", &scc_len_low, &scc_len_mid, &scc_len_high },
    { "scc index", &scc_index_low, &scc_index_mid, &scc_index_high },
    { "scc hash", &scc_hash_low, &scc_hash_mid, &scc_hash_high },
    { "sequence small header kind", &seq_s_header_kind_low, &seq_s_header_kind_mid, &seq_s_header_kind_high },
    { "sequence small header flags", &seq_s_header_flags_low, &seq_s_header_flags_mid, &seq_s_header_flags_high },
    { "sequence small element", &seq_s_element_low, &seq_s_element_mid, &seq_s_element_high },
    { "sequence small bound", &seq_s_bound_low, &seq_s_bound_mid, &seq_s_bound_high },
    { "sequence large header kind", &seq_l_header_kind_low, &seq_l_header_kind_mid, &seq_l_header_kind_high },
    { "sequence large header flags", &seq_l_header_flags_low, &seq_l_header_flags_mid, &seq_l_header_flags_high },
    { "sequence large element", &seq_l_element_low, &seq_l_element_mid, &seq_l_element_high },
    { "sequence large bound", &seq_l_bound_low, &seq_l_bound_mid, &seq_l_bound_high },
    { "array small header kind", &array_s_header_kind_low, &array_s_header_kind_mid, &array_s_header_kind_high },
    { "array small header flags", &array_s_header_flags_low, &array_s_header_flags_mid, &array_s_header_flags_high },
    { "array small length", &array_s_len_low, &array_s_len_mid, &array_s_len_high },
    { "array small bound", &array_s_bound_low, &array_s_bound_mid, &array_s_bound_high },
    { "array small element", &array_s_element_low, &array_s_element_mid, &array_s_element_high },
    { "array large header kind", &array_l_header_kind_low, &array_l_header_kind_mid, &array_l_header_kind_high },
    { "array large header flags", &array_l_header_flags_low, &array_l_header_flags_mid, &array_l_header_flags_high },
    { "array large length", &array_l_len_low, &array_l_len_mid, &array_l_len_high },
    { "array large bound", &array_l_bound_low, &array_l_bound_mid, &array_l_bound_high },
    { "array large element", &array_l_element_low, &array_l_element_mid, &array_l_element_high },
    { "map small header", &map_s_header_low, &map_s_header_mid, &map_s_header_high },
    { "map small bound", &map_s_bound_low, &map_s_bound_mid, &map_s_bound_high },
    { "map small element", &map_s_element_low, &map_s_element_mid, &map_s_element_high },
    { "map small key flags", &map_s_key_flags_low, &map_s_key_flags_mid, &map_s_key_flags_high },
    { "map small key", &map_s_key_low, &map_s_key_mid, &map_s_key_high },
    { "map large header", &map_l_header_low, &map_l_header_mid, &map_l_header_high },
    { "map large bound", &map_l_bound_low, &map_l_bound_mid, &map_l_bound_high },
    { "map large element", &map_l_element_low, &map_l_element_mid, &map_l_element_high },
    { "map large key flags", &map_l_key_flags_low, &map_l_key_flags_mid, &map_l_key_flags_high },
    { "map large key", &map_l_key_low, &map_l_key_mid, &map_l_key_high }
  };

  for (size_t n = 0; n < sizeof (cases) / sizeof (cases[0]); n++)
    assert_typeid_compare_laws (&cases[n]);
}

CU_Test (ddsc_typewrap, typeid_compare_impl_orders_null)
{
  struct DDS_XTypes_TypeIdentifier tid = { ._d = DDS_XTypes_TK_INT32 };

  assert_cmp_sign ("null/null", ddsi_typeid_compare_impl (NULL, NULL), 0);
  assert_cmp_sign ("null/non-null", ddsi_typeid_compare_impl (NULL, &tid), -1);
  assert_cmp_sign ("non-null/null", ddsi_typeid_compare_impl (&tid, NULL), 1);
}

/* An SCC identifier prints with its kind, index, length and full hash */
CU_Test (ddsc_typewrap, scc_typeid_str)
{
  ddsi_typeid_t tid = { .x = {
    ._d = DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT,
    ._u.sc_component_id = { .sc_component_id = { ._d = DDS_XTypes_EK_COMPLETE }, .scc_length = 12, .scc_index = 10 }
  } };
  memcpy (tid.x._u.sc_component_id.sc_component_id._u.hash, recursive_vector_a.complete, sizeof (recursive_vector_a.complete));
  struct ddsi_typeid_str str;
  char expected[sizeof (str.str)];
  const uint8_t *h = recursive_vector_a.complete;
  (void) snprintf (expected, sizeof (expected), "[SCC COMPLETE 10/12 %02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x]",
                   h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7], h[8], h[9], h[10], h[11], h[12], h[13]);
  CU_ASSERT_STREQ (ddsi_make_typeid_str (&str, &tid), expected);
  CU_ASSERT_EQ (strlen (expected), sizeof (str.str) - 1);

  tid.x._u.sc_component_id.sc_component_id._d = DDS_XTypes_EK_MINIMAL;
  tid.x._u.sc_component_id.scc_index = 0;
  tid.x._u.sc_component_id.scc_length = 2;
  CU_ASSERT_EQ (strncmp (ddsi_make_typeid_str (&str, &tid), "[SCC MINIMAL 0/2 ", 17), 0);
}

CU_Test (ddsc_typewrap, large_map_kind_uses_key_identifier)
{
  struct DDS_XTypes_TypeIdentifier key_typeid = {
    ._d = DDS_XTypes_EK_COMPLETE,
    ._u.equivalence_hash = { 1 }
  };
  struct DDS_XTypes_TypeIdentifier element_typeid = { ._d = DDS_XTypes_TK_INT32 };
  ddsi_typeid_t map_typeid = {
    .x = {
      ._d = DDS_XTypes_TI_PLAIN_MAP_LARGE,
      ._u.map_ldefn = {
        .header = { .equiv_kind = DDS_XTypes_EK_COMPLETE },
        .bound = 1000,
        .element_identifier = &element_typeid,
        .key_identifier = &key_typeid
      }
    }
  };
  CU_ASSERT_EQ (ddsi_typeid_kind (&map_typeid), DDSI_TYPEID_KIND_PLAIN_COLLECTION_COMPLETE);
}

CU_Test (ddsc_typewrap, strong_assignability_hash_identified_sequence, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type integer = { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE,
    ._d = DDS_XTypes_TK_INT32, .id.x._d = DDS_XTypes_TK_INT32 } };
  struct xt_struct_member value = { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &integer };
  struct ddsi_type element[2], sequence[2], outer[2];
  ddsi_xt_get_namehash (value.detail.name_hash, "value");
  ddsrt_strlcpy (value.detail.name, "value", sizeof (value.detail.name));

  for (uint8_t i = 0; i < 2; i++)
  {
    const bool minimal = i == 0;
    const ddsi_typeid_kind_t kind = minimal ? DDSI_TYPEID_KIND_MINIMAL : DDSI_TYPEID_KIND_COMPLETE;
    init_assignability_struct (&element[i], i, DDS_XTypes_IS_FINAL, 1, &value);
    ddsi_xt_get_typeid_impl (&element[i].xt, &element[i].xt.id.x, kind);
    element[i].xt.kind = kind;

    /* The collection's TypeObject determines its hash identifier. Ordinary
       element flags are also legal on a hash-identified collection. */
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
    init_assignability_sequence (&outer[i], &sequence[i], (uint8_t) (i + 1), minimal);
  }

  /* Different outer bounds force a strong check of the inner sequences.
     Their final element makes both non-delimited, so minimal equivalence
     is the only way either comparison can succeed. */
  const dds_type_consistency_enforcement_qospolicy_t tce = { .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION,
    .ignore_sequence_bounds = true };
  struct ddsi_non_assignability_reason reason;
  CU_ASSERT (ddsi_xt_is_assignable_from (gv, &outer[0].xt, &outer[1].xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
  CU_ASSERT (ddsi_xt_is_assignable_from (gv, &outer[1].xt, &outer[0].xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
}

CU_TheoryDataPoints (ddsc_typewrap, union_default_discriminator_alias) = {
  CU_DataPoints (bool, false, true),
  CU_DataPoints (bool, false, true)
};

CU_Theory ((bool alias_first, bool label_on_default), ddsc_typewrap, union_default_discriminator_alias,
    .init = typewrap_init, .fini = typewrap_fini)
{
  struct DDS_XTypes_TypeObject alias_obj = { ._d = DDS_XTypes_EK_COMPLETE, ._u.complete = {
    ._d = DDS_XTypes_TK_ALIAS, ._u.alias_type = {
      .header.detail.type_name = "BoolAlias", .body.common.related_type._d = DDS_XTypes_TK_BOOLEAN
    } } };
  ddsi_typeid_t alias_id, union_id;
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&alias_obj, &alias_id), DDS_RETCODE_OK);

  /* The two labels cover Boolean. The default is reachable precisely when
     one of them belongs to the default member itself. */
  int32_t labels[] = { 0, 1 };
  struct DDS_XTypes_CompleteUnionMember members[] = {
    { .common = { .member_id = 1, .member_flags = DDS_XTypes_TRY_CONSTRUCT1, .type_id._d = DDS_XTypes_TK_INT32,
                  .label_seq = { ._length = label_on_default ? 1u : 2u, ._buffer = labels } }, .detail.name = "a" },
    { .common = { .member_id = 2, .member_flags = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_IS_DEFAULT,
                  .type_id._d = DDS_XTypes_TK_INT32,
                  .label_seq = { ._length = label_on_default ? 1u : 0u, ._buffer = &labels[1] } }, .detail.name = "b" }
  };
  struct DDS_XTypes_TypeObject union_obj = { ._d = DDS_XTypes_EK_COMPLETE, ._u.complete = {
    ._d = DDS_XTypes_TK_UNION, ._u.union_type = {
      .union_flags = DDS_XTypes_IS_FINAL, .header.detail.type_name = "BoolUnion",
      .discriminator.common = { .member_flags = DDS_XTypes_TRY_CONSTRUCT1, .type_id = alias_id.x },
      .member_seq = { ._length = 2, ._buffer = members }
    } } };
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&union_obj, &union_id), DDS_RETCODE_OK);

  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type *alias, *un;
  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &alias, &alias_id), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &un, &union_id), DDS_RETCODE_OK);
  if (alias_first)
  {
    CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, alias, &alias_obj), DDS_RETCODE_OK);
    CU_ASSERT_EQ (alias->state, DDSI_TYPE_RESOLVED);
    CU_ASSERT_EQ (un->state, DDSI_TYPE_UNRESOLVED);
    CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, un, &union_obj), label_on_default ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER);
  }
  else
  {
    CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, un, &union_obj), DDS_RETCODE_OK);
    CU_ASSERT_EQ (un->state, DDSI_TYPE_PARTIAL_RESOLVED);
    CU_ASSERT_EQ (alias->state, DDSI_TYPE_UNRESOLVED);
    CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, alias, &alias_obj), DDS_RETCODE_OK);
  }
  CU_ASSERT_EQ (alias->state, DDSI_TYPE_RESOLVED);
  CU_ASSERT_EQ (un->state, label_on_default ? DDSI_TYPE_RESOLVED : DDSI_TYPE_INVALID);
  ddsi_type_unref_locked (gv, un);
  ddsi_type_unref_locked (gv, alias);
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

CU_Test (ddsc_typewrap, union_default_domain, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type integer = { .xt._d = DDS_XTypes_TK_INT32 };
  struct ddsi_type disc = { .xt._d = DDS_XTypes_TK_INT8 };
  int32_t labels[256];
  for (uint32_t i = 0; i < 256; i++)
    labels[i] = INT8_MIN + (int32_t) i;
  struct xt_union_member members[] = {
    { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &integer, .label_seq = { ._length = 256, ._buffer = labels }, .detail.name = "a" },
    { .id = 2, .flags = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_IS_DEFAULT, .type = &integer, .detail.name = "d" }
  };
  struct ddsi_type un = { .xt = { .kind = DDSI_TYPEID_KIND_COMPLETE, ._d = DDS_XTypes_TK_UNION, ._u.union_type = {
    .flags = DDS_XTypes_IS_FINAL, .disc_type = &disc, .disc_flags = DDS_XTypes_TRY_CONSTRUCT1,
    .members = { .length = 1, .seq = members } } } };
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &un), DDS_RETCODE_OK); /* full coverage without default */
  un.xt._u.union_type.members.length = 2;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &un), DDS_RETCODE_BAD_PARAMETER);
  members[0].label_seq._length--;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &un), DDS_RETCODE_OK);
  disc.xt._d = DDS_XTypes_TK_INT64;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &un), DDS_RETCODE_OK);

  /* Only the two enumerators and the four combinations of the two declared
     flags matter, regardless of the storage width or gaps in their values. */
  struct xt_enum_literal literals[] = { { .value = 0 }, { .value = 4, .detail.name_hash = { 1 } } };
  disc.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  disc.xt._d = DDS_XTypes_TK_ENUM;
  disc.xt._u.enum_type = (struct xt_enum) { .flags = DDS_XTypes_IS_FINAL, .bit_bound = 8,
    .literals = { .length = 2, .seq = literals } };
  labels[0] = 0; labels[1] = 4;
  members[0].label_seq._length = 2;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &un), DDS_RETCODE_BAD_PARAMETER);
  members[0].label_seq._length--;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &un), DDS_RETCODE_OK);

  struct xt_bitflag flags[] = { { .position = 0 }, { .position = 2, .detail.name_hash = { 1 } } };
  disc.xt._d = DDS_XTypes_TK_BITMASK;
  disc.xt._u.bitmask = (struct xt_bitmask) { .flags = DDS_XTypes_IS_FINAL, .bit_bound = 64,
    .bitflags = { .length = 2, .seq = flags } };
  labels[2] = 1; labels[3] = 5;
  members[0].label_seq._length = 4;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &un), DDS_RETCODE_BAD_PARAMETER);
  members[0].label_seq._length--;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &un), DDS_RETCODE_OK);
}

/* A plain sequence of ELEMENT */
static struct DDS_XTypes_TypeIdentifier key_plain_seq (const struct DDS_XTypes_TypeIdentifier *element)
{
  return (struct DDS_XTypes_TypeIdentifier) {
    ._d = DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL,
    ._u.seq_sdefn = {
      .header = { .equiv_kind = DDS_XTypes_EK_COMPLETE, .element_flags = DDS_XTypes_TRY_CONSTRUCT1 },
      .bound = 0,
      .element_identifier = (struct DDS_XTypes_TypeIdentifier *) element
    }
  };
}

static void key_check_typelib_empty (struct ddsi_domaingv *gv)
{
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typelib));
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typedeps));
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typedeps_reverse));
}

/* A recursive struct R, of which the type object is the only one in its
   component, with N members: the first refers to R through a sequence, the
   others have the types in MEMBER_TYPES */
struct key_scc {
  struct DDS_XTypes_TypeIdentifier self, seq_r;
  struct DDS_XTypes_CompleteStructMember *members;
  struct DDS_XTypes_TypeObject obj;
  DDS_XTypes_TypeIdentifierTypeObjectPair pair;
  dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair pairseq;
};

static void init_key_scc (struct key_scc *c, const char *name, uint32_t n, const ddsi_typeid_t *member_types)
{
  memset (c, 0, sizeof (*c));
  c->self._d = DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT;
  c->self._u.sc_component_id.sc_component_id._d = DDS_XTypes_EK_COMPLETE;
  c->self._u.sc_component_id.scc_length = 1;
  c->self._u.sc_component_id.scc_index = 1;
  c->seq_r = key_plain_seq (&c->self);
  c->members = ddsrt_calloc (n, sizeof (*c->members));
  for (uint32_t i = 0; i < n; i++)
  {
    c->members[i].common.member_id = i;
    c->members[i].common.member_flags = DDS_XTypes_TRY_CONSTRUCT1;
    c->members[i].common.member_type_id = (i == 0) ? c->seq_r : member_types[i - 1].x;
    (void) snprintf (c->members[i].detail.name, sizeof (c->members[i].detail.name), "m%"PRIu32, i);
  }
  c->obj._d = DDS_XTypes_EK_COMPLETE;
  c->obj._u.complete._d = DDS_XTypes_TK_STRUCTURE;
  c->obj._u.complete._u.struct_type.struct_flags = DDS_XTypes_IS_FINAL;
  c->obj._u.complete._u.struct_type.member_seq = (DDS_XTypes_CompleteStructMemberSeq) { ._maximum = n, ._length = n, ._buffer = c->members, ._release = false };
  ddsrt_strlcpy (c->obj._u.complete._u.struct_type.header.detail.type_name, name,
      sizeof (c->obj._u.complete._u.struct_type.header.detail.type_name));
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_scc_hash (c->self._u.sc_component_id.sc_component_id._u.hash, &c->obj, 1), DDS_RETCODE_OK);
  c->pair.type_identifier = c->self;
  c->pair.type_object = c->obj;
  c->pairseq = (dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair) { ._maximum = 1, ._length = 1, ._buffer = &c->pair, ._release = false };
}

/* A struct NAME with a member of each of the N types in MEMBER_TYPES, with
   the flags in MEMBER_FLAGS added */
static void init_struct_members_typeobject (struct DDS_XTypes_TypeObject *obj, struct DDS_XTypes_CompleteStructMember *members, const char *name, uint32_t n, const struct DDS_XTypes_TypeIdentifier *member_types, const uint16_t *member_flags, ddsi_typeid_t *id)
{
  for (uint32_t i = 0; i < n; i++)
  {
    memset (&members[i], 0, sizeof (members[i]));
    members[i].common.member_id = i;
    members[i].common.member_flags = DDS_XTypes_TRY_CONSTRUCT1 | member_flags[i];
    members[i].common.member_type_id = member_types[i];
    (void) snprintf (members[i].detail.name, sizeof (members[i].detail.name), "m%"PRIu32, i);
  }
  *obj = (struct DDS_XTypes_TypeObject) {
    ._d = DDS_XTypes_EK_COMPLETE,
    ._u.complete = { ._d = DDS_XTypes_TK_STRUCTURE, ._u.struct_type = {
      .struct_flags = DDS_XTypes_IS_FINAL,
      .member_seq = { ._maximum = n, ._length = n, ._buffer = members, ._release = false } } }
  };
  ddsrt_strlcpy (obj->_u.complete._u.struct_type.header.detail.type_name, name, sizeof (obj->_u.complete._u.struct_type.header.detail.type_name));
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (obj, id), DDS_RETCODE_OK);
}

/* R { sequence<R> m0; Y m1; Z m2; } is recursive, Z is never defined, and
   in a key all of R is, as it has no key members. Top has R in its key
   through a bounded sequence B and is invalid because its next key member
   has an optional member. Validating Top finishes R and B before finding that, and Y
   only becomes invalid in a key when X, which has an optional member,
   arrives. R and B are then not valid in a key either, and a topic type P
   with B in its key is refused when it arrives, rather than waiting for Z
   for ever. */
CU_Test (ddsc_typewrap, key_validity_after_failure_in_recursive_type, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  const ddsi_typeid_t int32_id = { .x = { ._d = DDS_XTypes_TK_INT32 } };
  enum { X, Y, BAD, TOP, P, NTYPES };
  struct DDS_XTypes_TypeObject objs[NTYPES];
  struct DDS_XTypes_CompleteStructMember members[NTYPES][2];
  ddsi_typeid_t ids[NTYPES], z_id;
  init_test_hash_id (&z_id, 42);
  init_struct_members_typeobject (&objs[X], members[X], "X", 1, &int32_id.x, (const uint16_t[]) { DDS_XTypes_IS_OPTIONAL }, &ids[X]);
  init_struct_members_typeobject (&objs[Y], members[Y], "Y", 1, &ids[X].x, (const uint16_t[]) { 0 }, &ids[Y]);
  struct key_scc r;
  init_key_scc (&r, "R", 3, (const ddsi_typeid_t[]) { ids[Y], z_id });
  struct DDS_XTypes_TypeIdentifier b = key_plain_seq (&r.self);
  b._u.seq_sdefn.bound = 5;
  init_struct_members_typeobject (&objs[BAD], members[BAD], "Bad", 1, &int32_id.x, (const uint16_t[]) { DDS_XTypes_IS_OPTIONAL }, &ids[BAD]);
  init_struct_members_typeobject (&objs[TOP], members[TOP], "Top", 2, (const struct DDS_XTypes_TypeIdentifier[]) { b, ids[BAD].x },
      (const uint16_t[]) { DDS_XTypes_IS_KEY, DDS_XTypes_IS_KEY }, &ids[TOP]);
  init_struct_members_typeobject (&objs[P], members[P], "P", 1, &b, (const uint16_t[]) { DDS_XTypes_IS_KEY }, &ids[P]);

  struct ddsi_type *types[NTYPES], *rtype, *btype;
  bool complete;
  ddsrt_mutex_lock (&gv->typelib_lock);
  for (uint32_t n = 0; n < NTYPES; n++)
    CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &types[n], &ids[n]), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &rtype, &(ddsi_typeid_t) { .x = r.self }), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &btype, &(ddsi_typeid_t) { .x = b }), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsi_type_add_scc_typeobjs_locked (gv, &r.pairseq, &r.self, true, &complete), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, types[Y], &objs[Y]), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, types[BAD], &objs[BAD]), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, types[TOP], &objs[TOP]), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (types[TOP]->state, DDSI_TYPE_INVALID);
  CU_ASSERT_EQ (rtype->state, DDSI_TYPE_PARTIAL_RESOLVED);
  CU_ASSERT_EQ (btype->state, DDSI_TYPE_PARTIAL_RESOLVED);
  CU_ASSERT_NEQ (rtype->key_validity, DDSI_TYPE_KEY_INVALID);
  CU_ASSERT_NEQ (btype->key_validity, DDSI_TYPE_KEY_INVALID);

  CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, types[X], &objs[X]), DDS_RETCODE_OK);
  CU_ASSERT_NEQ (rtype->key_validity, DDSI_TYPE_KEY_VALID);
  CU_ASSERT_NEQ (btype->key_validity, DDSI_TYPE_KEY_VALID);
  CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, types[P], &objs[P]), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (types[P]->state, DDSI_TYPE_INVALID);

  ddsi_type_unref_locked (gv, btype);
  ddsi_type_unref_locked (gv, rtype);
  for (uint32_t n = 0; n < NTYPES; n++)
  {
    ddsi_type_unref_locked (gv, types[n]);
    ddsi_typeid_fini (&ids[n]);
  }
  key_check_typelib_empty (gv);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  ddsrt_free (r.members);
}

/* A recursive struct R with many members, and many types D that have R in
   their key and are invalid because of their next key member. Each D
   finishes validating R in a key before it fails, which is recorded the
   first time, and then each takes constant time rather than time linear in
   the number of members of R. */
CU_Test (ddsc_typewrap, key_validity_failures_through_recursive_type, .init = typewrap_init, .fini = typewrap_fini, .timeout = 30)
{
  enum { M = 8000, W = 8000 };
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  const ddsi_typeid_t int32_id = { .x = { ._d = DDS_XTypes_TK_INT32 } };
  ddsi_typeid_t *member_types = ddsrt_malloc ((M - 1) * sizeof (*member_types));
  for (uint32_t i = 0; i < M - 1; i++)
    member_types[i] = int32_id;
  struct key_scc r;
  init_key_scc (&r, "R", M, member_types);
  ddsrt_free (member_types);
  struct DDS_XTypes_TypeObject bad_obj;
  struct DDS_XTypes_CompleteStructMember bad_member;
  ddsi_typeid_t bad_id;
  init_struct_members_typeobject (&bad_obj, &bad_member, "Bad", 1, &int32_id.x, (const uint16_t[]) { DDS_XTypes_IS_OPTIONAL }, &bad_id);
  struct DDS_XTypes_TypeObject *objs = ddsrt_malloc (W * sizeof (*objs));
  struct DDS_XTypes_CompleteStructMember *members = ddsrt_malloc (2 * W * sizeof (*members));
  ddsi_typeid_t *ids = ddsrt_malloc (W * sizeof (*ids));
  for (uint32_t n = 0; n < W; n++)
  {
    char name[32];
    (void) snprintf (name, sizeof (name), "D%"PRIu32, n);
    init_struct_members_typeobject (&objs[n], &members[2 * n], name, 2, (const struct DDS_XTypes_TypeIdentifier[]) { r.self, bad_id.x },
        (const uint16_t[]) { DDS_XTypes_IS_KEY, DDS_XTypes_IS_KEY }, &ids[n]);
  }

  struct ddsi_type *rtype, *bad, **types = ddsrt_malloc (W * sizeof (*types));
  bool complete;
  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &rtype, &(ddsi_typeid_t) { .x = r.self }), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &bad, &bad_id), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsi_type_add_scc_typeobjs_locked (gv, &r.pairseq, &r.self, true, &complete), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, bad, &bad_obj), DDS_RETCODE_OK);
  CU_ASSERT_EQ (rtype->state, DDSI_TYPE_RESOLVED);
  const dds_time_t t0 = dds_time ();
  for (uint32_t n = 0; n < W; n++)
  {
    CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &types[n], &ids[n]), DDS_RETCODE_OK);
    CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, types[n], &objs[n]), DDS_RETCODE_BAD_PARAMETER);
  }
  const dds_time_t t1 = dds_time ();
  CU_ASSERT_EQ (rtype->key_validity, DDSI_TYPE_KEY_VALID);
  for (uint32_t n = 0; n < W; n++)
  {
    ddsi_type_unref_locked (gv, types[n]);
    ddsi_typeid_fini (&ids[n]);
  }
  ddsi_type_unref_locked (gv, bad);
  ddsi_type_unref_locked (gv, rtype);
  key_check_typelib_empty (gv);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  tprintf ("%d invalid types in %.3f s\n", (int) W, (double) (t1 - t0) / 1e9);
  ddsi_typeid_fini (&bad_id);
  ddsrt_free (types);
  ddsrt_free (ids);
  ddsrt_free (members);
  ddsrt_free (objs);
  ddsrt_free (r.members);
}

/* A struct NAME of which member I has type MEMBER_TYPES[I] and flags
   MEMBER_FLAGS[I], as the type object of slot SLOT of a recursive type,
   without a type identifier of its own */
static void init_scc_struct_typeobject (struct DDS_XTypes_TypeObject *obj, struct DDS_XTypes_CompleteStructMember *members, const char *name, uint32_t n, const struct DDS_XTypes_TypeIdentifier *member_types, const uint16_t *member_flags)
{
  for (uint32_t i = 0; i < n; i++)
  {
    memset (&members[i], 0, sizeof (members[i]));
    members[i].common.member_id = i;
    members[i].common.member_flags = DDS_XTypes_TRY_CONSTRUCT1 | member_flags[i];
    members[i].common.member_type_id = member_types[i];
    (void) snprintf (members[i].detail.name, sizeof (members[i].detail.name), "m%"PRIu32, i);
  }
  *obj = (struct DDS_XTypes_TypeObject) {
    ._d = DDS_XTypes_EK_COMPLETE,
    ._u.complete = { ._d = DDS_XTypes_TK_STRUCTURE, ._u.struct_type = {
      .struct_flags = DDS_XTypes_IS_FINAL,
      .member_seq = { ._maximum = n, ._length = n, ._buffer = members, ._release = false } } }
  };
  ddsrt_strlcpy (obj->_u.complete._u.struct_type.header.detail.type_name, name, sizeof (obj->_u.complete._u.struct_type.header.detail.type_name));
}

/* A failed validation of a key does not record a type as valid in a key if
   the key has a member of a recursive type that it did not record, as
   then later finding that member not valid in a key does not reach the
   type. The recursive type has W { H h; U u; }, U { @key int32 k;
   sequence<Z> z; } and Z { sequence<W> w; @optional int32 o; }; X { W w; M
   m; } waits for M. The validation of T { @key X x; @key Z z; } finishes X
   and W, but not Z, which is not valid in a key, and so W is valid in a key
   only if Z is. Then H { @optional int32 o; } arrives, which makes W and X
   invalid in a key, and so Y { @key X x; } is refused when it arrives,
   rather than once M arrives. */
CU_Test (ddsc_typewrap, key_validity_after_failure_through_unfinished_recursive_type, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  const ddsi_typeid_t int32_id = { .x = { ._d = DDS_XTypes_TK_INT32 } };
  enum { H, M, X, T, Y, NTYPES };
  enum { W, U, Z, NSCC };
  struct DDS_XTypes_TypeObject objs[NTYPES], scc_objs[NSCC];
  struct DDS_XTypes_CompleteStructMember members[NTYPES][2], scc_members[NSCC][2];
  ddsi_typeid_t ids[NTYPES];
  struct DDS_XTypes_TypeIdentifier scc_ids[NSCC];
  memset (scc_ids, 0, sizeof (scc_ids));
  for (uint32_t i = 0; i < NSCC; i++)
  {
    scc_ids[i]._d = DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT;
    scc_ids[i]._u.sc_component_id.sc_component_id._d = DDS_XTypes_EK_COMPLETE;
    scc_ids[i]._u.sc_component_id.scc_length = NSCC;
    scc_ids[i]._u.sc_component_id.scc_index = (int32_t) i + 1;
  }
  const struct DDS_XTypes_TypeIdentifier seq_z = key_plain_seq (&scc_ids[Z]), seq_w = key_plain_seq (&scc_ids[W]);
  init_struct_members_typeobject (&objs[H], members[H], "H", 1, &int32_id.x, (const uint16_t[]) { DDS_XTypes_IS_OPTIONAL }, &ids[H]);
  init_struct_members_typeobject (&objs[M], members[M], "M", 1, &int32_id.x, (const uint16_t[]) { 0 }, &ids[M]);
  /* W refers to U directly, which gets the hash of the component once that
     is known */
  init_scc_struct_typeobject (&scc_objs[W], scc_members[W], "W", 2, (const struct DDS_XTypes_TypeIdentifier[]) { ids[H].x, scc_ids[U] }, (const uint16_t[]) { 0, 0 });
  init_scc_struct_typeobject (&scc_objs[U], scc_members[U], "U", 2, (const struct DDS_XTypes_TypeIdentifier[]) { int32_id.x, seq_z }, (const uint16_t[]) { DDS_XTypes_IS_KEY, 0 });
  init_scc_struct_typeobject (&scc_objs[Z], scc_members[Z], "Z", 2, (const struct DDS_XTypes_TypeIdentifier[]) { seq_w, int32_id.x }, (const uint16_t[]) { 0, DDS_XTypes_IS_OPTIONAL });
  DDS_XTypes_EquivalenceHash hash;
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_scc_hash (hash, scc_objs, NSCC), DDS_RETCODE_OK);
  for (uint32_t i = 0; i < NSCC; i++)
    memcpy (scc_ids[i]._u.sc_component_id.sc_component_id._u.hash, hash, sizeof (hash));
  scc_members[W][1].common.member_type_id = scc_ids[U];
  DDS_XTypes_TypeIdentifierTypeObjectPair scc_pairs[NSCC];
  for (uint32_t i = 0; i < NSCC; i++)
    scc_pairs[i] = (DDS_XTypes_TypeIdentifierTypeObjectPair) { .type_identifier = scc_ids[i], .type_object = scc_objs[i] };
  const dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair scc_seq = { ._maximum = NSCC, ._length = NSCC, ._buffer = scc_pairs, ._release = false };
  init_struct_members_typeobject (&objs[X], members[X], "X", 2, (const struct DDS_XTypes_TypeIdentifier[]) { scc_ids[W], ids[M].x }, (const uint16_t[]) { 0, 0 }, &ids[X]);
  init_struct_members_typeobject (&objs[T], members[T], "T", 2, (const struct DDS_XTypes_TypeIdentifier[]) { ids[X].x, scc_ids[Z] },
      (const uint16_t[]) { DDS_XTypes_IS_KEY, DDS_XTypes_IS_KEY }, &ids[T]);
  init_struct_members_typeobject (&objs[Y], members[Y], "Y", 1, &ids[X].x, (const uint16_t[]) { DDS_XTypes_IS_KEY }, &ids[Y]);

  struct ddsi_type *types[NTYPES], *scc_types[NSCC];
  bool complete;
  ddsrt_mutex_lock (&gv->typelib_lock);
  for (uint32_t n = 0; n < NTYPES; n++)
    CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &types[n], &ids[n]), DDS_RETCODE_OK);
  for (uint32_t n = 0; n < NSCC; n++)
    CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &scc_types[n], &(ddsi_typeid_t) { .x = scc_ids[n] }), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsi_type_add_scc_typeobjs_locked (gv, &scc_seq, &scc_ids[W], true, &complete), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, types[X], &objs[X]), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, types[T], &objs[T]), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (types[X]->state, DDSI_TYPE_PARTIAL_RESOLVED);
  CU_ASSERT_NEQ (types[X]->key_validity, DDSI_TYPE_KEY_VALID);
  CU_ASSERT_NEQ (scc_types[W]->key_validity, DDSI_TYPE_KEY_VALID);
  CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, types[H], &objs[H]), DDS_RETCODE_OK);
  CU_ASSERT_NEQ (types[X]->key_validity, DDSI_TYPE_KEY_VALID);
  CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, types[Y], &objs[Y]), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (types[Y]->state, DDSI_TYPE_INVALID);
  CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, types[M], &objs[M]), DDS_RETCODE_OK);
  CU_ASSERT_EQ (types[X]->state, DDSI_TYPE_RESOLVED);
  CU_ASSERT_EQ (types[X]->key_validity, DDSI_TYPE_KEY_INVALID);

  for (uint32_t n = 0; n < NSCC; n++)
    ddsi_type_unref_locked (gv, scc_types[n]);
  for (uint32_t n = 0; n < NTYPES; n++)
  {
    ddsi_type_unref_locked (gv, types[n]);
    ddsi_typeid_fini (&ids[n]);
  }
  key_check_typelib_empty (gv);
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

/* A struct A with many members, of which the last is a recursive struct R
   { sequence<R> m0; @optional int32 m1; } that is not valid in a key, and
   many types D that have A in their key. The first D records that A is not
   valid in a key, as the validation failed in it, also though it followed
   a member of a recursive type, and then each takes constant time rather
   than time linear in the number of members of A. */
CU_Test (ddsc_typewrap, key_validity_failures_in_recursive_member, .init = typewrap_init, .fini = typewrap_fini, .timeout = 30)
{
  enum { M = 8000, W = 8000 };
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  const ddsi_typeid_t int32_id = { .x = { ._d = DDS_XTypes_TK_INT32 } };
  struct key_scc r;
  init_key_scc (&r, "R", 2, &int32_id);
  r.members[1].common.member_flags |= DDS_XTypes_IS_OPTIONAL;
  memset (r.self._u.sc_component_id.sc_component_id._u.hash, 0, sizeof (r.self._u.sc_component_id.sc_component_id._u.hash));
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_scc_hash (r.self._u.sc_component_id.sc_component_id._u.hash, &r.obj, 1), DDS_RETCODE_OK);
  r.pair.type_identifier = r.self;
  struct DDS_XTypes_TypeIdentifier *a_types = ddsrt_malloc (M * sizeof (*a_types));
  uint16_t *a_flags = ddsrt_calloc (M, sizeof (*a_flags));
  for (uint32_t i = 0; i < M - 1; i++)
    a_types[i] = int32_id.x;
  a_types[M - 1] = r.self;
  struct DDS_XTypes_TypeObject a_obj;
  struct DDS_XTypes_CompleteStructMember *a_members = ddsrt_malloc (M * sizeof (*a_members));
  ddsi_typeid_t a_id;
  init_struct_members_typeobject (&a_obj, a_members, "A", M, a_types, a_flags, &a_id);
  ddsrt_free (a_flags);
  ddsrt_free (a_types);
  struct DDS_XTypes_TypeObject *objs = ddsrt_malloc (W * sizeof (*objs));
  struct DDS_XTypes_CompleteStructMember *members = ddsrt_malloc (2 * W * sizeof (*members));
  ddsi_typeid_t *ids = ddsrt_malloc (W * sizeof (*ids));
  for (uint32_t n = 0; n < W; n++)
  {
    char name[32];
    (void) snprintf (name, sizeof (name), "D%"PRIu32, n);
    init_struct_members_typeobject (&objs[n], &members[2 * n], name, 2, (const struct DDS_XTypes_TypeIdentifier[]) { a_id.x, int32_id.x },
        (const uint16_t[]) { DDS_XTypes_IS_KEY, 0 }, &ids[n]);
  }

  struct ddsi_type *rtype, *atype, **types = ddsrt_malloc (W * sizeof (*types));
  bool complete;
  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &rtype, &(ddsi_typeid_t) { .x = r.self }), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &atype, &a_id), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsi_type_add_scc_typeobjs_locked (gv, &r.pairseq, &r.self, true, &complete), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, atype, &a_obj), DDS_RETCODE_OK);
  CU_ASSERT_EQ (rtype->state, DDSI_TYPE_RESOLVED);
  CU_ASSERT_EQ (atype->state, DDSI_TYPE_RESOLVED);
  const dds_time_t t0 = dds_time ();
  for (uint32_t n = 0; n < W; n++)
  {
    CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &types[n], &ids[n]), DDS_RETCODE_OK);
    CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, types[n], &objs[n]), DDS_RETCODE_BAD_PARAMETER);
    if (n == 0)
      CU_ASSERT_EQ (atype->key_validity, DDSI_TYPE_KEY_INVALID);
  }
  const dds_time_t t1 = dds_time ();
  for (uint32_t n = 0; n < W; n++)
  {
    ddsi_type_unref_locked (gv, types[n]);
    ddsi_typeid_fini (&ids[n]);
  }
  ddsi_type_unref_locked (gv, atype);
  ddsi_type_unref_locked (gv, rtype);
  key_check_typelib_empty (gv);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  tprintf ("%d invalid types in %.3f s\n", (int) W, (double) (t1 - t0) / 1e9);
  ddsi_typeid_fini (&a_id);
  ddsrt_free (types);
  ddsrt_free (ids);
  ddsrt_free (members);
  ddsrt_free (objs);
  ddsrt_free (a_members);
  ddsrt_free (r.members);
}

/* A map of KEY to VALUE, for a direct call to the assignability check */
static void init_assignability_map (struct ddsi_type *map, struct ddsi_type *key, struct ddsi_type *value)
{
  *map = (struct ddsi_type) {
    .refc = 1,
    .xt = { .kind = DDSI_TYPEID_KIND_PLAIN_COLLECTION_COMPLETE, ._d = DDS_XTypes_TK_MAP,
      ._u.map = { .c = { .ek = DDS_XTypes_EK_COMPLETE, .element_flags = DDS_XTypes_TRY_CONSTRUCT1, .element_type = value },
        .key_flags = DDS_XTypes_TRY_CONSTRUCT1, .key_type = key },
      .id.x = { ._d = DDS_XTypes_TI_PLAIN_MAP_SMALL, ._u.map_sdefn = {
        .header = { .equiv_kind = DDS_XTypes_EK_COMPLETE, .element_flags = DDS_XTypes_TRY_CONSTRUCT1 },
        .element_identifier = &value->xt.id.x, .key_flags = DDS_XTypes_TRY_CONSTRUCT1, .key_identifier = &key->xt.id.x } } }
  };
}

/* A bitmask and the unsigned integer of its size are assignable as such,
   but XCDR2 frames a map with a DHEADER unless both its key and element
   types are primitive, so a bitmask on one side and an integer on the other
   are refused if only one of the maps would have a DHEADER. Both sets of
   rules, both interpretations of strong assignability and both
   directions. */
CU_Test (ddsc_typewrap, bitmask_map_elements, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type u32 = { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE,
    ._d = DDS_XTypes_TK_UINT32, .id.x = { ._d = DDS_XTypes_TK_UINT32 } } };
  struct ddsi_type i16 = { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE,
    ._d = DDS_XTypes_TK_INT16, .id.x = { ._d = DDS_XTypes_TK_INT16 } } };
  struct ddsi_type str = { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE,
    ._d = DDS_XTypes_TK_STRING8, .id.x = { ._d = DDS_XTypes_TI_STRING8_SMALL } } };
  struct xt_bitflag flags[2] = { { .position = 0 }, { .position = 31 } };
  ddsrt_strlcpy (flags[0].detail.name, "F0", sizeof (flags[0].detail.name));
  ddsrt_strlcpy (flags[1].detail.name, "F31", sizeof (flags[1].detail.name));
  for (int i = 0; i < 2; i++)
    ddsi_xt_get_namehash (flags[i].detail.name_hash, flags[i].detail.name);
  struct ddsi_type bm = { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_COMPLETE, ._d = DDS_XTypes_TK_BITMASK,
    ._u.bitmask = { .flags = DDS_XTypes_IS_FINAL, .bit_bound = 32, .bitflags = { .length = 2, .seq = flags } } } };
  init_test_hash_id (&bm.xt.id, 1);
  /* Keys or values of u32 and bm with i16 for the other: one map is framed
     with a DHEADER, the other is not. With string values both are. */
  struct ddsi_type key_u, key_b, val_u, val_b, str_u, str_b;
  init_assignability_map (&key_u, &u32, &i16);
  init_assignability_map (&key_b, &bm, &i16);
  init_assignability_map (&val_u, &i16, &u32);
  init_assignability_map (&val_b, &i16, &bm);
  init_assignability_map (&str_u, &u32, &str);
  init_assignability_map (&str_b, &bm, &str);
  const struct { struct ddsi_type *u, *b; bool assignable; } pairs[] = {
    { &key_u, &key_b, false }, { &val_u, &val_b, false }, { &str_u, &str_b, true }
  };
  const dds_type_consistency_enforcement_qospolicy_t tce = { .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION };
  for (int rules = 0; rules < 2; rules++)
  {
    gv->config.assignability_rules = rules ? DDSI_ASSIGNABILITY_RULES_XTYPES_1_4_BETA1 : DDSI_ASSIGNABILITY_RULES_XTYPES_1_3;
    for (int strict = 0; strict < 2; strict++)
    {
      const enum ddsi_strong_assignability strong = strict ? DDSI_STRONG_ASSIGNABILITY_STRICT : DDSI_STRONG_ASSIGNABILITY_RELAXED;
      struct ddsi_non_assignability_reason reason;
      /* the element types themselves are assignable */
      CU_ASSERT (ddsi_xt_is_assignable_from (gv, &bm.xt, &u32.xt, &tce, strong, &reason, 0));
      CU_ASSERT (ddsi_xt_is_assignable_from (gv, &u32.xt, &bm.xt, &tce, strong, &reason, 0));
      for (size_t i = 0; i < sizeof (pairs) / sizeof (pairs[0]); i++)
      {
        for (int dir = 0; dir < 2; dir++)
        {
          struct ddsi_type *rd = dir ? pairs[i].b : pairs[i].u, *wr = dir ? pairs[i].u : pairs[i].b;
          CU_ASSERT_EQ (ddsi_xt_is_assignable_from (gv, &rd->xt, &wr->xt, &tce, strong, &reason, DDSI_NONASSIGN_REASON_DETAIL_PATH), pairs[i].assignable);
          if (!pairs[i].assignable)
          {
            CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_ELEMENT_FRAMING);
            CU_ASSERT (strstr (reason.detail, "XCDR2 framing") != NULL);
          }
          CU_ASSERT (ddsi_xt_is_assignable_from (gv, &rd->xt, &rd->xt, &tce, strong, &reason, 0));
        }
      }
    }
  }
  gv->config.assignability_rules = DDSI_ASSIGNABILITY_RULES_XTYPES_1_3;
}
