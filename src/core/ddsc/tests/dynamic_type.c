// Copyright(c) 2023 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#include <stdlib.h>
#include "CUnit/Theory.h"
#include "dds/dds.h"
#include "dds/ddsrt/atomics.h"
#include "dds/ddsrt/heap.h"
#include "dds/ddsrt/md5.h"
#include "dds/ddsrt/threads.h"
#include "dds/ddsi/ddsi_typelib.h"
#include "ddsi__dynamic_type.h"
#include "ddsi__typelib.h"
#include "ddsi__typewrap.h"
#include "ddsi__xt_impl.h"
#include "test_util.h"
#include "Space.h"
#include "DynamicTypeTypes.h"
#include "RecursiveVectors.h"
#include "recursive_vectors.h"

/* Run in isolation so we can check the type library state in the test. */
#define DDS_CONFIG "<Discovery><Tag>ddsc_dynamic_type_${CYCLONEDDS_PID}</Tag></Discovery>"

static dds_entity_t domain = 0, participant = 0;

static void dynamic_type_init(void)
{
  char *config = test_config_from_env (DDS_CONFIG, 0);
  domain = dds_create_domain (0, config);
  ddsrt_free (config);
  CU_ASSERT_GEQ_FATAL (domain, 0);
  participant = dds_create_participant (0, NULL, NULL);
  CU_ASSERT_GEQ_FATAL (participant, 0);
}

static void dynamic_type_no_recursive_init(void)
{
  char *config = test_config_from_env (DDS_CONFIG ",<Compatibility><AllowRecursiveTypes>false</AllowRecursiveTypes></Compatibility>", 0);
  domain = dds_create_domain (0, config);
  ddsrt_free (config);
  CU_ASSERT_GEQ_FATAL (domain, 0);
  participant = dds_create_participant (0, NULL, NULL);
  CU_ASSERT_GEQ_FATAL (participant, 0);
}

static void dynamic_type_fini(void)
{
  dds_return_t ret = dds_delete (participant);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_delete (domain);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
}

static void do_test (dds_dynamic_type_t *dtype)
{
  dds_return_t ret;
  dds_typeinfo_t *type_info;
  ret = dds_dynamic_type_register (dtype, &type_info);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_topic_descriptor_t *descriptor;
  ret = dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, participant, type_info, 0, &descriptor);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  char topic_name[100];
  create_unique_topic_name ("ddsc_dynamic_type", topic_name, sizeof (topic_name));
  dds_entity_t topic = dds_create_topic (participant, descriptor, topic_name, NULL, NULL);
  CU_ASSERT_GEQ_FATAL (topic, 0);

  dds_free_typeinfo (type_info);
  dds_delete_topic_descriptor (descriptor);
  dds_dynamic_type_unref (dtype);
}

CU_Test (ddsc_dynamic_type, basic, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t dstruct = dds_dynamic_type_create (participant,
    (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "dynamic_struct" });
  dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_PRIM(DDS_DYNAMIC_UINT32, "member_uint32"));
  do_test (&dstruct);
}

CU_Test (ddsc_dynamic_type, entity_kinds, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  char name[100];
  dds_entity_t publisher = dds_create_publisher (participant, NULL, NULL);
  dds_entity_t topic = dds_create_topic (participant, &Space_Type1_desc, create_unique_topic_name("ddsc_dynamic_type_test", name, sizeof name), NULL, NULL);

  const struct {
    dds_entity_t entity;
    dds_return_t ret;
  } tests[] = {
    { DDS_CYCLONEDDS_HANDLE, DDS_RETCODE_BAD_PARAMETER },
    { domain, DDS_RETCODE_OK },
    { participant, DDS_RETCODE_OK },
    { publisher, DDS_RETCODE_OK },
    { topic, DDS_RETCODE_OK }
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    dds_dynamic_type_t dstruct = dds_dynamic_type_create (tests[i].entity,
      (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "dynamic_struct" });
    CU_ASSERT_EQ_FATAL (dstruct.ret, tests[i].ret);
    if (tests[i].ret == DDS_RETCODE_OK)
    {
      dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_PRIM(DDS_DYNAMIC_UINT32, "member_uint32"));
      do_test (&dstruct);
    }
  }
}

static struct ddsi_type * get_ddsi_type (dds_dynamic_type_t *dtype)
{
  struct ddsi_domaingv *gv = get_domaingv (participant);
  dds_typeinfo_t *type_info;
  dds_return_t ret = dds_dynamic_type_register (dtype, &type_info);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  const ddsi_typeid_t *type_id = ddsi_typeinfo_complete_typeid (type_info);
  struct ddsi_type *type = ddsi_type_lookup (gv, type_id);
  CU_ASSERT_NEQ_FATAL (type, NULL);
  dds_free_typeinfo (type_info);
  return type;
}

/* Copy of the DDS_DYNAMIC_TYPE_SPEC_PRIM macro, without the explicit cast because
   that causes a build error on MSVC when used in a designated initializer. */
#define TYPE_SPEC_PRIM_NC(p) { .kind = DDS_DYNAMIC_TYPE_KIND_PRIMITIVE, .type.primitive = (p) }

typedef void (*type_init_fn) (dds_dynamic_type_t *);

static void tcr_init_enum (dds_dynamic_type_t *dtype) { dds_dynamic_type_add_enum_literal (dtype, "V1", DDS_DYNAMIC_ENUM_LITERAL_VALUE_AUTO, false); }
static void tcr_init_bitmask (dds_dynamic_type_t *dtype) { dds_dynamic_type_add_bitmask_field (dtype, "B1", DDS_DYNAMIC_BITMASK_POSITION_AUTO); }
static void tcr_init_struct (dds_dynamic_type_t *dtype) { dds_dynamic_type_add_member (dtype, DDS_DYNAMIC_MEMBER_PRIM(DDS_DYNAMIC_INT32, "s1")); }
static void tcr_init_union (dds_dynamic_type_t *dtype) { dds_dynamic_type_add_member (dtype, DDS_DYNAMIC_UNION_MEMBER_PRIM(DDS_DYNAMIC_INT32, "u1", 1, ((int32_t[]) { 1 }))); }

CU_Test (ddsc_dynamic_type, type_create, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  static const uint32_t bounds[] = { 10 };
  static const struct {
    dds_dynamic_type_descriptor_t desc;
    dds_return_t ret;
    DDS_XTypes_TypeKind xt_type_kind;
    type_init_fn init_fn;
  } tests[] = {
    { { .kind = DDS_DYNAMIC_NONE, .name = "t" }, DDS_RETCODE_BAD_PARAMETER, DDS_XTypes_TK_NONE, NULL },
    { { .kind = DDS_DYNAMIC_BOOLEAN, .name = "t" }, DDS_RETCODE_OK, DDS_XTypes_TK_BOOLEAN, NULL },
    { { .kind = DDS_DYNAMIC_BYTE, .name = "t" }, DDS_RETCODE_OK, DDS_XTypes_TK_BYTE, NULL },
    { { .kind = DDS_DYNAMIC_INT16, .name = "t" }, DDS_RETCODE_OK, DDS_XTypes_TK_INT16, NULL },
    { { .kind = DDS_DYNAMIC_INT32, .name = "t" }, DDS_RETCODE_OK, DDS_XTypes_TK_INT32, NULL },
    { { .kind = DDS_DYNAMIC_INT64, .name = "t" }, DDS_RETCODE_OK, DDS_XTypes_TK_INT64, NULL },
    { { .kind = DDS_DYNAMIC_UINT16, .name = "t" }, DDS_RETCODE_OK, DDS_XTypes_TK_UINT16, NULL },
    { { .kind = DDS_DYNAMIC_UINT32, .name = "t" }, DDS_RETCODE_OK, DDS_XTypes_TK_UINT32, NULL },
    { { .kind = DDS_DYNAMIC_UINT64, .name = "t" }, DDS_RETCODE_OK, DDS_XTypes_TK_UINT64, NULL },
    { { .kind = DDS_DYNAMIC_FLOAT32, .name = "t" }, DDS_RETCODE_OK, DDS_XTypes_TK_FLOAT32, NULL },
    { { .kind = DDS_DYNAMIC_FLOAT64, .name = "t" }, DDS_RETCODE_OK, DDS_XTypes_TK_FLOAT64, NULL },
    { { .kind = DDS_DYNAMIC_FLOAT128, .name = "t" }, DDS_RETCODE_OK, DDS_XTypes_TK_FLOAT128, NULL },
    { { .kind = DDS_DYNAMIC_INT8, .name = "t" }, DDS_RETCODE_OK, DDS_XTypes_TK_INT8, NULL },
    { { .kind = DDS_DYNAMIC_UINT8, .name = "t" }, DDS_RETCODE_OK, DDS_XTypes_TK_UINT8, NULL },
    { { .kind = DDS_DYNAMIC_CHAR8, .name = "t" }, DDS_RETCODE_OK, DDS_XTypes_TK_CHAR8, NULL },
    { { .kind = DDS_DYNAMIC_CHAR16, .name = "t" }, DDS_RETCODE_OK, DDS_XTypes_TK_CHAR16, NULL },
    { { .kind = DDS_DYNAMIC_STRING8, .name = "t" }, DDS_RETCODE_OK, DDS_XTypes_TK_STRING8, NULL },
    { { .kind = DDS_DYNAMIC_STRING16, .name = "t" }, DDS_RETCODE_OK, DDS_XTypes_TK_STRING16, NULL },
    { { .kind = DDS_DYNAMIC_ENUMERATION, .name = "t" }, DDS_RETCODE_OK, DDS_XTypes_TK_ENUM, tcr_init_enum },
    { { .kind = DDS_DYNAMIC_BITMASK, .name = "t" }, DDS_RETCODE_OK, DDS_XTypes_TK_BITMASK, tcr_init_bitmask },
    { { .kind = DDS_DYNAMIC_ALIAS, .name = "t", .base_type = TYPE_SPEC_PRIM_NC(DDS_DYNAMIC_INT32) }, DDS_RETCODE_OK, DDS_XTypes_TK_ALIAS, NULL },
    { { .kind = DDS_DYNAMIC_ARRAY, .name = "t", .element_type = TYPE_SPEC_PRIM_NC(DDS_DYNAMIC_INT32), .bounds = bounds, .num_bounds = 1 }, DDS_RETCODE_OK, DDS_XTypes_TK_ARRAY, NULL },
    { { .kind = DDS_DYNAMIC_SEQUENCE, .name = "t", .element_type = TYPE_SPEC_PRIM_NC(DDS_DYNAMIC_INT32) }, DDS_RETCODE_OK, DDS_XTypes_TK_SEQUENCE, NULL },
    { { .kind = DDS_DYNAMIC_MAP, .name = "t" }, DDS_RETCODE_UNSUPPORTED, DDS_XTypes_TK_NONE, NULL },
    { { .kind = DDS_DYNAMIC_STRUCTURE, .name = "t" }, DDS_RETCODE_OK, DDS_XTypes_TK_STRUCTURE, tcr_init_struct },
    { { .kind = DDS_DYNAMIC_UNION, .name = "t", .discriminator_type = TYPE_SPEC_PRIM_NC(DDS_DYNAMIC_INT32) }, DDS_RETCODE_OK, DDS_XTypes_TK_UNION, tcr_init_union },
    { { .kind = DDS_DYNAMIC_BITSET, .name = "t" }, DDS_RETCODE_UNSUPPORTED, DDS_XTypes_TK_NONE, NULL }
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    dds_dynamic_type_t dtype = dds_dynamic_type_create (participant, tests[i].desc);
    tprintf("create type kind %u, return code %d\n", tests[i].desc.kind, dtype.ret);
    CU_ASSERT_EQ_FATAL (dtype.ret, tests[i].ret);
    if (tests[i].ret == DDS_RETCODE_OK)
    {
      dds_dynamic_type_t dstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "t" });

      // add primitive type using macro
      if (tests[i].desc.kind <= DDS_DYNAMIC_CHAR16)
        dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_PRIM(tests[i].desc.kind, "mp"));

      // add elements for types that need at least one
      if (tests[i].init_fn != NULL)
        tests[i].init_fn (&dtype);

      // add member, also re-add for primitives
      dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER(dtype, "m"));

      // check that member(s) have expected type
      struct ddsi_type *type = get_ddsi_type (&dstruct);
      CU_ASSERT_EQ_FATAL (type->xt._u.structure.members.seq[0].type->xt._d, tests[i].xt_type_kind);
      if (tests[i].desc.kind <= DDS_DYNAMIC_CHAR16)
        CU_ASSERT_EQ_FATAL (type->xt._u.structure.members.seq[1].type->xt._d, tests[i].xt_type_kind);
      dds_dynamic_type_unref (&dstruct);
    }
  }
}

CU_Test (ddsc_dynamic_type, struct_member_id, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t dstruct;

  dstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "t" });
  dds_dynamic_type_set_autoid (&dstruct, DDS_DYNAMIC_TYPE_AUTOID_HASH);
  dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_PRIM(DDS_DYNAMIC_UINT16, "m1"));
  dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_ID_PRIM(DDS_DYNAMIC_UINT16, "m2", 123));
  dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_ID_PRIM(DDS_DYNAMIC_UINT16, "m2a", 0x0f000000u));
  dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_PRIM(DDS_DYNAMIC_UINT16, "m3"));
  dds_dynamic_type_add_member (&dstruct, ((dds_dynamic_member_descriptor_t) {
      .type = DDS_DYNAMIC_TYPE_SPEC_PRIM(DDS_DYNAMIC_UINT16),
      .name = "m0",
      .id = DDS_DYNAMIC_MEMBER_ID_AUTO,
      .index = DDS_DYNAMIC_MEMBER_INDEX_START
  }));

  struct ddsi_type *type = get_ddsi_type (&dstruct);
  CU_ASSERT_EQ_FATAL (type->xt._u.structure.members.length, 5);
  CU_ASSERT_EQ_FATAL (type->xt._u.structure.members.seq[0].id, ddsi_dynamic_type_member_hashid ("m0"));
  CU_ASSERT_EQ_FATAL (type->xt._u.structure.members.seq[1].id, ddsi_dynamic_type_member_hashid ("m1"));
  CU_ASSERT_EQ_FATAL (type->xt._u.structure.members.seq[2].id, 123);
  CU_ASSERT_EQ_FATAL (type->xt._u.structure.members.seq[3].id, 0x0f000000u);
  CU_ASSERT_EQ_FATAL (type->xt._u.structure.members.seq[4].id, ddsi_dynamic_type_member_hashid ("m3"));

  dds_dynamic_type_unref (&dstruct);

  /* There is no sequential id after the largest one */
  dstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "t" });
  dds_return_t ret = dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_ID_PRIM(DDS_DYNAMIC_UINT16, "m1", 0x0ffffffeu));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_ID_PRIM(DDS_DYNAMIC_UINT16, "m2", DDS_DYNAMIC_MEMBER_ID_SEQUENTIAL));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_ID_PRIM(DDS_DYNAMIC_UINT16, "m3", DDS_DYNAMIC_MEMBER_ID_SEQUENTIAL));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dstruct);
}

CU_Test (ddsc_dynamic_type, inherited_sequential_member_id, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t base = dds_dynamic_type_create (participant,
    (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "Base" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&base, DDS_DYNAMIC_MEMBER_ID_PRIM (DDS_DYNAMIC_UINT32, "a", 7)), DDS_RETCODE_OK);

  dds_dynamic_type_t middle = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_STRUCTURE, .name = "Middle", .base_type = DDS_DYNAMIC_TYPE_SPEC (base)
  });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&middle, DDS_DYNAMIC_MEMBER_ID_PRIM (DDS_DYNAMIC_UINT32, "b", 2)), DDS_RETCODE_OK);
  dds_dynamic_type_t alias = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_ALIAS, .name = "Alias", .base_type = DDS_DYNAMIC_TYPE_SPEC (middle)
  });
  dds_dynamic_type_t derived = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_STRUCTURE, .name = "Derived", .base_type = DDS_DYNAMIC_TYPE_SPEC (alias)
  });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&derived, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT32, "c")), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&derived, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT32, "d")), DDS_RETCODE_OK);
  /* In declaration order, the member before this insertion is Middle.b. */
  dds_dynamic_member_descriptor_t first = DDS_DYNAMIC_MEMBER_ID_PRIM (DDS_DYNAMIC_UINT32, "first", DDS_DYNAMIC_MEMBER_ID_SEQUENTIAL);
  first.index = DDS_DYNAMIC_MEMBER_INDEX_START;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&derived, first), DDS_RETCODE_OK);

  const struct ddsi_type *type = get_ddsi_type (&derived);
  CU_ASSERT_EQ_FATAL (type->xt._u.structure.members.length, 3);
  CU_ASSERT_EQ (type->xt._u.structure.members.seq[0].id, 3);
  CU_ASSERT_EQ (type->xt._u.structure.members.seq[1].id, 8);
  CU_ASSERT_EQ (type->xt._u.structure.members.seq[2].id, 9);
  dds_dynamic_type_unref (&derived);
}

/* Member names are unique in a struct and its base types, and in a union,
   where "discriminator" is reserved for the discriminator (XTypes 1.3
   7.2.2.4.4.3, 7.2.2.4.4.4.1 and 7.2.2.4.5). Names are case-sensitive. */
CU_Test (ddsc_dynamic_type, member_names, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t dstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "t" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT16, "a")), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT16, "a")), DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dstruct);
  dstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "t" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT16, "a")), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT16, "A")), DDS_RETCODE_OK);
  dds_dynamic_type_unref (&dstruct);

  /* A name of a base type, also of a base of the base through an alias */
  dds_dynamic_type_t base = dds_dynamic_type_create (participant,
    (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "Base" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&base, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT32, "x")), DDS_RETCODE_OK);
  /* A derived type takes over the reference to its base */
  dds_dynamic_type_t base_ref = dds_dynamic_type_ref (&base);
  dds_dynamic_type_t middle = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_STRUCTURE, .name = "Middle", .base_type = DDS_DYNAMIC_TYPE_SPEC (base_ref)
  });
  CU_ASSERT_EQ (dds_dynamic_type_add_member (&middle, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT32, "x")), DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&middle);
  middle = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_STRUCTURE, .name = "Middle", .base_type = DDS_DYNAMIC_TYPE_SPEC (base)
  });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&middle, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT32, "y")), DDS_RETCODE_OK);
  dds_dynamic_type_t alias = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_ALIAS, .name = "Alias", .base_type = DDS_DYNAMIC_TYPE_SPEC (middle)
  });
  dds_dynamic_type_t derived = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_STRUCTURE, .name = "Derived", .base_type = DDS_DYNAMIC_TYPE_SPEC (alias)
  });
  CU_ASSERT_EQ (dds_dynamic_type_add_member (&derived, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT32, "x")), DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&derived);

  dds_dynamic_type_descriptor_t udesc = {
    .kind = DDS_DYNAMIC_UNION, .name = "u", .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32)
  };
  dds_dynamic_type_t dunion = dds_dynamic_type_create (participant, udesc);
  CU_ASSERT_EQ (dds_dynamic_type_add_member (&dunion, DDS_DYNAMIC_UNION_MEMBER_PRIM (DDS_DYNAMIC_INT32, "discriminator", 1, ((int32_t[]) { 1 }))), DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dunion);
  dunion = dds_dynamic_type_create (participant, udesc);
  CU_ASSERT_EQ (dds_dynamic_type_add_member (&dunion, DDS_DYNAMIC_UNION_MEMBER_DEFAULT_PRIM (DDS_DYNAMIC_INT32, "discriminator")), DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dunion);
  dunion = dds_dynamic_type_create (participant, udesc);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dunion, DDS_DYNAMIC_UNION_MEMBER_PRIM (DDS_DYNAMIC_INT32, "Discriminator", 1, ((int32_t[]) { 1 }))), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_dynamic_type_add_member (&dunion, DDS_DYNAMIC_UNION_MEMBER_PRIM (DDS_DYNAMIC_INT32, "Discriminator", 1, ((int32_t[]) { 2 }))), DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dunion);
}

CU_Test (ddsc_dynamic_type, extensibility_invalid, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_return_t ret;

  // Type parameter NULL
  ret = dds_dynamic_type_set_extensibility (NULL, DDS_DYNAMIC_TYPE_EXT_APPENDABLE);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);

  // Invalid type
  dds_dynamic_type_t dbool = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_BOOLEAN });
  ret = dds_dynamic_type_set_extensibility (&dbool, DDS_DYNAMIC_TYPE_EXT_FINAL);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dbool);

  // Invalid extensibility value
  dds_dynamic_type_t dstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "t" });
  union { enum dds_dynamic_type_extensibility dte; int i; } invalid_dte = { .i = 99 };
  ret = dds_dynamic_type_set_extensibility (&dstruct, invalid_dte.dte);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dstruct);

  // Type may not have members
  dstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "t" });
  dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_PRIM(DDS_DYNAMIC_UINT16, "m1"));
  ret = dds_dynamic_type_set_extensibility (&dstruct, DDS_DYNAMIC_TYPE_EXT_APPENDABLE);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_PRECONDITION_NOT_MET);
  dds_dynamic_type_unref (&dstruct);

  // Type must be in constructing state
  dstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "t" });
  dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_PRIM(DDS_DYNAMIC_UINT16, "m1"));
  (void) get_ddsi_type (&dstruct);
  ret = dds_dynamic_type_set_extensibility (&dstruct, DDS_DYNAMIC_TYPE_EXT_APPENDABLE);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_PRECONDITION_NOT_MET);
  dds_dynamic_type_unref (&dstruct);

  // Enums and bitmasks can be final or appendable, but not mutable
  static const dds_dynamic_type_kind_t no_mutable[] = { DDS_DYNAMIC_ENUMERATION, DDS_DYNAMIC_BITMASK };
  for (uint32_t i = 0; i < sizeof (no_mutable) / sizeof (no_mutable[0]); i++)
  {
    dds_dynamic_type_t dtype = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = no_mutable[i], .name = "t" });
    ret = dds_dynamic_type_set_extensibility (&dtype, DDS_DYNAMIC_TYPE_EXT_APPENDABLE);
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
    ret = dds_dynamic_type_set_extensibility (&dtype, DDS_DYNAMIC_TYPE_EXT_MUTABLE);
    CU_ASSERT_EQ (ret, DDS_RETCODE_BAD_PARAMETER);
    dds_dynamic_type_unref (&dtype);
  }
}

CU_Test (ddsc_dynamic_type, extensibility_valid, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  static const struct {
    bool default_ext;
    enum dds_dynamic_type_extensibility dyn_ext;
    uint16_t xt_ext;
  } tests[] = {
    { true, 0, DDS_XTypes_IS_FINAL },
    { false, DDS_DYNAMIC_TYPE_EXT_FINAL, DDS_XTypes_IS_FINAL },
    { false, DDS_DYNAMIC_TYPE_EXT_APPENDABLE, DDS_XTypes_IS_APPENDABLE },
    { false, DDS_DYNAMIC_TYPE_EXT_MUTABLE, DDS_XTypes_IS_MUTABLE }
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    dds_dynamic_type_t dstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "t" });
    if (!tests[i].default_ext)
      dds_dynamic_type_set_extensibility (&dstruct, tests[i].dyn_ext);
    dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_PRIM(DDS_DYNAMIC_UINT16, "m1"));

    struct ddsi_type *type = get_ddsi_type (&dstruct);
    uint16_t exp_xt_ext = tests[i].default_ext ? DDS_XTypes_IS_FINAL : tests[i].xt_ext;
    CU_ASSERT_NEQ_FATAL (type->xt._u.structure.flags & exp_xt_ext, 0);

    dds_dynamic_type_unref (&dstruct);
  }

  /* Setting the extensibility again replaces the earlier setting */
  static const struct { enum dds_dynamic_type_extensibility first, second; uint16_t xt_ext; } again[] = {
    { DDS_DYNAMIC_TYPE_EXT_MUTABLE, DDS_DYNAMIC_TYPE_EXT_FINAL, DDS_XTypes_IS_FINAL },
    { DDS_DYNAMIC_TYPE_EXT_MUTABLE, DDS_DYNAMIC_TYPE_EXT_APPENDABLE, DDS_XTypes_IS_APPENDABLE },
    { DDS_DYNAMIC_TYPE_EXT_FINAL, DDS_DYNAMIC_TYPE_EXT_MUTABLE, DDS_XTypes_IS_MUTABLE }
  };
  for (uint32_t i = 0; i < sizeof (again) / sizeof (again[0]); i++)
  {
    dds_dynamic_type_t dstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "t" });
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&dstruct, again[i].first), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&dstruct, again[i].second), DDS_RETCODE_OK);
    dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_PRIM(DDS_DYNAMIC_UINT16, "m1"));
    const struct ddsi_type *type = get_ddsi_type (&dstruct);
    CU_ASSERT_EQ (type->xt._u.structure.flags, again[i].xt_ext);
    dds_dynamic_type_unref (&dstruct);
  }
}

static dds_dynamic_type_t create_derived_struct (const char *name, dds_dynamic_type_t base)
{
  dds_dynamic_type_t dstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_STRUCTURE, .name = name, .base_type = DDS_DYNAMIC_TYPE_SPEC (base) });
  CU_ASSERT_EQ_FATAL (dstruct.ret, DDS_RETCODE_OK);
  return dstruct;
}

/* A derived struct has the extensibility of its base, unless the application
   sets it. It must not matter in which order the types are constructed. */
CU_TheoryDataPoints (ddsc_dynamic_type, derived_inherits_extensibility) = {
  CU_DataPoints (int, DDS_DYNAMIC_TYPE_EXT_FINAL, DDS_DYNAMIC_TYPE_EXT_APPENDABLE, DDS_DYNAMIC_TYPE_EXT_MUTABLE,
    DDS_DYNAMIC_TYPE_EXT_FINAL, DDS_DYNAMIC_TYPE_EXT_APPENDABLE, DDS_DYNAMIC_TYPE_EXT_MUTABLE),
  CU_DataPoints (bool, false, false, false, true, true, true)
};
CU_Theory ((int extensibility, bool base_first), ddsc_dynamic_type, derived_inherits_extensibility, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  static const uint16_t xt_ext[] = {
    [DDS_DYNAMIC_TYPE_EXT_FINAL] = DDS_XTypes_IS_FINAL,
    [DDS_DYNAMIC_TYPE_EXT_APPENDABLE] = DDS_XTypes_IS_APPENDABLE,
    [DDS_DYNAMIC_TYPE_EXT_MUTABLE] = DDS_XTypes_IS_MUTABLE
  };
  dds_dynamic_type_t base = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "Base" });
  if (base_first)
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&base, (enum dds_dynamic_type_extensibility) extensibility), DDS_RETCODE_OK);
  dds_dynamic_type_t middle = create_derived_struct ("Middle", dds_dynamic_type_ref (&base));
  dds_dynamic_type_t alias = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_ALIAS, .name = "Alias", .base_type = DDS_DYNAMIC_TYPE_SPEC (middle) });
  CU_ASSERT_EQ_FATAL (alias.ret, DDS_RETCODE_OK);
  dds_dynamic_type_t derived = create_derived_struct ("Derived", alias);
  if (!base_first)
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&base, (enum dds_dynamic_type_extensibility) extensibility), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_nested (&derived, true), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&base, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT32, "a")), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&derived, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT32, "b")), DDS_RETCODE_OK);

  const struct ddsi_type *type = get_ddsi_type (&derived);
  CU_ASSERT_EQ (type->xt._u.structure.flags, xt_ext[extensibility] | DDS_XTypes_IS_NESTED);
  const struct xt_type *middle_xt = &type->xt._u.structure.base_type->xt._u.alias.related_type->xt;
  CU_ASSERT_EQ (middle_xt->_u.structure.flags, xt_ext[extensibility]);
  CU_ASSERT_EQ (middle_xt->_u.structure.base_type->xt._u.structure.flags, xt_ext[extensibility]);
  dds_dynamic_type_unref (&derived);
  dds_dynamic_type_unref (&base);
}

static uint32_t unref_dynamic_type_thread (void *varg)
{
  dds_dynamic_type_unref (varg);
  return 0;
}

/* Freeing a type does not recurse through its dependencies, so that a long
   chain of nested types can be freed on a small stack. */
CU_Test (ddsc_dynamic_type, free_deep_chain, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t type = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "Deep" });
  CU_ASSERT_EQ_FATAL (type.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&type, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT32, "m")), DDS_RETCODE_OK);
  for (uint32_t i = 0; i < 20000; i++)
  {
    dds_dynamic_type_t outer = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "Deep" });
    CU_ASSERT_EQ_FATAL (outer.ret, DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&outer, DDS_DYNAMIC_MEMBER (type, "m")), DDS_RETCODE_OK);
    type = outer;
  }
  ddsrt_threadattr_t tattr;
  ddsrt_threadattr_init (&tattr);
  tattr.stackSize = 256 * 1024;
  ddsrt_thread_t tid;
  CU_ASSERT_EQ_FATAL (ddsrt_thread_create (&tid, "unref", &tattr, unref_dynamic_type_thread, &type), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsrt_thread_join (tid, NULL), DDS_RETCODE_OK);
}

/* Setting another extensibility is an error, which is found on registration */
CU_Test (ddsc_dynamic_type, derived_extensibility_mismatch, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  for (int ext = DDS_DYNAMIC_TYPE_EXT_FINAL; ext <= DDS_DYNAMIC_TYPE_EXT_MUTABLE; ext++)
  {
    dds_dynamic_type_t base = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "Base" });
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&base, DDS_DYNAMIC_TYPE_EXT_MUTABLE), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&base, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT32, "a")), DDS_RETCODE_OK);
    dds_dynamic_type_t derived = create_derived_struct ("Derived", base);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&derived, (enum dds_dynamic_type_extensibility) ext), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&derived, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT32, "b")), DDS_RETCODE_OK);
    dds_typeinfo_t *type_info = NULL;
    const dds_return_t ret = dds_dynamic_type_register (&derived, &type_info);
    CU_ASSERT_EQ (ret, ext == DDS_DYNAMIC_TYPE_EXT_MUTABLE ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER);
    if (ret == DDS_RETCODE_OK)
      dds_free_typeinfo (type_info);
    dds_dynamic_type_unref (&derived);
  }
}

/* Here a type is derived from one that contains it. When registration starts at
   the base, it reaches the derived type before it is done with the base. */
CU_Test (ddsc_dynamic_type, recursive_derived_inherits_extensibility, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t root = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "Root" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&root, DDS_DYNAMIC_TYPE_EXT_MUTABLE), DDS_RETCODE_OK);
  dds_dynamic_type_t middle = create_derived_struct ("Middle", dds_dynamic_type_ref (&root));
  dds_dynamic_type_t leaf = create_derived_struct ("Leaf", dds_dynamic_type_ref (&middle));
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&leaf, DDS_DYNAMIC_MEMBER_ID_PRIM (DDS_DYNAMIC_UINT32, "b", 2)), DDS_RETCODE_OK);
  dds_dynamic_type_t seq = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_SEQUENCE, .name = "LeafSeq", .element_type = DDS_DYNAMIC_TYPE_SPEC (leaf) });
  CU_ASSERT_EQ_FATAL (seq.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&root, DDS_DYNAMIC_MEMBER_ID (seq, "a", 1)), DDS_RETCODE_OK);

  const struct ddsi_type *type = get_ddsi_type (&middle);
  CU_ASSERT_EQ (type->xt._u.structure.flags, DDS_XTypes_IS_MUTABLE);
  const struct xt_type *root_xt = &type->xt._u.structure.base_type->xt;
  const struct xt_type *leaf_xt = &root_xt->_u.structure.members.seq[0].type->xt._u.seq.c.element_type->xt;
  CU_ASSERT_EQ (leaf_xt->_u.structure.flags, DDS_XTypes_IS_MUTABLE);
  dds_dynamic_type_unref (&middle);
  dds_dynamic_type_unref (&root);
}

CU_Test (ddsc_dynamic_type, bit_bound, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_return_t ret;

  // Type parameter NULL
  ret = dds_dynamic_type_set_bit_bound (NULL, 16);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);

  // Invalid type kind
  dds_dynamic_type_t dstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "t" });
  ret = dds_dynamic_type_set_bit_bound (NULL, 16);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dstruct);

  // Invalid bit-bound value
  dds_dynamic_type_t dbitmask = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_BITMASK, .name = "b" });
  dds_dynamic_type_t denum = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ENUMERATION, .name = "e" });
  ret = dds_dynamic_type_set_bit_bound (&dbitmask, 0);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  ret = dds_dynamic_type_set_bit_bound (&dbitmask, 65);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  ret = dds_dynamic_type_set_bit_bound (&denum, 0);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  ret = dds_dynamic_type_set_bit_bound (&denum, 33);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dbitmask);
  dds_dynamic_type_unref (&denum);

  // Type may not have members
  dbitmask = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_BITMASK, .name = "b" });
  dds_dynamic_type_add_bitmask_field (&dbitmask, "b1", 1);
  ret = dds_dynamic_type_set_bit_bound (&dbitmask, 16);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_PRECONDITION_NOT_MET);
  dds_dynamic_type_unref (&dbitmask);

  // Type must be in constructing state
  dbitmask = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_BITMASK, .name = "b" });
  dds_dynamic_type_add_bitmask_field (&dbitmask, "b1", 1);
  (void) get_ddsi_type (&dbitmask);
  ret = dds_dynamic_type_set_bit_bound (&dbitmask, 16);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_PRECONDITION_NOT_MET);
  dds_dynamic_type_unref (&dbitmask);
}

CU_Test (ddsc_dynamic_type, bitmask, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t dbitmask = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_BITMASK, .name = "b" });
  dds_return_t ret = dds_dynamic_type_set_bit_bound (&dbitmask, 16);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  dds_dynamic_type_add_bitmask_field (&dbitmask, "b_auto0", DDS_DYNAMIC_BITMASK_POSITION_AUTO);
  dds_dynamic_type_add_bitmask_field (&dbitmask, "b_auto1", DDS_DYNAMIC_BITMASK_POSITION_AUTO);
  dds_dynamic_type_add_bitmask_field (&dbitmask, "b_10", 10);
  dds_dynamic_type_add_bitmask_field (&dbitmask, "b_5", 5);

  /* Registering completes the type, which orders the flags by position */
  struct ddsi_type *type = get_ddsi_type (&dbitmask);
  CU_ASSERT_EQ_FATAL (type->xt._u.bitmask.bit_bound, 16);
  CU_ASSERT_EQ_FATAL (type->xt._u.bitmask.bitflags.length, 4);
  CU_ASSERT_EQ_FATAL (type->xt._u.bitmask.bitflags.seq[0].position, 0);
  CU_ASSERT_EQ_FATAL (type->xt._u.bitmask.bitflags.seq[1].position, 1);
  CU_ASSERT_EQ_FATAL (type->xt._u.bitmask.bitflags.seq[2].position, 5);
  CU_ASSERT_STREQ_FATAL (type->xt._u.bitmask.bitflags.seq[2].detail.name, "b_5");
  CU_ASSERT_EQ_FATAL (type->xt._u.bitmask.bitflags.seq[3].position, 10);
  CU_ASSERT_STREQ_FATAL (type->xt._u.bitmask.bitflags.seq[3].detail.name, "b_10");

  dds_dynamic_type_unref (&dbitmask);
}

CU_Test (ddsc_dynamic_type, bitmask_no_fields, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t dbitmask = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_BITMASK, .name = "b" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_bit_bound (&dbitmask, 16), DDS_RETCODE_OK);
  dds_dynamic_type_t dstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "s" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER (dbitmask, "m")), DDS_RETCODE_OK);

  const struct ddsi_type *type = get_ddsi_type (&dstruct);
  CU_ASSERT_EQ (type->state, DDSI_TYPE_RESOLVED);
  const struct xt_type *bitmask = &type->xt._u.structure.members.seq[0].type->xt;
  CU_ASSERT_EQ (bitmask->_d, DDS_XTypes_TK_BITMASK);
  CU_ASSERT_EQ (bitmask->_u.bitmask.bit_bound, 16);
  CU_ASSERT_EQ (bitmask->_u.bitmask.bitflags.length, 0);
  dds_dynamic_type_unref (&dstruct);
}

CU_Test (ddsc_dynamic_type, bitmask_field_invalid, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  // Bitmask type NULL
  dds_return_t ret = dds_dynamic_type_add_bitmask_field (NULL, "b1", 1);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);

  // Name property missing
  dds_dynamic_type_t dbitmask = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_BITMASK, .name = "b" });
  ret = dds_dynamic_type_add_bitmask_field (&dbitmask, "", 1);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dbitmask);

  // Position in use
  dbitmask = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_BITMASK, .name = "b" });
  dds_dynamic_type_add_bitmask_field (&dbitmask, "b1", 1);
  ret = dds_dynamic_type_add_bitmask_field (&dbitmask, "b2", 1);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dbitmask);

  // Invalid position for bit-bound
  dbitmask = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_BITMASK, .name = "b" });
  dds_dynamic_type_set_bit_bound (&dbitmask, 2);
  ret = dds_dynamic_type_add_bitmask_field (&dbitmask, "b1", 2);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dbitmask);
}

CU_Test (ddsc_dynamic_type, enum_type, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t denum = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ENUMERATION, .name = "e" });
  dds_return_t ret = dds_dynamic_type_set_bit_bound (&denum, 32);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  dds_dynamic_type_add_enum_literal (&denum, "e_auto0", DDS_DYNAMIC_ENUM_LITERAL_VALUE_AUTO, false);
  dds_dynamic_type_add_enum_literal (&denum, "e_auto1", DDS_DYNAMIC_ENUM_LITERAL_VALUE_AUTO, true);
  dds_dynamic_type_add_enum_literal (&denum, "e_min", DDS_DYNAMIC_ENUM_LITERAL_VALUE (INT32_MIN), false);
  dds_dynamic_type_add_enum_literal (&denum, "e_2", DDS_DYNAMIC_ENUM_LITERAL_VALUE (2), false);

  /* Registering completes the type, which orders the literals by value; the
     default flag stays with e_auto1 */
  struct ddsi_type *type = get_ddsi_type (&denum);
  CU_ASSERT_EQ_FATAL (type->xt._u.enum_type.bit_bound, 32);
  CU_ASSERT_EQ_FATAL (type->xt._u.enum_type.literals.length, 4);

  CU_ASSERT_EQ_FATAL (type->xt._u.enum_type.literals.seq[0].value, INT32_MIN);
  CU_ASSERT_STREQ_FATAL (type->xt._u.enum_type.literals.seq[0].detail.name, "e_min");
  CU_ASSERT_FATAL (!(type->xt._u.enum_type.literals.seq[0].flags & DDS_XTypes_IS_DEFAULT));

  CU_ASSERT_EQ_FATAL (type->xt._u.enum_type.literals.seq[1].value, 0);
  CU_ASSERT_STREQ_FATAL (type->xt._u.enum_type.literals.seq[1].detail.name, "e_auto0");
  CU_ASSERT_FATAL (!(type->xt._u.enum_type.literals.seq[1].flags & DDS_XTypes_IS_DEFAULT));

  CU_ASSERT_EQ_FATAL (type->xt._u.enum_type.literals.seq[2].value, 1);
  CU_ASSERT_STREQ_FATAL (type->xt._u.enum_type.literals.seq[2].detail.name, "e_auto1");
  CU_ASSERT_NEQ_FATAL (type->xt._u.enum_type.literals.seq[2].flags & DDS_XTypes_IS_DEFAULT, 0);

  CU_ASSERT_EQ_FATAL (type->xt._u.enum_type.literals.seq[3].value, 2);
  CU_ASSERT_STREQ_FATAL (type->xt._u.enum_type.literals.seq[3].detail.name, "e_2");
  CU_ASSERT_FATAL (!(type->xt._u.enum_type.literals.seq[3].flags & DDS_XTypes_IS_DEFAULT));

  dds_dynamic_type_unref (&denum);
}

CU_Test (ddsc_dynamic_type, enum_literal_auto_after_negative, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t denum = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ENUMERATION, .name = "e" });
  dds_return_t ret = dds_dynamic_type_set_bit_bound (&denum, 3);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_enum_literal (&denum, "e_min", DDS_DYNAMIC_ENUM_LITERAL_VALUE (-4), false);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_enum_literal (&denum, "e_auto", DDS_DYNAMIC_ENUM_LITERAL_VALUE_AUTO, false);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  struct ddsi_type *type = get_ddsi_type (&denum);
  CU_ASSERT_EQ_FATAL (type->xt._u.enum_type.literals.length, 2);
  CU_ASSERT_EQ_FATAL (type->xt._u.enum_type.literals.seq[0].value, -4);
  CU_ASSERT_EQ_FATAL (type->xt._u.enum_type.literals.seq[1].value, -3);

  dds_dynamic_type_unref (&denum);
}

CU_Test (ddsc_dynamic_type, enum_bit_bound_one, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t denum = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ENUMERATION, .name = "e" });
  dds_return_t ret = dds_dynamic_type_set_bit_bound (&denum, 1);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_enum_literal (&denum, "e_neg1", DDS_DYNAMIC_ENUM_LITERAL_VALUE (-1), false);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_enum_literal (&denum, "e_auto0", DDS_DYNAMIC_ENUM_LITERAL_VALUE_AUTO, false);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  struct ddsi_type *type = get_ddsi_type (&denum);
  CU_ASSERT_EQ_FATAL (type->xt._u.enum_type.bit_bound, 1);
  CU_ASSERT_EQ_FATAL (type->xt._u.enum_type.literals.length, 2);
  CU_ASSERT_EQ_FATAL (type->xt._u.enum_type.literals.seq[0].value, -1);
  CU_ASSERT_EQ_FATAL (type->xt._u.enum_type.literals.seq[1].value, 0);
  dds_dynamic_type_unref (&denum);

  denum = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ENUMERATION, .name = "e" });
  dds_dynamic_type_set_bit_bound (&denum, 1);
  ret = dds_dynamic_type_add_enum_literal (&denum, "e1", DDS_DYNAMIC_ENUM_LITERAL_VALUE (1), false);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&denum);

  denum = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ENUMERATION, .name = "e" });
  dds_dynamic_type_set_bit_bound (&denum, 1);
  ret = dds_dynamic_type_add_enum_literal (&denum, "e_auto0", DDS_DYNAMIC_ENUM_LITERAL_VALUE_AUTO, false);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_enum_literal (&denum, "e_auto1", DDS_DYNAMIC_ENUM_LITERAL_VALUE_AUTO, false);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&denum);
}

CU_Test (ddsc_dynamic_type, enum_literal_invalid, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  // Enum type NULL
  dds_return_t ret = dds_dynamic_type_add_enum_literal (NULL, "b1", DDS_DYNAMIC_ENUM_LITERAL_VALUE (1), false);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);

  // Name property missing
  dds_dynamic_type_t denum = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ENUMERATION, .name = "e" });
  ret = dds_dynamic_type_add_enum_literal (&denum, "", DDS_DYNAMIC_ENUM_LITERAL_VALUE (1), false);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&denum);

  // Value in use
  denum = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ENUMERATION, .name = "e" });
  dds_dynamic_type_add_enum_literal (&denum, "e1", DDS_DYNAMIC_ENUM_LITERAL_VALUE (1), false);
  ret = dds_dynamic_type_add_enum_literal (&denum, "e2", DDS_DYNAMIC_ENUM_LITERAL_VALUE (1), false);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&denum);

  // Name in use
  denum = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ENUMERATION, .name = "e" });
  dds_dynamic_type_add_enum_literal (&denum, "e1", DDS_DYNAMIC_ENUM_LITERAL_VALUE (1), false);
  ret = dds_dynamic_type_add_enum_literal (&denum, "e1", DDS_DYNAMIC_ENUM_LITERAL_VALUE (2), false);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&denum);

  // Multiple default values
  denum = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ENUMERATION, .name = "e" });
  dds_dynamic_type_add_enum_literal (&denum, "e1", DDS_DYNAMIC_ENUM_LITERAL_VALUE (1), true);
  ret = dds_dynamic_type_add_enum_literal (&denum, "e2", DDS_DYNAMIC_ENUM_LITERAL_VALUE (2), true);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&denum);

  // Invalid value for bit-bound
  denum = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ENUMERATION, .name = "e" });
  dds_dynamic_type_set_bit_bound (&denum, 2);
  ret = dds_dynamic_type_add_enum_literal (&denum, "e1", DDS_DYNAMIC_ENUM_LITERAL_VALUE (4), false);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&denum);

  denum = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ENUMERATION, .name = "e" });
  dds_dynamic_type_set_bit_bound (&denum, 2);
  ret = dds_dynamic_type_add_enum_literal (&denum, "e1", DDS_DYNAMIC_ENUM_LITERAL_VALUE (2), false);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&denum);

  denum = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ENUMERATION, .name = "e" });
  dds_dynamic_type_set_bit_bound (&denum, 2);
  ret = dds_dynamic_type_add_enum_literal (&denum, "e_min", DDS_DYNAMIC_ENUM_LITERAL_VALUE (-2), false);
  CU_ASSERT_EQ (ret, DDS_RETCODE_OK);
  dds_dynamic_type_unref (&denum);
}

CU_Test (ddsc_dynamic_type, struct_member_prop, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t dstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "t" });
  dds_dynamic_type_set_autoid (&dstruct, DDS_DYNAMIC_TYPE_AUTOID_HASH);
  dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_PRIM(DDS_DYNAMIC_UINT16, "m1"));
  dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_PRIM(DDS_DYNAMIC_UINT16, "m2"));
  dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_PRIM(DDS_DYNAMIC_UINT16, "m3"));

  dds_return_t ret = dds_dynamic_member_set_key (&dstruct, ddsi_dynamic_type_member_hashid ("m2"), true);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_member_set_external (&dstruct, ddsi_dynamic_type_member_hashid ("m2"), true);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_member_set_hashid (&dstruct, ddsi_dynamic_type_member_hashid ("m2"), "m2_name");
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  // Because of the set_hashid, from this point the member has a different id
  ret = dds_dynamic_member_set_must_understand (&dstruct, ddsi_dynamic_type_member_hashid ("m2_name"), true);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  // Optional and key can't be set to the same member
  ret = dds_dynamic_member_set_optional (&dstruct, ddsi_dynamic_type_member_hashid ("m3"), true);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  struct ddsi_type *type = get_ddsi_type (&dstruct);
  CU_ASSERT_EQ_FATAL (type->xt._u.structure.members.length, 3);

  CU_ASSERT_EQ_FATAL (type->xt._u.structure.members.seq[0].id, ddsi_dynamic_type_member_hashid ("m1"));
  CU_ASSERT_FATAL (!(type->xt._u.structure.members.seq[0].flags & DDS_XTypes_IS_KEY));
  CU_ASSERT_FATAL (!(type->xt._u.structure.members.seq[0].flags & DDS_XTypes_IS_OPTIONAL));
  CU_ASSERT_FATAL (!(type->xt._u.structure.members.seq[0].flags & DDS_XTypes_IS_EXTERNAL));
  CU_ASSERT_FATAL (!(type->xt._u.structure.members.seq[0].flags & DDS_XTypes_IS_MUST_UNDERSTAND));

  CU_ASSERT_EQ_FATAL (type->xt._u.structure.members.seq[1].id, ddsi_dynamic_type_member_hashid ("m2_name"));
  CU_ASSERT_NEQ_FATAL (type->xt._u.structure.members.seq[1].flags & DDS_XTypes_IS_KEY, 0);
  CU_ASSERT_FATAL (!(type->xt._u.structure.members.seq[1].flags & DDS_XTypes_IS_OPTIONAL));
  CU_ASSERT_NEQ_FATAL (type->xt._u.structure.members.seq[1].flags & DDS_XTypes_IS_EXTERNAL, 0);
  CU_ASSERT_NEQ_FATAL (type->xt._u.structure.members.seq[1].flags & DDS_XTypes_IS_MUST_UNDERSTAND, 0);

  CU_ASSERT_EQ_FATAL (type->xt._u.structure.members.seq[2].id, ddsi_dynamic_type_member_hashid ("m3"));
  CU_ASSERT_FATAL (!(type->xt._u.structure.members.seq[2].flags & DDS_XTypes_IS_KEY));
  CU_ASSERT_NEQ_FATAL (type->xt._u.structure.members.seq[2].flags & DDS_XTypes_IS_OPTIONAL, 0);
  CU_ASSERT_FATAL (!(type->xt._u.structure.members.seq[2].flags & DDS_XTypes_IS_EXTERNAL));
  CU_ASSERT_FATAL (!(type->xt._u.structure.members.seq[2].flags & DDS_XTypes_IS_MUST_UNDERSTAND));

  dds_dynamic_type_unref (&dstruct);
}

CU_Test (ddsc_dynamic_type, struct_member_prop_invalid, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t dstruct;
  dds_return_t ret;

  // Re-used member hash-name
  dstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "t" });
  dds_dynamic_type_set_autoid (&dstruct, DDS_DYNAMIC_TYPE_AUTOID_HASH);
  dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_PRIM(DDS_DYNAMIC_UINT16, "m1"));
  dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_PRIM(DDS_DYNAMIC_UINT16, "m2"));
  ret = dds_dynamic_member_set_hashid (&dstruct, ddsi_dynamic_type_member_hashid ("m2"), "m1");
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dstruct);

  // Empty member name
  dstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "t" });
  ret = dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_PRIM(DDS_DYNAMIC_UINT16, ""));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dstruct);

  // Non-primitive type member, re-used member id
  dds_dynamic_type_t dsubstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "s" });
  dds_dynamic_type_add_member (&dsubstruct, DDS_DYNAMIC_MEMBER_PRIM(DDS_DYNAMIC_UINT16, "s1"));

  dstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "t" });
  dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_ID_PRIM(DDS_DYNAMIC_INT32, "m1", 1));
  ret = dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_ID(dsubstruct, "m2", 1));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dstruct);
}

CU_Test (ddsc_dynamic_type, union_member_prop, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t dunion = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_UNION,
    .name = "u",
    .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM(DDS_DYNAMIC_INT32)
  });
  dds_dynamic_type_set_autoid (&dunion, DDS_DYNAMIC_TYPE_AUTOID_HASH);
  dds_dynamic_type_add_member (&dunion, DDS_DYNAMIC_UNION_MEMBER_PRIM(DDS_DYNAMIC_INT32, "m1", 2, ((int32_t[]) { 1, 2 })));
  dds_dynamic_type_add_member (&dunion, DDS_DYNAMIC_UNION_MEMBER_PRIM(DDS_DYNAMIC_INT32, "m2", 1, ((int32_t[]) { 5 })));
  dds_dynamic_type_add_member (&dunion, DDS_DYNAMIC_UNION_MEMBER_DEFAULT_PRIM(DDS_DYNAMIC_BOOLEAN, "md"));

  dds_return_t ret = dds_dynamic_member_set_hashid (&dunion, ddsi_dynamic_type_member_hashid ("m2"), "m2_name");
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  // Because of the set_hashid, from this point the member has a different id
  ret = dds_dynamic_member_set_external (&dunion, ddsi_dynamic_type_member_hashid ("m2_name"), true);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_member_set_try_construct (&dunion, DDS_DYNAMIC_MEMBER_ID_DISCRIMINATOR, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_USE_DEFAULT);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  struct ddsi_type *type = get_ddsi_type (&dunion);
  CU_ASSERT_EQ_FATAL (type->xt._u.union_type.members.length, 3);
  CU_ASSERT_EQ_FATAL (type->xt._u.union_type.disc_flags & (DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_TRY_CONSTRUCT2), DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT);
  CU_ASSERT_NEQ_FATAL (type->xt._u.union_type.disc_flags & DDS_XTypes_IS_MUST_UNDERSTAND, 0);

  CU_ASSERT_EQ_FATAL (type->xt._u.union_type.members.seq[0].id, ddsi_dynamic_type_member_hashid ("m1"));
  CU_ASSERT_FATAL (!(type->xt._u.union_type.members.seq[0].flags & DDS_XTypes_IS_EXTERNAL));
  CU_ASSERT_FATAL (!(type->xt._u.union_type.members.seq[0].flags & DDS_XTypes_IS_DEFAULT));

  CU_ASSERT_EQ_FATAL (type->xt._u.union_type.members.seq[1].id, ddsi_dynamic_type_member_hashid ("m2_name"));
  CU_ASSERT_NEQ_FATAL (type->xt._u.union_type.members.seq[1].flags & DDS_XTypes_IS_EXTERNAL, 0);
  CU_ASSERT_FATAL (!(type->xt._u.union_type.members.seq[1].flags & DDS_XTypes_IS_DEFAULT));

  CU_ASSERT_EQ_FATAL (type->xt._u.union_type.members.seq[2].id, ddsi_dynamic_type_member_hashid ("md"));
  CU_ASSERT_FATAL (!(type->xt._u.union_type.members.seq[2].flags & DDS_XTypes_IS_EXTERNAL));
  CU_ASSERT_NEQ_FATAL (type->xt._u.union_type.members.seq[2].flags & DDS_XTypes_IS_DEFAULT, 0);

  dds_dynamic_type_unref (&dunion);

  dunion = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_UNION,
    .name = "u_default_label",
    .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM(DDS_DYNAMIC_INT32)
  });
  ret = dds_dynamic_type_add_member (&dunion,
      DDS_DYNAMIC_UNION_MEMBER_DEFAULT_LABELS_PRIM(DDS_DYNAMIC_INT32, "md", 2, ((int32_t[]) { 10, 3 })));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&dunion,
      DDS_DYNAMIC_UNION_MEMBER_PRIM(DDS_DYNAMIC_INT32, "m1", 1, ((int32_t[]) { 1 })));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  type = get_ddsi_type (&dunion);
  CU_ASSERT_EQ_FATAL (type->xt._u.union_type.members.length, 2);
  CU_ASSERT_NEQ_FATAL (type->xt._u.union_type.members.seq[0].flags & DDS_XTypes_IS_DEFAULT, 0);
  CU_ASSERT_EQ_FATAL (type->xt._u.union_type.members.seq[0].label_seq._length, 2);
  CU_ASSERT_EQ_FATAL (type->xt._u.union_type.members.seq[0].label_seq._buffer[0], 3);
  CU_ASSERT_EQ_FATAL (type->xt._u.union_type.members.seq[0].label_seq._buffer[1], 10);
  dds_dynamic_type_unref (&dunion);
}

/* The kinds of discriminator that XTypes 1.3 7.2.2.4.4.3 allows, and
   bitmasks as idlc does, given as a primitive, as a type, as an alias and as
   an alias of an alias. Other kinds are refused when creating the union,
   also through an alias. */
enum disc_form { DISC_PRIM, DISC_TYPE, DISC_ALIAS, DISC_ALIAS_ALIAS };

static dds_dynamic_type_t make_disc_type (dds_dynamic_type_kind_t kind, const char *name)
{
  dds_dynamic_type_t t;
  switch (kind)
  {
    case DDS_DYNAMIC_ENUMERATION:
      t = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = kind, .name = name });
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_enum_literal (&t, "E0", DDS_DYNAMIC_ENUM_LITERAL_VALUE_AUTO, false), DDS_RETCODE_OK);
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_enum_literal (&t, "E1", DDS_DYNAMIC_ENUM_LITERAL_VALUE_AUTO, false), DDS_RETCODE_OK);
      break;
    case DDS_DYNAMIC_BITMASK:
      t = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = kind, .name = name });
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_bitmask_field (&t, "B0", DDS_DYNAMIC_BITMASK_POSITION_AUTO), DDS_RETCODE_OK);
      break;
    case DDS_DYNAMIC_STRUCTURE:
      t = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = kind, .name = name });
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&t, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "m")), DDS_RETCODE_OK);
      break;
    default:
      t = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = kind, .name = name });
      break;
  }
  CU_ASSERT_EQ_FATAL (t.ret, DDS_RETCODE_OK);
  return t;
}

static dds_dynamic_type_spec_t make_disc_spec (dds_dynamic_type_kind_t kind, enum disc_form form, const char *name)
{
  char aname[64];
  if (form == DISC_PRIM)
    return DDS_DYNAMIC_TYPE_SPEC_PRIM (kind);
  dds_dynamic_type_t t = make_disc_type (kind, name);
  for (int i = (int) DISC_TYPE; i < (int) form; i++)
  {
    (void) snprintf (aname, sizeof (aname), "%s_alias%d", name, i);
    t = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ALIAS, .name = aname, .base_type = DDS_DYNAMIC_TYPE_SPEC (t) });
    CU_ASSERT_EQ_FATAL (t.ret, DDS_RETCODE_OK);
  }
  return DDS_DYNAMIC_TYPE_SPEC (t);
}

CU_Test (ddsc_dynamic_type, union_discriminator_kinds, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  static const struct { dds_dynamic_type_kind_t kind; bool valid; bool is_signed; } kinds[] = {
    { DDS_DYNAMIC_BOOLEAN, true, false }, { DDS_DYNAMIC_BYTE, true, false },
    { DDS_DYNAMIC_INT8, true, true }, { DDS_DYNAMIC_INT16, true, true }, { DDS_DYNAMIC_INT32, true, true }, { DDS_DYNAMIC_INT64, true, true },
    { DDS_DYNAMIC_UINT8, true, false }, { DDS_DYNAMIC_UINT16, true, false }, { DDS_DYNAMIC_UINT32, true, false }, { DDS_DYNAMIC_UINT64, true, false },
    { DDS_DYNAMIC_CHAR8, true, false }, { DDS_DYNAMIC_CHAR16, true, false },
    { DDS_DYNAMIC_ENUMERATION, true, false }, { DDS_DYNAMIC_BITMASK, true, false },
    { DDS_DYNAMIC_FLOAT32, false, false }, { DDS_DYNAMIC_FLOAT64, false, false }, { DDS_DYNAMIC_FLOAT128, false, false },
    { DDS_DYNAMIC_STRING8, false, false }, { DDS_DYNAMIC_STRING16, false, false }, { DDS_DYNAMIC_STRUCTURE, false, false }
  };
  for (size_t k = 0; k < sizeof (kinds) / sizeof (kinds[0]); k++)
  {
    for (enum disc_form form = DISC_PRIM; form <= DISC_ALIAS_ALIAS; form++)
    {
      // Only primitives can be given as such
      const bool is_prim = kinds[k].kind >= DDS_DYNAMIC_BOOLEAN && kinds[k].kind <= DDS_DYNAMIC_CHAR16;
      if (form == DISC_PRIM && !is_prim)
        continue;
      char name[64];
      (void) snprintf (name, sizeof (name), "union_disc_%d_%d", (int) kinds[k].kind, (int) form);
      tprintf ("%s: kind %d form %d\n", name, (int) kinds[k].kind, (int) form);
      char dname[72];
      (void) snprintf (dname, sizeof (dname), "%s_d", name);
      dds_dynamic_type_spec_t disc = make_disc_spec (kinds[k].kind, form, dname);
      dds_dynamic_type_t u = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
        .kind = DDS_DYNAMIC_UNION, .name = name, .discriminator_type = disc
      });
      if (!kinds[k].valid)
      {
        CU_ASSERT_EQ (u.ret, DDS_RETCODE_BAD_PARAMETER);
        continue;
      }
      CU_ASSERT_EQ_FATAL (u.ret, DDS_RETCODE_OK);
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&u, DDS_DYNAMIC_UNION_MEMBER_PRIM (DDS_DYNAMIC_INT32, "a", 1, ((int32_t[]) { 1 }))), DDS_RETCODE_OK);
      if (kinds[k].is_signed)
      {
        const int32_t neg = (kinds[k].kind == DDS_DYNAMIC_INT64) ? -7 : -1;
        CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&u, DDS_DYNAMIC_UNION_MEMBER_PRIM (DDS_DYNAMIC_INT16, "b", 1, ((int32_t[]) { neg }))), DDS_RETCODE_OK);
      }
      char sname[72];
      (void) snprintf (sname, sizeof (sname), "%s_s", name);
      dds_dynamic_type_t s = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = sname });
      CU_ASSERT_EQ_FATAL (s.ret, DDS_RETCODE_OK);
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&s, DDS_DYNAMIC_MEMBER (u, "u")), DDS_RETCODE_OK);
      dds_typeinfo_t *type_info;
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&s, &type_info), DDS_RETCODE_OK);
      dds_topic_descriptor_t *descriptor;
      CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, participant, type_info, 0, &descriptor), DDS_RETCODE_OK);
      char topic_name[100];
      create_unique_topic_name ("ddsc_dynamic_type", topic_name, sizeof (topic_name));
      const dds_entity_t topic = dds_create_topic (participant, descriptor, topic_name, NULL, NULL);
      CU_ASSERT_GT (topic, 0);
      dds_delete_topic_descriptor (descriptor);
      dds_free_typeinfo (type_info);
      dds_dynamic_type_unref (&s);
    }
  }
}

CU_Test (ddsc_dynamic_type, union_discriminator_member_id, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  CU_ASSERT_EQ_FATAL (DDS_DYNAMIC_MEMBER_ID_DISCRIMINATOR, DDS_DYNAMIC_MEMBER_ID_AUTO + 1u);
  CU_ASSERT_FATAL ((DDS_DYNAMIC_MEMBER_ID_DISCRIMINATOR & ~DDSI_DYNAMIC_TYPE_MEMBERID_MASK) != 0);

  dds_dynamic_type_descriptor_t desc = {
    .kind = DDS_DYNAMIC_UNION,
    .name = "u",
    .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM(DDS_DYNAMIC_INT32)
  };

  dds_dynamic_type_t dunion = dds_dynamic_type_create (participant, desc);
  dds_return_t ret = dds_dynamic_member_set_try_construct (&dunion, 0, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_USE_DEFAULT);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_member_set_key (&dunion, 0, true);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&dunion,
      DDS_DYNAMIC_UNION_MEMBER_ID_PRIM(DDS_DYNAMIC_INT32, "m0", 0, 1, ((int32_t[]) { 1 })));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  // TRIM is not allowed on an int32 case (see member_try_construct_trim)
  ret = dds_dynamic_member_set_try_construct (&dunion, 0, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_USE_DEFAULT);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_member_set_try_construct (&dunion, DDS_DYNAMIC_MEMBER_ID_DISCRIMINATOR, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_DISCARD);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_member_set_external (&dunion, 0, true);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_member_set_key (&dunion, DDS_DYNAMIC_MEMBER_ID_DISCRIMINATOR, true);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  struct ddsi_type *type = get_ddsi_type (&dunion);
  CU_ASSERT_EQ_FATAL (type->xt._u.union_type.disc_flags & (DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_TRY_CONSTRUCT2), DDS_XTypes_TRY_CONSTRUCT_DISCARD);
  CU_ASSERT_NEQ_FATAL (type->xt._u.union_type.disc_flags & DDS_XTypes_IS_KEY, 0);
  CU_ASSERT_EQ_FATAL (type->xt._u.union_type.members.seq[0].flags & (DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_TRY_CONSTRUCT2), DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT);
  CU_ASSERT_NEQ_FATAL (type->xt._u.union_type.members.seq[0].flags & DDS_XTypes_IS_EXTERNAL, 0);
  dds_dynamic_type_unref (&dunion);

  dunion = dds_dynamic_type_create (participant, desc);
  ret = dds_dynamic_type_add_member (&dunion,
      DDS_DYNAMIC_UNION_MEMBER_ID_PRIM(DDS_DYNAMIC_INT32, "m0", 0, 1, ((int32_t[]) { 1 })));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_member_set_key (&dunion, 0, true);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dunion);

  dunion = dds_dynamic_type_create (participant, desc);
  ret = dds_dynamic_member_set_external (&dunion, DDS_DYNAMIC_MEMBER_ID_DISCRIMINATOR, true);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dunion);

  dunion = dds_dynamic_type_create (participant, desc);
  ret = dds_dynamic_member_set_external (&dunion, 0, true);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dunion);

  dunion = dds_dynamic_type_create (participant, desc);
  ret = dds_dynamic_type_set_autoid (&dunion, DDS_DYNAMIC_TYPE_AUTOID_HASH);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&dunion,
      DDS_DYNAMIC_UNION_MEMBER_ID_PRIM(DDS_DYNAMIC_INT32, "m0", 0, 1, ((int32_t[]) { 1 })));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_member_set_hashid (&dunion, 0, "m0_hash");
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  type = get_ddsi_type (&dunion);
  CU_ASSERT_EQ_FATAL (type->xt._u.union_type.members.seq[0].id, ddsi_dynamic_type_member_hashid ("m0_hash"));
  dds_dynamic_type_unref (&dunion);

  dunion = dds_dynamic_type_create (participant, desc);
  ret = dds_dynamic_type_set_autoid (&dunion, DDS_DYNAMIC_TYPE_AUTOID_HASH);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_member_set_hashid (&dunion, DDS_DYNAMIC_MEMBER_ID_AUTO, "m0_hash");
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dunion);

  dunion = dds_dynamic_type_create (participant, desc);
  ret = dds_dynamic_member_set_try_construct (&dunion, DDS_DYNAMIC_MEMBER_ID_AUTO, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_DISCARD);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dunion);
}

/* A discriminator cannot be trimmed (XTypes 1.3 Table 11), and a TRIM
   discriminator makes a type invalid. The error is kept in the type, so the
   type can no longer be used, whatever is done to it next. */
CU_Test (ddsc_dynamic_type, union_discriminator_trim, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  const dds_dynamic_type_descriptor_t descs[] = {
    { .kind = DDS_DYNAMIC_UNION, .name = "u_int", .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32) },
    { .kind = DDS_DYNAMIC_UNION, .name = "u_octet", .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_UINT8) }
  };
  for (size_t i = 0; i < sizeof (descs) / sizeof (descs[0]); i++)
  {
    dds_dynamic_type_t dunion = dds_dynamic_type_create (participant, descs[i]);
    dds_return_t ret = dds_dynamic_type_add_member (&dunion,
        DDS_DYNAMIC_UNION_MEMBER_PRIM (DDS_DYNAMIC_INT32, "m1", 1, ((int32_t[]) { 1 })));
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
    ret = dds_dynamic_member_set_try_construct (&dunion, DDS_DYNAMIC_MEMBER_ID_DISCRIMINATOR, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_USE_DEFAULT);
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
    ret = dds_dynamic_member_set_try_construct (&dunion, DDS_DYNAMIC_MEMBER_ID_DISCRIMINATOR, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_TRIM);
    CU_ASSERT_EQ (ret, DDS_RETCODE_BAD_PARAMETER);
    CU_ASSERT_EQ (dunion.ret, DDS_RETCODE_BAD_PARAMETER);
    ret = dds_dynamic_member_set_try_construct (&dunion, DDS_DYNAMIC_MEMBER_ID_DISCRIMINATOR, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_DISCARD);
    CU_ASSERT_EQ (ret, DDS_RETCODE_BAD_PARAMETER);
    dds_typeinfo_t *type_info;
    ret = dds_dynamic_type_register (&dunion, &type_info);
    CU_ASSERT_EQ (ret, DDS_RETCODE_BAD_PARAMETER);
    dds_dynamic_type_unref (&dunion);
  }
}

enum trim_member_kind {
  TMK_INT32, TMK_ENUM, TMK_BITMASK, TMK_STRUCT, TMK_INT32_ARRAY,
  TMK_STRING, TMK_BOUNDED_STRING, TMK_WSTRING, TMK_SEQUENCE, TMK_BOUNDED_SEQUENCE,
  TMK_STRING_ARRAY, TMK_ALIASED_STRING_ARRAY
};

static dds_dynamic_type_spec_t trim_member_type (enum trim_member_kind kind)
{
  uint32_t bound4[] = { 4 }, bound2[] = { 2 };
  dds_dynamic_type_t t;
  switch (kind)
  {
    case TMK_INT32:
      return DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32);
    case TMK_ENUM:
      t = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ENUMERATION, .name = "e" });
      dds_dynamic_type_add_enum_literal (&t, "E0", DDS_DYNAMIC_ENUM_LITERAL_VALUE_AUTO, false);
      break;
    case TMK_BITMASK:
      t = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_BITMASK, .name = "b" });
      dds_dynamic_type_add_bitmask_field (&t, "B0", DDS_DYNAMIC_BITMASK_POSITION_AUTO);
      break;
    case TMK_STRUCT:
      t = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "s" });
      dds_dynamic_type_add_member (&t, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "x"));
      break;
    case TMK_INT32_ARRAY:
      t = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
        .kind = DDS_DYNAMIC_ARRAY, .name = "a", .element_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32), .bounds = bound2, .num_bounds = 1 });
      break;
    case TMK_STRING:
      t = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRING8, .name = "str" });
      break;
    case TMK_BOUNDED_STRING:
      t = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRING8, .name = "str", .bounds = bound4, .num_bounds = 1 });
      break;
    case TMK_WSTRING:
      t = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRING16, .name = "wstr" });
      break;
    case TMK_SEQUENCE:
      t = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
        .kind = DDS_DYNAMIC_SEQUENCE, .name = "seq", .element_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32) });
      break;
    case TMK_BOUNDED_SEQUENCE:
      t = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
        .kind = DDS_DYNAMIC_SEQUENCE, .name = "seq", .element_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32), .bounds = bound4, .num_bounds = 1 });
      break;
    case TMK_STRING_ARRAY:
    case TMK_ALIASED_STRING_ARRAY: {
      dds_dynamic_type_t str = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRING8, .name = "str", .bounds = bound4, .num_bounds = 1 });
      if (kind == TMK_ALIASED_STRING_ARRAY)
        str = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ALIAS, .name = "S", .base_type = DDS_DYNAMIC_TYPE_SPEC (str) });
      t = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
        .kind = DDS_DYNAMIC_ARRAY, .name = "a", .element_type = DDS_DYNAMIC_TYPE_SPEC (str), .bounds = bound2, .num_bounds = 1 });
      if (kind == TMK_ALIASED_STRING_ARRAY)
        t = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ALIAS, .name = "SA", .base_type = DDS_DYNAMIC_TYPE_SPEC (t) });
      break;
    }
    default:
      CU_FAIL_FATAL ("unexpected member kind");
      return DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32);
  }
  CU_ASSERT_EQ_FATAL (t.ret, DDS_RETCODE_OK);
  return DDS_DYNAMIC_TYPE_SPEC (t);
}

/* TRIM only applies to values that have a length (XTypes 1.3 Table 11):
   strings and sequences, also as the innermost elements of an array. The
   Dynamic Type API refuses it elsewhere, also on bitmasks, whose unknown bits
   a reader drops anyway. The error is kept in the type. */
CU_Test (ddsc_dynamic_type, member_try_construct_trim, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  static const struct { enum trim_member_kind kind; bool ok; } tests[] = {
    { TMK_INT32, false }, { TMK_ENUM, false }, { TMK_BITMASK, false }, { TMK_STRUCT, false }, { TMK_INT32_ARRAY, false },
    { TMK_STRING, true }, { TMK_BOUNDED_STRING, true }, { TMK_WSTRING, true }, { TMK_SEQUENCE, true },
    { TMK_BOUNDED_SEQUENCE, true }, { TMK_STRING_ARRAY, true }, { TMK_ALIASED_STRING_ARRAY, true }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    for (int as_union = 0; as_union <= 1; as_union++)
    {
      tprintf ("member kind %d in %s\n", (int) tests[i].kind, as_union ? "union" : "struct");
      dds_dynamic_type_t dtype;
      dds_return_t ret;
      if (!as_union)
      {
        dtype = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "t" });
        ret = dds_dynamic_type_add_member (&dtype, (dds_dynamic_member_descriptor_t) {
          .type = trim_member_type (tests[i].kind), .name = "m", .id = 1, .index = DDS_DYNAMIC_MEMBER_INDEX_END });
      }
      else
      {
        dtype = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
          .kind = DDS_DYNAMIC_UNION, .name = "u", .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32) });
        ret = dds_dynamic_type_add_member (&dtype, (dds_dynamic_member_descriptor_t) {
          .type = trim_member_type (tests[i].kind), .name = "m", .id = 1, .index = DDS_DYNAMIC_MEMBER_INDEX_END,
          .num_labels = 1, .labels = (int32_t[]) { 1 } });
      }
      CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
      ret = dds_dynamic_member_set_try_construct (&dtype, 1, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_TRIM);
      CU_ASSERT_EQ (ret, tests[i].ok ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER);
      if (tests[i].ok)
      {
        const struct ddsi_type *type = get_ddsi_type (&dtype);
        const uint16_t flags = as_union ? type->xt._u.union_type.members.seq[0].flags : type->xt._u.structure.members.seq[0].flags;
        CU_ASSERT_EQ (flags & (DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_TRY_CONSTRUCT2), DDS_XTypes_TRY_CONSTRUCT_TRIM);
      }
      else
      {
        // sticky: the type can no longer be changed or registered
        CU_ASSERT_EQ (dds_dynamic_member_set_try_construct (&dtype, 1, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_DISCARD), DDS_RETCODE_BAD_PARAMETER);
        dds_typeinfo_t *type_info;
        CU_ASSERT_EQ (dds_dynamic_type_register (&dtype, &type_info), DDS_RETCODE_BAD_PARAMETER);
      }
      dds_dynamic_type_unref (&dtype);
    }
  }
}

/* The same for the elements of a sequence */
CU_Test (ddsc_dynamic_type, element_try_construct_trim, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  static const struct { enum trim_member_kind kind; enum dds_dynamic_type_try_construct tc; bool ok; } tests[] = {
    { TMK_INT32, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_TRIM, false },
    { TMK_ENUM, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_TRIM, false },
    { TMK_BITMASK, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_TRIM, false },
    { TMK_INT32, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_USE_DEFAULT, true },
    { TMK_BOUNDED_STRING, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_TRIM, true },
    { TMK_SEQUENCE, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_TRIM, true },
    { TMK_ALIASED_STRING_ARRAY, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_TRIM, true }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("element kind %d try-construct %d\n", (int) tests[i].kind, (int) tests[i].tc);
    dds_dynamic_type_t dseq = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
      .kind = DDS_DYNAMIC_SEQUENCE, .name = "q", .element_type = trim_member_type (tests[i].kind) });
    CU_ASSERT_EQ_FATAL (dseq.ret, DDS_RETCODE_OK);
    dds_return_t ret = dds_dynamic_type_set_try_construct (&dseq, tests[i].tc);
    CU_ASSERT_EQ (ret, tests[i].ok ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER);
    CU_ASSERT_EQ (dseq.ret, ret);
    dds_dynamic_type_unref (&dseq);
  }
}

/* The elements of an array have a try-construct setting of their own, with
   the same rules as those of a sequence. The member setting applies to the
   array as a whole. */
CU_Test (ddsc_dynamic_type, array_element_try_construct, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  static const struct { enum trim_member_kind kind; enum dds_dynamic_type_try_construct tc; bool ok; uint16_t flags; } tests[] = {
    { TMK_INT32, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_TRIM, false, 0 },
    { TMK_ENUM, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_TRIM, false, 0 },
    { TMK_BITMASK, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_TRIM, false, 0 },
    { TMK_STRUCT, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_TRIM, false, 0 },
    { TMK_INT32, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_USE_DEFAULT, true, DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT },
    { TMK_STRUCT, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_USE_DEFAULT, true, DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT },
    { TMK_BOUNDED_STRING, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_USE_DEFAULT, true, DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT },
    { TMK_BOUNDED_STRING, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_TRIM, true, DDS_XTypes_TRY_CONSTRUCT_TRIM },
    { TMK_BOUNDED_STRING, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_DISCARD, true, DDS_XTypes_TRY_CONSTRUCT_DISCARD },
    { TMK_SEQUENCE, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_TRIM, true, DDS_XTypes_TRY_CONSTRUCT_TRIM },
    { TMK_ALIASED_STRING_ARRAY, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_TRIM, true, DDS_XTypes_TRY_CONSTRUCT_TRIM }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("element kind %d try-construct %d\n", (int) tests[i].kind, (int) tests[i].tc);
    dds_dynamic_type_t dary = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
      .kind = DDS_DYNAMIC_ARRAY, .name = "a", .element_type = trim_member_type (tests[i].kind), .bounds = (uint32_t[]) { 2 }, .num_bounds = 1 });
    CU_ASSERT_EQ_FATAL (dary.ret, DDS_RETCODE_OK);
    dds_return_t ret = dds_dynamic_type_set_try_construct (&dary, tests[i].tc);
    CU_ASSERT_EQ (ret, tests[i].ok ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER);
    CU_ASSERT_EQ (dary.ret, ret);
    if (!tests[i].ok)
    {
      dds_dynamic_type_unref (&dary);
      continue;
    }
    dds_dynamic_type_t dstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "t" });
    ret = dds_dynamic_type_add_member (&dstruct, (dds_dynamic_member_descriptor_t) {
      .type = DDS_DYNAMIC_TYPE_SPEC (dary), .name = "m", .id = 1, .index = DDS_DYNAMIC_MEMBER_INDEX_END });
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_try_construct (&dstruct, 1, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_USE_DEFAULT), DDS_RETCODE_OK);
    const struct ddsi_type *type = get_ddsi_type (&dstruct);
    const struct xt_struct_member *m = &type->xt._u.structure.members.seq[0];
    const uint16_t tc_mask = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_TRY_CONSTRUCT2;
    CU_ASSERT_EQ (m->flags & tc_mask, DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT);
    CU_ASSERT_EQ_FATAL (m->type->xt._d, DDS_XTypes_TK_ARRAY);
    CU_ASSERT_EQ (m->type->xt._u.array.c.element_flags & tc_mask, tests[i].flags);
    dds_dynamic_type_unref (&dstruct);
  }
}

CU_Test (ddsc_dynamic_type, union_member_id_zero, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_descriptor_t desc = {
    .kind = DDS_DYNAMIC_UNION,
    .name = "u",
    .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM(DDS_DYNAMIC_INT32)
  };

  dds_dynamic_type_t dunion = dds_dynamic_type_create (participant, desc);
  dds_return_t ret = dds_dynamic_type_add_member (&dunion,
      DDS_DYNAMIC_UNION_MEMBER_PRIM(DDS_DYNAMIC_INT32, "m1", 1, ((int32_t[]) { 1 })));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&dunion,
      DDS_DYNAMIC_UNION_MEMBER_PRIM(DDS_DYNAMIC_INT32, "m2", 1, ((int32_t[]) { 2 })));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  struct ddsi_type *type = get_ddsi_type (&dunion);
  CU_ASSERT_EQ_FATAL (type->xt._u.union_type.members.length, 2);
  CU_ASSERT_EQ_FATAL (type->xt._u.union_type.members.seq[0].id, 1);
  CU_ASSERT_EQ_FATAL (type->xt._u.union_type.members.seq[1].id, 2);
  dds_dynamic_type_unref (&dunion);

  dunion = dds_dynamic_type_create (participant, desc);
  ret = dds_dynamic_type_add_member (&dunion,
      DDS_DYNAMIC_UNION_MEMBER_ID_PRIM(DDS_DYNAMIC_INT32, "m1", 0, 1, ((int32_t[]) { 1 })));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  dds_dynamic_type_unref (&dunion);

  dunion = dds_dynamic_type_create (participant, desc);
  ret = dds_dynamic_type_add_member (&dunion,
      DDS_DYNAMIC_UNION_MEMBER_ID_PRIM(DDS_DYNAMIC_INT32, "m1", 0x0f000000u, 1, ((int32_t[]) { 1 })));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  type = get_ddsi_type (&dunion);
  CU_ASSERT_EQ_FATAL (type->xt._u.union_type.members.length, 1);
  CU_ASSERT_EQ_FATAL (type->xt._u.union_type.members.seq[0].id, 0x0f000000u);
  dds_dynamic_type_unref (&dunion);

  dunion = dds_dynamic_type_create (participant, desc);
  ret = dds_dynamic_type_set_extensibility (&dunion, DDS_DYNAMIC_TYPE_EXT_MUTABLE);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&dunion,
      DDS_DYNAMIC_UNION_MEMBER_ID_PRIM(DDS_DYNAMIC_INT32, "m1", 0, 1, ((int32_t[]) { 1 })));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dunion);
}

CU_Test (ddsc_dynamic_type, union_member_prop_invalid, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t dunion;
  dds_return_t ret;
  dds_dynamic_type_descriptor_t desc = {
    .kind = DDS_DYNAMIC_UNION,
    .name = "u",
    .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM(DDS_DYNAMIC_INT32)
  };

  // Existing hash name
  dunion = dds_dynamic_type_create (participant, desc);
  dds_dynamic_type_set_autoid (&dunion, DDS_DYNAMIC_TYPE_AUTOID_HASH);
  dds_dynamic_type_add_member (&dunion, DDS_DYNAMIC_UNION_MEMBER_PRIM(DDS_DYNAMIC_INT32, "m1", 1, ((int32_t[]) { 1 })));
  dds_dynamic_type_add_member (&dunion, DDS_DYNAMIC_UNION_MEMBER_PRIM(DDS_DYNAMIC_INT32, "m2", 1, ((int32_t[]) { 2 })));
  ret = dds_dynamic_member_set_hashid (&dunion, ddsi_dynamic_type_member_hashid ("m2"), "m1");
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dunion);

  // Re-used label
  dunion = dds_dynamic_type_create (participant, desc);
  dds_dynamic_type_add_member (&dunion, DDS_DYNAMIC_UNION_MEMBER_PRIM(DDS_DYNAMIC_INT32, "m1", 1, ((int32_t[]) { 1 })));
  ret = dds_dynamic_type_add_member (&dunion, DDS_DYNAMIC_UNION_MEMBER_PRIM(DDS_DYNAMIC_INT32, "m2", 1, ((int32_t[]) { 1 })));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dunion);

  // Multiple default
  dunion = dds_dynamic_type_create (participant, desc);
  dds_dynamic_type_add_member (&dunion, DDS_DYNAMIC_UNION_MEMBER_DEFAULT_PRIM(DDS_DYNAMIC_INT32, "m1"));
  ret = dds_dynamic_type_add_member (&dunion, DDS_DYNAMIC_UNION_MEMBER_DEFAULT_PRIM(DDS_DYNAMIC_INT32, "m2"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dunion);

  // Default member with explicit labels requires a labels array
  dunion = dds_dynamic_type_create (participant, desc);
  ret = dds_dynamic_type_add_member (&dunion, (dds_dynamic_member_descriptor_t) {
    .name = "m1",
    .type = DDS_DYNAMIC_TYPE_SPEC_PRIM(DDS_DYNAMIC_INT32),
    .default_label = true,
    .num_labels = 1
  });
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dunion);

  // Re-used label on default member
  dunion = dds_dynamic_type_create (participant, desc);
  ret = dds_dynamic_type_add_member (&dunion,
      DDS_DYNAMIC_UNION_MEMBER_DEFAULT_LABELS_PRIM(DDS_DYNAMIC_INT32, "m1", 1, ((int32_t[]) { 1 })));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&dunion, DDS_DYNAMIC_UNION_MEMBER_PRIM(DDS_DYNAMIC_INT32, "m2", 1, ((int32_t[]) { 1 })));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dunion);

  // Duplicate labels within one member
  dunion = dds_dynamic_type_create (participant, desc);
  ret = dds_dynamic_type_add_member (&dunion,
      DDS_DYNAMIC_UNION_MEMBER_DEFAULT_LABELS_PRIM(DDS_DYNAMIC_INT32, "m1", 2, ((int32_t[]) { 1, 1 })));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dunion);

  // Non-primitive type member, re-used label
  dds_dynamic_type_t dstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "t" });
  dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_PRIM(DDS_DYNAMIC_UINT16, "m1"));

  dunion = dds_dynamic_type_create (participant, desc);
  dds_dynamic_type_add_member (&dunion, DDS_DYNAMIC_UNION_MEMBER(dstruct, "m1", 1, ((int32_t[]) { 1 })));
  ret = dds_dynamic_type_add_member (&dunion, DDS_DYNAMIC_UNION_MEMBER_PRIM(DDS_DYNAMIC_INT16, "m2", 1, ((int32_t[]) { 1 })));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dunion);

  // No id left for the next member
  dunion = dds_dynamic_type_create (participant, desc);
  ret = dds_dynamic_type_add_member (&dunion, DDS_DYNAMIC_UNION_MEMBER_ID_PRIM(DDS_DYNAMIC_INT32, "m1", 0x0fffffffu, 1, ((int32_t[]) { 1 })));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&dunion, DDS_DYNAMIC_UNION_MEMBER_PRIM(DDS_DYNAMIC_INT32, "m2", 1, ((int32_t[]) { 2 })));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dunion);
}

CU_Test (ddsc_dynamic_type, no_members, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_typeinfo_t *struct_type_info;
  dds_return_t ret;

  // Struct without members
  dds_dynamic_type_t dstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "t" });
  ret = dds_dynamic_type_register (&dstruct, &struct_type_info);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  dds_dynamic_type_unref (&dstruct);

  // Struct with basetype without members
  dds_dynamic_type_t dbasestruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "b" });
  dstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "t", .base_type = DDS_DYNAMIC_TYPE_SPEC (dbasestruct) });
  CU_ASSERT_EQ_FATAL (dstruct.ret, DDS_RETCODE_OK);
  dds_dynamic_type_unref (&dstruct);

  // Struct with substruct without members
  dds_dynamic_type_t dsubstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "s" });
  dstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "t" });
  ret = dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER(dsubstruct, "m1"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  dds_dynamic_type_unref (&dstruct);

  // Union without members
  dds_dynamic_type_t dunion = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t)
      { .kind = DDS_DYNAMIC_UNION, .name = "u", .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM(DDS_DYNAMIC_INT32) });
  dds_typeinfo_t *type_info = struct_type_info;
  ret = dds_dynamic_type_register (&dunion, &type_info);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (type_info, struct_type_info);
  dds_dynamic_type_unref (&dunion);
  dds_free_typeinfo (struct_type_info);
}

static ddsrt_thread_local const struct ddsi_type *fail_validation_type;
static ddsrt_thread_local const struct ddsi_type *wait_for_dependency;

static void *fail_dynamic_validation_malloc (size_t size)
{
  /* Target a validation of the completed definition, after its initial
     construction-time validation has already succeeded. */
  if (fail_validation_type != NULL && fail_validation_type->state == DDSI_TYPE_PARTIAL_RESOLVED &&
      (!wait_for_dependency || wait_for_dependency->state == DDSI_TYPE_RESOLVED) &&
      size == ddsi_xt_validate_context_size ())
  {
    fail_validation_type = NULL;
    return NULL;
  }
  return malloc (size);
}

static void dynamic_validation_retry_init (void)
{
  ddsrt_set_allocator ((ddsrt_allocation_ops_t) { .malloc = fail_dynamic_validation_malloc });
  dynamic_type_init ();
}

static void dynamic_validation_retry_fini (void)
{
  fail_validation_type = NULL;
  wait_for_dependency = NULL;
  dynamic_type_fini ();
  ddsrt_set_allocator ((ddsrt_allocation_ops_t) { 0 });
}

static void create_validation_retry_types (dds_dynamic_type_t *root, dds_dynamic_type_t *child)
{
  *child = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "RetryChild" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (child, DDS_DYNAMIC_MEMBER_PRIM(DDS_DYNAMIC_INT32, "a")), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (child, DDS_DYNAMIC_MEMBER_PRIM(DDS_DYNAMIC_INT32, "b")), DDS_RETCODE_OK);
  *root = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "RetryParent" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (root, DDS_DYNAMIC_MEMBER(dds_dynamic_type_ref (child), "nested")), DDS_RETCODE_OK);
}

CU_TheoryDataPoints (ddsc_dynamic_type, register_validation_retry) = {
  CU_DataPoints (bool, false, true),
  CU_DataPoints (bool, false, true)
};

CU_Theory ((bool fail_child, bool fresh), ddsc_dynamic_type, register_validation_retry,
    .init = dynamic_validation_retry_init, .fini = dynamic_validation_retry_fini)
{
  dds_dynamic_type_t root, child;
  create_validation_retry_types (&root, &child);
  dds_dynamic_type_t first = dds_dynamic_type_ref (&root);
  fail_validation_type = fail_child ? child.x[0] : root.x[0];
  dds_typeinfo_t *ti = NULL;
  const dds_return_t ret = dds_dynamic_type_register (&first, &ti);
  const bool failed = fail_validation_type == NULL;
  fail_validation_type = NULL;
  CU_ASSERT (failed);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OUT_OF_RESOURCES);
  CU_ASSERT_EQ (ti, NULL);

  /* Keep the failed graph alive. Both an independent description and a kept
     handle must retry validation of its canonical root and dependencies. */
  dds_dynamic_type_t next, next_child;
  if (fresh)
    create_validation_retry_types (&next, &next_child);
  else
    next = dds_dynamic_type_ref (&root);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&next, &ti), DDS_RETCODE_OK);
  CU_ASSERT_NEQ (ti, NULL);
  struct ddsi_domaingv *gv = get_domaingv (participant);
  CU_ASSERT (ddsi_type_resolved (gv, root.x[0], DDSI_TYPE_INCLUDE_DEPS));
  CU_ASSERT (ddsi_type_resolved (gv, child.x[0], DDSI_TYPE_INCLUDE_DEPS));
  dds_free_typeinfo (ti);
  dds_dynamic_type_unref (&next);
  if (fresh)
    dds_dynamic_type_unref (&next_child);
  dds_dynamic_type_unref (&first);
  dds_dynamic_type_unref (&child);
  dds_dynamic_type_unref (&root);
}

CU_Test (ddsc_dynamic_type, register_partial_definition, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t root, child;
  create_validation_retry_types (&root, &child);
  struct ddsi_domaingv *gv = get_domaingv (participant);
  const struct ddsi_type *constructed = root.x[0];
  struct DDS_XTypes_TypeObject obj;
  ddsi_xt_get_typeobject_kind_impl (&constructed->xt, &obj, DDSI_TYPEID_KIND_COMPLETE);
  ddsi_typeid_t id;
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&obj, &id), DDS_RETCODE_OK);

  /* Install only the parent's TypeObject, as can happen during type lookup. */
  struct ddsi_type *known;
  ddsrt_mutex_lock (&gv->typelib_lock);
  dds_return_t ret = ddsi_type_ref_id_locked (gv, &known, &id);
  if (ret == DDS_RETCODE_OK)
    ret = ddsi_type_add_typeobj (gv, known, &obj);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  CU_ASSERT (!ddsi_type_resolved (gv, known, DDSI_TYPE_INCLUDE_DEPS));
  dds_typeinfo_t *ti;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&root, &ti), DDS_RETCODE_OK);
  CU_ASSERT_EQ (root.x[0], known);
  CU_ASSERT (ddsi_type_resolved (gv, known, DDSI_TYPE_INCLUDE_DEPS));

  ddsi_typeid_fini (&id);
  ddsi_typeobj_fini_impl (&obj);
  dds_free_typeinfo (ti);
  dds_dynamic_type_unref (&root);
  dds_dynamic_type_unref (&child);
  ddsi_type_unref (gv, known);
}

CU_Test (ddsc_dynamic_type, register_minimal_validation_retry, .init = dynamic_validation_retry_init, .fini = dynamic_validation_retry_fini)
{
  dds_dynamic_type_t root, child;
  create_validation_retry_types (&root, &child);
  struct ddsi_domaingv *gv = get_domaingv (participant);
  ddsi_typeid_t parent_id, child_id;
  ddsi_xt_get_typeid_impl (&((struct ddsi_type *) root.x[0])->xt, &parent_id.x, DDSI_TYPEID_KIND_MINIMAL);
  ddsi_xt_get_typeid_impl (&((struct ddsi_type *) child.x[0])->xt, &child_id.x, DDSI_TYPEID_KIND_MINIMAL);
  struct ddsi_type *minimal, *minimal_child = NULL;
  ddsrt_mutex_lock (&gv->typelib_lock);
  dds_return_t ret = ddsi_type_ref_id_locked (gv, &minimal, &parent_id);
  if (ret == DDS_RETCODE_OK)
    ret = ddsi_type_ref_id_locked (gv, &minimal_child, &child_id);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  /* Generating TypeInformation installs the minimal dependencies after the
     root. Fail its final validation when the child's definition arrives. */
  wait_for_dependency = minimal_child;
  fail_validation_type = minimal;
  dds_typeinfo_t *ti = NULL;
  ret = dds_dynamic_type_register (&root, &ti);
  const bool failed = fail_validation_type == NULL;
  fail_validation_type = NULL;
  wait_for_dependency = NULL;
  CU_ASSERT (failed);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ (root.x[1], minimal);
  CU_ASSERT (ddsi_type_resolved (gv, minimal, DDSI_TYPE_INCLUDE_DEPS));
  dds_free_typeinfo (ti);
  ddsi_typeid_fini (&parent_id);
  ddsi_typeid_fini (&child_id);
  ddsi_type_unref (gv, minimal);
  ddsi_type_unref (gv, minimal_child);
  dds_dynamic_type_unref (&root);
  dds_dynamic_type_unref (&child);
}

CU_Test (ddsc_dynamic_type, register_null_output, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t dstruct = dds_dynamic_type_create (participant,
    (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "t" });
  CU_ASSERT_EQ_FATAL (dstruct.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_dynamic_type_register (&dstruct, NULL), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (dstruct.ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dstruct);
}

#ifdef DDS_HAS_TYPE_DISCOVERY
static void create_type_topic_wr (dds_entity_t pp, const char *topic_name, ddsi_typeid_t **type_id)
{
  dds_dynamic_type_t dsubstruct = dds_dynamic_type_create (pp, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "dynamic_substruct" });
  dds_dynamic_type_add_member (&dsubstruct, DDS_DYNAMIC_MEMBER_PRIM(DDS_DYNAMIC_UINT32, "submember_uint32"));

  dds_dynamic_type_t dstruct = dds_dynamic_type_create (pp, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "dynamic_struct" });
  dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_PRIM(DDS_DYNAMIC_UINT16, "member_uint16"));
  dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER(dsubstruct, "member_struct"));

  dds_typeinfo_t *type_info;
  dds_return_t ret = dds_dynamic_type_register (&dstruct, &type_info);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_topic_descriptor_t *descriptor;
  ret = dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, pp, type_info, 0, &descriptor);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  dds_entity_t topic = dds_create_topic (pp, descriptor, topic_name, NULL, NULL);
  CU_ASSERT_GEQ_FATAL (topic, 0);
  dds_entity_t writer = dds_create_writer (pp, topic, NULL, NULL);
  CU_ASSERT_GEQ_FATAL (writer, 0);

  *type_id = ddsi_typeid_dup (ddsi_typeinfo_complete_typeid (type_info));
  dds_free_typeinfo (type_info);
  dds_delete_topic_descriptor (descriptor);
  dds_dynamic_type_unref (&dstruct);
}
#endif /* DDS_HAS_TYPE_DISCOVERY */

CU_Test (ddsc_dynamic_type, existing, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
#ifdef DDS_HAS_TYPE_DISCOVERY
  dds_return_t ret;
  char topic_name[100];
  create_unique_topic_name ("ddsc_dynamic_type", topic_name, sizeof (topic_name));

  // Create participant2 with writer
  char *config = test_config_from_env (DDS_CONFIG ",<Discovery><ExternalDomainId>0</ExternalDomainId></Discovery>", 1);
  dds_entity_t domain2 = dds_create_domain (1, config);
  ddsrt_free (config);
  CU_ASSERT_GEQ_FATAL (domain2, 0);
  dds_entity_t participant2 = dds_create_participant (1, NULL, NULL);
  CU_ASSERT_GEQ_FATAL (participant2, 0);

  ddsi_typeid_t *type_id, *type_id2;
  create_type_topic_wr (participant2, topic_name, &type_id2);

  // Read DCPS Publication and find participant2 writer
  dds_entity_t pub_rd = dds_create_reader (participant, DDS_BUILTIN_TOPIC_DCPSPUBLICATION, NULL, NULL);
  CU_ASSERT_GEQ_FATAL (pub_rd, 0);
  ret = dds_set_status_mask (pub_rd, DDS_DATA_AVAILABLE_STATUS);
  CU_ASSERT_EQ_FATAL (ret, 0);
  dds_entity_t ws = dds_create_waitset (participant);
  CU_ASSERT_GEQ_FATAL (ws, 0);
  ret = dds_waitset_attach (ws, pub_rd, 0);
  CU_ASSERT_EQ_FATAL (ret, 0);

  bool done = false;
  while (!done)
  {
    ret = dds_waitset_wait (ws, NULL, 0, DDS_INFINITY);
    CU_ASSERT_GEQ_FATAL (ret, 0);

    void *samples[1];
    dds_sample_info_t si;
    samples[0] = NULL;
    while (!done && dds_take (pub_rd, samples, &si, 1, 1) == 1)
    {
      const dds_builtintopic_endpoint_t *sample = samples[0];
      done = si.valid_data && si.instance_state == DDS_ALIVE_INSTANCE_STATE && !strcmp (sample->topic_name, topic_name);
    }
    dds_return_loan (pub_rd, samples, 1);
  }

  /* Now that we have discovered the writer from participant2, its types should be
     in the type library in unresolved state (in participant 1 context!). */
  struct ddsi_type *type, *type2;
  struct ddsi_domaingv *gv = get_domaingv (participant);
  type2 = ddsi_type_lookup_locked (gv, type_id2);
  CU_ASSERT_NEQ_FATAL (type2, NULL);
  bool resolved = ddsi_type_resolved_locked (gv, type2, DDSI_TYPE_IGNORE_DEPS);
  CU_ASSERT_FATAL (!resolved);

  /* Create the same type for a local writer and confirm that the type
     id is the same and the type is resolved. */
  create_type_topic_wr (participant, topic_name, &type_id);
  CU_ASSERT_EQ_FATAL (ddsi_typeid_compare (type_id, type_id2), 0);
  type = ddsi_type_lookup_locked (gv, type_id);
  CU_ASSERT_NEQ_FATAL (type, NULL);
  resolved = ddsi_type_resolved_locked (gv, type, DDSI_TYPE_IGNORE_DEPS);
  CU_ASSERT_FATAL (resolved);

  // Clean-up
  ddsi_typeid_fini (type_id);
  ddsrt_free (type_id);
  ddsi_typeid_fini (type_id2);
  ddsrt_free (type_id2);

  dds_delete (domain2);
#endif /* DDS_HAS_TYPE_DISCOVERY */
}

CU_Test (ddsc_dynamic_type, existing_constructing, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t dstruct1 = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "dynamic_struct" });
  dds_dynamic_type_add_member (&dstruct1, DDS_DYNAMIC_MEMBER_PRIM(DDS_DYNAMIC_UINT32, "member_uint32"));

  dds_dynamic_type_t dstruct2 = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "dynamic_struct" });
  dds_dynamic_type_add_member (&dstruct2, DDS_DYNAMIC_MEMBER_PRIM(DDS_DYNAMIC_UINT32, "member_uint32"));

  dds_typeinfo_t *type_info1, *type_info2;
  dds_return_t ret;
  ret = dds_dynamic_type_register (&dstruct2, &type_info2);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  ret = dds_dynamic_type_register (&dstruct1, &type_info1);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  ddsi_typeid_t *type_id1, *type_id2;
  type_id1 = ddsi_typeid_dup (ddsi_typeinfo_complete_typeid (type_info1));
  type_id2 = ddsi_typeid_dup (ddsi_typeinfo_complete_typeid (type_info2));
  CU_ASSERT_EQ_FATAL (ddsi_typeid_compare (type_id1, type_id2), 0);

  ddsi_typeid_fini (type_id1);
  ddsrt_free (type_id1);
  ddsi_typeid_fini (type_id2);
  ddsrt_free (type_id2);

  dds_free_typeinfo (type_info1);
  dds_free_typeinfo (type_info2);
  dds_dynamic_type_unref (&dstruct1);
  dds_dynamic_type_unref (&dstruct2);
}

CU_Test (ddsc_dynamic_type, existing_nested_constructing, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t dstruct_existing = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "dynamic_nested_struct" });
  dds_dynamic_type_add_member (&dstruct_existing, DDS_DYNAMIC_MEMBER_PRIM(DDS_DYNAMIC_UINT32, "member_uint32"));

  dds_typeinfo_t *type_info_existing;
  dds_return_t ret = dds_dynamic_type_register (&dstruct_existing, &type_info_existing);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_dynamic_type_t dstruct_nested = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "dynamic_nested_struct" });
  dds_dynamic_type_add_member (&dstruct_nested, DDS_DYNAMIC_MEMBER_PRIM(DDS_DYNAMIC_UINT32, "member_uint32"));

  dds_dynamic_type_t dstruct_parent = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "dynamic_parent_struct" });
  dds_dynamic_type_add_member (&dstruct_parent, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&dstruct_nested), "member_struct"));

  dds_typeinfo_t *type_info_parent;
  ret = dds_dynamic_type_register (&dstruct_parent, &type_info_parent);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_typeinfo_t *type_info_nested;
  ret = dds_dynamic_type_register (&dstruct_nested, &type_info_nested);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_typeid_compare (ddsi_typeinfo_complete_typeid (type_info_existing), ddsi_typeinfo_complete_typeid (type_info_nested)), 0);

  dds_free_typeinfo (type_info_existing);
  dds_free_typeinfo (type_info_parent);
  dds_free_typeinfo (type_info_nested);
  dds_dynamic_type_unref (&dstruct_existing);
  dds_dynamic_type_unref (&dstruct_parent);
  dds_dynamic_type_unref (&dstruct_nested);
}

CU_Test (ddsc_dynamic_type, nested_minimal_dependencies, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t leaf = dds_dynamic_type_create (participant,
      (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "MinimalDependencyLeaf" });
  CU_ASSERT_EQ_FATAL (leaf.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&leaf, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT32, "value")), DDS_RETCODE_OK);

  dds_dynamic_type_t middle = dds_dynamic_type_create (participant,
      (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "MinimalDependencyMiddle" });
  CU_ASSERT_EQ_FATAL (middle.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&middle, DDS_DYNAMIC_MEMBER (leaf, "leaf")), DDS_RETCODE_OK);

  dds_dynamic_type_t top = dds_dynamic_type_create (participant,
      (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "MinimalDependencyTop" });
  CU_ASSERT_EQ_FATAL (top.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&top, DDS_DYNAMIC_MEMBER (middle, "middle")), DDS_RETCODE_OK);

  /* Register only the root. The leaf's minimal TypeObject is generated before
     the middle type can acquire a reference to it. */
  dds_typeinfo_t *type_info;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&top, &type_info), DDS_RETCODE_OK);
  struct ddsi_domaingv *gv = get_domaingv (participant);
  CU_ASSERT_FATAL (ddsi_type_resolved (gv, top.x[0], DDSI_TYPE_INCLUDE_DEPS));
  CU_ASSERT (ddsi_type_resolved (gv, top.x[1], DDSI_TYPE_INCLUDE_DEPS));
  CU_ASSERT_EQ_FATAL (type_info->x.minimal.dependent_typeids._length, 2);
  /* Inspect the local library directly: the public TypeObject lookup requires
     type discovery, which is optional for dynamic types. */
  for (uint32_t n = 0; n < type_info->x.minimal.dependent_typeids._length; n++)
  {
    const ddsi_typeid_t *type_id = (const ddsi_typeid_t *) &type_info->x.minimal.dependent_typeids._buffer[n].type_id;
    ddsrt_mutex_lock (&gv->typelib_lock);
    struct ddsi_type *type = ddsi_type_lookup_locked (gv, type_id);
    ddsi_typeobj_t *type_obj = type ? ddsi_type_get_typeobj (gv, type) : NULL;
    ddsrt_mutex_unlock (&gv->typelib_lock);
    CU_ASSERT_NEQ (type_obj, NULL);
    if (type_obj != NULL)
    {
      ddsi_typeobj_fini (type_obj);
      ddsrt_free (type_obj);
    }
  }

  dds_free_typeinfo (type_info);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_unref (&top), DDS_RETCODE_OK);
  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typelib));
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typedeps));
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typedeps_reverse));
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

/* A recursive type of which a value contains itself is refused, and
   leaves nothing behind in the type library, also if the type that is
   registered is recursive itself: T0 { @optional T0 m0; @external T1 m1; }
   with T1 containing itself through an array, directly, through an alias
   and through a union. Such a T1 was refused only after T0 and T1 got
   their identifiers, which left them in the type library. */
CU_Test (ddsc_dynamic_type, register_invalid_recursive_group, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (participant);
  static const uint32_t bound = 1;
  for (int variant = 0; variant < 4; variant++)
  {
    for (int self = 0; self <= 1; self++)
    {
      tprintf ("variant %d self %d\n", variant, self);
      dds_dynamic_type_t t0 = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "T0" });
      CU_ASSERT_EQ_FATAL (t0.ret, DDS_RETCODE_OK);
      dds_dynamic_type_t t1 = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "T1" });
      CU_ASSERT_EQ_FATAL (t1.ret, DDS_RETCODE_OK);
      if (self)
      {
        CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&t0, DDS_DYNAMIC_MEMBER_ID (dds_dynamic_type_ref (&t0), "m0", 0)), DDS_RETCODE_OK);
        CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_optional (&t0, 0, true), DDS_RETCODE_OK);
      }
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&t0, DDS_DYNAMIC_MEMBER_ID (dds_dynamic_type_ref (&t1), "m1", 1)), DDS_RETCODE_OK);
      CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_external (&t0, 1, true), DDS_RETCODE_OK);
      dds_dynamic_type_t m;
      switch (variant)
      {
        case 0:
          m = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ARRAY, .name = "A", .num_bounds = 1, .bounds = &bound, .element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&t1)) });
          break;
        case 1:
          m = dds_dynamic_type_ref (&t1);
          break;
        case 2:
          m = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ALIAS, .name = "X", .base_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&t1)) });
          break;
        default:
          m = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_UNION, .name = "U", .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32) });
          CU_ASSERT_EQ_FATAL (m.ret, DDS_RETCODE_OK);
          CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&m, DDS_DYNAMIC_UNION_MEMBER_ID (dds_dynamic_type_ref (&t1), "c", 1, 1, ((int32_t[]) { 1 }))), DDS_RETCODE_OK);
          break;
      }
      CU_ASSERT_EQ_FATAL (m.ret, DDS_RETCODE_OK);
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&t1, DDS_DYNAMIC_MEMBER_ID (m, "x", 1)), DDS_RETCODE_OK);
      dds_typeinfo_t *type_info;
      CU_ASSERT_EQ (dds_dynamic_type_register (&t0, &type_info), DDS_RETCODE_BAD_PARAMETER);
      CU_ASSERT_EQ (dds_dynamic_type_unref (&t0), DDS_RETCODE_OK);
      CU_ASSERT_EQ (dds_dynamic_type_unref (&t1), DDS_RETCODE_OK);
      ddsrt_mutex_lock (&gv->typelib_lock);
      CU_ASSERT (ddsrt_avl_is_empty (&gv->typelib));
      CU_ASSERT (ddsrt_avl_is_empty (&gv->typedeps));
      ddsrt_mutex_unlock (&gv->typelib_lock);
    }
  }
}

CU_Test (ddsc_dynamic_type, abort_construction, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t empty = { 0 };
  CU_ASSERT_EQ (dds_dynamic_type_abort (NULL), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (dds_dynamic_type_abort (&empty), DDS_RETCODE_BAD_PARAMETER);

  dds_dynamic_type_t existing = dds_dynamic_type_create (participant,
      (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "AbortExisting" });
  CU_ASSERT_EQ_FATAL (existing.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&existing, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT32, "value")), DDS_RETCODE_OK);
  dds_typeinfo_t *type_info;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&existing, &type_info), DDS_RETCODE_OK);

  dds_dynamic_type_t node = dds_dynamic_type_create (participant,
      (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "AbortNode" });
  CU_ASSERT_EQ_FATAL (node.ret, DDS_RETCODE_OK);
  dds_dynamic_type_t sequence = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_SEQUENCE,
    .name = "AbortSequence",
    .element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&node))
  });
  CU_ASSERT_EQ_FATAL (sequence.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&node, DDS_DYNAMIC_MEMBER (sequence, "children")), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&node, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&existing), "existing")), DDS_RETCODE_OK);
  dds_dynamic_type_t other_handle = dds_dynamic_type_ref (&node);
  CU_ASSERT_EQ_FATAL (other_handle.ret, DDS_RETCODE_OK);

  /* A failed construction operation poisons ret, but must not prevent cleanup.
     The separately held handle remains valid for unref after abandoning it. */
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&node, ((dds_dynamic_member_descriptor_t) {
    .name = "duplicate_id", .id = 0, .type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_UINT32), .index = DDS_DYNAMIC_MEMBER_INDEX_END
  })), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_abort (&node), DDS_RETCODE_OK);
  CU_ASSERT_EQ (node.ret, DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (((struct ddsi_type *) other_handle.x[0])->state, DDSI_TYPE_INVALID);
  CU_ASSERT_EQ (((struct ddsi_type *) other_handle.x[0])->xt._d, DDS_XTypes_TK_NONE);
  CU_ASSERT_EQ (dds_dynamic_type_abort (&other_handle), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_dynamic_type_abort (&existing), DDS_RETCODE_PRECONDITION_NOT_MET);
  CU_ASSERT_EQ (existing.ret, DDS_RETCODE_OK);

  dds_topic_descriptor_t *desc;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, participant, type_info, 0, &desc), DDS_RETCODE_OK);
  dds_delete_topic_descriptor (desc);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&other_handle), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&node), DDS_RETCODE_OK);
  dds_free_typeinfo (type_info);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&existing), DDS_RETCODE_OK);
}

CU_Test (ddsc_dynamic_type, unref_error_state, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  /* Creating these fails before there is a type, the handles in an error
     state then hold none and releasing them is a no-op */
  const dds_dynamic_type_descriptor_t descs[] = {
    { .kind = DDS_DYNAMIC_NONE, .name = "t" },
    { .kind = DDS_DYNAMIC_MAP, .name = "t" },
    { .kind = DDS_DYNAMIC_STRUCTURE, .name = "" }
  };
  for (size_t i = 0; i < sizeof (descs) / sizeof (descs[0]); i++)
  {
    dds_dynamic_type_t t = dds_dynamic_type_create (participant, descs[i]);
    CU_ASSERT_NEQ_FATAL (t.ret, DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (t.x[0], NULL);
    dds_dynamic_type_t r = dds_dynamic_type_ref (&t);
    CU_ASSERT_EQ (r.ret, t.ret);
    dds_dynamic_type_t d = dds_dynamic_type_dup (&t);
    CU_ASSERT_EQ (d.ret, t.ret);
    CU_ASSERT_EQ (dds_dynamic_type_unref (&d), DDS_RETCODE_OK);
    CU_ASSERT_EQ (dds_dynamic_type_unref (&r), DDS_RETCODE_OK);
    CU_ASSERT_EQ (dds_dynamic_type_unref (&t), DDS_RETCODE_OK);
  }
  dds_dynamic_type_t t = dds_dynamic_type_create (DDS_CYCLONEDDS_HANDLE, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "t" });
  CU_ASSERT_EQ_FATAL (t.ret, DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&t), DDS_RETCODE_OK);

  /* A zero-initialized handle reports success but holds no type either */
  dds_dynamic_type_t empty = { 0 };
  dds_typeinfo_t *type_info = NULL;
  CU_ASSERT_EQ (dds_dynamic_type_ref (&empty).ret, DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (dds_dynamic_type_dup (&empty).ret, DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (dds_dynamic_type_register (&empty, &type_info), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (type_info, NULL);
  CU_ASSERT_EQ (dds_dynamic_type_add_member (&empty, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT32, "m")), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&empty), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_dynamic_type_unref (NULL), DDS_RETCODE_BAD_PARAMETER);

  /* A failed construction operation leaves the type in place, so releasing
     it still frees it */
  t = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "t" });
  CU_ASSERT_EQ_FATAL (t.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_dynamic_type_add_member (&t, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT32, "")), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (t.ret, DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_NEQ (t.x[0], NULL);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&t), DDS_RETCODE_OK);
}

/* A registered struct for the unregistered graphs below to refer to, so
   that the type library shows whether they released it */
static dds_dynamic_type_t unref_graph_existing (dds_typeinfo_t **type_info)
{
  dds_dynamic_type_t e = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "UnrefExisting" });
  CU_ASSERT_EQ_FATAL (e.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&e, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT32, "v")), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&e, type_info), DDS_RETCODE_OK);
  return e;
}

/* struct name { sequence<name> n; UnrefExisting e; }, returning the struct,
   and in *seq a handle to the sequence if SEQ is not null */
static dds_dynamic_type_t unref_graph_ring (const char *name, dds_dynamic_type_t *existing, dds_dynamic_type_t *seq)
{
  dds_dynamic_type_t r = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = name });
  CU_ASSERT_EQ_FATAL (r.ret, DDS_RETCODE_OK);
  dds_dynamic_type_t q = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_SEQUENCE, .name = "UnrefSeq", .element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&r)) });
  CU_ASSERT_EQ_FATAL (q.ret, DDS_RETCODE_OK);
  if (seq)
    *seq = dds_dynamic_type_ref (&q);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&r, DDS_DYNAMIC_MEMBER (q, "n")), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&r, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (existing), "e")), DDS_RETCODE_OK);
  return r;
}

static uint32_t unref_graph_refc (const dds_typeinfo_t *type_info)
{
  struct ddsi_domaingv *gv = get_domaingv (participant);
  struct ddsi_type *t = ddsi_type_lookup (gv, ddsi_typeinfo_complete_typeid (type_info));
  if (t == NULL)
    return 0;
  ddsrt_mutex_lock (&gv->typelib_lock);
  uint32_t refc = t->refc;
  ddsrt_mutex_unlock (&gv->typelib_lock);
  return refc;
}

/* Adding a member takes ownership of the member type also when it fails,
   whatever the reason */
CU_Test (ddsc_dynamic_type, add_member_failure_releases_member, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_typeinfo_t *type_info;
  dds_dynamic_type_t e = unref_graph_existing (&type_info);
  const uint32_t refc0 = unref_graph_refc (type_info);
  CU_ASSERT_NEQ_FATAL (refc0, 0);

  /* the type is registered */
  dds_typeinfo_t *type_info2;
  dds_dynamic_type_t r = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "AddMemberRegistered" });
  CU_ASSERT_EQ_FATAL (r.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&r, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT32, "v")), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&r, &type_info2), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_dynamic_type_add_member (&r, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&e), "e")), DDS_RETCODE_PRECONDITION_NOT_MET);
  CU_ASSERT_EQ (unref_graph_refc (type_info), refc0);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&r), DDS_RETCODE_OK);
  dds_free_typeinfo (type_info2);

  /* the handle is in an error state, or holds no type */
  dds_dynamic_type_t t = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "AddMemberError" });
  CU_ASSERT_EQ_FATAL (t.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_dynamic_type_add_member (&t, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT32, "")), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (dds_dynamic_type_add_member (&t, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&e), "e")), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (unref_graph_refc (type_info), refc0);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&t), DDS_RETCODE_OK);
  dds_dynamic_type_t empty = { 0 };
  CU_ASSERT_EQ (dds_dynamic_type_add_member (&empty, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&e), "e")), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (dds_dynamic_type_add_member (NULL, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&e), "e")), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (unref_graph_refc (type_info), refc0);

  /* the member name is invalid, or the member is a union member without
     labels */
  t = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "AddMemberName" });
  CU_ASSERT_EQ_FATAL (t.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_dynamic_type_add_member (&t, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&e), "")), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (dds_dynamic_type_add_member (&t, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&e), NULL)), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (unref_graph_refc (type_info), refc0);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&t), DDS_RETCODE_OK);
  t = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_UNION, .name = "AddMemberUnion", .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32) });
  CU_ASSERT_EQ_FATAL (t.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_dynamic_type_add_member (&t, DDS_DYNAMIC_UNION_MEMBER (dds_dynamic_type_ref (&e), "e", 0, NULL)), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (unref_graph_refc (type_info), refc0);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&t), DDS_RETCODE_OK);

  /* an enum literal has no type */
  t = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ENUMERATION, .name = "AddMemberEnum" });
  CU_ASSERT_EQ_FATAL (t.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_dynamic_type_add_member (&t, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&e), "e")), DDS_RETCODE_OK);
  CU_ASSERT_EQ (unref_graph_refc (type_info), refc0);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&t), DDS_RETCODE_OK);

  CU_ASSERT_EQ (dds_dynamic_type_unref (&e), DDS_RETCODE_OK);
  dds_free_typeinfo (type_info);
}

/* Releasing the last handle to a recursive type that was never registered
   frees it, though its types refer to each other */
CU_Test (ddsc_dynamic_type, unref_unregistered_cycle, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_typeinfo_t *type_info;
  dds_dynamic_type_t e = unref_graph_existing (&type_info);
  const uint32_t refc0 = unref_graph_refc (type_info);
  CU_ASSERT_NEQ_FATAL (refc0, 0);

  dds_dynamic_type_t r = unref_graph_ring ("UnrefRing", &e, NULL);
  CU_ASSERT_EQ (unref_graph_refc (type_info), refc0 + 1);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&r), DDS_RETCODE_OK);
  CU_ASSERT_EQ (unref_graph_refc (type_info), refc0);

  /* Also through a type containing it, of which the handle is the last one
     to the whole graph */
  dds_dynamic_type_t w = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "UnrefWrapper" });
  CU_ASSERT_EQ_FATAL (w.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&w, DDS_DYNAMIC_MEMBER (unref_graph_ring ("UnrefRing", &e, NULL), "r")), DDS_RETCODE_OK);
  CU_ASSERT_EQ (unref_graph_refc (type_info), refc0 + 1);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&w), DDS_RETCODE_OK);
  CU_ASSERT_EQ (unref_graph_refc (type_info), refc0);

  /* And with a type that failed to construct */
  r = unref_graph_ring ("UnrefRing", &e, NULL);
  CU_ASSERT_EQ (dds_dynamic_type_add_member (&r, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT32, "n")), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&r), DDS_RETCODE_OK);
  CU_ASSERT_EQ (unref_graph_refc (type_info), refc0);

  CU_ASSERT_EQ (dds_dynamic_type_unref (&e), DDS_RETCODE_OK);
  CU_ASSERT_EQ (unref_graph_refc (type_info), 0);
  dds_free_typeinfo (type_info);
}

/* A cycle that a handle still refers to, directly or through other types,
   remains, and can still be registered */
CU_Test (ddsc_dynamic_type, unref_unregistered_cycle_held, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_typeinfo_t *type_info, *type_info_r;
  dds_dynamic_type_t e = unref_graph_existing (&type_info);
  const uint32_t refc0 = unref_graph_refc (type_info);

  /* The sequence in the cycle: releasing the struct keeps both, releasing
     the sequence then frees both */
  dds_dynamic_type_t q;
  dds_dynamic_type_t r = unref_graph_ring ("UnrefRing", &e, &q);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&r), DDS_RETCODE_OK);
  CU_ASSERT_EQ (unref_graph_refc (type_info), refc0 + 1);
  CU_ASSERT_EQ (((struct ddsi_type *) q.x[0])->state, DDSI_TYPE_CONSTRUCTING);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&q), DDS_RETCODE_OK);
  CU_ASSERT_EQ (unref_graph_refc (type_info), refc0);

  /* A struct outside the cycle that the cycle refers to: releasing the
     cycle keeps it intact */
  dds_dynamic_type_t x = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "UnrefKept" });
  CU_ASSERT_EQ_FATAL (x.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&x, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&e), "e")), DDS_RETCODE_OK);
  r = unref_graph_ring ("UnrefRing", &e, NULL);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&r, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&x), "x")), DDS_RETCODE_OK);
  CU_ASSERT_EQ (unref_graph_refc (type_info), refc0 + 2);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&r), DDS_RETCODE_OK);
  CU_ASSERT_EQ (unref_graph_refc (type_info), refc0 + 1);
  CU_ASSERT_EQ (((struct ddsi_type *) x.x[0])->refc, 1);
  CU_ASSERT_EQ (((struct ddsi_type *) x.x[0])->state, DDSI_TYPE_CONSTRUCTING);
  CU_ASSERT_EQ (((struct ddsi_type *) x.x[0])->xt._u.structure.members.length, 1);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&x), DDS_RETCODE_OK);
  CU_ASSERT_EQ (unref_graph_refc (type_info), refc0);

  /* The struct, through a type containing it: registering after releasing
     the handle to the cycle itself works */
  dds_dynamic_type_t w = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "UnrefWrapper" });
  CU_ASSERT_EQ_FATAL (w.ret, DDS_RETCODE_OK);
  r = unref_graph_ring ("UnrefRing", &e, NULL);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&w, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&r), "r")), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&r), DDS_RETCODE_OK);
  CU_ASSERT_EQ (unref_graph_refc (type_info), refc0 + 1);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&w, &type_info_r), DDS_RETCODE_OK);
  dds_topic_descriptor_t *desc;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, participant, type_info_r, 0, &desc), DDS_RETCODE_OK);
  dds_delete_topic_descriptor (desc);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&w), DDS_RETCODE_OK);
  CU_ASSERT_EQ (unref_graph_refc (type_info_r), 0);
  dds_free_typeinfo (type_info_r);

  CU_ASSERT_EQ (unref_graph_refc (type_info), refc0);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&e), DDS_RETCODE_OK);
  CU_ASSERT_EQ (unref_graph_refc (type_info), 0);
  dds_free_typeinfo (type_info);
}

/* Types found to reach no cycle when releasing a handle are not searched
   again, until adding a member may have made them reach one */
CU_Test (ddsc_dynamic_type, unref_unregistered_cycle_later, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_typeinfo_t *type_info;
  dds_dynamic_type_t e = unref_graph_existing (&type_info);
  const uint32_t refc0 = unref_graph_refc (type_info);

  /* struct P { M m; }; struct M { A a; }; struct A { uint32 v; }, releasing
     the handles to A and M while P refers to them */
  dds_dynamic_type_t a = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "UnrefA" });
  CU_ASSERT_EQ_FATAL (a.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&a, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT32, "v")), DDS_RETCODE_OK);
  dds_dynamic_type_t m = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "UnrefM" });
  CU_ASSERT_EQ_FATAL (m.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&m, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&a), "a")), DDS_RETCODE_OK);
  dds_dynamic_type_t a2 = dds_dynamic_type_ref (&a);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&a), DDS_RETCODE_OK);
  dds_dynamic_type_t p = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "UnrefP" });
  CU_ASSERT_EQ_FATAL (p.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&p, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&m), "m")), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&m), DDS_RETCODE_OK);

  /* A then gets a member leading to a cycle: M and P now reach one */
  dds_dynamic_type_t r = unref_graph_ring ("UnrefRing", &e, NULL);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&a2, DDS_DYNAMIC_MEMBER (r, "r")), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&a2), DDS_RETCODE_OK);
  CU_ASSERT_EQ (unref_graph_refc (type_info), refc0 + 1);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&p), DDS_RETCODE_OK);
  CU_ASSERT_EQ (unref_graph_refc (type_info), refc0);

  /* Or a cycle through it: struct A { sequence<P> s; } */
  a = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "UnrefA" });
  CU_ASSERT_EQ_FATAL (a.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&a, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&e), "e")), DDS_RETCODE_OK);
  p = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "UnrefP" });
  CU_ASSERT_EQ_FATAL (p.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&p, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&a), "a")), DDS_RETCODE_OK);
  a2 = dds_dynamic_type_ref (&a);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&a), DDS_RETCODE_OK);
  dds_dynamic_type_t s = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_SEQUENCE, .name = "UnrefSeqP", .element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&p)) });
  CU_ASSERT_EQ_FATAL (s.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&a2, DDS_DYNAMIC_MEMBER (s, "s")), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&p), DDS_RETCODE_OK);
  CU_ASSERT_EQ (unref_graph_refc (type_info), refc0 + 1);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&a2), DDS_RETCODE_OK);
  CU_ASSERT_EQ (unref_graph_refc (type_info), refc0);

  CU_ASSERT_EQ (dds_dynamic_type_unref (&e), DDS_RETCODE_OK);
  dds_free_typeinfo (type_info);
}

/* A search for types to free after releasing a recursive type costs time
   in the dependencies it looks at, not only in the types: releasing many
   small recursive types R { S s; sequence<R> q; } that refer to a wide
   recursive type S { sequence<S> q; int32 m0; ... } under construction
   looks at all members of S each time, and so is charged for them. The
   searches are then deferred until enough work has been done to pay for
   them, rather than taking time quadratic in the number of operations. */
CU_Test (ddsc_dynamic_type, unref_search_charges_dependencies, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  enum { WIDTH = 4000, K = 4000 };
  struct ddsi_domaingv *gv = get_domaingv (participant);
  dds_dynamic_type_t s = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "UnrefWideS" });
  CU_ASSERT_EQ_FATAL (s.ret, DDS_RETCODE_OK);
  dds_dynamic_type_t qs = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_SEQUENCE, .name = "UnrefWideQS", .element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&s)) });
  CU_ASSERT_EQ_FATAL (qs.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&s, DDS_DYNAMIC_MEMBER (qs, "q")), DDS_RETCODE_OK);
  for (uint32_t i = 0; i < WIDTH; i++)
  {
    char name[32];
    (void) snprintf (name, sizeof (name), "m%"PRIu32, i);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&s, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, name)), DDS_RETCODE_OK);
  }
  uint32_t deferred = 0;
  const dds_time_t t0 = dds_time ();
  for (uint32_t k = 0; k < K; k++)
  {
    dds_dynamic_type_t r = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "UnrefWideR" });
    CU_ASSERT_EQ_FATAL (r.ret, DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&r, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&s), "s")), DDS_RETCODE_OK);
    dds_dynamic_type_t q = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_SEQUENCE, .name = "UnrefWideQ", .element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&r)) });
    CU_ASSERT_EQ_FATAL (q.ret, DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&r, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&q), "q")), DDS_RETCODE_OK);
    CU_ASSERT_EQ (dds_dynamic_type_unref (&q), DDS_RETCODE_OK);
    CU_ASSERT_EQ (dds_dynamic_type_unref (&r), DDS_RETCODE_OK);
    ddsrt_mutex_lock (&gv->typelib_lock);
    if (gv->typelib_unref_n_pending > 0)
      deferred++;
    ddsrt_mutex_unlock (&gv->typelib_lock);
  }
  const dds_time_t t1 = dds_time ();
  tprintf ("%d releases with width %d: %.3f s, %"PRIu32" deferred\n", (int) K, (int) WIDTH, (double) (t1 - t0) / 1e9, deferred);
  /* A search costs about WIDTH steps, each pair of releases pays for 16 and
     each member added for 8 */
  CU_ASSERT_GT (deferred, K / 2);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&s), DDS_RETCODE_OK);
}

/* Building a deep type from the bottom up, releasing the handles to the
   parts once used, takes linear time, and so does releasing it. A search of
   all types reachable from each would take minutes. */
CU_Test (ddsc_dynamic_type, unref_deep_chain_parts, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t type = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "Deep" });
  CU_ASSERT_EQ_FATAL (type.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&type, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT32, "m")), DDS_RETCODE_OK);
  for (uint32_t i = 0; i < 20000; i++)
  {
    dds_dynamic_type_t outer = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "Deep" });
    CU_ASSERT_EQ_FATAL (outer.ret, DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&outer, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&type), "m")), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_unref (&type), DDS_RETCODE_OK);
    type = outer;
  }
  ddsrt_threadattr_t tattr;
  ddsrt_threadattr_init (&tattr);
  tattr.stackSize = 256 * 1024;
  ddsrt_thread_t tid;
  CU_ASSERT_EQ_FATAL (ddsrt_thread_create (&tid, "unref", &tattr, unref_dynamic_type_thread, &type), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsrt_thread_join (tid, NULL), DDS_RETCODE_OK);
}

/* A ring of K structs, struct R<i> { sequence<R<i+1>> n; UnrefExisting e; },
   releasing the handles to them one by one */
static void unref_large_ring (dds_dynamic_type_t *existing, uint32_t k)
{
  dds_dynamic_type_t *ring = ddsrt_malloc (k * sizeof (*ring));
  for (uint32_t i = 0; i < k; i++)
  {
    char name[32];
    (void) snprintf (name, sizeof (name), "UnrefLarge%"PRIu32, i);
    ring[i] = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = name });
    CU_ASSERT_EQ_FATAL (ring[i].ret, DDS_RETCODE_OK);
  }
  for (uint32_t i = 0; i < k; i++)
  {
    dds_dynamic_type_t q = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_SEQUENCE, .name = "UnrefLargeSeq", .element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&ring[(i + 1) % k])) });
    CU_ASSERT_EQ_FATAL (q.ret, DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&ring[i], DDS_DYNAMIC_MEMBER (q, "n")), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&ring[i], DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (existing), "e")), DDS_RETCODE_OK);
  }
  for (uint32_t i = 1; i <= k; i++)
    CU_ASSERT_EQ (dds_dynamic_type_unref (&ring[i % k]), DDS_RETCODE_OK);
  ddsrt_free (ring);
}

/* Releasing the handles to a large cycle one by one takes linear time, as
   searching it on each release would take minutes. The cycle is then freed
   on releasing the last one, or by a search on later releases, or when
   deleting the domain. */
CU_Test (ddsc_dynamic_type, unref_large_cycle, .init = dynamic_type_init, .fini = dynamic_type_fini, .timeout = 60)
{
  struct ddsi_domaingv *gv = get_domaingv (participant);
  dds_typeinfo_t *type_info;
  dds_dynamic_type_t e = unref_graph_existing (&type_info);
  const uint32_t refc0 = unref_graph_refc (type_info);
  const uint32_t k = 5000;

  unref_large_ring (&e, k);
  uint32_t refc = unref_graph_refc (type_info);
  CU_ASSERT (refc == refc0 || refc == refc0 + k);
  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT_EQ (refc == refc0, gv->typelib_unref_n_pending == 0);
  ddsrt_mutex_unlock (&gv->typelib_lock);

  /* releasing small recursive types eventually searches the large one, as
     the work for that is spread over them */
  uint32_t iter;
  for (iter = 0; iter < 10000 && unref_graph_refc (type_info) != refc0; iter++)
  {
    dds_dynamic_type_t r = unref_graph_ring ("UnrefRing", &e, NULL);
    CU_ASSERT_EQ (dds_dynamic_type_unref (&r), DDS_RETCODE_OK);
  }
  tprintf ("freed after %"PRIu32" more releases\n", iter);
  CU_ASSERT_EQ (unref_graph_refc (type_info), refc0);

  /* and deleting the domain frees what remains */
  unref_large_ring (&e, k);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&e), DDS_RETCODE_OK);
  dds_free_typeinfo (type_info);
}

struct unref_concurrent_arg {
  dds_dynamic_type_t type;
  ddsrt_atomic_uint32_t state; /* 0: starting, 1: running, 2: stop */
  ddsrt_atomic_uint32_t added;
  uint32_t iterations;
};

/* Builds and releases struct U { T t; } until told to stop: the release
   walks T, of which the members change meanwhile */
static uint32_t unref_concurrent_thread (void *varg)
{
  struct unref_concurrent_arg *arg = varg;
  ddsrt_atomic_st32 (&arg->state, 1);
  while (ddsrt_atomic_ld32 (&arg->state) == 1)
  {
    /* a few releases per member added, so that the other thread does not
       wait for the lock most of the time */
    if (arg->iterations > 4 * ddsrt_atomic_ld32 (&arg->added))
      continue;
    dds_dynamic_type_t u = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "UnrefConcurrentU" });
    if (u.ret != DDS_RETCODE_OK)
      return 1;
    if (dds_dynamic_type_add_member (&u, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&arg->type), "t")) != DDS_RETCODE_OK)
      return 1;
    if (dds_dynamic_type_unref (&u) != DDS_RETCODE_OK)
      return 1;
    arg->iterations++;
  }
  return 0;
}

/* Adding members to a recursive type T while another thread releases a
   type that refers to T: the members of T must not change while that
   release looks at them */
static void unref_concurrent_add_member (bool is_union)
{
  dds_dynamic_type_t t = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = is_union ? DDS_DYNAMIC_UNION : DDS_DYNAMIC_STRUCTURE, .name = "UnrefConcurrentT",
    .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32)
  });
  CU_ASSERT_EQ_FATAL (t.ret, DDS_RETCODE_OK);
  dds_dynamic_type_t q = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_SEQUENCE, .name = "UnrefConcurrentQ", .element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&t)) });
  CU_ASSERT_EQ_FATAL (q.ret, DDS_RETCODE_OK);
  int32_t label0 = 0;
  if (is_union)
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&t, DDS_DYNAMIC_UNION_MEMBER (q, "q", 1, &label0)), DDS_RETCODE_OK);
  else
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&t, DDS_DYNAMIC_MEMBER (q, "q")), DDS_RETCODE_OK);

  struct unref_concurrent_arg arg = { .type = dds_dynamic_type_ref (&t), .iterations = 0 };
  ddsrt_atomic_st32 (&arg.state, 0);
  ddsrt_atomic_st32 (&arg.added, 0);
  ddsrt_threadattr_t tattr;
  ddsrt_threadattr_init (&tattr);
  ddsrt_thread_t tid;
  CU_ASSERT_EQ_FATAL (ddsrt_thread_create (&tid, "unref", &tattr, unref_concurrent_thread, &arg), DDS_RETCODE_OK);
  while (ddsrt_atomic_ld32 (&arg.state) == 0)
    dds_sleepfor (DDS_MSECS (1));
  for (int32_t i = 1; i <= 2000; i++)
  {
    char name[32];
    (void) snprintf (name, sizeof (name), "m%"PRId32, i);
    /* inserting at the start also moves the members already there */
    const uint32_t index = (i % 2) ? DDS_DYNAMIC_MEMBER_INDEX_START : DDS_DYNAMIC_MEMBER_INDEX_END;
    dds_return_t ret;
    if (is_union)
      ret = dds_dynamic_type_add_member (&t, DDS_DYNAMIC_UNION_MEMBER_ (DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32), name, DDS_DYNAMIC_MEMBER_ID_INVALID, index, 1, &i, false));
    else
      ret = dds_dynamic_type_add_member (&t, DDS_DYNAMIC_MEMBER_ (DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32), name, DDS_DYNAMIC_MEMBER_ID_INVALID, index));
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
    ddsrt_atomic_inc32 (&arg.added);
  }
  ddsrt_atomic_st32 (&arg.state, 2);
  uint32_t result;
  CU_ASSERT_EQ (ddsrt_thread_join (tid, &result), DDS_RETCODE_OK);
  CU_ASSERT_EQ (result, 0);
  tprintf ("%s: %"PRIu32" releases while adding members\n", is_union ? "union" : "struct", arg.iterations);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&arg.type), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&t), DDS_RETCODE_OK);
}

CU_Test (ddsc_dynamic_type, unref_concurrent_add_member, .init = dynamic_type_init, .fini = dynamic_type_fini, .timeout = 60)
{
  unref_concurrent_add_member (false);
  unref_concurrent_add_member (true);
}

CU_Test (ddsc_dynamic_type, recursive_struct_disabled, .init = dynamic_type_no_recursive_init, .fini = dynamic_type_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (participant);
  CU_ASSERT_EQ_FATAL (gv->config.allow_recursive_types, 0);

  dds_dynamic_type_t dnode = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "NodeDisabled" });
  CU_ASSERT_EQ_FATAL (dnode.ret, DDS_RETCODE_OK);

  dds_dynamic_type_t dseq = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_SEQUENCE,
    .name = "NodeDisabledSeq",
    .element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&dnode))
  });
  CU_ASSERT_EQ_FATAL (dseq.ret, DDS_RETCODE_OK);

  dds_return_t ret = dds_dynamic_type_add_member (&dnode, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "value"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&dnode, DDS_DYNAMIC_MEMBER (dseq, "children"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_typeinfo_t *type_info = NULL;
  ret = dds_dynamic_type_register (&dnode, &type_info);
  CU_ASSERT_NEQ (ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ (type_info, NULL);

  dds_dynamic_type_unref (&dnode);
}

CU_Test (ddsc_dynamic_type, recursive_struct_disabled_nested_cycle, .init = dynamic_type_no_recursive_init, .fini = dynamic_type_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (participant);
  CU_ASSERT_EQ_FATAL (gv->config.allow_recursive_types, 0);

  dds_dynamic_type_t droot = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "RootDisabled" });
  CU_ASSERT_EQ_FATAL (droot.ret, DDS_RETCODE_OK);
  dds_dynamic_type_t da = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "ADisabled" });
  CU_ASSERT_EQ_FATAL (da.ret, DDS_RETCODE_OK);
  dds_dynamic_type_t da_ref = dds_dynamic_type_ref (&da);
  CU_ASSERT_EQ_FATAL (da_ref.ret, DDS_RETCODE_OK);
  dds_dynamic_type_t db = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "BDisabled" });
  CU_ASSERT_EQ_FATAL (db.ret, DDS_RETCODE_OK);

  dds_return_t ret = dds_dynamic_type_add_member (&db, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&da), "a"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_dynamic_type_t dseqb = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_SEQUENCE,
    .name = "BDisabledSeq",
    .element_type = DDS_DYNAMIC_TYPE_SPEC (db)
  });
  CU_ASSERT_EQ_FATAL (dseqb.ret, DDS_RETCODE_OK);

  ret = dds_dynamic_type_add_member (&da, DDS_DYNAMIC_MEMBER (dseqb, "bs"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&droot, DDS_DYNAMIC_MEMBER (da, "a"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_typeinfo_t *type_info = NULL;
  ret = dds_dynamic_type_register (&droot, &type_info);
  CU_ASSERT_NEQ (ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ (droot.ret, ret);
  CU_ASSERT_EQ (type_info, NULL);

  ret = dds_dynamic_type_register (&da_ref, &type_info);
  CU_ASSERT_NEQ (ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ (da_ref.ret, ret);
  CU_ASSERT_EQ (type_info, NULL);

  dds_dynamic_type_unref (&droot);
  dds_dynamic_type_unref (&da_ref);
}

static void recursive_import_expect (const ddsi_typeinfo_t *type_info, const ddsi_typemap_t *type_map, dds_domainid_t domainid, dds_return_t expected)
{
  char *config = test_config_from_env (DDS_CONFIG, domainid);
  dds_entity_t import_domain = dds_create_domain (domainid, config);
  ddsrt_free (config);
  CU_ASSERT_GEQ_FATAL (import_domain, 0);
  dds_entity_t import_participant = dds_create_participant (domainid, NULL, NULL);
  CU_ASSERT_GEQ_FATAL (import_participant, 0);

  struct ddsi_domaingv *import_gv = get_domaingv (import_participant);
  struct ddsi_type *imported_minimal = NULL, *imported_complete = NULL;
  dds_return_t ret = ddsi_type_add (import_gv, &imported_minimal, &imported_complete, type_info, type_map);
  CU_ASSERT_EQ_FATAL (ret, expected);
  ddsrt_mutex_lock (&import_gv->typelib_lock);
  if (ret == DDS_RETCODE_OK)
  {
    if (imported_minimal)
      ddsi_type_unref_locked (import_gv, imported_minimal);
    if (imported_complete)
      ddsi_type_unref_locked (import_gv, imported_complete);
  }
  else
  {
    CU_ASSERT_EQ (imported_minimal, NULL);
    CU_ASSERT_EQ (imported_complete, NULL);
    CU_ASSERT_EQ (ddsi_type_lookup_locked (import_gv, ddsi_typeinfo_minimal_typeid (type_info)), NULL);
    CU_ASSERT_EQ (ddsi_type_lookup_locked (import_gv, ddsi_typeinfo_complete_typeid (type_info)), NULL);
  }
  ddsrt_mutex_unlock (&import_gv->typelib_lock);

  ret = dds_delete (import_participant);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_delete (import_domain);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
}

static void mutate_recursive_scc_typeobject (ddsi_typemap_t *type_map)
{
  DDS_XTypes_TypeIdentifierTypeObjectPair *min_pair = &type_map->x.identifier_object_pair_minimal._buffer[0];
  CU_ASSERT_EQ_FATAL (min_pair->type_identifier._d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
  CU_ASSERT_EQ_FATAL (min_pair->type_object._d, DDS_XTypes_EK_MINIMAL);
  CU_ASSERT_EQ_FATAL (min_pair->type_object._u.minimal._d, DDS_XTypes_TK_STRUCTURE);
  CU_ASSERT_FATAL (min_pair->type_object._u.minimal._u.struct_type.member_seq._length > 0);
  min_pair->type_object._u.minimal._u.struct_type.member_seq._buffer[0].detail.name_hash[0] ^= 1;

  DDS_XTypes_TypeIdentifierTypeObjectPair *complete_pair = &type_map->x.identifier_object_pair_complete._buffer[0];
  CU_ASSERT_EQ_FATAL (complete_pair->type_identifier._d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
  CU_ASSERT_EQ_FATAL (complete_pair->type_object._d, DDS_XTypes_EK_COMPLETE);
  CU_ASSERT_EQ_FATAL (complete_pair->type_object._u.complete._d, DDS_XTypes_TK_STRUCTURE);
  complete_pair->type_object._u.complete._u.struct_type.header.detail.type_name[0] ^= 1;
}

static void mutate_recursive_complete_scc_typeobject (ddsi_typemap_t *type_map)
{
  DDS_XTypes_TypeIdentifierTypeObjectPair *complete_pair = &type_map->x.identifier_object_pair_complete._buffer[0];
  CU_ASSERT_EQ_FATAL (complete_pair->type_identifier._d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
  CU_ASSERT_EQ_FATAL (complete_pair->type_object._d, DDS_XTypes_EK_COMPLETE);
  CU_ASSERT_EQ_FATAL (complete_pair->type_object._u.complete._d, DDS_XTypes_TK_STRUCTURE);
  complete_pair->type_object._u.complete._u.struct_type.header.detail.type_name[0] ^= 1;
}

static void mutate_recursive_scc_pair_index_out_of_bounds (ddsi_typemap_t *type_map)
{
  DDS_XTypes_TypeIdentifier *min_id = &type_map->x.identifier_object_pair_minimal._buffer[0].type_identifier;
  DDS_XTypes_TypeIdentifier *complete_id = &type_map->x.identifier_object_pair_complete._buffer[0].type_identifier;
  CU_ASSERT_EQ_FATAL (min_id->_d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
  CU_ASSERT_EQ_FATAL (complete_id->_d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
  min_id->_u.sc_component_id.scc_index = min_id->_u.sc_component_id.scc_length + 1;
  complete_id->_u.sc_component_id.scc_index = complete_id->_u.sc_component_id.scc_length + 1;
}

static void mutate_recursive_scc_length (ddsi_typeinfo_t *type_info, ddsi_typemap_t *type_map, int32_t length)
{
  DDS_XTypes_TypeIdentifier *min_ti = &type_info->x.minimal.typeid_with_size.type_id;
  DDS_XTypes_TypeIdentifier *complete_ti = &type_info->x.complete.typeid_with_size.type_id;
  DDS_XTypes_TypeIdentifier *min_map = &type_map->x.identifier_object_pair_minimal._buffer[0].type_identifier;
  DDS_XTypes_TypeIdentifier *complete_map = &type_map->x.identifier_object_pair_complete._buffer[0].type_identifier;
  CU_ASSERT_EQ_FATAL (min_ti->_d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
  CU_ASSERT_EQ_FATAL (complete_ti->_d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
  CU_ASSERT_EQ_FATAL (min_map->_d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
  CU_ASSERT_EQ_FATAL (complete_map->_d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
  min_ti->_u.sc_component_id.scc_length = length;
  complete_ti->_u.sc_component_id.scc_length = length;
  min_map->_u.sc_component_id.scc_length = length;
  complete_map->_u.sc_component_id.scc_length = length;
}

static void duplicate_first_scc_pair (dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair *seq)
{
  CU_ASSERT_EQ_FATAL (seq->_length, 1);
  CU_ASSERT_EQ_FATAL (seq->_maximum, 1);
  CU_ASSERT_NEQ_FATAL (seq->_buffer, NULL);
  CU_ASSERT_EQ_FATAL (seq->_buffer[0].type_identifier._d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);

  DDS_XTypes_TypeIdentifierTypeObjectPair *buf = ddsrt_calloc (2, sizeof (*buf));
  CU_ASSERT_NEQ_FATAL (buf, NULL);
  buf[0] = seq->_buffer[0];
  buf[1].type_identifier = buf[0].type_identifier;
  buf[1].type_object._d = buf[0].type_object._d;
  ddsrt_free (seq->_buffer);
  seq->_buffer = buf;
  seq->_length = 2;
  seq->_maximum = 2;
  seq->_release = true;
}

static void mutate_recursive_scc_pair_duplicate_index (ddsi_typeinfo_t *type_info, ddsi_typemap_t *type_map)
{
  mutate_recursive_scc_length (type_info, type_map, 2);
  duplicate_first_scc_pair (&type_map->x.identifier_object_pair_minimal);
  duplicate_first_scc_pair (&type_map->x.identifier_object_pair_complete);
}

static void mutate_recursive_scc_wrong_equivalence_kind (ddsi_typemap_t *type_map)
{
  DDS_XTypes_TypeIdentifier *min_id = &type_map->x.identifier_object_pair_minimal._buffer[0].type_identifier;
  DDS_XTypes_TypeIdentifier *complete_id = &type_map->x.identifier_object_pair_complete._buffer[0].type_identifier;
  CU_ASSERT_EQ_FATAL (min_id->_d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
  CU_ASSERT_EQ_FATAL (complete_id->_d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
  CU_ASSERT_EQ_FATAL (min_id->_u.sc_component_id.sc_component_id._d, DDS_XTypes_EK_MINIMAL);
  CU_ASSERT_EQ_FATAL (complete_id->_u.sc_component_id.sc_component_id._d, DDS_XTypes_EK_COMPLETE);
  min_id->_u.sc_component_id.sc_component_id._d = DDS_XTypes_EK_COMPLETE;
  complete_id->_u.sc_component_id.sc_component_id._d = DDS_XTypes_EK_MINIMAL;
}

CU_Test (ddsc_dynamic_type, recursive_struct, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t dnode = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "Node" });
  CU_ASSERT_EQ_FATAL (dnode.ret, DDS_RETCODE_OK);

  dds_dynamic_type_t dseq = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_SEQUENCE,
    .name = "NodeSeq",
    .element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&dnode))
  });
  CU_ASSERT_EQ_FATAL (dseq.ret, DDS_RETCODE_OK);

  dds_return_t ret = dds_dynamic_type_add_member (&dnode, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "value"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&dnode, DDS_DYNAMIC_MEMBER (dseq, "children"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_typeinfo_t *type_info;
  ret = dds_dynamic_type_register (&dnode, &type_info);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  struct ddsi_typeinfo *dti = (struct ddsi_typeinfo *) type_info;
  const ddsi_typeid_t *type_id = ddsi_typeinfo_complete_typeid (dti);
  CU_ASSERT_EQ_FATAL (type_id->x._d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
  const ddsi_typeid_t *minimal_type_id = ddsi_typeinfo_minimal_typeid (dti);
  CU_ASSERT_EQ_FATAL (minimal_type_id->x._d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
  CU_ASSERT_NEQ_FATAL (dnode.x[1], NULL);

  struct ddsi_domaingv *gv = get_domaingv (participant);
  struct ddsi_type *type = ddsi_type_lookup (gv, type_id);
  CU_ASSERT_NEQ_FATAL (type, NULL);
  CU_ASSERT_EQ_FATAL (type->state, DDSI_TYPE_RESOLVED);

  unsigned char *typemap_ser;
  uint32_t typemap_ser_sz;
  ret = ddsi_type_get_typemap_ser (gv, type, &typemap_ser, &typemap_ser_sz);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  unsigned char *typeinfo_ser;
  uint32_t typeinfo_ser_sz;
  ret = ddsi_type_get_typeinfo_ser (gv, type, &typeinfo_ser, &typeinfo_ser_sz);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  ddsi_typemap_t *type_map = ddsi_typemap_deser (typemap_ser, typemap_ser_sz);
  CU_ASSERT_NEQ_FATAL (type_map, NULL);

  char *config = test_config_from_env (DDS_CONFIG, 1);
  dds_entity_t import_domain = dds_create_domain (1, config);
  ddsrt_free (config);
  CU_ASSERT_GEQ_FATAL (import_domain, 0);
  dds_entity_t import_participant = dds_create_participant (1, NULL, NULL);
  CU_ASSERT_GEQ_FATAL (import_participant, 0);

  struct ddsi_domaingv *import_gv = get_domaingv (import_participant);
  struct ddsi_type *unresolved_minimal = NULL;
  ddsrt_mutex_lock (&import_gv->typelib_lock);
  ret = ddsi_type_ref_id_locked (import_gv, &unresolved_minimal, minimal_type_id);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (unresolved_minimal->state, DDSI_TYPE_UNRESOLVED);
  ddsrt_mutex_unlock (&import_gv->typelib_lock);

  struct ddsi_type *imported_minimal = NULL, *imported_complete = NULL;
  ret = ddsi_type_add (import_gv, &imported_minimal, &imported_complete, dti, type_map);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  CU_ASSERT_FATAL (ddsi_type_resolved (import_gv, imported_minimal, DDSI_TYPE_IGNORE_DEPS));
  CU_ASSERT_FATAL (ddsi_type_resolved (import_gv, imported_complete, DDSI_TYPE_IGNORE_DEPS));
  CU_ASSERT_NEQ_FATAL (imported_minimal->scc, NULL);
  CU_ASSERT_EQ_FATAL (imported_minimal->scc->n_wire_types, 1);
  CU_ASSERT_FATAL (imported_minimal->scc->types[0] == imported_minimal);
  CU_ASSERT_EQ_FATAL (imported_minimal->scc->n_types, 2);
  CU_ASSERT_EQ_FATAL (imported_minimal->xt._u.structure.members.seq[1].type->xt._d, DDS_XTypes_TK_SEQUENCE);
  CU_ASSERT_FATAL (imported_minimal->scc->types[1] == imported_minimal->xt._u.structure.members.seq[1].type);
  CU_ASSERT_NEQ_FATAL (imported_complete->scc, NULL);
  CU_ASSERT_EQ_FATAL (imported_complete->scc->n_wire_types, 1);
  CU_ASSERT_FATAL (imported_complete->scc->types[0] == imported_complete);
  CU_ASSERT_EQ_FATAL (imported_complete->scc->n_types, 2);
  CU_ASSERT_EQ_FATAL (imported_complete->xt._u.structure.members.seq[1].type->xt._d, DDS_XTypes_TK_SEQUENCE);
  CU_ASSERT_FATAL (imported_complete->scc->types[1] == imported_complete->xt._u.structure.members.seq[1].type);

  ddsrt_mutex_lock (&import_gv->typelib_lock);
  ddsi_type_unref_locked (import_gv, unresolved_minimal);
  ddsi_type_unref_locked (import_gv, imported_minimal);
  ddsi_type_unref_locked (import_gv, imported_complete);
  ddsrt_mutex_unlock (&import_gv->typelib_lock);

  ret = dds_delete (import_participant);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_delete (import_domain);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  ddsi_typeinfo_t *bad_type_info;
  ddsi_typemap_t *bad_type_map = ddsi_typemap_deser (typemap_ser, typemap_ser_sz);
  CU_ASSERT_NEQ_FATAL (bad_type_map, NULL);
  mutate_recursive_scc_typeobject (bad_type_map);
  recursive_import_expect (dti, bad_type_map, 2, DDS_RETCODE_BAD_PARAMETER);
  ddsi_typemap_fini (bad_type_map);
  ddsrt_free (bad_type_map);

  bad_type_map = ddsi_typemap_deser (typemap_ser, typemap_ser_sz);
  CU_ASSERT_NEQ_FATAL (bad_type_map, NULL);
  mutate_recursive_complete_scc_typeobject (bad_type_map);
  recursive_import_expect (dti, bad_type_map, 3, DDS_RETCODE_BAD_PARAMETER);
  ddsi_typemap_fini (bad_type_map);
  ddsrt_free (bad_type_map);

  bad_type_map = ddsi_typemap_deser (typemap_ser, typemap_ser_sz);
  CU_ASSERT_NEQ_FATAL (bad_type_map, NULL);
  mutate_recursive_scc_pair_index_out_of_bounds (bad_type_map);
  recursive_import_expect (dti, bad_type_map, 4, DDS_RETCODE_BAD_PARAMETER);
  ddsi_typemap_fini (bad_type_map);
  ddsrt_free (bad_type_map);

  bad_type_info = ddsi_typeinfo_deser (typeinfo_ser, typeinfo_ser_sz);
  CU_ASSERT_NEQ_FATAL (bad_type_info, NULL);
  bad_type_map = ddsi_typemap_deser (typemap_ser, typemap_ser_sz);
  CU_ASSERT_NEQ_FATAL (bad_type_map, NULL);
  mutate_recursive_scc_pair_duplicate_index (bad_type_info, bad_type_map);
  recursive_import_expect (bad_type_info, bad_type_map, 5, DDS_RETCODE_BAD_PARAMETER);
  ddsi_typeinfo_fini (bad_type_info);
  ddsrt_free (bad_type_info);
  ddsi_typemap_fini (bad_type_map);
  ddsrt_free (bad_type_map);

  bad_type_map = ddsi_typemap_deser (typemap_ser, typemap_ser_sz);
  CU_ASSERT_NEQ_FATAL (bad_type_map, NULL);
  mutate_recursive_scc_wrong_equivalence_kind (bad_type_map);
  recursive_import_expect (dti, bad_type_map, 6, DDS_RETCODE_BAD_PARAMETER);
  ddsi_typemap_fini (bad_type_map);
  ddsrt_free (bad_type_map);

  bad_type_info = ddsi_typeinfo_deser (typeinfo_ser, typeinfo_ser_sz);
  CU_ASSERT_NEQ_FATAL (bad_type_info, NULL);
  bad_type_map = ddsi_typemap_deser (typemap_ser, typemap_ser_sz);
  CU_ASSERT_NEQ_FATAL (bad_type_map, NULL);
  mutate_recursive_scc_length (bad_type_info, bad_type_map, 2);
  recursive_import_expect (bad_type_info, bad_type_map, 7, DDS_RETCODE_BAD_PARAMETER);
  ddsi_typeinfo_fini (bad_type_info);
  ddsrt_free (bad_type_info);
  ddsi_typemap_fini (bad_type_map);
  ddsrt_free (bad_type_map);

  ddsi_typemap_fini (type_map);
  ddsrt_free (type_map);
  ddsrt_free (typeinfo_ser);
  ddsrt_free (typemap_ser);

  dds_free_typeinfo (type_info);
  dds_dynamic_type_unref (&dnode);
}

CU_Test (ddsc_dynamic_type, recursive_two_slot_duplicate_sequence_register_all_reverse, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t da = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "DupSeqAllRevA" });
  CU_ASSERT_EQ_FATAL (da.ret, DDS_RETCODE_OK);
  dds_return_t ret = dds_dynamic_type_set_extensibility (&da, DDS_DYNAMIC_TYPE_EXT_APPENDABLE);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_dynamic_type_t dseq_a1 = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_SEQUENCE,
    .name = "dds_sequence_nonBasic",
    .element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&da))
  });
  CU_ASSERT_EQ_FATAL (dseq_a1.ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&da, DDS_DYNAMIC_MEMBER (dseq_a1, "as"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_dynamic_type_t db = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "DupSeqAllRevB" });
  CU_ASSERT_EQ_FATAL (db.ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_set_extensibility (&db, DDS_DYNAMIC_TYPE_EXT_APPENDABLE);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  dds_dynamic_type_t dseq_a2 = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_SEQUENCE,
    .name = "dds_sequence_nonBasic",
    .element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&da))
  });
  CU_ASSERT_EQ_FATAL (dseq_a2.ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&db, DDS_DYNAMIC_MEMBER (dseq_a2, "as"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_dynamic_type_t dseq_b = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_SEQUENCE,
    .name = "dds_sequence_nonBasic",
    .element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&db))
  });
  CU_ASSERT_EQ_FATAL (dseq_b.ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&da, DDS_DYNAMIC_MEMBER (dseq_b, "bs"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  /* This registration order reproduces the xmltype/dyntypelib order that exposed the leak. */
  dds_typeinfo_t *type_info_b;
  ret = dds_dynamic_type_register (&db, &type_info_b);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  dds_typeinfo_t *type_info_a;
  ret = dds_dynamic_type_register (&da, &type_info_a);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_free_typeinfo (type_info_a);
  dds_free_typeinfo (type_info_b);
  dds_dynamic_type_unref (&da);
  dds_dynamic_type_unref (&db);
}

/* Wraps a reference to the element in a sequence or, for 'a', an array of
   two, applying the kinds in kinds from the inside out */
static dds_dynamic_type_t shared_seq_wrap (dds_dynamic_type_t *element, const char *kinds)
{
  dds_dynamic_type_t t = dds_dynamic_type_ref (element);
  CU_ASSERT_EQ_FATAL (t.ret, DDS_RETCODE_OK);
  for (const char *k = kinds; *k; k++)
  {
    static uint32_t bounds[] = { 2 };
    dds_dynamic_type_t w = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
      .kind = (*k == 'a') ? DDS_DYNAMIC_ARRAY : DDS_DYNAMIC_SEQUENCE,
      .name = (*k == 'a') ? "dds_array_nonBasic" : "dds_sequence_nonBasic",
      .element_type = DDS_DYNAMIC_TYPE_SPEC (t),
      .bounds = (*k == 'a') ? bounds : NULL,
      .num_bounds = (*k == 'a') ? 1 : 0
    });
    CU_ASSERT_EQ_FATAL (w.ret, DDS_RETCODE_OK);
    t = w;
  }
  return t;
}

/* struct Top { sequence<Node> e; } with struct Node { long a; sequence<Node>
   kids; }: both sequences have the same identifier. Finalizing Top reaches
   its own sequence first, and through Node the second one, which is then
   replaced by the first while that one is still being finalized. The
   sequence must be finalized once, as a member of the SCC of Node. The same
   holds for a sequence of sequences and an array of sequences, and when
   Top and Node use the same dynamic type for the collection, in which case
   the collection is reached a second time while it is being finalized. */
CU_Test (ddsc_dynamic_type, recursive_sequence_shared_with_container, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  static const struct {
    const char *kinds; /* collections from the inside out: s = sequence, a = array */
    bool shared; /* Top and Node use the same dynamic type for it */
  } shapes[] = {
    { "s", false }, { "ss", false }, { "sa", false },
    { "s", true }, { "ss", true }, { "sa", true }
  };
  const enum dds_dynamic_type_extensibility ext[] = { DDS_DYNAMIC_TYPE_EXT_FINAL, DDS_DYNAMIC_TYPE_EXT_MUTABLE };
  struct ddsi_domaingv *gv = get_domaingv (participant);
  for (size_t sh = 0; sh < sizeof (shapes) / sizeof (shapes[0]); sh++)
  for (size_t k = 0; k < sizeof (ext) / sizeof (ext[0]); k++)
  {
    char node_name[32], top_name[32];
    (void) snprintf (node_name, sizeof (node_name), "SharedSeqNode%d_%d", (int) sh, (int) k);
    (void) snprintf (top_name, sizeof (top_name), "SharedSeqTop%d_%d", (int) sh, (int) k);
    dds_dynamic_type_t dnode = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = node_name });
    CU_ASSERT_EQ_FATAL (dnode.ret, DDS_RETCODE_OK);
    dds_return_t ret = dds_dynamic_type_set_extensibility (&dnode, ext[k]);
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
    dds_dynamic_type_t dkids = shared_seq_wrap (&dnode, shapes[sh].kinds);
    ret = dds_dynamic_type_add_member (&dnode, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "a"));
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
    ret = dds_dynamic_type_add_member (&dnode, DDS_DYNAMIC_MEMBER (shapes[sh].shared ? dds_dynamic_type_ref (&dkids) : dkids, "kids"));
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

    dds_dynamic_type_t dtop = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = top_name });
    CU_ASSERT_EQ_FATAL (dtop.ret, DDS_RETCODE_OK);
    ret = dds_dynamic_type_set_extensibility (&dtop, DDS_DYNAMIC_TYPE_EXT_MUTABLE);
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
    dds_dynamic_type_t de = shapes[sh].shared ? dkids : shared_seq_wrap (&dnode, shapes[sh].kinds);
    ret = dds_dynamic_type_add_member (&dtop, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "id"));
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
    ret = dds_dynamic_type_add_member (&dtop, DDS_DYNAMIC_MEMBER (de, "e"));
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

    dds_typeinfo_t *type_info;
    ret = dds_dynamic_type_register (&dtop, &type_info);
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

    struct ddsi_typeinfo *dti = (struct ddsi_typeinfo *) type_info;
    struct ddsi_type *top = ddsi_type_lookup (gv, ddsi_typeinfo_complete_typeid (dti));
    CU_ASSERT_NEQ_FATAL (top, NULL);
    CU_ASSERT_EQ_FATAL (top->state, DDSI_TYPE_RESOLVED);
    /* Every collection between Top and Node is a member of the SCC of Node,
       and Node's kids is the same record as Top's e. */
    const struct ddsi_type *coll = top->xt._u.structure.members.seq[1].type, *node = coll;
    const size_t ncoll = strlen (shapes[sh].kinds);
    for (size_t n = 0; n < ncoll; n++)
    {
      const char kind = shapes[sh].kinds[ncoll - 1 - n];
      CU_ASSERT_EQ_FATAL (node->xt._d, (kind == 'a') ? DDS_XTypes_TK_ARRAY : DDS_XTypes_TK_SEQUENCE);
      CU_ASSERT_EQ_FATAL (node->state, DDSI_TYPE_RESOLVED);
      node = (kind == 'a') ? node->xt._u.array.c.element_type : node->xt._u.seq.c.element_type;
    }
    CU_ASSERT_EQ_FATAL (node->xt._d, DDS_XTypes_TK_STRUCTURE);
    CU_ASSERT_EQ_FATAL (node->state, DDSI_TYPE_RESOLVED);
    CU_ASSERT_NEQ_FATAL (node->scc, NULL);
    CU_ASSERT_FATAL (node->scc->active);
    CU_ASSERT_EQ_FATAL (node->scc->n_wire_types, 1);
    CU_ASSERT_EQ_FATAL (node->scc->n_types, 1 + ncoll);
    for (const struct ddsi_type *t = coll; t != node; t = (t->xt._d == DDS_XTypes_TK_ARRAY) ? t->xt._u.array.c.element_type : t->xt._u.seq.c.element_type)
      CU_ASSERT_FATAL (t->scc == node->scc);
    CU_ASSERT_FATAL (node->xt._u.structure.members.seq[1].type == coll);

    /* TypeObjects received from a peer have one record per identifier, so
       the same types imported through a TypeMap never had the problem. */
    unsigned char *typemap_ser;
    uint32_t typemap_ser_sz;
    ret = ddsi_type_get_typemap_ser (gv, top, &typemap_ser, &typemap_ser_sz);
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
    ddsi_typemap_t *type_map = ddsi_typemap_deser (typemap_ser, typemap_ser_sz);
    ddsrt_free (typemap_ser);
    CU_ASSERT_NEQ_FATAL (type_map, NULL);
    char *config = test_config_from_env (DDS_CONFIG, 1);
    dds_entity_t import_domain = dds_create_domain (1, config);
    ddsrt_free (config);
    CU_ASSERT_GEQ_FATAL (import_domain, 0);
    dds_entity_t import_participant = dds_create_participant (1, NULL, NULL);
    CU_ASSERT_GEQ_FATAL (import_participant, 0);
    struct ddsi_domaingv *import_gv = get_domaingv (import_participant);
    struct ddsi_type *imported_minimal = NULL, *imported_complete = NULL;
    ret = ddsi_type_add (import_gv, &imported_minimal, &imported_complete, dti, type_map);
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
    CU_ASSERT_FATAL (ddsi_type_resolved (import_gv, imported_minimal, DDSI_TYPE_INCLUDE_DEPS));
    CU_ASSERT_FATAL (ddsi_type_resolved (import_gv, imported_complete, DDSI_TYPE_INCLUDE_DEPS));
    ddsrt_mutex_lock (&import_gv->typelib_lock);
    ddsi_type_unref_locked (import_gv, imported_minimal);
    ddsi_type_unref_locked (import_gv, imported_complete);
    ddsrt_mutex_unlock (&import_gv->typelib_lock);
    ddsi_typemap_fini (type_map);
    ddsrt_free (type_map);
    ret = dds_delete (import_domain);
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

    ddsi_typeid_t node_id;
    ddsi_typeid_copy (&node_id, &node->xt.id);
    dds_free_typeinfo (type_info);
    dds_dynamic_type_unref (&dtop);
    dds_dynamic_type_unref (&dnode);

    /* Once every reference is gone, so is the component. */
    CU_ASSERT_EQ (ddsi_type_lookup (gv, &node_id), NULL);
    ddsi_typeid_fini (&node_id);
  }
}

static uint32_t count_scc_typeobject_pairs (const dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair *pairs)
{
  uint32_t count = 0;
  for (uint32_t n = 0; n < pairs->_length; n++)
  {
    if (pairs->_buffer[n].type_identifier._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
      count++;
  }
  return count;
}

static void assert_idlc_complete_scc_count (const dds_topic_descriptor_t *desc, uint32_t count)
{
  ddsi_typemap_t *typemap = ddsi_typemap_deser (desc->type_mapping.data, desc->type_mapping.sz);
  CU_ASSERT_NEQ_FATAL (typemap, NULL);
  CU_ASSERT_EQ (count_scc_typeobject_pairs (&typemap->x.identifier_object_pair_complete), count);
  ddsi_typemap_fini (typemap);
  ddsrt_free (typemap);
}

static void assert_dynamic_type_matches_idlc (dds_dynamic_type_t *dtype, const dds_topic_descriptor_t *desc)
{
  dds_typeinfo_t *type_info;
  dds_return_t ret = dds_dynamic_type_register (dtype, &type_info);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  struct ddsi_typeinfo *dti = (struct ddsi_typeinfo *) type_info;

  ddsi_typeinfo_t *ti = ddsi_typeinfo_deser (desc->type_information.data, desc->type_information.sz);
  CU_ASSERT_NEQ_FATAL (ti, NULL);
  CU_ASSERT_EQ_FATAL (ddsi_typeid_compare (ddsi_typeinfo_minimal_typeid (dti), ddsi_typeinfo_minimal_typeid (ti)), 0);
  CU_ASSERT_EQ_FATAL (ddsi_typeid_compare (ddsi_typeinfo_complete_typeid (dti), ddsi_typeinfo_complete_typeid (ti)), 0);
  if (!ddsi_typeinfo_equal (dti, ti, DDSI_TYPE_INCLUDE_DEPS))
    CU_FAIL ("typeinfo not equal");

  struct ddsi_domaingv *gv = get_domaingv (participant);
  const ddsi_typeid_t *tid = ddsi_typeinfo_complete_typeid (dti);
  struct ddsi_type *t = ddsi_type_lookup (gv, tid);
  CU_ASSERT_NEQ_FATAL (t, NULL);

  unsigned char *data;
  uint32_t sz;
  ret = ddsi_type_get_typemap_ser (gv, t, &data, &sz);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ddsi_typemap_t *dtypemap = ddsi_typemap_deser (data, sz);
  ddsi_typemap_t *typemap = ddsi_typemap_deser (desc->type_mapping.data, desc->type_mapping.sz);
  ddsrt_free (data);
  CU_ASSERT_NEQ_FATAL (dtypemap, NULL);
  CU_ASSERT_NEQ_FATAL (typemap, NULL);

  if (!ddsi_typemap_equal (dtypemap, typemap))
    CU_FAIL ("typemap not equal");
  ddsi_typemap_fini (dtypemap);
  ddsi_typemap_fini (typemap);
  ddsrt_free (dtypemap);
  ddsrt_free (typemap);

  ddsi_typeinfo_fini (ti);
  ddsrt_free (ti);
  dds_free_typeinfo (type_info);
}

CU_Test (ddsc_dynamic_type, type_info, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t dsub1 = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "dsub1" });
  dds_dynamic_type_add_member (&dsub1, DDS_DYNAMIC_MEMBER_PRIM(DDS_DYNAMIC_INT32, "m_int32"));

  dds_dynamic_type_t dsubsub1 = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "dsubsub1" });
  dds_dynamic_type_add_member (&dsubsub1, DDS_DYNAMIC_MEMBER_PRIM(DDS_DYNAMIC_BOOLEAN, "m_bool"));

  dds_dynamic_type_t dsubsub2 = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "dsubsub2" });
  dds_dynamic_type_add_member (&dsubsub2, DDS_DYNAMIC_MEMBER_PRIM(DDS_DYNAMIC_BOOLEAN, "m_bool"));

  dds_dynamic_type_t dsub2 = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "dsub2" });
  dds_dynamic_type_add_member (&dsub2, DDS_DYNAMIC_MEMBER(dds_dynamic_type_ref (&dsubsub1), "m_subsub1")); // increase ref because type is re-used below
  dds_dynamic_type_add_member (&dsub2, DDS_DYNAMIC_MEMBER(dds_dynamic_type_ref (&dsubsub2), "m_subsub2")); // increase ref because type is re-used below

  dds_dynamic_type_t dseq = dds_dynamic_type_create (participant,
      (dds_dynamic_type_descriptor_t) {
        .kind = DDS_DYNAMIC_SEQUENCE,
        .name = "dseq",
        .element_type = DDS_DYNAMIC_TYPE_SPEC(dds_dynamic_type_ref (&dsub2)),
        .num_bounds = 0
      });

  static const uint32_t bounds[] = { 10 };
  dds_dynamic_type_t darr = dds_dynamic_type_create (participant,
      (dds_dynamic_type_descriptor_t) {
        .kind = DDS_DYNAMIC_ARRAY,
        .name = "darr",
        .element_type = DDS_DYNAMIC_TYPE_SPEC(dds_dynamic_type_ref (&dsub2)),
        .num_bounds = 1,
        .bounds = bounds
      });

  dds_dynamic_type_t dalias = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
      .kind = DDS_DYNAMIC_ALIAS,
      .base_type = DDS_DYNAMIC_TYPE_SPEC(dsubsub1),
      .name = "dalias"
  });

  dds_dynamic_type_t dunion = dds_dynamic_type_create (participant,
      (dds_dynamic_type_descriptor_t) {
        .kind = DDS_DYNAMIC_UNION,
        .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM(DDS_DYNAMIC_INT32),
        .name = "dunion"
      });
  dds_dynamic_type_add_member (&dunion, DDS_DYNAMIC_UNION_MEMBER_ID_PRIM(DDS_DYNAMIC_FLOAT64, "um_f", 100 /* has specific member id */, 2, ((int32_t[]) { 9, 10 })));
  dds_dynamic_type_add_member (&dunion, DDS_DYNAMIC_UNION_MEMBER(dds_dynamic_type_ref (&dsub1) /* increase ref because type is re-used */, "um_sub1", 2, ((int32_t[]) { 15, 16 })));

  dds_dynamic_type_t denum = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ENUMERATION, .name = "denum" });
  dds_dynamic_type_add_enum_literal (&denum, "DE1", DDS_DYNAMIC_ENUM_LITERAL_VALUE_AUTO, false);
  dds_dynamic_type_add_enum_literal (&denum, "DE2", DDS_DYNAMIC_ENUM_LITERAL_VALUE_AUTO, false);

  dds_dynamic_type_t dstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "dstruct" });
  dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_PRIM(DDS_DYNAMIC_BOOLEAN, "m_bool"));
  dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER(dseq, "m_seq"));
  dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER(darr, "m_arr"));
  dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER(dsub1, "m_sub1"));
  dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER(dsub2, "m_sub2"));
  dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER(dsubsub2, "m_subsub2"));
  dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER(dalias, "m_alias"));
  dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER(dunion, "m_union"));
  dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER(denum, "m_enum"));

  assert_dynamic_type_matches_idlc (&dstruct, &dstruct_desc);
  dds_dynamic_type_unref (&dstruct);
}

CU_Test (ddsc_dynamic_type, type_info_multi_scc, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  assert_idlc_complete_scc_count (&dmulti_scc_desc, 2);

  dds_dynamic_type_t dcycle1 = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "dcycle1" });
  CU_ASSERT_EQ_FATAL (dcycle1.ret, DDS_RETCODE_OK);
  dds_dynamic_type_t dseq1 = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_SEQUENCE,
    .name = "dcycle1_seq",
    .element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&dcycle1))
  });
  CU_ASSERT_EQ_FATAL (dseq1.ret, DDS_RETCODE_OK);
  dds_return_t ret = dds_dynamic_type_add_member (&dcycle1, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "value"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&dcycle1, DDS_DYNAMIC_MEMBER (dseq1, "next"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_dynamic_type_t dcycle2 = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "dcycle2" });
  CU_ASSERT_EQ_FATAL (dcycle2.ret, DDS_RETCODE_OK);
  dds_dynamic_type_t dseq2 = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_SEQUENCE,
    .name = "dcycle2_seq",
    .element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&dcycle2))
  });
  CU_ASSERT_EQ_FATAL (dseq2.ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&dcycle2, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "value"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&dcycle2, DDS_DYNAMIC_MEMBER (dseq2, "next"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_dynamic_type_t dmulti_scc = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "dmulti_scc" });
  CU_ASSERT_EQ_FATAL (dmulti_scc.ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&dmulti_scc, DDS_DYNAMIC_MEMBER (dcycle1, "a"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&dmulti_scc, DDS_DYNAMIC_MEMBER (dcycle2, "b"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  assert_dynamic_type_matches_idlc (&dmulti_scc, &dmulti_scc_desc);
  dds_dynamic_type_unref (&dmulti_scc);
}

static dds_dynamic_type_t create_final_struct (const char *name)
{
  dds_dynamic_type_t dtype = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = name });
  CU_ASSERT_EQ_FATAL (dtype.ret, DDS_RETCODE_OK);
  dds_return_t ret = dds_dynamic_type_set_extensibility (&dtype, DDS_DYNAMIC_TYPE_EXT_FINAL);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  return dtype;
}

static dds_dynamic_type_t create_sequence_of (dds_dynamic_type_t *element)
{
  dds_dynamic_type_t dseq = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_SEQUENCE,
    .name = "dds_sequence_nonBasic",
    .element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (element))
  });
  CU_ASSERT_EQ_FATAL (dseq.ret, DDS_RETCODE_OK);
  return dseq;
}

static void assert_scc_vector (const ddsi_typeid_t *tid, const struct recursive_vector *v, const uint8_t *hash)
{
  CU_ASSERT_EQ_FATAL (tid->x._d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
  CU_ASSERT_EQ (tid->x._u.sc_component_id.scc_length, v->scc_length);
  CU_ASSERT_EQ (tid->x._u.sc_component_id.scc_index, v->scc_index);
  CU_ASSERT_EQ (memcmp (tid->x._u.sc_component_id.sc_component_id._u.hash, hash, 14), 0);
}

/* The only dependency is the SCCIdentifier of the type's own component, with
   the size of its TypeObjectSeq */
static void assert_scc_identifier_dep (const struct DDS_XTypes_TypeIdentifierWithDependencies *x, const struct recursive_vector *v, const uint8_t *hash, uint32_t seq_size)
{
  CU_ASSERT_EQ_FATAL (x->dependent_typeid_count, 1);
  CU_ASSERT_EQ_FATAL (x->dependent_typeids._length, 1);
  const ddsi_typeid_t *dep = (const ddsi_typeid_t *) &x->dependent_typeids._buffer[0].type_id;
  CU_ASSERT_EQ_FATAL (dep->x._d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
  CU_ASSERT_EQ (dep->x._u.sc_component_id.scc_length, v->scc_length);
  CU_ASSERT_EQ (dep->x._u.sc_component_id.scc_index, 0);
  CU_ASSERT_EQ (memcmp (dep->x._u.sc_component_id.sc_component_id._u.hash, hash, 14), 0);
  CU_ASSERT_EQ (x->dependent_typeids._buffer[0].typeobject_serialized_size, seq_size);
}

static void assert_dynamic_type_scc_vectors (dds_dynamic_type_t *dtype, const struct recursive_vector *v)
{
  dds_typeinfo_t *type_info;
  dds_return_t ret = dds_dynamic_type_register (dtype, &type_info);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  assert_scc_vector (ddsi_typeinfo_minimal_typeid (type_info), v, v->minimal);
  assert_scc_vector (ddsi_typeinfo_complete_typeid (type_info), v, v->complete);
  const struct ddsi_typeinfo *ti = (const struct ddsi_typeinfo *) type_info;
  assert_scc_identifier_dep (&ti->x.minimal, v, v->minimal, v->minimal_seq_size);
  assert_scc_identifier_dep (&ti->x.complete, v, v->complete, v->complete_seq_size);
  dds_free_typeinfo (type_info);
}

/* Recursive types made with the Dynamic Type API have the same identifiers
   as those from idlc, and those are the fixed values of XTypes 1.3
   7.3.4.9.2; the type information, which lists the SCCIdentifier of the
   component, and the type map are the same, too */
CU_Test (ddsc_dynamic_type, recursive_scc_ids_match_idlc, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t dtree = create_final_struct ("M::TreeNode");
  dds_return_t ret = dds_dynamic_type_add_member (&dtree, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "data"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&dtree, DDS_DYNAMIC_MEMBER (create_sequence_of (&dtree), "children"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  assert_dynamic_type_scc_vectors (&dtree, &recursive_vector_treenode);
  assert_dynamic_type_matches_idlc (&dtree, &M_TreeNode_desc);
  dds_dynamic_type_unref (&dtree);

  dds_dynamic_type_t da = create_final_struct ("M::A");
  dds_dynamic_type_t db = create_final_struct ("M::B");
  ret = dds_dynamic_type_add_member (&da, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "id"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_member_set_key (&da, 0, true);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&da, DDS_DYNAMIC_MEMBER (create_sequence_of (&db), "bs"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&db, DDS_DYNAMIC_MEMBER (create_sequence_of (&da), "as"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&db, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "x"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  assert_dynamic_type_scc_vectors (&da, &recursive_vector_a);
  assert_dynamic_type_matches_idlc (&da, &M_A_desc);
  dds_dynamic_type_unref (&da);
  dds_dynamic_type_unref (&db);
}

/* The Dynamic Type API lists the labels of a union case in increasing order
   of the int32 in the type object, whatever the order in which they are
   given, and idlc does the same */
CU_Test (ddsc_dynamic_type, union_labels_sorted_as_idlc, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  static const struct {
    const char *name;
    dds_dynamic_type_kind_t disc;
    int32_t labels[2];
    const dds_topic_descriptor_t *desc;
  } tests[] = {
    { "UnionLabelOrder", DDS_DYNAMIC_INT32, { 3, 1 }, &UnionLabelOrder_desc },
    { "UnionLabelOrderU32", DDS_DYNAMIC_UINT32, { 1, INT32_MIN }, &UnionLabelOrderU32_desc }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    dds_dynamic_type_t dunion = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
      .kind = DDS_DYNAMIC_UNION,
      .name = tests[i].name,
      .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (tests[i].disc)
    });
    CU_ASSERT_EQ_FATAL (dunion.ret, DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&dunion, DDS_DYNAMIC_TYPE_EXT_FINAL), DDS_RETCODE_OK);
    int32_t labels[2] = { tests[i].labels[0], tests[i].labels[1] };
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dunion, DDS_DYNAMIC_UNION_MEMBER_PRIM (DDS_DYNAMIC_INT32, "a", 2, labels)), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dunion, DDS_DYNAMIC_UNION_MEMBER_PRIM (DDS_DYNAMIC_INT16, "b", 1, ((int32_t[]) { 2 }))), DDS_RETCODE_OK);
    assert_dynamic_type_matches_idlc (&dunion, tests[i].desc);

    const struct ddsi_type *type = get_ddsi_type (&dunion);
    CU_ASSERT_EQ_FATAL (type->xt._u.union_type.members.seq[0].label_seq._length, 2);
    const int32_t lo = tests[i].labels[0] < tests[i].labels[1] ? tests[i].labels[0] : tests[i].labels[1];
    const int32_t hi = tests[i].labels[0] < tests[i].labels[1] ? tests[i].labels[1] : tests[i].labels[0];
    CU_ASSERT_EQ (type->xt._u.union_type.members.seq[0].label_seq._buffer[0], lo);
    CU_ASSERT_EQ (type->xt._u.union_type.members.seq[0].label_seq._buffer[1], hi);
    dds_dynamic_type_unref (&dunion);
  }
}

/* A hashid that is NULL or the empty string gives the hash of the member
   name (XTypes 1.3 7.3.1.2.1.1), and setting the id that a member already
   has, as happens with automatic hashed ids, is no collision */
CU_Test (ddsc_dynamic_type, hashid_empty_and_self, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  const uint32_t color_id = ddsi_dynamic_type_member_hashid ("color");
  CU_ASSERT_EQ_FATAL (color_id, 0x0fa5dd70);
  const char *hashids[] = { "", NULL, "color" };
  for (size_t i = 0; i < sizeof (hashids) / sizeof (hashids[0]); i++)
  {
    dds_dynamic_type_t dstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "HashidEmpty" });
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&dstruct, DDS_DYNAMIC_TYPE_EXT_MUTABLE), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_autoid (&dstruct, DDS_DYNAMIC_TYPE_AUTOID_HASH), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "color")), DDS_RETCODE_OK);
    CU_ASSERT_EQ (dds_dynamic_member_set_hashid (&dstruct, DDS_DYNAMIC_MEMBER_ID_AUTO, hashids[i]), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_ID_PRIM (DDS_DYNAMIC_INT32, "guard", 1)), DDS_RETCODE_OK);
    const struct ddsi_type *type = get_ddsi_type (&dstruct);
    CU_ASSERT_EQ_FATAL (type->xt._u.structure.members.length, 2);
    CU_ASSERT_EQ (type->xt._u.structure.members.seq[0].id, color_id);
    CU_ASSERT_EQ (type->xt._u.structure.members.seq[1].id, 1);

    /* the minimal type is that of idlc, and so is the complete one, which
       has the hashid annotation, unless it names the member, which idlc
       does not do for this type */
    dds_typeinfo_t *type_info;
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&dstruct, &type_info), DDS_RETCODE_OK);
    ddsi_typeinfo_t *ti = ddsi_typeinfo_deser (HashidEmpty_desc.type_information.data, HashidEmpty_desc.type_information.sz);
    CU_ASSERT_NEQ_FATAL (ti, NULL);
    CU_ASSERT_EQ (ddsi_typeid_compare (ddsi_typeinfo_minimal_typeid ((struct ddsi_typeinfo *) type_info), ddsi_typeinfo_minimal_typeid (ti)), 0);
    CU_ASSERT_EQ (ddsi_typeid_compare (ddsi_typeinfo_complete_typeid ((struct ddsi_typeinfo *) type_info), ddsi_typeinfo_complete_typeid (ti)) == 0, hashids[i] == NULL || *hashids[i] == '\0');
    ddsi_typeinfo_fini (ti);
    ddsrt_free (ti);
    dds_free_typeinfo (type_info);
    dds_dynamic_type_unref (&dstruct);
  }

  /* the id of another member is still a collision */
  dds_dynamic_type_t dstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "HashidCollision" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_autoid (&dstruct, DDS_DYNAMIC_TYPE_AUTOID_HASH), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "color")), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "x")), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_dynamic_member_set_hashid (&dstruct, DDS_DYNAMIC_MEMBER_ID_AUTO, "color"), DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&dstruct);

  /* the same for a union case */
  for (size_t i = 0; i < sizeof (hashids) / sizeof (hashids[0]); i++)
  {
    dds_dynamic_type_t dunion = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
      .kind = DDS_DYNAMIC_UNION,
      .name = "u",
      .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32)
    });
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_autoid (&dunion, DDS_DYNAMIC_TYPE_AUTOID_HASH), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dunion, DDS_DYNAMIC_UNION_MEMBER_PRIM (DDS_DYNAMIC_INT32, "color", 1, ((int32_t[]) { 1 }))), DDS_RETCODE_OK);
    CU_ASSERT_EQ (dds_dynamic_member_set_hashid (&dunion, DDS_DYNAMIC_MEMBER_ID_AUTO, hashids[i]), DDS_RETCODE_OK);
    const struct ddsi_type *type = get_ddsi_type (&dunion);
    CU_ASSERT_EQ_FATAL (type->xt._u.union_type.members.length, 1);
    CU_ASSERT_EQ (type->xt._u.union_type.members.seq[0].id, color_id);
    dds_dynamic_type_unref (&dunion);
  }
}

/* A final struct or union with member x, or a union case x with label 1:
   nested if NESTED, with hashed automatic member ids if AUTOID_HASH, else
   with the hashed id of x given explicitly if EXPLICIT_HASH */
static dds_dynamic_type_t nested_autoid_type_create (bool is_union, bool nested, bool autoid_hash, bool explicit_hash)
{
  dds_dynamic_type_t dtype = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = is_union ? DDS_DYNAMIC_UNION : DDS_DYNAMIC_STRUCTURE,
    .name = is_union ? "NestedAutoidU" : "NestedAutoidS",
    .discriminator_type = is_union ? DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32) : (dds_dynamic_type_spec_t) { 0 }
  });
  CU_ASSERT_EQ_FATAL (dtype.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&dtype, DDS_DYNAMIC_TYPE_EXT_FINAL), DDS_RETCODE_OK);
  if (nested)
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_nested (&dtype, true), DDS_RETCODE_OK);
  if (autoid_hash)
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_autoid (&dtype, DDS_DYNAMIC_TYPE_AUTOID_HASH), DDS_RETCODE_OK);
  const uint32_t id = explicit_hash ? ddsi_dynamic_type_member_hashid ("x") : DDS_DYNAMIC_MEMBER_ID_AUTO;
  if (is_union)
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dtype, DDS_DYNAMIC_UNION_MEMBER_ID_PRIM (DDS_DYNAMIC_INT32, "x", id, 1, ((int32_t[]) { 1 }))), DDS_RETCODE_OK);
  else
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dtype, DDS_DYNAMIC_MEMBER_ID_PRIM (DDS_DYNAMIC_INT32, "x", id)), DDS_RETCODE_OK);
  return dtype;
}

/* Nestedness and hashed automatic member ids are in the complete type
   object of a struct or union, but not in the minimal one, as with idlc:
   the minimal identifiers are those of the type without them */
CU_Test (ddsc_dynamic_type, nested_autoid_minimal_identity, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  for (int is_union = 0; is_union <= 1; is_union++)
  {
    for (int variant = 0; variant < 2; variant++)
    {
      /* nested against plain; hashed automatic ids against the same ids
         given explicitly */
      const bool autoid = (variant == 1);
      dds_dynamic_type_t a = nested_autoid_type_create (is_union, !autoid, autoid, false);
      dds_dynamic_type_t b = nested_autoid_type_create (is_union, false, false, autoid);
      dds_typeinfo_t *ti_a, *ti_b;
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&a, &ti_a), DDS_RETCODE_OK);
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&b, &ti_b), DDS_RETCODE_OK);
      CU_ASSERT_EQ (ddsi_typeid_compare (ddsi_typeinfo_minimal_typeid (ti_a), ddsi_typeinfo_minimal_typeid (ti_b)), 0);
      CU_ASSERT_NEQ (ddsi_typeid_compare (ddsi_typeinfo_complete_typeid (ti_a), ddsi_typeinfo_complete_typeid (ti_b)), 0);
      /* the type keeps the flag, the minimal type object does not */
      const struct ddsi_type *type = get_ddsi_type (&a);
      const uint16_t flags = is_union ? type->xt._u.union_type.flags : type->xt._u.structure.flags;
      CU_ASSERT_EQ (flags, DDS_XTypes_IS_FINAL | (autoid ? DDS_XTypes_IS_AUTOID_HASH : DDS_XTypes_IS_NESTED));
      struct ddsi_domaingv *gv = get_domaingv (participant);
      const struct ddsi_type *minimal = ddsi_type_lookup (gv, ddsi_typeinfo_minimal_typeid (ti_a));
      CU_ASSERT_NEQ_FATAL (minimal, NULL);
      struct DDS_XTypes_TypeObject to;
      ddsi_xt_get_typeobject_impl (&minimal->xt, &to);
      CU_ASSERT_EQ_FATAL (to._d, DDS_XTypes_EK_MINIMAL);
      if (is_union)
        CU_ASSERT_EQ (to._u.minimal._u.union_type.union_flags, DDS_XTypes_IS_FINAL);
      else
        CU_ASSERT_EQ (to._u.minimal._u.struct_type.struct_flags, DDS_XTypes_IS_FINAL);
      ddsi_typeobj_fini_impl (&to);
      dds_free_typeinfo (ti_a);
      dds_free_typeinfo (ti_b);
      dds_dynamic_type_unref (&a);
      dds_dynamic_type_unref (&b);
    }
  }

  /* a struct with a nested member gets the type information and the type
     objects of idlc */
  dds_dynamic_type_t dinner = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "NestedFlagsInner" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&dinner, DDS_DYNAMIC_TYPE_EXT_FINAL), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_nested (&dinner, true), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dinner, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "x")), DDS_RETCODE_OK);
  dds_dynamic_type_t douter = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "NestedFlagsOuter" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&douter, DDS_DYNAMIC_TYPE_EXT_FINAL), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&douter, DDS_DYNAMIC_MEMBER (dinner, "n")), DDS_RETCODE_OK);
  assert_dynamic_type_matches_idlc (&douter, &NestedFlagsOuter_desc);
  dds_dynamic_type_unref (&douter);
}

static dds_dynamic_type_t enum_holder_create (const char *holder_name, dds_dynamic_type_t denum)
{
  dds_dynamic_type_t dstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = holder_name });
  CU_ASSERT_EQ_FATAL (dstruct.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&dstruct, DDS_DYNAMIC_TYPE_EXT_FINAL), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER (denum, "e")), DDS_RETCODE_OK);
  return dstruct;
}

static const struct xt_type *registered_member_type (dds_dynamic_type_t *dstruct)
{
  const struct ddsi_type *type = get_ddsi_type (dstruct);
  CU_ASSERT_EQ_FATAL (type->xt._d, DDS_XTypes_TK_STRUCTURE);
  CU_ASSERT_EQ_FATAL (type->xt._u.structure.members.length, 1);
  return &type->xt._u.structure.members.seq[0].type->xt;
}

CU_Test (ddsc_dynamic_type, enum_sorted_at_completion, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  /* Without an explicit default, the first literal added is the default, as
     the first one declared is in IDL, also after ordering by value */
  dds_dynamic_type_t denum = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ENUMERATION, .name = "EnumRev" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_enum_literal (&denum, "REV_B", DDS_DYNAMIC_ENUM_LITERAL_VALUE (1), false), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_enum_literal (&denum, "REV_A", DDS_DYNAMIC_ENUM_LITERAL_VALUE (0), false), DDS_RETCODE_OK);
  dds_dynamic_type_t dstruct = enum_holder_create ("EnumRevHolder", denum);
  assert_dynamic_type_matches_idlc (&dstruct, &EnumRevHolder_desc);

  const struct xt_type *e = registered_member_type (&dstruct);
  CU_ASSERT_EQ_FATAL (e->_d, DDS_XTypes_TK_ENUM);
  CU_ASSERT_EQ_FATAL (e->_u.enum_type.literals.length, 2);
  CU_ASSERT_EQ (e->_u.enum_type.literals.seq[0].value, 0);
  CU_ASSERT_STREQ (e->_u.enum_type.literals.seq[0].detail.name, "REV_A");
  CU_ASSERT_EQ (e->_u.enum_type.literals.seq[0].flags & DDS_XTypes_IS_DEFAULT, 0);
  CU_ASSERT_EQ (e->_u.enum_type.literals.seq[1].value, 1);
  CU_ASSERT_STREQ (e->_u.enum_type.literals.seq[1].detail.name, "REV_B");
  CU_ASSERT_NEQ (e->_u.enum_type.literals.seq[1].flags & DDS_XTypes_IS_DEFAULT, 0);
  dds_dynamic_type_unref (&dstruct);
}

CU_Test (ddsc_dynamic_type, enum_sorted_explicit_default, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t denum = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ENUMERATION, .name = "EnumFwd" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_enum_literal (&denum, "FWD_B", DDS_DYNAMIC_ENUM_LITERAL_VALUE (1), false), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_enum_literal (&denum, "FWD_A", DDS_DYNAMIC_ENUM_LITERAL_VALUE (0), true), DDS_RETCODE_OK);
  dds_dynamic_type_t dstruct = enum_holder_create ("EnumFwdHolder", denum);
  assert_dynamic_type_matches_idlc (&dstruct, &EnumFwdHolder_desc);
  dds_dynamic_type_unref (&dstruct);
}

CU_Test (ddsc_dynamic_type, enum_sorted_negative, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t denum = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ENUMERATION, .name = "EnumNeg" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_enum_literal (&denum, "NEG_X", DDS_DYNAMIC_ENUM_LITERAL_VALUE (0), false), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_enum_literal (&denum, "NEG_Y", DDS_DYNAMIC_ENUM_LITERAL_VALUE (-1), false), DDS_RETCODE_OK);
  dds_dynamic_type_t dstruct = enum_holder_create ("EnumNegHolder", denum);
  assert_dynamic_type_matches_idlc (&dstruct, &EnumNegHolder_desc);

  const struct xt_type *e = registered_member_type (&dstruct);
  CU_ASSERT_EQ_FATAL (e->_u.enum_type.literals.length, 2);
  CU_ASSERT_EQ (e->_u.enum_type.literals.seq[0].value, -1);
  CU_ASSERT_EQ (e->_u.enum_type.literals.seq[1].value, 0);
  CU_ASSERT_NEQ (e->_u.enum_type.literals.seq[1].flags & DDS_XTypes_IS_DEFAULT, 0);
  dds_dynamic_type_unref (&dstruct);
}

CU_Test (ddsc_dynamic_type, bitmask_sorted_at_completion, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t dbitmask = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_BITMASK, .name = "BmRev" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_bit_bound (&dbitmask, 8), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_bitmask_field (&dbitmask, "P3", 3), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_bitmask_field (&dbitmask, "P0", 0), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_bitmask_field (&dbitmask, "P1", 1), DDS_RETCODE_OK);
  dds_dynamic_type_t dstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "BmRevHolder" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&dstruct, DDS_DYNAMIC_TYPE_EXT_FINAL), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER (dbitmask, "b")), DDS_RETCODE_OK);
  assert_dynamic_type_matches_idlc (&dstruct, &BmRevHolder_desc);

  const struct xt_type *b = registered_member_type (&dstruct);
  CU_ASSERT_EQ_FATAL (b->_d, DDS_XTypes_TK_BITMASK);
  CU_ASSERT_EQ_FATAL (b->_u.bitmask.bitflags.length, 3);
  CU_ASSERT_EQ (b->_u.bitmask.bitflags.seq[0].position, 0);
  CU_ASSERT_EQ (b->_u.bitmask.bitflags.seq[1].position, 1);
  CU_ASSERT_EQ (b->_u.bitmask.bitflags.seq[2].position, 3);
  dds_dynamic_type_unref (&dstruct);
}

CU_Test (ddsc_dynamic_type, bitmask64_sorted_at_completion, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  /* Flags at both ends of a 64-bit bitmask and on either side of bit 32 */
  dds_dynamic_type_t dbitmask = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_BITMASK, .name = "Bm64Rev" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_bit_bound (&dbitmask, 64), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_bitmask_field (&dbitmask, "B64_P63", 63), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_bitmask_field (&dbitmask, "B64_P0", 0), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_bitmask_field (&dbitmask, "B64_P32", 32), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_bitmask_field (&dbitmask, "B64_P31", 31), DDS_RETCODE_OK);
  dds_dynamic_type_t dstruct = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "Bm64RevHolder" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&dstruct, DDS_DYNAMIC_TYPE_EXT_FINAL), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dstruct, DDS_DYNAMIC_MEMBER (dbitmask, "b")), DDS_RETCODE_OK);
  assert_dynamic_type_matches_idlc (&dstruct, &Bm64RevHolder_desc);

  const struct xt_type *b = registered_member_type (&dstruct);
  CU_ASSERT_EQ_FATAL (b->_d, DDS_XTypes_TK_BITMASK);
  CU_ASSERT_EQ_FATAL (b->_u.bitmask.bitflags.length, 4);
  CU_ASSERT_EQ (b->_u.bitmask.bitflags.seq[0].position, 0);
  CU_ASSERT_STREQ (b->_u.bitmask.bitflags.seq[0].detail.name, "B64_P0");
  CU_ASSERT_EQ (b->_u.bitmask.bitflags.seq[1].position, 31);
  CU_ASSERT_EQ (b->_u.bitmask.bitflags.seq[2].position, 32);
  CU_ASSERT_EQ (b->_u.bitmask.bitflags.seq[3].position, 63);
  CU_ASSERT_STREQ (b->_u.bitmask.bitflags.seq[3].detail.name, "B64_P63");
  dds_dynamic_type_unref (&dstruct);
}

CU_Test (ddsc_dynamic_type, struct_member_key, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  static const dds_dynamic_type_descriptor_t tests[] = {
    { .kind = DDS_DYNAMIC_INT32, .name = "m" },
    { .kind = DDS_DYNAMIC_SEQUENCE, .name = "m", .element_type = TYPE_SPEC_PRIM_NC(DDS_DYNAMIC_INT32), .num_bounds = 0 }
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    dds_dynamic_type_t dtype = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "dstruct" });
    CU_ASSERT_EQ_FATAL (dtype.ret, DDS_RETCODE_OK);
    dds_dynamic_type_t dm = dds_dynamic_type_create (participant, tests[i]);
    dds_dynamic_type_add_member (&dtype, DDS_DYNAMIC_MEMBER(dm, "m"));
    dds_return_t ret = dds_dynamic_member_set_key (&dtype, 0, true);
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

    dds_typeinfo_t *type_info = NULL;
    ret = dds_dynamic_type_register (&dtype, &type_info);
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
    CU_ASSERT_NEQ_FATAL (type_info, NULL);

    dds_topic_descriptor_t *descriptor = NULL;
    ret = dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, participant, type_info, 0, &descriptor);
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
    CU_ASSERT_NEQ_FATAL (descriptor, NULL);

    char topic_name[100];
    create_unique_topic_name ("ddsc_dynamic_type", topic_name, sizeof (topic_name));
    dds_entity_t topic = dds_create_topic (participant, descriptor, topic_name, NULL, NULL);
    CU_ASSERT_GEQ_FATAL (topic, 0);

    dds_delete_topic_descriptor (descriptor);
    dds_free_typeinfo (type_info);
    dds_dynamic_type_unref (&dtype);
  }
}

/* The number of allocations still to succeed before one fails, or -1 */
static ddsrt_thread_local int create_allocs_left = -1;

static bool create_alloc_fails (void)
{
  if (create_allocs_left < 0)
    return false;
  return create_allocs_left-- == 0;
}

static void *create_failure_malloc (size_t size)
{
  return create_alloc_fails () ? NULL : malloc (size);
}

static void *create_failure_calloc (size_t count, size_t size)
{
  return create_alloc_fails () ? NULL : calloc (count, size);
}

static void *create_failure_realloc (void *ptr, size_t size)
{
  return create_alloc_fails () ? NULL : realloc (ptr, size);
}

static void create_failure_init (void)
{
  ddsrt_set_allocator ((ddsrt_allocation_ops_t) { .malloc = create_failure_malloc, .calloc = create_failure_calloc, .realloc = create_failure_realloc });
  dynamic_type_init ();
}

static void create_failure_fini (void)
{
  create_allocs_left = -1;
  dynamic_type_fini ();
  ddsrt_set_allocator ((ddsrt_allocation_ops_t) { 0 });
}

enum create_dep { CREATE_DEP_REGISTERED, CREATE_DEP_CONSTRUCTING, CREATE_DEP_PRIMITIVE };

/* A descriptor of KIND that takes DEP as its base, element or
   discriminator type */
static dds_dynamic_type_descriptor_t create_failure_descriptor (dds_dynamic_type_kind_t kind, dds_dynamic_type_spec_t dep)
{
  static const uint32_t bounds[] = { 2, 3 };
  dds_dynamic_type_descriptor_t desc = { .kind = kind, .name = "CreateFailure" };
  switch (kind)
  {
    case DDS_DYNAMIC_STRUCTURE: desc.base_type = dep; break;
    case DDS_DYNAMIC_ALIAS: desc.base_type = dep; break;
    case DDS_DYNAMIC_UNION: desc.discriminator_type = dep; break;
    case DDS_DYNAMIC_SEQUENCE: desc.element_type = dep; break;
    case DDS_DYNAMIC_ARRAY: desc.element_type = dep; desc.num_bounds = 2; desc.bounds = bounds; break;
    default: CU_FAIL_FATAL ("unexpected kind");
  }
  return desc;
}

CU_TheoryDataPoints (ddsc_dynamic_type, create_failure_releases_dep) = {
  CU_DataPoints (dds_dynamic_type_kind_t, DDS_DYNAMIC_STRUCTURE, DDS_DYNAMIC_STRUCTURE, DDS_DYNAMIC_ALIAS, DDS_DYNAMIC_ALIAS, DDS_DYNAMIC_ALIAS, DDS_DYNAMIC_UNION, DDS_DYNAMIC_UNION,
                 DDS_DYNAMIC_SEQUENCE, DDS_DYNAMIC_SEQUENCE, DDS_DYNAMIC_SEQUENCE, DDS_DYNAMIC_ARRAY, DDS_DYNAMIC_ARRAY, DDS_DYNAMIC_ARRAY),
  CU_DataPoints (enum create_dep, CREATE_DEP_REGISTERED, CREATE_DEP_CONSTRUCTING, CREATE_DEP_REGISTERED, CREATE_DEP_CONSTRUCTING, CREATE_DEP_PRIMITIVE, CREATE_DEP_CONSTRUCTING, CREATE_DEP_PRIMITIVE,
                 CREATE_DEP_REGISTERED, CREATE_DEP_CONSTRUCTING, CREATE_DEP_PRIMITIVE, CREATE_DEP_REGISTERED, CREATE_DEP_CONSTRUCTING, CREATE_DEP_PRIMITIVE)
};

/* Creating a type takes ownership of its base, element or discriminator
   type also when it runs out of memory, at whichever allocation that
   happens. A primitive type that it creates for it is freed, which the
   leak checker and the type library's check at deleting the domain see. */
CU_Theory ((dds_dynamic_type_kind_t kind, enum create_dep dep_kind), ddsc_dynamic_type, create_failure_releases_dep, .init = create_failure_init, .fini = create_failure_fini)
{
  dds_typeinfo_t *type_info = NULL;
  dds_dynamic_type_t dep = { 0 };
  switch (dep_kind)
  {
    case CREATE_DEP_REGISTERED:
      dep = unref_graph_existing (&type_info);
      break;
    case CREATE_DEP_CONSTRUCTING:
      if (kind == DDS_DYNAMIC_UNION)
      {
        dep = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ENUMERATION, .name = "CreateFailureEnum" });
        CU_ASSERT_EQ_FATAL (dep.ret, DDS_RETCODE_OK);
        CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_enum_literal (&dep, "A", DDS_DYNAMIC_ENUM_LITERAL_VALUE_AUTO, false), DDS_RETCODE_OK);
      }
      else
      {
        dep = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "CreateFailureDep" });
        CU_ASSERT_EQ_FATAL (dep.ret, DDS_RETCODE_OK);
        CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dep, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT32, "v")), DDS_RETCODE_OK);
      }
      break;
    case CREATE_DEP_PRIMITIVE:
      break;
  }
  const struct ddsi_type *dep_complete = dep.x[0], *dep_minimal = dep.x[1];
  const uint32_t refc_complete = dep_complete ? dep_complete->refc : 0;
  const uint32_t refc_minimal = dep_minimal ? dep_minimal->refc : 0;

  bool created = false;
  int failures = 0;
  for (int n = 0; !created; n++)
  {
    const dds_dynamic_type_spec_t spec = (dep_kind == CREATE_DEP_PRIMITIVE) ? DDS_DYNAMIC_TYPE_SPEC_PRIM (kind == DDS_DYNAMIC_UNION ? DDS_DYNAMIC_INT32 : DDS_DYNAMIC_UINT32) : DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&dep));
    create_allocs_left = n;
    dds_dynamic_type_t t = dds_dynamic_type_create (participant, create_failure_descriptor (kind, spec));
    create_allocs_left = -1;
    if (t.ret == DDS_RETCODE_OK)
    {
      created = true;
      CU_ASSERT_EQ (dds_dynamic_type_unref (&t), DDS_RETCODE_OK);
    }
    else
    {
      CU_ASSERT_EQ (t.ret, DDS_RETCODE_OUT_OF_RESOURCES);
      CU_ASSERT_EQ (t.x[0], NULL);
      failures++;
    }
    if (dep_complete)
      CU_ASSERT_EQ (dep_complete->refc, refc_complete);
    if (dep_minimal)
      CU_ASSERT_EQ (dep_minimal->refc, refc_minimal);
    CU_ASSERT_FATAL (n < 100);
  }
  /* the new type and the bounds of an array, and the primitive type */
  CU_ASSERT_EQ (failures, 1 + (kind == DDS_DYNAMIC_ARRAY) + (dep_kind == CREATE_DEP_PRIMITIVE));

  if (dep_kind != CREATE_DEP_PRIMITIVE)
    CU_ASSERT_EQ (dds_dynamic_type_unref (&dep), DDS_RETCODE_OK);
  if (type_info)
  {
    CU_ASSERT_EQ (unref_graph_refc (type_info), 0);
    dds_free_typeinfo (type_info);
  }
}

/* Creating a type takes ownership of the types in the descriptor also when
   it refuses the descriptor, or does not use them */
CU_Test (ddsc_dynamic_type, create_refusal_releases_types, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_typeinfo_t *type_info;
  dds_dynamic_type_t e = unref_graph_existing (&type_info);
  const uint32_t refc0 = unref_graph_refc (type_info);
  CU_ASSERT_NEQ_FATAL (refc0, 0);
  static const uint32_t zero_bound = 0;
  const struct {
    dds_entity_t entity;
    dds_dynamic_type_descriptor_t desc;
    dds_return_t ret;
  } tests[] = {
    /* not an entity */
    { 0, { .kind = DDS_DYNAMIC_SEQUENCE, .name = "S", .element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&e)) }, DDS_RETCODE_BAD_PARAMETER },
    /* invalid names and bounds */
    { participant, { .kind = DDS_DYNAMIC_SEQUENCE, .name = "", .element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&e)) }, DDS_RETCODE_BAD_PARAMETER },
    { participant, { .kind = DDS_DYNAMIC_ALIAS, .name = NULL, .base_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&e)) }, DDS_RETCODE_BAD_PARAMETER },
    { participant, { .kind = DDS_DYNAMIC_STRUCTURE, .name = "", .base_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&e)) }, DDS_RETCODE_BAD_PARAMETER },
    { participant, { .kind = DDS_DYNAMIC_ARRAY, .name = "A", .element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&e)), .num_bounds = 1, .bounds = &zero_bound }, DDS_RETCODE_BAD_PARAMETER },
    /* a struct is no discriminator */
    { participant, { .kind = DDS_DYNAMIC_UNION, .name = "U", .discriminator_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&e)) }, DDS_RETCODE_BAD_PARAMETER },
    /* types in members of the descriptor that the kind does not use */
    { participant, { .kind = DDS_DYNAMIC_SEQUENCE, .name = "S", .element_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32), .base_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&e)), .key_element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&e)) }, DDS_RETCODE_OK },
    { participant, { .kind = DDS_DYNAMIC_ENUMERATION, .name = "E", .element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&e)) }, DDS_RETCODE_OK },
    { participant, { .kind = DDS_DYNAMIC_STRUCTURE, .name = "T", .discriminator_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&e)) }, DDS_RETCODE_OK },
    /* unsupported kinds */
    { participant, { .kind = DDS_DYNAMIC_MAP, .name = "M", .element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&e)), .key_element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&e)) }, DDS_RETCODE_UNSUPPORTED },
    { participant, { .kind = DDS_DYNAMIC_BITSET, .name = "B", .base_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&e)) }, DDS_RETCODE_UNSUPPORTED }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    dds_dynamic_type_t t = dds_dynamic_type_create (tests[i].entity, tests[i].desc);
    CU_ASSERT_EQ (t.ret, tests[i].ret);
    if (t.ret == DDS_RETCODE_OK)
      CU_ASSERT_EQ (dds_dynamic_type_unref (&t), DDS_RETCODE_OK);
    else
      CU_ASSERT_EQ (t.x[0], NULL);
  }
  CU_ASSERT_EQ (unref_graph_refc (type_info), refc0);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&e), DDS_RETCODE_OK);
  CU_ASSERT_EQ (unref_graph_refc (type_info), 0);
  dds_free_typeinfo (type_info);
}

/* A type refers only to types of its own domain: a member, element, base
   or discriminator type of another domain is refused, and released, which
   leaves its reference count as it was */
CU_Test (ddsc_dynamic_type, refuse_type_of_other_domain, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  char *config = test_config_from_env (DDS_CONFIG, 0);
  const dds_entity_t domain1 = dds_create_domain (1, config);
  ddsrt_free (config);
  CU_ASSERT_GEQ_FATAL (domain1, 0);
  const dds_entity_t participant1 = dds_create_participant (1, NULL, NULL);
  CU_ASSERT_GEQ_FATAL (participant1, 0);
  struct ddsi_domaingv *gv1 = get_domaingv (participant1);
  CU_ASSERT_NEQ_FATAL (gv1, get_domaingv (participant));

  dds_dynamic_type_t m = dds_dynamic_type_create (participant1, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "M" });
  CU_ASSERT_EQ_FATAL (m.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&m, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "x")), DDS_RETCODE_OK);
  dds_dynamic_type_t e = dds_dynamic_type_create (participant1, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ENUMERATION, .name = "E" });
  CU_ASSERT_EQ_FATAL (e.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_enum_literal (&e, "E0", DDS_DYNAMIC_ENUM_LITERAL_VALUE_AUTO, false), DDS_RETCODE_OK);
  dds_typeinfo_t *type_info_m, *type_info_e;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&m, &type_info_m), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&e, &type_info_e), DDS_RETCODE_OK);
  struct ddsi_type * const mt = (struct ddsi_type *) m.x[0], * const et = (struct ddsi_type *) e.x[0];
  ddsrt_mutex_lock (&gv1->typelib_lock);
  const uint32_t mrefc0 = mt->refc, erefc0 = et->refc;
  ddsrt_mutex_unlock (&gv1->typelib_lock);

  const dds_dynamic_type_descriptor_t descs[] = {
    { .kind = DDS_DYNAMIC_SEQUENCE, .name = "S", .element_type = DDS_DYNAMIC_TYPE_SPEC (m) },
    { .kind = DDS_DYNAMIC_ARRAY, .name = "A", .element_type = DDS_DYNAMIC_TYPE_SPEC (m), .num_bounds = 1, .bounds = (const uint32_t[]) { 2 } },
    { .kind = DDS_DYNAMIC_ALIAS, .name = "L", .base_type = DDS_DYNAMIC_TYPE_SPEC (m) },
    { .kind = DDS_DYNAMIC_STRUCTURE, .name = "D", .base_type = DDS_DYNAMIC_TYPE_SPEC (m) },
    { .kind = DDS_DYNAMIC_UNION, .name = "U", .discriminator_type = DDS_DYNAMIC_TYPE_SPEC (e) }
  };
  for (size_t i = 0; i < sizeof (descs) / sizeof (descs[0]); i++)
  {
    dds_dynamic_type_descriptor_t desc = descs[i];
    if (desc.element_type.kind == DDS_DYNAMIC_TYPE_KIND_DEFINITION)
      desc.element_type.type.type = dds_dynamic_type_ref (&m);
    if (desc.base_type.kind == DDS_DYNAMIC_TYPE_KIND_DEFINITION)
      desc.base_type.type.type = dds_dynamic_type_ref (&m);
    if (desc.discriminator_type.kind == DDS_DYNAMIC_TYPE_KIND_DEFINITION)
      desc.discriminator_type.type.type = dds_dynamic_type_ref (&e);
    dds_dynamic_type_t t = dds_dynamic_type_create (participant, desc);
    CU_ASSERT_EQ (t.ret, DDS_RETCODE_BAD_PARAMETER);
  }
  dds_dynamic_type_t s = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "T" });
  CU_ASSERT_EQ_FATAL (s.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_dynamic_type_add_member (&s, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&m), "m")), DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_t u = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_UNION, .name = "V", .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32) });
  CU_ASSERT_EQ_FATAL (u.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_dynamic_type_add_member (&u, DDS_DYNAMIC_UNION_MEMBER (dds_dynamic_type_ref (&m), "m", 1, ((int32_t[]) { 1 }))), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&s), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&u), DDS_RETCODE_OK);

  ddsrt_mutex_lock (&gv1->typelib_lock);
  CU_ASSERT_EQ (mt->refc, mrefc0);
  CU_ASSERT_EQ (et->refc, erefc0);
  ddsrt_mutex_unlock (&gv1->typelib_lock);
  dds_free_typeinfo (type_info_m);
  dds_free_typeinfo (type_info_e);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&m), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&e), DDS_RETCODE_OK);
  struct ddsi_domaingv *gv0 = get_domaingv (participant);
  ddsrt_mutex_lock (&gv0->typelib_lock);
  CU_ASSERT (ddsrt_avl_is_empty (&gv0->typelib));
  ddsrt_mutex_unlock (&gv0->typelib_lock);
  ddsrt_mutex_lock (&gv1->typelib_lock);
  CU_ASSERT (ddsrt_avl_is_empty (&gv1->typelib));
  ddsrt_mutex_unlock (&gv1->typelib_lock);
  CU_ASSERT_EQ (dds_delete (domain1), DDS_RETCODE_OK);
}

/* A struct S { int32 a; } with name NAME, allowing ALLOWED (0: not set) */
static dds_dynamic_type_t make_repr_struct (const char *name, uint32_t allowed)
{
  dds_dynamic_type_t s = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = name });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&s, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "a")), DDS_RETCODE_OK);
  if (allowed)
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_data_representation (&s, allowed), DDS_RETCODE_OK);
  return s;
}

/* The data representations a topic descriptor for TYPE restricts topics to,
   UINT32_MAX if it does not restrict them, 0 if creating it fails */
static uint32_t repr_registered (dds_dynamic_type_t *type, dds_return_t expected_register)
{
  dds_typeinfo_t *type_info;
  dds_return_t ret = dds_dynamic_type_register (type, &type_info);
  CU_ASSERT_EQ_FATAL (ret, expected_register);
  if (ret != DDS_RETCODE_OK)
    return 0;
  dds_topic_descriptor_t *descriptor;
  uint32_t allowed = 0;
  if (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, participant, type_info, 0, &descriptor) == DDS_RETCODE_OK)
  {
    allowed = (descriptor->m_flagset & DDS_TOPIC_RESTRICT_DATA_REPRESENTATION) ? descriptor->restrict_data_representation : UINT32_MAX;
    dds_delete_topic_descriptor (descriptor);
  }
  dds_free_typeinfo (type_info);
  return allowed;
}

/* Whether a writer with data representation REPR can be created for a topic
   of TYPE, which is registered */
static bool repr_writer_ok (dds_dynamic_type_t *type, dds_data_representation_id_t repr)
{
  dds_typeinfo_t *type_info;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (type, &type_info), DDS_RETCODE_OK);
  dds_topic_descriptor_t *descriptor;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, participant, type_info, 0, &descriptor), DDS_RETCODE_OK);
  char topic_name[100];
  create_unique_topic_name ("ddsc_dynamic_type", topic_name, sizeof (topic_name));
  const dds_entity_t topic = dds_create_topic (participant, descriptor, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);
  dds_qos_t *qos = dds_create_qos ();
  dds_qset_data_representation (qos, 1, (dds_data_representation_id_t[]) { repr });
  const dds_entity_t writer = dds_create_writer (participant, topic, qos, NULL);
  dds_delete_qos (qos);
  CU_ASSERT_EQ (dds_delete (topic), DDS_RETCODE_OK);
  dds_delete_topic_descriptor (descriptor);
  dds_free_typeinfo (type_info);
  return writer > 0;
}

CU_Test (ddsc_dynamic_type, data_representation_setter, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  /* Structs, unions, enums and bitmasks only, with a non-empty set, while
     constructing; an error sticks to the type */
  dds_dynamic_type_t s = make_repr_struct ("S", 0);
  CU_ASSERT_EQ (dds_dynamic_type_set_data_representation (&s, 0), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (dds_dynamic_type_set_data_representation (&s, DDS_DATA_REPRESENTATION_FLAG_XCDR2), DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&s);

  dds_dynamic_type_t seq = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_SEQUENCE, .name = "Seq", .element_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32) });
  CU_ASSERT_EQ_FATAL (seq.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_dynamic_type_set_data_representation (&seq, DDS_DATA_REPRESENTATION_FLAG_XCDR2), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (seq.ret, DDS_RETCODE_BAD_PARAMETER);
  dds_dynamic_type_unref (&seq);

  const dds_dynamic_type_kind_t kinds[] = { DDS_DYNAMIC_UNION, DDS_DYNAMIC_ENUMERATION, DDS_DYNAMIC_BITMASK };
  for (size_t i = 0; i < sizeof (kinds) / sizeof (kinds[0]); i++)
  {
    dds_dynamic_type_t t = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
      .kind = kinds[i], .name = "T", .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32) });
    CU_ASSERT_EQ (dds_dynamic_type_set_data_representation (&t, DDS_DATA_REPRESENTATION_FLAG_XCDR1), DDS_RETCODE_OK);
    dds_dynamic_type_unref (&t);
  }

  dds_dynamic_type_t r = make_repr_struct ("Registered", DDS_DATA_REPRESENTATION_FLAG_XCDR2);
  CU_ASSERT_EQ (repr_registered (&r, DDS_RETCODE_OK), DDS_DATA_REPRESENTATION_FLAG_XCDR2);
  CU_ASSERT_EQ (dds_dynamic_type_set_data_representation (&r, DDS_DATA_REPRESENTATION_FLAG_XCDR1), DDS_RETCODE_PRECONDITION_NOT_MET);
  dds_dynamic_type_unref (&r);
}

/* The topic descriptor allows the representations that all types reachable
   from the topic type allow, and writers can only use those */
CU_Test (ddsc_dynamic_type, data_representation_restricts, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t plain = make_repr_struct ("Plain", 0);
  CU_ASSERT_EQ (repr_registered (&plain, DDS_RETCODE_OK), UINT32_MAX);
  CU_ASSERT (repr_writer_ok (&plain, DDS_DATA_REPRESENTATION_XCDR1));
  CU_ASSERT (repr_writer_ok (&plain, DDS_DATA_REPRESENTATION_XCDR2));
  dds_dynamic_type_unref (&plain);

  static const struct { const char *name; uint32_t allowed; } own[] = {
    { "Xcdr1", DDS_DATA_REPRESENTATION_FLAG_XCDR1 },
    { "Xcdr2", DDS_DATA_REPRESENTATION_FLAG_XCDR2 }
  };
  for (size_t i = 0; i < sizeof (own) / sizeof (own[0]); i++)
  {
    dds_dynamic_type_t s = make_repr_struct (own[i].name, own[i].allowed);
    CU_ASSERT_EQ (repr_registered (&s, DDS_RETCODE_OK), own[i].allowed);
    CU_ASSERT_EQ (repr_writer_ok (&s, DDS_DATA_REPRESENTATION_XCDR1), own[i].allowed == DDS_DATA_REPRESENTATION_FLAG_XCDR1);
    CU_ASSERT_EQ (repr_writer_ok (&s, DDS_DATA_REPRESENTATION_XCDR2), own[i].allowed == DDS_DATA_REPRESENTATION_FLAG_XCDR2);
    dds_dynamic_type_unref (&s);
  }

  /* Representations other than XCDR1, XML and XCDR2 are not in the
     descriptor, as in one from idlc */
  dds_dynamic_type_t unknown = make_repr_struct ("Unknown", DDS_DATA_REPRESENTATION_FLAG_XCDR2 | (1u << 7));
  CU_ASSERT_EQ (repr_registered (&unknown, DDS_RETCODE_OK), DDS_DATA_REPRESENTATION_FLAG_XCDR2);
  dds_dynamic_type_unref (&unknown);

  /* Through an alias of a sequence of an enum, in a union, in a struct that
     allows all */
  dds_dynamic_type_t e = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ENUMERATION, .name = "NestedE" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_enum_literal (&e, "E0", DDS_DYNAMIC_ENUM_LITERAL_VALUE_AUTO, true), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_data_representation (&e, DDS_DATA_REPRESENTATION_FLAG_XCDR2), DDS_RETCODE_OK);
  dds_dynamic_type_t seq = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_SEQUENCE, .name = "NestedSeq", .element_type = DDS_DYNAMIC_TYPE_SPEC (e) });
  dds_dynamic_type_t alias = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_ALIAS, .name = "NestedA", .base_type = DDS_DYNAMIC_TYPE_SPEC (seq) });
  dds_dynamic_type_t u = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_UNION, .name = "NestedU", .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32) });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&u, DDS_DYNAMIC_UNION_MEMBER (alias, "a", 1, ((int32_t[]) { 1 }))), DDS_RETCODE_OK);
  dds_dynamic_type_t s = make_repr_struct ("NestedS", DDS_DATA_REPRESENTATION_FLAG_XCDR1 | DDS_DATA_REPRESENTATION_FLAG_XCDR2);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&s, DDS_DYNAMIC_MEMBER (u, "u")), DDS_RETCODE_OK);
  CU_ASSERT_EQ (repr_registered (&s, DDS_RETCODE_OK), DDS_DATA_REPRESENTATION_FLAG_XCDR2);
  CU_ASSERT (!repr_writer_ok (&s, DDS_DATA_REPRESENTATION_XCDR1));
  CU_ASSERT (repr_writer_ok (&s, DDS_DATA_REPRESENTATION_XCDR2));
  dds_dynamic_type_unref (&s);

  /* Through a base type; and none left is an error */
  dds_dynamic_type_t base = make_repr_struct ("Base1", DDS_DATA_REPRESENTATION_FLAG_XCDR1);
  dds_dynamic_type_t derived = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_STRUCTURE, .name = "Derived1", .base_type = DDS_DYNAMIC_TYPE_SPEC (base) });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&derived, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "b")), DDS_RETCODE_OK);
  CU_ASSERT_EQ (repr_registered (&derived, DDS_RETCODE_OK), DDS_DATA_REPRESENTATION_FLAG_XCDR1);
  dds_dynamic_type_unref (&derived);

  dds_dynamic_type_t inner = make_repr_struct ("Inner2", DDS_DATA_REPRESENTATION_FLAG_XCDR2);
  dds_dynamic_type_t outer = make_repr_struct ("Outer1", DDS_DATA_REPRESENTATION_FLAG_XCDR1);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&outer, DDS_DYNAMIC_MEMBER (inner, "i")), DDS_RETCODE_OK);
  CU_ASSERT_EQ (repr_registered (&outer, DDS_RETCODE_OK), 0);
  dds_dynamic_type_unref (&outer);
}

/* The set is not in the type object, but one type identifier has one set, or
   none, while it is in the type library: registering an identical type that
   has another fails, also if one of them has none */
CU_Test (ddsc_dynamic_type, data_representation_reregister, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t a = make_repr_struct ("Again", DDS_DATA_REPRESENTATION_FLAG_XCDR1);
  CU_ASSERT_EQ (repr_registered (&a, DDS_RETCODE_OK), DDS_DATA_REPRESENTATION_FLAG_XCDR1);
  dds_dynamic_type_t same = make_repr_struct ("Again", DDS_DATA_REPRESENTATION_FLAG_XCDR1);
  CU_ASSERT_EQ (repr_registered (&same, DDS_RETCODE_OK), DDS_DATA_REPRESENTATION_FLAG_XCDR1);
  dds_dynamic_type_t unset = make_repr_struct ("Again", 0);
  CU_ASSERT_EQ (repr_registered (&unset, DDS_RETCODE_PRECONDITION_NOT_MET), 0);
  dds_dynamic_type_t other = make_repr_struct ("Again", DDS_DATA_REPRESENTATION_FLAG_XCDR2);
  CU_ASSERT_EQ (repr_registered (&other, DDS_RETCODE_PRECONDITION_NOT_MET), 0);
  dds_dynamic_type_unref (&other);
  dds_dynamic_type_unref (&unset);
  dds_dynamic_type_unref (&same);
  CU_ASSERT_EQ (repr_registered (&a, DDS_RETCODE_OK), DDS_DATA_REPRESENTATION_FLAG_XCDR1);

  /* A type without a set does not get one from a later registration: that
     would change the descriptors built for the handle of the earlier one */
  dds_dynamic_type_t late = make_repr_struct ("Late", 0);
  CU_ASSERT_EQ (repr_registered (&late, DDS_RETCODE_OK), UINT32_MAX);
  dds_dynamic_type_t late2 = make_repr_struct ("Late", DDS_DATA_REPRESENTATION_FLAG_XCDR2);
  CU_ASSERT_EQ (repr_registered (&late2, DDS_RETCODE_PRECONDITION_NOT_MET), 0);
  CU_ASSERT_EQ (repr_registered (&late, DDS_RETCODE_OK), UINT32_MAX);
  dds_dynamic_type_unref (&late2);
  dds_dynamic_type_unref (&late);

  /* A conflict in a contained type fails the registration of the containing
     one, without affecting a later registration that agrees; as do two types
     with one identifier and different sets in one registration, also if one
     of them has none. The type library still has the type, as A uses it. */
  for (int pass = 0; pass < 3; pass++)
  {
    static const uint32_t inner_allowed[] = { DDS_DATA_REPRESENTATION_FLAG_XCDR2, 0, DDS_DATA_REPRESENTATION_FLAG_XCDR1 };
    dds_dynamic_type_t inner = make_repr_struct ("Again", inner_allowed[pass]);
    dds_dynamic_type_t outer = make_repr_struct ("Outer", 0);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&outer, DDS_DYNAMIC_MEMBER (inner, "i")), DDS_RETCODE_OK);
    CU_ASSERT_EQ (repr_registered (&outer, pass < 2 ? DDS_RETCODE_PRECONDITION_NOT_MET : DDS_RETCODE_OK), pass < 2 ? 0 : DDS_DATA_REPRESENTATION_FLAG_XCDR1);
    dds_dynamic_type_unref (&outer);
  }
  for (int pass = 0; pass < 2; pass++)
  {
    dds_dynamic_type_t i1 = make_repr_struct ("Twice", DDS_DATA_REPRESENTATION_FLAG_XCDR1);
    dds_dynamic_type_t i2 = make_repr_struct ("Twice", pass == 0 ? DDS_DATA_REPRESENTATION_FLAG_XCDR2 : 0);
    dds_dynamic_type_t both = make_repr_struct ("Both", 0);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&both, DDS_DYNAMIC_MEMBER (i1, "i1")), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&both, DDS_DYNAMIC_MEMBER (i2, "i2")), DDS_RETCODE_OK);
    CU_ASSERT_EQ (repr_registered (&both, DDS_RETCODE_PRECONDITION_NOT_MET), 0);
    dds_dynamic_type_unref (&both);
  }

  /* The type library forgets a type when it is no longer used, and with it
     the set */
  dds_dynamic_type_unref (&a);
  dds_dynamic_type_t forgotten = make_repr_struct ("Again", DDS_DATA_REPRESENTATION_FLAG_XCDR2);
  CU_ASSERT_EQ (repr_registered (&forgotten, DDS_RETCODE_OK), DDS_DATA_REPRESENTATION_FLAG_XCDR2);
  dds_dynamic_type_unref (&forgotten);
}

/* Registers TYPE, which must succeed, builds a descriptor from the result and
   creates the topic NAME with it; returns the type information */
static dds_typeinfo_t *repr_topic (dds_dynamic_type_t *type, const char *name, uint32_t expected_allowed)
{
  dds_typeinfo_t *type_info;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (type, &type_info), DDS_RETCODE_OK);
  dds_topic_descriptor_t *descriptor;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, participant, type_info, 0, &descriptor), DDS_RETCODE_OK);
  const uint32_t allowed = (descriptor->m_flagset & DDS_TOPIC_RESTRICT_DATA_REPRESENTATION) ? descriptor->restrict_data_representation : UINT32_MAX;
  CU_ASSERT_EQ (allowed, expected_allowed);
  CU_ASSERT_GT (dds_create_topic (participant, descriptor, name, NULL, NULL), 0);
  dds_delete_topic_descriptor (descriptor);
  return type_info;
}

/* Two components register identical types, one with a set and one without,
   and create topics independently: the second registration fails, and leaves
   the descriptors the first gets, and its topics, as they were */
CU_Test (ddsc_dynamic_type, data_representation_two_registrations, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  static const uint32_t first_allowed[] = { 0, DDS_DATA_REPRESENTATION_FLAG_XCDR2 };
  for (size_t i = 0; i < sizeof (first_allowed) / sizeof (first_allowed[0]); i++)
  {
    char topic_name[100];
    create_unique_topic_name ("ddsc_dynamic_type", topic_name, sizeof (topic_name));
    const uint32_t expected = first_allowed[i] ? first_allowed[i] : UINT32_MAX;
    const char *type_name = first_allowed[i] ? "SharedSet" : "SharedUnset";
    dds_dynamic_type_t first = make_repr_struct (type_name, first_allowed[i]);
    dds_typeinfo_t *type_info = repr_topic (&first, topic_name, expected);

    dds_dynamic_type_t second = make_repr_struct (type_name, first_allowed[i] ? 0 : DDS_DATA_REPRESENTATION_FLAG_XCDR2);
    dds_typeinfo_t *type_info2 = NULL;
    CU_ASSERT_EQ (dds_dynamic_type_register (&second, &type_info2), DDS_RETCODE_PRECONDITION_NOT_MET);
    CU_ASSERT_EQ (type_info2, NULL);
    dds_dynamic_type_unref (&second);

    /* The first can still create its topic again, and another */
    dds_free_typeinfo (repr_topic (&first, topic_name, expected));
    create_unique_topic_name ("ddsc_dynamic_type", topic_name, sizeof (topic_name));
    dds_free_typeinfo (repr_topic (&first, topic_name, expected));
    dds_free_typeinfo (type_info);
    dds_dynamic_type_unref (&first);
  }
}

/* A copy of a type under construction allows what the original allows */
CU_Test (ddsc_dynamic_type, data_representation_dup, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t s = make_repr_struct ("Duplicated", DDS_DATA_REPRESENTATION_FLAG_XCDR2);
  dds_dynamic_type_t d = dds_dynamic_type_dup (&s);
  CU_ASSERT_EQ_FATAL (d.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ (repr_registered (&d, DDS_RETCODE_OK), DDS_DATA_REPRESENTATION_FLAG_XCDR2);
  CU_ASSERT (!repr_writer_ok (&d, DDS_DATA_REPRESENTATION_XCDR1));
  CU_ASSERT (repr_writer_ok (&d, DDS_DATA_REPRESENTATION_XCDR2));
  /* The original is identical, set included */
  CU_ASSERT_EQ (repr_registered (&s, DDS_RETCODE_OK), DDS_DATA_REPRESENTATION_FLAG_XCDR2);
  dds_dynamic_type_unref (&d);
  dds_dynamic_type_unref (&s);

  /* A copy of a type without a set has none */
  dds_dynamic_type_t u = make_repr_struct ("DuplicatedUnset", 0);
  dds_dynamic_type_t du = dds_dynamic_type_dup (&u);
  CU_ASSERT_EQ_FATAL (du.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ (repr_registered (&du, DDS_RETCODE_OK), UINT32_MAX);
  dds_dynamic_type_unref (&du);
  dds_dynamic_type_unref (&u);
}

static dds_dynamic_type_t make_dup_struct (const char *name)
{
  dds_dynamic_type_t t = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = name });
  CU_ASSERT_EQ_FATAL (t.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&t, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT32, "a")), DDS_RETCODE_OK);
  return t;
}

/* Registers T, which must succeed, and returns its complete type id */
static ddsi_typeid_t *dup_register (dds_dynamic_type_t *t)
{
  dds_typeinfo_t *type_info = NULL;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (t, &type_info), DDS_RETCODE_OK);
  ddsi_typeid_t *type_id = ddsi_typeid_dup (ddsi_typeinfo_complete_typeid (type_info));
  dds_free_typeinfo (type_info);
  return type_id;
}

/* A copy of a registered type is a new type under construction with the
   same contents, which registers as the same type unless it is changed */
CU_Test (ddsc_dynamic_type, dup_registered, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t t = make_dup_struct ("DupRegistered");
  ddsi_typeid_t *id = dup_register (&t);

  dds_dynamic_type_t same = dds_dynamic_type_dup (&t);
  CU_ASSERT_EQ_FATAL (same.ret, DDS_RETCODE_OK);
  CU_ASSERT_NEQ_FATAL (same.x[0], t.x[0]);
  CU_ASSERT_EQ (same.x[1], NULL);
  CU_ASSERT_EQ (((struct ddsi_type *) same.x[0])->state, DDSI_TYPE_CONSTRUCTING);
  ddsi_typeid_t *same_id = dup_register (&same);
  CU_ASSERT_EQ (ddsi_typeid_compare (id, same_id), 0);

  dds_dynamic_type_t changed = dds_dynamic_type_dup (&t);
  CU_ASSERT_EQ_FATAL (changed.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&changed, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT16, "b")), DDS_RETCODE_OK);
  ddsi_typeid_t *changed_id = dup_register (&changed);
  CU_ASSERT_NEQ (ddsi_typeid_compare (id, changed_id), 0);

  /* The original is unaffected and still registered */
  CU_ASSERT_EQ (((struct ddsi_type *) t.x[0])->state, DDSI_TYPE_RESOLVED);
  CU_ASSERT_EQ (dds_dynamic_type_add_member (&t, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT16, "b")), DDS_RETCODE_PRECONDITION_NOT_MET);
  t.ret = DDS_RETCODE_OK;
  ddsi_typeid_t *again_id = dup_register (&t);
  CU_ASSERT_EQ (ddsi_typeid_compare (id, again_id), 0);

  ddsi_typeid_t *ids[] = { id, same_id, changed_id, again_id };
  for (size_t i = 0; i < sizeof (ids) / sizeof (ids[0]); i++)
  {
    ddsi_typeid_fini (ids[i]);
    ddsrt_free (ids[i]);
  }
  dds_dynamic_type_unref (&changed);
  dds_dynamic_type_unref (&same);
  dds_dynamic_type_unref (&t);
}

/* A handle to a type under construction that another handle registered
   duplicates the registered type, one to an aborted type duplicates
   nothing */
CU_Test (ddsc_dynamic_type, dup_replaced_or_aborted, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  dds_dynamic_type_t t = make_dup_struct ("DupReplaced");
  dds_dynamic_type_t r = dds_dynamic_type_ref (&t);
  CU_ASSERT_EQ_FATAL (r.ret, DDS_RETCODE_OK);
  ddsi_typeid_t *id = dup_register (&t);
  dds_dynamic_type_t d = dds_dynamic_type_dup (&r);
  CU_ASSERT_EQ_FATAL (d.ret, DDS_RETCODE_OK);
  ddsi_typeid_t *d_id = dup_register (&d);
  CU_ASSERT_EQ (ddsi_typeid_compare (id, d_id), 0);
  ddsi_typeid_fini (d_id);
  ddsrt_free (d_id);
  ddsi_typeid_fini (id);
  ddsrt_free (id);
  dds_dynamic_type_unref (&d);
  dds_dynamic_type_unref (&r);
  dds_dynamic_type_unref (&t);

  dds_dynamic_type_t a = make_dup_struct ("DupAborted");
  dds_dynamic_type_t ar = dds_dynamic_type_ref (&a);
  CU_ASSERT_EQ_FATAL (ar.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_abort (&a), DDS_RETCODE_OK);
  dds_dynamic_type_t ad = dds_dynamic_type_dup (&ar);
  CU_ASSERT_EQ (ad.ret, DDS_RETCODE_PRECONDITION_NOT_MET);
  CU_ASSERT_EQ (ad.x[0], NULL);
  CU_ASSERT_EQ (dds_dynamic_type_unref (&ad), DDS_RETCODE_OK);
  dds_dynamic_type_unref (&ar);
  dds_dynamic_type_unref (&a);
}

/* A type learned from a remote participant has no set. A local registration
   can give it one as long as no topic descriptor has been built for it, after
   which a registration with a set fails as for a local type without one. */
CU_Test (ddsc_dynamic_type, data_representation_remote_type, .init = dynamic_type_init, .fini = dynamic_type_fini)
{
  char *config = test_config_from_env (DDS_CONFIG, 0);
  const dds_entity_t domain1 = dds_create_domain (1, config);
  ddsrt_free (config);
  CU_ASSERT_GEQ_FATAL (domain1, 0);
  const dds_entity_t participant1 = dds_create_participant (1, NULL, NULL);
  CU_ASSERT_GEQ_FATAL (participant1, 0);
  struct ddsi_domaingv *gv = get_domaingv (participant);

  for (int pass = 0; pass < 2; pass++)
  {
    /* The remote type, registered in the other domain */
    const char *name = pass == 0 ? "Remote" : "RemoteUsed";
    dds_dynamic_type_t r = dds_dynamic_type_create (participant1, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = name });
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&r, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "a")), DDS_RETCODE_OK);
    dds_typeinfo_t *type_info;
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&r, &type_info), DDS_RETCODE_OK);
    const ddsi_typeid_t *type_id = ddsi_typeinfo_complete_typeid (type_info);
    dds_typeobj_t *type_obj;
    CU_ASSERT_EQ_FATAL (dds_get_typeobj (participant1, (const dds_typeid_t *) type_id, 0, &type_obj), DDS_RETCODE_OK);

    /* Received in this domain, as type lookup would */
    struct ddsi_type *received;
    ddsrt_mutex_lock (&gv->typelib_lock);
    CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &received, type_id), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (ddsi_type_add_typeobj (gv, received, (const struct DDS_XTypes_TypeObject *) type_obj), DDS_RETCODE_OK);
    ddsrt_mutex_unlock (&gv->typelib_lock);
    dds_free_typeobj (type_obj);

    dds_topic_descriptor_t *descriptor;
    if (pass == 1)
    {
      CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, participant, type_info, 0, &descriptor), DDS_RETCODE_OK);
      CU_ASSERT_EQ (descriptor->m_flagset & DDS_TOPIC_RESTRICT_DATA_REPRESENTATION, 0);
      dds_delete_topic_descriptor (descriptor);
    }

    dds_dynamic_type_t l = make_repr_struct (name, DDS_DATA_REPRESENTATION_FLAG_XCDR2);
    dds_typeinfo_t *local_type_info = NULL;
    CU_ASSERT_EQ (dds_dynamic_type_register (&l, &local_type_info), pass == 0 ? DDS_RETCODE_OK : DDS_RETCODE_PRECONDITION_NOT_MET);
    if (local_type_info)
      dds_free_typeinfo (local_type_info);

    CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, participant, type_info, 0, &descriptor), DDS_RETCODE_OK);
    if (pass == 0)
    {
      CU_ASSERT_NEQ (descriptor->m_flagset & DDS_TOPIC_RESTRICT_DATA_REPRESENTATION, 0);
      CU_ASSERT_EQ (descriptor->restrict_data_representation, DDS_DATA_REPRESENTATION_FLAG_XCDR2);
    }
    else
    {
      CU_ASSERT_EQ (descriptor->m_flagset & DDS_TOPIC_RESTRICT_DATA_REPRESENTATION, 0);
    }
    dds_delete_topic_descriptor (descriptor);

    dds_dynamic_type_unref (&l);
    ddsi_type_unref (gv, received);
    dds_free_typeinfo (type_info);
    dds_dynamic_type_unref (&r);
  }
  CU_ASSERT_EQ (dds_delete (domain1), DDS_RETCODE_OK);
}
