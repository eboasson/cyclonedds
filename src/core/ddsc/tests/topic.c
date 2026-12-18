// Copyright(c) 2006 to 2021 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#include "dds/dds.h"
#include "dds/ddsrt/misc.h"
#include "dds/ddsrt/process.h"
#include "dds/ddsrt/threads.h"

#include "test_common.h"
#ifdef DDS_HAS_TYPELIB
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include "dds/ddsrt/atomics.h"
#include "dds/ddsrt/log.h"
#include "test_util.h"
#include "DerivedKeysPragma.h"
#endif

/* Test fixtures */
static dds_entity_t g_participant = 0;
static dds_entity_t g_topic_rtmaddr = 0;
static dds_entity_t g_topic_rtmdt = 0;

static dds_qos_t *g_qos = NULL;
static dds_qos_t *g_qos_null = NULL;
static dds_listener_t *g_listener = NULL;
static dds_listener_t *g_list_null = NULL;

#define MAX_NAME_SIZE (100)
char g_topic_rtmaddr_name[MAX_NAME_SIZE];
char g_topic_rtmdt_name[MAX_NAME_SIZE];
char g_name_buf[MAX_NAME_SIZE];

static void
ddsc_topic_init(void)
{
  create_unique_topic_name("ddsc_topic_test_rtm_address", g_topic_rtmaddr_name, MAX_NAME_SIZE);
  create_unique_topic_name("ddsc_topic_test_rtm_datatype", g_topic_rtmdt_name, MAX_NAME_SIZE);

  g_participant = dds_create_participant(DDS_DOMAIN_DEFAULT, NULL, NULL);
  CU_ASSERT_GT_FATAL (g_participant, 0);
  g_topic_rtmaddr = dds_create_topic(g_participant, &RoundTripModule_Address_desc, g_topic_rtmaddr_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (g_topic_rtmaddr, 0);
  g_topic_rtmdt = dds_create_topic(g_participant, &RoundTripModule_DataType_desc, g_topic_rtmdt_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (g_topic_rtmdt, 0);
  g_qos = dds_create_qos();
  g_listener = dds_create_listener(NULL);
}

static void
ddsc_topic_fini(void)
{
  dds_delete_qos(g_qos);
  dds_delete_listener(g_listener);
  dds_delete(g_topic_rtmdt);
  dds_delete(g_topic_rtmaddr);
  dds_delete(g_participant);
}

/* These will check the topic creation in various ways */
CU_TheoryDataPoints(ddsc_topic_create, valid) = {
    CU_DataPoints(char *, "valid", "_VALID", "Val1d", "valid_", "vA_1d", "1valid", "valid::topic::name", "val-id", "val.id", "val/id" ),
    CU_DataPoints(dds_qos_t **, &g_qos_null, &g_qos, &g_qos_null, &g_qos_null, &g_qos_null, &g_qos_null, &g_qos_null, &g_qos_null, &g_qos_null, &g_qos_null),
    CU_DataPoints(dds_listener_t **, &g_list_null, &g_listener, &g_list_null, &g_list_null, &g_list_null, &g_list_null, &g_list_null, &g_list_null, &g_list_null, &g_list_null),
};
CU_Theory((char *name, dds_qos_t **qos, dds_listener_t **listener), ddsc_topic_create, valid, .init = ddsc_topic_init, .fini = ddsc_topic_fini)
{
  dds_entity_t topic = dds_create_topic(g_participant, &RoundTripModule_DataType_desc, name, *qos, *listener);
  CU_ASSERT_GT_FATAL (topic, 0);
  dds_return_t ret = dds_delete(topic);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
}

CU_Test(ddsc_topic_create, invalid_qos, .init = ddsc_topic_init, .fini = ddsc_topic_fini)
{
  dds_qos_t *qos = dds_create_qos();
  DDSRT_WARNING_MSVC_OFF(28020); /* Disable SAL warning on intentional misuse of the API */
  dds_qset_resource_limits(qos, 1, 1, 2);
  DDSRT_WARNING_MSVC_OFF(28020);
  dds_entity_t topic = dds_create_topic(g_participant, &RoundTripModule_DataType_desc, "inconsistent", qos, NULL);
  CU_ASSERT_EQ_FATAL (topic, DDS_RETCODE_INCONSISTENT_POLICY);
  dds_delete_qos(qos);
}

CU_Test(ddsc_topic_create, non_participants, .init = ddsc_topic_init, .fini = ddsc_topic_fini)
{
  dds_entity_t topic = dds_create_topic(g_topic_rtmdt, &RoundTripModule_DataType_desc, "non_participant", NULL, NULL);
  CU_ASSERT_EQ_FATAL (topic, DDS_RETCODE_ILLEGAL_OPERATION);
  topic = dds_create_topic (DDS_CYCLONEDDS_HANDLE, &RoundTripModule_DataType_desc, "library", NULL, NULL);
  CU_ASSERT_EQ (topic, DDS_RETCODE_ILLEGAL_OPERATION);
}

CU_Test(ddsc_topic_create, duplicate, .init = ddsc_topic_init, .fini = ddsc_topic_fini)
{
  /* Creating the same topic should succeed.  */
  dds_entity_t topic = dds_create_topic(g_participant, &RoundTripModule_DataType_desc, g_topic_rtmdt_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);
  CU_ASSERT_NEQ_FATAL (topic, g_topic_rtmdt);
  dds_return_t ret = dds_delete(topic);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  /* Old topic entity should remain in existence */
  ret = dds_get_parent(g_topic_rtmdt);
  CU_ASSERT_GT (ret, 0);
}

CU_Test(ddsc_topic_create, same_name, .init = ddsc_topic_init, .fini = ddsc_topic_fini)
{
  /* Creating the topic with same name and different type should succeed.  */
  dds_entity_t topic = dds_create_topic(g_participant, &RoundTripModule_Address_desc, g_topic_rtmdt_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);
}

CU_Test(ddsc_topic_create, recreate, .init = ddsc_topic_init, .fini = ddsc_topic_fini)
{
  /* Re-creating previously created topic should succeed.  */
  dds_return_t ret = dds_delete(g_topic_rtmdt);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  dds_entity_t topic = dds_create_topic(g_participant, &RoundTripModule_DataType_desc, g_topic_rtmdt_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);

  ret = dds_delete(topic);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
}

CU_Test(ddsc_topic_create, desc_null, .init = ddsc_topic_init, .fini = ddsc_topic_fini)
{
  DDSRT_WARNING_MSVC_OFF(6387); /* Disable SAL warning on intentional misuse of the API */
  dds_entity_t topic = dds_create_topic(g_participant, NULL, "desc_null", NULL, NULL);
  DDSRT_WARNING_MSVC_ON(6387);
  CU_ASSERT_EQ_FATAL (topic, DDS_RETCODE_BAD_PARAMETER);
}

CU_Test(ddsc_topic_create, incomplete_metadata, .init = ddsc_topic_init, .fini = ddsc_topic_fini)
{
  const dds_topic_descriptor_t desc = {
    .m_size = RoundTripModule_DataType_desc.m_size,
    .m_align = RoundTripModule_DataType_desc.m_align,
    .m_flagset = DDS_TOPIC_XTYPES_METADATA,
    .m_typename = RoundTripModule_DataType_desc.m_typename,
    .m_ops = RoundTripModule_DataType_desc.m_ops,
    .m_nops = RoundTripModule_DataType_desc.m_nops
  };
  CU_ASSERT_EQ (dds_create_topic (g_participant, &desc, "incomplete", NULL, NULL), DDS_RETCODE_BAD_PARAMETER);
}

/* A descriptor with type information, of which the type map cannot be read
   (here: is truncated), is refused, as the type library needs the type
   objects of a local type */
CU_Test(ddsc_topic_create, unreadable_type_map)
{
  const dds_entity_t pp = dds_create_participant (DDS_DOMAIN_DEFAULT, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp, 0);
  dds_topic_descriptor_t desc = RoundTripModule_Address_desc;
  CU_ASSERT_GT_FATAL (desc.type_mapping.sz, 8);
  desc.type_mapping.sz = 8;
  char name[MAX_NAME_SIZE];
  create_unique_topic_name ("ddsc_topic_unreadable_type_map", name, sizeof (name));
  CU_ASSERT_EQ (dds_create_topic (pp, &desc, name, NULL, NULL), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (dds_delete (pp), DDS_RETCODE_OK);
}

CU_TheoryDataPoints(ddsc_topic_create, invalid_names) = {
    CU_DataPoints(char *, NULL, "", "DCPSmytopic", "sp ace", " space", "space ","cr\r\nlf", "t\tabbed", "d\"quote", "s\'quote","select*from#table","[mytopic]"),
};
CU_Theory((char *name), ddsc_topic_create, invalid_names, .init = ddsc_topic_init, .fini = ddsc_topic_fini)
{
  dds_entity_t topic = dds_create_topic(g_participant, &RoundTripModule_DataType_desc, name, NULL, NULL);
  CU_ASSERT_EQ_FATAL (topic, DDS_RETCODE_BAD_PARAMETER);
}

/* These will check getting the topic name in various ways */
CU_Test(ddsc_topic_get_name, valid, .init = ddsc_topic_init, .fini = ddsc_topic_fini)
{
  char name[MAX_NAME_SIZE];
  dds_return_t ret = dds_get_name(g_topic_rtmdt, name, MAX_NAME_SIZE);
  CU_ASSERT_EQ_FATAL (ret, (dds_return_t) strlen (g_topic_rtmdt_name));
  CU_ASSERT_STREQ_FATAL (name, g_topic_rtmdt_name);

  ret = dds_get_name(g_topic_rtmaddr, name, MAX_NAME_SIZE);
  CU_ASSERT_EQ_FATAL (ret, (dds_return_t) strlen (g_topic_rtmaddr_name));
  CU_ASSERT_STREQ_FATAL (name, g_topic_rtmaddr_name);
}

CU_Test(ddsc_topic_get_name, too_small, .init = ddsc_topic_init, .fini = ddsc_topic_fini)
{
  char name[10];
  assert (strlen (g_topic_rtmdt_name) >= sizeof (name));
  dds_return_t ret = dds_get_name(g_topic_rtmdt, name, 10);
  CU_ASSERT_EQ_FATAL (name[sizeof (name) - 1], 0);
  CU_ASSERT_EQ_FATAL (ret, (dds_return_t) strlen (g_topic_rtmdt_name));
  CU_ASSERT_EQ_FATAL (strncmp (g_topic_rtmdt_name, name, sizeof (name) - 1), 0);
}

CU_Test(ddsc_topic_get_name, non_topic, .init = ddsc_topic_init, .fini = ddsc_topic_fini)
{
  char name[MAX_NAME_SIZE] = "previous";
  dds_return_t ret = dds_get_name(g_participant, name, MAX_NAME_SIZE);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_ILLEGAL_OPERATION);
  CU_ASSERT_STREQ_FATAL (name, "previous");
}

CU_TheoryDataPoints(ddsc_topic_get_name, invalid_params) = {
    CU_DataPoints(char *, g_name_buf, NULL),
    CU_DataPoints(size_t, 0, MAX_NAME_SIZE),
};
CU_Theory((char *name, size_t size), ddsc_topic_get_name, invalid_params, .init = ddsc_topic_init, .fini = ddsc_topic_fini)
{
  CU_ASSERT_FATAL ((name != g_name_buf) || (size != MAX_NAME_SIZE));
  dds_return_t ret = dds_get_name(g_topic_rtmdt, name, size);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
}

CU_Test(ddsc_topic_get_name, deleted, .init = ddsc_topic_init, .fini = ddsc_topic_fini)
{
  char name[MAX_NAME_SIZE];
  dds_delete(g_topic_rtmdt);
  dds_return_t ret = dds_get_name(g_topic_rtmdt, name, MAX_NAME_SIZE);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
}

/* These will check getting the type name in various ways */
CU_Test(ddsc_topic_get_type_name, valid, .init = ddsc_topic_init, .fini = ddsc_topic_fini)
{
  const char *rtmDataTypeType = "RoundTripModule::DataType";
  const char *rtmAddressType = "RoundTripModule::Address";
  char name[MAX_NAME_SIZE];
  dds_return_t ret = dds_get_type_name(g_topic_rtmdt, name, sizeof (name));
  CU_ASSERT_EQ_FATAL (ret, (dds_return_t) strlen (rtmDataTypeType));
  CU_ASSERT_STREQ_FATAL (name, rtmDataTypeType);

  ret = dds_get_type_name(g_topic_rtmaddr, name, sizeof (name));
  CU_ASSERT_EQ_FATAL (ret, (dds_return_t) strlen (rtmAddressType));
  CU_ASSERT_STREQ_FATAL (name, rtmAddressType);
}

CU_Test(ddsc_topic_get_type_name, too_small, .init = ddsc_topic_init, .fini = ddsc_topic_fini)
{
  const char *rtmDataTypeType = "RoundTripModule::DataType";
  char name[10];
  assert (strlen (rtmDataTypeType) >= sizeof (name));
  dds_return_t ret = dds_get_type_name(g_topic_rtmdt, name, sizeof (name));
  CU_ASSERT_EQ_FATAL (name[sizeof (name) - 1], 0);
  CU_ASSERT_EQ_FATAL (ret, (dds_return_t) strlen (rtmDataTypeType));
  CU_ASSERT_EQ_FATAL (strncmp (rtmDataTypeType, name, sizeof (name) - 1), 0);
}

CU_Test(ddsc_topic_get_type_name, non_topic, .init = ddsc_topic_init, .fini = ddsc_topic_fini)
{
  char name[MAX_NAME_SIZE] = "previous";
  dds_return_t ret = dds_get_type_name(g_participant, name, MAX_NAME_SIZE);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_ILLEGAL_OPERATION);
  CU_ASSERT_STREQ_FATAL (name, "previous");
}

CU_TheoryDataPoints(ddsc_topic_get_type_name, invalid_params) = {
    CU_DataPoints(char *, g_name_buf, NULL),
    CU_DataPoints(size_t, 0, MAX_NAME_SIZE),
};
CU_Theory((char *name, size_t size), ddsc_topic_get_type_name, invalid_params, .init = ddsc_topic_init, .fini = ddsc_topic_fini)
{
  CU_ASSERT_FATAL ((name != g_name_buf) || (size != MAX_NAME_SIZE));
  dds_return_t ret = dds_get_type_name(g_topic_rtmdt, name, size);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
}

CU_Test(ddsc_topic_get_type_name, deleted, .init = ddsc_topic_init, .fini = ddsc_topic_fini)
{
  char name[MAX_NAME_SIZE];
  dds_delete(g_topic_rtmdt);
  dds_return_t ret = dds_get_type_name(g_topic_rtmdt, name, MAX_NAME_SIZE);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
}

/* These will set the topic qos in various ways */
CU_Test(ddsc_topic_set_qos, valid, .init = ddsc_topic_init, .fini = ddsc_topic_fini)
{
  dds_return_t ret;
  char data[10] = { 0 };
  dds_qset_topicdata(g_qos, &data, 10);
  ret = dds_set_qos(g_topic_rtmdt, g_qos);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_qset_latency_budget(g_qos, DDS_SECS(1));
  ret = dds_set_qos(g_topic_rtmdt, g_qos);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_UNSUPPORTED);
}

CU_Test(ddsc_topic_set_qos, inconsistent, .init = ddsc_topic_init, .fini = ddsc_topic_fini)
{
  DDSRT_WARNING_MSVC_OFF(28020); /* Disable SAL warning on intentional misuse of the API */
  dds_qset_lifespan(g_qos, DDS_SECS(-1));
  DDSRT_WARNING_MSVC_ON(28020);
  dds_return_t ret = dds_set_qos(g_topic_rtmdt, g_qos);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_BAD_PARAMETER);
}

CU_Test(ddsc_topic_set_qos, immutable, .init = ddsc_topic_init, .fini = ddsc_topic_fini)
{
  dds_qset_destination_order(g_qos, DDS_DESTINATIONORDER_BY_SOURCE_TIMESTAMP); /* Immutable */
  dds_return_t ret = dds_set_qos(g_topic_rtmdt, g_qos);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_IMMUTABLE_POLICY);
}

#ifdef DDS_HAS_TYPELIB
/* A derived struct that declares key members of its own (XTypes 1.3 does
   not allow it, 1.4 Beta 1 does) can be in the type of a topic only with
   Compatibility/AllowDerivedKeys, wherever it is in the type */

static dds_entity_t g_dks_domain = 0;
static dds_entity_t g_dks_participant = 0;
static bool g_dks_allow = false;

static void ddsc_topic_derived_keys_init (bool allow)
{
  g_dks_allow = allow;
  g_dks_domain = test_create_domain_from_env (0, allow ? "<Compatibility><AllowDerivedKeys>true</AllowDerivedKeys></Compatibility>" : "");
  CU_ASSERT_GT_FATAL (g_dks_domain, 0);
  g_dks_participant = dds_create_participant (0, NULL, NULL);
  CU_ASSERT_GT_FATAL (g_dks_participant, 0);
}

static void ddsc_topic_derived_keys_on_init (void) { ddsc_topic_derived_keys_init (true); }
static void ddsc_topic_derived_keys_off_init (void) { ddsc_topic_derived_keys_init (false); }

static void ddsc_topic_derived_keys_fini (void)
{
  CU_ASSERT_EQ (dds_delete (g_dks_domain), DDS_RETCODE_OK);
}

enum dks_use { DKS_TOP, DKS_KEY_MEMBER, DKS_MEMBER, DKS_ELEMENT, DKS_CASE };
static const char *dks_use_names[] = { "top", "key_member", "member", "element", "case" };

static dds_dynamic_type_t dks_struct (const char *name, dds_dynamic_type_t *base)
{
  dds_dynamic_type_t t = dds_dynamic_type_create (g_dks_participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_STRUCTURE, .name = name,
    .base_type = base ? DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (base)) : (dds_dynamic_type_spec_t) { 0 } });
  CU_ASSERT_EQ_FATAL (t.ret, DDS_RETCODE_OK);
  return t;
}

static void dks_add (dds_dynamic_type_t *t, dds_dynamic_member_descriptor_t md, bool key)
{
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (t, md), DDS_RETCODE_OK);
  if (key)
    CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_key (t, md.id, true), DDS_RETCODE_OK);
}

/* Registers the type, which never depends on the setting, and creates a
   topic for it */
static dds_return_t dks_create_topic (dds_dynamic_type_t *t)
{
  dds_typeinfo_t *type_info;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (t, &type_info), DDS_RETCODE_OK);
  dds_topic_descriptor_t *desc;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_dks_participant, type_info, 0, &desc), DDS_RETCODE_OK);
  char topic_name[MAX_NAME_SIZE];
  create_unique_topic_name ("ddsc_topic_derived_keys", topic_name, sizeof (topic_name));
  const dds_entity_t tp = dds_create_topic (g_dks_participant, desc, topic_name, NULL, NULL);
  if (tp > 0)
    CU_ASSERT_EQ (dds_delete (tp), DDS_RETCODE_OK);
  dds_delete_topic_descriptor (desc);
  dds_free_typeinfo (type_info);
  return (tp > 0) ? DDS_RETCODE_OK : tp;
}

/* A chain of LEVELS structs, B {a; b} at the root and L<i> : L<i-1> {m<i>;
   n<i>} above it, where a is a key if KEYED_BASE and m<KEY_LEVEL> is a key
   if KEY_LEVEL > 0, used as USE says */
static dds_return_t dks_check (bool keyed_base, uint32_t levels, uint32_t key_level, enum dks_use use)
{
  char prefix[100], name[150];
  (void) snprintf (prefix, sizeof (prefix), "DerivedKeysSetting::%s_%"PRIu32"_%"PRIu32"_%s_%s",
                   keyed_base ? "keyed" : "keyless", levels, key_level, dks_use_names[use], g_dks_allow ? "on" : "off");
  dds_dynamic_type_t chain[3];
  assert (levels >= 2 && levels <= 3);
  (void) snprintf (name, sizeof (name), "%s::B", prefix);
  chain[0] = dks_struct (name, NULL);
  dks_add (&chain[0], DDS_DYNAMIC_MEMBER_ID_PRIM (DDS_DYNAMIC_INT32, "a", 0), keyed_base);
  dks_add (&chain[0], DDS_DYNAMIC_MEMBER_ID_PRIM (DDS_DYNAMIC_INT32, "b", 1), false);
  for (uint32_t i = 1; i < levels; i++)
  {
    char m[10], n[10];
    (void) snprintf (name, sizeof (name), "%s::L%"PRIu32, prefix, i);
    (void) snprintf (m, sizeof (m), "m%"PRIu32, i);
    (void) snprintf (n, sizeof (n), "n%"PRIu32, i);
    chain[i] = dks_struct (name, &chain[i - 1]);
    dks_add (&chain[i], DDS_DYNAMIC_MEMBER_ID_PRIM (DDS_DYNAMIC_INT32, m, 2 * i), key_level == i);
    dks_add (&chain[i], DDS_DYNAMIC_MEMBER_ID_PRIM (DDS_DYNAMIC_INT32, n, 2 * i + 1), false);
  }
  dds_dynamic_type_t *top = &chain[levels - 1], outer, other = { .ret = DDS_RETCODE_OK };
  bool have_outer = true, have_other = false;
  (void) snprintf (name, sizeof (name), "%s::O", prefix);
  switch (use)
  {
    case DKS_TOP:
      have_outer = false;
      break;
    case DKS_KEY_MEMBER:
    case DKS_MEMBER:
      outer = dks_struct (name, NULL);
      dks_add (&outer, DDS_DYNAMIC_MEMBER_ID_PRIM (DDS_DYNAMIC_INT32, "id", 0), true);
      dks_add (&outer, DDS_DYNAMIC_MEMBER_ID (dds_dynamic_type_ref (top), "o", 1), use == DKS_KEY_MEMBER);
      break;
    case DKS_ELEMENT: {
      char seqname[150];
      (void) snprintf (seqname, sizeof (seqname), "%s::S", prefix);
      dds_dynamic_type_t seq = dds_dynamic_type_create (g_dks_participant, (dds_dynamic_type_descriptor_t) {
        .kind = DDS_DYNAMIC_SEQUENCE, .name = seqname, .element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (top)) });
      CU_ASSERT_EQ_FATAL (seq.ret, DDS_RETCODE_OK);
      outer = dks_struct (name, NULL);
      dks_add (&outer, DDS_DYNAMIC_MEMBER_ID_PRIM (DDS_DYNAMIC_INT32, "id", 0), true);
      dks_add (&outer, DDS_DYNAMIC_MEMBER_ID (seq, "s", 1), false);
      break;
    }
    case DKS_CASE: {
      char unionname[150];
      (void) snprintf (unionname, sizeof (unionname), "%s::U", prefix);
      other = dds_dynamic_type_create (g_dks_participant, (dds_dynamic_type_descriptor_t) {
        .kind = DDS_DYNAMIC_UNION, .name = unionname, .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32) });
      CU_ASSERT_EQ_FATAL (other.ret, DDS_RETCODE_OK);
      have_other = true;
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&other, DDS_DYNAMIC_UNION_MEMBER_ID (dds_dynamic_type_ref (top), "d", 1, 1, ((int32_t[]) { 1 }))), DDS_RETCODE_OK);
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&other, DDS_DYNAMIC_UNION_MEMBER_ID_PRIM (DDS_DYNAMIC_INT32, "x", 2, 1, ((int32_t[]) { 2 }))), DDS_RETCODE_OK);
      outer = dks_struct (name, NULL);
      dks_add (&outer, DDS_DYNAMIC_MEMBER_ID_PRIM (DDS_DYNAMIC_INT32, "id", 0), true);
      dks_add (&outer, DDS_DYNAMIC_MEMBER_ID (dds_dynamic_type_ref (&other), "u", 1), false);
      break;
    }
  }
  const dds_return_t rc = dks_create_topic (have_outer ? &outer : top);
  tprintf ("%s: %s\n", prefix, dds_strretcode (rc));
  if (have_outer)
    dds_dynamic_type_unref (&outer);
  if (have_other)
    dds_dynamic_type_unref (&other);
  for (uint32_t i = 0; i < levels; i++)
    dds_dynamic_type_unref (&chain[i]);
  return rc;
}

static void dks_check_instances (const dds_topic_descriptor_t *desc, const void *s0, const void *s_same, const void *s_other)
{
  char topic_name[MAX_NAME_SIZE];
  create_unique_topic_name ("ddsc_topic_derived_keys", topic_name, sizeof (topic_name));
  const dds_entity_t tp = dds_create_topic (g_dks_participant, desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp, 0);
  const dds_entity_t wr = dds_create_writer (g_dks_participant, tp, NULL, NULL);
  CU_ASSERT_GT_FATAL (wr, 0);
  dds_instance_handle_t h0, h_same, h_other;
  CU_ASSERT_EQ_FATAL (dds_register_instance (wr, &h0, s0), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_register_instance (wr, &h_same, s_same), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_register_instance (wr, &h_other, s_other), DDS_RETCODE_OK);
  CU_ASSERT_EQ (h0, h_same);
  CU_ASSERT_NEQ (h0, h_other);
  CU_ASSERT_EQ (dds_delete (tp), DDS_RETCODE_OK);
}

struct dks_warning_count {
  const char *type_name;
  ddsrt_atomic_uint32_t warnings;
};

static void dks_warning_logsink (void *varg, const dds_log_data_t *msg)
{
  struct dks_warning_count *arg = varg;
  if ((msg->priority & DDS_LC_WARNING) && strstr (msg->message, "Compatibility/AllowDerivedKeys") &&
      strstr (msg->message, "7.2.2.4.5") && strstr (msg->message, arg->type_name))
    ddsrt_atomic_inc32 (&arg->warnings);
}

static void ddsc_topic_derived_keys_setting (void)
{
  const dds_return_t refused = g_dks_allow ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER;

  /* #pragma keylist D b, with b a member of D: as @key */
  {
    char topic_name[MAX_NAME_SIZE];
    create_unique_topic_name ("ddsc_topic_derived_keys", topic_name, sizeof (topic_name));
    const dds_entity_t tp = dds_create_topic (g_dks_participant, &PK_D_desc, topic_name, NULL, NULL);
    if (!g_dks_allow)
      CU_ASSERT_EQ (tp, DDS_RETCODE_BAD_PARAMETER);
    else
    {
      CU_ASSERT_GT_FATAL (tp, 0);
      CU_ASSERT_EQ (dds_delete (tp), DDS_RETCODE_OK);
      const PK_D s0 = { .parent = { .a = 1 }, .b = 2, .c = 3 };
      const PK_D s_same = { .parent = { .a = 4 }, .b = 2, .c = 5 };
      const PK_D s_other = { .parent = { .a = 1 }, .b = 6, .c = 3 };
      dks_check_instances (&PK_D_desc, &s0, &s_same, &s_other);
    }
  }

  /* #pragma keylist D a, with a a member of the base: D declares no key */
  {
    const PK2_D s0 = { .parent = { .a = 1 }, .b = 2, .c = 3 };
    const PK2_D s_same = { .parent = { .a = 1 }, .b = 4, .c = 5 };
    const PK2_D s_other = { .parent = { .a = 6 }, .b = 2, .c = 3 };
    dks_check_instances (&PK2_D_desc, &s0, &s_same, &s_other);
  }

  /* Through a typedef, as an array element, in a recursive type, in a union
     in an ordinary member, and as the base of a struct without keys of its
     own; and the same places for a derived struct without keys of its own */
  {
    static const dds_topic_descriptor_t *with[] = {
      &DKS_OAlias_desc, &DKS_OArr_desc, &DKS_OArrT_desc, &DKS_R_desc, &DKS_OX_desc,
      &DKS_OUX_desc, &DKS_NUX_desc, &DKS_RX_desc
    };
    static const dds_topic_descriptor_t *without[] = { &DKS0_ON_desc, &DKS0_R_desc };
    for (size_t i = 0; i < sizeof (with) / sizeof (with[0]) + sizeof (without) / sizeof (without[0]); i++)
    {
      const bool has_dk = i < sizeof (with) / sizeof (with[0]);
      const dds_topic_descriptor_t *desc = has_dk ? with[i] : without[i - sizeof (with) / sizeof (with[0])];
      char topic_name[MAX_NAME_SIZE];
      create_unique_topic_name ("ddsc_topic_derived_keys", topic_name, sizeof (topic_name));
      /* twice: the warning is given once, the refusal every time */
      struct dks_warning_count count = { .type_name = desc->m_typename };
      ddsrt_atomic_st32 (&count.warnings, 0);
      dds_set_log_sink (dks_warning_logsink, &count);
      for (int k = 0; k < 2; k++)
      {
        const dds_entity_t tp = dds_create_topic (g_dks_participant, desc, topic_name, NULL, NULL);
        tprintf ("%s: %s\n", desc->m_typename, (tp > 0) ? "ok" : dds_strretcode (tp));
        if (has_dk && !g_dks_allow)
          CU_ASSERT_EQ (tp, DDS_RETCODE_BAD_PARAMETER);
        else
        {
          CU_ASSERT_GT (tp, 0);
          if (tp > 0)
            CU_ASSERT_EQ (dds_delete (tp), DDS_RETCODE_OK);
        }
      }
      dds_set_log_sink (NULL, NULL);
      CU_ASSERT_EQ (ddsrt_atomic_ld32 (&count.warnings), (has_dk && !g_dks_allow) ? 1u : 0u);
    }
  }

  for (enum dks_use use = DKS_TOP; use <= DKS_CASE; use++)
  {
    for (int keyed_base = 0; keyed_base <= 1; keyed_base++)
    {
      /* key at the top of a two- and a three-level chain, and in the middle */
      CU_ASSERT_EQ (dks_check (keyed_base, 2, 1, use), refused);
      CU_ASSERT_EQ (dks_check (keyed_base, 3, 2, use), refused);
      CU_ASSERT_EQ (dks_check (keyed_base, 3, 1, use), refused);
    }
    /* No key members in the derived structs: always fine */
    CU_ASSERT_EQ (dks_check (true, 2, 0, use), DDS_RETCODE_OK);
    CU_ASSERT_EQ (dks_check (true, 3, 0, use), DDS_RETCODE_OK);
    CU_ASSERT_EQ (dks_check (false, 3, 0, use), DDS_RETCODE_OK);
  }
}

CU_Test(ddsc_topic, derived_keys_setting_off, .init = ddsc_topic_derived_keys_off_init, .fini = ddsc_topic_derived_keys_fini)
{
  ddsc_topic_derived_keys_setting ();
}

CU_Test(ddsc_topic, derived_keys_setting_on, .init = ddsc_topic_derived_keys_on_init, .fini = ddsc_topic_derived_keys_fini)
{
  ddsc_topic_derived_keys_setting ();
}
#endif
