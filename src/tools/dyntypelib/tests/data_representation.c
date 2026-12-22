/*
 * Copyright(c) 2026 ZettaScale Technology and others
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License v. 2.0 which is available at
 * http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
 * v. 1.0 which is available at
 * http://www.eclipse.org/org/documents/edl-v10.php.
 *
 * SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause
 */

#include <stdio.h>
#include <string.h>

#include "CUnit/Test.h"
#include "dyntypelib.h"

/* Loads data_repr_set.xml with REPR (data_repr_unset.xml if NULL) into a new
   type library, expecting it to succeed if OK, or else to fail because the
   registration of S fails; returns the library, NULL if it failed */
static struct dyntypelib *load (dds_entity_t participant, const char *repr, bool ok)
{
  struct dyntypelib *dtl = dtl_new (participant);
  char var[64];
  (void) snprintf (var, sizeof (var), "REPR=%s", repr ? repr : "");
  const char *vars[] = { var, NULL };
  struct dyntypelib_error err = { .errmsg = "" };
  const char *file = repr ? DYNTYPELIB_TEST_DATA_DIR "/data_repr_set.xml" : DYNTYPELIB_TEST_DATA_DIR "/data_repr_unset.xml";
  const dds_return_t ret = dtl_add_xml_type_library_with_vars (dtl, file, vars, &err);
  CU_ASSERT_EQ (ret == DDS_RETCODE_OK, ok);
  if (ret != DDS_RETCODE_OK)
  {
    CU_ASSERT_NEQ (strstr (err.errmsg, "dynamic_type_register ::DataRepr::S failed: Precondition Not Met"), NULL);
    dtl_free (dtl);
    return NULL;
  }
  return dtl;
}

/* The data representations a topic descriptor for S restricts topics to,
   UINT32_MAX if it does not restrict them */
static uint32_t allowed (dds_entity_t participant, struct dyntypelib *dtl)
{
  const struct dyntype *t = dtl_lookup_typename (dtl, "::DataRepr::S");
  CU_ASSERT_NEQ_FATAL (t, NULL);
  dds_topic_descriptor_t *desc;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, participant, t->typeinfo, 0, &desc), DDS_RETCODE_OK);
  const uint32_t a = (desc->m_flagset & DDS_TOPIC_RESTRICT_DATA_REPRESENTATION) ? desc->restrict_data_representation : UINT32_MAX;
  dds_delete_topic_descriptor (desc);
  return a;
}

/* Type libraries loaded into one domain can define identical types only if
   they allow the same data representations, also if one of them allows all
   by not restricting them; once no library has the type, another can define
   it with other ones */
CU_Test (dyntypelib, data_representation_shared_type)
{
  dds_entity_t participant = dds_create_participant (DDS_DOMAIN_DEFAULT, NULL, NULL);
  CU_ASSERT_GT_FATAL (participant, 0);

  struct dyntypelib *a = load (participant, "xcdr2", true);
  CU_ASSERT_NEQ_FATAL (a, NULL);
  CU_ASSERT_EQ (allowed (participant, a), DDS_DATA_REPRESENTATION_FLAG_XCDR2);
  struct dyntypelib *b = load (participant, "xcdr2", true);
  CU_ASSERT_NEQ_FATAL (b, NULL);
  CU_ASSERT_EQ (allowed (participant, b), DDS_DATA_REPRESENTATION_FLAG_XCDR2);
  CU_ASSERT_EQ (load (participant, "xcdr", false), NULL);
  CU_ASSERT_EQ (load (participant, NULL, false), NULL);
  CU_ASSERT_EQ (allowed (participant, a), DDS_DATA_REPRESENTATION_FLAG_XCDR2);
  dtl_free (b);
  dtl_free (a);

  struct dyntypelib *c = load (participant, NULL, true);
  CU_ASSERT_NEQ_FATAL (c, NULL);
  CU_ASSERT_EQ (allowed (participant, c), UINT32_MAX);
  CU_ASSERT_EQ (load (participant, "xcdr2", false), NULL);
  dtl_free (c);

  CU_ASSERT_EQ (dds_delete (participant), DDS_RETCODE_OK);
}
