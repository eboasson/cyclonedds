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
#include "dds/ddsrt/heap.h"
#include "dds/ddsi/ddsi_domaingv.h"
#include "ddsi__typewrap.h"
#include "ddsi__xt_impl.h"
#include "test_util.h"
#include "typewrap_common.h"

dds_entity_t typewrap_domain = 0, typewrap_participant = 0;

void typewrap_init_with_config (const char *config_fragment)
{
  char *config = test_config_from_env (config_fragment, 0);
  typewrap_domain = dds_create_domain (0, config);
  ddsrt_free (config);
  CU_ASSERT_GEQ_FATAL (typewrap_domain, 0);
  typewrap_participant = dds_create_participant (0, NULL, NULL);
  CU_ASSERT_GEQ_FATAL (typewrap_participant, 0);
}

void typewrap_init (void)
{
  typewrap_init_with_config (TYPEWRAP_CONFIG);
}

void typewrap_fini (void)
{
  dds_return_t ret = dds_delete (typewrap_participant);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_delete (typewrap_domain);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
}

void init_test_hash_id (ddsi_typeid_t *typeid, uint8_t discriminator)
{
  memset (typeid, 0, sizeof (*typeid));
  typeid->x._d = DDS_XTypes_EK_COMPLETE;
  typeid->x._u.equivalence_hash[0] = discriminator;
}

void init_assignability_struct (struct ddsi_type *type, uint8_t id, DDS_XTypes_StructTypeFlag flags,
    uint32_t n_members, struct xt_struct_member *members)
{
  *type = (struct ddsi_type) {
    .refc = 1,
    .xt = { .kind = DDSI_TYPEID_KIND_COMPLETE, ._d = DDS_XTypes_TK_STRUCTURE,
      ._u.structure = { .flags = flags, .members = { .length = n_members, .seq = members } } }
  };
  init_test_hash_id (&type->xt.id, id);
}

void init_assignability_sequence (struct ddsi_type *seq, struct ddsi_type *element, uint8_t bound, bool minimal)
{
  const DDS_XTypes_EquivalenceKind ek = minimal ? DDS_XTypes_EK_MINIMAL : DDS_XTypes_EK_COMPLETE;
  *seq = (struct ddsi_type) {
    .refc = 1,
    .xt = { .kind = minimal ? DDSI_TYPEID_KIND_PLAIN_COLLECTION_MINIMAL : DDSI_TYPEID_KIND_PLAIN_COLLECTION_COMPLETE,
      ._d = DDS_XTypes_TK_SEQUENCE, ._u.seq = { .bound = bound,
        .c = { .ek = ek, .element_flags = DDS_XTypes_TRY_CONSTRUCT1, .element_type = element } },
      .id.x = { ._d = DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL, ._u.seq_sdefn = { .bound = bound,
        .header = { .equiv_kind = ek, .element_flags = DDS_XTypes_TRY_CONSTRUCT1 }, .element_identifier = &element->xt.id.x } } }
  };
}

void refresh_minimal_struct_id (struct ddsi_type *type)
{
  /* The type becomes a minimal definition, as if received, before deriving
     its identifier: the identifier then covers its type flags as they are,
     where one derived from a complete definition would only cover the
     extensibility */
  struct DDS_XTypes_TypeIdentifier id = {0};
  type->xt.kind = DDSI_TYPEID_KIND_MINIMAL;
  ddsi_xt_get_typeid_impl (&type->xt, &id, DDSI_TYPEID_KIND_MINIMAL);
  CU_ASSERT_EQ_FATAL (id._d, DDS_XTypes_EK_MINIMAL);
  type->xt.id.x = id;
}
