// Copyright(c) 2026 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#ifndef TEST_TYPEWRAP_COMMON_H
#define TEST_TYPEWRAP_COMMON_H

#include <stdbool.h>
#include <stdint.h>
#include "dds/dds.h"
#include "dds/ddsi/ddsi_domaingv.h"
#include "ddsi__typewrap.h"
#include "ddsi__xt_impl.h"

/* Support for the ddsc_typewrap tests, which are spread over several files */

/* Run in isolation so we can check the type library state in the test. */
#define TYPEWRAP_CONFIG "<Discovery><Tag>ddsc_typewrap_${CYCLONEDDS_PID}</Tag></Discovery>"

extern dds_entity_t typewrap_domain, typewrap_participant;

/* CONFIG_FRAGMENT is a configuration that includes TYPEWRAP_CONFIG */
void typewrap_init_with_config (const char *config_fragment);
void typewrap_init (void);
void typewrap_fini (void);

void init_test_hash_id (ddsi_typeid_t *typeid, uint8_t discriminator);

/* These set up a type for direct calls to the assignability check, without
   registering it in the type library */
void init_assignability_struct (struct ddsi_type *type, uint8_t id, DDS_XTypes_StructTypeFlag flags,
    uint32_t n_members, struct xt_struct_member *members);
void init_assignability_sequence (struct ddsi_type *seq, struct ddsi_type *element, uint8_t bound, bool minimal);

/* Gives an aggregate set up for a direct call its minimal identifier, which
   it computes from the identifiers of the member types */
void refresh_minimal_struct_id (struct ddsi_type *type);

#endif /* TEST_TYPEWRAP_COMMON_H */
