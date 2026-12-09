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

#ifndef XMLTYPE_CHECK_H
#define XMLTYPE_CHECK_H

#include "dds/dds.h"

struct dyntype;
struct dyntypelib;

/* A zero policy requests a match. Otherwise both endpoints must report the
   requested incompatible QoS policy. */
bool xmltype_check_match (dds_entity_t ws, dds_entity_t wr, dds_entity_t rd, uint32_t expected_policy);
/* With a control timestamp, this must be the only valid sample retained
   from the two writes. DDS_TIME_INVALID selects a single sample check. */
bool xmltype_check_sample (struct dyntypelib *dtl, dds_entity_t ws, dds_entity_t rd, const struct dyntype *rdtype, const void *expected, dds_time_t control_timestamp);

struct xmltype_instance {
  const char *label;
  dds_instance_handle_t writer, reader;
};

/* Call after each write with the original sample, using the same type at
   both endpoints. Store this observation in instances[index] and compare
   it to the preceding observations. Labels remain owned by the caller. */
bool xmltype_check_identity (struct dyntypelib *dtl, dds_entity_t ws, dds_entity_t wr, dds_entity_t rd, const struct dyntype *type, const void *sample, struct xmltype_instance *instances, size_t index, const char *label);

#endif
