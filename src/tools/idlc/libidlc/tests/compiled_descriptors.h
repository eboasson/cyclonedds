// Copyright(c) 2026 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#ifndef COMPILED_DESCRIPTORS_H
#define COMPILED_DESCRIPTORS_H

#include "dds/dds.h"

/* The topic descriptors that idlc generated for IDL files in the tree and
   the C compiler compiled into the test, with the IDL file of each, as
   compiled_descriptors.cmake lists them; terminated by a null entry */
struct compiled_descriptor {
  const char *idl;
  const dds_topic_descriptor_t *desc;
};

extern const struct compiled_descriptor compiled_descriptors[];

#endif
