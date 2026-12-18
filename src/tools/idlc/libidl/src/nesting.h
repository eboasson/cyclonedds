// Copyright(c) 2026 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#ifndef NESTING_H
#define NESTING_H

#include "idl/processor.h"

/* Reports an error for a type that nests deeper than Cyclone DDS accepts,
   DDS_MAX_TYPE_NESTING_DEPTH, counting the types as in the type objects
   generated for it */
idl_retcode_t
idl_validate_nesting_depth(
  idl_pstate_t *pstate);

#endif /* NESTING_H */
