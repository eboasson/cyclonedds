// Copyright(c) 2026 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#ifndef DATA_REPRESENTATION_CASES_EXPECTED_H
#define DATA_REPRESENTATION_CASES_EXPECTED_H

/* Expected values for the topic types in data_representation_cases.idl,
   shared by the idlc test, which checks what idlc concludes from the
   instructions it generates, and the ddsc test, which checks the runtime with
   the compiled descriptors.

   The data representation flags are those of dds_public_impl.h and
   idl/tree.h, which are the same. */
#define DRC_XCDR1 (1u << 0)
#define DRC_XML (1u << 1)
#define DRC_XCDR2 (1u << 2)

/* X (type name,
      data representations the descriptor restricts the type to, 0 if it
        does not restrict them,
      data representations the serializer supports for the type,
      whether idlc warns that the C binding cannot encode the type,
      whether idlc warns that a type it contains narrows its representations) */
#define DATA_REPRESENTATION_CASES(X) \
  X (HoldMU,  DRC_XCDR1, DRC_XCDR1 | DRC_XCDR2, false, false) \
  X (HAP,     DRC_XCDR1, DRC_XCDR2,             true,  false) \
  X (XmlOnly, DRC_XML,   DRC_XCDR1 | DRC_XCDR2, true,  false) \
  X (A,       DRC_XCDR1, DRC_XCDR1 | DRC_XCDR2, false, false) \
  X (O,       DRC_XCDR1, DRC_XCDR2,             true,  true) \
  X (SE,      0,         0,                     true,  false) \
  X (AE,      0,         0,                     true,  false) \
  X (ME,      0,         0,                     true,  false) \
  X (ML,      0,         DRC_XCDR1 | DRC_XCDR2, false, false) \
  X (SEA,     0,         DRC_XCDR2,             false, false) \
  X (AEA,     DRC_XCDR1, DRC_XCDR2,             true,  false)

#endif
