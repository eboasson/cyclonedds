// Copyright(c) 2006 to 2020 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#ifndef DDSI__TCP_H
#define DDSI__TCP_H

#include "dds/ddsi/ddsi_tran.h"
#include "dds/ddsrt/time.h"

#if defined (__cplusplus)
extern "C" {
#endif

struct ddsi_domaingv;

/** @brief Return the first receive deadline and take the corresponding timer if it is due.
 * Called only by the domain's TCP receiver. A non-null output transfers a
 * reference to the caller, just like a connection returned by the waitset.
 * @component tcp_transport */
ddsrt_mtime_t ddsi_tcp_next_read_deadline (struct ddsi_tran_factory *factory, struct ddsi_tran_conn **due);

/** @component tcp_transport */
int ddsi_tcp_init (struct ddsi_domaingv *gv);

#if defined (__cplusplus)
}
#endif

#endif /* DDSI__TCP_H */
