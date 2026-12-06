// Copyright(c) 2006 to 2022 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#ifndef DDSI__PROXY_PARTICIPANT_H
#define DDSI__PROXY_PARTICIPANT_H

#include <assert.h>
#include <string.h>

#include "dds/export.h"
#include "dds/features.h"

#include "dds/ddsrt/atomics.h"
#include "dds/ddsrt/avl.h"
#include "dds/ddsrt/fibheap.h"
#include "dds/ddsi/ddsi_domaingv.h"
#include "dds/ddsi/ddsi_topic.h"
#include "dds/ddsi/ddsi_proxy_participant.h"
#include "ddsi__tran.h"

#if defined (__cplusplus)
extern "C" {
#endif

struct ddsi_lease;
struct ddsi_plist;
struct ddsi_addrset;
struct ddsi_proxy_endpoint_common;
struct ddsi_proxy_writer;

/* A stream carrying SPDP for a participant, protected by participant_set_lock.
   SPDP and stream close notifications run on the built-in delivery queue.
   The GC thread may remove a participant's memberships at any time. */
struct ddsi_spdp_connection {
  ddsrt_avl_node_t node;
  ddsi_conn_id_t id;
  ddsi_locator_t src; /* peer address of the stream */
  struct ddsi_tcp_proxy_participant *pp;
  struct ddsi_spdp_connection **prev;
  struct ddsi_spdp_connection *next;
};

/* Only proxies in a stream domain are allocated with this extension. */
struct ddsi_tcp_proxy_participant {
  struct ddsi_proxy_participant base;
  struct ddsi_spdp_connection *spdp_conns; /* streams carrying SPDP for this participant */
  ddsi_conn_id_t source_route_conn_id; /* stream supplying source-derived return locators */
  ddsi_locator_t source_route;
  ddsrt_mutex_t source_route_lock; /* protects cached endpoint unicast locators on stream transports */
};

static inline struct ddsi_tcp_proxy_participant *ddsi_proxy_participant_as_tcp (struct ddsi_proxy_participant *pp)
{
  assert (pp->e.gv->m_factory->m_stream);
  return (struct ddsi_tcp_proxy_participant *) pp;
}

/* SPDP is not authenticated, and any host that can open a stream can replay
   it. A return route therefore never moves to another host: if a participant
   really moved, its old streams close and it is rediscovered. */
static inline bool ddsi_proxy_participant_route_host_matches (const struct ddsi_tcp_proxy_participant *tcp, const ddsi_locator_t *src)
{
  assert (tcp->source_route_conn_id.v != 0);
  return src->kind == tcp->source_route.kind &&
         memcmp (src->address, tcp->source_route.address, sizeof (src->address)) == 0;
}

extern const ddsrt_avl_treedef_t ddsi_spdp_connections_treedef;

/** @component ddsi_proxy_participant */
int ddsi_update_proxy_participant_plist_locked (struct ddsi_proxy_participant *proxypp, ddsi_seqno_t seq, const struct ddsi_plist *datap, ddsrt_wctime_t timestamp);

/** @component ddsi_proxy_participant */
bool ddsi_proxy_participant_note_connection (struct ddsi_proxy_participant *proxypp, ddsi_conn_id_t conn_id, const ddsi_locator_t *src);

/** @brief Move source-derived return locators to another stream carrying SPDP.
 * @component ddsi_proxy_participant
 * Runs on the built-in delivery queue, which serializes all users of the source route. */
void ddsi_proxy_participant_move_source_route (struct ddsi_tcp_proxy_participant *tcp, ddsi_conn_id_t conn_id, const ddsi_locator_t *src);

/** @component ddsi_proxy_participant */
bool ddsi_proxy_participant_has_connection (const struct ddsi_proxy_participant *pp, ddsi_conn_id_t id);

/** @brief Check on the discovery queue that every user of old_id has moved to keep_id.
 * @component ddsi_proxy_participant */
bool ddsi_proxy_participants_can_drop_connection (struct ddsi_domaingv *gv, ddsi_conn_id_t old_id, ddsi_conn_id_t keep_id);

/** @component ddsi_proxy_participant */
void ddsi_purge_proxy_participants (struct ddsi_domaingv *gv, ddsi_conn_id_t conn_id);

/** @component ddsi_proxy_participant */
dds_return_t ddsi_ref_proxy_participant_begin (struct ddsi_proxy_participant *proxypp, struct ddsi_proxy_endpoint_common *c)
  ddsrt_attribute_warn_unused_result ddsrt_nonnull_all;

/** @component ddsi_proxy_participant */
dds_return_t ddsi_ref_proxy_participant_complete (struct ddsi_proxy_participant *proxypp)
  ddsrt_attribute_warn_unused_result ddsrt_nonnull_all;

/** @component ddsi_proxy_participant */
void ddsi_unref_proxy_participant (struct ddsi_proxy_participant *proxypp, struct ddsi_proxy_endpoint_common *c)
  ddsrt_nonnull ((1));

/** @component ddsi_proxy_participant */
void ddsi_proxy_participant_add_pwr_lease_locked (struct ddsi_proxy_participant * proxypp, const struct ddsi_proxy_writer * pwr);

/** @component ddsi_proxy_participant */
void ddsi_proxy_participant_remove_pwr_lease_locked (struct ddsi_proxy_participant * proxypp, struct ddsi_proxy_writer * pwr);

/* To create or delete a new proxy participant: "guid" MUST have the
   pre-defined participant entity id. Unlike ddsi_delete_participant (),
   deleting a proxy participant will automatically delete all its
   readers & writers. Delete removes the participant from a hash table
   and schedules the actual deletion.

   TODO: what about proxy participants without built-in endpoints?
*/


/** @component ddsi_proxy_participant */
int ddsi_delete_proxy_participant_by_guid (struct ddsi_domaingv *gv, const struct ddsi_guid *guid, ddsrt_wctime_t timestamp, bool lease_expired);

#if defined (__cplusplus)
}
#endif

#endif /* DDSI__PROXY_PARTICIPANT_H */
