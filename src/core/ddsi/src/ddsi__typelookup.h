// Copyright(c) 2006 to 2022 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#ifndef DDSI__TYPELOOKUP_H
#define DDSI__TYPELOOKUP_H

#include "dds/features.h"

#include <stdint.h>
#include "dds/ddsrt/time.h"
#include "dds/ddsrt/hopscotch.h"
#include "dds/ddsrt/mh3.h"
#include "dds/ddsi/ddsi_serdata.h"
#include "dds/ddsi/ddsi_sertype.h"
#include "dds/ddsi/ddsi_xqos.h"
#include "dds/ddsi/ddsi_xt_typeinfo.h"
#include "dds/ddsi/ddsi_xt_typelookup.h"
#include "dds/ddsi/ddsi_typelib.h"

#if defined (__cplusplus)
extern "C" {
#endif

struct ddsi_guid;
struct ddsi_domaingv;
struct ddsi_thread_state;
struct ddsi_xpack;
struct ddsi_participant;
struct ddsi_receiver_state;
struct ddsi_serdata;
struct ddsi_sertype;
struct ddsi_type;
struct ddsi_generic_proxy_endpoint;
enum ddsi_type_include_deps;

/**
 * @component type_lookup
 *
 * Send a type lookup request message in order to request type information for the
 * provided type identifier.
 */
bool ddsi_tl_request_type (struct ddsi_domaingv * const gv, const ddsi_typeid_t *type_id, const ddsi_guid_t *proxypp_guid, enum ddsi_type_include_deps deps);

/**
 * @component type_lookup
 *
 * Construct a getTypes request for a type and, with DDSI_TYPE_INCLUDE_DEPS,
 * its unresolved dependencies, and mark those types as requested. A type that
 * is a member of a strongly connected component is requested by the
 * component's SCCIdentifier (scc_index 0), once per component (XTypes 1.3
 * 7.6.3.3.4.2). Must be called with the type library lock held.
 *
 * @param[in] gv domain
 * @param[out] request the request; the caller frees the type id buffer
 *   with ddsrt_free
 * @param[in] wr_guid GUID of the type lookup request writer
 * @param[in] proxypp_guid GUID of the participant addressed, or NULL
 * @param[in] type the type to request
 * @param[in] resolve_deps whether to include the unresolved dependencies
 * @returns the number of type ids in the request, or a negative error code
 */
dds_return_t ddsi_tl_build_getTypes_request (struct ddsi_domaingv * const gv, DDS_Builtin_TypeLookup_Request *request, const ddsi_guid_t *wr_guid, const ddsi_guid_t *proxypp_guid, struct ddsi_type *type, enum ddsi_type_include_deps resolve_deps);

/**
 * @component type_lookup
 *
 * Handle an incoming type lookup request message. For all types requested
 * that are known in this node, the serialized sertype is send in a type
 * lookup reply message. In case none of the requested types is known,
 * an empty reply message will be sent.
 */
void ddsi_tl_handle_request (struct ddsi_domaingv *gv, struct ddsi_serdata *sample_common);

/**
 * @component type_lookup
 *
 * Collect the TypeObjects for the types in a getTypes request that are known
 * in this node. An SCC member or SCCIdentifier (scc_index 0) gets the
 * TypeObjects of all members of its component, keyed by their member ids,
 * provided all of them are known; otherwise the id is left out. Unknown ids
 * are left out as well.
 *
 * @param[in] gv domain
 * @param[in] type_ids the requested type identifiers
 * @param[out] types the pairs for the reply, to be freed using
 *   ddsi_tl_getTypes_reply_fini; empty on failure
 * @returns DDS_RETCODE_OK, or DDS_RETCODE_OUT_OF_RESOURCES
 */
dds_return_t ddsi_tl_build_getTypes_reply (struct ddsi_domaingv *gv, const dds_sequence_DDS_XTypes_TypeIdentifier *type_ids, struct DDS_XTypes_TypeIdentifierTypeObjectPairSeq *types);

/**
 * @component type_lookup
 *
 * Free the contents of the pairs constructed by ddsi_tl_build_getTypes_reply.
 */
void ddsi_tl_getTypes_reply_fini (struct DDS_XTypes_TypeIdentifierTypeObjectPairSeq *types);

/**
 * @component type_lookup
 *
 * Add type information from a type lookup reply to the type library.
 */
void ddsi_tl_add_types (struct ddsi_domaingv *gv, const DDS_Builtin_TypeLookup_Reply *reply, struct ddsi_generic_proxy_endpoint ***gpe_match_upd, uint32_t *n_match_upd);

/**
 * @component type_lookup
 *
 * Handle an incoming type lookup reply message. The sertypes from this
 * reply are registered in the local type administation and referenced
 * from the corresponding proxy endpoints.
 */
void ddsi_tl_handle_reply (struct ddsi_domaingv *gv, struct ddsi_serdata *sample_common);

#if defined (__cplusplus)
}
#endif

#endif /* DDSI__TYPELOOKUP_H */
