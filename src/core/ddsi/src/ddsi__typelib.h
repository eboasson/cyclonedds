// Copyright(c) 2006 to 2022 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#ifndef DDSI__TYPELIB_H
#define DDSI__TYPELIB_H

#include "dds/features.h"

#include <stdbool.h>
#include <stdint.h>
#include "dds/ddsrt/static_assert.h"
#include "dds/ddsrt/avl.h"
#include "dds/ddsi/ddsi_guid.h"
#include "dds/ddsi/ddsi_typewrap.h"
#include "dds/ddsi/ddsi_xt_typemap.h"
#include "dds/ddsi/ddsi_sertype.h"
#include "dds/ddsi/ddsi_typelib.h"

#if defined (__cplusplus)
extern "C" {
#endif

extern const ddsrt_avl_treedef_t ddsi_typelib_treedef;
extern const ddsrt_avl_treedef_t ddsi_typedeps_treedef;
extern const ddsrt_avl_treedef_t ddsi_typedeps_reverse_treedef;

const ddsrt_avl_treedef_t *ddsi_get_typelib_treedef (void);
const ddsrt_avl_treedef_t *ddsi_get_typedeps_treedef (void);
const ddsrt_avl_treedef_t *ddsi_get_typedeps_reverse_treedef (void);

struct ddsi_domaingv;
struct ddsrt_hh;
struct ddsi_sertype;
struct ddsi_type;
struct ddsi_type_pair;
struct ddsi_generic_proxy_endpoint;
enum ddsi_type_include_deps;

struct ddsi_type_match_updates {
  struct ddsi_generic_proxy_endpoint **endpoints;
  uint32_t count;
};

enum ddsi_type_state {
  DDSI_TYPE_UNRESOLVED,
  DDSI_TYPE_REQUESTED,
  DDSI_TYPE_PARTIAL_RESOLVED,
  DDSI_TYPE_RESOLVED,
  DDSI_TYPE_INVALID,
  DDSI_TYPE_CONSTRUCTING,
  DDSI_TYPE_COMPLETING,
  DDSI_TYPE_REPLACED
};

#ifndef NDEBUG
/** @component type_system */
void ddsi_typelib_dump_if_not_empty (struct ddsi_domaingv *gv)
  ddsrt_nonnull_all;
#endif

/** @component type_system */
struct ddsrt_hh *ddsi_type_visit_new (void)
  ddsrt_attribute_warn_unused_result;

/** @component type_system */
void ddsi_type_visit_free (struct ddsrt_hh *visited)
  ddsrt_nonnull_all;

/** @component type_system */
bool ddsi_type_visit_seen (struct ddsrt_hh *visited, const struct ddsi_type *type)
  ddsrt_nonnull_all;

/**
 * Registers dep_type_id as a dependency of src_type_id.
 *
 * On success, *dst_dep_type is a referenced dependency type.
 * @component type_system
 */
dds_return_t ddsi_type_register_dep (struct ddsi_domaingv *gv, const ddsi_typeid_t *src_type_id, struct ddsi_type **dst_dep_type, const struct DDS_XTypes_TypeIdentifier *dep_type_id)
  ddsrt_nonnull_all;

/** @component type_system */
void ddsi_type_ref_locked (struct ddsi_domaingv *gv, struct ddsi_type **type, const struct ddsi_type *src);

/** @component type_system */
void ddsi_type_replace_locked (struct ddsi_domaingv *gv, struct ddsi_type *type, const struct ddsi_type *replacement);

/** @component type_system */
void ddsi_type_canonicalize_locked (struct ddsi_domaingv *gv, struct ddsi_type **type);

/** @component type_system */
void ddsi_type_ref_dep_locked (struct ddsi_domaingv *gv, const struct ddsi_type *owner, struct ddsi_type **type, const struct ddsi_type *src)
  ddsrt_nonnull((1,3,4));

/** @component type_system */
dds_return_t ddsi_type_ref_id_locked (struct ddsi_domaingv *gv, struct ddsi_type **type, const ddsi_typeid_t *type_id);

/**
 * @brief Whether the topic type in type information is an SCCIdentifier
 * @component type_system
 *
 * An SCCIdentifier (scc_index 0) identifies a component of recursive types, not
 * a type (XTypes 1.3 7.3.4.9.3). Logs a warning if it is one.
 *
 * @param[in] gv domain
 * @param[in] type_info type information
 * @param[in] proxy_guid the endpoint for the warning
 * @returns true if the minimal or the complete topic type is an SCCIdentifier
 */
bool ddsi_typeinfo_root_is_scc_identifier (struct ddsi_domaingv *gv, const ddsi_typeinfo_t *type_info, const ddsi_guid_t *proxy_guid);

/** @component type_system */
typedef dds_return_t (*ddsi_type_walk_hash_deps_visit_t) (struct ddsi_domaingv *gv, struct ddsi_type *type, void *arg);

/**
 * @brief Visit the types with a direct hash identifier that a type depends on
 * @component type_system
 *
 * Visits each type that the type refers to, directly or through plain
 * collections, recursively, once, dependencies before the types that refer to
 * them, and calls VISIT for it. It is called for only one member of each
 * strongly connected component. ROOT itself is not visited, but if it is in a
 * component with other members, one of those is. Stops at the first error.
 * Must be called with the type library lock held.
 *
 * @param[in] gv domain
 * @param[in] root the type to visit the dependencies of
 * @param[in] visit the function to call
 * @param[in] arg the argument for VISIT
 * @returns DDS_RETCODE_OK, the error VISIT returned, or an error if a
 *   dependency is not in the type library
 */
dds_return_t ddsi_type_walk_hash_deps_locked (struct ddsi_domaingv *gv, const struct ddsi_type *root, ddsi_type_walk_hash_deps_visit_t visit, void *arg)
  ddsrt_nonnull ((1, 2, 3));

/** @component type_system */
dds_return_t ddsi_type_ref_proxy (struct ddsi_domaingv *gv, struct ddsi_type **type, const ddsi_typeinfo_t *type_info, ddsi_typeid_kind_t kind, const ddsi_guid_t *proxy_guid);

/** @component type_system */
dds_return_t ddsi_type_add_typeobj (struct ddsi_domaingv *gv, struct ddsi_type *type, const struct DDS_XTypes_TypeObject *type_obj)
  ddsrt_attribute_warn_unused_result ddsrt_nonnull_all;

/**
 * Installs verified SCC TypeObjects without acquiring a reference for the caller.
 * The caller must retain a reference keeping the component alive if it needs to
 * use the installed types after this call.
 * @component type_system
 */
dds_return_t ddsi_type_add_scc_typeobjs_locked (
    struct ddsi_domaingv *gv,
    const dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair *pairs,
    const struct DDS_XTypes_TypeIdentifier *type_id,
    bool require_complete,
    bool *complete)
  ddsrt_attribute_warn_unused_result ddsrt_nonnull_all;

/** @component type_system */
dds_return_t ddsi_type_scc_attach_locked (struct ddsi_domaingv *gv, struct ddsi_type *type, const struct DDS_XTypes_StronglyConnectedComponentId *id)
  ddsrt_attribute_warn_unused_result ddsrt_nonnull_all;

/** @component type_system */
dds_return_t ddsi_type_update_state_locked (struct ddsi_domaingv *gv, struct ddsi_type *type) ddsrt_nonnull_all;

/** Retry deferred validation of the retained root and its structural dependencies.
 * The caller holds typelib_lock and stays awake through the matching updates.
 * @component type_system */
dds_return_t ddsi_type_retry_validation_locked (struct ddsi_domaingv *gv, struct ddsi_type *root,
    struct ddsi_generic_proxy_endpoint ***matches, uint32_t *n_matches) ddsrt_nonnull_all;

/** @component type_system */
dds_return_t ddsi_type_get_typeinfo_ser (struct ddsi_domaingv *gv, const struct ddsi_type *type_c, unsigned char **data, uint32_t *sz);


/**
 * @brief Gets the type_info for a complete type
 * @component type_system
 *
 * This functions gets the type information structure for the provided
 * complete type. The provided type should exist in the type library and
 * should be resolved.
 *
 * The corresponding minimal type is calculated from the complete type.  If
 * it is not in the type library, it is added.  For SCC identifiers, the
 * generated minimal component is verified as a whole and materialized so
 * TypeLookup can return the component by its minimal SCC id.  The refcounts
 * for the complete type and the top-level minimal type are incremented by
 * this function.
 *
 * @param gv  domain globals
 * @param type_c  the complete DDSI type
 * @param type_info  the type_info structure to create
 * @param type_m  the minimal DDSI type corresponding to the provided complete type is stored in this variable
 * @return dds_return_t
 */
dds_return_t ddsi_type_get_typeinfo_locked (struct ddsi_domaingv *gv, struct ddsi_type *type_c, struct ddsi_typeinfo *type_info, struct ddsi_type **type_m);

/** @component type_system */
dds_return_t ddsi_type_get_typemap_ser (struct ddsi_domaingv *gv, const struct ddsi_type *type, unsigned char **data, uint32_t *sz);

/** @component type_system */
void ddsi_type_unref_dep_locked (struct ddsi_domaingv *gv, const struct ddsi_type *owner, struct ddsi_type *type)
  ddsrt_nonnull((1));

/** @component type_system */
void ddsi_type_unreg_proxy (struct ddsi_domaingv *gv, struct ddsi_type *type, const ddsi_guid_t *proxy_guid);

/** @component type_system */
void ddsi_type_unref_locked (struct ddsi_domaingv *gv, struct ddsi_type *type);

/** @component type_system */
bool ddsi_type_resolved_locked (struct ddsi_domaingv *gv, const struct ddsi_type *type, enum ddsi_type_include_deps resolved_kind);

/** @component type_system */
void ddsi_type_free (struct ddsi_type *type);

/**
 * @brief Whether the minimal identifier derived from a complete definition is the given one
 * @component type_system
 *
 * The caller holds the type library lock, and TYPE_C and its dependencies
 * are resolved.
 *
 * @param type_c Complete type
 * @param type_id_m Minimal type identifier, e.g. the one a peer announced with it
 * @returns true if they are equal
 */
bool ddsi_type_minimal_id_derives_from_locked (const struct ddsi_type *type_c, const ddsi_typeid_t *type_id_m);


/** @component type_system */
bool ddsi_is_assignable_from (struct ddsi_domaingv *gv, const struct ddsi_type_pair *rd_type_pair, uint32_t rd_resolved, const struct ddsi_type_pair *wr_type_pair, uint32_t wr_resolved, const dds_type_consistency_enforcement_qospolicy_t *tce, enum ddsi_strong_assignability strong_assignability);

/** @component type_system */
const ddsi_typeid_t *ddsi_type_pair_minimal_id (const struct ddsi_type_pair *type_pair);

/** @component type_system */
const ddsi_typeid_t *ddsi_type_pair_complete_id (const struct ddsi_type_pair *type_pair);

/** @component type_system */
ddsi_typeinfo_t *ddsi_type_pair_get_typeinfo (struct ddsi_domaingv *gv, const struct ddsi_type_pair *type_pair);

/** @component type_system */
struct ddsi_type_pair *ddsi_type_pair_init (const ddsi_typeid_t *type_id_minimal, const ddsi_typeid_t *type_id_complete);

/** @component type_system */
void ddsi_type_pair_free (struct ddsi_type_pair *type_pair);
/**
 * @brief Returns the type lookup meta object for the provided type identifier.
 * @component type_system
 *
 * @note The caller of this functions needs to have locked gv->typelib_lock
 */
struct ddsi_type * ddsi_type_lookup_locked (struct ddsi_domaingv *gv, const ddsi_typeid_t *type_id);

/**
 * @component type_system
 * Apply and release the collected matches after unlocking the type library.
 * The calling thread must remain awake until the updates have finished.
 */
void ddsi_type_rematch_endpoints (const struct ddsi_domaingv *gv, struct ddsi_type_match_updates *matches);

/**
 * @component type_system
 *
 * Gets a list of proxy endpoints that are registered for the provided type
 * or for types that (indirectly) depend on this type. The resulting set of
 * endpoints is stored in the gpe_match_upd parameter. The parameter n_match_upd
 * should contain the actual number of entries in gpe_match_upd and will
 * be updated if new entries are added.
 */
void ddsi_type_get_gpe_matches (struct ddsi_domaingv *gv, const struct ddsi_type *type, struct ddsi_generic_proxy_endpoint ***gpe_match_upd, uint32_t *n_match_upd);

#if defined (__cplusplus)
}
#endif

#endif /* DDSI__TYPELIB_H */
