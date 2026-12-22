// Copyright(c) 2006 to 2022 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#ifndef DDSI__TYPEWRAP_H
#define DDSI__TYPEWRAP_H

#include "dds/features.h"

#include <stdbool.h>
#include <stdint.h>
#include "dds/ddsrt/static_assert.h"
#include "dds/ddsi/ddsi_xqos.h"
#include "dds/ddsi/ddsi_xt_typeinfo.h"
#include "dds/ddsi/ddsi_typewrap.h"

#if defined (__cplusplus)
extern "C" {
#endif

#define XT_FLAG_EXTENSIBILITY_MASK  0x7

#define DDS_XTypes_TRY_CONSTRUCT_INVALID 0
#define DDS_XTypes_TRY_CONSTRUCT_DISCARD DDS_XTypes_TRY_CONSTRUCT1
#define DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT DDS_XTypes_TRY_CONSTRUCT2
#define DDS_XTypes_TRY_CONSTRUCT_TRIM (DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_TRY_CONSTRUCT2)

/* The validator currently rejects recursive paths beyond this size. Use the
   same bound for peer-provided wire SCC arrays so bogus metadata can't demand
   unbounded allocation before validation has a chance to run. */
#define DDSI_TYPE_SCC_MAX_WIRE_TYPES 100u

struct xt_type;
struct ddsi_type;

/** @component xtypes_wrapper */
bool ddsi_type_id_with_deps_equal (const struct DDS_XTypes_TypeIdentifierWithDependencies *a, const struct DDS_XTypes_TypeIdentifierWithDependencies *b, enum ddsi_type_include_deps deps);

/** @component xtypes_wrapper */
const char * ddsi_typekind_descr (unsigned char disc);
void ddsi_xt_get_typeid_impl (const struct xt_type *xt, struct DDS_XTypes_TypeIdentifier *ti, ddsi_typeid_kind_t kind)
  ddsrt_nonnull_all;

/* Erasures for erased minimal identifiers, which leave out differences
   between types that do not matter for strong assignability. Each is
   applied to the minimal type objects from which the identifier is derived,
   at every depth. */
#define DDSI_XT_ERASE_TYPE_FLAGS            1u /**< only the extensibility in struct and union flags */
#define DDSI_XT_ERASE_ALIASES               2u /**< aliases replaced by their related types */
#define DDSI_XT_ERASE_MEMBER_NAMES          4u /**< no name hashes of struct and union members */
#define DDSI_XT_ERASE_UNION_LABEL_ORDER     8u /**< labels of each union member in increasing (signed int32) order */
#define DDSI_XT_ERASE_DEFAULT_MEMBER_LABELS 16u /**< no explicit labels on the default union member */
#define DDSI_XT_ERASE_KEY_MU_FLAGS          32u /**< no key and must-understand flags on struct members and discriminators */

/** @brief The erasures of the relaxed interpretation of strong assignability
 *
 * Where the writer's type is not delimited, XTypes 1.3 requires equal
 * minimal identifiers. The relaxed interpretation compares erased minimal
 * identifiers instead, with the erasures this returns. It is the one
 * definition of that interpretation: two Cyclone participants that both
 * announce it must apply the same erasures.
 *
 * @param[in] tce type consistency enforcement policy of the reader
 * @return erasures (DDSI_XT_ERASE_...), not 0
 * @component xtypes_wrapper */
uint32_t ddsi_xt_relaxed_erasure (const dds_type_consistency_enforcement_qospolicy_t *tce)
  ddsrt_nonnull_all;

/** @brief The minimal identifier of a type with the erasures in ERASE
 *
 * Erased identifiers are derived from the type definitions, also where the
 * type has a stored minimal identifier, and are never published.
 *
 * Received enums and bitmasks contribute their literals and flags in the
 * order of their type objects, as assignability does when
 * Compatibility/AllowUnsortedLiterals is off. With that option on,
 * assignability uses the sorted copies instead, so for such types the
 * result can differ from the identifiers assignability compares.
 *
 * @param[in] xt    type
 * @param[out] ti   erased minimal identifier, set only on success
 * @param[in] erase erasures (DDSI_XT_ERASE_...), not 0
 * @return DDS_RETCODE_OK, or DDS_RETCODE_BAD_PARAMETER if a definition the
 *   identifier depends on is missing
 * @component xtypes_wrapper */
dds_return_t ddsi_xt_get_erased_minimal_typeid_impl (const struct xt_type *xt, struct DDS_XTypes_TypeIdentifier *ti, uint32_t erase)
  ddsrt_nonnull_all;


/** @component xtypes_wrapper */
dds_return_t ddsi_typeobj_get_hash_id (const struct DDS_XTypes_TypeObject *type_obj, ddsi_typeid_t *type_id)
  ddsrt_nonnull_all;

/** @component xtypes_wrapper */
void ddsi_typeobj_get_hash_id_impl (const struct DDS_XTypes_TypeObject *type_obj, struct DDS_XTypes_TypeIdentifier *type_id)
  ddsrt_nonnull_all;

/** @component xtypes_wrapper */
dds_return_t ddsi_typeobj_get_scc_hash (DDS_XTypes_EquivalenceHash hash, const struct DDS_XTypes_TypeObject *type_objects, uint32_t n_type_objects)
  ddsrt_nonnull_all;

/** @component xtypes_wrapper */
dds_return_t ddsi_typeobj_scc_verify_strongly_connected (
    const struct DDS_XTypes_StronglyConnectedComponentId *scc_id,
    const struct DDS_XTypes_TypeIdentifierTypeObjectPair * const *slots)
  ddsrt_nonnull_all;

/** @component xtypes_wrapper */
const char *ddsi_typeobj_get_type_name_impl (const struct DDS_XTypes_TypeObject *type_obj)
  ddsrt_nonnull_all;

/** @component xtypes_wrapper */
dds_return_t ddsi_xt_type_init (struct ddsi_domaingv *gv, struct ddsi_type *type, const ddsi_typeid_t *ti, const ddsi_typeobj_t *to)
  ddsrt_nonnull_all;

/** @component xtypes_wrapper */
dds_return_t ddsi_xt_type_add_typeobj (struct ddsi_domaingv *gv, struct ddsi_type *type, const struct DDS_XTypes_TypeObject *to)
  ddsrt_nonnull_all;

/** @component xtypes_wrapper */
void ddsi_xt_get_typeobject_kind_impl (const struct xt_type *xt, struct DDS_XTypes_TypeObject *to, ddsi_typeid_kind_t kind)
  ddsrt_nonnull_all;

/** @component xtypes_wrapper */
void ddsi_xt_get_typeobject (const struct xt_type *xt, ddsi_typeobj_t *to)
  ddsrt_nonnull_all;

/** @component xtypes_wrapper */
void ddsi_xt_type_fini (struct ddsi_domaingv *gv, struct xt_type *xt, bool include_typeid);

/** @component xtypes_wrapper */
void ddsi_xt_type_fini_owned (struct ddsi_domaingv *gv, const struct ddsi_type *owner, struct xt_type *xt, bool include_typeid)
  ddsrt_nonnull((1,3));

/** @component xtypes_wrapper */

enum ddsi_non_assignability_code {
  DDSI_NONASSIGN_ASSIGNABLE,
  DDSI_NONASSIGN_TYPE_UNRESOLVED,
  DDSI_NONASSIGN_INCOMPATIBLE_TYPE,
  DDSI_NONASSIGN_DIFFERENT_EXTENSIBILITY,
  DDSI_NONASSIGN_WR_TYPE_NOT_DELIMITED,
  DDSI_NONASSIGN_NAME_HASH_DIFFERS,
  DDSI_NONASSIGN_MEMBER_ID_DIFFERS,
  DDSI_NONASSIGN_MISSING_CASE,
  DDSI_NONASSIGN_NUMBER_OF_MEMBERS,
  DDSI_NONASSIGN_KEY_DIFFERS,
  DDSI_NONASSIGN_NO_OVERLAP,
  DDSI_NONASSIGN_STRUCT_MUST_UNDERSTAND,
  DDSI_NONASSIGN_STRUCT_OPTIONAL,
  DDSI_NONASSIGN_STRUCT_MEMBER_MISMATCH,
  DDSI_NONASSIGN_KEY_INCOMPATIBLE,
  DDSI_NONASSIGN_BOUND,
  DDSI_NONASSIGN_LITERAL_VALUE_DIFFERS,
  DDSI_NONASSIGN_LITERAL_NAME_DIFFERS,
  DDSI_NONASSIGN_CASE_MEMBER_DIFFERS,
  DDSI_NONASSIGN_WIDENING,
  DDSI_NONASSIGN_TOO_DEEP,
  DDSI_NONASSIGN_ELEMENT_FRAMING,
  DDSI_NONASSIGN_UNKNOWN
};

#define DDSI_NONASSIGN_REASON_DETAIL_PATH 1u
#define DDSI_NONASSIGN_REASON_PATH_BUFSZ 1024u
#define DDSI_NONASSIGN_REASON_DETAIL_BUFSZ 512u

struct ddsi_non_assignability_reason {
  enum ddsi_non_assignability_code code;
  DDS_XTypes_TypeIdentifier t1_id;
  DDS_XTypes_TypeIdentifier t2_id;
  uint8_t t1_typekind;
  uint8_t t2_typekind;
  uint32_t id;
  /* For WR_TYPE_NOT_DELIMITED in the strict interpretation, with details:
     whether the relaxed interpretation would have accepted the pair */
  bool equal_if_relaxed;
  bool detailed;
  bool path_truncated;
  char path[DDSI_NONASSIGN_REASON_PATH_BUFSZ];
  char detail[DDSI_NONASSIGN_REASON_DETAIL_BUFSZ];
};

bool ddsi_xt_is_assignable_from (struct ddsi_domaingv *gv, const struct xt_type *rd_xt, const struct xt_type *wr_xt, const dds_type_consistency_enforcement_qospolicy_t *tce, enum ddsi_strong_assignability strong_assignability, struct ddsi_non_assignability_reason *reason, uint32_t reason_flags)
  ddsrt_nonnull_all;

/** @component xtypes_wrapper */
dds_return_t ddsi_xt_validate (struct ddsi_domaingv *gv, const struct ddsi_type *type)
  ddsrt_nonnull_all;

/** @brief The size of the memory each validation of a type allocates first
 * For tests that make it run out of memory.
 * @component xtypes_wrapper */
size_t ddsi_xt_validate_context_size (void);

/** @brief Whether to warn about refusing the type T rather than only trace it
 * The first refusal for a type identifier is a warning, later ones are traced.
 * A type without an identifier is always warned about.
 * @component xtypes_wrapper */
bool ddsi_xt_warn_refused_type (struct ddsi_domaingv *gv, const struct xt_type *t)
  ddsrt_nonnull_all;

/** @brief Validate a type, also before all its dependencies are known
 * Sets *DEPTH (if not NULL) to the nesting depth of the type on success, see
 * DDS_MAX_TYPE_NESTING_DEPTH. With missing dependencies, both the verdict
 * and the depth are provisional, but a type found to nest too deep remains
 * invalid, as more definitions can only make it nest deeper.
 * @component xtypes_wrapper */
dds_return_t ddsi_xt_validate_for_resolution (struct ddsi_domaingv *gv, const struct ddsi_type *type, uint32_t *depth)
  ddsrt_nonnull ((1, 2));

/** @brief Validate a type as if it were in a key, also before all its
 * dependencies are known, as ddsi_xt_validate_for_resolution does. On
 * success, it and the types it contains that were found valid in a key are
 * marked so, see ddsi_type::key_validity.
 * @component xtypes_wrapper */
dds_return_t ddsi_xt_validate_key (struct ddsi_domaingv *gv, const struct ddsi_type *type)
  ddsrt_nonnull_all;

/** @brief Uses of a type in the definition of a type that contains it */
#define DDSI_XT_USE_KEY 1u        /**< in the key, if the containing type is a topic type */
#define DDSI_XT_USE_IN_KEY 2u     /**< in the key, if the containing type is in a key */
#define DDSI_XT_USE_DEFINITION 4u /**< its definition is looked at by the checks of the containing type */

/** @brief Function called for a type that T contains directly, with how T uses it */
typedef void (*ddsi_xt_dependency_use_fn) (void *arg, const struct ddsi_type *dep, uint32_t uses);

/** @brief Calls FN for each type that T, a valid type, refers to directly,
 * with DDSI_XT_USE_ flags for how it uses it. FN can be called more than
 * once for a type.
 * @component xtypes_wrapper */
void ddsi_xt_get_dependency_uses (struct ddsi_domaingv *gv, const struct xt_type *t, ddsi_xt_dependency_use_fn fn, void *arg)
  ddsrt_nonnull ((1, 2, 3));

/** @component xtypes_wrapper */
bool ddsi_xt_missing_definition (const struct xt_type *t)
  ddsrt_nonnull_all;

/** @component xtypes_wrapper */
bool ddsi_xt_has_definition (const struct xt_type *t)
  ddsrt_nonnull_all;

/** @component xtypes_wrapper */
void ddsi_xt_copy (struct ddsi_domaingv *gv, struct xt_type *dst, const struct xt_type *src)
  ddsrt_nonnull_all;

/** @component xtypes_wrapper */
void ddsi_xt_get_namehash (DDS_XTypes_NameHash name_hash, const char *name)
  ddsrt_nonnull_all;

/** @brief The position of a try-construct setting, for ddsi_xt_tc_valid_for */
enum ddsi_xt_tc_role {
  DDSI_XT_TC_MEMBER,        /**< struct member or union case */
  DDSI_XT_TC_ELEMENT,       /**< collection element */
  DDSI_XT_TC_DISCRIMINATOR  /**< union discriminator */
};

/** @brief Whether the try-construct setting in FLAGS has a meaning for a value
 * of type T in the given role.
 *
 * Only TRIM is restricted: it applies to strings, sequences and maps, also as
 * the innermost elements of an array, and never to a discriminator. Received
 * types are not checked for this, apart from discriminators: the type builder
 * reads TRIM where it has no meaning as DISCARD.
 *
 * @param[in] t     type of the value; may be NULL for a discriminator
 * @param[in] flags member or element flags holding the try-construct setting
 * @param[in] role  position of the setting
 * @component xtypes_wrapper */
bool ddsi_xt_tc_valid_for (const struct xt_type *t, uint16_t flags, enum ddsi_xt_tc_role role);

#if defined (__cplusplus)
}
#endif

#endif /* DDSI__TYPEWRAP_H */
