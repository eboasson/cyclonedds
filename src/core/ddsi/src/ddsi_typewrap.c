// Copyright(c) 2006 to 2022 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#include <string.h>
#include <stdlib.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include "dds/ddsrt/attributes.h"
#include "dds/features.h"
#include "dds/ddsrt/heap.h"
#include "dds/ddsrt/hopscotch.h"
#include "dds/ddsrt/misc.h"
#include "dds/ddsrt/md5.h"
#include "dds/ddsrt/mh3.h"
#include "dds/ddsrt/string.h"
#include "dds/ddsi/ddsi_domaingv.h"
#include "dds/ddsi/ddsi_xt_typemap.h"
#include "ddsi__typewrap.h"
#include "ddsi__xt_impl.h"
#include "ddsi__typelookup.h"
#include "ddsi__typelib.h"
#include "dds/cdr/dds_cdrstream.h"
#include "dds/ddsc/dds_public_impl.h"

extern inline const struct ddsi_type *ddsi_type_from_xt_type (const struct xt_type *xt);

#define MEMBER_FLAG_COLLECTION_ELEMENT 1u
#define MEMBER_FLAG_STRUCT_MEMBER 2u
#define MEMBER_FLAG_UNION_MEMBER 3u
#define MEMBER_FLAG_UNION_DISC 4u
#define MEMBER_FLAG_ENUM_LITERAL 5u
#define MEMBER_FLAG_ANNOTATION_PARAM 6u
#define MEMBER_FLAG_ALIAS_MEMBER 7u
#define MEMBER_FLAG_BIT_FLAG 8u
#define MEMBER_FLAG_BITSET_MEMBER 9u
/* Validation follows the dependencies of a type depth-first, entering each
   type once outside and at most once in the key, so the path is at most twice
   as long as the longest chain of nested types. A longer one proves that the
   type nests too deep (DDS_MAX_TYPE_NESTING_DEPTH). */
#define XT_VALIDATE_MAX_PATH (2u * (DDS_MAX_TYPE_NESTING_DEPTH + 1u))

/* Bound on the number of nested pairs of types an assignability check
   follows, see xt_is_assignable_from_view */
#define XT_ASSIGNABILITY_MAX_DEPTH (2u * (DDS_MAX_TYPE_NESTING_DEPTH + 1u))
#define XT_NONASSIGN_PATH_HEAD 8u
#define XT_NONASSIGN_PATH_TAIL 24u

static ddsi_typeid_kind_t ddsi_typeid_kind_impl (const struct DDS_XTypes_TypeIdentifier *type_id);
static bool xt_is_non_hash (const struct xt_type *xt);
static void xt_applied_member_annotations_fini (struct xt_applied_member_annotations *ann);
static void xt_applied_type_annotations_fini (struct xt_applied_type_annotations *ann);

enum xt_validate_state {
  XT_VALIDATE_STARTED,
  XT_VALIDATE_VALIDATED
};

enum xt_validate_edge {
  XT_VALIDATE_EDGE_TOP,
  XT_VALIDATE_EDGE_ALIAS,
  XT_VALIDATE_EDGE_AGGREGATE,
  XT_VALIDATE_EDGE_SEQUENCE,
  XT_VALIDATE_EDGE_ARRAY,
  XT_VALIDATE_EDGE_MAP
};

struct xt_validate_node {
  const struct xt_type *type;
  /* Key validation is stricter, so cache validation state separately for it. */
  bool in_key;
  enum xt_validate_state state;
  /* Index in the implicit DFS path; context->path[path_index] is the prefix
     before entering this node. */
  uint32_t path_index;
  /* To be recorded as valid in a key, and the index of the node, see
     xt_validate_record_key_validity */
  bool key_valid;
  uint32_t index;
  /* Nesting depth once validated, see DDS_MAX_TYPE_NESTING_DEPTH. For a member
     of a recursive type, while that is being validated, the depth only
     through dependencies outside it, until component_depth is set. */
  uint32_t depth;
  bool component_depth;
  /* Validated using what is known about it, see xt_validate_summary */
  bool summary;
  /* State in the search for invalid cycles, see xt_validate_cycles */
  uint8_t cycle_mark;
};

/* A type on the path of the search for invalid cycles, and the index of the
   next of its dependencies to follow */
struct xt_validate_cycle_frame {
  struct xt_validate_node *node;
  uint32_t next;
};

struct xt_validate_path_entry {
  uint32_t aggregate;
  uint32_t collection; /* sequences and maps, the collections that can be empty */
  uint32_t indirection;
};

struct xt_validate_context {
  struct ddsrt_hh *types;
  /* path[0] is the empty path. A node entered at depth n writes path[n + 1],
     so XT_VALIDATE_MAX_PATH entered nodes need indices 0..MAX_PATH. */
  struct xt_validate_path_entry path[XT_VALIDATE_MAX_PATH + 1];
  bool allow_recursive_types;
  /* Whether it refused a type for nesting too deep */
  bool too_deep;
  /* Whether it followed a member of a recursive type */
  bool component_seen;
  /* Whether it found a cycle, see xt_validate_cycles */
  bool cycle_seen;
  /* The path of the search for invalid cycles, which most searches do not
     exceed; a longer one is allocated as needed */
  struct xt_validate_cycle_frame cycle_path[XT_VALIDATE_MAX_PATH];
};

/* Key designations matter only in the topic key, where they identify
   instances. The ordinary rules look at them only for the topic types
   themselves (xt_is_assignable_from_struct); every other comparison treats
   a struct or union as XTypes 1.3 7.2.2.4.6 KeyErased would. The key path
   checks that each member of the topic key maps faithfully. */
enum xt_assignability_view {
  XT_ASSIGN_ORDINARY,
  XT_ASSIGN_KEY
};

struct xt_assignability_node {
  const struct xt_type *rd_type;
  const struct xt_type *wr_type;
  enum xt_assignability_view view;
};

enum xt_nonassign_path_kind {
  XT_NONASSIGN_PATH_STRUCT_MEMBER,
  XT_NONASSIGN_PATH_UNION_MEMBER,
  XT_NONASSIGN_PATH_UNION_DISCRIMINATOR,
  XT_NONASSIGN_PATH_SEQUENCE_ELEMENT,
  XT_NONASSIGN_PATH_ARRAY_ELEMENT,
  XT_NONASSIGN_PATH_MAP_KEY,
  XT_NONASSIGN_PATH_MAP_VALUE,
  XT_NONASSIGN_PATH_STRONG
};

struct xt_nonassign_member_ref {
  const struct xt_member_detail *detail;
  uint32_t id;
  uint32_t index;
  bool present;
};

/* A discriminator value, normalised as in struct xt_union_label */
struct xt_nonassign_label {
  int64_t value;
  bool valid;
};

struct xt_nonassign_path {
  const struct xt_nonassign_path *parent;
  enum xt_nonassign_path_kind kind;
  struct xt_nonassign_member_ref rd;
  struct xt_nonassign_member_ref wr;
  struct xt_nonassign_label label;
};

struct xt_typeid_gen_node;

struct xt_typeid_gen_scc {
  /* Strongly-connected components in the TypeObject dependency graph. The
     XTypes SCC TypeIdentifier is only used for recursive components; ordinary
     single-node components still use the normal hash TypeIdentifier. */
  /* Nodes belonging to this component, later sorted into the order used for the
     SCC TypeIdentifier indices and the SCC hash input. */
  struct xt_typeid_gen_node **nodes;
  uint32_t n_nodes;
  /* Discovery order, used only as a deterministic tie-breaker while scheduling
     components for finalization. */
  uint32_t order;
  /* True for multi-node components and for single-node self-loops. */
  bool recursive;
  /* Recursion guard while topologically scheduling SCC dependencies. */
  bool scheduling;
  /* Set once the component has been appended to scc_work. */
  bool scheduled;
};

struct xt_typeid_gen_node {
  /* Hash-identified type with a TypeObject; non-hash types are expanded into
     dependencies and are not represented by nodes. */
  const struct xt_type *type;
  /* Outgoing dependencies to other hash-identified TypeObjects. */
  struct xt_typeid_gen_node **deps;
  uint32_t n_deps;
  uint32_t deps_size;
  /* Cached TypeIdentifier for this node: either a normal hash id or an SCC id. */
  struct DDS_XTypes_TypeIdentifier type_id;
  /* Component assigned by Tarjan. */
  struct xt_typeid_gen_scc *scc;
  /* Tarjan discovery index and lowlink; UINT32_MAX means not visited yet. */
  uint32_t index;
  uint32_t lowlink;
  /* Whether the node is currently on Tarjan's active stack. */
  bool on_stack;
  /* Prevents re-expanding dependencies when the same node is reached again. */
  bool deps_done;
  /* Tracks ownership/validity of type_id for cleanup and reuse. */
  bool type_id_valid;
};

struct xt_typeid_gen_context {
  /* Node lookup by xt_type pointer. */
  struct ddsrt_hh *nodes;
  /* Insertion-ordered node list used to start Tarjan from every component. */
  struct xt_typeid_gen_node **node_seq;
  uint32_t n_nodes;
  uint32_t node_seq_size;
  /* Tarjan active stack. */
  struct xt_typeid_gen_node **stack;
  uint32_t stack_len;
  uint32_t stack_size;
  /* Components in discovery order. */
  struct xt_typeid_gen_scc **sccs;
  uint32_t n_sccs;
  uint32_t sccs_size;
  /* Components in dependency-before-user finalization order. */
  struct xt_typeid_gen_scc **scc_work;
  uint32_t n_scc_work;
  uint32_t scc_work_size;
  /* Whether this run emits minimal or complete identifiers/objects. */
  ddsi_typeid_kind_t kind;
  /* An assignability check can use minimal identifiers already present on
     its operands, including identifiers for types without a definition. */
  bool reuse_minimal_ids;
  /* Set for an assignability check if AllowUnsortedLiterals is set, NULL
     otherwise. Enums and bitmasks that were sorted on import are then emitted
     in sorted order, and a type that depends on one does not reuse a stored
     minimal identifier: the identifiers are those of the sorted equivalent,
     as a local type has it. Caches xt_depends_on_sorted_copy. */
  struct ddsrt_ehh *sorted_copy_memo;
  /* Erasures (DDSI_XT_ERASE_...) for erased minimal identifiers, 0 for
     identifiers that are published. If set, no stored identifier or SCC
     hash is reused: everything is derived from the type definitions. */
  uint32_t erase;
  /* Next Tarjan discovery index. */
  uint32_t next_index;
};

/* Erased minimal identifiers by type, generated on first use; see
   xt_erased_minimal_id */
struct xt_erased_id {
  const struct xt_type *xt;
  bool valid;
  struct DDS_XTypes_TypeIdentifier id;
};

struct xt_erased_ids {
  uint32_t erase;
  /* See xt_typeid_gen_context */
  struct ddsrt_ehh *sorted_copy_memo;
  /* struct xt_erased_id, keyed by xt pointer; NULL until first use */
  struct ddsrt_hh *ids;
};

struct xt_assignability_ids {
  /* Generate minimal identifiers for this graph on first use. */
  const struct xt_type *root;
  struct xt_typeid_gen_context gen;
  bool available;
  /* Shared by the reader and writer side, see xt_typeid_gen_context */
  struct ddsrt_ehh *sorted_copy_memo;
};

struct xt_assignability_context {
  struct ddsrt_ehh *visited;
  struct xt_assignability_ids rd_ids, wr_ids;
  /* The unaliased topic types, whose key identifies instances. Unlike the
     roots in rd_ids/wr_ids, these do not change during the check. */
  const struct xt_type *rd_topic, *wr_topic;
  /* Number of pairs of types being checked, each nested in the previous */
  uint32_t depth;
  /* Interpretation of strong assignability, the same for the whole check */
  enum ddsi_strong_assignability strong_assignability;
  /* Erased minimal identifiers for the relaxed interpretation, also used in
     the strict one to explain a failure if reason details are collected */
  struct xt_erased_ids erased;
  /* Whether the relaxed interpretation would accept the pair for which a
     WR_TYPE_NOT_DELIMITED failure is being reported */
  bool equal_if_relaxed;
  /* Whether the erased identifiers of that pair could not be derived */
  bool erased_unavailable;
  const struct xt_nonassign_path *path;
  struct ddsi_non_assignability_reason *reason;
  bool collect_reason_detail;
};

ddsrt_nonnull_all
void ddsi_typeid_copy_impl (struct DDS_XTypes_TypeIdentifier *dst, const struct DDS_XTypes_TypeIdentifier *src)
{
  dst->_d = src->_d;
  if (src->_d <= DDS_XTypes_TK_STRING16)
    return;
  switch (src->_d)
  {
    case DDS_XTypes_TI_STRING8_SMALL:
    case DDS_XTypes_TI_STRING16_SMALL:
      dst->_u.string_sdefn.bound = src->_u.string_sdefn.bound;
      break;
    case DDS_XTypes_TI_STRING8_LARGE:
    case DDS_XTypes_TI_STRING16_LARGE:
      dst->_u.string_ldefn.bound = src->_u.string_ldefn.bound;
      break;
    case DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL:
      dst->_u.seq_sdefn.header = src->_u.seq_sdefn.header;
      dst->_u.seq_sdefn.bound = src->_u.seq_sdefn.bound;
      dst->_u.seq_sdefn.element_identifier = ddsi_typeid_dup_impl (src->_u.seq_sdefn.element_identifier);
      break;
    case DDS_XTypes_TI_PLAIN_SEQUENCE_LARGE:
      dst->_u.seq_ldefn.header = src->_u.seq_ldefn.header;
      dst->_u.seq_ldefn.bound = src->_u.seq_ldefn.bound;
      dst->_u.seq_ldefn.element_identifier = ddsi_typeid_dup_impl (src->_u.seq_ldefn.element_identifier);
      break;
    case DDS_XTypes_TI_PLAIN_ARRAY_SMALL:
      dst->_u.array_sdefn.header = src->_u.array_sdefn.header;
      dst->_u.array_sdefn.array_bound_seq._length = dst->_u.array_sdefn.array_bound_seq._maximum = src->_u.array_sdefn.array_bound_seq._length;
      if (src->_u.array_sdefn.array_bound_seq._length > 0)
      {
        dst->_u.array_sdefn.array_bound_seq._buffer = ddsrt_memdup (src->_u.array_sdefn.array_bound_seq._buffer, src->_u.array_sdefn.array_bound_seq._length * sizeof (*src->_u.array_sdefn.array_bound_seq._buffer));
        dst->_u.array_sdefn.array_bound_seq._release = true;
      }
      else
        dst->_u.array_sdefn.array_bound_seq._release = false;
      dst->_u.array_sdefn.element_identifier = ddsi_typeid_dup_impl (src->_u.array_sdefn.element_identifier);
      break;
    case DDS_XTypes_TI_PLAIN_ARRAY_LARGE:
      dst->_u.array_ldefn.header = src->_u.array_ldefn.header;
      dst->_u.array_ldefn.array_bound_seq._length = dst->_u.array_ldefn.array_bound_seq._maximum = src->_u.array_ldefn.array_bound_seq._length;
      if (src->_u.array_ldefn.array_bound_seq._length > 0)
      {
        dst->_u.array_ldefn.array_bound_seq._buffer = ddsrt_memdup (src->_u.array_ldefn.array_bound_seq._buffer, src->_u.array_ldefn.array_bound_seq._length * sizeof (*src->_u.array_ldefn.array_bound_seq._buffer));
        dst->_u.array_ldefn.array_bound_seq._release = true;
      }
      else
        dst->_u.array_ldefn.array_bound_seq._release = false;
      dst->_u.array_ldefn.element_identifier = ddsi_typeid_dup_impl (src->_u.array_ldefn.element_identifier);
      break;
    case DDS_XTypes_TI_PLAIN_MAP_SMALL:
      dst->_u.map_sdefn.header = src->_u.map_sdefn.header;
      dst->_u.map_sdefn.bound = src->_u.map_sdefn.bound;
      dst->_u.map_sdefn.element_identifier = ddsi_typeid_dup_impl (src->_u.map_sdefn.element_identifier);
      dst->_u.map_sdefn.key_flags = src->_u.map_sdefn.key_flags;
      dst->_u.map_sdefn.key_identifier = ddsi_typeid_dup_impl (src->_u.map_sdefn.key_identifier);
      break;
    case DDS_XTypes_TI_PLAIN_MAP_LARGE:
      dst->_u.map_ldefn.header = src->_u.map_ldefn.header;
      dst->_u.map_ldefn.bound = src->_u.map_ldefn.bound;
      dst->_u.map_ldefn.element_identifier = ddsi_typeid_dup_impl (src->_u.map_ldefn.element_identifier);
      dst->_u.map_ldefn.key_flags = src->_u.map_ldefn.key_flags;
      dst->_u.map_ldefn.key_identifier = ddsi_typeid_dup_impl (src->_u.map_ldefn.key_identifier);
      break;
    case DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT:
      dst->_u.sc_component_id.sc_component_id = src->_u.sc_component_id.sc_component_id;
      dst->_u.sc_component_id.scc_length = src->_u.sc_component_id.scc_length;
      dst->_u.sc_component_id.scc_index = src->_u.sc_component_id.scc_index;
      break;
    case DDS_XTypes_EK_COMPLETE:
    case DDS_XTypes_EK_MINIMAL:
      memcpy (dst->_u.equivalence_hash, src->_u.equivalence_hash, sizeof (dst->_u.equivalence_hash));
      break;
    default:
      dst->_d = DDS_XTypes_TK_NONE;
      break;
  }
}

void ddsi_typeid_copy (ddsi_typeid_t *dst, const ddsi_typeid_t *src)
{
  ddsi_typeid_copy_impl (&dst->x, &src->x);
}

void ddsi_typeid_copy_to_impl (struct DDS_XTypes_TypeIdentifier *dst, const ddsi_typeid_t *src)
{
  ddsi_typeid_copy_impl (dst, &src->x);
}

struct DDS_XTypes_TypeIdentifier * ddsi_typeid_dup_impl (const struct DDS_XTypes_TypeIdentifier *src)
{
  if (ddsi_typeid_is_none_impl (src))
    return NULL;
  struct DDS_XTypes_TypeIdentifier *tid = ddsrt_malloc (sizeof (*tid));
  ddsi_typeid_copy_impl (tid, src);
  return tid;
}

ddsi_typeid_t * ddsi_typeid_dup_from_impl (const struct DDS_XTypes_TypeIdentifier *src)
{
  return (ddsi_typeid_t *) ddsi_typeid_dup_impl (src);
}

ddsi_typeid_t * ddsi_typeid_dup (const ddsi_typeid_t *src)
{
  return (ddsi_typeid_t *) ddsi_typeid_dup_impl (&src->x);
}

const char * ddsi_typekind_descr (unsigned char disc)
{
  switch (disc)
  {
    case DDS_XTypes_EK_MINIMAL: return "MINIMAL";
    case DDS_XTypes_EK_COMPLETE: return "COMPLETE";
    case DDS_XTypes_TK_NONE: return "NONE";
    case DDS_XTypes_TK_BOOLEAN: return "BOOLEAN";
    case DDS_XTypes_TK_BYTE: return "BYTE";
    case DDS_XTypes_TK_INT8: return "INT8";
    case DDS_XTypes_TK_INT16: return "INT16";
    case DDS_XTypes_TK_INT32: return "INT32";
    case DDS_XTypes_TK_INT64: return "INT64";
    case DDS_XTypes_TK_UINT8: return "UINT8";
    case DDS_XTypes_TK_UINT16: return "UINT16";
    case DDS_XTypes_TK_UINT32: return "UINT32";
    case DDS_XTypes_TK_UINT64: return "UINT64";
    case DDS_XTypes_TK_FLOAT32: return "FLOAT32";
    case DDS_XTypes_TK_FLOAT64: return "FLOAT64";
    case DDS_XTypes_TK_FLOAT128: return "FLOAT128";
    case DDS_XTypes_TK_CHAR8: return "CHAR";
    case DDS_XTypes_TK_CHAR16: return "CHAR16";
    case DDS_XTypes_TK_STRING8: return "STRING8";
    case DDS_XTypes_TK_STRING16: return "STRING16";
    case DDS_XTypes_TK_ALIAS: return "ALIAS";
    case DDS_XTypes_TK_ENUM: return "ENUM";
    case DDS_XTypes_TK_BITMASK: return "BITMASK";
    case DDS_XTypes_TK_ANNOTATION: return "ANNOTATION";
    case DDS_XTypes_TK_STRUCTURE: return "STRUCTURE";
    case DDS_XTypes_TK_UNION: return "UNION";
    case DDS_XTypes_TK_BITSET: return "BITSET";
    case DDS_XTypes_TK_SEQUENCE: return "SEQUENCE";
    case DDS_XTypes_TK_ARRAY: return "ARRAY";
    case DDS_XTypes_TK_MAP: return "MAP";
    case DDS_XTypes_TI_STRING8_SMALL: return "STRING8_SMALL";
    case DDS_XTypes_TI_STRING8_LARGE: return "STRING8_LARGE";
    case DDS_XTypes_TI_STRING16_SMALL: return "STRING16_SMALL";
    case DDS_XTypes_TI_STRING16_LARGE: return "STRING16_LARGE";
    case DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL: return "PLAIN_SEQUENCE_SMALL";
    case DDS_XTypes_TI_PLAIN_SEQUENCE_LARGE: return "PLAIN_SEQUENCE_LARGE";
    case DDS_XTypes_TI_PLAIN_ARRAY_SMALL: return "PLAIN_ARRAY_SMALL";
    case DDS_XTypes_TI_PLAIN_ARRAY_LARGE: return "PLAIN_ARRAY_LARGE";
    case DDS_XTypes_TI_PLAIN_MAP_SMALL: return "PLAIN_MAP_SMALL";
    case DDS_XTypes_TI_PLAIN_MAP_LARGE: return "PLAIN_MAP_LARGE";
    case DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT: return "STRONGLY_CONNECTED_COMPONENT";
    default: return "INVALID";
  }
}

static int plain_collection_header_compare (struct DDS_XTypes_PlainCollectionHeader a, struct DDS_XTypes_PlainCollectionHeader b, bool is_assignability_check)
{
  if (a.equiv_kind != b.equiv_kind)
    return a.equiv_kind > b.equiv_kind ? 1 : -1;
  uint16_t aef = a.element_flags, bef = b.element_flags;
  // Some implementations leave the "try construct" bits both at 0 in some cases. This is an invalid value but
  // we have to at least offer the possibility of accepting them in the type validation for compatibility. The
  // setting of the flag matters in the assignability check so we can rewrite them here if we're just doing an
  // assignability check.
  //
  // In other cases, we can't do this: it also affects the hash id of the type, and we have to store the types
  // with the same flag settings or we will treat it is equivalent in type lookups and fail to actually insert
  // the (incorrect) type from a peer in our type library if we happen to have the correct one already present
  // in the library, e.g., because of a topic definition.
  if (is_assignability_check)
  {
    if ((aef & (DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_TRY_CONSTRUCT2)) == 0)
      aef |= DDS_XTypes_TRY_CONSTRUCT_DISCARD;
    if ((bef & (DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_TRY_CONSTRUCT2)) == 0)
      bef |= DDS_XTypes_TRY_CONSTRUCT_DISCARD;
  }
  if (aef != bef)
    return aef > bef ? 1 : -1;
  return 0;
}

static int equivalence_hash_compare (const DDS_XTypes_EquivalenceHash a, const DDS_XTypes_EquivalenceHash b)
{
  return memcmp (a, b, sizeof (DDS_XTypes_EquivalenceHash));
}

int ddsi_typeobject_hashid_compare_impl (const struct DDS_XTypes_TypeObjectHashId *a, const struct DDS_XTypes_TypeObjectHashId *b)
{
  if (a->_d != b->_d)
    return a->_d > b->_d ? 1 : -1;
  return equivalence_hash_compare (a->_u.hash, b->_u.hash);
}

bool ddsi_typeobject_hashid_equal_impl (const struct DDS_XTypes_TypeObjectHashId *a, const struct DDS_XTypes_TypeObjectHashId *b)
{
  return ddsi_typeobject_hashid_compare_impl (a, b) == 0;
}

static uint32_t typeid_hash_bytes (const void *data, size_t size, uint32_t seed)
{
  return ddsrt_mh3 (data, size, seed);
}

static uint32_t typeid_hash_u8 (uint8_t value, uint32_t seed)
{
  return typeid_hash_bytes (&value, sizeof (value), seed);
}

static uint32_t typeid_hash_i32 (int32_t value, uint32_t seed)
{
  return typeid_hash_bytes (&value, sizeof (value), seed);
}

static uint32_t typeid_hash_u16 (uint16_t value, uint32_t seed)
{
  return typeid_hash_bytes (&value, sizeof (value), seed);
}

static uint32_t typeid_hash_u32 (uint32_t value, uint32_t seed)
{
  return typeid_hash_bytes (&value, sizeof (value), seed);
}

static uint32_t typeobject_hashid_hash_impl (const struct DDS_XTypes_TypeObjectHashId *id, uint32_t seed)
{
  uint32_t hash = typeid_hash_u8 ((uint8_t) id->_d, seed);
  return typeid_hash_bytes (id->_u.hash, sizeof (id->_u.hash), hash);
}

static bool scc_component_is_valid (const struct DDS_XTypes_StronglyConnectedComponentId *id)
{
  return (id->sc_component_id._d == DDS_XTypes_EK_MINIMAL || id->sc_component_id._d == DDS_XTypes_EK_COMPLETE) &&
    id->scc_length > 0 && (uint32_t) id->scc_length <= DDSI_TYPE_SCC_MAX_WIRE_TYPES;
}

bool ddsi_type_scc_id_is_valid_impl (const struct DDS_XTypes_StronglyConnectedComponentId *id)
{
  return scc_component_is_valid (id) && id->scc_index > 0 && id->scc_index <= id->scc_length;
}

bool ddsi_type_scc_identifier_is_valid_impl (const struct DDS_XTypes_StronglyConnectedComponentId *id)
{
  return scc_component_is_valid (id) && id->scc_index == 0;
}

bool ddsi_type_scc_ref_is_valid_impl (const struct DDS_XTypes_StronglyConnectedComponentId *id)
{
  return ddsi_type_scc_id_is_valid_impl (id) || ddsi_type_scc_identifier_is_valid_impl (id);
}

bool ddsi_type_scc_id_same_component_impl (const struct DDS_XTypes_StronglyConnectedComponentId *a, const struct DDS_XTypes_StronglyConnectedComponentId *b)
{
  return a->scc_length == b->scc_length && ddsi_typeobject_hashid_equal_impl (&a->sc_component_id, &b->sc_component_id);
}

uint32_t ddsi_type_scc_id_component_hash_impl (const struct DDS_XTypes_StronglyConnectedComponentId *id)
{
  uint32_t hash = typeobject_hashid_hash_impl (&id->sc_component_id, 0);
  return typeid_hash_i32 (id->scc_length, hash);
}

static uint32_t type_scc_id_hash_impl (const struct DDS_XTypes_StronglyConnectedComponentId *id)
{
  uint32_t hash = ddsi_type_scc_id_component_hash_impl (id);
  return typeid_hash_i32 (id->scc_index, hash);
}

static int strongly_connected_component_id_compare (struct DDS_XTypes_StronglyConnectedComponentId a, struct DDS_XTypes_StronglyConnectedComponentId b)
{
  if (a.scc_length != b.scc_length)
    return a.scc_length > b.scc_length ? 1 : -1;
  if (a.scc_index != b.scc_index)
    return a.scc_index > b.scc_index ? 1 : -1;
  return ddsi_typeobject_hashid_compare_impl (&a.sc_component_id, &b.sc_component_id);
}

static bool type_id_with_size_equal (const struct DDS_XTypes_TypeIdentifierWithSize *a, const struct DDS_XTypes_TypeIdentifierWithSize *b)
{
  return a->typeobject_serialized_size == b->typeobject_serialized_size && !ddsi_typeid_compare_impl (&a->type_id, &b->type_id);
}

static bool type_id_with_sizeseq_equal (const struct dds_sequence_DDS_XTypes_TypeIdentifierWithSize *a, const struct dds_sequence_DDS_XTypes_TypeIdentifierWithSize *b)
{
  if (a->_length != b->_length)
    return false;
  for (uint32_t n = 0; n < a->_length; n++)
  {
    bool found = false;
    for (uint32_t m = 0; !found && m < b->_length; m++)
    {
      if (type_id_with_size_equal (&a->_buffer[n], &b->_buffer[m]))
        found = true;
    }
    if (!found)
      return false;
  }
  return true;
}

bool ddsi_type_id_with_deps_equal (const struct DDS_XTypes_TypeIdentifierWithDependencies *a, const struct DDS_XTypes_TypeIdentifierWithDependencies *b, enum ddsi_type_include_deps deps)
{
  return type_id_with_size_equal (&a->typeid_with_size, &b->typeid_with_size)
    && a->dependent_typeid_count == b->dependent_typeid_count
    && (!deps || type_id_with_sizeseq_equal (&a->dependent_typeids, &b->dependent_typeids));
}

static int ddsi_typeid_compare_acflag (const struct DDS_XTypes_TypeIdentifier *a, const struct DDS_XTypes_TypeIdentifier *b, bool is_assignability_check)
{
  int r;
  if (a == NULL && b == NULL)
    return 0;
  if (a == NULL || b == NULL)
    return a == NULL ? -1 : 1;
  if (a->_d != b->_d)
    return a->_d > b->_d ? 1 : -1;
  if (a->_d <= DDS_XTypes_TK_STRING16)
    return 0;
  switch (a->_d)
  {
    case DDS_XTypes_TI_STRING8_SMALL:
    case DDS_XTypes_TI_STRING16_SMALL:
      if (a->_u.string_sdefn.bound != b->_u.string_sdefn.bound)
        return a->_u.string_sdefn.bound > b->_u.string_sdefn.bound ? 1 : -1;
      return 0;
    case DDS_XTypes_TI_STRING8_LARGE:
    case DDS_XTypes_TI_STRING16_LARGE:
      if (a->_u.string_ldefn.bound != b->_u.string_ldefn.bound)
        return a->_u.string_ldefn.bound > b->_u.string_ldefn.bound ? 1 : -1;
      return 0;
    case DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL:
      if ((r = plain_collection_header_compare (a->_u.seq_sdefn.header, b->_u.seq_sdefn.header, is_assignability_check)) != 0)
        return r;
      if ((r = ddsi_typeid_compare_acflag (a->_u.seq_sdefn.element_identifier, b->_u.seq_sdefn.element_identifier, is_assignability_check)) != 0)
        return r;
      if (a->_u.seq_sdefn.bound != b->_u.seq_sdefn.bound)
        return a->_u.seq_sdefn.bound > b->_u.seq_sdefn.bound ? 1 : -1;
      return 0;
    case DDS_XTypes_TI_PLAIN_SEQUENCE_LARGE:
      if ((r = plain_collection_header_compare (a->_u.seq_ldefn.header, b->_u.seq_ldefn.header, is_assignability_check)) != 0)
        return r;
      if ((r = ddsi_typeid_compare_acflag (a->_u.seq_ldefn.element_identifier, b->_u.seq_ldefn.element_identifier, is_assignability_check)) != 0)
        return r;
      if (a->_u.seq_ldefn.bound != b->_u.seq_ldefn.bound)
        return a->_u.seq_ldefn.bound > b->_u.seq_ldefn.bound ? 1 : -1;
      return 0;
    case DDS_XTypes_TI_PLAIN_ARRAY_SMALL:
      if ((r = plain_collection_header_compare (a->_u.array_sdefn.header, b->_u.array_sdefn.header, is_assignability_check)) != 0)
        return r;
      if (a->_u.array_sdefn.array_bound_seq._length != b->_u.array_sdefn.array_bound_seq._length)
        return a->_u.array_sdefn.array_bound_seq._length > b->_u.array_sdefn.array_bound_seq._length ? 1 : -1;
      if (a->_u.array_sdefn.array_bound_seq._length > 0)
        if ((r = memcmp (a->_u.array_sdefn.array_bound_seq._buffer, b->_u.array_sdefn.array_bound_seq._buffer,
                          a->_u.array_sdefn.array_bound_seq._length * sizeof (*a->_u.array_sdefn.array_bound_seq._buffer))) != 0)
          return r;
      return ddsi_typeid_compare_acflag (a->_u.array_sdefn.element_identifier, b->_u.array_sdefn.element_identifier, is_assignability_check);
    case DDS_XTypes_TI_PLAIN_ARRAY_LARGE:
      if ((r = plain_collection_header_compare (a->_u.array_ldefn.header, b->_u.array_ldefn.header, is_assignability_check)) != 0)
        return r;
      if (a->_u.array_ldefn.array_bound_seq._length != b->_u.array_ldefn.array_bound_seq._length)
        return a->_u.array_ldefn.array_bound_seq._length > b->_u.array_ldefn.array_bound_seq._length ? 1 : -1;
      if (a->_u.array_ldefn.array_bound_seq._length > 0)
        if ((r = memcmp (a->_u.array_ldefn.array_bound_seq._buffer, b->_u.array_ldefn.array_bound_seq._buffer,
                          a->_u.array_ldefn.array_bound_seq._length * sizeof (*a->_u.array_ldefn.array_bound_seq._buffer))) != 0)
          return r;
      return ddsi_typeid_compare_acflag (a->_u.array_ldefn.element_identifier, b->_u.array_ldefn.element_identifier, is_assignability_check);
    case DDS_XTypes_TI_PLAIN_MAP_SMALL:
      if ((r = plain_collection_header_compare (a->_u.map_sdefn.header, b->_u.map_sdefn.header, is_assignability_check)) != 0)
        return r;
      if (a->_u.map_sdefn.bound != b->_u.map_sdefn.bound)
        return a->_u.map_sdefn.bound > b->_u.map_sdefn.bound ? 1 : -1;
      if ((r = ddsi_typeid_compare_acflag (a->_u.map_sdefn.element_identifier, b->_u.map_sdefn.element_identifier, is_assignability_check)) != 0)
        return r;
      if (a->_u.map_sdefn.key_flags != b->_u.map_sdefn.key_flags)
        return a->_u.map_sdefn.key_flags > b->_u.map_sdefn.key_flags ? 1 : -1;
      return ddsi_typeid_compare_acflag (a->_u.map_sdefn.key_identifier, b->_u.map_sdefn.key_identifier, is_assignability_check);
    case DDS_XTypes_TI_PLAIN_MAP_LARGE:
      if ((r = plain_collection_header_compare (a->_u.map_ldefn.header, b->_u.map_ldefn.header, is_assignability_check)) != 0)
        return r;
      if (a->_u.map_ldefn.bound != b->_u.map_ldefn.bound)
        return a->_u.map_ldefn.bound > b->_u.map_ldefn.bound ? 1 : -1;
      if ((r = ddsi_typeid_compare_acflag (a->_u.map_ldefn.element_identifier, b->_u.map_ldefn.element_identifier, is_assignability_check)) != 0)
        return r;
      if (a->_u.map_ldefn.key_flags != b->_u.map_ldefn.key_flags)
        return a->_u.map_ldefn.key_flags > b->_u.map_ldefn.key_flags ? 1 : -1;
      return ddsi_typeid_compare_acflag (a->_u.map_ldefn.key_identifier, b->_u.map_ldefn.key_identifier, is_assignability_check);
    case DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT:
      return strongly_connected_component_id_compare (a->_u.sc_component_id, b->_u.sc_component_id);
    case DDS_XTypes_EK_COMPLETE:
    case DDS_XTypes_EK_MINIMAL:
      return equivalence_hash_compare (a->_u.equivalence_hash, b->_u.equivalence_hash);
    default:
      assert (false);
      return 1;
  }
}

int ddsi_typeid_compare_impl (const struct DDS_XTypes_TypeIdentifier *a, const struct DDS_XTypes_TypeIdentifier *b)
{
  return ddsi_typeid_compare_acflag (a, b, false);
}

int ddsi_typeid_compare (const ddsi_typeid_t *a, const ddsi_typeid_t *b)
{
  return ddsi_typeid_compare_acflag (a ? &a->x : NULL, b ? &b->x : NULL, false);
}

int ddsi_typeid_compare_assignability_check (const ddsi_typeid_t *a, const ddsi_typeid_t *b)
{
  return ddsi_typeid_compare_acflag (a ? &a->x : NULL, b ? &b->x : NULL, true);
}

static uint32_t typeid_hash_plain_collection_header (const struct DDS_XTypes_PlainCollectionHeader *header, uint32_t seed)
{
  uint32_t hash = typeid_hash_u8 (header->equiv_kind, seed);
  return typeid_hash_u16 (header->element_flags, hash);
}

static uint32_t typeid_hash_sbound_seq (const DDS_XTypes_SBoundSeq *seq, uint32_t seed)
{
  uint32_t hash = typeid_hash_u32 (seq->_length, seed);
  if (seq->_length > 0)
    hash = typeid_hash_bytes (seq->_buffer, seq->_length * sizeof (*seq->_buffer), hash);
  return hash;
}

static uint32_t typeid_hash_lbound_seq (const DDS_XTypes_LBoundSeq *seq, uint32_t seed)
{
  uint32_t hash = typeid_hash_u32 (seq->_length, seed);
  if (seq->_length > 0)
    hash = typeid_hash_bytes (seq->_buffer, seq->_length * sizeof (*seq->_buffer), hash);
  return hash;
}

static uint32_t typeid_hash_type_identifier (const struct DDS_XTypes_TypeIdentifier *type_id, uint32_t seed)
{
  return typeid_hash_u32 (ddsi_typeid_hash_impl (type_id), seed);
}

uint32_t ddsi_typeid_hash_impl (const struct DDS_XTypes_TypeIdentifier *type_id)
{
  if (type_id == NULL)
    return 0;

  uint32_t hash = typeid_hash_u8 (type_id->_d, 0);
  if (type_id->_d <= DDS_XTypes_TK_STRING16)
    return hash;

  switch (type_id->_d)
  {
    case DDS_XTypes_TI_STRING8_SMALL:
    case DDS_XTypes_TI_STRING16_SMALL:
      return typeid_hash_u8 (type_id->_u.string_sdefn.bound, hash);
    case DDS_XTypes_TI_STRING8_LARGE:
    case DDS_XTypes_TI_STRING16_LARGE:
      return typeid_hash_u32 (type_id->_u.string_ldefn.bound, hash);
    case DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL:
      hash = typeid_hash_plain_collection_header (&type_id->_u.seq_sdefn.header, hash);
      hash = typeid_hash_type_identifier (type_id->_u.seq_sdefn.element_identifier, hash);
      return typeid_hash_u8 (type_id->_u.seq_sdefn.bound, hash);
    case DDS_XTypes_TI_PLAIN_SEQUENCE_LARGE:
      hash = typeid_hash_plain_collection_header (&type_id->_u.seq_ldefn.header, hash);
      hash = typeid_hash_type_identifier (type_id->_u.seq_ldefn.element_identifier, hash);
      return typeid_hash_u32 (type_id->_u.seq_ldefn.bound, hash);
    case DDS_XTypes_TI_PLAIN_ARRAY_SMALL:
      hash = typeid_hash_plain_collection_header (&type_id->_u.array_sdefn.header, hash);
      hash = typeid_hash_sbound_seq (&type_id->_u.array_sdefn.array_bound_seq, hash);
      return typeid_hash_type_identifier (type_id->_u.array_sdefn.element_identifier, hash);
    case DDS_XTypes_TI_PLAIN_ARRAY_LARGE:
      hash = typeid_hash_plain_collection_header (&type_id->_u.array_ldefn.header, hash);
      hash = typeid_hash_lbound_seq (&type_id->_u.array_ldefn.array_bound_seq, hash);
      return typeid_hash_type_identifier (type_id->_u.array_ldefn.element_identifier, hash);
    case DDS_XTypes_TI_PLAIN_MAP_SMALL:
      hash = typeid_hash_plain_collection_header (&type_id->_u.map_sdefn.header, hash);
      hash = typeid_hash_u8 (type_id->_u.map_sdefn.bound, hash);
      hash = typeid_hash_type_identifier (type_id->_u.map_sdefn.element_identifier, hash);
      hash = typeid_hash_u16 (type_id->_u.map_sdefn.key_flags, hash);
      return typeid_hash_type_identifier (type_id->_u.map_sdefn.key_identifier, hash);
    case DDS_XTypes_TI_PLAIN_MAP_LARGE:
      hash = typeid_hash_plain_collection_header (&type_id->_u.map_ldefn.header, hash);
      hash = typeid_hash_u32 (type_id->_u.map_ldefn.bound, hash);
      hash = typeid_hash_type_identifier (type_id->_u.map_ldefn.element_identifier, hash);
      hash = typeid_hash_u16 (type_id->_u.map_ldefn.key_flags, hash);
      return typeid_hash_type_identifier (type_id->_u.map_ldefn.key_identifier, hash);
    case DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT:
      return typeid_hash_u32 (type_scc_id_hash_impl (&type_id->_u.sc_component_id), hash);
    case DDS_XTypes_EK_COMPLETE:
    case DDS_XTypes_EK_MINIMAL:
      return typeid_hash_bytes (type_id->_u.equivalence_hash, sizeof (type_id->_u.equivalence_hash), hash);
    default:
      assert (false);
      return hash;
  }
}

uint32_t ddsi_typeid_hash (const ddsi_typeid_t *type_id)
{
  return type_id == NULL ? 0 : ddsi_typeid_hash_impl (&type_id->x);
}

void ddsi_typeid_ser (const ddsi_typeid_t *type_id, unsigned char **buf, uint32_t *sz)
{
  dds_ostreamLE_t os = { .x = { .m_buffer = NULL, .m_index = 0, .m_size = 0, .m_xcdr_version = DDSI_RTPS_CDR_ENC_VERSION_2 } };
  if (!dds_stream_writeLE (&os, &dds_cdrstream_default_allocator, (const void *) type_id, DDS_XTypes_TypeIdentifier_desc.m_ops))
  {
    // input is always valid
    abort ();
  }
  *buf = os.x.m_buffer;
  *sz = os.x.m_index;
}

void ddsi_typeid_fini_impl (struct DDS_XTypes_TypeIdentifier *type_id)
{
  dds_stream_free_sample (type_id, &dds_cdrstream_default_allocator, DDS_XTypes_TypeIdentifier_desc.m_ops);
}

void ddsi_typeid_fini (ddsi_typeid_t *type_id)
{
  ddsi_typeid_fini_impl (&type_id->x);
}

bool ddsi_typeid_is_none_impl (const struct DDS_XTypes_TypeIdentifier *type_id)
{
  return type_id == NULL || type_id->_d == DDS_XTypes_TK_NONE;
}

bool ddsi_typeid_is_none (const ddsi_typeid_t *type_id)
{
  return type_id == NULL || ddsi_typeid_is_none_impl (&type_id->x);
}

bool ddsi_typeid_is_hash_impl (const struct DDS_XTypes_TypeIdentifier *type_id)
{
  return ddsi_typeid_is_minimal_impl (type_id) || ddsi_typeid_is_complete_impl (type_id) ||
    (type_id != NULL && type_id->_d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT &&
     (type_id->_u.sc_component_id.sc_component_id._d == DDS_XTypes_EK_MINIMAL ||
      type_id->_u.sc_component_id.sc_component_id._d == DDS_XTypes_EK_COMPLETE));
}

bool ddsi_typeid_is_hash (const ddsi_typeid_t *type_id)
{
  return type_id != NULL && ddsi_typeid_is_hash_impl (&type_id->x);
}

bool ddsi_typeid_is_minimal_impl (const struct DDS_XTypes_TypeIdentifier *type_id)
{
  return type_id != NULL && type_id->_d == DDS_XTypes_EK_MINIMAL;
}

bool ddsi_typeid_is_minimal (const ddsi_typeid_t *type_id)
{
  return type_id != NULL && ddsi_typeid_is_minimal_impl (&type_id->x);
}

bool ddsi_typeid_is_complete_impl (const struct DDS_XTypes_TypeIdentifier *type_id)
{
  return type_id != NULL && type_id->_d == DDS_XTypes_EK_COMPLETE;
}

bool ddsi_typeid_is_complete (const ddsi_typeid_t *type_id)
{
  return type_id != NULL && ddsi_typeid_is_complete_impl (&type_id->x);
}

bool ddsi_typeid_is_fully_descriptive (const ddsi_typeid_t *type_id)
{
  return type_id != NULL && ddsi_typeid_kind_impl (&type_id->x) == DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE;
}

ddsrt_nonnull_all
void ddsi_typeid_get_equivalence_hash (const ddsi_typeid_t *type_id, DDS_XTypes_EquivalenceHash *hash)
{
  assert (ddsi_typeid_is_hash (type_id));
  if (type_id->x._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
    memcpy (hash, type_id->x._u.sc_component_id.sc_component_id._u.hash, sizeof (*hash));
  else
    memcpy (hash, type_id->x._u.equivalence_hash, sizeof (*hash));
}

ddsrt_nonnull_all
static dds_return_t ddsi_typeobj_get_hash_id_impl1 (const struct DDS_XTypes_TypeObject *type_obj, struct DDS_XTypes_TypeIdentifier *type_id)
{
  if (type_obj->_d != DDS_XTypes_EK_MINIMAL && type_obj->_d != DDS_XTypes_EK_COMPLETE)
    return DDS_RETCODE_BAD_PARAMETER;

  dds_ostreamLE_t os = { .x = { .m_buffer = NULL, .m_index = 0, .m_size = 0, .m_xcdr_version = DDSI_RTPS_CDR_ENC_VERSION_2 } };
  if (!dds_stream_writeLE (&os, &dds_cdrstream_default_allocator, (const void *) type_obj, DDS_XTypes_TypeObject_desc.m_ops))
  {
    dds_ostreamLE_fini (&os, &dds_cdrstream_default_allocator);
    return DDS_RETCODE_BAD_PARAMETER;
  }

  char buf[16];
  ddsrt_md5_state_t md5st;
  ddsrt_md5_init (&md5st);
  ddsrt_md5_append (&md5st, (ddsrt_md5_byte_t *) os.x.m_buffer, os.x.m_index);
  ddsrt_md5_finish (&md5st, (ddsrt_md5_byte_t *) buf);
  type_id->_d = type_obj->_d;
  memcpy (type_id->_u.equivalence_hash, buf, sizeof(DDS_XTypes_EquivalenceHash));
  dds_ostreamLE_fini (&os, &dds_cdrstream_default_allocator);
  return DDS_RETCODE_OK;
}

ddsrt_nonnull_all
void ddsi_typeobj_get_hash_id_impl (const struct DDS_XTypes_TypeObject *type_obj, struct DDS_XTypes_TypeIdentifier *type_id)
{
  if (ddsi_typeobj_get_hash_id_impl1 (type_obj, type_id) != DDS_RETCODE_OK)
    /* This helper is used for TypeObjects generated from validated xt_type
       definitions.  Failure means the generator produced an internally
       inconsistent TypeObject, whereas externally supplied TypeObjects go
       through ddsi_typeobj_get_hash_id and get a return code instead. */
    abort ();
}

ddsrt_nonnull_all
dds_return_t ddsi_typeobj_get_hash_id (const struct DDS_XTypes_TypeObject *type_obj, ddsi_typeid_t *type_id)
{
  return ddsi_typeobj_get_hash_id_impl1 (type_obj, &type_id->x);
}

ddsrt_nonnull_all
const char *ddsi_typeobj_get_type_name_impl (const struct DDS_XTypes_TypeObject *type_obj)
{
  if (type_obj->_d != DDS_XTypes_EK_COMPLETE)
    return NULL;

  switch (type_obj->_u.complete._d)
  {
    case DDS_XTypes_TK_ALIAS:
      return type_obj->_u.complete._u.alias_type.header.detail.type_name;
    case DDS_XTypes_TK_STRUCTURE:
      return type_obj->_u.complete._u.struct_type.header.detail.type_name;
    case DDS_XTypes_TK_UNION:
      return type_obj->_u.complete._u.union_type.header.detail.type_name;
    case DDS_XTypes_TK_BITSET:
      return type_obj->_u.complete._u.bitset_type.header.detail.type_name;
    case DDS_XTypes_TK_ENUM:
      return type_obj->_u.complete._u.enumerated_type.header.detail.type_name;
    case DDS_XTypes_TK_BITMASK:
      return type_obj->_u.complete._u.bitmask_type.header.detail.type_name;
    default:
      return NULL;
  }
}

void ddsi_typeobj_fini_impl (struct DDS_XTypes_TypeObject *typeobj)
{
  dds_stream_free_sample (typeobj, &dds_cdrstream_default_allocator, DDS_XTypes_TypeObject_desc.m_ops);
}

void ddsi_typeobj_fini (ddsi_typeobj_t *typeobj)
{
  ddsi_typeobj_fini_impl (&typeobj->x);
}

static void xt_collection_common_init (struct xt_collection_common *xtcc, const struct DDS_XTypes_PlainCollectionHeader *hdr)
{
  xtcc->ek = hdr->equiv_kind;
  xtcc->element_flags = hdr->element_flags;
}

static void xt_sbounds_to_lbounds (struct DDS_XTypes_LBoundSeq *lb, const struct DDS_XTypes_SBoundSeq *sb)
{
  lb->_length = sb->_length;
  lb->_maximum = sb->_length;
  lb->_release = true;
  lb->_buffer = ddsrt_malloc (sb->_length * sizeof (*lb->_buffer));
  for (uint32_t n = 0; n < sb->_length; n++)
    lb->_buffer[n] = (DDS_XTypes_LBound) sb->_buffer[n];
}

static void xt_lbounds_to_sbounds (struct DDS_XTypes_SBoundSeq *sb, const struct DDS_XTypes_LBoundSeq *lb)
{
  sb->_length = lb->_length;
  sb->_maximum = lb->_length;
  sb->_release = true;
  sb->_buffer = ddsrt_malloc (lb->_length * sizeof (*sb->_buffer));
  for (uint32_t n = 0; n < lb->_length; n++)
  {
    assert (lb->_buffer[n] <= 255);
    sb->_buffer[n] = (DDS_XTypes_SBound) lb->_buffer[n];
  }
}

static void xt_lbounds_dup (struct DDS_XTypes_LBoundSeq *dst, const struct DDS_XTypes_LBoundSeq *src)
{
  dst->_length = src->_length;
  dst->_maximum = src->_length;
  dst->_release = true;
  dst->_buffer = ddsrt_memdup (src->_buffer, dst->_length * sizeof (*dst->_buffer));
}

void ddsi_xt_get_namehash (DDS_XTypes_NameHash name_hash, const char *name)
{
  /* FIXME: multi byte utf8 chars? */
  char buf[16];
  ddsrt_md5_state_t md5st;
  ddsrt_md5_init (&md5st);
  ddsrt_md5_append (&md5st, (ddsrt_md5_byte_t *) name, (uint32_t) strlen (name));
  ddsrt_md5_finish (&md5st, (ddsrt_md5_byte_t *) buf);
  memcpy (name_hash, buf, sizeof (DDS_XTypes_NameHash));
}

static void DDS_XTypes_AppliedBuiltinTypeAnnotations_copy (struct DDS_XTypes_AppliedBuiltinTypeAnnotations *dst, const struct DDS_XTypes_AppliedBuiltinTypeAnnotations *src);
static void DDS_XTypes_AppliedBuiltinMemberAnnotations_copy (struct DDS_XTypes_AppliedBuiltinMemberAnnotations *dst, const struct DDS_XTypes_AppliedBuiltinMemberAnnotations *src);
static void DDS_XTypes_AppliedAnnotationSeq_copy (struct DDS_XTypes_AppliedAnnotationSeq *dst, const struct DDS_XTypes_AppliedAnnotationSeq *src);
static void set_type_annotations (struct xt_applied_type_annotations *dst, const struct DDS_XTypes_AppliedBuiltinTypeAnnotations *ann_builtin, const DDS_XTypes_AppliedAnnotationSeq *ann_custom)
{
  if (ann_builtin)
  {
    dst->ann_builtin = ddsrt_calloc (1, sizeof (*dst->ann_builtin));
    DDS_XTypes_AppliedBuiltinTypeAnnotations_copy (dst->ann_builtin, ann_builtin);
  }
  else
  {
    dst->ann_builtin = NULL;
  }

  if (ann_custom)
  {
    dst->ann_custom = ddsrt_calloc (1, sizeof (*dst->ann_custom));
    DDS_XTypes_AppliedAnnotationSeq_copy (dst->ann_custom, ann_custom);
  }
  else
  {
    dst->ann_custom = NULL;
  }
}

static void set_type_detail (struct xt_type_detail *dst, const DDS_XTypes_CompleteTypeDetail *src)
{
  ddsrt_strlcpy (dst->type_name, src->type_name, sizeof (dst->type_name));
  set_type_annotations (&dst->annotations, src->ann_builtin, src->ann_custom);
}

static void set_member_annotations (struct xt_applied_member_annotations *dst, const struct DDS_XTypes_AppliedBuiltinMemberAnnotations *ann_builtin, const DDS_XTypes_AppliedAnnotationSeq *ann_custom)
{
  if (ann_builtin)
  {
    dst->ann_builtin = ddsrt_calloc (1, sizeof (*dst->ann_builtin));
    DDS_XTypes_AppliedBuiltinMemberAnnotations_copy (dst->ann_builtin, ann_builtin);
  }
  else
  {
    dst->ann_builtin = NULL;
  }

  if (ann_custom)
  {
    dst->ann_custom = ddsrt_calloc (1, sizeof (*dst->ann_custom));
    DDS_XTypes_AppliedAnnotationSeq_copy (dst->ann_custom, ann_custom);
  }
  else
  {
    dst->ann_custom = NULL;
  }
}

static void set_member_detail (struct xt_member_detail *dst, const DDS_XTypes_CompleteMemberDetail *src)
{
  ddsrt_strlcpy (dst->name, src->name, sizeof (dst->name));
  ddsi_xt_get_namehash (dst->name_hash, dst->name);
  set_member_annotations (&dst->annotations, src->ann_builtin, src->ann_custom);
}

bool ddsi_xt_missing_definition (const struct xt_type *t)
{
  /* Types with kind FULLY_DESCRIPTIVE carry their definition in the type identifier.
     Plain collections are also considered to have a definition here: dependency
     definitions are tracked separately from the collection itself. */
  return (t->kind == DDSI_TYPEID_KIND_MINIMAL || t->kind == DDSI_TYPEID_KIND_COMPLETE) && t->_d == DDS_XTypes_TK_NONE;
}

bool ddsi_xt_has_definition (const struct xt_type *t)
{
  return !ddsi_xt_missing_definition (t);
}

static const struct xt_type *ddsi_xt_unalias (const struct xt_type *t)
{
  return t->_d == DDS_XTypes_TK_ALIAS ? ddsi_xt_unalias (&t->_u.alias.related_type->xt) : t;
}

bool ddsi_xt_tc_valid_for (const struct xt_type *t, uint16_t flags, enum ddsi_xt_tc_role role)
{
  if ((flags & (DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_TRY_CONSTRUCT2)) != DDS_XTypes_TRY_CONSTRUCT_TRIM)
    return true;
  /* XTypes 1.3 Table 11 defines TRIM only for failures caused by the length
     of a string, sequence or map. A discriminator never has a length. */
  if (role == DDSI_XT_TC_DISCRIMINATOR)
    return false;
  assert (t != NULL);
  /* TRIM on an array means TRIM on its innermost elements, which is how
     Cyclone has always handled it, and how older idlc publishes it */
  t = ddsi_xt_unalias (t);
  while (t->_d == DDS_XTypes_TK_ARRAY)
    t = ddsi_xt_unalias (&t->_u.array.c.element_type->xt);
  switch (t->_d)
  {
    case DDS_XTypes_TK_STRING8:
    case DDS_XTypes_TK_STRING16:
    case DDS_XTypes_TK_SEQUENCE:
    case DDS_XTypes_TK_MAP:
      return true;
    default:
      /* A bitmask has no length either: outside keys and discriminators a
         reader keeps the bits it knows, whatever the setting (Table 18) */
      return false;
  }
}

static bool xt_definition_in_progress (const struct ddsi_type *type)
{
  return (type->state == DDSI_TYPE_CONSTRUCTING || type->state == DDSI_TYPE_COMPLETING) && !ddsi_typeid_is_none (&type->xt.id);
}

/* Cross-type checks run during installation as well as before full resolution.
   Stop at a missing definition or one whose fields are still being filled in,
   including when it is reached through an alias. */
static const struct xt_type *xt_validation_dependency (const struct ddsi_type *type)
{
  while (!ddsi_xt_missing_definition (&type->xt) && !xt_definition_in_progress (type))
  {
    if (type->xt._d != DDS_XTypes_TK_ALIAS)
      return &type->xt;
    type = type->xt._u.alias.related_type;
  }
  return NULL;
}

static dds_return_t xt_resolve_valid_struct_base_type (struct ddsi_domaingv *gv, const struct xt_type *t, const struct xt_type **base_type)
{
  assert (t->_d == DDS_XTypes_TK_STRUCTURE);
  *base_type = NULL;
  if (!t->_u.structure.base_type)
    return DDS_RETCODE_OK;

  const struct xt_type *bt = xt_validation_dependency (t->_u.structure.base_type);
  if (!bt)
    return DDS_RETCODE_OK;
  if (bt->_d != DDS_XTypes_TK_STRUCTURE)
  {
    GVTRACE ("base type for struct is not a struct type\n");
    return DDS_RETCODE_BAD_PARAMETER;
  }
  *base_type = bt;
  return DDS_RETCODE_OK;
}

static dds_return_t xt_valid_union_disc_type (struct ddsi_domaingv *gv, const struct xt_type *disc_type)
{
  if (!disc_type)
    return DDS_RETCODE_OK;
  const uint8_t d = disc_type->_d;
  if (d != DDS_XTypes_TK_BOOLEAN
      && d != DDS_XTypes_TK_BYTE && d != DDS_XTypes_TK_CHAR8 && d != DDS_XTypes_TK_CHAR16
      && d != DDS_XTypes_TK_INT8 && d != DDS_XTypes_TK_INT16 && d != DDS_XTypes_TK_INT32 && d != DDS_XTypes_TK_INT64
      && d != DDS_XTypes_TK_UINT8 && d != DDS_XTypes_TK_UINT16 && d != DDS_XTypes_TK_UINT32 && d != DDS_XTypes_TK_UINT64
      && d != DDS_XTypes_TK_ENUM && d != DDS_XTypes_TK_BITMASK)
  {
    GVTRACE ("discriminator type for union is invalid\n");
    return DDS_RETCODE_BAD_PARAMETER;
  }
  return DDS_RETCODE_OK;
}

static int xt_member_id_cmp (const void *va, const void *vb)
{
  const DDS_XTypes_MemberId *m1 = va, *m2 = vb;
  return (*m1 == *m2) ? 0 : (*m1 < *m2) ? -1 : 1;
}

static int xt_union_label_cmp (const void *va, const void *vb)
{
  const int64_t *l1 = va, *l2 = vb;
  return (*l1 == *l2) ? 0 : (*l1 < *l2) ? -1 : 1;
}

/* Order of the labels in a TypeObject: by the int32 value as stored, also
   where the discriminator type is unsigned */
static int xt_union_stored_label_cmp (const void *va, const void *vb)
{
  const int32_t *l1 = va, *l2 = vb;
  return (*l1 == *l2) ? 0 : (*l1 < *l2) ? -1 : 1;
}

struct xt_union_label_range {
  int64_t min;
  uint64_t max;
};

static int32_t xt_enum_value_min (DDS_XTypes_BitBound bit_bound)
{
  return (bit_bound >= 32) ? INT32_MIN : -(int32_t) (UINT32_C (1) << (bit_bound - 1));
}

static int32_t xt_enum_value_max (DDS_XTypes_BitBound bit_bound)
{
  return (bit_bound >= 32) ? INT32_MAX : (int32_t) ((UINT32_C (1) << (bit_bound - 1)) - 1);
}

static dds_return_t xt_union_label_range (const struct xt_type *dt, struct xt_union_label_range *range)
{
  if (!dt)
  {
    range->min = INT64_MIN;
    range->max = UINT64_MAX;
    return DDS_RETCODE_OK;
  }

  switch (dt->_d)
  {
    case DDS_XTypes_TK_BOOLEAN:
      range->min = 0; range->max = 1;
      break;
    case DDS_XTypes_TK_BYTE:
    case DDS_XTypes_TK_CHAR8:
    case DDS_XTypes_TK_UINT8:
      range->min = 0; range->max = UINT8_MAX;
      break;
    case DDS_XTypes_TK_CHAR16:
    case DDS_XTypes_TK_UINT16:
      range->min = 0; range->max = UINT16_MAX;
      break;
    case DDS_XTypes_TK_INT8:
      range->min = INT8_MIN; range->max = INT8_MAX;
      break;
    case DDS_XTypes_TK_INT16:
      range->min = INT16_MIN; range->max = INT16_MAX;
      break;
    case DDS_XTypes_TK_INT32:
      range->min = INT32_MIN; range->max = INT32_MAX;
      break;
    case DDS_XTypes_TK_INT64:
      range->min = INT64_MIN; range->max = INT64_MAX;
      break;
    case DDS_XTypes_TK_UINT32:
      range->min = 0; range->max = UINT32_MAX;
      break;
    case DDS_XTypes_TK_UINT64:
      range->min = 0; range->max = UINT64_MAX;
      break;
    case DDS_XTypes_TK_ENUM: {
      /* Validation operates on XTypes semantic values. The unsigned holder-image
         form is only a cdrstream descriptor detail. */
      const DDS_XTypes_BitBound bit_bound = dt->_u.enum_type.bit_bound;
      range->min = xt_enum_value_min (bit_bound);
      range->max = (uint64_t) xt_enum_value_max (bit_bound);
      break;
    }
    case DDS_XTypes_TK_BITMASK: {
      const DDS_XTypes_BitBound bit_bound = dt->_u.bitmask.bit_bound;
      range->min = INT64_MIN; range->max = (bit_bound >= 64) ? UINT64_MAX : (((uint64_t)1 << bit_bound) - 1);
      break;
    }
    default:
      return DDS_RETCODE_UNSUPPORTED;
  }
  return DDS_RETCODE_OK;
}

/* Case labels are int32 in a type object (XTypes 1.3 Annex B); the value of
   the discriminator that a label stands for depends on the type of the
   discriminator. The labels of a uint32 or a bitmask discriminator are the
   bit pattern of the value, so that values of 2^31 and up are negative
   labels. Labels of narrower unsigned types are their non-negative value:
   accepting a sign-extended label as well would give a value two labels.
   A uint64 or int64 value must fit in an int32, as 1.3 has no way of
   writing a larger label. Returns false if the label is outside the range
   of the discriminator type. Membership of an enum or bitmask is checked
   separately. */
ddsrt_nonnull_all
static bool xt_union_label_value (const struct xt_type *disc_type, int32_t label, int64_t *value)
{
  int64_t min, max;
  switch (disc_type->_d)
  {
    case DDS_XTypes_TK_BOOLEAN:
      min = 0; max = 1;
      break;
    case DDS_XTypes_TK_BYTE:
    case DDS_XTypes_TK_CHAR8:
    case DDS_XTypes_TK_UINT8:
      min = 0; max = UINT8_MAX;
      break;
    case DDS_XTypes_TK_CHAR16:
    case DDS_XTypes_TK_UINT16:
      min = 0; max = UINT16_MAX;
      break;
    case DDS_XTypes_TK_INT8:
      min = INT8_MIN; max = INT8_MAX;
      break;
    case DDS_XTypes_TK_INT16:
      min = INT16_MIN; max = INT16_MAX;
      break;
    case DDS_XTypes_TK_UINT32:
    case DDS_XTypes_TK_BITMASK:
      *value = (int64_t) (uint32_t) label;
      return true;
    case DDS_XTypes_TK_UINT64:
      min = 0; max = INT32_MAX;
      break;
    default:
      /* int32, int64 and enumerated types */
      min = INT32_MIN; max = INT32_MAX;
      break;
  }
  *value = label;
  return label >= min && label <= max;
}

/* Whether LABEL is the value of a literal of enum DISC_TYPE. The literals of
   a valid enum are in increasing order of value, see xt_valid_enum_values,
   also with AllowUnsortedLiterals, which sorts those of a type object. One
   that is not is not valid, and neither is a union with it as the
   discriminator, whatever this returns. For any order, the search ends
   after at most log2 of the number of literals plus one steps, and reads
   only literals of the enum.

   That the validation of a union only looks at a valid enum, or at one it
   validates itself, is no more than that: a member of a recursive type that
   is not yet validated, as while its other members arrive, is treated as
   valid by the types outside it, see xt_validate_summary, but an enum has
   no dependencies and so is no member of a recursive type, nor is an alias
   leading to one, and the literals of an enum built with the Dynamic Type
   API are not looked at until it is complete. */
static bool xt_union_label_in_enum (const struct xt_type *disc_type, int32_t label)
{
  assert (ddsi_xt_has_definition (disc_type) && disc_type->_d == DDS_XTypes_TK_ENUM);
  const struct xt_enum_literal *seq = disc_type->_u.enum_type.literals.seq;
  uint32_t lo = 0, hi = disc_type->_u.enum_type.literals.length;
  while (lo < hi)
  {
    const uint32_t mid = lo + (hi - lo) / 2;
    if (seq[mid].value < label)
      lo = mid + 1;
    else if (seq[mid].value > label)
      hi = mid;
    else
      return true;
  }
  return false;
}

static uint64_t xt_union_label_bitmask_allowed_mask (const struct xt_type *disc_type)
{
  assert (ddsi_xt_has_definition (disc_type) && disc_type->_d == DDS_XTypes_TK_BITMASK);
  uint64_t mask = 0;
  for (uint32_t n = 0; n < disc_type->_u.bitmask.bitflags.length; n++)
    mask |= (uint64_t)1 << disc_type->_u.bitmask.bitflags.seq[n].position;
  return mask;
}

struct xt_warned_type {
  DDS_XTypes_EquivalenceKind kind;
  DDS_XTypes_EquivalenceHash hash;
  int32_t scc_index; /* 1 + index in the strongly connected component, else 0 */
};

static uint32_t xt_warned_type_hash (const void *va)
{
  const struct xt_warned_type *a = va;
  return ddsrt_mh3 (a->hash, sizeof (a->hash), a->kind ^ ((uint32_t) a->scc_index << 8));
}

static bool xt_warned_type_equal (const void *va, const void *vb)
{
  const struct xt_warned_type *a = va, *b = vb;
  return a->kind == b->kind && a->scc_index == b->scc_index && memcmp (a->hash, b->hash, sizeof (a->hash)) == 0;
}

/* A bound on the memory a stream of distinct invalid types can take. Types
   beyond it are warned about every time, as all types used to be. */
#define XT_WARNED_TYPES_MAX 1024u

/* Whether to warn about the refused type T rather than only trace it. A
   type refused by validation is not kept in the type library, so creating a
   topic again, or receiving the type again, validates it again; a type
   refused for a local topic is refused again on every attempt. Only the
   first refusal for a type identifier is a warning. A type without an
   identifier (a dynamic type that is being built) is always warned about. */
bool ddsi_xt_warn_refused_type (struct ddsi_domaingv *gv, const struct xt_type *t)
{
  struct xt_warned_type key = { .kind = t->id.x._d, .scc_index = 0 };
  if (t->id.x._d == DDS_XTypes_EK_MINIMAL || t->id.x._d == DDS_XTypes_EK_COMPLETE)
    memcpy (key.hash, t->id.x._u.equivalence_hash, sizeof (key.hash));
  else if (t->id.x._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
  {
    const struct DDS_XTypes_StronglyConnectedComponentId *scc = &t->id.x._u.sc_component_id;
    key.kind = scc->sc_component_id._d;
    memcpy (key.hash, scc->sc_component_id._u.hash, sizeof (key.hash));
    key.scc_index = 1 + scc->scc_index;
  }
  else
    return true;
  bool warn = true;
  ddsrt_mutex_lock (&gv->typelib_warned_lock);
  if (gv->typelib_warned == NULL)
    gv->typelib_warned = ddsrt_ehh_new (sizeof (key), 1, xt_warned_type_hash, xt_warned_type_equal);
  if (ddsrt_ehh_lookup (gv->typelib_warned, &key) != NULL)
    warn = false;
  else if (gv->typelib_warned_count < XT_WARNED_TYPES_MAX && ddsrt_ehh_add (gv->typelib_warned, &key))
    gv->typelib_warned_count++;
  ddsrt_mutex_unlock (&gv->typelib_warned_lock);
  return warn;
}

/* A warning naming the type T and the rule that it breaks, for a type that
   older versions accepted, once per type identifier */
#define XT_WARN_INVALID_TYPE(t, ...) do { \
    if (ddsi_xt_warn_refused_type (gv, (t))) \
      GVWARNING (__VA_ARGS__); \
    else \
      GVTRACE (__VA_ARGS__); \
  } while (0)

static bool xt_valid_member_id (struct ddsi_domaingv *gv, DDS_XTypes_MemberId id)
{
  if (id <= XT_MEMBERID_MAX)
    return true;
  GVTRACE ("member id 0x%"PRIx32" out of range\n", id);
  return false;
}

static dds_return_t xt_valid_struct_inheritance (struct ddsi_domaingv *gv, const struct xt_type *t)
{
  assert (ddsi_xt_has_definition (t) && t->_d == DDS_XTypes_TK_STRUCTURE);
  const struct xt_type *b;
  dds_return_t ret;
  if ((ret = xt_resolve_valid_struct_base_type (gv, t, &b)) != DDS_RETCODE_OK)
    return ret;
  /* If the base is still missing, its arrival causes another validation */
  if (b && ((t->_u.structure.flags ^ b->_u.structure.flags) & XT_FLAG_EXTENSIBILITY_MASK))
  {
    /* A dynamic type has no identifier yet, a minimal type object has no name */
    GVWARNING ("type " PTYPEIDFMT " %s: extensibility differs from that of its base %s (XTypes 1.3 7.2.2.4.5)\n",
        PTYPEID (t->id.x), t->_u.structure.detail.type_name, b->_u.structure.detail.type_name);
    return DDS_RETCODE_BAD_PARAMETER;
  }
  return DDS_RETCODE_OK;
}

static int xt_member_name_cmp (const void *va, const void *vb)
{
  const char * const *a = va, * const *b = vb;
  return strcmp (*a, *b);
}

/* The first of the CNT names in NAMES that occurs more than once, or NULL;
   sorts NAMES */
static const char *xt_duplicate_member_name (const char **names, uint32_t cnt)
{
  qsort (names, cnt, sizeof (*names), xt_member_name_cmp);
  for (uint32_t n = 1; n < cnt; n++)
    if (strcmp (names[n - 1], names[n]) == 0)
      return names[n];
  return NULL;
}

/* The member ids and names of a struct in order, for checking those of the
   structs derived from it against them. For a definition from a type object,
   which does not change, they are kept with the definition, else they are
   made when needed. Without them, checking a struct against its base types
   takes time linear in the number of their members, and so does handling
   many structs derived from the same base. */
struct xt_struct_member_order {
  bool has_key;
  /* The number of base types, nearest first, of which the members are known
     to be distinct from those of the struct. Validation looks at the base
     types that are present, which only ever become more, and as their
     definitions also come from type objects, they do not change. Without
     this, each arrival of one of many base types would check the members
     against all of those present again. */
  uint32_t bases_checked;
  const char **names; /* sorted, NULL if not made with names */
  DDS_XTypes_MemberId *ids; /* sorted */
};

static struct xt_struct_member_order *xt_struct_member_order_new (const struct xt_type *t, bool with_names)
{
  assert (t->_d == DDS_XTypes_TK_STRUCTURE);
  const uint32_t cnt = t->_u.structure.members.length;
  const size_t size = sizeof (struct xt_struct_member_order) + (with_names ? cnt * sizeof (const char *) : 0) + cnt * sizeof (DDS_XTypes_MemberId);
  struct xt_struct_member_order *order;
  if (cnt > (UINT32_MAX / 16) || (order = ddsrt_malloc_s (size)) == NULL)
    return NULL;
  order->has_key = false;
  order->bases_checked = 0;
  order->names = with_names ? (const char **) (order + 1) : NULL;
  order->ids = (DDS_XTypes_MemberId *) ((char *) (order + 1) + (with_names ? cnt * sizeof (const char *) : 0));
  for (uint32_t n = 0; n < cnt; n++)
  {
    const struct xt_struct_member *m = &t->_u.structure.members.seq[n];
    if (m->flags & DDS_XTypes_IS_KEY)
      order->has_key = true;
    order->ids[n] = m->id;
    if (with_names)
      order->names[n] = m->detail.name;
  }
  qsort (order->ids, cnt, sizeof (*order->ids), xt_member_id_cmp);
  if (with_names)
    qsort (order->names, cnt, sizeof (*order->names), xt_member_name_cmp);
  return order;
}

/* The member order of struct T, with names if WITH_NAMES, the one kept with
   it or else a new one in *TMP for the caller to free */
static const struct xt_struct_member_order *xt_struct_member_order (const struct xt_type *t, bool with_names, struct xt_struct_member_order **tmp)
{
  const struct xt_struct_member_order *order = t->_u.structure.order;
  *tmp = NULL;
  if (order != NULL && (order->names != NULL || !with_names))
    return order;
  return (*tmp = xt_struct_member_order_new (t, with_names));
}

/* Member ids and, in a complete type object, member names are unique in a
   struct and its base types (XTypes 1.3 7.2.2.4.5). A minimal type object
   only has name hashes, and two names may legitimately have the same hash.

   The validation of the base types has already checked them against their
   own base types, so this only checks the members of T: against each other
   and against those of each of its base types, which takes time linear in
   the number of members of T. */
static dds_return_t xt_valid_struct_members (struct ddsi_domaingv *gv, const struct xt_type *t)
{
  assert (ddsi_xt_has_definition (t) && t->_d == DDS_XTypes_TK_STRUCTURE);
  const bool complete = (t->kind == DDSI_TYPEID_KIND_COMPLETE);
  const struct xt_struct_member_seq *ms = &t->_u.structure.members;
  if (ms->length == 0)
    return DDS_RETCODE_OK;
  for (uint32_t n = 0; n < ms->length; n++)
    if (!xt_valid_member_id (gv, ms->seq[n].id))
      return DDS_RETCODE_BAD_PARAMETER;

  dds_return_t ret = DDS_RETCODE_OK;
  struct xt_struct_member_order * const kept =
    (t->_u.structure.order != NULL && (t->_u.structure.order->names != NULL || !complete)) ? t->_u.structure.order : NULL;
  DDS_XTypes_MemberId dup_id = 0;
  const char *dup_name = NULL;
  bool dup = false;
  if (kept)
  {
    for (uint32_t n = 1; !dup && n < ms->length; n++)
      if ((dup = (kept->ids[n] == kept->ids[n - 1])))
        dup_id = kept->ids[n];
    for (uint32_t n = 1; !dup && complete && n < ms->length; n++)
      if ((dup = (strcmp (kept->names[n - 1], kept->names[n]) == 0)))
        dup_name = kept->names[n];
  }
  else
  {
    DDS_XTypes_MemberId *ids = ddsrt_malloc_s (ms->length * sizeof (*ids));
    const char **names = complete ? ddsrt_malloc_s (ms->length * sizeof (*names)) : NULL;
    if (ids == NULL || (complete && names == NULL))
    {
      ddsrt_free (ids);
      ddsrt_free (names);
      goto oom;
    }
    for (uint32_t n = 0; n < ms->length; n++)
    {
      ids[n] = ms->seq[n].id;
      if (complete)
        names[n] = ms->seq[n].detail.name;
    }
    qsort (ids, ms->length, sizeof (*ids), xt_member_id_cmp);
    for (uint32_t n = 1; !dup && n < ms->length; n++)
      if ((dup = (ids[n] == ids[n - 1])))
        dup_id = ids[n];
    if (!dup && complete)
      dup = ((dup_name = xt_duplicate_member_name (names, ms->length)) != NULL);
    ddsrt_free (names);
    ddsrt_free (ids);
  }

  struct xt_struct_member_order *tmp;
  const struct xt_struct_member_order *order;

  uint32_t nbases = 0;
  bool advance = (kept != NULL);
  for (const struct xt_type *b = t; !dup; )
  {
    if ((ret = xt_resolve_valid_struct_base_type (gv, b, &b)) != DDS_RETCODE_OK)
      return ret;
    if (b == NULL)
      break;
    const uint32_t bcnt = b->_u.structure.members.length;
    if (advance && nbases++ < kept->bases_checked)
      continue;
    if (bcnt == 0)
      goto checked;
    if ((order = xt_struct_member_order (b, complete, &tmp)) == NULL)
      goto oom;
    for (uint32_t n = 0; !dup && n < ms->length; n++)
    {
      const struct xt_struct_member *m = &ms->seq[n];
      if ((dup = (bsearch (&m->id, order->ids, bcnt, sizeof (*order->ids), xt_member_id_cmp) != NULL)))
        dup_id = m->id;
      else if (complete)
      {
        const char *name = m->detail.name;
        if ((dup = (bsearch (&name, order->names, bcnt, sizeof (*order->names), xt_member_name_cmp) != NULL)))
          dup_name = name;
      }
    }
    ddsrt_free (tmp);
  checked:
    if (b->_u.structure.order == NULL)
      advance = false;
    else if (advance && !dup)
      kept->bases_checked = nbases;
  }

  if (dup && dup_name == NULL)
  {
    GVTRACE ("duplicate member id %"PRIu32" in struct\n", dup_id);
    ret = DDS_RETCODE_BAD_PARAMETER;
  }
  else if (dup)
  {
    /* A type that older versions accepted, so it gets a warning rather than
       only a trace */
    XT_WARN_INVALID_TYPE (t, "type " PTYPEIDFMT " %s: member name %s occurs more than once in the struct and its base types (XTypes 1.3 7.2.2.4.5)\n",
        PTYPEID (t->id.x), t->_u.structure.detail.type_name, dup_name);
    ret = DDS_RETCODE_BAD_PARAMETER;
  }
  return ret;

oom:
  GVTRACE ("out-of-memory while checking struct members\n");
  return DDS_RETCODE_OUT_OF_RESOURCES;
}

/* Member ids and, in a complete type object, member names are unique in a
   union, and no member is named "discriminator" (XTypes 1.3 7.2.2.4.4.3).
   The comparison is case-sensitive, as names in a type object are not IDL
   identifiers. */
static dds_return_t xt_valid_union_members (struct ddsi_domaingv *gv, const struct xt_type *t)
{
  assert (ddsi_xt_has_definition (t) && t->_d == DDS_XTypes_TK_UNION);
  dds_return_t ret = DDS_RETCODE_OK;

  uint32_t cnt = t->_u.union_type.members.length;
  if (cnt == 0)
  {
    GVTRACE ("union has no members\n");
    ret = DDS_RETCODE_BAD_PARAMETER;
    goto failed;
  }

  const bool mutable_union = (t->_u.union_type.flags & DDS_XTypes_IS_MUTABLE) != 0;
  DDS_XTypes_MemberId *ids = ddsrt_malloc_s (cnt * sizeof (*ids));
  if (ids == NULL)
  {
    GVTRACE ("out-of-memory while checking union member ids\n");
    ret = DDS_RETCODE_OUT_OF_RESOURCES;
    goto failed;
  }

  for (uint32_t n = 0; n < cnt; n++)
  {
    if (mutable_union && t->_u.union_type.members.seq[n].id == 0)
    {
      GVTRACE ("member id 0 in mutable union is reserved for discriminator\n");
      ret = DDS_RETCODE_BAD_PARAMETER;
      goto failed_duplicate;
    }
    if (!xt_valid_member_id (gv, t->_u.union_type.members.seq[n].id))
    {
      ret = DDS_RETCODE_BAD_PARAMETER;
      goto failed_duplicate;
    }
    ids[n] = t->_u.union_type.members.seq[n].id;
  }
  qsort (ids, cnt, sizeof (*ids), xt_member_id_cmp);
  for (uint32_t n = 0; n < cnt - 1; n++)
  {
    if (ids[n] == ids[n + 1])
    {
      GVTRACE ("duplicate member id %"PRIu32" in union\n", ids[n]);
      ret = DDS_RETCODE_BAD_PARAMETER;
      goto failed_duplicate;
    }
  }

  if (t->kind == DDSI_TYPEID_KIND_COMPLETE)
  {
    const char **names = ddsrt_malloc_s (cnt * sizeof (*names));
    if (names == NULL)
    {
      GVTRACE ("out-of-memory while checking union member names\n");
      ret = DDS_RETCODE_OUT_OF_RESOURCES;
      goto failed_duplicate;
    }
    for (uint32_t n = 0; n < cnt; n++)
      names[n] = t->_u.union_type.members.seq[n].detail.name;
    const char *name;
    /* A type that older versions accepted, so it gets a warning rather than
       only a trace */
    if ((name = xt_duplicate_member_name (names, cnt)) != NULL)
    {
      XT_WARN_INVALID_TYPE (t, "type " PTYPEIDFMT " %s: member name %s occurs more than once in the union (XTypes 1.3 7.2.2.4.4.4.1)\n",
          PTYPEID (t->id.x), t->_u.union_type.detail.type_name, name);
      ret = DDS_RETCODE_BAD_PARAMETER;
    }
    else if (bsearch (&(const char *) { "discriminator" }, names, cnt, sizeof (*names), xt_member_name_cmp))
    {
      XT_WARN_INVALID_TYPE (t, "type " PTYPEIDFMT " %s: member name discriminator is reserved for the discriminator of a union (XTypes 1.3 7.2.2.4.4.3)\n",
          PTYPEID (t->id.x), t->_u.union_type.detail.type_name);
      ret = DDS_RETCODE_BAD_PARAMETER;
    }
    ddsrt_free (names);
  }

failed_duplicate:
  ddsrt_free (ids);
failed:
  return ret;
}

static bool xt_union_labels_cover_domain (const struct xt_type *disc_type, const struct xt_union_label_range *range, size_t nlabels)
{
  assert (nlabels > 0);
  switch (disc_type->_d)
  {
    case DDS_XTypes_TK_ENUM:
      return nlabels == disc_type->_u.enum_type.literals.length;
    case DDS_XTypes_TK_BITMASK: {
      const uint32_t bits = disc_type->_u.bitmask.bitflags.length;
      return bits < 64 && nlabels == (UINT64_C (1) << bits);
    }
    default:
      /* Compare cardinality minus one, which fits even for a 64-bit
         discriminator. Unsigned subtraction also covers signed ranges. */
      return nlabels - 1 == range->max - (uint64_t) range->min;
  }
}

static dds_return_t xt_valid_union_case_labels (struct ddsi_domaingv *gv, const struct xt_type *t, const struct xt_type *disc_type)
{
  assert (ddsi_xt_has_definition (t) && t->_d == DDS_XTypes_TK_UNION);
  dds_return_t ret = DDS_RETCODE_OK;

  const struct xt_union_member *default_member = NULL;
  size_t cnt = 0;
  for (uint32_t n = 0; n < t->_u.union_type.members.length; n++)
  {
    const struct xt_union_member *member = &t->_u.union_type.members.seq[n];
    if (member->flags & DDS_XTypes_IS_DEFAULT)
    {
      if (default_member)
      {
        GVTRACE ("multiple default flags in union members (index %"PRIu32")\n", n);
        return DDS_RETCODE_BAD_PARAMETER;
      }
      default_member = member;
    }
    else if (member->label_seq._length == 0)
    {
      GVTRACE ("union member without case labels or default\n");
      return DDS_RETCODE_BAD_PARAMETER;
    }
    if (member->label_seq._length > SIZE_MAX / sizeof (int64_t) - cnt)
      return DDS_RETCODE_OUT_OF_RESOURCES;
    cnt += member->label_seq._length;
  }
  if (cnt == 0)
    return DDS_RETCODE_OK;

  int64_t *labels = ddsrt_malloc_s (cnt * sizeof (*labels));
  if (labels == NULL)
  {
    GVTRACE ("out-of-memory while checking union case labels\n");
    return DDS_RETCODE_OUT_OF_RESOURCES;
  }

  struct xt_union_label_range range = { 0, 0 };
  if ((ret = xt_union_label_range (disc_type, &range)) != DDS_RETCODE_OK)
    goto failed_labels;
  uint64_t bitmask_allowed_mask = 0;
  if (disc_type && disc_type->_d == DDS_XTypes_TK_BITMASK)
    bitmask_allowed_mask = xt_union_label_bitmask_allowed_mask (disc_type);

  size_t cnt1 = 0;
  for (uint32_t n = 0; n < t->_u.union_type.members.length; n++)
  {
    const DDS_XTypes_UnionCaseLabelSeq *labels1 = &t->_u.union_type.members.seq[n].label_seq;
    for (uint32_t m = 0; m < labels1->_length; m++)
    {
      const int32_t label = labels1->_buffer[m];
      /* Without the discriminator type, compare the labels themselves, and
         check them again once it is known */
      int64_t value = label;
      if (disc_type && !xt_union_label_value (disc_type, label, &value))
      {
        GVTRACE ("union case label %"PRId32" outside discriminator range\n", label);
        ret = DDS_RETCODE_BAD_PARAMETER;
        goto failed_labels;
      }
      if (disc_type && disc_type->_d == DDS_XTypes_TK_ENUM && !xt_union_label_in_enum (disc_type, label))
      {
        GVTRACE ("union case label %"PRId32" not present in enum discriminator\n", label);
        ret = DDS_RETCODE_BAD_PARAMETER;
        goto failed_labels;
      }
      if (disc_type && disc_type->_d == DDS_XTypes_TK_BITMASK && ((uint64_t) value & ~bitmask_allowed_mask) != 0)
      {
        GVTRACE ("union case label %"PRId32" sets bits not present in bitmask discriminator\n", label);
        ret = DDS_RETCODE_BAD_PARAMETER;
        goto failed_labels;
      }
      labels[cnt1++] = value;
    }
    /* Annex B orders the labels of a member by value, but Cyclone DDS 11.1
       and older send them in the order of declaration. Accept them: type
       matching does not depend on the order. */
    for (uint32_t m = 1; m < labels1->_length; m++)
    {
      if (labels1->_buffer[m] < labels1->_buffer[m - 1])
      {
        GVTRACE ("union member (index %"PRIu32") case labels not in increasing order\n", n);
        break;
      }
    }
  }
  /* Sort a copy to find duplicates */
  qsort (labels, cnt, sizeof (*labels), xt_union_label_cmp);
  for (size_t n = 1; n < cnt; n++)
  {
    if (labels[n] == labels[n - 1])
    {
      GVTRACE ("duplicate union case label %"PRId64"\n", labels[n]);
      ret = DDS_RETCODE_BAD_PARAMETER;
      goto failed_labels;
    }
  }
  /* A default member with its own explicit label is reachable by that label
     (XTypes 1.3, 7.5.2.7.2). Otherwise it needs a value left by the other
     members. Recheck when the discriminator definition becomes available. */
  if (default_member && !default_member->label_seq._length && disc_type && xt_union_labels_cover_domain (disc_type, &range, cnt))
  {
    GVTRACE ("union default member has no remaining discriminator value\n");
    ret = DDS_RETCODE_BAD_PARAMETER;
  }

failed_labels:
  ddsrt_free (labels);
  return ret;
}

static int xt_namehash_cmp (const void *va, const void *vb)
{
  return memcmp (va, vb, sizeof (DDS_XTypes_NameHash));
}

/* Whether the CNT name hashes in NAME_HASHES are unique, sorts NAME_HASHES */
static bool xt_namehashes_unique (DDS_XTypes_NameHash *name_hashes, uint32_t cnt)
{
  qsort (name_hashes, cnt, sizeof (*name_hashes), xt_namehash_cmp);
  for (uint32_t n = 1; n < cnt; n++)
    if (memcmp (name_hashes[n - 1], name_hashes[n], sizeof (name_hashes[n])) == 0)
      return false;
  return true;
}

static dds_return_t xt_valid_enum_values (struct ddsi_domaingv *gv, const struct xt_type *t)
{
  assert (ddsi_xt_has_definition (t) && t->_d == DDS_XTypes_TK_ENUM);
  dds_return_t ret = DDS_RETCODE_OK;
  const int32_t min = xt_enum_value_min (t->_u.enum_type.bit_bound);
  const int32_t max = xt_enum_value_max (t->_u.enum_type.bit_bound);

  uint32_t cnt = t->_u.enum_type.literals.length;
  if (cnt == 0)
  {
    GVTRACE ("enum has no members\n");
    ret = DDS_RETCODE_BAD_PARAMETER;
    goto failed;
  }

  DDS_XTypes_NameHash *name_hashes = ddsrt_malloc_s (cnt * sizeof (*name_hashes));
  if (name_hashes == NULL)
  {
    GVTRACE ("out-of-memory while checking enum literal names\n");
    ret = DDS_RETCODE_OUT_OF_RESOURCES;
    goto failed;
  }

  uint32_t n_default = 0;
  for (uint32_t n = 0; n < cnt; n++)
  {
    const int32_t value = t->_u.enum_type.literals.seq[n].value;
    if (value < min || value > max)
    {
      GVTRACE ("enum value %"PRId32" cannot be represented by bit_bound %"PRIu16"\n", value, t->_u.enum_type.bit_bound);
      ret = DDS_RETCODE_BAD_PARAMETER;
      goto failed_names;
    }
    /* Literals are ordered by increasing value (XTypes 1.3 7.3.4.5), which
       also excludes duplicate values. The assignability check relies on it. */
    if (n > 0 && value <= t->_u.enum_type.literals.seq[n - 1].value)
    {
      if (value == t->_u.enum_type.literals.seq[n - 1].value)
        GVTRACE ("duplicate enum value %"PRId32"\n", value);
      else
      {
        /* A minimal type object has no name */
        GVWARNING ("type " PTYPEIDFMT "%s%s: enum literal value %"PRId32" after %"PRId32", not in increasing order (XTypes 1.3 7.3.4.5); Compatibility/AllowUnsortedLiterals accepts it\n",
            PTYPEID (t->id.x), t->_u.enum_type.detail.type_name[0] ? " " : "", t->_u.enum_type.detail.type_name, value, t->_u.enum_type.literals.seq[n - 1].value);
      }
      ret = DDS_RETCODE_BAD_PARAMETER;
      goto failed_names;
    }
    if (t->_u.enum_type.literals.seq[n].flags & DDS_XTypes_IS_DEFAULT)
      n_default++;
    memcpy (name_hashes[n], t->_u.enum_type.literals.seq[n].detail.name_hash, sizeof (name_hashes[n]));
  }
  /* An enum has one default literal: the one with the default flag, or else
     the first. With several flags the default would be ambiguous. */
  if (n_default > 1)
  {
    GVTRACE ("enum has %"PRIu32" default literals\n", n_default);
    ret = DDS_RETCODE_BAD_PARAMETER;
  }
  else if (!xt_namehashes_unique (name_hashes, cnt))
  {
    GVTRACE ("duplicate enum literal name hash\n");
    ret = DDS_RETCODE_BAD_PARAMETER;
  }

failed_names:
  ddsrt_free (name_hashes);
failed:
  return ret;
}

static dds_return_t xt_valid_bitmask_positions (struct ddsi_domaingv *gv, const struct xt_type *t)
{
  assert (ddsi_xt_has_definition (t) && t->_d == DDS_XTypes_TK_BITMASK);
  dds_return_t ret = DDS_RETCODE_OK;
  uint32_t cnt = t->_u.bitmask.bitflags.length;
  /* The type system and the XML representation allow a bitmask without flags
     (XTypes 1.3 figure 13 and annex A), only the IDL grammar does not */
  if (cnt == 0)
    return DDS_RETCODE_OK;

  DDS_XTypes_NameHash *name_hashes = ddsrt_malloc_s (cnt * sizeof (*name_hashes));
  if (name_hashes == NULL)
  {
    GVTRACE ("out-of-memory while checking bitmask flag names\n");
    ret = DDS_RETCODE_OUT_OF_RESOURCES;
    goto failed;
  }

  for (uint32_t n = 0; n < cnt; n++)
  {
    const uint16_t position = t->_u.bitmask.bitflags.seq[n].position;
    if (position >= t->_u.bitmask.bit_bound)
    {
      GVTRACE ("bitmask position %"PRIu16" cannot be represented by bit_bound %"PRIu16"\n",
          position, t->_u.bitmask.bit_bound);
      ret = DDS_RETCODE_BAD_PARAMETER;
      goto failed_names;
    }
    /* Flags are ordered by increasing position (XTypes 1.3 7.3.4.5), which
       also excludes duplicate positions */
    if (n > 0 && position <= t->_u.bitmask.bitflags.seq[n - 1].position)
    {
      if (position == t->_u.bitmask.bitflags.seq[n - 1].position)
        GVTRACE ("duplicate bitmask position %"PRIu16"\n", position);
      else
      {
        /* A minimal type object has no name */
        GVWARNING ("type " PTYPEIDFMT "%s%s: bitmask flag position %"PRIu16" after %"PRIu16", not in increasing order (XTypes 1.3 7.3.4.5); Compatibility/AllowUnsortedLiterals accepts it\n",
            PTYPEID (t->id.x), t->_u.bitmask.detail.type_name[0] ? " " : "", t->_u.bitmask.detail.type_name, position, t->_u.bitmask.bitflags.seq[n - 1].position);
      }
      ret = DDS_RETCODE_BAD_PARAMETER;
      goto failed_names;
    }
    memcpy (name_hashes[n], t->_u.bitmask.bitflags.seq[n].detail.name_hash, sizeof (name_hashes[n]));
  }
  if (!xt_namehashes_unique (name_hashes, cnt))
  {
    GVTRACE ("duplicate bitmask flag name hash\n");
    ret = DDS_RETCODE_BAD_PARAMETER;
  }

failed_names:
  ddsrt_free (name_hashes);
failed:
  return ret;
}

#define F DDS_XTypes_IS_FINAL
#define A DDS_XTypes_IS_APPENDABLE
#define M DDS_XTypes_IS_MUTABLE
#define N DDS_XTypes_IS_NESTED
#define H DDS_XTypes_IS_AUTOID_HASH
static dds_return_t xt_valid_type_flags (struct ddsi_domaingv *gv, uint16_t flags, uint8_t type_kind)
{
  dds_return_t ret = DDS_RETCODE_OK;
  /* Final, appendable and mutable exclude each other: XTypes 1.3 Annex B
     requires exactly one of them */
  const uint16_t ext = flags & (F|A|M);
  switch (type_kind)
  {
    case DDS_XTypes_TK_STRUCTURE:
    case DDS_XTypes_TK_UNION:
      if (flags & ~(F|A|M|N|H))
        ret = DDS_RETCODE_BAD_PARAMETER;
      if (ext != F && ext != A && ext != M)
        ret = DDS_RETCODE_BAD_PARAMETER;
      break;
    case DDS_XTypes_TK_ALIAS:
    case DDS_XTypes_TK_BITSET:
    case DDS_XTypes_TK_SEQUENCE:
    case DDS_XTypes_TK_ARRAY:
    case DDS_XTypes_TK_MAP:
      if (flags)
        ret = DDS_RETCODE_BAD_PARAMETER;
      break;
    case DDS_XTypes_TK_ENUM:
    case DDS_XTypes_TK_BITMASK:
      // spec says unused, but this flag is actually used for extensibility
      if (flags & ~(F|A))
        ret = DDS_RETCODE_BAD_PARAMETER;
      if (ext != F && ext != A && !(ext == 0 && gv->config.allow_invalid_extensibility))
        ret = DDS_RETCODE_BAD_PARAMETER;
      break;
    case DDS_XTypes_TK_ANNOTATION:
      // not supported yet, no validation
      break;
    default:
      ret = DDS_RETCODE_UNSUPPORTED;
      break;
  }
  if (ret != DDS_RETCODE_OK)
    GVTRACE ("invalid flags %"PRIx16" for type\n", flags);
  return ret;
}
#undef F
#undef A
#undef M
#undef N
#undef H


#define T1 DDS_XTypes_TRY_CONSTRUCT1
#define T2 DDS_XTypes_TRY_CONSTRUCT2
#define X DDS_XTypes_IS_EXTERNAL
#define O DDS_XTypes_IS_OPTIONAL
#define M DDS_XTypes_IS_MUST_UNDERSTAND
#define K DDS_XTypes_IS_KEY
#define D DDS_XTypes_IS_DEFAULT
static dds_return_t xt_valid_member_flags (struct ddsi_domaingv *gv, uint16_t flags, uint8_t member_flag_kind, bool in_key)
{
  dds_return_t ret = DDS_RETCODE_OK;

  /* (flags & (T1|T2)) == 0 is invalid, but because there are some implementations
     that set this incorrectly, we can't reject it outright. (Cyclone got it wrong
     in the 0.9 release, but that is no longer sufficient reason to allow it.) */

  switch (member_flag_kind)
  {
    case MEMBER_FLAG_COLLECTION_ELEMENT:
      if (flags & ~(T1|T2|X))
        ret = DDS_RETCODE_BAD_PARAMETER;
      if ((flags & (T1|T2)) == 0 && !gv->config.allow_invalid_try_construct)
        ret = DDS_RETCODE_BAD_PARAMETER;
      break;
    case MEMBER_FLAG_STRUCT_MEMBER:
      if (flags & ~(T1|T2|O|M|K|X))
        ret = DDS_RETCODE_BAD_PARAMETER;
      if ((flags & (T1|T2)) == 0 && !gv->config.allow_invalid_try_construct)
        ret = DDS_RETCODE_BAD_PARAMETER;
      if (in_key && (flags & O))
        ret = DDS_RETCODE_BAD_PARAMETER;
      if ((flags & O) && (flags & K))
        ret = DDS_RETCODE_BAD_PARAMETER;
      break;
    case MEMBER_FLAG_UNION_MEMBER:
      if (flags & ~(T1|T2|D|X))
        ret = DDS_RETCODE_BAD_PARAMETER;
      if ((flags & (T1|T2)) == 0 && !gv->config.allow_invalid_try_construct)
        ret = DDS_RETCODE_BAD_PARAMETER;
      break;
    case MEMBER_FLAG_UNION_DISC:
      // must-understand not in spec
      if (flags & ~(T1|T2|M|K))
        ret = DDS_RETCODE_BAD_PARAMETER;
      if ((flags & (T1|T2)) == 0 && !gv->config.allow_invalid_try_construct)
        ret = DDS_RETCODE_BAD_PARAMETER;
      /* Cyclone used to accept TRIM on a discriminator and then misread data,
         so it invalidates the type, whatever AllowInvalidTryConstruct says:
         that option is only about the 00 encoding. */
      if (!ddsi_xt_tc_valid_for (NULL, flags, DDSI_XT_TC_DISCRIMINATOR))
        ret = DDS_RETCODE_BAD_PARAMETER;
      if (in_key && (flags & O))
        ret = DDS_RETCODE_BAD_PARAMETER;
      break;
    case MEMBER_FLAG_ENUM_LITERAL:
      if (flags & ~(D))
        ret = DDS_RETCODE_BAD_PARAMETER;
      break;
    case MEMBER_FLAG_ANNOTATION_PARAM:
    case MEMBER_FLAG_ALIAS_MEMBER:
    case MEMBER_FLAG_BIT_FLAG:
    case MEMBER_FLAG_BITSET_MEMBER:
      if (flags)
        ret = DDS_RETCODE_BAD_PARAMETER;
      break;
    default:
      ret = DDS_RETCODE_UNSUPPORTED;
      break;
  }
  if (ret != DDS_RETCODE_OK)
    GVTRACE ("invalid member flags %"PRIx16" for kind %"PRIx8"\n", flags, member_flag_kind);
  return ret;
}
#undef T1
#undef T2
#undef X
#undef O
#undef M
#undef K
#undef D

static dds_return_t xt_valid_struct_member_flags_raw (struct ddsi_domaingv *gv, const struct xt_type *t)
{
  dds_return_t ret;
  for (uint32_t n = 0; n < t->_u.structure.members.length; n++)
    if ((ret = xt_valid_member_flags (gv, t->_u.structure.members.seq[n].flags, MEMBER_FLAG_STRUCT_MEMBER, false)) != DDS_RETCODE_OK)
      return ret;
  return DDS_RETCODE_OK;
}

static dds_return_t xt_valid_array_bounds (struct ddsi_domaingv *gv, const struct xt_type *arr)
{
  const struct xt_type *t = arr;
  uint32_t dims = 1;
  while (t && t->_d == DDS_XTypes_TK_ARRAY)
  {
    if (t->_u.array.bounds._length == 0)
      return DDS_RETCODE_BAD_PARAMETER;
    for (uint32_t n = 0; n < t->_u.array.bounds._length; n++)
    {
      DDSRT_STATIC_ASSERT_IS_UNSIGNED(t->_u.array.bounds._buffer[n]);
      if (t->_u.array.bounds._buffer[n] == 0)
        return DDS_RETCODE_BAD_PARAMETER;
      if (UINT32_MAX / dims < t->_u.array.bounds._buffer[n])
      {
        GVTRACE ("array bound overflow\n");
        return DDS_RETCODE_BAD_PARAMETER;
      }
      dims *= t->_u.array.bounds._buffer[n];
    }
    t = xt_validation_dependency (t->_u.array.c.element_type);
  }
  return DDS_RETCODE_OK;
}

static uint32_t xt_validate_node_hash (const void *vnode)
{
  const struct xt_validate_node *node = vnode;
  const uintptr_t x = (uintptr_t) node->type;
  const uint32_t in_key = node->in_key ? 1u : 0u;
  return ddsrt_mh3 (&in_key, sizeof (in_key), ddsrt_mh3 (&x, sizeof (x), 0));
}

static bool xt_validate_node_equal (const void *vnode_a, const void *vnode_b)
{
  const struct xt_validate_node *a = vnode_a;
  const struct xt_validate_node *b = vnode_b;
  return a->type == b->type && a->in_key == b->in_key;
}

static void xt_validate_node_free (void *vnode, void *arg)
{
  (void) arg;
  ddsrt_free (vnode);
}

static dds_return_t xt_validate_context_init (struct xt_validate_context *context, bool allow_recursive_types)
{
  memset (context, 0, sizeof (*context));
  context->allow_recursive_types = allow_recursive_types;
  if ((context->types = ddsrt_hh_new (1, xt_validate_node_hash, xt_validate_node_equal)) == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;
  return DDS_RETCODE_OK;
}

static void xt_validate_context_fini (struct xt_validate_context *context)
{
  ddsrt_hh_enum (context->types, xt_validate_node_free, NULL);
  ddsrt_hh_free (context->types);
}

static bool xt_validate_is_aggregate (const struct xt_type *t)
{
  return t->_d == DDS_XTypes_TK_STRUCTURE || t->_d == DDS_XTypes_TK_UNION;
}

static bool xt_validate_is_indirect_edge (uint16_t flags)
{
  return (flags & (DDS_XTypes_IS_EXTERNAL | DDS_XTypes_IS_OPTIONAL)) != 0;
}

static void xt_validate_path_enter (struct xt_validate_context *context, const struct xt_type *t, bool indirect_edge,
    uint32_t depth)
{
  assert (depth < XT_VALIDATE_MAX_PATH);
  context->path[depth + 1] = context->path[depth];
  if (xt_validate_is_aggregate (t))
    context->path[depth + 1].aggregate++;
  else if (t->_d == DDS_XTypes_TK_SEQUENCE || t->_d == DDS_XTypes_TK_MAP)
    context->path[depth + 1].collection++;
  if (indirect_edge)
    context->path[depth + 1].indirection++;
}

static bool xt_validate_cycle_is_valid (const struct xt_validate_context *context, const struct xt_validate_node *node,
    bool indirect_edge, uint32_t depth)
{
  assert (node->state == XT_VALIDATE_STARTED);
  assert (node->path_index < depth);
  /* Recursive IDL types must be aggregates, with indirection provided by a
     sequence or map, or an @external/@optional edge. Aliases are transparent here
     because they count as neither. This looks only at the cycle along the
     path, which xt_validate_cycles completes, but it refuses the cycles
     along chains of aliases, array elements and base types before the
     checks of the types on them follow those chains without end. */
  const struct xt_validate_path_entry *from = &context->path[node->path_index];
  const struct xt_validate_path_entry *to = &context->path[depth];
  const bool has_aggregate = to->aggregate != from->aggregate;
  const bool has_indirection = to->collection != from->collection || to->indirection != from->indirection
      || indirect_edge;
  return has_aggregate && has_indirection;
}

static const char *xt_validate_edge_descr (enum xt_validate_edge edge)
{
  switch (edge)
  {
    case XT_VALIDATE_EDGE_TOP: return "top-level";
    case XT_VALIDATE_EDGE_ALIAS: return "alias";
    case XT_VALIDATE_EDGE_AGGREGATE: return "aggregate";
    case XT_VALIDATE_EDGE_SEQUENCE: return "sequence";
    case XT_VALIDATE_EDGE_ARRAY: return "array";
    case XT_VALIDATE_EDGE_MAP: return "map";
  }
  return "unknown";
}

static bool xt_same_component (const struct xt_type *a, const struct xt_type *b);

enum xt_validate_summary {
  XT_VALIDATE_DESCEND,      /* nothing is known, follow its definition */
  XT_VALIDATE_IN_PROGRESS,  /* its definition is still being filled in */
  XT_VALIDATE_KNOWN_VALID,  /* known valid, with the nesting depth recorded */
  XT_VALIDATE_KNOWN_INVALID /* known to be invalid in a key */
};

/* What is known about T, a dependency of PARENT, when it is a valid type, so
   that the validation need not follow its definition. The type library keeps
   this up to date for partially resolved types as their dependencies arrive.
   The members of a recursive type, however, are validated together, and its
   other members are those of PARENT, and are to be followed. Being valid in
   a key is stricter, and a type that is resolved is valid otherwise.

   A resolved type contains only resolved types, so it cannot contain the
   type being validated either if recursive types are not allowed.

   The members of a recursive type are partially resolved before they are
   validated together, when all have arrived, and to the types outside it
   they are valid, with the depth they have. Until then, that may not be
   true, but it does not matter. A type is resolved only by a validation
   that runs once the types it contains outside its own recursive type are
   resolved, and so validated. Before that, if a member's definition is
   valid, the checks of a type containing it find what they would find
   then, but for its depth, which can only be too small; if it is not, the
   type containing it is not valid either, whatever they find. */
static enum xt_validate_summary xt_validate_summary (const struct xt_type *parent, const struct xt_type *t, bool in_key, enum xt_validate_edge edge)
{
  if (edge == XT_VALIDATE_EDGE_TOP)
    return XT_VALIDATE_DESCEND;

  const struct ddsi_type *type = ddsi_type_from_xt_type (t);
  if (xt_definition_in_progress (type))
    return XT_VALIDATE_IN_PROGRESS;
  if (type->retry_validation)
    return XT_VALIDATE_DESCEND;
  if (type->state == DDSI_TYPE_PARTIAL_RESOLVED)
  {
    if (parent && xt_same_component (parent, t))
      return XT_VALIDATE_DESCEND;
  }
  else if (type->state != DDSI_TYPE_RESOLVED)
  {
    return XT_VALIDATE_DESCEND;
  }
  if (!in_key)
    return XT_VALIDATE_KNOWN_VALID;
  switch (type->key_validity)
  {
    case DDSI_TYPE_KEY_UNKNOWN: return XT_VALIDATE_DESCEND;
    case DDSI_TYPE_KEY_VALID: return XT_VALIDATE_KNOWN_VALID;
    case DDSI_TYPE_KEY_INVALID: return XT_VALIDATE_KNOWN_INVALID;
  }
  return XT_VALIDATE_DESCEND;
}

static dds_return_t xt_validate_enter (struct ddsi_domaingv *gv, struct xt_validate_context *context,
    const struct xt_type *t, bool in_key, enum xt_validate_edge edge, bool indirect_edge, uint32_t depth,
    struct xt_validate_node **node, bool *skip)
{
  *skip = false;
  *node = NULL;

  if (ddsi_xt_missing_definition (t))
    return DDS_RETCODE_OK;

  const struct xt_validate_node templ = { .type = t, .in_key = in_key };
  if ((*node = ddsrt_hh_lookup (context->types, &templ)) != NULL)
  {
    if ((*node)->state == XT_VALIDATE_VALIDATED)
    {
      *skip = true;
      return DDS_RETCODE_OK;
    }
    if (context->allow_recursive_types && xt_validate_cycle_is_valid (context, *node, indirect_edge, depth))
    {
      context->cycle_seen = true;
      *skip = true;
      return DDS_RETCODE_OK;
    }
    GVTRACE ("%srecursive type dependency through %s\n",
             context->allow_recursive_types ? "invalid " : "disabled ",
             xt_validate_edge_descr (edge));
    return DDS_RETCODE_BAD_PARAMETER;
  }

  if ((*node = ddsrt_calloc_s (1, sizeof (**node))) == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;
  (*node)->type = t;
  (*node)->in_key = in_key;
  (*node)->state = XT_VALIDATE_STARTED;
  (*node)->path_index = depth;
  ddsrt_hh_add_absent (context->types, *node);
  xt_validate_path_enter (context, t, indirect_edge, depth);
  return DDS_RETCODE_OK;
}

static bool xt_struct_has_key (const struct xt_type *t);
static const char *xt_typeid_gen_type_name (const struct xt_type *type);

static dds_return_t xt_validate_impl (struct ddsi_domaingv *gv, struct xt_validate_context *context,
    const struct xt_type *parent, const struct xt_type *t, bool in_key, enum xt_validate_edge edge, bool indirect_edge,
    uint32_t path_depth, uint32_t *depth);

/* Not inlined in the recursive validation, as formatting the message takes a
   large stack frame in some builds */
ddsrt_attribute_noinline
static void xt_warn_too_deep (struct ddsi_domaingv *gv, const struct xt_type *t)
{
  XT_WARN_INVALID_TYPE (t, "type " PTYPEIDFMT " %s: nests deeper than %d types\n",
      PTYPEID (t->id.x), xt_typeid_gen_type_name (t), DDS_MAX_TYPE_NESTING_DEPTH);
}

/* Whether A and B are types of the same recursive type, for which the
   library tracks the strongly connected component */
static bool xt_same_component (const struct xt_type *a, const struct xt_type *b)
{
  const struct ddsi_type *ta = ddsi_type_from_xt_type (a), *tb = ddsi_type_from_xt_type (b);
  return ta->scc != NULL && ta->scc == tb->scc;
}

/* Validates DEP, a dependency of T, and raises *DEPTH, the nesting depth of T
   so far, to account for it. A dependency in the same recursive type does
   not count here, see xt_validate_component_depth. */
static dds_return_t xt_validate_dep (struct ddsi_domaingv *gv, struct xt_validate_context *context,
    const struct xt_type *t, const struct ddsi_type *dep, bool in_key, enum xt_validate_edge edge, bool indirect_edge,
    uint32_t path_depth, uint32_t *depth)
{
  uint32_t dep_depth;
  const dds_return_t ret = xt_validate_impl (gv, context, t, &dep->xt, in_key, edge, indirect_edge, path_depth + 1, &dep_depth);
  if (ret == DDS_RETCODE_OK && !xt_same_component (t, &dep->xt) && dep_depth >= *depth)
    *depth = dep_depth + 1;
  return ret;
}

static uint32_t xt_validate_add_depth (uint32_t a, uint32_t b)
{
  return (a > UINT32_MAX - b) ? UINT32_MAX : a + b;
}

/* The nesting depth of the recursive type SCC, of which a member was just
   validated with EXT_DEPTH its depth through dependencies outside SCC, having
   been entered from outside it. A chain of nested types visits each member
   at most once, so all count as nested in each other, and the deepest
   dependency outside nests below all of them.

   Being strongly connected, all its members have then been validated in this
   context, unless they were resolved before, when they have the depth of the
   component. A peer can claim types to be strongly connected that are not,
   then this overestimates the depth of some. */
static uint32_t xt_validate_component_depth (const struct xt_validate_context *context, const struct ddsi_type_scc *scc, uint32_t ext_depth)
{
  assert (scc->n_types > 0);
  const uint32_t internal = scc->n_types - 1;
  uint32_t depth = xt_validate_add_depth (ext_depth, internal);
  for (uint32_t n = 0; n < scc->n_types; n++)
  {
    const struct ddsi_type *member = scc->types[n];
    if (member == NULL)
      continue;
    if (member->state == DDSI_TYPE_RESOLVED && member->nesting_depth > depth)
      depth = member->nesting_depth;
    for (int k = 0; k < 2; k++)
    {
      const struct xt_validate_node templ = { .type = &member->xt, .in_key = (k == 1) };
      const struct xt_validate_node *node = ddsrt_hh_lookup (context->types, &templ);
      if (node == NULL || node->state != XT_VALIDATE_VALIDATED)
        continue;
      const uint32_t d = node->component_depth ? node->depth : xt_validate_add_depth (node->depth, internal);
      if (d > depth)
        depth = d;
    }
  }
  return depth;
}

static void xt_validate_set_component_depth (struct xt_validate_context *context, const struct ddsi_type_scc *scc, uint32_t depth)
{
  for (uint32_t n = 0; n < scc->n_types; n++)
  {
    const struct ddsi_type *member = scc->types[n];
    if (member == NULL)
      continue;
    for (int k = 0; k < 2; k++)
    {
      const struct xt_validate_node templ = { .type = &member->xt, .in_key = (k == 1) };
      struct xt_validate_node *node = ddsrt_hh_lookup (context->types, &templ);
      if (node != NULL && node->state == XT_VALIDATE_VALIDATED)
      {
        node->depth = depth;
        node->component_depth = true;
      }
    }
  }
}

/* Sets *IMPLICIT_KEYS to whether all members of struct T are in the key when
   T is, which they are if neither it nor its base types have key members */
static dds_return_t xt_struct_implicit_keys (struct ddsi_domaingv *gv, const struct xt_type *t, bool *implicit_keys)
{
  dds_return_t ret;
  *implicit_keys = true;
  for (const struct xt_type *t1 = t; *implicit_keys; )
  {
    *implicit_keys = !xt_struct_has_key (t1);
    if (!*implicit_keys || !t1->_u.structure.base_type)
      break;
    if ((ret = xt_resolve_valid_struct_base_type (gv, t1, &t1)) != DDS_RETCODE_OK)
      return ret;
    /* A missing base may supply an explicit key. Decide whether the
       remaining members are implicit keys once the ancestry is known. */
    if (!t1)
      *implicit_keys = false;
  }
  return DDS_RETCODE_OK;
}

static dds_return_t xt_validate_struct (struct ddsi_domaingv *gv, struct xt_validate_context *context,
    const struct xt_type *t, bool in_key, uint32_t path_depth, uint32_t *depth)
{
  dds_return_t ret;
  /* If the struct declares a key, only the key members of its base are
     in the key, as for its own members; else all of them are if the
     struct is */
  if ((ret = xt_valid_type_flags (gv, t->_u.structure.flags, t->_d))
      || (ret = xt_valid_struct_member_flags_raw (gv, t))
      || (t->_u.structure.base_type && (ret = xt_validate_dep (gv, context, t, t->_u.structure.base_type, in_key && !xt_struct_has_key (t), XT_VALIDATE_EDGE_AGGREGATE, false, path_depth, depth)))
      || (ret = xt_valid_struct_inheritance (gv, t))
      || (ret = xt_valid_struct_members (gv, t)))
    return ret;

  bool implicit_keys = false;
  if (in_key && (ret = xt_struct_implicit_keys (gv, t, &implicit_keys)) != DDS_RETCODE_OK)
    return ret;

  for (uint32_t n = 0; n < t->_u.structure.members.length; n++)
  {
    DDS_XTypes_StructMemberFlag flags = t->_u.structure.members.seq[n].flags;
    /* A member is considered a key-member (and therefore cannot be optional)
       in case (1) the member has a key flag or (2) no member of the struct
       and it's base types has a key flag and the 'parent' member (the one
       that has this struct as it's member type) is a key (by either rule 1
       or 2). As a result, a type can be valid or invalid based on the context
       it is used in:
          struct A { @optional long x; };
          struct B { @key A y; };
          struct C { B z; };
       Type B is an invalid top-level type for a topic. Type C is a valid
       top-level type, but will still be rejected because of the key flag
       in B.
    */
    bool key = implicit_keys || (flags & DDS_XTypes_IS_KEY);
    if ((ret = xt_valid_member_flags (gv, flags, MEMBER_FLAG_STRUCT_MEMBER, key)))
      return ret;
    if ((ret = xt_validate_dep (gv, context, t, t->_u.structure.members.seq[n].type, key,
        XT_VALIDATE_EDGE_AGGREGATE, xt_validate_is_indirect_edge (flags), path_depth, depth)))
      return ret;
  }
  return DDS_RETCODE_OK;
}

static dds_return_t xt_validate_union (struct ddsi_domaingv *gv, struct xt_validate_context *context,
    const struct xt_type *t, bool in_key, uint32_t path_depth, uint32_t *depth)
{
  dds_return_t ret;
  const bool disc_is_key = (t->_u.union_type.disc_flags & DDS_XTypes_IS_KEY) != 0;
  /* An unkeyed union in a key contributes its discriminator and selected case. */
  const bool case_in_key = in_key && !disc_is_key;
  if ((ret = xt_validate_dep (gv, context, t, t->_u.union_type.disc_type, in_key || disc_is_key, XT_VALIDATE_EDGE_AGGREGATE, false, path_depth, depth)))
    return ret;
  const struct xt_type *disc_type = xt_validation_dependency (t->_u.union_type.disc_type);
  if ((ret = xt_valid_union_disc_type (gv, disc_type))
      || (ret = xt_valid_union_members (gv, t))
      || (ret = xt_valid_union_case_labels (gv, t, disc_type))
      || (ret = xt_valid_type_flags (gv, t->_u.union_type.flags, t->_d))
      || (ret = xt_valid_member_flags (gv, t->_u.union_type.disc_flags, MEMBER_FLAG_UNION_DISC, in_key || disc_is_key)))
    return ret;
  for (uint32_t n = 0; n < t->_u.union_type.members.length; n++)
  {
    DDS_XTypes_UnionMemberFlag flags = t->_u.union_type.members.seq[n].flags;
    if ((ret = xt_valid_member_flags (gv, flags, MEMBER_FLAG_UNION_MEMBER, case_in_key)))
      return ret;
    if ((ret = xt_validate_dep (gv, context, t, t->_u.union_type.members.seq[n].type, case_in_key,
        XT_VALIDATE_EDGE_AGGREGATE, xt_validate_is_indirect_edge (flags), path_depth, depth)))
      return ret;
  }
  return DDS_RETCODE_OK;
}

/* Validates the types without dependencies */
static dds_return_t xt_validate_leaf (struct ddsi_domaingv *gv, const struct xt_type *t, bool in_key)
{
  dds_return_t ret;
  switch (t->_d)
  {
    case DDS_XTypes_TK_ANNOTATION:
      // FIXME: annotation type not supported yet, no validation
      break;
    case DDS_XTypes_TK_ENUM:
      if (t->_u.enum_type.bit_bound == 0 || t->_u.enum_type.bit_bound > 32)
        return DDS_RETCODE_BAD_PARAMETER;
      if ((ret = xt_valid_type_flags (gv, t->_u.enum_type.flags, t->_d))
          || (ret = xt_valid_enum_values (gv, t)))
        return ret;
      for (uint32_t n = 0; n < t->_u.enum_type.literals.length; n++)
        if ((ret = xt_valid_member_flags (gv, t->_u.enum_type.literals.seq[n].flags, MEMBER_FLAG_ENUM_LITERAL, in_key)))
          return ret;
      break;
    case DDS_XTypes_TK_BITMASK:
      if (t->_u.bitmask.bit_bound == 0 || t->_u.bitmask.bit_bound > 64)
        return DDS_RETCODE_BAD_PARAMETER;
      if ((ret = xt_valid_type_flags (gv, t->_u.bitmask.flags, t->_d))
          || (ret = xt_valid_bitmask_positions (gv, t)))
        return ret;
      for (uint32_t n = 0; n < t->_u.bitmask.bitflags.length; n++)
        if ((ret = xt_valid_member_flags (gv, t->_u.bitmask.bitflags.seq[n].flags, MEMBER_FLAG_BIT_FLAG, in_key)))
          return ret;
      break;
    case DDS_XTypes_TK_BITSET:
      if ((ret = xt_valid_type_flags (gv, t->_u.bitset.flags, t->_d)))
        return ret;
      // FIXME: add validation for holder type and bit positions when bitset type is implemented
      for (uint32_t n = 0; n < t->_u.bitset.fields.length; n++)
        if ((ret = xt_valid_member_flags (gv, t->_u.bitset.fields.seq[n].flags, MEMBER_FLAG_BITSET_MEMBER, in_key)))
          return ret;
      break;
    case DDS_XTypes_TK_BOOLEAN: case DDS_XTypes_TK_BYTE:
    case DDS_XTypes_TK_INT8: case DDS_XTypes_TK_INT16: case DDS_XTypes_TK_INT32: case DDS_XTypes_TK_INT64:
    case DDS_XTypes_TK_UINT8: case DDS_XTypes_TK_UINT16: case DDS_XTypes_TK_UINT32: case DDS_XTypes_TK_UINT64:
    case DDS_XTypes_TK_FLOAT32: case DDS_XTypes_TK_FLOAT64: case DDS_XTypes_TK_FLOAT128:
    case DDS_XTypes_TK_CHAR8: case DDS_XTypes_TK_CHAR16: case DDS_XTypes_TK_STRING8: case DDS_XTypes_TK_STRING16:
      // no validations
      break;
    default:
      return DDS_RETCODE_UNSUPPORTED;
  }
  return DDS_RETCODE_OK;
}

/* Validates aliases and collections */
static dds_return_t xt_validate_indirect (struct ddsi_domaingv *gv, struct xt_validate_context *context,
    const struct xt_type *t, bool in_key, uint32_t path_depth, uint32_t *depth)
{
  dds_return_t ret;
  switch (t->_d)
  {
    case DDS_XTypes_TK_ALIAS:
      if ((ret = xt_valid_type_flags (gv, t->_u.alias.flags, t->_d))
          || (ret = xt_valid_member_flags (gv, t->_u.alias.related_flags, MEMBER_FLAG_ALIAS_MEMBER, in_key))
          || (ret = xt_validate_dep (gv, context, t, t->_u.alias.related_type, in_key, XT_VALIDATE_EDGE_ALIAS, false, path_depth, depth)))
        return ret;
      break;
    case DDS_XTypes_TK_SEQUENCE:
      if ((ret = xt_valid_type_flags (gv, t->_u.seq.c.flags, t->_d))
          || (ret = xt_valid_member_flags (gv, t->_u.seq.c.element_flags, MEMBER_FLAG_COLLECTION_ELEMENT, in_key))
          || (ret = xt_validate_dep (gv, context, t, t->_u.seq.c.element_type, in_key,
              XT_VALIDATE_EDGE_SEQUENCE, xt_validate_is_indirect_edge (t->_u.seq.c.element_flags), path_depth, depth)))
        return ret;
      break;
    case DDS_XTypes_TK_ARRAY:
      if ((ret = xt_valid_type_flags (gv, t->_u.array.c.flags, t->_d))
          || (ret = xt_valid_member_flags (gv, t->_u.array.c.element_flags, MEMBER_FLAG_COLLECTION_ELEMENT, in_key))
          || (ret = xt_validate_dep (gv, context, t, t->_u.array.c.element_type, in_key,
              XT_VALIDATE_EDGE_ARRAY, xt_validate_is_indirect_edge (t->_u.array.c.element_flags), path_depth, depth))
          || (ret = xt_valid_array_bounds (gv, t)))
        return ret;
      break;
    case DDS_XTypes_TK_MAP:
      if (in_key)
      {
        GVTRACE ("map used in a topic key\n");
        return DDS_RETCODE_BAD_PARAMETER;
      }
      if ((ret = xt_valid_type_flags (gv, t->_u.map.c.flags, t->_d))
          || (ret = xt_valid_member_flags (gv, t->_u.map.c.element_flags, MEMBER_FLAG_COLLECTION_ELEMENT, in_key))
          || (ret = xt_valid_member_flags (gv, t->_u.map.key_flags, MEMBER_FLAG_COLLECTION_ELEMENT, in_key))
          || (ret = xt_validate_dep (gv, context, t, t->_u.map.key_type, in_key,
              XT_VALIDATE_EDGE_MAP, xt_validate_is_indirect_edge (t->_u.map.key_flags), path_depth, depth))
          || (ret = xt_validate_dep (gv, context, t, t->_u.map.c.element_type, in_key,
              XT_VALIDATE_EDGE_MAP, xt_validate_is_indirect_edge (t->_u.map.c.element_flags), path_depth, depth)))
        return ret;
      break;
    default:
      return xt_validate_leaf (gv, t, in_key);
  }
  return DDS_RETCODE_OK;
}

/* Validates T, reached from PARENT (NULL for the top-level type), and sets
   *DEPTH to its nesting depth, or for a member of a recursive type reached
   from within, its depth through types outside it. A missing definition
   has depth 0 for now: the arrival of a definition can only increase it, so
   a type found to nest too deep remains so.

   The work for each kind of type is in separate functions, so that the
   frames on the stack for each nested type are small. */
static dds_return_t xt_validate_impl (struct ddsi_domaingv *gv, struct xt_validate_context *context,
    const struct xt_type *parent, const struct xt_type *t, bool in_key, enum xt_validate_edge edge, bool indirect_edge,
    uint32_t path_depth, uint32_t *depth)
{
  dds_return_t ret;
  struct xt_validate_node *node;
  bool skip;

  *depth = 0;
  if (path_depth >= XT_VALIDATE_MAX_PATH)
  {
    GVTRACE ("type validation path exceeds %u types\n", XT_VALIDATE_MAX_PATH);
    return DDS_RETCODE_NOT_ENOUGH_SPACE;
  }

  if ((ret = xt_validate_enter (gv, context, t, in_key, edge, indirect_edge, path_depth, &node, &skip)) != DDS_RETCODE_OK)
    return ret;
  if (skip)
  {
    /* A type on the path is a member of the same recursive type */
    if (node->state == XT_VALIDATE_VALIDATED)
      *depth = node->depth;
    return DDS_RETCODE_OK;
  }

  if (ddsi_xt_missing_definition (t))
    return DDS_RETCODE_OK;
  if (ddsi_type_from_xt_type (t)->scc != NULL)
    context->component_seen = true;
  switch (xt_validate_summary (parent, t, in_key, edge))
  {
    case XT_VALIDATE_DESCEND:
      break;
    case XT_VALIDATE_KNOWN_INVALID:
      GVTRACE ("type " PTYPEIDFMT " is not valid in a key\n", PTYPEID (t->id.x));
      return DDS_RETCODE_BAD_PARAMETER;
    case XT_VALIDATE_IN_PROGRESS:
    case XT_VALIDATE_KNOWN_VALID: {
      /* The depth of a member of a recursive type is that of the type */
      const struct ddsi_type *type = ddsi_type_from_xt_type (t);
      const bool known = !xt_definition_in_progress (type);
      if (known)
        *depth = type->nesting_depth;
      node->depth = *depth;
      node->component_depth = known && type->scc != NULL;
      node->summary = true;
      node->state = XT_VALIDATE_VALIDATED;
      return DDS_RETCODE_OK;
    }
  }

  switch (t->_d)
  {
    case DDS_XTypes_TK_STRUCTURE:
      ret = xt_validate_struct (gv, context, t, in_key, path_depth, depth);
      break;
    case DDS_XTypes_TK_UNION:
      ret = xt_validate_union (gv, context, t, in_key, path_depth, depth);
      break;
    default:
      ret = xt_validate_indirect (gv, context, t, in_key, path_depth, depth);
      break;
  }
  if (ret != DDS_RETCODE_OK)
    return ret;

  const struct ddsi_type_scc *scc = ddsi_type_from_xt_type (t)->scc;
  const bool component_entry = scc != NULL && (parent == NULL || !xt_same_component (parent, t));
  if (component_entry)
    *depth = xt_validate_component_depth (context, scc, *depth);
  if (*depth > DDS_MAX_TYPE_NESTING_DEPTH)
  {
    xt_warn_too_deep (gv, t);
    context->too_deep = true;
    return DDS_RETCODE_BAD_PARAMETER;
  }
  node->depth = *depth;
  node->state = XT_VALIDATE_VALIDATED;
  if (component_entry)
    xt_validate_set_component_depth (context, scc, *depth);
  return DDS_RETCODE_OK;
}

/* Sets *DEP to the dependency of T at INDEX, which may be absent, and
   *CONTAINED to whether a value of T contains one of it directly, rather
   than an empty sequence or map, or an absent @optional or @external
   member can hold it. Returns false if T has no dependency at INDEX. */
static bool xt_validate_dep_at (const struct xt_type *t, uint32_t index, const struct ddsi_type **dep, bool *contained)
{
  *dep = NULL;
  *contained = true;
  switch (t->_d)
  {
    case DDS_XTypes_TK_STRUCTURE:
      if (index == 0)
        *dep = t->_u.structure.base_type;
      else if (index - 1 < t->_u.structure.members.length)
      {
        *dep = t->_u.structure.members.seq[index - 1].type;
        *contained = !xt_validate_is_indirect_edge (t->_u.structure.members.seq[index - 1].flags);
      }
      else
        return false;
      return true;
    case DDS_XTypes_TK_UNION:
      if (index == 0)
        *dep = t->_u.union_type.disc_type;
      else if (index - 1 < t->_u.union_type.members.length)
      {
        *dep = t->_u.union_type.members.seq[index - 1].type;
        *contained = !xt_validate_is_indirect_edge (t->_u.union_type.members.seq[index - 1].flags);
      }
      else
        return false;
      return true;
    case DDS_XTypes_TK_ALIAS:
      *dep = t->_u.alias.related_type;
      return index == 0;
    case DDS_XTypes_TK_SEQUENCE:
      *dep = t->_u.seq.c.element_type;
      *contained = false;
      return index == 0;
    case DDS_XTypes_TK_ARRAY:
      *dep = t->_u.array.c.element_type;
      *contained = !xt_validate_is_indirect_edge (t->_u.array.c.element_flags);
      return index == 0;
    case DDS_XTypes_TK_MAP:
      *dep = (index == 0) ? t->_u.map.key_type : t->_u.map.c.element_type;
      *contained = false;
      return index < 2;
    default:
      return false;
  }
}

/* The node of T of which the validation followed the dependencies, in or
   outside the key, or NULL if it used a summary of T or T has no
   definition. A type has the same dependencies in both. */
static struct xt_validate_node *xt_validate_cycle_node (const struct xt_validate_context *context, const struct xt_type *t)
{
  for (int k = 0; k < 2; k++)
  {
    const struct xt_validate_node templ = { .type = t, .in_key = (k == 1) };
    struct xt_validate_node *node = ddsrt_hh_lookup (context->types, &templ);
    if (node != NULL && !node->summary)
      return node;
  }
  return NULL;
}

enum xt_validate_cycle_kind {
  XT_VALIDATE_CYCLE_CONTAINED,     /* a value contains itself */
  XT_VALIDATE_CYCLE_NOT_AGGREGATE  /* a type that is not a struct or union is recursive */
};

/* Whether a cycle of kind KIND can go from T to DEP, given CONTAINED */
static bool xt_validate_cycle_edge (enum xt_validate_cycle_kind kind, const struct xt_type *t, const struct ddsi_type *dep, bool contained)
{
  switch (kind)
  {
    case XT_VALIDATE_CYCLE_CONTAINED:
      return contained;
    case XT_VALIDATE_CYCLE_NOT_AGGREGATE:
      return !xt_validate_is_aggregate (t) && !xt_validate_is_aggregate (&dep->xt);
  }
  return false;
}

/* Looks for a cycle of kind KIND through the types of which the validation
   followed the dependencies, by a depth-first search from each that has
   not been visited, restricted to the dependencies that such a cycle can
   follow. A dependency on a type on the path closes one. Each search
   marks the types it visits with its own values of cycle_mark, so that
   each type and dependency is looked at once. */
static dds_return_t xt_validate_cycles_kind (struct ddsi_domaingv *gv, struct xt_validate_context *context, enum xt_validate_cycle_kind kind,
    struct xt_validate_cycle_frame **path, uint32_t *path_size)
{
  const uint8_t on_path = (kind == XT_VALIDATE_CYCLE_CONTAINED) ? 1 : 3, done = (uint8_t) (on_path + 1);
  struct ddsrt_hh_iter it;
  for (struct xt_validate_node *start = ddsrt_hh_iter_first (context->types, &it); start; start = ddsrt_hh_iter_next (&it))
  {
    if (start->cycle_mark >= on_path || xt_validate_cycle_node (context, start->type) != start ||
        (kind == XT_VALIDATE_CYCLE_NOT_AGGREGATE && xt_validate_is_aggregate (start->type)))
      continue;
    uint32_t n = 0;
    (*path)[n++] = (struct xt_validate_cycle_frame) { .node = start, .next = 0 };
    start->cycle_mark = on_path;
    while (n > 0)
    {
      struct xt_validate_cycle_frame * const frame = &(*path)[n - 1];
      const struct ddsi_type *dep;
      bool contained;
      if (!xt_validate_dep_at (frame->node->type, frame->next++, &dep, &contained))
      {
        frame->node->cycle_mark = done;
        n--;
        continue;
      }
      struct xt_validate_node *dep_node;
      if (dep == NULL || !xt_validate_cycle_edge (kind, frame->node->type, dep, contained) ||
          (dep_node = xt_validate_cycle_node (context, &dep->xt)) == NULL || dep_node->cycle_mark == done)
        continue;
      if (dep_node->cycle_mark == on_path)
      {
        GVTRACE ("type " PTYPEIDFMT " %s: invalid recursive type, %s\n", PTYPEID (dep->xt.id.x), xt_typeid_gen_type_name (&dep->xt),
                 (kind == XT_VALIDATE_CYCLE_CONTAINED) ? "it contains itself" : "a cycle through it has no struct or union");
        return DDS_RETCODE_BAD_PARAMETER;
      }
      if (n == *path_size)
      {
        /* Bounded by the number of types */
        const uint32_t size = 2 * *path_size;
        struct xt_validate_cycle_frame *p = ddsrt_malloc_s ((size_t) size * sizeof (*p));
        if (p == NULL)
          return DDS_RETCODE_OUT_OF_RESOURCES;
        memcpy (p, *path, (size_t) n * sizeof (*p));
        if (*path != context->cycle_path)
          ddsrt_free (*path);
        *path = p;
        *path_size = size;
      }
      (*path)[n++] = (struct xt_validate_cycle_frame) { .node = dep_node, .next = 0 };
      dep_node->cycle_mark = on_path;
    }
  }
  return DDS_RETCODE_OK;
}

/* A recursive IDL type must be an aggregate, with indirection provided by
   a sequence or map, or an @external/@optional member. That is, every
   cycle of types must have a struct or union, and a dependency that a value
   need not contain, else it is of infinite size or not an aggregate. The
   validation enters each type once, and a cycle need not be on the path by
   which it entered its types, so that it checks the cycles once it knows
   all types, if it found any. Aliases count as neither. */
static dds_return_t xt_validate_cycles (struct ddsi_domaingv *gv, struct xt_validate_context *context)
{
  struct xt_validate_cycle_frame *path = context->cycle_path;
  uint32_t path_size = (uint32_t) (sizeof (context->cycle_path) / sizeof (context->cycle_path[0]));
  dds_return_t ret;
  if ((ret = xt_validate_cycles_kind (gv, context, XT_VALIDATE_CYCLE_CONTAINED, &path, &path_size)) == DDS_RETCODE_OK)
    ret = xt_validate_cycles_kind (gv, context, XT_VALIDATE_CYCLE_NOT_AGGREGATE, &path, &path_size);
  if (path != context->cycle_path)
    ddsrt_free (path);
  return ret;
}

/* Clears key_valid of the nodes in a key in CONTEXT that contain one in a
   key that is not to be recorded as valid there, directly or through
   others, using what each type depends on, also the dependencies that the
   validation did not follow in a key, which at worst records less. Returns
   false if it ran out of memory. */
static bool xt_validate_withdraw_key_valid (const struct xt_validate_context *context)
{
  struct ddsrt_hh_iter it;
  uint32_t n = 0, m = 0;
  for (struct xt_validate_node *node = ddsrt_hh_iter_first (context->types, &it); node; node = ddsrt_hh_iter_next (&it))
    node->index = n++;
  struct xt_validate_node **nodes = ddsrt_malloc_s ((n > 0 ? n : 1) * sizeof (*nodes));
  uint32_t *first = ddsrt_calloc_s (n + 1, sizeof (*first));
  uint32_t *work = ddsrt_malloc_s ((n > 0 ? n : 1) * sizeof (*work));
  uint32_t *parents = NULL;
  bool ok = false;
  if (nodes == NULL || first == NULL || work == NULL)
    goto out;
  /* The edges from a dependency to the type that can still be recorded
     valid, grouped by the dependency */
  for (int pass = 0; pass < 2; pass++)
  {
    for (struct xt_validate_node *node = ddsrt_hh_iter_first (context->types, &it); node; node = ddsrt_hh_iter_next (&it))
    {
      nodes[node->index] = node;
      if (!node->key_valid)
        continue;
      const struct ddsi_type *dep;
      bool contained;
      for (uint32_t i = 0; xt_validate_dep_at (node->type, i, &dep, &contained); i++)
      {
        const struct xt_validate_node templ = { .type = dep ? &dep->xt : NULL, .in_key = true };
        const struct xt_validate_node *dep_node;
        if (dep == NULL || (dep_node = ddsrt_hh_lookup (context->types, &templ)) == NULL || dep_node == node || dep_node->summary)
          continue;
        if (pass == 0)
        {
          first[dep_node->index + 1]++;
          m++;
        }
        else
          parents[work[dep_node->index]++] = node->index;
      }
    }
    if (pass == 0)
    {
      for (uint32_t k = 0; k < n; k++)
        first[k + 1] += first[k];
      for (uint32_t k = 0; k < n; k++)
        work[k] = first[k];
      if ((parents = ddsrt_malloc_s ((m > 0 ? m : 1) * sizeof (*parents))) == NULL)
        goto out;
    }
  }
  /* From the nodes in a key that are not to be recorded valid there, which
     are not summarised, to those containing them */
  uint32_t nwork = 0;
  for (uint32_t k = 0; k < n; k++)
    if (nodes[k]->in_key && !nodes[k]->summary && !nodes[k]->key_valid)
      work[nwork++] = k;
  while (nwork > 0)
  {
    const uint32_t k = work[--nwork];
    for (uint32_t i = first[k]; i < first[k + 1]; i++)
    {
      struct xt_validate_node *parent = nodes[parents[i]];
      if (parent->key_valid)
      {
        parent->key_valid = false;
        work[nwork++] = parents[i];
      }
    }
  }
  ok = true;
out:
  ddsrt_free (parents);
  ddsrt_free (work);
  ddsrt_free (first);
  ddsrt_free (nodes);
  return ok;
}

/* Records whether the types validated in a key in CONTEXT, of which the
   validation returned RET, are valid there, so that they are not followed
   again for each type containing them.

   A validation succeeds only if every type it follows is valid in the way
   it is used. If it failed, the types it finished validating are valid,
   except for the members of a recursive type of which a member was still
   being validated: those are valid only if the members that were still
   being validated are, and so are the types containing them. The types
   still being validated are those containing the one that is not valid,
   and so are not valid either. That does not follow if it took a path too
   long, and the nesting depth of a recursive type depends on which of its
   members were validated before, so then it records none of the members
   of a recursive type, nor, if it followed one, that a type is not valid
   because it nests too deep. Nor does it follow if it ran out of memory.

   It keeps the invariant that a type recorded valid in a key has in its
   key only types that are recorded valid there or of which the definition
   is missing: a type that becomes invalid there is followed to the types
   containing it that are recorded valid (set_type_key_invalid), and else
   later validations would follow all its members again for every type
   that has it in its key.

   Only the library's types have something to record, and their validity is
   kept up to date by it, see ddsi_type::key_validity. A type of which that
   is not known is not in the key of a type known to be valid there, so
   recording that it is not valid needs no further changes. */
static void xt_validate_record_key_validity (const struct xt_validate_context *context, dds_return_t ret)
{
  const bool failed = ret != DDS_RETCODE_OK && ret != DDS_RETCODE_OUT_OF_RESOURCES && ret != DDS_RETCODE_NOT_ENOUGH_SPACE;
  const bool record_invalid = failed && !(context->component_seen && context->too_deep);
  struct ddsrt_hh_iter it;
  /* The recursive types of which a member was still being validated, which
     are all on the path */
  const struct ddsi_type_scc *unfinished[XT_VALIDATE_MAX_PATH + 1];
  uint32_t n_unfinished = 0;
  bool record_recursive = (ret == DDS_RETCODE_OK);
  if (failed)
  {
    record_recursive = true;
    for (const struct xt_validate_node *node = ddsrt_hh_iter_first (context->types, &it); node && record_recursive; node = ddsrt_hh_iter_next (&it))
    {
      const struct ddsi_type_scc *scc = ddsi_type_from_xt_type (node->type)->scc;
      if (node->state == XT_VALIDATE_VALIDATED || scc == NULL)
        continue;
      if (n_unfinished < sizeof (unfinished) / sizeof (unfinished[0]))
        unfinished[n_unfinished++] = scc;
      else
        record_recursive = false;
    }
  }
  for (struct xt_validate_node *node = ddsrt_hh_iter_first (context->types, &it); node; node = ddsrt_hh_iter_next (&it))
  {
    node->key_valid = false;
    if (!node->in_key || node->summary || node->state != XT_VALIDATE_VALIDATED)
      continue;
    const struct ddsi_type *type = ddsi_type_from_xt_type (node->type);
    if ((type->state != DDSI_TYPE_PARTIAL_RESOLVED && type->state != DDSI_TYPE_RESOLVED) || type->retry_validation)
      continue;
    bool valid = (ret == DDS_RETCODE_OK || type->scc == NULL);
    if (!valid && record_recursive)
    {
      valid = true;
      for (uint32_t k = 0; k < n_unfinished && valid; k++)
        valid = (unfinished[k] != type->scc);
    }
    node->key_valid = valid;
  }
  if (ret != DDS_RETCODE_OK && !xt_validate_withdraw_key_valid (context))
  {
    for (struct xt_validate_node *node = ddsrt_hh_iter_first (context->types, &it); node; node = ddsrt_hh_iter_next (&it))
      node->key_valid = false;
  }
  for (const struct xt_validate_node *node = ddsrt_hh_iter_first (context->types, &it); node; node = ddsrt_hh_iter_next (&it))
  {
    if (!node->in_key || node->summary)
      continue;
    struct ddsi_type *type = (struct ddsi_type *) ddsi_type_from_xt_type (node->type);
    if ((type->state != DDSI_TYPE_PARTIAL_RESOLVED && type->state != DDSI_TYPE_RESOLVED) || type->retry_validation)
      continue;
    if (node->key_valid)
      type->key_validity = DDSI_TYPE_KEY_VALID;
    else if (node->state != XT_VALIDATE_VALIDATED && record_invalid && type->key_validity == DDSI_TYPE_KEY_UNKNOWN)
      type->key_validity = DDSI_TYPE_KEY_INVALID;
  }
}

size_t ddsi_xt_validate_context_size (void)
{
  return sizeof (struct xt_validate_context);
}

static dds_return_t xt_validate_top (struct ddsi_domaingv *gv, const struct ddsi_type *type, bool in_key, uint32_t *depth)
{
  struct xt_validate_context *context;
  dds_return_t ret;
  if ((context = ddsrt_malloc_s (sizeof (*context))) == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;
  if ((ret = xt_validate_context_init (context, gv->config.allow_recursive_types)) != DDS_RETCODE_OK)
  {
    ddsrt_free (context);
    return ret;
  }
  uint32_t d;
  ret = xt_validate_impl (gv, context, NULL, &type->xt, in_key, XT_VALIDATE_EDGE_TOP, false, 0, &d);
  bool record = true;
  if (ret == DDS_RETCODE_OK && context->cycle_seen && !in_key)
  {
    /* What matters in the key is not the validity of its cycles, as the
       validation for resolution checks those. Nothing is recorded if they
       are not known to be valid: the types on an invalid one become
       invalid. */
    ret = xt_validate_cycles (gv, context);
    record = (ret == DDS_RETCODE_OK);
  }
  if (record)
    xt_validate_record_key_validity (context, ret);
  xt_validate_context_fini (context);
  ddsrt_free (context);
  if (ret == DDS_RETCODE_NOT_ENOUGH_SPACE)
  {
    /* The path gets this long only through a chain of nested types that is
       too long, which more definitions can only make longer */
    xt_warn_too_deep (gv, &type->xt);
    ret = DDS_RETCODE_BAD_PARAMETER;
  }
  if (ret == DDS_RETCODE_OK && depth)
    *depth = d;
  return ret;
}

dds_return_t ddsi_xt_validate_for_resolution (struct ddsi_domaingv *gv, const struct ddsi_type *type, uint32_t *depth)
{
  return xt_validate_top (gv, type, false, depth);
}

dds_return_t ddsi_xt_validate_key (struct ddsi_domaingv *gv, const struct ddsi_type *type)
{
  return xt_validate_top (gv, type, true, NULL);
}

static void xt_dependency_use (const struct ddsi_type *dep, uint32_t uses, ddsi_xt_dependency_use_fn fn, void *arg)
{
  if (dep != NULL)
    fn (arg, dep, uses);
}

void ddsi_xt_get_dependency_uses (struct ddsi_domaingv *gv, const struct xt_type *t, ddsi_xt_dependency_use_fn fn, void *arg)
{
  /* This follows what the validation does: for each of the types T refers
     to, whether it is in the key, when T is validated as a topic type and
     when as a type in a key, and whether T looks at its definition */
  if (ddsi_xt_missing_definition (t))
    return;
  switch (t->_d)
  {
    case DDS_XTypes_TK_STRUCTURE: {
      bool implicit_keys;
      if (xt_struct_implicit_keys (gv, t, &implicit_keys) != DDS_RETCODE_OK)
        implicit_keys = false;
      xt_dependency_use (t->_u.structure.base_type, DDSI_XT_USE_DEFINITION | (xt_struct_has_key (t) ? 0 : DDSI_XT_USE_IN_KEY), fn, arg);
      for (uint32_t n = 0; n < t->_u.structure.members.length; n++)
      {
        const bool key = (t->_u.structure.members.seq[n].flags & DDS_XTypes_IS_KEY) != 0;
        xt_dependency_use (t->_u.structure.members.seq[n].type, (key ? DDSI_XT_USE_KEY : 0) | ((key || implicit_keys) ? DDSI_XT_USE_IN_KEY : 0), fn, arg);
      }
      break;
    }
    case DDS_XTypes_TK_UNION: {
      const bool disc_is_key = (t->_u.union_type.disc_flags & DDS_XTypes_IS_KEY) != 0;
      xt_dependency_use (t->_u.union_type.disc_type, DDSI_XT_USE_DEFINITION | DDSI_XT_USE_IN_KEY | (disc_is_key ? DDSI_XT_USE_KEY : 0), fn, arg);
      for (uint32_t n = 0; n < t->_u.union_type.members.length; n++)
        xt_dependency_use (t->_u.union_type.members.seq[n].type, disc_is_key ? 0 : DDSI_XT_USE_IN_KEY, fn, arg);
      break;
    }
    case DDS_XTypes_TK_ALIAS:
      xt_dependency_use (t->_u.alias.related_type, DDSI_XT_USE_DEFINITION | DDSI_XT_USE_IN_KEY, fn, arg);
      break;
    case DDS_XTypes_TK_SEQUENCE:
      xt_dependency_use (t->_u.seq.c.element_type, DDSI_XT_USE_IN_KEY, fn, arg);
      break;
    case DDS_XTypes_TK_ARRAY:
      xt_dependency_use (t->_u.array.c.element_type, DDSI_XT_USE_DEFINITION | DDSI_XT_USE_IN_KEY, fn, arg);
      break;
    case DDS_XTypes_TK_MAP:
      xt_dependency_use (t->_u.map.key_type, DDSI_XT_USE_IN_KEY, fn, arg);
      xt_dependency_use (t->_u.map.c.element_type, DDSI_XT_USE_IN_KEY, fn, arg);
      break;
    default:
      break;
  }
}

dds_return_t ddsi_xt_validate (struct ddsi_domaingv *gv, const struct ddsi_type *type)
{
  return ddsi_xt_validate_for_resolution (gv, type, NULL);
}

static dds_return_t xt_validate_decoded_type (struct ddsi_domaingv *gv, const struct ddsi_type *type)
{
  /* The library validates an in-progress installation again when all its
     dependencies are ready */
  return ddsi_xt_validate (gv, type);
}

struct xt_sort_key {
  int64_t key;
  uint32_t index;
};

static int xt_sort_key_cmp (const void *va, const void *vb)
{
  const struct xt_sort_key *a = va, *b = vb;
  if (a->key != b->key)
    return (a->key < b->key) ? -1 : 1;
  return (a->index < b->index) ? -1 : (a->index > b->index);
}

/* Sorts the CNT KEYS, with INDEX the position in the type object, and
   returns for each position in the type object the index in sorted order */
static uint32_t *xt_sort_received_order (struct xt_sort_key *keys, uint32_t cnt)
{
  qsort (keys, cnt, sizeof (*keys), xt_sort_key_cmp);
  uint32_t *received_order = ddsrt_malloc (cnt * sizeof (*received_order));
  for (uint32_t k = 0; k < cnt; k++)
    received_order[keys[k].index] = k;
  return received_order;
}

/* XTypes 1.3 7.3.4.5 requires the literals of an enum in increasing order of
   value. If AllowUnsortedLiterals is set, sort those of a type object that
   lists them in another order, remembering that order for reproducing the
   type object, so its identifier stays the same. Sorting puts equal values
   next to each other, where validation refuses them. */
static void xt_enum_sort_literals (struct ddsi_domaingv *gv, struct xt_type *xt)
{
  struct xt_enum * const e = &xt->_u.enum_type;
  const uint32_t cnt = e->literals.length;
  e->received_order = NULL;
  e->implicit_default = false;
  if (!gv->config.allow_unsorted_literals)
    return;
  uint32_t n;
  for (n = 1; n < cnt && e->literals.seq[n].value >= e->literals.seq[n - 1].value; n++)
    ;
  if (n >= cnt)
    return;

  /* Without a literal flagged as default, the default is the first one in
     the type object. Flag it, so that sorting does not change the default */
  bool has_default = false;
  for (n = 0; n < cnt && !has_default; n++)
    has_default = (e->literals.seq[n].flags & DDS_XTypes_IS_DEFAULT);
  if (!has_default)
  {
    e->literals.seq[0].flags |= DDS_XTypes_IS_DEFAULT;
    e->implicit_default = true;
  }

  struct xt_sort_key *keys = ddsrt_malloc (cnt * sizeof (*keys));
  for (n = 0; n < cnt; n++)
    keys[n] = (struct xt_sort_key) { .key = e->literals.seq[n].value, .index = n };
  e->received_order = xt_sort_received_order (keys, cnt);
  struct xt_enum_literal *seq = ddsrt_malloc (cnt * sizeof (*seq));
  for (n = 0; n < cnt; n++)
    seq[n] = e->literals.seq[keys[n].index];
  ddsrt_free (e->literals.seq);
  e->literals.seq = seq;
  ddsrt_free (keys);
  GVTRACE ("type " PTYPEIDFMT "%s%s: enum literals not in increasing order of value (XTypes 1.3 7.3.4.5), sorted because of AllowUnsortedLiterals\n",
      PTYPEID (xt->id.x), e->detail.type_name[0] ? " " : "", e->detail.type_name);
}

/* As xt_enum_sort_literals, for the flags of a bitmask by position */
static void xt_bitmask_sort_flags (struct ddsi_domaingv *gv, struct xt_type *xt)
{
  struct xt_bitmask * const b = &xt->_u.bitmask;
  const uint32_t cnt = b->bitflags.length;
  b->received_order = NULL;
  if (!gv->config.allow_unsorted_literals)
    return;
  uint32_t n;
  for (n = 1; n < cnt && b->bitflags.seq[n].position >= b->bitflags.seq[n - 1].position; n++)
    ;
  if (n >= cnt)
    return;

  struct xt_sort_key *keys = ddsrt_malloc (cnt * sizeof (*keys));
  for (n = 0; n < cnt; n++)
    keys[n] = (struct xt_sort_key) { .key = b->bitflags.seq[n].position, .index = n };
  b->received_order = xt_sort_received_order (keys, cnt);
  struct xt_bitflag *seq = ddsrt_malloc (cnt * sizeof (*seq));
  for (n = 0; n < cnt; n++)
    seq[n] = b->bitflags.seq[keys[n].index];
  ddsrt_free (b->bitflags.seq);
  b->bitflags.seq = seq;
  ddsrt_free (keys);
  GVTRACE ("type " PTYPEIDFMT "%s%s: bitmask flags not in increasing order of position (XTypes 1.3 7.3.4.5), sorted because of AllowUnsortedLiterals\n",
      PTYPEID (xt->id.x), b->detail.type_name[0] ? " " : "", b->detail.type_name);
}

static dds_return_t add_minimal_typeobj (struct ddsi_domaingv *gv, struct xt_type *xt, const struct DDS_XTypes_TypeObject *to)
{
  const struct DDS_XTypes_MinimalTypeObject *mto = &to->_u.minimal;
  dds_return_t ret = DDS_RETCODE_OK;
  if (!xt->_d)
    xt->_d = mto->_d;
  else if (xt->_d != mto->_d)
  {
    GVTRACE ("typeobject has invalid type kind\n");
    ret = DDS_RETCODE_BAD_PARAMETER;
    goto err_tk;
  }
  switch (mto->_d)
  {
    case DDS_XTypes_TK_ALIAS:
      xt->_u.alias.flags = mto->_u.alias_type.alias_flags;
      if ((ret = ddsi_type_register_dep (gv, &xt->id, &xt->_u.alias.related_type, &mto->_u.alias_type.body.common.related_type)) != DDS_RETCODE_OK)
        goto err_to;
      xt->_u.alias.related_flags = mto->_u.alias_type.body.common.related_flags;
      break;
    case DDS_XTypes_TK_ANNOTATION:
      ret = DDS_RETCODE_UNSUPPORTED; /* FIXME: not implemented */
      goto err_to;
    case DDS_XTypes_TK_STRUCTURE:
      xt->_u.structure.flags = mto->_u.struct_type.struct_flags;
      if (mto->_u.struct_type.header.base_type._d)
      {
        if ((ret = ddsi_type_register_dep (gv, &xt->id, &xt->_u.structure.base_type, &mto->_u.struct_type.header.base_type)) != DDS_RETCODE_OK)
          goto err_to;
      }
      else
        xt->_u.structure.base_type = NULL;
      xt->_u.structure.members.length = mto->_u.struct_type.member_seq._length;
      xt->_u.structure.members.seq = ddsrt_calloc (xt->_u.structure.members.length, sizeof (*xt->_u.structure.members.seq));
      for (uint32_t n = 0; n < xt->_u.structure.members.length; n++)
      {
        xt->_u.structure.members.seq[n].id = mto->_u.struct_type.member_seq._buffer[n].common.member_id;
        xt->_u.structure.members.seq[n].flags = mto->_u.struct_type.member_seq._buffer[n].common.member_flags;
        if ((ret = ddsi_type_register_dep (gv, &xt->id, &xt->_u.structure.members.seq[n].type, &mto->_u.struct_type.member_seq._buffer[n].common.member_type_id)) != DDS_RETCODE_OK)
        {
          for (uint32_t m = 0; m < n; m++)
            ddsi_type_unref_locked (gv, xt->_u.structure.members.seq[m].type);
          if (xt->_u.structure.base_type)
            ddsi_type_unref_locked (gv, xt->_u.structure.base_type);
          ddsrt_free (xt->_u.structure.members.seq);
          goto err_to;
        }
        memcpy (xt->_u.structure.members.seq[n].detail.name_hash, mto->_u.struct_type.member_seq._buffer[n].detail.name_hash,
          sizeof (xt->_u.structure.members.seq[n].detail.name_hash));
      }
      /* Made when needed if there is not enough memory now */
      xt->_u.structure.order = xt_struct_member_order_new (xt, false);
      break;
    case DDS_XTypes_TK_UNION:
      xt->_u.union_type.flags = mto->_u.union_type.union_flags;
      if ((ret = ddsi_type_register_dep (gv, &xt->id, &xt->_u.union_type.disc_type, &mto->_u.union_type.discriminator.common.type_id)) != DDS_RETCODE_OK)
        goto err_to;
      xt->_u.union_type.disc_flags = mto->_u.union_type.discriminator.common.member_flags;
      xt->_u.union_type.members.length = mto->_u.union_type.member_seq._length;
      xt->_u.union_type.members.seq = ddsrt_calloc (xt->_u.union_type.members.length, sizeof (*xt->_u.union_type.members.seq));
      for (uint32_t n = 0; n < xt->_u.union_type.members.length; n++)
      {
        xt->_u.union_type.members.seq[n].id = mto->_u.union_type.member_seq._buffer[n].common.member_id;
        xt->_u.union_type.members.seq[n].flags = mto->_u.union_type.member_seq._buffer[n].common.member_flags;
        if ((ret = ddsi_type_register_dep (gv, &xt->id, &xt->_u.union_type.members.seq[n].type, &mto->_u.union_type.member_seq._buffer[n].common.type_id)) != DDS_RETCODE_OK)
        {
          for (uint32_t m = 0; m < n; m++)
          {
            ddsi_type_unref_locked (gv, xt->_u.union_type.members.seq[m].type);
            ddsrt_free (xt->_u.union_type.members.seq[m].label_seq._buffer);
          }
          ddsi_type_unref_locked (gv, xt->_u.union_type.disc_type);
          ddsrt_free (xt->_u.union_type.members.seq);
          goto err_to;
        }
        xt->_u.union_type.members.seq[n].label_seq._length = mto->_u.union_type.member_seq._buffer[n].common.label_seq._length;
        if (xt->_u.union_type.members.seq[n].label_seq._length > 0) {
          xt->_u.union_type.members.seq[n].label_seq._buffer =
            ddsrt_memdup (mto->_u.union_type.member_seq._buffer[n].common.label_seq._buffer,
                          mto->_u.union_type.member_seq._buffer[n].common.label_seq._length * sizeof (*mto->_u.union_type.member_seq._buffer[n].common.label_seq._buffer));
          xt->_u.union_type.members.seq[n].label_seq._release = true;
        } else {
          xt->_u.union_type.members.seq[n].label_seq._buffer = NULL;
          xt->_u.union_type.members.seq[n].label_seq._release = false;
        }
        memcpy (xt->_u.union_type.members.seq[n].detail.name_hash, mto->_u.union_type.member_seq._buffer[n].detail.name_hash,
          sizeof (xt->_u.union_type.members.seq[n].detail.name_hash));
      }
      break;
    case DDS_XTypes_TK_BITSET:
      xt->_u.bitset.flags = mto->_u.bitset_type.bitset_flags;
      xt->_u.bitset.fields.length = mto->_u.bitset_type.field_seq._length;
      xt->_u.bitset.fields.seq = ddsrt_calloc (xt->_u.bitset.fields.length, sizeof (*xt->_u.bitset.fields.seq));
      for (uint32_t n = 0; n < xt->_u.bitset.fields.length; n++)
      {
        xt->_u.bitset.fields.seq[n].position = mto->_u.bitset_type.field_seq._buffer[n].common.position;
        xt->_u.bitset.fields.seq[n].flags = mto->_u.bitset_type.field_seq._buffer[n].common.flags;
        xt->_u.bitset.fields.seq[n].bitcount = mto->_u.bitset_type.field_seq._buffer[n].common.bitcount;
        xt->_u.bitset.fields.seq[n].holder_type = mto->_u.bitset_type.field_seq._buffer[n].common.holder_type;
        xt->_u.bitset.fields.seq[n].flags = mto->_u.bitset_type.field_seq._buffer[n].common.flags;
        memcpy (xt->_u.bitset.fields.seq[n].detail.name_hash, mto->_u.bitset_type.field_seq._buffer[n].name_hash,
          sizeof (xt->_u.bitset.fields.seq[n].detail.name_hash));
      }
      break;
    case DDS_XTypes_TK_SEQUENCE:
      xt->_u.seq.c.flags = mto->_u.sequence_type.collection_flag;
      if ((ret = ddsi_type_register_dep (gv, &xt->id, &xt->_u.seq.c.element_type, &mto->_u.sequence_type.element.common.type)) != DDS_RETCODE_OK)
        goto err_to;
      xt->_u.seq.c.element_flags = mto->_u.sequence_type.element.common.element_flags;
      xt->_u.seq.bound = mto->_u.sequence_type.header.common.bound;
      break;
    case DDS_XTypes_TK_ARRAY:
      xt->_u.array.c.flags = mto->_u.array_type.collection_flag;
      if ((ret = ddsi_type_register_dep (gv, &xt->id, &xt->_u.array.c.element_type, &mto->_u.array_type.element.common.type)) != DDS_RETCODE_OK)
        goto err_to;
      xt->_u.array.c.element_flags = mto->_u.array_type.element.common.element_flags;
      xt_lbounds_dup (&xt->_u.array.bounds, &mto->_u.array_type.header.common.bound_seq);
      break;
    case DDS_XTypes_TK_MAP:
      xt->_u.map.c.flags = mto->_u.map_type.collection_flag;
      if ((ret = ddsi_type_register_dep (gv, &xt->id, &xt->_u.map.c.element_type, &mto->_u.map_type.element.common.type)) != DDS_RETCODE_OK)
        goto err_to;
      xt->_u.map.c.element_flags = mto->_u.map_type.element.common.element_flags;
      if ((ret = ddsi_type_register_dep (gv, &xt->id, &xt->_u.map.key_type, &mto->_u.map_type.key.common.type)) != DDS_RETCODE_OK)
      {
        ddsi_type_unref_locked (gv, xt->_u.map.c.element_type);
        goto err_to;
      }
      xt->_u.map.key_flags = mto->_u.map_type.key.common.element_flags;
      xt->_u.map.bound = mto->_u.map_type.header.common.bound;
      break;
    case DDS_XTypes_TK_ENUM:
      xt->_u.enum_type.flags = mto->_u.enumerated_type.enum_flags;
      xt->_u.enum_type.bit_bound = mto->_u.enumerated_type.header.common.bit_bound;
      xt->_u.enum_type.literals.length = mto->_u.enumerated_type.literal_seq._length;
      xt->_u.enum_type.literals.seq = ddsrt_calloc (xt->_u.enum_type.literals.length, sizeof (*xt->_u.enum_type.literals.seq));
      for (uint32_t n = 0; n < xt->_u.enum_type.literals.length; n++)
      {
        xt->_u.enum_type.literals.seq[n].value = mto->_u.enumerated_type.literal_seq._buffer[n].common.value;
        xt->_u.enum_type.literals.seq[n].flags = mto->_u.enumerated_type.literal_seq._buffer[n].common.flags;
        memcpy (xt->_u.enum_type.literals.seq[n].detail.name_hash, mto->_u.enumerated_type.literal_seq._buffer[n].detail.name_hash,
          sizeof (xt->_u.enum_type.literals.seq[n].detail.name_hash));
      }
      xt_enum_sort_literals (gv, xt);
      break;
    case DDS_XTypes_TK_BITMASK:
      xt->_u.bitmask.flags = mto->_u.bitmask_type.bitmask_flags;
      xt->_u.bitmask.bit_bound = mto->_u.bitmask_type.header.common.bit_bound;
      xt->_u.bitmask.bitflags.length = mto->_u.bitmask_type.flag_seq._length;
      xt->_u.bitmask.bitflags.seq = ddsrt_calloc (xt->_u.bitmask.bitflags.length, sizeof (*xt->_u.bitmask.bitflags.seq));
      for (uint32_t n = 0; n < xt->_u.bitmask.bitflags.length; n++)
      {
        xt->_u.bitmask.bitflags.seq[n].position = mto->_u.bitmask_type.flag_seq._buffer[n].common.position;
        xt->_u.bitmask.bitflags.seq[n].flags = mto->_u.bitmask_type.flag_seq._buffer[n].common.flags;
        memcpy (xt->_u.bitmask.bitflags.seq[n].detail.name_hash, mto->_u.bitmask_type.flag_seq._buffer[n].detail.name_hash,
          sizeof (xt->_u.bitmask.bitflags.seq[n].detail.name_hash));
      }
      xt_bitmask_sort_flags (gv, xt);
      break;
    default:
      ret = DDS_RETCODE_UNSUPPORTED; /* not supported */
      goto err_tk;
  }
  return ret;

err_tk:
err_to:
  xt->_d = DDS_XTypes_TK_NONE;
  return ret;
}

static dds_return_t add_complete_typeobj (struct ddsi_domaingv *gv, struct xt_type *xt, const struct DDS_XTypes_TypeObject *to)
{
  const struct DDS_XTypes_CompleteTypeObject *cto = &to->_u.complete;
  dds_return_t ret = DDS_RETCODE_OK;
  if (!xt->_d)
    xt->_d = cto->_d;
  else if (xt->_d != cto->_d)
  {
    ret = DDS_RETCODE_BAD_PARAMETER;
    goto err_tk;
  }
  switch (cto->_d)
  {
    case DDS_XTypes_TK_ALIAS:
      xt->_u.alias.flags = cto->_u.alias_type.alias_flags;
      if ((ret = ddsi_type_register_dep (gv, &xt->id, &xt->_u.alias.related_type, &cto->_u.alias_type.body.common.related_type)) != DDS_RETCODE_OK)
        goto err_to;
      xt->_u.alias.related_flags = cto->_u.alias_type.body.common.related_flags;
      set_type_detail (&xt->_u.alias.detail, &cto->_u.alias_type.header.detail);
      xt->_u.alias.flags = cto->_u.alias_type.alias_flags;
      xt->_u.alias.related_flags = cto->_u.alias_type.body.common.related_flags;
      break;
    case DDS_XTypes_TK_ANNOTATION:
      ret = DDS_RETCODE_UNSUPPORTED; /* FIXME: not implemented */
      goto err_to;
    case DDS_XTypes_TK_STRUCTURE:
      xt->_u.structure.flags = cto->_u.struct_type.struct_flags;
      if (cto->_u.struct_type.header.base_type._d)
      {
        if ((ret = ddsi_type_register_dep (gv, &xt->id, &xt->_u.structure.base_type, &cto->_u.struct_type.header.base_type)) != DDS_RETCODE_OK)
          goto err_to;
      }
      else
        xt->_u.structure.base_type = NULL;
      set_type_detail (&xt->_u.structure.detail, &cto->_u.struct_type.header.detail);
      xt->_u.structure.members.length = cto->_u.struct_type.member_seq._length;
      xt->_u.structure.members.seq = ddsrt_calloc (xt->_u.structure.members.length, sizeof (*xt->_u.structure.members.seq));
      for (uint32_t n = 0; n < xt->_u.structure.members.length; n++)
      {
        xt->_u.structure.members.seq[n].id = cto->_u.struct_type.member_seq._buffer[n].common.member_id;
        xt->_u.structure.members.seq[n].flags = cto->_u.struct_type.member_seq._buffer[n].common.member_flags;
        if ((ret = ddsi_type_register_dep (gv, &xt->id, &xt->_u.structure.members.seq[n].type, &cto->_u.struct_type.member_seq._buffer[n].common.member_type_id)) != DDS_RETCODE_OK)
        {
          for (uint32_t m = 0; m < n; m++)
          {
            ddsi_type_unref_locked (gv, xt->_u.structure.members.seq[m].type);
            xt_applied_member_annotations_fini (&xt->_u.structure.members.seq[m].detail.annotations);
          }
          xt_applied_type_annotations_fini (&xt->_u.structure.detail.annotations);
          if (xt->_u.structure.base_type)
            ddsi_type_unref_locked (gv, xt->_u.structure.base_type);
          ddsrt_free (xt->_u.structure.members.seq);
          goto err_to;
        }
        set_member_detail (&xt->_u.structure.members.seq[n].detail, &cto->_u.struct_type.member_seq._buffer[n].detail);
      }
      /* Made when needed if there is not enough memory now */
      xt->_u.structure.order = xt_struct_member_order_new (xt, true);
      break;
    case DDS_XTypes_TK_UNION:
      xt->_u.union_type.flags = cto->_u.union_type.union_flags;
      if ((ret = ddsi_type_register_dep (gv, &xt->id, &xt->_u.union_type.disc_type, &cto->_u.union_type.discriminator.common.type_id)) != DDS_RETCODE_OK)
        goto err_to;
      xt->_u.union_type.disc_flags = cto->_u.union_type.discriminator.common.member_flags;
      set_type_annotations (&xt->_u.union_type.disc_annotations, cto->_u.union_type.discriminator.ann_builtin, cto->_u.union_type.discriminator.ann_custom);
      set_type_detail (&xt->_u.union_type.detail, &cto->_u.union_type.header.detail);
      xt->_u.union_type.members.length = cto->_u.union_type.member_seq._length;
      xt->_u.union_type.members.seq = ddsrt_calloc (xt->_u.union_type.members.length, sizeof (*xt->_u.union_type.members.seq));
      for (uint32_t n = 0; n < xt->_u.union_type.members.length; n++)
      {
        xt->_u.union_type.members.seq[n].id = cto->_u.union_type.member_seq._buffer[n].common.member_id;
        xt->_u.union_type.members.seq[n].flags = cto->_u.union_type.member_seq._buffer[n].common.member_flags;
        if ((ret = ddsi_type_register_dep (gv, &xt->id, &xt->_u.union_type.members.seq[n].type, &cto->_u.union_type.member_seq._buffer[n].common.type_id)) != DDS_RETCODE_OK)
        {
          for (uint32_t m = 0; m < n; m++)
          {
            ddsi_type_unref_locked (gv, xt->_u.union_type.members.seq[m].type);
            ddsrt_free (xt->_u.union_type.members.seq[m].label_seq._buffer);
            xt_applied_member_annotations_fini (&xt->_u.union_type.members.seq[m].detail.annotations);
          }
          xt_applied_type_annotations_fini (&xt->_u.union_type.disc_annotations);
          xt_applied_type_annotations_fini (&xt->_u.union_type.detail.annotations);
          ddsi_type_unref_locked (gv, xt->_u.union_type.disc_type);
          ddsrt_free (xt->_u.union_type.members.seq);
          goto err_to;
        }
        xt->_u.union_type.members.seq[n].label_seq._length = cto->_u.union_type.member_seq._buffer[n].common.label_seq._length;
        if (xt->_u.union_type.members.seq[n].label_seq._length > 0) {
          xt->_u.union_type.members.seq[n].label_seq._buffer =
            ddsrt_memdup (cto->_u.union_type.member_seq._buffer[n].common.label_seq._buffer,
                          cto->_u.union_type.member_seq._buffer[n].common.label_seq._length * sizeof (*cto->_u.union_type.member_seq._buffer[n].common.label_seq._buffer));
          xt->_u.union_type.members.seq[n].label_seq._release = true;
        } else {
          xt->_u.union_type.members.seq[n].label_seq._buffer = NULL;
          xt->_u.union_type.members.seq[n].label_seq._release = false;
        }
        set_member_detail (&xt->_u.union_type.members.seq[n].detail, &cto->_u.union_type.member_seq._buffer[n].detail);
      }
      break;
    case DDS_XTypes_TK_BITSET:
      set_type_detail (&xt->_u.bitset.detail, &cto->_u.bitset_type.header.detail);
      xt->_u.bitset.flags = cto->_u.bitset_type.bitset_flags;
      xt->_u.bitset.fields.length = cto->_u.bitset_type.field_seq._length;
      xt->_u.bitset.fields.seq = ddsrt_calloc (xt->_u.bitset.fields.length, sizeof (*xt->_u.bitset.fields.seq));
      for (uint32_t n = 0; n < xt->_u.bitset.fields.length; n++)
      {
        xt->_u.bitset.fields.seq[n].position = cto->_u.bitset_type.field_seq._buffer[n].common.position;
        xt->_u.bitset.fields.seq[n].flags = cto->_u.bitset_type.field_seq._buffer[n].common.flags;
        xt->_u.bitset.fields.seq[n].bitcount = cto->_u.bitset_type.field_seq._buffer[n].common.bitcount;
        xt->_u.bitset.fields.seq[n].holder_type = cto->_u.bitset_type.field_seq._buffer[n].common.holder_type;
        xt->_u.bitset.fields.seq[n].flags = cto->_u.bitset_type.field_seq._buffer[n].common.flags;
        set_member_detail (&xt->_u.bitset.fields.seq[n].detail, &cto->_u.bitset_type.field_seq._buffer[n].detail);
      }
      break;
    case DDS_XTypes_TK_SEQUENCE:
      xt->_u.seq.c.flags = cto->_u.sequence_type.collection_flag;
      if ((ret = ddsi_type_register_dep (gv, &xt->id, &xt->_u.seq.c.element_type, &cto->_u.sequence_type.element.common.type)) != DDS_RETCODE_OK)
        goto err_to;
      xt->_u.seq.c.element_flags = cto->_u.sequence_type.element.common.element_flags;
      xt->_u.seq.bound = cto->_u.sequence_type.header.common.bound;
      if (cto->_u.sequence_type.header.detail)
        set_type_detail (&xt->_u.seq.c.detail, cto->_u.sequence_type.header.detail);
      set_member_annotations (&xt->_u.seq.c.element_annotations, cto->_u.sequence_type.element.detail.ann_builtin, cto->_u.sequence_type.element.detail.ann_custom);
      break;
    case DDS_XTypes_TK_ARRAY:
      xt->_u.array.c.flags = cto->_u.array_type.collection_flag;
      if ((ret = ddsi_type_register_dep (gv, &xt->id, &xt->_u.array.c.element_type, &cto->_u.array_type.element.common.type)) != DDS_RETCODE_OK)
        goto err_to;
      xt->_u.array.c.element_flags = cto->_u.array_type.element.common.element_flags;
      xt_lbounds_dup (&xt->_u.array.bounds, &cto->_u.array_type.header.common.bound_seq);
      set_type_detail (&xt->_u.array.c.detail, &cto->_u.array_type.header.detail);
      set_member_annotations (&xt->_u.array.c.element_annotations, cto->_u.array_type.element.detail.ann_builtin, cto->_u.array_type.element.detail.ann_custom);
      break;
    case DDS_XTypes_TK_MAP:
      xt->_u.map.c.flags = cto->_u.map_type.collection_flag;
      if ((ret = ddsi_type_register_dep (gv, &xt->id, &xt->_u.map.c.element_type, &cto->_u.map_type.element.common.type)) != DDS_RETCODE_OK)
        goto err_to;
      xt->_u.map.c.element_flags = cto->_u.map_type.element.common.element_flags;
      if ((ret = ddsi_type_register_dep (gv, &xt->id, &xt->_u.map.key_type, &cto->_u.map_type.key.common.type)) != DDS_RETCODE_OK)
      {
        ddsi_type_unref_locked (gv, xt->_u.map.c.element_type);
        goto err_to;
      }
      xt->_u.map.key_flags = cto->_u.map_type.key.common.element_flags;
      xt->_u.map.bound = cto->_u.map_type.header.common.bound;
      if (cto->_u.map_type.header.detail)
        set_type_detail (&xt->_u.map.c.detail, cto->_u.map_type.header.detail);
      set_member_annotations (&xt->_u.map.c.element_annotations, cto->_u.map_type.element.detail.ann_builtin, cto->_u.map_type.element.detail.ann_custom);
      set_member_annotations (&xt->_u.map.key_annotations, cto->_u.map_type.key.detail.ann_builtin, cto->_u.map_type.key.detail.ann_custom);
      break;
    case DDS_XTypes_TK_ENUM:
      xt->_u.enum_type.flags = cto->_u.enumerated_type.enum_flags;
      xt->_u.enum_type.bit_bound = cto->_u.enumerated_type.header.common.bit_bound;
      set_type_detail (&xt->_u.enum_type.detail, &cto->_u.enumerated_type.header.detail);
      xt->_u.enum_type.literals.length = cto->_u.enumerated_type.literal_seq._length;
      xt->_u.enum_type.literals.seq = ddsrt_calloc (xt->_u.enum_type.literals.length, sizeof (*xt->_u.enum_type.literals.seq));
      for (uint32_t n = 0; n < xt->_u.enum_type.literals.length; n++)
      {
        xt->_u.enum_type.literals.seq[n].value = cto->_u.enumerated_type.literal_seq._buffer[n].common.value;
        xt->_u.enum_type.literals.seq[n].flags = cto->_u.enumerated_type.literal_seq._buffer[n].common.flags;
        set_member_detail (&xt->_u.enum_type.literals.seq[n].detail, &cto->_u.enumerated_type.literal_seq._buffer[n].detail);
      }
      xt_enum_sort_literals (gv, xt);
      break;
    case DDS_XTypes_TK_BITMASK:
      xt->_u.bitmask.flags = cto->_u.bitmask_type.bitmask_flags;
      xt->_u.bitmask.bit_bound = cto->_u.bitmask_type.header.common.bit_bound;
      set_type_detail (&xt->_u.bitmask.detail, &cto->_u.bitmask_type.header.detail);
      xt->_u.bitmask.bitflags.length = cto->_u.bitmask_type.flag_seq._length;
      xt->_u.bitmask.bitflags.seq = ddsrt_calloc (xt->_u.bitmask.bitflags.length, sizeof (*xt->_u.bitmask.bitflags.seq));
      for (uint32_t n = 0; n < xt->_u.bitmask.bitflags.length; n++)
      {
        xt->_u.bitmask.bitflags.seq[n].position = cto->_u.bitmask_type.flag_seq._buffer[n].common.position;
        xt->_u.bitmask.bitflags.seq[n].flags = cto->_u.bitmask_type.flag_seq._buffer[n].common.flags;
        set_member_detail (&xt->_u.bitmask.bitflags.seq[n].detail, &cto->_u.bitmask_type.flag_seq._buffer[n].detail);
      }
      xt_bitmask_sort_flags (gv, xt);
      break;
    default:
      ret = DDS_RETCODE_UNSUPPORTED; /* not supported */
      goto err_tk;
  }
  return ret;

err_tk:
err_to:
  xt->_d = DDS_XTypes_TK_NONE;
  return ret;
}

ddsrt_nonnull_all
dds_return_t ddsi_xt_type_add_typeobj (struct ddsi_domaingv *gv, struct ddsi_type *type, const struct DDS_XTypes_TypeObject *to)
{
  dds_return_t ret = DDS_RETCODE_OK, ret_validate = DDS_RETCODE_OK;
  struct xt_type *xt = &type->xt;
  assert (xt->kind == DDSI_TYPEID_KIND_MINIMAL || xt->kind == DDSI_TYPEID_KIND_COMPLETE);
  if (xt->_d != DDS_XTypes_TK_NONE)
    return DDS_RETCODE_OK;

  if (xt->kind == DDSI_TYPEID_KIND_MINIMAL)
    ret = (to->_d != DDS_XTypes_EK_MINIMAL) ? DDS_RETCODE_BAD_PARAMETER : add_minimal_typeobj (gv, xt, to);
  else
    ret = (to->_d != DDS_XTypes_EK_COMPLETE) ? DDS_RETCODE_BAD_PARAMETER : add_complete_typeobj (gv, xt, to);

  if (ret != DDS_RETCODE_OK || (ret_validate = xt_validate_decoded_type (gv, type)) != DDS_RETCODE_OK)
  {
    if (ret == DDS_RETCODE_OK)
    {
      ddsi_xt_type_fini_owned (gv, type, xt, false);
      ret = ret_validate;
    }
    GVWARNING ("type " PTYPEIDFMT ": ddsi_xt_type_add_typeobj with invalid type object\n", PTYPEID (xt->id.x));
  }

  return ret;
}

/* Primitive types are identified by their type kind alone (XTypes 1.3 Table
   29). The string kinds are not: strings need one of the TI_STRING* forms,
   which include the bound. */
static bool xt_typeid_disc_is_primitive (uint8_t d)
{
  return (d >= DDS_XTypes_TK_BOOLEAN && d <= DDS_XTypes_TK_UINT8) || d == DDS_XTypes_TK_CHAR8 || d == DDS_XTypes_TK_CHAR16;
}

ddsrt_nonnull ((1, 2, 3))
dds_return_t ddsi_xt_type_init_impl (struct ddsi_domaingv *gv, struct ddsi_type *type, const struct DDS_XTypes_TypeIdentifier *ti, const struct DDS_XTypes_TypeObject *to)
{
  struct xt_type *xt = &type->xt;
  dds_return_t ret = DDS_RETCODE_OK;

  ddsi_typeid_copy_impl (&xt->id.x, ti);
  if (xt_typeid_disc_is_primitive (ti->_d))
  {
    if (to != NULL)
      return DDS_RETCODE_BAD_PARAMETER;
    xt->_d = ti->_d;
  }
  else if (ti->_d <= DDS_XTypes_TK_STRING16)
  {
    GVTRACE ("type identifier discriminator 0x%"PRIx8" is not a primitive type kind\n", ti->_d);
    ret = DDS_RETCODE_BAD_PARAMETER;
  }
  else
  {
    switch (ti->_d)
    {
      case DDS_XTypes_TI_STRING8_SMALL:
        xt->_d = DDS_XTypes_TK_STRING8;
        xt->_u.str8.bound = (DDS_XTypes_LBound) ti->_u.string_sdefn.bound;
        break;
      case DDS_XTypes_TI_STRING8_LARGE:
        xt->_d = DDS_XTypes_TK_STRING8;
        xt->_u.str8.bound = ti->_u.string_ldefn.bound;
        break;
      case DDS_XTypes_TI_STRING16_SMALL:
        xt->_d = DDS_XTypes_TK_STRING16;
        xt->_u.str16.bound = (DDS_XTypes_LBound) ti->_u.string_sdefn.bound;
        break;
      case DDS_XTypes_TI_STRING16_LARGE:
        xt->_d = DDS_XTypes_TK_STRING16;
        xt->_u.str16.bound = ti->_u.string_ldefn.bound;
        break;
      case DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL:
        xt->_d = DDS_XTypes_TK_SEQUENCE;
        if ((ret = ddsi_type_register_dep (gv, &xt->id, &xt->_u.seq.c.element_type, ti->_u.seq_sdefn.element_identifier)) != DDS_RETCODE_OK)
          goto err;
        xt->_u.seq.bound = (DDS_XTypes_LBound) ti->_u.seq_sdefn.bound;
        xt_collection_common_init (&xt->_u.seq.c, &ti->_u.seq_sdefn.header);
        break;
      case DDS_XTypes_TI_PLAIN_SEQUENCE_LARGE:
        xt->_d = DDS_XTypes_TK_SEQUENCE;
        if ((ret = ddsi_type_register_dep (gv, &xt->id, &xt->_u.seq.c.element_type, ti->_u.seq_ldefn.element_identifier)) != DDS_RETCODE_OK)
          goto err;
        xt->_u.seq.bound = ti->_u.seq_ldefn.bound;
        xt_collection_common_init (&xt->_u.seq.c, &ti->_u.seq_ldefn.header);
        break;
      case DDS_XTypes_TI_PLAIN_ARRAY_SMALL:
        xt->_d = DDS_XTypes_TK_ARRAY;
        if ((ret = ddsi_type_register_dep (gv, &xt->id, &xt->_u.array.c.element_type, ti->_u.array_sdefn.element_identifier)) != DDS_RETCODE_OK)
          goto err;
        xt_collection_common_init (&xt->_u.array.c, &ti->_u.array_sdefn.header);
        xt_sbounds_to_lbounds (&xt->_u.array.bounds, &ti->_u.array_sdefn.array_bound_seq);
        break;
      case DDS_XTypes_TI_PLAIN_ARRAY_LARGE:
        xt->_d = DDS_XTypes_TK_ARRAY;
        if ((ret = ddsi_type_register_dep (gv, &xt->id, &xt->_u.array.c.element_type, ti->_u.array_ldefn.element_identifier)) != DDS_RETCODE_OK)
          goto err;
        xt_collection_common_init (&xt->_u.array.c, &ti->_u.array_ldefn.header);
        xt_lbounds_dup (&xt->_u.array.bounds, &ti->_u.array_ldefn.array_bound_seq);
        break;
      case DDS_XTypes_TI_PLAIN_MAP_SMALL:
        xt->_d = DDS_XTypes_TK_MAP;
        if ((ret = ddsi_type_register_dep (gv, &xt->id, &xt->_u.map.c.element_type, ti->_u.map_sdefn.element_identifier)) != DDS_RETCODE_OK)
          goto err;
        xt->_u.map.bound = (DDS_XTypes_LBound) ti->_u.map_sdefn.bound;
        xt_collection_common_init (&xt->_u.map.c, &ti->_u.map_sdefn.header);
        if ((ret = ddsi_type_register_dep (gv, &xt->id, &xt->_u.map.key_type, ti->_u.map_sdefn.key_identifier)) != DDS_RETCODE_OK)
        {
          ddsi_type_unref_locked (gv, xt->_u.map.c.element_type);
          xt->_u.map.c.element_type = NULL;
          goto err;
        }
        xt->_u.map.key_flags = ti->_u.map_sdefn.key_flags;
        break;
      case DDS_XTypes_TI_PLAIN_MAP_LARGE:
        xt->_d = DDS_XTypes_TK_MAP;
        if ((ret = ddsi_type_register_dep (gv, &xt->id, &xt->_u.map.c.element_type, ti->_u.map_ldefn.element_identifier)) != DDS_RETCODE_OK)
          goto err;
        xt->_u.map.bound = (DDS_XTypes_LBound) ti->_u.map_ldefn.bound;
        xt_collection_common_init (&xt->_u.map.c, &ti->_u.map_ldefn.header);
        if ((ret = ddsi_type_register_dep (gv, &xt->id, &xt->_u.map.key_type, ti->_u.map_ldefn.key_identifier)) != DDS_RETCODE_OK)
        {
          ddsi_type_unref_locked (gv, xt->_u.map.c.element_type);
          xt->_u.map.c.element_type = NULL;
          goto err;
        }
        xt->_u.map.key_flags = ti->_u.map_ldefn.key_flags;
        break;
      case DDS_XTypes_EK_MINIMAL:
        if (to != NULL)
          ret = add_minimal_typeobj (gv, xt, to);
        break;
      case DDS_XTypes_EK_COMPLETE:
        if (to != NULL)
          ret = add_complete_typeobj (gv, xt, to);
        break;
      case DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT:
        if (to == NULL)
          xt->sc_component_id = ti->_u.sc_component_id;
        else if (ti->_u.sc_component_id.sc_component_id._d == DDS_XTypes_EK_MINIMAL && to->_d == DDS_XTypes_EK_MINIMAL)
          ret = add_minimal_typeobj (gv, xt, to);
        else if (ti->_u.sc_component_id.sc_component_id._d == DDS_XTypes_EK_COMPLETE && to->_d == DDS_XTypes_EK_COMPLETE)
          ret = add_complete_typeobj (gv, xt, to);
        else
          ret = DDS_RETCODE_BAD_PARAMETER;
        break;
      default:
        ddsi_typeid_fini (&xt->id);
        ret = DDS_RETCODE_UNSUPPORTED; /* not supported */
        break;
    }
  }
  if (ret != DDS_RETCODE_OK || (ret = xt_validate_decoded_type (gv, type)) != DDS_RETCODE_OK)
  {
    GVWARNING ("type " PTYPEIDFMT ": ddsi_xt_type_init_impl with invalid type object\n", PTYPEID (xt->id.x));
    goto err;
  }
  if ((xt->kind = ddsi_typeid_kind_impl (ti)) == DDSI_TYPEID_KIND_INVALID)
  {
    GVWARNING ("type " PTYPEIDFMT ": ddsi_xt_type_init_impl with invalid typeid\n", PTYPEID (xt->id.x));
    ret = DDS_RETCODE_BAD_PARAMETER;
    goto err;
  }

err:
  return ret;
}

ddsrt_nonnull_all
dds_return_t ddsi_xt_type_init (struct ddsi_domaingv *gv, struct ddsi_type *type, const ddsi_typeid_t *ti, const ddsi_typeobj_t *to)
{
  return ddsi_xt_type_init_impl (gv, type, &ti->x, &to->x);
}

ddsrt_nonnull ((1))
static void DDS_XTypes_AppliedVerbatimAnnotation_copy (struct DDS_XTypes_AppliedVerbatimAnnotation *dst, const struct DDS_XTypes_AppliedVerbatimAnnotation *src)
{
  if (src)
  {
    ddsrt_strlcpy (dst->placement, src->placement, sizeof (dst->placement));
    ddsrt_strlcpy (dst->language, src->language, sizeof (dst->language));
    dst->text = ddsrt_strdup (src->text);
  }
}

static void DDS_XTypes_AppliedBuiltinTypeAnnotations_copy (struct DDS_XTypes_AppliedBuiltinTypeAnnotations *dst, const struct DDS_XTypes_AppliedBuiltinTypeAnnotations *src)
{
  if (src)
  {
    dst->verbatim = ddsrt_calloc (1, sizeof (*dst->verbatim));
    DDS_XTypes_AppliedVerbatimAnnotation_copy (dst->verbatim, src->verbatim);
  }
}

static void DDS_XTypes_AppliedAnnotationParameter_copy (struct DDS_XTypes_AppliedAnnotationParameter *dst, const struct DDS_XTypes_AppliedAnnotationParameter *src)
{
  if (src)
  {
    memcpy (dst->paramname_hash, src->paramname_hash, sizeof (dst->paramname_hash));
    dst->value = src->value;
  }
}

static void DDS_XTypes_AppliedAnnotationParameterSeq_copy (struct DDS_XTypes_AppliedAnnotationParameterSeq **dst, const struct DDS_XTypes_AppliedAnnotationParameterSeq *src)
{
  if (src)
  {
    (*dst) = ddsrt_calloc (1, sizeof (**dst));
    (*dst)->_length = src->_length;
    (*dst)->_maximum = src->_length;
    (*dst)->_buffer = ddsrt_calloc (src->_length, sizeof (*(*dst)->_buffer));
    for (uint32_t n = 0; n < src->_length; n++)
      DDS_XTypes_AppliedAnnotationParameter_copy (&(*dst)->_buffer[n], &src->_buffer[n]);
    (*dst)->_release = true;
  }
}

static void DDS_XTypes_AppliedAnnotation_copy (struct DDS_XTypes_AppliedAnnotation *dst, const struct DDS_XTypes_AppliedAnnotation *src)
{
  if (src)
  {
    ddsi_typeid_copy_impl (&dst->annotation_typeid, &src->annotation_typeid);
    DDS_XTypes_AppliedAnnotationParameterSeq_copy (&dst->param_seq, src->param_seq);
  }
}

static void DDS_XTypes_AppliedAnnotationSeq_copy (struct DDS_XTypes_AppliedAnnotationSeq *dst, const struct DDS_XTypes_AppliedAnnotationSeq *src)
{
  if (src)
  {
    dst->_length = src->_length;
    dst->_maximum = src->_length;
    dst->_buffer = ddsrt_calloc (src->_length, sizeof (*dst->_buffer));
    for (uint32_t n = 0; n < src->_length; n++)
      DDS_XTypes_AppliedAnnotation_copy (&dst->_buffer[n], &src->_buffer[n]);
    dst->_release = true;
  }
}

static void DDS_XTypes_AppliedBuiltinMemberAnnotations_copy (struct DDS_XTypes_AppliedBuiltinMemberAnnotations *dst, const struct DDS_XTypes_AppliedBuiltinMemberAnnotations *src)
{
  if (src)
  {
    dst->unit = src->unit ? ddsrt_strdup (src->unit) : NULL;
    dst->min = src->min ? ddsrt_memdup (src->min, sizeof(struct DDS_XTypes_AnnotationParameterValue)) : NULL;
    dst->max = src->max ? ddsrt_memdup (src->max, sizeof(struct DDS_XTypes_AnnotationParameterValue)) : NULL;
    dst->hash_id = src->hash_id ? ddsrt_strdup (src->hash_id) : NULL;
  }
}

static void get_type_detail (DDS_XTypes_CompleteTypeDetail *dst, const struct xt_type_detail *src)
{
  ddsrt_strlcpy (dst->type_name, src->type_name, sizeof (dst->type_name));
  if (src->annotations.ann_builtin)
  {
    dst->ann_builtin = ddsrt_calloc (1, sizeof(struct DDS_XTypes_AppliedBuiltinTypeAnnotations));
    DDS_XTypes_AppliedBuiltinTypeAnnotations_copy (dst->ann_builtin, src->annotations.ann_builtin);
  }
  else
  {
    dst->ann_builtin = NULL;
  }

  if (src->annotations.ann_custom)
  {
    dst->ann_custom = ddsrt_calloc(1, sizeof(DDS_XTypes_AppliedAnnotationSeq));
    DDS_XTypes_AppliedAnnotationSeq_copy (dst->ann_custom, src->annotations.ann_custom);
  }
  else
  {
    dst->ann_custom = NULL;
  }
}

static void get_member_detail (DDS_XTypes_CompleteMemberDetail *dst, const struct xt_member_detail *src)
{
  ddsrt_strlcpy (dst->name, src->name, sizeof (dst->name));
  if (src->annotations.ann_builtin)
  {
    dst->ann_builtin = ddsrt_calloc (1, sizeof(struct DDS_XTypes_AppliedBuiltinMemberAnnotations));
    DDS_XTypes_AppliedBuiltinMemberAnnotations_copy (dst->ann_builtin, src->annotations.ann_builtin);
  }
  else
  {
    dst->ann_builtin = NULL;
  }

  if (src->annotations.ann_custom)
  {
    dst->ann_custom = ddsrt_calloc (1, sizeof(DDS_XTypes_AppliedAnnotationSeq));
    DDS_XTypes_AppliedAnnotationSeq_copy (dst->ann_custom, src->annotations.ann_custom);
  }
  else
  {
    dst->ann_custom = NULL;
  }
}

static void get_element_detail (DDS_XTypes_CompleteElementDetail *dst, const struct xt_applied_member_annotations *src)
{
  if (src->ann_builtin)
  {
    dst->ann_builtin = ddsrt_calloc (1, sizeof (*dst->ann_builtin));
    DDS_XTypes_AppliedBuiltinMemberAnnotations_copy (dst->ann_builtin, src->ann_builtin);
  }
  else
  {
    dst->ann_builtin = NULL;
  }

  if (src->ann_custom)
  {
    dst->ann_custom = ddsrt_calloc (1, sizeof (*dst->ann_custom));
    DDS_XTypes_AppliedAnnotationSeq_copy (dst->ann_custom, src->ann_custom);
  }
  else
  {
    dst->ann_custom = NULL;
  }
}

static void get_minimal_member_detail (DDS_XTypes_MinimalMemberDetail *dst, const struct xt_member_detail *src)
{
  memcpy (dst->name_hash, src->name_hash, sizeof (dst->name_hash));
}

static void xt_applied_annotation_seq_fini (DDS_XTypes_AppliedAnnotationSeq *ann_custom)
{
  if (ann_custom)
  {
    if (ann_custom->_release)
    {
      for (uint32_t n = 0; n < ann_custom->_length; n++)
      {
        ddsi_typeid_fini_impl (&ann_custom->_buffer[n].annotation_typeid);
        if (ann_custom->_buffer[n].param_seq)
        {
          if (ann_custom->_buffer[n].param_seq->_release)
            ddsrt_free (ann_custom->_buffer[n].param_seq->_buffer);
          ddsrt_free (ann_custom->_buffer[n].param_seq);
        }
      }
      ddsrt_free (ann_custom->_buffer);
    }
    ddsrt_free (ann_custom);
  }
}

static void xt_applied_type_annotations_fini (struct xt_applied_type_annotations *ann)
{
  if (ann->ann_builtin)
  {
    if (ann->ann_builtin->verbatim)
    {
      ddsrt_free (ann->ann_builtin->verbatim->text);
      ddsrt_free (ann->ann_builtin->verbatim);
    }
    ddsrt_free (ann->ann_builtin);
    ann->ann_builtin = NULL;
  }
  xt_applied_annotation_seq_fini (ann->ann_custom);
  ann->ann_custom = NULL;
}

static void xt_applied_member_annotations_fini (struct xt_applied_member_annotations *ann)
{
  if (ann->ann_builtin)
  {
    ddsrt_free (ann->ann_builtin->unit);
    ddsrt_free (ann->ann_builtin->min);
    ddsrt_free (ann->ann_builtin->max);
    ddsrt_free (ann->ann_builtin->hash_id);
    ddsrt_free (ann->ann_builtin);
    ann->ann_builtin = NULL;
  }
  xt_applied_annotation_seq_fini (ann->ann_custom);
  ann->ann_custom = NULL;
}

void ddsi_xt_type_fini_owned (struct ddsi_domaingv *gv, const struct ddsi_type *owner, struct xt_type *xt, bool include_typeid)
{
  switch (xt->_d)
  {
    case DDS_XTypes_TK_ALIAS:
      ddsi_type_unref_dep_locked (gv, owner, xt->_u.alias.related_type);
      xt_applied_type_annotations_fini (&xt->_u.alias.detail.annotations);
      break;
    case DDS_XTypes_TK_ANNOTATION:
      abort (); /* FIXME: not implemented */
      break;
    case DDS_XTypes_TK_STRUCTURE:
      if (xt->_u.structure.base_type)
        ddsi_type_unref_dep_locked (gv, owner, xt->_u.structure.base_type);
      for (uint32_t n = 0; n < xt->_u.structure.members.length; n++)
      {
        ddsi_type_unref_dep_locked (gv, owner, xt->_u.structure.members.seq[n].type);
        xt_applied_member_annotations_fini (&xt->_u.structure.members.seq[n].detail.annotations);
      }
      ddsrt_free (xt->_u.structure.members.seq);
      ddsrt_free (xt->_u.structure.order);
      xt->_u.structure.order = NULL;
      xt_applied_type_annotations_fini (&xt->_u.structure.detail.annotations);
      break;
    case DDS_XTypes_TK_UNION:
      ddsi_type_unref_dep_locked (gv, owner, xt->_u.union_type.disc_type);
      xt_applied_type_annotations_fini (&xt->_u.union_type.disc_annotations);
      for (uint32_t n = 0; n < xt->_u.union_type.members.length; n++)
      {
        ddsi_type_unref_dep_locked (gv, owner, xt->_u.union_type.members.seq[n].type);
        ddsrt_free (xt->_u.union_type.members.seq[n].label_seq._buffer);
        xt_applied_member_annotations_fini (&xt->_u.union_type.members.seq[n].detail.annotations);
      }
      ddsrt_free (xt->_u.union_type.members.seq);
      xt_applied_type_annotations_fini (&xt->_u.union_type.detail.annotations);
      break;
    case DDS_XTypes_TK_BITSET:
      for (uint32_t n = 0; n < xt->_u.bitset.fields.length; n++)
        xt_applied_member_annotations_fini (&xt->_u.bitset.fields.seq[n].detail.annotations);
      ddsrt_free (xt->_u.bitset.fields.seq);
      xt_applied_type_annotations_fini (&xt->_u.bitset.detail.annotations);
      break;
    case DDS_XTypes_TK_SEQUENCE:
      ddsi_type_unref_dep_locked (gv, owner, xt->_u.seq.c.element_type);
      xt_applied_type_annotations_fini (&xt->_u.seq.c.detail.annotations);
      xt_applied_member_annotations_fini (&xt->_u.seq.c.element_annotations);
      break;
    case DDS_XTypes_TK_ARRAY:
      ddsi_type_unref_dep_locked (gv, owner, xt->_u.array.c.element_type);
      ddsrt_free (xt->_u.array.bounds._buffer);
      xt_applied_type_annotations_fini (&xt->_u.array.c.detail.annotations);
      xt_applied_member_annotations_fini (&xt->_u.array.c.element_annotations);
      break;
    case DDS_XTypes_TK_MAP:
      ddsi_type_unref_dep_locked (gv, owner, xt->_u.map.c.element_type);
      ddsi_type_unref_dep_locked (gv, owner, xt->_u.map.key_type);
      xt_applied_type_annotations_fini (&xt->_u.map.c.detail.annotations);
      xt_applied_member_annotations_fini (&xt->_u.map.c.element_annotations);
      xt_applied_member_annotations_fini (&xt->_u.map.key_annotations);
      break;
    case DDS_XTypes_TK_ENUM:
      for (uint32_t n = 0; n < xt->_u.enum_type.literals.length; n++)
        xt_applied_member_annotations_fini (&xt->_u.enum_type.literals.seq[n].detail.annotations);
      ddsrt_free (xt->_u.enum_type.literals.seq);
      ddsrt_free (xt->_u.enum_type.received_order);
      xt->_u.enum_type.received_order = NULL;
      xt_applied_type_annotations_fini (&xt->_u.enum_type.detail.annotations);
      break;
    case DDS_XTypes_TK_BITMASK:
      for (uint32_t n = 0; n < xt->_u.bitmask.bitflags.length; n++)
        xt_applied_member_annotations_fini (&xt->_u.bitmask.bitflags.seq[n].detail.annotations);
      ddsrt_free (xt->_u.bitmask.bitflags.seq);
      ddsrt_free (xt->_u.bitmask.received_order);
      xt->_u.bitmask.received_order = NULL;
      xt_applied_type_annotations_fini (&xt->_u.bitmask.detail.annotations);
      break;
    default:
      break;
  }
  xt->_d = DDS_XTypes_TK_NONE;
  if (include_typeid)
    ddsi_typeid_fini (&xt->id);
}

void ddsi_xt_type_fini (struct ddsi_domaingv *gv, struct xt_type *xt, bool include_typeid)
{
  ddsi_xt_type_fini_owned (gv, NULL, xt, include_typeid);
}

static void xt_applied_type_annotations_copy (struct xt_applied_type_annotations *dst, const struct xt_applied_type_annotations *src)
{
  if (src->ann_builtin) {
    dst->ann_builtin = ddsrt_calloc(1, sizeof(DDS_XTypes_AppliedBuiltinTypeAnnotations));
    DDS_XTypes_AppliedBuiltinTypeAnnotations_copy (dst->ann_builtin, src->ann_builtin);
  } else {
    dst->ann_builtin = NULL;
  }

  if (src->ann_custom) {
    dst->ann_custom = ddsrt_calloc(1, sizeof(DDS_XTypes_AppliedAnnotationSeq));
    DDS_XTypes_AppliedAnnotationSeq_copy (dst->ann_custom, src->ann_custom);
  } else {
    dst->ann_custom = NULL;
  }
}

static void xt_applied_member_annotations_copy (struct xt_applied_member_annotations *dst, const struct xt_applied_member_annotations *src)
{
  if (src->ann_builtin) {
    dst->ann_builtin = ddsrt_calloc(1, sizeof(DDS_XTypes_AppliedBuiltinMemberAnnotations));
    DDS_XTypes_AppliedBuiltinMemberAnnotations_copy (dst->ann_builtin, src->ann_builtin);
  } else {
    dst->ann_builtin = NULL;
  }

  if (src->ann_custom) {
    dst->ann_custom = ddsrt_calloc(1, sizeof(DDS_XTypes_AppliedAnnotationSeq));
    DDS_XTypes_AppliedAnnotationSeq_copy (dst->ann_custom, src->ann_custom);
  } else {
    dst->ann_custom = NULL;
  }
}

static void xt_annotation_parameter_copy (struct ddsi_domaingv *gv, struct xt_annotation_parameter *dst, const struct xt_annotation_parameter *src)
{
  if (src)
  {
    ddsi_type_ref_locked (gv, &dst->member_type, src->member_type);
    dst->flags = src->flags;
    ddsrt_strlcpy (dst->name, src->name, sizeof (dst->name));
    memcpy (dst->name_hash, src->name_hash, sizeof (dst->name_hash));
    dst->default_value = src->default_value;
  }
}

static void xt_annotation_parameter_seq_copy (struct ddsi_domaingv *gv, struct xt_annotation_parameter_seq *dst, const struct xt_annotation_parameter_seq *src)
{
  if (src)
  {
    dst->length = src->length;
    dst->seq = ddsrt_calloc (src->length, sizeof (*dst->seq));
    for (uint32_t n = 0; n < src->length; n++)
      xt_annotation_parameter_copy (gv, &dst->seq[n], &src->seq[n]);
  }
}

static void xt_type_detail_copy (struct xt_type_detail *dst, const struct xt_type_detail *src)
{
  if (src)
  {
    ddsrt_strlcpy (dst->type_name, src->type_name, sizeof (dst->type_name));
    xt_applied_type_annotations_copy (&dst->annotations, &src->annotations);
  }
}

static void xt_collection_common_copy (struct ddsi_domaingv *gv, struct xt_collection_common *dst, const struct xt_collection_common *src)
{
  if (src)
  {
    dst->flags = src->flags;
    dst->ek = src->ek;
    xt_type_detail_copy (&dst->detail, &src->detail);
    ddsi_type_ref_locked (gv, &dst->element_type, src->element_type);
    dst->element_flags = src->element_flags;
    xt_applied_member_annotations_copy (&dst->element_annotations, &src->element_annotations);
  }
}

static void DDS_XTypes_LBoundSeq_copy (struct DDS_XTypes_LBoundSeq *dst, const struct DDS_XTypes_LBoundSeq *src)
{
  if (src)
  {
    dst->_maximum = src->_maximum;
    dst->_length = src->_length;
    dst->_buffer = ddsrt_calloc (src->_length, sizeof (*dst->_buffer));
    for (uint32_t n = 0; n < src->_length; n++)
      dst->_buffer[n] = src->_buffer[n];
    dst->_release = src->_release;
  }
}

static void xt_member_detail_copy (struct xt_member_detail *dst, const struct xt_member_detail *src)
{
  if (src)
  {
    ddsrt_strlcpy (dst->name, src->name, sizeof (dst->name));
    memcpy (dst->name_hash, src->name_hash, sizeof (dst->name_hash));
    xt_applied_member_annotations_copy (&dst->annotations, &src->annotations);
  }
}

static void xt_struct_member_copy (struct ddsi_domaingv *gv, struct xt_struct_member *dst, const struct xt_struct_member *src)
{
  if (src)
  {
    dst->id = src->id;
    dst->flags = src->flags;
    ddsi_type_ref_locked (gv, &dst->type, src->type);
    xt_member_detail_copy (&dst->detail, &src->detail);
  }
}

static void xt_struct_member_seq_copy (struct ddsi_domaingv *gv, struct xt_struct_member_seq *dst, const struct xt_struct_member_seq *src)
{
  if (src)
  {
    dst->length = src->length;
    dst->seq = ddsrt_calloc (src->length, sizeof (*dst->seq));
    for (uint32_t n = 0; n < src->length; n++)
      xt_struct_member_copy (gv, &dst->seq[n], &src->seq[n]);
  }
}

static void DDS_XTypes_UnionCaseLabelSeq_copy (struct DDS_XTypes_UnionCaseLabelSeq *dst, const struct DDS_XTypes_UnionCaseLabelSeq *src)
{
  if (src)
  {
    dst->_maximum = src->_maximum;
    dst->_length = src->_length;
    dst->_buffer = ddsrt_calloc (src->_length, sizeof (*dst->_buffer));
    for (uint32_t n = 0; n < src->_length; n++)
      dst->_buffer[n] = src->_buffer[n];
    dst->_release = src->_release;
  }
}

static void xt_union_member_copy (struct ddsi_domaingv *gv, struct xt_union_member *dst, const struct xt_union_member *src)
{
  if (src)
  {
    dst->id = src->id;
    dst->flags = src->flags;
    DDS_XTypes_UnionCaseLabelSeq_copy (&dst->label_seq, &src->label_seq);
    ddsi_type_ref_locked (gv, &dst->type, src->type);
    xt_member_detail_copy (&dst->detail, &src->detail);
  }
}

static void xt_union_member_seq_copy (struct ddsi_domaingv *gv, struct xt_union_member_seq *dst, const struct xt_union_member_seq *src)
{
  if (src)
  {
    dst->length = src->length;
    dst->seq = ddsrt_calloc (src->length, sizeof (*dst->seq));
    for (uint32_t n = 0; n < src->length; n++)
      xt_union_member_copy (gv, &dst->seq[n], &src->seq[n]);
  }
}

static void xt_bitfield_copy (struct xt_bitfield *dst, const struct xt_bitfield *src)
{
  if (src)
  {
    dst->position = src->position;
    dst->flags = src->flags;
    dst->bitcount = src->bitcount;
    dst->holder_type = src->holder_type; // Must be primitive integer type
    xt_member_detail_copy (&dst->detail, &src->detail);
  }
}

static void xt_bitfield_seq_copy (struct xt_bitfield_seq *dst, const struct xt_bitfield_seq *src)
{
  if (src)
  {
    dst->length = src->length;
    dst->seq = ddsrt_calloc (src->length, sizeof (*dst->seq));
    for (uint32_t n = 0; n < src->length; n++)
      xt_bitfield_copy (&dst->seq[n], &src->seq[n]);
  }
}

static void xt_enum_literal_copy (struct xt_enum_literal *dst, const struct xt_enum_literal *src)
{
  if (src)
  {
    dst->value = src->value;
    dst->flags = src->flags;
    xt_member_detail_copy (&dst->detail, &src->detail);
  }
}

static void xt_enum_literal_seq_copy (struct xt_enum_literal_seq *dst, const struct xt_enum_literal_seq *src)
{
  if (src)
  {
    dst->length = src->length;
    dst->seq = ddsrt_calloc (src->length, sizeof (*dst->seq));
    for (uint32_t n = 0; n < src->length; n++)
      xt_enum_literal_copy (&dst->seq[n], &src->seq[n]);
  }
}

static void xt_bitflag_copy (struct xt_bitflag *dst, const struct xt_bitflag *src)
{
  if (src)
  {
    dst->position = src->position;
    dst->flags = src->flags;
    xt_member_detail_copy (&dst->detail, &src->detail);
  }
}

static void xt_bitflag_seq_copy (struct xt_bitflag_seq *dst, const struct xt_bitflag_seq *src)
{
  if (src)
  {
    dst->length = src->length;
    dst->seq = ddsrt_calloc (src->length, sizeof (*dst->seq));
    for (uint32_t n = 0; n < src->length; n++)
      xt_bitflag_copy (&dst->seq[n], &src->seq[n]);
  }
}

static uint32_t *xt_received_order_dup (const uint32_t *src, uint32_t length)
{
  if (src == NULL)
    return NULL;
  uint32_t *dst = ddsrt_malloc (length * sizeof (*dst));
  memcpy (dst, src, length * sizeof (*dst));
  return dst;
}

ddsrt_nonnull_all
void ddsi_xt_copy (struct ddsi_domaingv *gv, struct xt_type *dst, const struct xt_type *src)
{
  if (!ddsi_typeid_is_none (&src->id))
    ddsi_typeid_copy (&dst->id, &src->id);
  else
    dst->id.x._d = DDS_XTypes_TK_NONE;

  dst->kind = src->kind;
  dst->_d = src->_d;
  switch (src->_d)
  {
    case DDS_XTypes_TK_STRING8:
      dst->_u.str8 = src->_u.str8;
      break;
    case DDS_XTypes_TK_STRING16:
      dst->_u.str16 = src->_u.str16;
      break;
    case DDS_XTypes_TK_SEQUENCE:
      xt_collection_common_copy (gv, &dst->_u.seq.c, &src->_u.seq.c);
      dst->_u.seq.bound = src->_u.seq.bound;
      break;
    case DDS_XTypes_TK_ARRAY:
      xt_collection_common_copy (gv, &dst->_u.array.c, &src->_u.array.c);
      DDS_XTypes_LBoundSeq_copy (&dst->_u.array.bounds, &src->_u.array.bounds);
      break;
    case DDS_XTypes_TK_MAP:
      xt_collection_common_copy (gv, &dst->_u.map.c, &src->_u.map.c);
      dst->_u.map.bound = src->_u.map.bound;
      dst->_u.map.key_flags = src->_u.map.key_flags;
      ddsi_type_ref_locked (gv, &dst->_u.map.key_type, src->_u.map.key_type);
      xt_applied_member_annotations_copy (&dst->_u.map.key_annotations, &src->_u.map.key_annotations);
      break;
    case DDS_XTypes_TK_ALIAS:
      dst->_u.alias.flags = src->_u.alias.flags;
      ddsi_type_ref_locked (gv, &dst->_u.alias.related_type, src->_u.alias.related_type);
      dst->_u.alias.related_flags = src->_u.alias.related_flags;
      xt_type_detail_copy (&dst->_u.alias.detail, &src->_u.alias.detail);
      break;
    case DDS_XTypes_TK_ANNOTATION:
      ddsrt_strlcpy (dst->_u.annotation.annotation_name, src->_u.annotation.annotation_name, sizeof (dst->_u.annotation.annotation_name));
      xt_annotation_parameter_seq_copy (gv, dst->_u.annotation.members, src->_u.annotation.members);
      break;
    case DDS_XTypes_TK_STRUCTURE:
      dst->_u.structure.flags = src->_u.structure.flags;
      if (src->_u.structure.base_type)
        ddsi_type_ref_locked (gv, &dst->_u.structure.base_type, src->_u.structure.base_type);
      xt_struct_member_seq_copy (gv, &dst->_u.structure.members, &src->_u.structure.members);
      xt_type_detail_copy (&dst->_u.structure.detail, &src->_u.structure.detail);
      /* The members of the copy can change */
      dst->_u.structure.order = NULL;
      break;
    case DDS_XTypes_TK_UNION:
      dst->_u.union_type.flags = src->_u.union_type.flags;
      ddsi_type_ref_locked (gv, &dst->_u.union_type.disc_type, src->_u.union_type.disc_type);
      dst->_u.union_type.disc_flags = src->_u.union_type.disc_flags;
      xt_applied_type_annotations_copy (&dst->_u.union_type.disc_annotations, &src->_u.union_type.disc_annotations);
      xt_union_member_seq_copy (gv, &dst->_u.union_type.members, &src->_u.union_type.members);
      xt_type_detail_copy (&dst->_u.union_type.detail, &src->_u.union_type.detail);
      break;
    case DDS_XTypes_TK_BITSET:
      dst->_u.bitset.flags = src->_u.bitset.flags;
      xt_bitfield_seq_copy (&dst->_u.bitset.fields, &src->_u.bitset.fields);
      xt_type_detail_copy (&dst->_u.bitset.detail, &src->_u.bitset.detail);
      break;
    case DDS_XTypes_TK_ENUM:
      dst->_u.enum_type.flags = src->_u.enum_type.flags;
      dst->_u.enum_type.bit_bound = src->_u.enum_type.bit_bound;
      xt_enum_literal_seq_copy (&dst->_u.enum_type.literals, &src->_u.enum_type.literals);
      xt_type_detail_copy (&dst->_u.enum_type.detail, &src->_u.enum_type.detail);
      dst->_u.enum_type.received_order = xt_received_order_dup (src->_u.enum_type.received_order, src->_u.enum_type.literals.length);
      dst->_u.enum_type.implicit_default = src->_u.enum_type.implicit_default;
      break;
    case DDS_XTypes_TK_BITMASK:
      dst->_u.bitmask.flags = src->_u.bitmask.flags;
      dst->_u.bitmask.bit_bound = src->_u.bitmask.bit_bound;
      xt_bitflag_seq_copy (&dst->_u.bitmask.bitflags, &src->_u.bitmask.bitflags);
      xt_type_detail_copy (&dst->_u.bitmask.detail, &src->_u.bitmask.detail);
      dst->_u.bitmask.received_order = xt_received_order_dup (src->_u.bitmask.received_order, src->_u.bitmask.bitflags.length);
      break;
  }
}

ddsrt_nonnull_all ddsrt_attribute_returns_nonnull
static struct xt_type * xt_dup (struct ddsi_domaingv *gv, const struct xt_type *src)
{
  struct xt_type *dst = ddsrt_calloc (1, sizeof (*dst));
  ddsi_xt_copy (gv, dst, src);
  return dst;
}

ddsrt_nonnull_all
static bool xt_has_basetype (const struct xt_type *t)
{
  assert (t->_d == DDS_XTypes_TK_STRUCTURE);
  return t->_u.structure.base_type != NULL;
}

static void xt_nonassign_append (char **cursor, char *end, const char *fmt, ...)
{
  assert (*cursor <= end);
  if (*cursor == end)
    return;
  const size_t avail = (size_t) (end - *cursor);
  va_list ap;
  va_start (ap, fmt);
  const int n = vsnprintf (*cursor, avail, fmt, ap);
  va_end (ap);
  if (n < 0 || (size_t) n >= avail)
    *cursor = end;
  else
    *cursor += (size_t) n;
}

static struct xt_nonassign_member_ref xt_nonassign_no_member (void)
{
  const struct xt_nonassign_member_ref ref = { .detail = NULL, .id = 0, .index = 0, .present = false };
  return ref;
}

static struct xt_nonassign_member_ref xt_nonassign_member_ref (const struct xt_member_detail *detail, uint32_t id, uint32_t index)
{
  const struct xt_nonassign_member_ref ref = { .detail = detail, .id = id, .index = index, .present = true };
  return ref;
}

static struct xt_nonassign_label xt_nonassign_no_label (void)
{
  const struct xt_nonassign_label label = { .value = 0, .valid = false };
  return label;
}

static struct xt_nonassign_label xt_nonassign_label (int64_t value)
{
  const struct xt_nonassign_label label = { .value = value, .valid = true };
  return label;
}

#if defined __GNUC__ && __GNUC__ >= 12
/* Path entries are stack nodes that are formatted synchronously and popped
   before the owning frame returns.  GCC 12+ cannot prove that lifetime rule
   when this helper is inlined into the callers. */
DDSRT_WARNING_GNUC_OFF(dangling-pointer)
#endif
static void xt_nonassign_path_push (struct xt_assignability_context *context, struct xt_nonassign_path *entry, enum xt_nonassign_path_kind kind, struct xt_nonassign_member_ref rd, struct xt_nonassign_member_ref wr, struct xt_nonassign_label label)
{
  if (!context->collect_reason_detail)
    return;
  entry->parent = context->path;
  entry->kind = kind;
  entry->rd = rd;
  entry->wr = wr;
  entry->label = label;
  context->path = entry;
}
#if defined __GNUC__ && __GNUC__ >= 12
DDSRT_WARNING_GNUC_ON(dangling-pointer)
#endif

static void xt_nonassign_path_pop (struct xt_assignability_context *context, const struct xt_nonassign_path *entry)
{
  if (!context->collect_reason_detail)
    return;
  assert (context->path == entry);
  context->path = entry->parent;
}

static void xt_nonassign_format_member_ref (char **cursor, char *end, const struct xt_nonassign_member_ref *ref)
{
  if (!ref->present)
  {
    xt_nonassign_append (cursor, end, ".<missing>");
    return;
  }
  if (ref->detail && ref->detail->name[0])
  {
    xt_nonassign_append (cursor, end, ".%s[id=%"PRIu32"]", ref->detail->name, ref->id);
  }
  else if (ref->detail)
  {
    xt_nonassign_append (cursor, end, ".[id=%"PRIu32" namehash=%02x%02x%02x%02x]", ref->id,
                         ref->detail->name_hash[0], ref->detail->name_hash[1],
                         ref->detail->name_hash[2], ref->detail->name_hash[3]);
  }
  else
  {
    xt_nonassign_append (cursor, end, ".[id=%"PRIu32"]", ref->id);
  }
}

static void xt_nonassign_format_member_desc (char **cursor, char *end, const char *prefix, const struct xt_nonassign_member_ref *ref)
{
  xt_nonassign_append (cursor, end, "%s", prefix);
  if (!ref || !ref->present)
  {
    xt_nonassign_append (cursor, end, "<missing>");
  }
  else if (ref->detail && ref->detail->name[0])
  {
    xt_nonassign_append (cursor, end, "%s[id=%"PRIu32"]", ref->detail->name, ref->id);
  }
  else if (ref->detail)
  {
    xt_nonassign_append (cursor, end, "id=%"PRIu32"/namehash=%02x%02x%02x%02x", ref->id,
                         ref->detail->name_hash[0], ref->detail->name_hash[1],
                         ref->detail->name_hash[2], ref->detail->name_hash[3]);
  }
  else
  {
    xt_nonassign_append (cursor, end, "id=%"PRIu32, ref->id);
  }
}

static void xt_nonassign_format_path_edge (char **cursor, char *end, const struct xt_nonassign_path *entry, bool reader)
{
  switch (entry->kind)
  {
    case XT_NONASSIGN_PATH_STRUCT_MEMBER:
    case XT_NONASSIGN_PATH_UNION_MEMBER:
      xt_nonassign_format_member_ref (cursor, end, reader ? &entry->rd : &entry->wr);
      break;
    case XT_NONASSIGN_PATH_UNION_DISCRIMINATOR:
      xt_nonassign_append (cursor, end, ".<discriminator>");
      break;
    case XT_NONASSIGN_PATH_SEQUENCE_ELEMENT:
      xt_nonassign_append (cursor, end, "[]");
      break;
    case XT_NONASSIGN_PATH_ARRAY_ELEMENT:
      xt_nonassign_append (cursor, end, "[]");
      break;
    case XT_NONASSIGN_PATH_MAP_KEY:
      xt_nonassign_append (cursor, end, "{key}");
      break;
    case XT_NONASSIGN_PATH_MAP_VALUE:
      xt_nonassign_append (cursor, end, "{value}");
      break;
    case XT_NONASSIGN_PATH_STRONG:
      break;
  }
}

static void xt_nonassign_format_path_side (char **cursor, char *end, const struct xt_nonassign_path * const *head, uint32_t head_count, uint32_t omitted, const struct xt_nonassign_path * const *tail, uint32_t tail_count, bool reader)
{
  const char *pos0 = *cursor;
  for (uint32_t n = 0; n < head_count; n++)
    xt_nonassign_format_path_edge (cursor, end, head[n], reader);
  if (omitted)
    xt_nonassign_append (cursor, end, ".<%"PRIu32" frames omitted>", omitted);
  for (uint32_t n = 0; n < tail_count; n++)
    xt_nonassign_format_path_edge (cursor, end, tail[n], reader);
  if (*cursor == pos0)
    xt_nonassign_append (cursor, end, "<root>");
}

static bool xt_nonassign_path_has_kind (const struct xt_assignability_context *context, enum xt_nonassign_path_kind kind)
{
  for (const struct xt_nonassign_path *p = context->path; p; p = p->parent)
    if (p->kind == kind)
      return true;
  return false;
}

static const struct xt_nonassign_path *xt_nonassign_path_leaf_member (const struct xt_assignability_context *context)
{
  for (const struct xt_nonassign_path *p = context->path; p; p = p->parent)
    if ((p->kind == XT_NONASSIGN_PATH_STRUCT_MEMBER || p->kind == XT_NONASSIGN_PATH_UNION_MEMBER) &&
        (p->rd.present || p->wr.present))
      return p;
  return NULL;
}

static void xt_nonassign_format_path (const struct xt_assignability_context *context, struct ddsi_non_assignability_reason *reason)
{
  char *cursor = reason->path;
  char * const end = reason->path + sizeof (reason->path);
  const struct xt_nonassign_path *head[XT_NONASSIGN_PATH_HEAD];
  const struct xt_nonassign_path *tail[XT_NONASSIGN_PATH_TAIL];
  uint32_t depth = 0;
  for (const struct xt_nonassign_path *p = context->path; p; p = p->parent)
    depth++;
  if (depth == 0)
    return;

  const uint32_t head_count = depth < XT_NONASSIGN_PATH_HEAD ? depth : XT_NONASSIGN_PATH_HEAD;
  const uint32_t tail_count = depth <= XT_NONASSIGN_PATH_HEAD + XT_NONASSIGN_PATH_TAIL ?
    depth - head_count : XT_NONASSIGN_PATH_TAIL;
  const uint32_t omitted = depth - head_count - tail_count;
  reason->path_truncated = omitted != 0;

  uint32_t index = depth;
  for (const struct xt_nonassign_path *p = context->path; p; p = p->parent)
  {
    index--;
    if (index < head_count)
      head[index] = p;
    else if (index >= depth - tail_count)
      tail[index - (depth - tail_count)] = p;
  }

  xt_nonassign_append (&cursor, end, "reader ");
  xt_nonassign_format_path_side (&cursor, end, head, head_count, omitted, tail, tail_count, true);
  xt_nonassign_append (&cursor, end, " <= writer ");
  xt_nonassign_format_path_side (&cursor, end, head, head_count, omitted, tail, tail_count, false);
  if (cursor == end)
    reason->path_truncated = true;
}

static void xt_nonassign_format_detail (const struct xt_assignability_context *context, struct ddsi_non_assignability_reason *reason, enum ddsi_non_assignability_code code)
{
  char *cursor = reason->detail;
  char * const end = reason->detail + sizeof (reason->detail);
  if (xt_nonassign_path_has_kind (context, XT_NONASSIGN_PATH_STRONG))
    xt_nonassign_append (&cursor, end, "strong assignability failed: ");

  const struct xt_nonassign_path *leaf = xt_nonassign_path_leaf_member (context);
  switch (code)
  {
    case DDSI_NONASSIGN_WR_TYPE_NOT_DELIMITED:
      if (context->strong_assignability == DDSI_STRONG_ASSIGNABILITY_RELAXED && context->erased_unavailable)
        xt_nonassign_append (&cursor, end,
                             "minimal identifiers differ, erased identifiers unavailable (missing definition), and writer type is not delimited");
      else if (context->strong_assignability == DDSI_STRONG_ASSIGNABILITY_RELAXED)
        xt_nonassign_append (&cursor, end,
                             "minimal identifiers differ, also after erasure, and writer type is not delimited");
      else
      {
        xt_nonassign_append (&cursor, end,
                             "minimal identifiers differ and writer type is not delimited");
        if (reason->equal_if_relaxed)
          xt_nonassign_append (&cursor, end, "; relaxed strong assignability would ignore this difference");
      }
      break;
    case DDSI_NONASSIGN_NAME_HASH_DIFFERS:
      xt_nonassign_append (&cursor, end,
                           "same member id has different name hashes");
      break;
    case DDSI_NONASSIGN_MEMBER_ID_DIFFERS:
      xt_nonassign_append (&cursor, end,
                           "same member name hash has different member ids");
      break;
    case DDSI_NONASSIGN_STRUCT_OPTIONAL:
      xt_nonassign_append (&cursor, end,
                           "optional flag differs for matching member");
      break;
    case DDSI_NONASSIGN_STRUCT_MUST_UNDERSTAND:
      xt_nonassign_append (&cursor, end,
                           "must-understand member is missing");
      break;
    case DDSI_NONASSIGN_STRUCT_MEMBER_MISMATCH:
      xt_nonassign_append (&cursor, end,
                           "required member match is missing or has a different id");
      break;
    case DDSI_NONASSIGN_KEY_DIFFERS:
      xt_nonassign_append (&cursor, end,
                           "key annotation or key member set differs");
      break;
    case DDSI_NONASSIGN_KEY_INCOMPATIBLE:
      xt_nonassign_append (&cursor, end,
                           "key member type is incompatible");
      break;
    case DDSI_NONASSIGN_BOUND:
      xt_nonassign_append (&cursor, end,
                           "bounds are incompatible");
      break;
    case DDSI_NONASSIGN_LITERAL_VALUE_DIFFERS:
      xt_nonassign_append (&cursor, end,
                           "same literal name has different values");
      break;
    case DDSI_NONASSIGN_LITERAL_NAME_DIFFERS:
      xt_nonassign_append (&cursor, end,
                           "same literal value has different names");
      break;
    case DDSI_NONASSIGN_CASE_MEMBER_DIFFERS:
      if (leaf && leaf->label.valid)
        xt_nonassign_append (&cursor, end,
                             "label %"PRId64" selects members with different names or ids", leaf->label.value);
      else
        xt_nonassign_append (&cursor, end,
                             "same label selects members with different names or ids");
      break;
    case DDSI_NONASSIGN_TOO_DEEP:
      xt_nonassign_append (&cursor, end,
                           "types nest too deep to check");
      break;
    case DDSI_NONASSIGN_ELEMENT_FRAMING:
      xt_nonassign_append (&cursor, end,
                           "collections of an enumerated and of a primitive type differ in XCDR2 framing");
      break;
    case DDSI_NONASSIGN_WIDENING:
      xt_nonassign_append (&cursor, end,
                           "reader member would take a default the writer did not send");
      if (leaf && leaf->kind == XT_NONASSIGN_PATH_UNION_MEMBER && leaf->label.valid)
        xt_nonassign_append (&cursor, end, " (discriminator value %"PRId64")", leaf->label.value);
      break;
    default:
      break;
  }

  if (leaf)
  {
    if (reason->detail[0])
      xt_nonassign_append (&cursor, end, "; ");
    xt_nonassign_format_member_desc (&cursor, end, "reader member ", &leaf->rd);
    xt_nonassign_append (&cursor, end, ", ");
    xt_nonassign_format_member_desc (&cursor, end, "writer member ", &leaf->wr);
  }
}

static void xt_nonassign_format_reason (const struct xt_assignability_context *context, struct ddsi_non_assignability_reason *reason, enum ddsi_non_assignability_code code)
{
  reason->detailed = context && context->collect_reason_detail;
  reason->path_truncated = false;
  reason->path[0] = 0;
  reason->detail[0] = 0;
  if (!reason->detailed)
    return;
  xt_nonassign_format_path (context, reason);
  xt_nonassign_format_detail (context, reason, code);
}

ddsrt_nonnull ((2, 4))
static bool xt_non_assignable_reason (const struct xt_assignability_context *context, struct ddsi_non_assignability_reason *reason, enum ddsi_non_assignability_code code, const struct xt_type *t1, const struct xt_type *t2, uint32_t id)
{
  reason->code = code;
  reason->id = id;
  reason->equal_if_relaxed = code == DDSI_NONASSIGN_WR_TYPE_NOT_DELIMITED && context && context->equal_if_relaxed;
  reason->t1_id = t1->id.x;
  reason->t1_typekind = t1->_d;
  if (t2)
  {
    reason->t2_id = t2->id.x;
    reason->t2_typekind = t2->_d;
  }
  else
  {
    reason->t2_id._d = DDS_XTypes_TK_NONE;
    reason->t2_typekind = DDS_XTypes_TK_NONE;
  }
  xt_nonassign_format_reason (context, reason, code);
  return false;
}

ddsrt_nonnull ((1, 3))
static bool xt_non_assignable (struct xt_assignability_context *context, enum ddsi_non_assignability_code code, const struct xt_type *t1, const struct xt_type *t2, uint32_t id)
{
  return xt_non_assignable_reason (context, context->reason, code, t1, t2, id);
}

static bool xt_non_assignable_struct_member (struct xt_assignability_context *context, enum ddsi_non_assignability_code code, const struct xt_type *t1, const struct xt_type *t2, uint32_t id, const struct xt_struct_member *m1, uint32_t i1, const struct xt_struct_member *m2, uint32_t i2)
{
  struct xt_nonassign_path path;
  xt_nonassign_path_push (context, &path, XT_NONASSIGN_PATH_STRUCT_MEMBER,
                          m1 ? xt_nonassign_member_ref (&m1->detail, m1->id, i1) : xt_nonassign_no_member (),
                          m2 ? xt_nonassign_member_ref (&m2->detail, m2->id, i2) : xt_nonassign_no_member (), xt_nonassign_no_label ());
  const bool result = xt_non_assignable (context, code, t1, t2, id);
  xt_nonassign_path_pop (context, &path);
  return result;
}

static bool xt_non_assignable_union_member (struct xt_assignability_context *context, enum ddsi_non_assignability_code code, const struct xt_type *t1, const struct xt_type *t2, uint32_t id, const struct xt_union_member *m1, uint32_t i1, const struct xt_union_member *m2, uint32_t i2, struct xt_nonassign_label label)
{
  struct xt_nonassign_path path;
  xt_nonassign_path_push (context, &path, XT_NONASSIGN_PATH_UNION_MEMBER,
                          m1 ? xt_nonassign_member_ref (&m1->detail, m1->id, i1) : xt_nonassign_no_member (),
                          m2 ? xt_nonassign_member_ref (&m2->detail, m2->id, i2) : xt_nonassign_no_member (), label);
  const bool result = xt_non_assignable (context, code, t1, t2, id);
  xt_nonassign_path_pop (context, &path);
  return result;
}

ddsrt_nonnull ((1, 2))
static bool xt_is_assignable_check_has_definition (struct xt_assignability_context *context, const struct xt_type *t, const struct xt_type *referrer_type, uint32_t id)
{
  assert (referrer_type == NULL || ddsi_xt_has_definition (referrer_type));
  if (ddsi_xt_has_definition (t))
    return true;
  if (referrer_type)
    return xt_non_assignable (context, DDSI_NONASSIGN_TYPE_UNRESOLVED, referrer_type, t, id);
  else
    return xt_non_assignable (context, DDSI_NONASSIGN_TYPE_UNRESOLVED, t, NULL, id);
}

ddsrt_nonnull_all
static struct xt_type *xt_expand_basetype (struct ddsi_domaingv *gv, struct xt_assignability_context *context, const struct xt_type *t)
{
  assert (t->_d == DDS_XTypes_TK_STRUCTURE);
  if (!xt_has_basetype (t))
    return xt_dup (gv, t);
  else
  {
    const struct xt_type * const b = ddsi_xt_unalias (&t->_u.structure.base_type->xt);
    if (!xt_is_assignable_check_has_definition (context, b, t, 0))
      return NULL;
    if (b->_d != DDS_XTypes_TK_STRUCTURE)
    {
      xt_non_assignable (context, DDSI_NONASSIGN_INCOMPATIBLE_TYPE, t, b, 0);
      return NULL;
    }
    /* The result has the flags of the root type. If the extensibility is not
       the same in the whole chain, there is no telling which rules to use. */
    if ((t->_u.structure.flags ^ b->_u.structure.flags) & XT_FLAG_EXTENSIBILITY_MASK)
    {
      xt_non_assignable (context, DDSI_NONASSIGN_DIFFERENT_EXTENSIBILITY, t, b, 0);
      return NULL;
    }
    struct xt_type * const te = xt_expand_basetype (gv, context, b);
    if (!te)
      return NULL;

    const uint32_t incr = t->_u.structure.members.length;
    struct xt_struct_member_seq * const ms = &te->_u.structure.members;
    ms->seq = ddsrt_realloc (ms->seq, (ms->length + incr) * sizeof (*ms->seq));
    for (uint32_t i = 0; i < incr; i++)
      xt_struct_member_copy (gv, &ms->seq[ms->length++], &t->_u.structure.members.seq[i]);
    return te;
  }
}

static bool xt_struct_has_key (const struct xt_type *t)
{
  assert (t->_d == DDS_XTypes_TK_STRUCTURE);
  if (t->_u.structure.order != NULL)
    return t->_u.structure.order->has_key;
  for (uint32_t i = 0; i < t->_u.structure.members.length; i++)
    if (t->_u.structure.members.seq[i].flags & DDS_XTypes_IS_KEY)
      return true;
  return false;
}

static bool xt_check_bound (uint32_t rd_bound, uint32_t wr_bound)
{
  return !rd_bound || (wr_bound && rd_bound >= wr_bound);
}

static bool xt_is_plain_collection (const struct xt_type *t)
{
  DDS_XTypes_CollectionElementFlag plain_flags = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_TRY_CONSTRUCT2 | DDS_XTypes_IS_EXTERNAL;
  return ((t->_d == DDS_XTypes_TK_SEQUENCE && !(t->_u.seq.c.element_flags & ~plain_flags))
      || (t->_d == DDS_XTypes_TK_ARRAY && !(t->_u.array.c.element_flags & ~plain_flags))
      || (t->_d == DDS_XTypes_TK_MAP && !(t->_u.map.c.element_flags & ~plain_flags)));
}

static bool xt_is_plain_collection_equiv_kind (const struct xt_type *t, DDS_XTypes_EquivalenceKind ek)
{
  if (!xt_is_plain_collection (t))
    return false;
  switch (t->_d)
  {
    case DDS_XTypes_TK_SEQUENCE:
      return t->_u.seq.c.ek == ek;
    case DDS_XTypes_TK_ARRAY:
      return t->_u.array.c.ek == ek;
    case DDS_XTypes_TK_MAP:
      return t->_u.map.c.ek == ek;
    default:
      abort ();
  }
}

static bool xt_is_plain_collection_fully_descriptive_typeid (const struct xt_type *t)
{
  return xt_is_plain_collection_equiv_kind (t, DDS_XTypes_EK_BOTH);
}

static bool xt_is_primitive (const struct xt_type *t)
{
  return t->_d > DDS_XTypes_TK_NONE && t->_d <= DDS_XTypes_TK_CHAR16;
}

static bool xt_is_string (const struct xt_type *t)
{
  return t->_d == DDS_XTypes_TK_STRING8 || t->_d == DDS_XTypes_TK_STRING16;
}

static DDS_XTypes_LBound xt_string_bound (const struct xt_type *t)
{
  switch (t->_d)
  {
    case DDS_XTypes_TK_STRING8:
      return t->_u.str8.bound;
    case DDS_XTypes_TK_STRING16:
      return t->_u.str16.bound;
    default:
      abort (); /* not supported */
  }
}

static bool xt_is_fully_descriptive (const struct xt_type *t)
{
  return xt_is_primitive (t) || xt_is_string (t) || (t->_d != DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT && xt_is_plain_collection_fully_descriptive_typeid (t));
}

static bool xt_is_enumerated (const struct xt_type *t)
{
  return t->_d == DDS_XTypes_TK_ENUM || t->_d == DDS_XTypes_TK_BITMASK;
}

static uint32_t xt_get_extensibility (const struct xt_type *t)
{
  uint32_t ext_flags;
  switch (t->_d)
  {
    case DDS_XTypes_TK_ENUM:
      ext_flags = t->_u.enum_type.flags & XT_FLAG_EXTENSIBILITY_MASK;
      if (ext_flags == 0)
        ext_flags = DDS_XTypes_IS_APPENDABLE;
      break;
    case DDS_XTypes_TK_BITMASK:
      ext_flags = t->_u.bitmask.flags & XT_FLAG_EXTENSIBILITY_MASK;
      if (ext_flags == 0)
        ext_flags = DDS_XTypes_IS_APPENDABLE;
      break;
    case DDS_XTypes_TK_STRUCTURE:
      ext_flags = t->_u.structure.flags & XT_FLAG_EXTENSIBILITY_MASK;
      break;
    case DDS_XTypes_TK_UNION:
      ext_flags = t->_u.union_type.flags & XT_FLAG_EXTENSIBILITY_MASK;
      break;
    default:
      return 0;
  }
  assert (ext_flags == DDS_XTypes_IS_FINAL || ext_flags == DDS_XTypes_IS_APPENDABLE || ext_flags == DDS_XTypes_IS_MUTABLE);
  return ext_flags;
}

struct xt_delimited_path {
  const struct xt_type *type;
  const struct xt_delimited_path *parent;
};

static bool xt_is_delimited_impl (struct ddsi_domaingv *gv, const struct xt_type *t, const struct xt_delimited_path *path)
{
  if (xt_is_primitive (t) || xt_is_string (t) || xt_is_enumerated (t))
    return true;
  for (const struct xt_delimited_path *p = path; p; p = p->parent)
  {
    if (p->type == t)
    {
      /* Validation rejects collection-only cycles. If one still reaches
         assignability, treat it as not delimited rather than recursing. */
      assert (false);
      return false;
    }
  }

  const struct xt_delimited_path t_path = { .type = t, .parent = path };
  switch (t->_d)
  {
    case DDS_XTypes_TK_SEQUENCE:
      return xt_is_delimited_impl (gv, ddsi_xt_unalias (&t->_u.seq.c.element_type->xt), &t_path);
    case DDS_XTypes_TK_ARRAY:
      return xt_is_delimited_impl (gv, ddsi_xt_unalias (&t->_u.array.c.element_type->xt), &t_path);
    case DDS_XTypes_TK_MAP:
      return xt_is_delimited_impl (gv, ddsi_xt_unalias (&t->_u.map.key_type->xt), &t_path)
        && xt_is_delimited_impl (gv, ddsi_xt_unalias (&t->_u.map.c.element_type->xt), &t_path);
  }
  uint32_t ext = xt_get_extensibility (t);
  if (ext == DDS_XTypes_IS_APPENDABLE) /* FIXME: && encoding == XCDR2 */
    return true;
  return ext == DDS_XTypes_IS_MUTABLE;
}

static bool xt_is_delimited (struct ddsi_domaingv *gv, const struct xt_type *t)
{
  return xt_is_delimited_impl (gv, t, NULL);
}

static bool xt_has_minimal_id (const struct xt_type *xt);
static const struct DDS_XTypes_TypeIdentifier *xt_assignability_minimal_id (struct xt_assignability_ids *ids, const struct xt_type *xt, struct DDS_XTypes_TypeIdentifier *scratch);
static void xt_typeid_gen_context_fini (struct xt_typeid_gen_context *context);

struct xt_sorted_copy_memo_entry {
  const struct xt_type *type;
  bool depends;
};

static uint32_t xt_sorted_copy_memo_hash (const void *ventry)
{
  const struct xt_sorted_copy_memo_entry *entry = ventry;
  const uintptr_t x = (uintptr_t) entry->type;
  return ddsrt_mh3 (&x, sizeof (x), 0);
}

static bool xt_sorted_copy_memo_equal (const void *ventry_a, const void *ventry_b)
{
  const struct xt_sorted_copy_memo_entry *a = ventry_a;
  const struct xt_sorted_copy_memo_entry *b = ventry_b;
  return a->type == b->type;
}

static bool xt_depends_on_sorted_copy_impl (struct ddsrt_ehh *visited, const struct xt_type *xt)
{
  if (!ddsrt_ehh_add (visited, &(struct xt_sorted_copy_memo_entry) { .type = xt }))
    return false;
  switch (xt->_d)
  {
    case DDS_XTypes_TK_ENUM:
      return xt->_u.enum_type.received_order != NULL;
    case DDS_XTypes_TK_BITMASK:
      return xt->_u.bitmask.received_order != NULL;
    case DDS_XTypes_TK_ALIAS:
      return xt_depends_on_sorted_copy_impl (visited, &xt->_u.alias.related_type->xt);
    case DDS_XTypes_TK_STRUCTURE:
      if (xt->_u.structure.base_type != NULL && xt_depends_on_sorted_copy_impl (visited, &xt->_u.structure.base_type->xt))
        return true;
      for (uint32_t n = 0; n < xt->_u.structure.members.length; n++)
        if (xt_depends_on_sorted_copy_impl (visited, &xt->_u.structure.members.seq[n].type->xt))
          return true;
      return false;
    case DDS_XTypes_TK_UNION:
      if (xt_depends_on_sorted_copy_impl (visited, &xt->_u.union_type.disc_type->xt))
        return true;
      for (uint32_t n = 0; n < xt->_u.union_type.members.length; n++)
        if (xt_depends_on_sorted_copy_impl (visited, &xt->_u.union_type.members.seq[n].type->xt))
          return true;
      return false;
    case DDS_XTypes_TK_SEQUENCE:
      return xt_depends_on_sorted_copy_impl (visited, &xt->_u.seq.c.element_type->xt);
    case DDS_XTypes_TK_ARRAY:
      return xt_depends_on_sorted_copy_impl (visited, &xt->_u.array.c.element_type->xt);
    case DDS_XTypes_TK_MAP:
      return xt_depends_on_sorted_copy_impl (visited, &xt->_u.map.key_type->xt) ||
        xt_depends_on_sorted_copy_impl (visited, &xt->_u.map.c.element_type->xt);
    default:
      return false;
  }
}

/* Whether XT is or depends on an enum or bitmask that was sorted on import
   (always false if MEMO is NULL). The minimal identifier of such a type
   derived from the received type object differs from that of the sorted
   equivalent. */
static bool xt_depends_on_sorted_copy (struct ddsrt_ehh *memo, const struct xt_type *xt)
{
  if (memo == NULL)
    return false;
  const struct xt_sorted_copy_memo_entry templ = { .type = xt };
  const struct xt_sorted_copy_memo_entry *entry = ddsrt_ehh_lookup (memo, &templ);
  if (entry != NULL)
    return entry->depends;
  struct ddsrt_ehh *visited = ddsrt_ehh_new (sizeof (struct xt_sorted_copy_memo_entry), 1, xt_sorted_copy_memo_hash, xt_sorted_copy_memo_equal);
  const bool depends = xt_depends_on_sorted_copy_impl (visited, xt);
  ddsrt_ehh_free (visited);
  ddsrt_ehh_add (memo, &(struct xt_sorted_copy_memo_entry) { .type = xt, .depends = depends });
  return depends;
}

/* Whether a context for an assignability check uses the stored minimal
   identifier of XT rather than deriving it */
static bool xt_typeid_gen_reuse_minimal_id (const struct xt_typeid_gen_context *context, const struct xt_type *xt)
{
  return context->reuse_minimal_ids && xt_has_minimal_id (xt) && !xt_depends_on_sorted_copy (context->sorted_copy_memo, xt);
}

static bool xt_is_equivalent_minimal (struct xt_assignability_context *context, const struct xt_type *t1, const struct xt_type *t2)
{
  /* Equal complete identifiers also imply minimal equivalence (XTypes 1.3, 7.3.4.7). */
  if (t1 == t2 || (!ddsi_typeid_is_none (&t1->id) && ddsi_typeid_compare_assignability_check (&t1->id, &t2->id) == 0))
    return true;
  if (t1->_d != t2->_d && t1->_d != DDS_XTypes_TK_NONE && t2->_d != DDS_XTypes_TK_NONE)
    return false;
  if (xt_has_minimal_id (t1) && xt_has_minimal_id (t2) &&
      !xt_depends_on_sorted_copy (context->rd_ids.sorted_copy_memo, t1) &&
      !xt_depends_on_sorted_copy (context->wr_ids.sorted_copy_memo, t2))
    return false;

  struct DDS_XTypes_TypeIdentifier s1 = {0}, s2 = {0};
  const struct DDS_XTypes_TypeIdentifier *id1 = xt_assignability_minimal_id (&context->rd_ids, t1, &s1);
  const struct DDS_XTypes_TypeIdentifier *id2 = xt_assignability_minimal_id (&context->wr_ids, t2, &s2);
  const bool equivalent = id1 && id2 && ddsi_typeid_compare_acflag (id1, id2, true) == 0;
  if (id1 == &s1)
    ddsi_typeid_fini_impl (&s1);
  if (id2 == &s2)
    ddsi_typeid_fini_impl (&s2);
  return equivalent;
}

static uint32_t xt_assignability_node_hash (const void *vnode)
{
  const struct xt_assignability_node *node = vnode;
  const uintptr_t rd = (uintptr_t) node->rd_type;
  const uintptr_t wr = (uintptr_t) node->wr_type;
  return ddsrt_mh3 (&wr, sizeof (wr), ddsrt_mh3 (&rd, sizeof (rd), (uint32_t) node->view));
}

static bool xt_assignability_node_equal (const void *vnode_a, const void *vnode_b)
{
  const struct xt_assignability_node *a = vnode_a;
  const struct xt_assignability_node *b = vnode_b;
  return a->rd_type == b->rd_type && a->wr_type == b->wr_type && a->view == b->view;
}

ddsrt_nonnull_all
static bool xt_is_assignable_from_view (struct ddsi_domaingv *gv, struct xt_assignability_context *context, const struct xt_type *rd_xt, const struct xt_type *wr_xt, const dds_type_consistency_enforcement_qospolicy_t *tce, enum xt_assignability_view view);
static bool xt_is_assignable_from_impl_body (struct ddsi_domaingv *gv, struct xt_assignability_context *context, const struct xt_type *t1, const struct xt_type *t2, const dds_type_consistency_enforcement_qospolicy_t *tce);

static bool xt_is_assignable_from_impl (struct ddsi_domaingv *gv, struct xt_assignability_context *context, const struct xt_type *rd_xt, const struct xt_type *wr_xt, const dds_type_consistency_enforcement_qospolicy_t *tce)
{
  return xt_is_assignable_from_view (gv, context, rd_xt, wr_xt, tce, XT_ASSIGN_ORDINARY);
}

static void xt_erased_ids_init (struct xt_erased_ids *ids, uint32_t erase, struct ddsrt_ehh *sorted_copy_memo);
static void xt_erased_ids_fini (struct xt_erased_ids *ids);
static const struct DDS_XTypes_TypeIdentifier *xt_erased_minimal_id (struct xt_erased_ids *ids, const struct xt_type *xt);

/* Whether T1 and T2 have the same erased minimal identifiers, which leave out
   the differences that the relaxed interpretation of strong assignability
   ignores. False if either cannot be derived, and then *AVAILABLE is false. */
static bool xt_is_equivalent_minimal_erased (struct xt_erased_ids *ids, const struct xt_type *t1, const struct xt_type *t2, bool *available)
{
  const struct DDS_XTypes_TypeIdentifier *id1 = xt_erased_minimal_id (ids, t1);
  const struct DDS_XTypes_TypeIdentifier *id2 = id1 ? xt_erased_minimal_id (ids, t2) : NULL;
  *available = id1 && id2;
  return *available && ddsi_typeid_compare_acflag (id1, id2, true) == 0;
}

ddsrt_nonnull_all
static bool xt_is_strongly_assignable_from (struct ddsi_domaingv *gv, struct xt_assignability_context *context, const struct xt_type *t1a, const struct xt_type *t2a, const dds_type_consistency_enforcement_qospolicy_t *tce)
{
  const struct xt_type *t1 = ddsi_xt_unalias (t1a), *t2 = ddsi_xt_unalias (t2a);
  if (xt_is_equivalent_minimal (context, t1, t2))
    return true;
  struct xt_nonassign_path path;
  xt_nonassign_path_push (context, &path, XT_NONASSIGN_PATH_STRONG, xt_nonassign_no_member (), xt_nonassign_no_member (), xt_nonassign_no_label ());
  bool result;
  if (xt_is_delimited (gv, t2))
    result = xt_is_assignable_from_impl (gv, context, t1, t2, tce);
  else if (context->strong_assignability == DDSI_STRONG_ASSIGNABILITY_RELAXED)
  {
    /* XTypes 1.3 requires equal minimal identifiers (7.2.4.3), but those
       also differ in things that do not change the type: the relaxed
       interpretation compares identifiers with these erased */
    bool available;
    if (xt_is_equivalent_minimal_erased (&context->erased, t1, t2, &available))
      result = true;
    else
    {
      context->erased_unavailable = !available;
      result = xt_non_assignable (context, DDSI_NONASSIGN_WR_TYPE_NOT_DELIMITED, t1, t2, 0);
      context->erased_unavailable = false;
    }
  }
  else
  {
    /* With details, also say whether the relaxed interpretation would
       accept the pair: that explains a mismatch with a peer that is strict,
       or with an older version, which always is */
    bool available;
    context->equal_if_relaxed = context->collect_reason_detail && xt_is_equivalent_minimal_erased (&context->erased, t1, t2, &available);
    result = xt_non_assignable (context, DDSI_NONASSIGN_WR_TYPE_NOT_DELIMITED, t1, t2, 0);
    context->equal_if_relaxed = false;
  }
  xt_nonassign_path_pop (context, &path);
  return result;
}

static bool xt_bounds_eq (const struct DDS_XTypes_LBoundSeq *a, const struct DDS_XTypes_LBoundSeq *b)
{
  if (!a || !b)
    return false;
  if (a->_length != b->_length)
    return false;
  return !memcmp (a->_buffer, b->_buffer, a->_length * sizeof (*a->_buffer));
}

ddsrt_nonnull_all
static bool xt_namehash_eq (const DDS_XTypes_NameHash *n1, const DDS_XTypes_NameHash *n2)
{
  return !memcmp (n1, n2, sizeof (*n1));
}

ddsrt_nonnull_all
static int32_t xt_enum_default_value (const struct xt_type *t)
{
  assert (t->_d == DDS_XTypes_TK_ENUM);
  assert (t->_u.enum_type.literals.length > 0);
  for (uint32_t i = 0; i < t->_u.enum_type.literals.length; i++)
    if (t->_u.enum_type.literals.seq[i].flags & DDS_XTypes_IS_DEFAULT)
      return t->_u.enum_type.literals.seq[i].value;
  /* Without a default literal, use the one with the lowest value, which is the
     first because validation guarantees the order */
  return t->_u.enum_type.literals.seq[0].value;
}

enum xt_try_construct {
  XT_TC_DISCARD,
  XT_TC_USE_DEFAULT,
  XT_TC_TRIM
};

/* The invalid encoding 00 counts as DISCARD: it is only accepted with
   Compatibility/AllowInvalidTryConstruct, and a reader then drops the
   sample, as it does for DISCARD. */
static enum xt_try_construct xt_member_try_construct (uint16_t flags)
{
  switch (flags & (DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_TRY_CONSTRUCT2))
  {
    case DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT:
      return XT_TC_USE_DEFAULT;
    case DDS_XTypes_TRY_CONSTRUCT_TRIM:
      return XT_TC_TRIM;
    default:
      return XT_TC_DISCARD;
  }
}

ddsrt_nonnull_all
static bool xt_union_disc_value_valid (const struct xt_type *disc_type, int64_t value)
{
  switch (disc_type->_d)
  {
    case DDS_XTypes_TK_ENUM:
      return value >= INT32_MIN && value <= INT32_MAX && xt_union_label_in_enum (disc_type, (int32_t) value);
    case DDS_XTypes_TK_BITMASK:
      return value >= 0 && ((uint64_t) value & ~xt_union_label_bitmask_allowed_mask (disc_type)) == 0;
    default:
      return true;
  }
}

/* A discriminator value with the member that it selects explicitly */
struct xt_union_label {
  int64_t value;
  uint32_t member; /* index in members.seq */
};

/* The explicit case labels of all members of a union, the default member's
   included, as discriminator values sorted by value. The comparisons use
   this index instead of the label sequences of the members, so that they do
   not depend on the order of the labels in the type object. Annex B orders
   the labels of a member by value, but Cyclone DDS 11.1 and older send them
   in the order of declaration. The type keeps the labels as received,
   because the type object it serves must keep the hash of the original. */
struct xt_union_labels {
  const struct xt_type *u;       /* union */
  const struct xt_type *disc;    /* its unaliased discriminator type */
  uint32_t n;                    /* number of labels */
  struct xt_union_label *v;      /* labels; unique, as validation refuses duplicates */
  uint32_t def;                  /* index of the default member, UINT32_MAX if none */
};

static int xt_union_label_index_cmp (const void *va, const void *vb)
{
  const struct xt_union_label *a = va, *b = vb;
  if (a->value != b->value)
    return (a->value < b->value) ? -1 : 1;
  return (a->member == b->member) ? 0 : (a->member < b->member) ? -1 : 1;
}

ddsrt_nonnull_all
static void xt_union_labels_init (struct xt_union_labels *ul, const struct xt_type *u)
{
  assert (u->_d == DDS_XTypes_TK_UNION);
  const struct xt_union_member_seq *members = &u->_u.union_type.members;
  ul->u = u;
  ul->disc = ddsi_xt_unalias (&u->_u.union_type.disc_type->xt);
  ul->n = 0;
  ul->def = UINT32_MAX;
  for (uint32_t i = 0; i < members->length; i++)
    ul->n += members->seq[i].label_seq._length;
  /* ddsrt_malloc aborts if it runs out of memory, as when copying a type */
  ul->v = (ul->n > 0) ? ddsrt_malloc (ul->n * sizeof (*ul->v)) : NULL;
  uint32_t k = 0;
  for (uint32_t i = 0; i < members->length; i++)
  {
    const struct xt_union_member *m = &members->seq[i];
    if ((m->flags & DDS_XTypes_IS_DEFAULT) && ul->def == UINT32_MAX)
      ul->def = i;
    for (uint32_t j = 0; j < m->label_seq._length; j++)
    {
      /* Validation refuses labels outside the range of the discriminator.
         Should one get here anyway, the label itself is the value. */
      int64_t value;
      (void) xt_union_label_value (ul->disc, m->label_seq._buffer[j], &value);
      ul->v[k++] = (struct xt_union_label) { .value = value, .member = i };
    }
  }
  if (ul->n > 1)
    qsort (ul->v, ul->n, sizeof (*ul->v), xt_union_label_index_cmp);
}

ddsrt_nonnull_all
static void xt_union_labels_fini (struct xt_union_labels *ul)
{
  ddsrt_free (ul->v);
}

ddsrt_nonnull_all
static const struct xt_union_member *xt_union_labels_member (const struct xt_union_labels *ul, uint32_t i)
{
  return (i == UINT32_MAX) ? NULL : &ul->u->_u.union_type.members.seq[i];
}

ddsrt_nonnull_all
static uint32_t xt_union_labels_member_index (const struct xt_union_labels *ul, const struct xt_union_member *m)
{
  return (uint32_t) (m - ul->u->_u.union_type.members.seq);
}

ddsrt_nonnull_all
static const struct xt_union_member *xt_union_labels_default (const struct xt_union_labels *ul)
{
  return xt_union_labels_member (ul, ul->def);
}

/* The member that VALUE selects through an explicit label, or NULL */
ddsrt_nonnull_all
static const struct xt_union_member *xt_union_labels_explicit (const struct xt_union_labels *ul, int64_t value)
{
  uint32_t a = 0, b = ul->n;
  while (a < b)
  {
    const uint32_t m = a + (b - a) / 2;
    if (ul->v[m].value < value)
      a = m + 1;
    else
      b = m;
  }
  return (a < ul->n && ul->v[a].value == value) ? xt_union_labels_member (ul, ul->v[a].member) : NULL;
}

/* The member that VALUE selects: through an explicit label, otherwise the
   default member, or NULL if there is none */
ddsrt_nonnull_all
static const struct xt_union_member *xt_union_labels_select (const struct xt_union_labels *ul, int64_t value)
{
  const struct xt_union_member *m = xt_union_labels_explicit (ul, value);
  return m ? m : xt_union_labels_default (ul);
}

/* Whether the explicit labels of the non-default members of the two unions
   are the same. If not, VALUE is the smallest label that only one of them
   has. A label of the default member selects the member that the value
   would select without it, so it does not count. */
ddsrt_nonnull_all
static bool xt_union_labels_same_set (const struct xt_union_labels *l1, const struct xt_union_labels *l2, int64_t *value)
{
  uint32_t k1 = 0, k2 = 0;
  while (true)
  {
    while (k1 < l1->n && l1->v[k1].member == l1->def)
      k1++;
    while (k2 < l2->n && l2->v[k2].member == l2->def)
      k2++;
    if (k1 == l1->n || k2 == l2->n)
      break;
    if (l1->v[k1].value != l2->v[k2].value)
    {
      *value = (l1->v[k1].value < l2->v[k2].value) ? l1->v[k1].value : l2->v[k2].value;
      return false;
    }
    k1++;
    k2++;
  }
  if (k1 == l1->n && k2 == l2->n)
    return true;
  *value = (k1 < l1->n) ? l1->v[k1].value : l2->v[k2].value;
  return false;
}

/* Whether some value selects a non-default member in both unions through
   an explicit label. For the same reason as in xt_union_labels_same_set,
   a label of the default member does not count. */
ddsrt_nonnull_all
static bool xt_union_labels_common (const struct xt_union_labels *l1, const struct xt_union_labels *l2)
{
  uint32_t k1 = 0, k2 = 0;
  while (k1 < l1->n && k2 < l2->n)
  {
    if (l1->v[k1].value == l2->v[k2].value)
    {
      if (l1->v[k1].member != l1->def && l2->v[k2].member != l2->def)
        return true;
      k1++;
      k2++;
    }
    else if (l1->v[k1].value < l2->v[k2].value)
      k1++;
    else
      k2++;
  }
  return false;
}

struct xt_union_assignability_ctx {
  const struct xt_type *t1, *t2;
  const struct xt_type *t1_disc, *t2_disc;
  struct xt_union_labels l1, l2;
  const struct xt_union_member *t1_def_m, *t2_def_m;
  const struct xt_union_member *t1_disc_def_m;
  int64_t t1_disc_def_v;
  enum xt_try_construct t1_disc_tc;
};

static bool xt_type_is_uint (const struct xt_type *t)
{
  switch (t->_d)
  {
    case DDS_XTypes_TK_UINT8:
    case DDS_XTypes_TK_UINT16:
    case DDS_XTypes_TK_UINT32:
    case DDS_XTypes_TK_UINT64:
      return true;
    default:
      return false;
  }
}

ddsrt_nonnull_all
static uint64_t xt_uint_max (const struct xt_type *t)
{
  switch (t->_d)
  {
    case DDS_XTypes_TK_UINT8:
      return UINT8_MAX;
    case DDS_XTypes_TK_UINT16:
      return UINT16_MAX;
    case DDS_XTypes_TK_UINT32:
      return UINT32_MAX;
    case DDS_XTypes_TK_UINT64:
      return UINT64_MAX;
    default:
      abort ();
  }
}

static uint32_t xt_popcount64 (uint64_t x)
{
  uint32_t n = 0;
  while (x != 0)
  {
    n += (uint32_t) (x & 1u);
    x >>= 1;
  }
  return n;
}

static uint64_t xt_disc_value_count_from_bit_count (uint32_t bits)
{
  return (bits >= 64) ? UINT64_MAX : (UINT64_C (1) << bits);
}

ddsrt_nonnull_all
static int64_t xt_union_disc_default_value (const struct xt_type *disc_type)
{
  if (disc_type->_d == DDS_XTypes_TK_ENUM)
    return xt_enum_default_value (disc_type);
  return 0;
}

/* The reader member that writer discriminator value VALUE selects, or NULL
   if it selects none. A value that the reader's discriminator cannot hold
   becomes the default value of the discriminator under USE_DEFAULT. Under
   DISCARD the reader drops the sample, so the value selects nothing and no
   member type needs checking. Validation rejects TRIM on a discriminator and
   the type builder reads it as DISCARD, so it is treated as DISCARD here
   too, rather than trusting that this is unreachable. */
ddsrt_nonnull_all
static const struct xt_union_member *xt_union_selected_reader_member (const struct xt_union_assignability_ctx *uctx, int64_t value)
{
  if (!xt_union_disc_value_valid (uctx->t1_disc, value))
  {
    switch (uctx->t1_disc_tc)
    {
      case XT_TC_USE_DEFAULT:
        return uctx->t1_disc_def_m;
      case XT_TC_DISCARD:
      case XT_TC_TRIM:
        return NULL;
    }
  }
  return xt_union_labels_select (&uctx->l1, value);
}

ddsrt_nonnull_all
static uint64_t xt_writer_invalid_value_count (const struct xt_type *t1_disc, const struct xt_type *t2_disc)
{
  /* Counts the values of writer type T2 that are not valid values of reader
     type T1, for enumerated types and unsigned integers that are strongly
     assignable (also used outside discriminators). */
  if (t1_disc == t2_disc)
    return 0;
  /* Strong discriminator assignability is normally same-kind here, but bitmask is
     special: xt_is_assignable_from_bitmask also accepts the matching unsigned integer
     type (XTypes is such a mess ...)  A uint writer can produce values with bits outside
     the reader bitmask, so those values follow the reader discriminator's
     @try_construct(DEFAULT) path.  A uint reader, conversely, can represent all values
     produced by a strongly-assignable bitmask writer. */
  switch (t1_disc->_d)
  {
    case DDS_XTypes_TK_ENUM: {
      uint64_t count = 0;
      for (uint32_t n = 0; n < t2_disc->_u.enum_type.literals.length; n++)
      {
        const int32_t label = t2_disc->_u.enum_type.literals.seq[n].value;
        if (!xt_union_label_in_enum (t1_disc, label))
          count++;
      }
      return count;
    }
    case DDS_XTypes_TK_BITMASK: {
      const uint64_t t1_mask = xt_union_label_bitmask_allowed_mask (t1_disc);
      if (t2_disc->_d == DDS_XTypes_TK_BITMASK)
      {
        const uint64_t t2_mask = xt_union_label_bitmask_allowed_mask (t2_disc);
        if ((t2_mask & ~t1_mask) == 0)
          return 0;
        const uint64_t all_t2_values = xt_disc_value_count_from_bit_count (xt_popcount64 (t2_mask));
        const uint64_t valid_t1_values = xt_disc_value_count_from_bit_count (xt_popcount64 (t2_mask & t1_mask));
        return (all_t2_values > valid_t1_values) ? (all_t2_values - valid_t1_values) : UINT64_MAX;
      }
      if (xt_type_is_uint (t2_disc))
      {
        const uint64_t t2_mask = xt_uint_max (t2_disc);
        if ((t2_mask & ~t1_mask) == 0)
          return 0;
        const uint64_t all_t2_values = (t2_mask == UINT64_MAX) ? UINT64_MAX : t2_mask + 1;
        const uint64_t valid_t1_values = xt_disc_value_count_from_bit_count (xt_popcount64 (t2_mask & t1_mask));
        return (all_t2_values > valid_t1_values) ? (all_t2_values - valid_t1_values) : UINT64_MAX;
      }
      return 0;
    }
    default:
      return 0;
  }
}

ddsrt_nonnull_all
static uint32_t xt_union_writer_explicit_invalid_disc_label_count (const struct xt_union_assignability_ctx *uctx)
{
  uint32_t count = 0;
  for (uint32_t k = 0; k < uctx->l2.n; k++)
    if (!xt_union_disc_value_valid (uctx->t1_disc, uctx->l2.v[k].value))
      count++;
  return count;
}

ddsrt_nonnull_all
static struct xt_nonassign_label xt_union_writer_unlabeled_invalid_disc_label (const struct xt_union_assignability_ctx *uctx)
{
  if (uctx->t1_disc->_d == DDS_XTypes_TK_ENUM)
  {
    for (uint32_t n = 0; n < uctx->t2_disc->_u.enum_type.literals.length; n++)
    {
      const int32_t value = uctx->t2_disc->_u.enum_type.literals.seq[n].value;
      if (!xt_union_label_in_enum (uctx->t1_disc, value) && xt_union_labels_explicit (&uctx->l2, value) == NULL)
        return xt_nonassign_label (value);
    }
  }
  return xt_nonassign_no_label ();
}

ddsrt_nonnull_all
static bool xt_union_writer_unlabeled_invalid_disc_values_assignable (struct ddsi_domaingv *gv, struct xt_assignability_context *context, const struct xt_union_assignability_ctx *uctx, const dds_type_consistency_enforcement_qospolicy_t *tce)
{
  /* This is for discriminator values that are valid for the writer, invalid for
     the reader, and have no explicit writer case label.  The per-label loop
     above never sees them, but the reader may still normalize the discriminator
     to its default value and then expect a selected member payload. */
  const uint64_t invalid_count = xt_writer_invalid_value_count (uctx->t1_disc, uctx->t2_disc);
  if (invalid_count <= xt_union_writer_explicit_invalid_disc_label_count (uctx))
    return true;

  const struct xt_nonassign_label label = xt_union_writer_unlabeled_invalid_disc_label (uctx);
  const struct xt_union_member *m1 = uctx->t1_disc_def_m;
  const uint32_t i1 = m1 ? xt_union_labels_member_index (&uctx->l1, m1) : 0;
  const uint32_t i2 = uctx->l2.def;

  /* If one of the two selects no member, the reader either gets a member
     that the writer did not send, or the writer sends a member that the
     reader drops. Appendable and mutable unions are delimited, so a reader
     handles both: the member it selects gets its default value, and it
     skips a member it does not expect. XCDR1 has no DHEADER, but where a
     type allows XCDR1 for such a union, the enclosing data bounds it. A
     final union is not delimited. */
  const bool case_may_be_omitted = xt_get_extensibility (uctx->t1) != DDS_XTypes_IS_FINAL;
  if (!uctx->t2_def_m)
  {
    if (!m1 || case_may_be_omitted)
      return true;
    return xt_non_assignable_union_member (context, DDSI_NONASSIGN_MISSING_CASE, uctx->t1, uctx->t2, m1->id, m1, i1, NULL, 0, label);
  }

  if (!m1)
  {
    if (case_may_be_omitted)
      return true;
    return xt_non_assignable_union_member (context, DDSI_NONASSIGN_MISSING_CASE, uctx->t1, uctx->t2, uctx->t2_def_m->id, NULL, 0, uctx->t2_def_m, i2, label);
  }

  const struct xt_type *m2t = ddsi_xt_unalias (&uctx->t2_def_m->type->xt);
  struct xt_nonassign_path path;
  xt_nonassign_path_push (context, &path, XT_NONASSIGN_PATH_UNION_MEMBER,
                          xt_nonassign_member_ref (&m1->detail, m1->id, i1),
                          xt_nonassign_member_ref (&uctx->t2_def_m->detail, uctx->t2_def_m->id, i2), label);
  const bool result = xt_is_assignable_from_impl (gv, context, ddsi_xt_unalias (&m1->type->xt), m2t, tce);
  xt_nonassign_path_pop (context, &path);
  return result;
}

static uint32_t xt_enum_holder_size (DDS_XTypes_BitBound bit_bound)
{
  return (bit_bound > 16) ? 4 : (bit_bound > 8) ? 2 : 1;
}

ddsrt_nonnull_all
static const struct xt_enum_literal *xt_enum_literal_by_namehash (const struct xt_type *t, const DDS_XTypes_NameHash *name_hash)
{
  assert (t->_d == DDS_XTypes_TK_ENUM);
  for (uint32_t i = 0; i < t->_u.enum_type.literals.length; i++)
    if (xt_namehash_eq (&t->_u.enum_type.literals.seq[i].detail.name_hash, name_hash))
      return &t->_u.enum_type.literals.seq[i];
  return NULL;
}

ddsrt_nonnull_all
static bool xt_is_assignable_from_enum (struct xt_assignability_context *context, const struct xt_type *t1, const struct xt_type *t2)
{
  assert (t1->_d == DDS_XTypes_TK_ENUM);
  assert (t2->_d == DDS_XTypes_TK_ENUM);
  // Note: extensibility flags not defined, see https://issues.omg.org/issues/DDSXTY14-24
  if (xt_get_extensibility (t1) != xt_get_extensibility (t2))
    return xt_non_assignable (context, DDSI_NONASSIGN_DIFFERENT_EXTENSIBILITY, t1, t2, 0);
  /* The bit bound selects the serialized width (XTypes 1.3 Table 32), and a
     reader decodes with its own type (7.2.4.1), so both must have the same
     holder size. XTypes 1.4 Beta 1 Table 18 (7.2.5.5.8) states this rule;
     1.3 Table 18 omits it. */
  if (xt_enum_holder_size (t1->_u.enum_type.bit_bound) != xt_enum_holder_size (t2->_u.enum_type.bit_bound))
    return xt_non_assignable (context, DDSI_NONASSIGN_BOUND, t1, t2, 0);
  /* Literals that the two types have in common must have the same name and the
     same value (XTypes 1.3 Table 18). Both types list them by increasing value
     (XTypes 1.3 7.3.4.5): validation refuses other type objects and the Dynamic
     Type API sorts them. A walk over both lists in parallel therefore finds all
     literals with equal values.

     Names are unique within a type, so a literal of T1 that has the same value
     and name as one in T2 cannot also share its name with another literal of
     T2. A name shared at different values thus always shows up as a literal of
     T1 without a literal of the same value in T2, and only those need looking
     up by name. A future @ignore_literal_names would skip both name checks. */
  uint32_t i1 = 0, i2 = 0, i1_max = t1->_u.enum_type.literals.length, i2_max = t2->_u.enum_type.literals.length;
  while (i1 < i1_max && i2 < i2_max)
  {
    struct xt_enum_literal *l1 = &t1->_u.enum_type.literals.seq[i1], *l2 = &t2->_u.enum_type.literals.seq[i2];
    if (l1->value == l2->value)
    {
      if (!xt_namehash_eq (&l1->detail.name_hash, &l2->detail.name_hash))
        return xt_non_assignable (context, DDSI_NONASSIGN_LITERAL_NAME_DIFFERS, t1, t2, (uint32_t) l1->value);
      i1++;
      i2++;
    }
    else if (xt_get_extensibility (t1) == DDS_XTypes_IS_FINAL)
      return xt_non_assignable (context, DDSI_NONASSIGN_MISSING_CASE, t1, t2, (uint32_t) l1->value);
    else if (l1->value < l2->value)
    {
      if (xt_enum_literal_by_namehash (t2, &l1->detail.name_hash))
        return xt_non_assignable (context, DDSI_NONASSIGN_LITERAL_VALUE_DIFFERS, t1, t2, (uint32_t) l1->value);
      i1++;
    }
    else
      i2++;
  }
  if ((i1 != i1_max || i2 != i2_max) && xt_get_extensibility (t1) == DDS_XTypes_IS_FINAL)
    return xt_non_assignable (context, DDSI_NONASSIGN_NUMBER_OF_MEMBERS, t1, t2, 0);
  for (; i1 < i1_max; i1++)
  {
    const struct xt_enum_literal *l1 = &t1->_u.enum_type.literals.seq[i1];
    if (xt_enum_literal_by_namehash (t2, &l1->detail.name_hash))
      return xt_non_assignable (context, DDSI_NONASSIGN_LITERAL_VALUE_DIFFERS, t1, t2, (uint32_t) l1->value);
  }
  return true;
}

ddsrt_nonnull_all
static bool xt_union_member_pair_assignable (struct ddsi_domaingv *gv, struct xt_assignability_context *context, const struct xt_union_assignability_ctx *uctx, const struct xt_union_member *m1, const struct xt_union_member *m2, struct xt_nonassign_label label, const dds_type_consistency_enforcement_qospolicy_t *tce)
{
  struct xt_nonassign_path path;
  xt_nonassign_path_push (context, &path, XT_NONASSIGN_PATH_UNION_MEMBER,
                          xt_nonassign_member_ref (&m1->detail, m1->id, xt_union_labels_member_index (&uctx->l1, m1)),
                          xt_nonassign_member_ref (&m2->detail, m2->id, xt_union_labels_member_index (&uctx->l2, m2)), label);
  const bool result = xt_is_assignable_from_impl (gv, context, ddsi_xt_unalias (&m1->type->xt), ddsi_xt_unalias (&m2->type->xt), tce);
  xt_nonassign_path_pop (context, &path);
  return result;
}

/* Whether member I of union U has the member index for its id. The
   discriminator is member 0, so the first case has index 1. Automatic
   sequential ids always do, an id assigned with @id may do so by
   accident, and the ids that -f legacy-union-member-ids assigns from 0 do
   not (ids that follow an explicit @id continue from it and may). */
ddsrt_nonnull_all
static bool xt_union_member_id_is_index (const struct xt_union_labels *ul, uint32_t i)
{
  return ul->u->_u.union_type.members.seq[i].id == i + 1;
}

/* XTypes 1.4 Beta 1, Table 19: which members of two unions correspond.
   XTypes 1.3 requires the same name if and only if the same id for all
   unions. 1.4 keeps that for mutable unions only. In final and appendable
   unions, members with the same name may have different ids if both ids
   equal the member index, so that reordering cases with automatic ids
   still matches. In return, a label must select members with the same
   name in both (unless member names are ignored) and the same id (unless
   one of them equals its member index), and members that have the same id
   but not as their index must have assignable types. This is the only
   place where the names and ids of union members are compared.

   Compatibility/AssignabilityRules selects which of the two applies, 1.3 by
   default, for every reader and writer of the domain instance. */
ddsrt_nonnull_all
static bool xt_union_members_correspond (struct ddsi_domaingv *gv, struct xt_assignability_context *context, const struct xt_union_assignability_ctx *uctx, const dds_type_consistency_enforcement_qospolicy_t *tce)
{
  const struct xt_type *t1 = uctx->t1, *t2 = uctx->t2;
  const struct xt_union_labels *l1 = &uctx->l1, *l2 = &uctx->l2;
  const uint32_t i1_max = t1->_u.union_type.members.length, i2_max = t2->_u.union_type.members.length;
  const bool by_1_3 = (gv->config.assignability_rules == DDSI_ASSIGNABILITY_RULES_XTYPES_1_3);
  const bool is_mutable = by_1_3 || xt_get_extensibility (t1) == DDS_XTypes_IS_MUTABLE;

  /* Mutable, and any union under the 1.3 rules: any members in T1 and T2 that have the same name also have the
     same ID and any members with the same ID also have the same name. Appendable or final: members with the
     same name have the same ID, or both IDs are their member index. */
  if (!tce->ignore_member_names)
  {
    for (uint32_t i1 = 0; i1 < i1_max; i1++)
    {
      const struct xt_union_member *m1 = &t1->_u.union_type.members.seq[i1];
      for (uint32_t k = i1; k < i2_max + i1; k++)
      {
        const uint32_t i2 = k % i2_max;
        const struct xt_union_member *m2 = &t2->_u.union_type.members.seq[i2];
        const bool same_id = m1->id == m2->id;
        const bool same_name = xt_namehash_eq (&m1->detail.name_hash, &m2->detail.name_hash);
        const bool mismatch = is_mutable
          ? same_id != same_name
          : same_name && !same_id && !(xt_union_member_id_is_index (l1, i1) && xt_union_member_id_is_index (l2, i2));
        if (mismatch)
          return xt_non_assignable_union_member (context, same_id ? DDSI_NONASSIGN_NAME_HASH_DIFFERS : DDSI_NONASSIGN_MEMBER_ID_DIFFERS,
                                                 t1, t2, m1->id, m1, i1, m2, i2, xt_nonassign_no_label ());
      }
    }
  }
  if (by_1_3)
    return true;

  /* For each non-default label in T2 that selects a non-default member m1 in T1: m1 and m2 have the same name,
     unless member names are ignored, and the same ID unless the ID of either equals its member index. An
     explicit label of a default member, on either side, selects that member also without the label, so it is
     not a reason to reject the pair: only the types are checked for it. */
  for (uint32_t k = 0; k < l2->n; k++)
  {
    const uint32_t i2 = l2->v[k].member;
    if (i2 == l2->def)
      continue;
    const struct xt_union_member *m1 = xt_union_labels_explicit (l1, l2->v[k].value);
    if (m1 == NULL)
      continue;
    const uint32_t i1 = xt_union_labels_member_index (l1, m1);
    if (i1 == l1->def)
      continue;
    const struct xt_union_member *m2 = xt_union_labels_member (l2, i2);
    if ((!tce->ignore_member_names && !xt_namehash_eq (&m1->detail.name_hash, &m2->detail.name_hash)) ||
        (m1->id != m2->id && !xt_union_member_id_is_index (l1, i1) && !xt_union_member_id_is_index (l2, i2)))
      return xt_non_assignable_union_member (context, DDSI_NONASSIGN_CASE_MEMBER_DIFFERS, t1, t2, m1->id, m1, i1, m2, i2, xt_nonassign_label (l2->v[k].value));
  }

  /* For any member m2 in T2 whose ID is not its member index, a member m1 in T1 with the same ID that is not
     its member index either is assignable from m2. IDs are unique, so there is at most one. */
  for (uint32_t i2 = 0; i2 < i2_max; i2++)
  {
    if (xt_union_member_id_is_index (l2, i2))
      continue;
    const struct xt_union_member *m2 = &t2->_u.union_type.members.seq[i2];
    for (uint32_t i1 = 0; i1 < i1_max; i1++)
    {
      const struct xt_union_member *m1 = &t1->_u.union_type.members.seq[i1];
      if (m1->id == m2->id && !xt_union_member_id_is_index (l1, i1))
      {
        if (!xt_union_member_pair_assignable (gv, context, uctx, m1, m2, xt_nonassign_no_label (), tce))
          return false;
        break;
      }
    }
  }
  return true;
}

/* Whether every discriminator value that is valid in both T1 and T2 is an
   explicit label of T2. If not, sets *WITNESS to the smallest such value
   that is not and returns false with *HAVE_WITNESS set, unless that value
   cannot be represented (a bitmask with a flag at position 63). Values are
   normalised as in struct xt_union_label. The arithmetic avoids overflow at
   the ends of the 64-bit ranges: the count compares a cardinality minus one
   in uint64_t, and the walk over the sorted labels only increments a value
   that is less than the upper bound. */
ddsrt_nonnull_all
static bool xt_union_writer_labels_cover_common_values (const struct xt_union_assignability_ctx *uctx, bool *have_witness, int64_t *witness)
{
  const struct xt_type *t1_disc = uctx->t1_disc, *t2_disc = uctx->t2_disc;
  const struct xt_union_labels *l2 = &uctx->l2;
  *have_witness = false;
  *witness = 0;

  if (t2_disc->_d == DDS_XTypes_TK_ENUM)
  {
    for (uint32_t n = 0; n < t2_disc->_u.enum_type.literals.length; n++)
    {
      const int32_t value = t2_disc->_u.enum_type.literals.seq[n].value;
      if (xt_union_disc_value_valid (t1_disc, value) && xt_union_labels_explicit (l2, value) == NULL)
      {
        *have_witness = true;
        *witness = value;
        return false;
      }
    }
    return true;
  }

  if (t1_disc->_d == DDS_XTypes_TK_BITMASK || t2_disc->_d == DDS_XTypes_TK_BITMASK)
  {
    /* A bitmask is strongly assignable from an unsigned integer and vice
       versa: the common values are those with only bits that both allow */
    const uint64_t mask1 = (t1_disc->_d == DDS_XTypes_TK_BITMASK) ? xt_union_label_bitmask_allowed_mask (t1_disc) : xt_uint_max (t1_disc);
    const uint64_t mask2 = (t2_disc->_d == DDS_XTypes_TK_BITMASK) ? xt_union_label_bitmask_allowed_mask (t2_disc) : xt_uint_max (t2_disc);
    const uint64_t mask = mask1 & mask2;
    uint64_t nlabels = 0;
    for (uint32_t k = 0; k < l2->n; k++)
      if (l2->v[k].value >= 0 && ((uint64_t) l2->v[k].value & ~mask) == 0)
        nlabels++;
    const uint32_t bits = xt_popcount64 (mask);
    if (bits < 64 && nlabels == (UINT64_C (1) << bits))
      return true;
    /* Enumerate the values with only bits in the mask in increasing order.
       Each step finds the witness or passes a label, so it takes at most
       nlabels + 1 steps. */
    uint64_t v = 0;
    do {
      if (v > INT64_MAX)
        break;
      if (xt_union_labels_explicit (l2, (int64_t) v) == NULL)
      {
        *have_witness = true;
        *witness = (int64_t) v;
        break;
      }
      v = (v - mask) & mask;
    } while (v != 0);
    return false;
  }

  /* Integers, characters and booleans: the discriminators are strongly
     assignable, hence of the same kind, and every label of T2 is valid in
     T1 */
  struct xt_union_label_range range;
  if (xt_union_label_range (t2_disc, &range) != DDS_RETCODE_OK)
    return false;
  if (l2->n > 0 && (uint64_t) (l2->n - 1) == range.max - (uint64_t) range.min)
    return true;
  const int64_t hi = (range.max > INT64_MAX) ? INT64_MAX : (int64_t) range.max;
  int64_t c = range.min;
  for (uint32_t k = 0; k < l2->n; k++)
  {
    const int64_t value = l2->v[k].value;
    if (value < c)
      continue;
    else if (value > c)
      break;
    else if (c == hi)
      return false;
    else
      c++;
  }
  *have_witness = true;
  *witness = c;
  return false;
}

/* prevent_type_widening for unions: T1 is not assignable from T2 if a
   discriminator value that is valid in both selects no member in T2 but
   selects one in T1. XTypes allows a union value that selects no member,
   and the reader would then construct its member with the default value,
   which it cannot tell from a value that the writer sent. So every value
   selects a writer member if T2 has a default member, and nothing is
   widened however many cases T1 adds; otherwise every value that selects a
   member in T1 must be an explicit label of T2. A writer case that the
   reader does not have is truncated, which is not widening. A value that
   is invalid in T1 follows T1's @try_construct setting, and a default that
   comes from the reader's own setting does not count. Union members cannot
   be optional (XTypes 1.3 7.2.2.4.4.4.7). */
ddsrt_nonnull_all
static bool xt_union_no_widening (struct xt_assignability_context *context, const struct xt_union_assignability_ctx *uctx)
{
  if (uctx->t2_def_m)
    return true;
  for (uint32_t k = 0; k < uctx->l1.n; k++)
  {
    const int64_t value = uctx->l1.v[k].value;
    if (xt_union_disc_value_valid (uctx->t2_disc, value) && xt_union_labels_explicit (&uctx->l2, value) == NULL)
    {
      const uint32_t i1 = uctx->l1.v[k].member;
      return xt_non_assignable_union_member (context, DDSI_NONASSIGN_WIDENING, uctx->t1, uctx->t2, xt_union_labels_member (&uctx->l1, i1)->id,
                                             xt_union_labels_member (&uctx->l1, i1), i1, NULL, 0, xt_nonassign_label (value));
    }
  }
  bool have_witness;
  int64_t witness;
  if (uctx->t1_def_m && !xt_union_writer_labels_cover_common_values (uctx, &have_witness, &witness))
    return xt_non_assignable_union_member (context, DDSI_NONASSIGN_WIDENING, uctx->t1, uctx->t2, uctx->t1_def_m->id, uctx->t1_def_m, uctx->l1.def,
                                           NULL, 0, have_witness ? xt_nonassign_label (witness) : xt_nonassign_no_label ());
  return true;
}

ddsrt_nonnull_all
static bool xt_is_assignable_from_union_cases (struct ddsi_domaingv *gv, struct xt_assignability_context *context, const struct xt_union_assignability_ctx *uctx, const dds_type_consistency_enforcement_qospolicy_t *tce)
{
  const struct xt_type *t1 = uctx->t1, *t2 = uctx->t2;
  const bool final = xt_get_extensibility (t1) == DDS_XTypes_IS_FINAL;

  /* Rule: If T1 (and therefore T2) extensibility is final then the set of labels is identical. The default
     label counts as a label, explicit labels of the default member do not: such a label selects the same member
     with or without it. prevent_type_widening is checked per discriminator value instead, see
     xt_union_no_widening. */
  if (final)
  {
    int64_t value;
    if ((uctx->t1_def_m == NULL) != (uctx->t2_def_m == NULL))
      return xt_non_assignable_union_member (context, DDSI_NONASSIGN_MISSING_CASE, t1, t2, uctx->t1_def_m ? uctx->t1_def_m->id : uctx->t2_def_m->id,
                                             uctx->t1_def_m, uctx->l1.def, uctx->t2_def_m, uctx->l2.def, xt_nonassign_no_label ());
    if (!xt_union_labels_same_set (&uctx->l1, &uctx->l2, &value))
    {
      const struct xt_union_member *m1 = xt_union_labels_explicit (&uctx->l1, value), *m2 = xt_union_labels_explicit (&uctx->l2, value);
      return xt_non_assignable_union_member (context, DDSI_NONASSIGN_MISSING_CASE, t1, t2, m1 ? m1->id : m2->id,
                                             m1, m1 ? xt_union_labels_member_index (&uctx->l1, m1) : 0,
                                             m2, m2 ? xt_union_labels_member_index (&uctx->l2, m2) : 0, xt_nonassign_label (value));
    }
  }

  /* Which members correspond: rules on their names, ids and the labels that select them. Union members are
     ordered by their member index (the order of declaration in IDL), not by their member ID. */
  if (!xt_union_members_correspond (gv, context, uctx, tce))
    return false;

  /* Rule: If T1 and T2 both have default labels, the type associated with T1 default member is assignable from
     the type associated with T2 default member. */
  if (uctx->t1_def_m && uctx->t2_def_m &&
      !xt_union_member_pair_assignable (gv, context, uctx, uctx->t1_def_m, uctx->t2_def_m, xt_nonassign_no_label (), tce))
    return false;

  /* Rule: If any non-default labels in T1 that select the default member in T2, the type of the member in T1 is
     assignable from the type of the T2 default member. This holds per label: another label of the same T1
     member may select an explicit T2 member. */
  if (uctx->t2_def_m)
  {
    for (uint32_t k = 0; k < uctx->l1.n; k++)
    {
      const int64_t value = uctx->l1.v[k].value;
      if ((uctx->t1_disc == uctx->t2_disc || xt_union_disc_value_valid (uctx->t2_disc, value)) &&
          !xt_union_labels_explicit (&uctx->l2, value) &&
          !xt_union_member_pair_assignable (gv, context, uctx, xt_union_labels_member (&uctx->l1, uctx->l1.v[k].member), uctx->t2_def_m, xt_nonassign_label (value), tce))
        return false;
    }
  }

  /* Rule: For all non-default labels in T2 that select some member in T1 (including selecting the member in T1’s
    default label), the type of the selected member in T1 is assignable from the type of the T2 member.  When
    a T2 discriminator value is invalid in T1 and the T1 discriminator has @try_construct(DEFAULT), the selected
    T1 member is the one selected by T1's discriminator default value. With @try_construct(DISCARD), the reader
    drops samples with that value, so it selects no member and there is nothing to check. The labels of the
    default member of T2 are non-default labels, too: the reader rule above does not see them. */
  for (uint32_t k = 0; k < uctx->l2.n; k++)
  {
    const int64_t value = uctx->l2.v[k].value;
    const uint32_t i2 = uctx->l2.v[k].member;
    const struct xt_union_member *m2 = xt_union_labels_member (&uctx->l2, i2);
    const struct xt_union_member *m1 = xt_union_selected_reader_member (uctx, value);
    if (m1 && !xt_union_member_pair_assignable (gv, context, uctx, m1, m2, xt_nonassign_label (value), tce))
      return false;
  }

  /* Discriminator values that are valid in T2 but invalid in T1 may have no explicit writer case labels.  They
    need a separate check when the reader discriminator defaults, because the reader may then expect a selected
    member payload that the writer did not serialize. */
  if (uctx->t1_disc_tc == XT_TC_USE_DEFAULT && !xt_union_writer_unlabeled_invalid_disc_values_assignable (gv, context, uctx, tce))
    return false;

  /* Rule: [extensibility is final], otherwise, they have at least one common label other than the default label.
     Final unions have the same labels. A label of a default member does not count, as above: in either union
     the value selects the same member with or without it. */
  if (!final && !xt_union_labels_common (&uctx->l1, &uctx->l2))
    return xt_non_assignable (context, DDSI_NONASSIGN_NO_OVERLAP, t1, t2, 0);

  /* prevent_type_widening comes last, so that it only ever turns a pair that matches without it into one that
     does not, and a rejection for type widening means that the pair would match without the option. */
  if (tce->prevent_type_widening && !xt_union_no_widening (context, uctx))
    return false;
  return true;
}

ddsrt_nonnull_all
static bool xt_is_assignable_from_union (struct ddsi_domaingv *gv, struct xt_assignability_context *context, const struct xt_type *t1, const struct xt_type *t2, const dds_type_consistency_enforcement_qospolicy_t *tce)
{
  /* Note: T1 is the reader type, T2 is the writer type. These impractical names
     are used because they follow the definition of assignability in the specification. */
  assert (t1->_d == DDS_XTypes_TK_UNION);
  assert (t2->_d == DDS_XTypes_TK_UNION);
  if (xt_get_extensibility (t1) != xt_get_extensibility (t2))
    return xt_non_assignable (context, DDSI_NONASSIGN_DIFFERENT_EXTENSIBILITY, t1, t2, 0);
  const struct xt_type *t1_disc = ddsi_xt_unalias (&t1->_u.union_type.disc_type->xt);
  const struct xt_type *t2_disc = ddsi_xt_unalias (&t2->_u.union_type.disc_type->xt);
  struct xt_nonassign_path disc_path;
  xt_nonassign_path_push (context, &disc_path, XT_NONASSIGN_PATH_UNION_DISCRIMINATOR, xt_nonassign_no_member (), xt_nonassign_no_member (), xt_nonassign_no_label ());
  const bool disc_assignable = xt_is_strongly_assignable_from (gv, context, t1_disc, t2_disc, tce);
  xt_nonassign_path_pop (context, &disc_path);
  if (!disc_assignable)
    return false;

  /* Not applied here: "Either the discriminators of both T1 and T2 are keys
     or neither are keys." A key discriminator identifies instances only in
     the topic key, where the key path (xt_key_faithful_union) checks it. */

  struct xt_union_assignability_ctx uctx = {
    .t1 = t1,
    .t2 = t2,
    .t1_disc = t1_disc,
    .t2_disc = t2_disc,
    .t1_disc_def_v = xt_union_disc_default_value (t1_disc),
    .t1_disc_tc = xt_member_try_construct (t1->_u.union_type.disc_flags)
  };
  xt_union_labels_init (&uctx.l1, t1);
  xt_union_labels_init (&uctx.l2, t2);
  uctx.t1_def_m = xt_union_labels_default (&uctx.l1);
  uctx.t2_def_m = xt_union_labels_default (&uctx.l2);
  uctx.t1_disc_def_m = xt_union_labels_select (&uctx.l1, uctx.t1_disc_def_v);
  const bool result = xt_is_assignable_from_union_cases (gv, context, &uctx, tce);
  xt_union_labels_fini (&uctx.l1);
  xt_union_labels_fini (&uctx.l2);
  return result;
}

ddsrt_nonnull ((1, 2, 3, 4, 6, 8))
static bool xt_union_key_arm_assignable (struct ddsi_domaingv *gv, struct xt_assignability_context *context, const struct xt_union_labels *l1, const struct xt_union_labels *l2, const struct xt_union_member *m1, const struct xt_union_member *m2, struct xt_nonassign_label label, const dds_type_consistency_enforcement_qospolicy_t *tce)
{
  const struct xt_type *t1 = l1->u, *t2 = l2->u;
  const uint32_t i2 = xt_union_labels_member_index (l2, m2);
  if (!m1)
    return xt_non_assignable_union_member (context, DDSI_NONASSIGN_MISSING_CASE, t1, t2, m2->id, NULL, 0, m2, i2, label);
  const uint32_t i1 = xt_union_labels_member_index (l1, m1);
  const struct xt_type *m1t = ddsi_xt_unalias (&m1->type->xt), *m2t = ddsi_xt_unalias (&m2->type->xt);
  struct xt_nonassign_path path;
  xt_nonassign_path_push (context, &path, XT_NONASSIGN_PATH_UNION_MEMBER,
                          xt_nonassign_member_ref (&m1->detail, m1->id, i1),
                          xt_nonassign_member_ref (&m2->detail, m2->id, i2), label);
  /* The key path checks only the key, so the ordinary rules apply to the
     arm pair as well: the ordinary union rules do not check every pair a
     discriminator value can select. */
  const bool result = xt_is_assignable_check_has_definition (context, m1t, t1, m1->id) &&
                      xt_is_assignable_check_has_definition (context, m2t, t2, m2->id) &&
                      xt_is_assignable_from_view (gv, context, m1t, m2t, tce, XT_ASSIGN_ORDINARY) &&
                      xt_is_assignable_from_view (gv, context, m1t, m2t, tce, XT_ASSIGN_KEY);
  xt_nonassign_path_pop (context, &path);
  return result;
}

ddsrt_nonnull_all
static bool xt_union_key_arms_assignable_labels (struct ddsi_domaingv *gv, struct xt_assignability_context *context, const struct xt_union_labels *l1, const struct xt_union_labels *l2, const dds_type_consistency_enforcement_qospolicy_t *tce)
{
  const struct xt_type *d1 = l1->disc, *d2 = l2->disc;
  const struct xt_union_member *def1 = xt_union_labels_default (l1), *def2 = xt_union_labels_default (l2);
  size_t nlabels = l2->n;
  for (uint32_t k = 0; k < l2->n; k++)
  {
    const int64_t value = l2->v[k].value;
    const bool valid = d1 == d2 || xt_union_disc_value_valid (d1, value);
    const struct xt_union_member *m1 = valid ? xt_union_labels_select (l1, value) : NULL;
    if (!xt_union_key_arm_assignable (gv, context, l1, l2, m1, xt_union_labels_member (l2, l2->v[k].member), xt_nonassign_label (value), tce))
      return false;
  }
  if (!def2)
    return true;

  /* A writer default selects a member for every remaining writer value,
     including those explicitly labelled only at the reader. Substituting a
     reader default discriminator would change the key. */
  if (xt_writer_invalid_value_count (d1, d2) != 0)
    return xt_union_key_arm_assignable (gv, context, l1, l2, NULL, def2, xt_nonassign_no_label (), tce);
  for (uint32_t k = 0; k < l1->n; k++)
  {
    const int64_t value = l1->v[k].value;
    if ((d1 == d2 || xt_union_disc_value_valid (d2, value)) && !xt_union_labels_explicit (l2, value))
    {
      nlabels++;
      if (!xt_union_key_arm_assignable (gv, context, l1, l2, xt_union_labels_member (l1, l1->v[k].member), def2, xt_nonassign_label (value), tce))
        return false;
    }
  }

  /* Only values not accounted for by either set of explicit labels reach both
     defaults. A finite writer domain may already be exhausted. */
  struct xt_union_label_range range;
  if (xt_union_label_range (d2, &range) != DDS_RETCODE_OK)
    return xt_non_assignable (context, DDSI_NONASSIGN_INCOMPATIBLE_TYPE, d1, d2, 0);
  return (nlabels > 0 && xt_union_labels_cover_domain (d2, &range, nlabels)) ||
         xt_union_key_arm_assignable (gv, context, l1, l2, def1, def2, xt_nonassign_no_label (), tce);
}

/* XTypes 1.3 Table 19: for a union-valued structure key, every discriminator
   value selecting a writer member must select a reader member whose KeyHolder
   is assignable from the writer member's KeyHolder. Only the topic key
   identifies instances, and there the key path takes the place of KeyHolder
   assignability. It calls this only for a union whose discriminator is not
   a key, after checking that every writer discriminator value is valid at
   the reader, so the reader keeps the writer's value and several writer
   members can share the reader's default member, each checked by itself. */
ddsrt_nonnull_all
static bool xt_union_key_arms_assignable (struct ddsi_domaingv *gv, struct xt_assignability_context *context, const struct xt_type *t1, const struct xt_type *t2, const dds_type_consistency_enforcement_qospolicy_t *tce)
{
  const struct xt_type *d1 = ddsi_xt_unalias (&t1->_u.union_type.disc_type->xt);
  const struct xt_type *d2 = ddsi_xt_unalias (&t2->_u.union_type.disc_type->xt);
  if (!xt_is_assignable_check_has_definition (context, d1, t1, 0) || !xt_is_assignable_check_has_definition (context, d2, t2, 0))
    return false;
  struct xt_union_labels l1, l2;
  xt_union_labels_init (&l1, t1);
  xt_union_labels_init (&l2, t2);
  const bool result = xt_union_key_arms_assignable_labels (gv, context, &l1, &l2, tce);
  xt_union_labels_fini (&l1);
  xt_union_labels_fini (&l2);
  return result;
}

/* Key path (XT_ASSIGN_KEY): each writer key value must construct a reader
   key value without @try_construct substitution or truncation, and distinct
   writer keys must give distinct reader keys. This follows the purpose of
   the key rules in XTypes 1.3 Table 19 (a faithful key mapping without
   aliasing or loss of information) at every depth of the key, including
   union cases, discriminators and collection elements, where the letter of
   the specification stops. Data compatibility is checked separately, through
   the ordinary rules. */

ddsrt_nonnull ((1))
static const struct xt_struct_member *xt_struct_member_by_id (const struct xt_type *t, uint32_t id, uint32_t *index)
{
  for (uint32_t i = 0; i < t->_u.structure.members.length; i++)
  {
    if (t->_u.structure.members.seq[i].id == id)
    {
      if (index)
        *index = i;
      return &t->_u.structure.members.seq[i];
    }
  }
  return NULL;
}

/* With explicit key members (anywhere in the base type chain), only those
   are part of the key; otherwise every member is. */
static bool xt_struct_member_in_key (const struct xt_struct_member *m, bool has_key)
{
  return m != NULL && (!has_key || (m->flags & DDS_XTypes_IS_KEY));
}

ddsrt_nonnull_all
static bool xt_key_faithful_struct (struct ddsi_domaingv *gv, struct xt_assignability_context *context, const struct xt_type *t1, const struct xt_type *t2, const dds_type_consistency_enforcement_qospolicy_t *tce)
{
  bool result = false;
  struct xt_type *te1 = NULL, *te2 = NULL;
  if ((te1 = xt_expand_basetype (gv, context, t1)) == NULL || (te2 = xt_expand_basetype (gv, context, t2)) == NULL)
    goto done;
  const bool k1 = xt_struct_has_key (te1), k2 = xt_struct_has_key (te2);
  /* Key members appear on both sides, as in Table 19. A reader-only key
     member would only take its default, but XTypes rejects it. */
  for (uint32_t i1 = 0; i1 < te1->_u.structure.members.length; i1++)
  {
    const struct xt_struct_member *m1 = &te1->_u.structure.members.seq[i1];
    if (xt_struct_member_in_key (m1, k1) && !xt_struct_member_in_key (xt_struct_member_by_id (te2, m1->id, NULL), k2))
    {
      xt_non_assignable_struct_member (context, DDSI_NONASSIGN_KEY_DIFFERS, t1, t2, m1->id, m1, i1, NULL, 0);
      goto done;
    }
  }
  for (uint32_t i2 = 0; i2 < te2->_u.structure.members.length; i2++)
  {
    const struct xt_struct_member *m2 = &te2->_u.structure.members.seq[i2];
    if (!xt_struct_member_in_key (m2, k2))
      continue;
    uint32_t i1 = 0;
    const struct xt_struct_member *m1 = xt_struct_member_by_id (te1, m2->id, &i1);
    if (!xt_struct_member_in_key (m1, k1))
    {
      xt_non_assignable_struct_member (context, DDSI_NONASSIGN_KEY_DIFFERS, t1, t2, m2->id, NULL, 0, m2, i2);
      goto done;
    }
    const struct xt_type *m1t = ddsi_xt_unalias (&m1->type->xt), *m2t = ddsi_xt_unalias (&m2->type->xt);
    struct xt_nonassign_path path;
    xt_nonassign_path_push (context, &path, XT_NONASSIGN_PATH_STRUCT_MEMBER,
                            xt_nonassign_member_ref (&m1->detail, m1->id, i1),
                            xt_nonassign_member_ref (&m2->detail, m2->id, i2), xt_nonassign_no_label ());
    const bool member_faithful = xt_is_assignable_check_has_definition (context, m1t, t1, m1->id) &&
                                 xt_is_assignable_check_has_definition (context, m2t, t2, m2->id) &&
                                 xt_is_assignable_from_view (gv, context, m1t, m2t, tce, XT_ASSIGN_KEY);
    xt_nonassign_path_pop (context, &path);
    if (!member_faithful)
      goto done;
  }
  result = true;
done:
  if (te1)
  {
    ddsi_xt_type_fini (gv, te1, true);
    ddsrt_free (te1);
  }
  if (te2)
  {
    ddsi_xt_type_fini (gv, te2, true);
    ddsrt_free (te2);
  }
  return result;
}

ddsrt_nonnull_all
static bool xt_key_faithful_union (struct ddsi_domaingv *gv, struct xt_assignability_context *context, const struct xt_type *t1, const struct xt_type *t2, const dds_type_consistency_enforcement_qospolicy_t *tce)
{
  const bool disc_key = (t1->_u.union_type.disc_flags & DDS_XTypes_IS_KEY) != 0;
  struct xt_nonassign_path disc_path;
  xt_nonassign_path_push (context, &disc_path, XT_NONASSIGN_PATH_UNION_DISCRIMINATOR, xt_nonassign_no_member (), xt_nonassign_no_member (), xt_nonassign_no_label ());
  bool result;
  if (disc_key != ((t2->_u.union_type.disc_flags & DDS_XTypes_IS_KEY) != 0))
    result = xt_non_assignable (context, DDSI_NONASSIGN_KEY_DIFFERS, t1, t2, 0);
  else
  {
    /* The discriminator is part of the key either way, so no writer value
       may be replaced by the reader's default discriminator value. */
    const struct xt_type *d1 = ddsi_xt_unalias (&t1->_u.union_type.disc_type->xt);
    const struct xt_type *d2 = ddsi_xt_unalias (&t2->_u.union_type.disc_type->xt);
    result = xt_is_assignable_check_has_definition (context, d1, t1, 0) &&
             xt_is_assignable_check_has_definition (context, d2, t2, 0) &&
             xt_is_assignable_from_view (gv, context, d1, d2, tce, XT_ASSIGN_KEY);
  }
  xt_nonassign_path_pop (context, &disc_path);
  if (!result || disc_key)
    return result;
  /* With a non-key discriminator, the selected case is part of the key. */
  return xt_union_key_arms_assignable (gv, context, t1, t2, tce);
}

ddsrt_nonnull_all
static bool xt_key_faithful_body (struct ddsi_domaingv *gv, struct xt_assignability_context *context, const struct xt_type *t1, const struct xt_type *t2, const dds_type_consistency_enforcement_qospolicy_t *tce)
{
  if (t1->_d == DDS_XTypes_TK_STRUCTURE && t2->_d == DDS_XTypes_TK_STRUCTURE)
    return xt_key_faithful_struct (gv, context, t1, t2, tce);
  if (t1->_d == DDS_XTypes_TK_UNION && t2->_d == DDS_XTypes_TK_UNION)
    return xt_key_faithful_union (gv, context, t1, t2, tce);

  /* Non-aggregated types: the ordinary rules establish compatible kinds,
     enum literal names and widths. What remains is the value domain. */
  if (!xt_is_assignable_from_impl_body (gv, context, t1, t2, tce))
    return false;
  if (xt_is_enumerated (t1) || xt_is_enumerated (t2))
  {
    if (xt_writer_invalid_value_count (t1, t2) != 0)
      return xt_non_assignable (context, DDSI_NONASSIGN_KEY_INCOMPATIBLE, t1, t2, 0);
    return true;
  }
  if (xt_is_string (t1))
  {
    if (!xt_check_bound (xt_string_bound (t1), xt_string_bound (t2)))
      return xt_non_assignable (context, DDSI_NONASSIGN_KEY_INCOMPATIBLE, t1, t2, 0);
    return true;
  }
  enum xt_nonassign_path_kind elem_kind;
  const struct xt_type *e1, *e2;
  switch (t1->_d)
  {
    case DDS_XTypes_TK_SEQUENCE:
      if (!xt_check_bound (t1->_u.seq.bound, t2->_u.seq.bound))
        return xt_non_assignable (context, DDSI_NONASSIGN_KEY_INCOMPATIBLE, t1, t2, 0);
      elem_kind = XT_NONASSIGN_PATH_SEQUENCE_ELEMENT;
      e1 = &t1->_u.seq.c.element_type->xt;
      e2 = &t2->_u.seq.c.element_type->xt;
      break;
    case DDS_XTypes_TK_ARRAY:
      elem_kind = XT_NONASSIGN_PATH_ARRAY_ELEMENT;
      e1 = &t1->_u.array.c.element_type->xt;
      e2 = &t2->_u.array.c.element_type->xt;
      break;
    case DDS_XTypes_TK_MAP:
      /* Maps are not valid key types. */
      return xt_non_assignable (context, DDSI_NONASSIGN_KEY_INCOMPATIBLE, t1, t2, 0);
    default:
      return true;
  }
  struct xt_nonassign_path path;
  xt_nonassign_path_push (context, &path, elem_kind, xt_nonassign_no_member (), xt_nonassign_no_member (), xt_nonassign_no_label ());
  const bool result = xt_is_assignable_from_view (gv, context, e1, e2, tce, XT_ASSIGN_KEY);
  xt_nonassign_path_pop (context, &path);
  return result;
}

ddsrt_nonnull_all
static bool xt_is_assignable_from_struct (struct ddsi_domaingv *gv, struct xt_assignability_context *context, const struct xt_type *t1, const struct xt_type *t2, const dds_type_consistency_enforcement_qospolicy_t *tce)
{
  assert (t1->_d == DDS_XTypes_TK_STRUCTURE);
  assert (t2->_d == DDS_XTypes_TK_STRUCTURE);
  bool result = false;
  struct xt_type *te1 = (struct xt_type *) t1, *te2 = (struct xt_type *) t2;
  if (xt_get_extensibility (t1) != xt_get_extensibility (t2)) {
    xt_non_assignable (context, DDSI_NONASSIGN_DIFFERENT_EXTENSIBILITY, t1, t2, 0);
    goto struct_failed;
  }
  if (xt_has_basetype (t1))
    if ((te1 = xt_expand_basetype (gv, context, t1)) == NULL)
      goto struct_failed;
  if (xt_has_basetype (t2))
    if ((te2 = xt_expand_basetype (gv, context, t2)) == NULL)
      goto struct_failed;
  /* Note that struct members are ordered by their member index (=ordering in idl) and not by their member ID (although the
      TypeObject idl states that its ordered by member_id...) */
  uint32_t i1_max = te1->_u.structure.members.length, i2_max = te2->_u.structure.members.length;
  bool any_member_match = false;
  /* The topic type's key members (including those of its bases) form the
     instance key. The key members of any other struct identify nothing: it
     is compared as if key-erased (XTypes 1.3 7.2.2.4.6), wherever it occurs.
     The key path checks the structs in the topic key separately. */
  const bool topic_key = (t1 == context->rd_topic && t2 == context->wr_topic);

  /* Pre-processing: check member type definitions. The rule that key members
     appear on both sides is checked per member, in the T1 and T2 loops below:
     equal numbers of keys say nothing about which members they are, and
     different numbers can be fine where a member appears on both sides. */
  for (uint32_t i1 = 0; i1 < i1_max; i1++)
  {
    const struct xt_struct_member *m1 = &te1->_u.structure.members.seq[i1];
    const struct xt_type *m1t = ddsi_xt_unalias (&m1->type->xt);
    if (!xt_is_assignable_check_has_definition (context, m1t, t1, m1->id))
      goto struct_failed;
  }
  for (uint32_t i2 = 0; i2 < i2_max; i2++)
  {
    const struct xt_struct_member *m2 = &te2->_u.structure.members.seq[i2];
    const struct xt_type *m2t = ddsi_xt_unalias (&m2->type->xt);
    if (!xt_is_assignable_check_has_definition (context, m2t, t2, m2->id))
      goto struct_failed;
  }
  /* Implement assignability rules */
  for (uint32_t i1 = 0; i1 < i1_max; i1++)
  {
    const struct xt_struct_member *m1 = &te1->_u.structure.members.seq[i1];
    const struct xt_type *m1t = ddsi_xt_unalias (&m1->type->xt);

    const struct xt_struct_member *m2_match = NULL;
    uint32_t i2_match = 0;
    bool match = false, m2_opt = false,
      m1_opt = (m1->flags & DDS_XTypes_IS_OPTIONAL),
      m1_k = topic_key && (m1->flags & DDS_XTypes_IS_KEY);

    /* Rule: Any members in T1 and T2 that have the same name also have the same ID and any members
       with the same ID also have the same name. */
    if (!tce->ignore_member_names)
    {
      for (uint32_t i2 = i1; i2 < i2_max + i1; i2++)
      {
        struct xt_struct_member *m2 = &te2->_u.structure.members.seq[i2 % i2_max];
        if ((m1->id == m2->id) != xt_namehash_eq (&m1->detail.name_hash, &m2->detail.name_hash))
        {
          enum ddsi_non_assignability_code code;
          code = (m1->id == m2->id) ? DDSI_NONASSIGN_NAME_HASH_DIFFERS : DDSI_NONASSIGN_MEMBER_ID_DIFFERS;
          xt_non_assignable_struct_member (context, code, t1, t2, m1->id, m1, i1, m2, i2 % i2_max);
          goto struct_failed;
        }
      }
    }
    for (uint32_t i2 = i1; i2 < i2_max + i1; i2++)
    {
      struct xt_struct_member *m2 = &te2->_u.structure.members.seq[i2 % i2_max];
      if (m1->id == m2->id)
      {
        const bool m2_k = topic_key && (m2->flags & DDS_XTypes_IS_KEY);
        any_member_match = true;
        match = true;
        m2_opt = (m2->flags & DDS_XTypes_IS_OPTIONAL);
        m2_match = m2;
        i2_match = i2 % i2_max;
        const struct xt_type *m2t = ddsi_xt_unalias (&m2->type->xt);

        /* Rule: "For any member m2 in T2, if there is a member m1 in T1 with the same member ID, then the type
            KeyErased(m1.type) is-assignable from the type KeyErased(m2.type). The ordinary rules ignore key
            designations outside the topic pair, inherited ones included, so they give that result. */
        struct xt_nonassign_path member_path;
        xt_nonassign_path_push (context, &member_path, XT_NONASSIGN_PATH_STRUCT_MEMBER,
                                xt_nonassign_member_ref (&m1->detail, m1->id, i1),
                                xt_nonassign_member_ref (&m2->detail, m2->id, i2 % i2_max), xt_nonassign_no_label ());
        const bool member_assignable = xt_is_assignable_from_impl (gv, context, m1t, m2t, tce);
        xt_nonassign_path_pop (context, &member_path);
        if (!member_assignable)
          goto struct_failed;

        if (topic_key)
        {
          /* A member of the topic key is a key on both sides or on neither.
             XTypes only requires both sides to have it, but a member that is
             a key only at the reader would split or merge writer instances. */
          if (m1_k != m2_k)
          {
            xt_non_assignable_struct_member (context, DDSI_NONASSIGN_KEY_DIFFERS, t1, t2, m1->id, m1, i1, m2, i2 % i2_max);
            goto struct_failed;
          }
          /* Rules: the string, enumerated, sequence/map and structure/union
             key member rules of Table 19. The key path covers them all, and
             also applies them inside union cases, discriminators, nested
             structs and collection elements. */
          if (m2_k)
          {
            struct xt_nonassign_path key_member_path;
            xt_nonassign_path_push (context, &key_member_path, XT_NONASSIGN_PATH_STRUCT_MEMBER,
                                    xt_nonassign_member_ref (&m1->detail, m1->id, i1),
                                    xt_nonassign_member_ref (&m2->detail, m2->id, i2 % i2_max), xt_nonassign_no_label ());
            const bool key_faithful = xt_is_assignable_from_view (gv, context, m1t, m2t, tce, XT_ASSIGN_KEY);
            xt_nonassign_path_pop (context, &key_member_path);
            if (!key_faithful)
              goto struct_failed;
          }
        }
        break;
      }
    } /* for members in T2 */

    /* Rule (for T1 members): "Members marked as key in either T1 or T2 appear (i.e., have a corresponding member of the same member ID)
        in both T1 and T2." A missing key member is reported as such, also if it is a must-understand member. */
    if (m1_k && !match)
    {
      xt_non_assignable_struct_member (context, DDSI_NONASSIGN_KEY_DIFFERS, t1, t2, m1->id, m1, i1, NULL, 0);
      goto struct_failed;
    }
    /* Rule (for T1 members), XTypes 1.3 only: a member of T1 that is not optional and for which must_understand is true
       appears (i.e., has a corresponding member of the same member ID) in T2. XTypes 1.4 Beta 1 only requires the
       must_understand members of T2: a must-understand member concerns a reader that receives a member it does not
       know, which a member of T1 cannot be, as the writer does not send it and the reader gives it its default value.
       Compatibility/AssignabilityRules selects which applies, 1.3 by default. */
    if (gv->config.assignability_rules == DDSI_ASSIGNABILITY_RULES_XTYPES_1_3 &&
        (m1->flags & DDS_XTypes_IS_MUST_UNDERSTAND) && !m1_opt && !match)
    {
      xt_non_assignable_struct_member (context, DDSI_NONASSIGN_STRUCT_MUST_UNDERSTAND, t1, t2, m1->id, m1, i1, NULL, 0);
      goto struct_failed;
    }
    /* Rules:
        - if T1 is appendable, then members with the same member_index have the same member ID, the same setting for the
          optional attribute and the T1 member type is strongly assignable from the T2 member type
        - if T1 is final, then they meet the same condition as for T1 being appendable and ... (see below) */
    struct xt_struct_member *m2 = (i1 < i2_max) ? &te2->_u.structure.members.seq[i1] : NULL;
    if ((xt_get_extensibility (te1) == DDS_XTypes_IS_APPENDABLE && i1 < i2_max) || xt_get_extensibility (te1) == DDS_XTypes_IS_FINAL)
    {
      if (m2 == NULL) {
        xt_non_assignable_struct_member (context, DDSI_NONASSIGN_NUMBER_OF_MEMBERS, t1, t2, m1->id, m1, i1, NULL, 0);
        goto struct_failed;
      } else if (m1->id != m2->id) {
        xt_non_assignable_struct_member (context, DDSI_NONASSIGN_STRUCT_MEMBER_MISMATCH, t1, t2, m1->id, m1, i1, m2, i1);
        goto struct_failed;
      } else if ((m1->flags & DDS_XTypes_IS_OPTIONAL) != (m2->flags & DDS_XTypes_IS_OPTIONAL)) {
        xt_non_assignable_struct_member (context, DDSI_NONASSIGN_STRUCT_OPTIONAL, t1, t2, m1->id, m1, i1, m2, i1);
        goto struct_failed;
      } else {
        struct xt_nonassign_path member_path;
        xt_nonassign_path_push (context, &member_path, XT_NONASSIGN_PATH_STRUCT_MEMBER,
                                xt_nonassign_member_ref (&m1->detail, m1->id, i1),
                                xt_nonassign_member_ref (&m2->detail, m2->id, i1), xt_nonassign_no_label ());
        const bool member_assignable = xt_is_strongly_assignable_from (gv, context, m1t, ddsi_xt_unalias (&m2->type->xt), tce);
        xt_nonassign_path_pop (context, &member_path);
        if (!member_assignable)
          goto struct_failed;
      }
    }
    /* if T1 is final: ... [continued] in addition T1 and T2 have the same set of member IDs */
    if (xt_get_extensibility (te1) == DDS_XTypes_IS_FINAL && !match)
    {
      xt_non_assignable_struct_member (context, DDSI_NONASSIGN_NUMBER_OF_MEMBERS, t1, t2, m1->id, m1, i1, NULL, 0);
      goto struct_failed;
    }
    /* prevent_type_widening: the reader is the wider type, and the writer may
       not leave out a value that the reader would then give its default. So
       no non-optional member of T1 may be missing from T2 or optional in T2.
       An optional member of T1 is absent if the writer does not send it.
       Optional flags of matching members can only differ in mutable types:
       the rule for appendable and final types above rejects that. */
    if (tce->prevent_type_widening && !m1_opt && (!match || m2_opt))
    {
      xt_non_assignable_struct_member (context, DDSI_NONASSIGN_WIDENING, t1, t2, m1->id, m1, i1, m2_match, i2_match);
      goto struct_failed;
    }
  } /* for members in T1 */

  /* Rules (for T2 members):
      - Members for which must_understand is true in T2 appear (i.e., have a corresponding member of the same member ID) in
        T1, also if they are optional, unless the types are mutable (XTypes 1.4 Beta 1), whichever rules are selected.
        XTypes 1.3 exempts all optional members, but in an appendable or final type the reader cannot tell that the writer
        sent such a member, and it would be lost silently. In a mutable type, the must-understand flag in the data lets the
        reader drop exactly the samples that contain it.
      - Members marked as key in either T1 or T2 appear (i.e., have a corresponding member of the same member ID) in both T1 and T2.
      - If T1 is final: ... [continued] in addition T1 and T2 have the same set of member IDs
    [Note that the key rule is checked here for T2 members only, in the loop above this was checked for T1 members]
    prevent_type_widening does not apply to T2 members: XTypes 1.3 7.6.3.4.1 describes the reader as the wider type,
    so a writer member that the reader lacks is not widening. */
  for (uint32_t i2 = 0; i2 < i2_max; i2++)
  {
    struct xt_struct_member *m2 = &te2->_u.structure.members.seq[i2 % i2_max];
    bool match = false;
    const bool m2_k = topic_key && (m2->flags & DDS_XTypes_IS_KEY);
    const bool m2_mu = (m2->flags & DDS_XTypes_IS_MUST_UNDERSTAND) &&
      (!(m2->flags & DDS_XTypes_IS_OPTIONAL) || xt_get_extensibility (te1) != DDS_XTypes_IS_MUTABLE);
    if (m2_mu || m2_k || xt_get_extensibility (te1) == DDS_XTypes_IS_FINAL)
    {
      for (uint32_t i1 = i2; !match && i1 < i1_max + i2; i1++)
        match = (te1->_u.structure.members.seq[i1 % i1_max].id == m2->id);
      if (!match)
      {
        const enum ddsi_non_assignability_code code =
          m2_k ? DDSI_NONASSIGN_KEY_DIFFERS : m2_mu ? DDSI_NONASSIGN_STRUCT_MUST_UNDERSTAND : DDSI_NONASSIGN_STRUCT_MEMBER_MISMATCH;
        xt_non_assignable_struct_member (context, code, t1, t2, m2->id, NULL, 0, m2, i2);
        goto struct_failed;
      }
    }
  }
  /* Rule: There is at least one member m1 of T1 and one corresponding member m2 of T2 such that m1.id == m2.id */
  if (!any_member_match)
  {
    xt_non_assignable (context, DDSI_NONASSIGN_NO_OVERLAP, t1, t2, 0);
    goto struct_failed;
  }
  result = true;

struct_failed:
  if (te1 && te1 != t1)
  {
    ddsi_xt_type_fini (gv, te1, true);
    ddsrt_free (te1);
  }
  if (te2 && te2 != t2)
  {
    ddsi_xt_type_fini (gv, te2, true);
    ddsrt_free (te2);
  }
  return result;
}

ddsrt_nonnull_all
static bool xt_is_assignable_from_bitmask (struct xt_assignability_context *context, const struct xt_type *t1, const struct xt_type *t2)
{
  const struct xt_type *t_bm = t1->_d == DDS_XTypes_TK_BITMASK ? t1 : t2;
  const struct xt_type *t_other = t1->_d == DDS_XTypes_TK_BITMASK ? t2 : t1;
  DDS_XTypes_BitBound bb = t_bm->_u.bitmask.bit_bound;
  enum ddsi_non_assignability_code code = DDSI_NONASSIGN_BOUND;
  switch (t_other->_d)
  {
    case DDS_XTypes_TK_BITMASK:
      if (bb == t_other->_u.bitmask.bit_bound)
        return true;
      break;
    case DDS_XTypes_TK_UINT8:
      if (bb >= 1 && bb <= 8)
        return true;
      break;
    case DDS_XTypes_TK_UINT16:
      if (bb >= 9 && bb <= 16)
        return true;
      break;
    case DDS_XTypes_TK_UINT32:
      if (bb >= 17 && bb <= 32)
        return true;
      break;
    case DDS_XTypes_TK_UINT64:
      if (bb >= 33 && bb <= 64)
        return true;
      break;
    default:
      code = DDSI_NONASSIGN_INCOMPATIBLE_TYPE;
      break;
  }
  return xt_non_assignable (context, code, t1, t2, 0);
}

/* XTypes makes a bitmask and the unsigned integer type of its size
   assignable both ways (1.3 Tables 15 and 18), but in XCDR2 a sequence or
   an array has a DHEADER only if its element type is not primitive, and a
   map only if its key or element type is not (7.4.3.5.3), while enums and
   bitmasks are not primitive (7.2.2.2, 7.2.2.4.1). A reader would take the
   length of a collection of integers for a DHEADER, or the DHEADER for the
   length, and drop the sample or misread it. So collections that differ in
   their framing because of a pair of a primitive and an enumerated type are
   refused, in contradiction with these tables, whatever the data
   representation: matching does not depend on it. Nested collections are
   covered by the recursion on the element types. */
static bool xt_is_primitive_enumerated_pair (const struct xt_type *a, const struct xt_type *b)
{
  return (xt_is_primitive (a) && xt_is_enumerated (b)) || (xt_is_enumerated (a) && xt_is_primitive (b));
}

ddsrt_nonnull_all
static bool xt_collection_elements_framed_alike (struct xt_assignability_context *context, const struct xt_type *e1a, const struct xt_type *e2a)
{
  const struct xt_type *e1 = ddsi_xt_unalias (e1a), *e2 = ddsi_xt_unalias (e2a);
  if (xt_is_primitive_enumerated_pair (e1, e2))
    return xt_non_assignable (context, DDSI_NONASSIGN_ELEMENT_FRAMING, e1, e2, 0);
  return true;
}

ddsrt_nonnull_all
static bool xt_maps_framed_alike (struct xt_assignability_context *context, const struct xt_type *t1, const struct xt_type *t2)
{
  const struct xt_type *k1 = ddsi_xt_unalias (&t1->_u.map.key_type->xt), *k2 = ddsi_xt_unalias (&t2->_u.map.key_type->xt);
  const struct xt_type *v1 = ddsi_xt_unalias (&t1->_u.map.c.element_type->xt), *v2 = ddsi_xt_unalias (&t2->_u.map.c.element_type->xt);
  const bool dheader1 = !(xt_is_primitive (k1) && xt_is_primitive (v1));
  const bool dheader2 = !(xt_is_primitive (k2) && xt_is_primitive (v2));
  if (dheader1 != dheader2 && (xt_is_primitive_enumerated_pair (k1, k2) || xt_is_primitive_enumerated_pair (v1, v2)))
    return xt_non_assignable (context, DDSI_NONASSIGN_ELEMENT_FRAMING, t1, t2, 0);
  return true;
}

static bool xt_is_assignable_from_impl_body (struct ddsi_domaingv *gv, struct xt_assignability_context *context, const struct xt_type *t1, const struct xt_type *t2, const dds_type_consistency_enforcement_qospolicy_t *tce)
{
  /* Bitmask type: must be equal, except bitmask can be assigned to uint types and vv */
  if (t1->_d == DDS_XTypes_TK_BITMASK || t2->_d == DDS_XTypes_TK_BITMASK)
    return xt_is_assignable_from_bitmask (context, t1, t2);

  /* Enum type */
  if (t1->_d == DDS_XTypes_TK_ENUM && t2->_d == DDS_XTypes_TK_ENUM)
    return xt_is_assignable_from_enum (context, t1, t2);

  /* String types: character type must be assignable, bound not checked for assignability, unless ignore_string_bounds is false */
  if ((t1->_d == DDS_XTypes_TK_STRING8 && t2->_d == DDS_XTypes_TK_STRING8)) {
    if (tce->ignore_string_bounds || xt_check_bound (t1->_u.str8.bound, t2->_u.str8.bound))
      return true;
    return xt_non_assignable (context, DDSI_NONASSIGN_BOUND, t1, t2, 0);
  }
  if ((t1->_d == DDS_XTypes_TK_STRING16 && t2->_d == DDS_XTypes_TK_STRING16)) {
    if (tce->ignore_string_bounds || xt_check_bound (t1->_u.str16.bound, t2->_u.str16.bound))
      return true;
    return xt_non_assignable (context, DDSI_NONASSIGN_BOUND, t1, t2, 0);
  }

  /* Collection types */
  if (t1->_d == DDS_XTypes_TK_ARRAY && t2->_d == DDS_XTypes_TK_ARRAY) {
    if (xt_bounds_eq (&t1->_u.array.bounds, &t2->_u.array.bounds))
    {
      struct xt_nonassign_path path;
      xt_nonassign_path_push (context, &path, XT_NONASSIGN_PATH_ARRAY_ELEMENT, xt_nonassign_no_member (), xt_nonassign_no_member (), xt_nonassign_no_label ());
      const bool result = xt_collection_elements_framed_alike (context, &t1->_u.array.c.element_type->xt, &t2->_u.array.c.element_type->xt) &&
                          xt_is_strongly_assignable_from (gv, context, &t1->_u.array.c.element_type->xt, &t2->_u.array.c.element_type->xt, tce);
      xt_nonassign_path_pop (context, &path);
      return result;
    }
    return xt_non_assignable (context, DDSI_NONASSIGN_BOUND, t1, t2, 0);
  }
  if (t1->_d == DDS_XTypes_TK_SEQUENCE && t2->_d == DDS_XTypes_TK_SEQUENCE) {
    if (tce->ignore_sequence_bounds || xt_check_bound (t1->_u.seq.bound, t2->_u.seq.bound))
    {
      struct xt_nonassign_path path;
      xt_nonassign_path_push (context, &path, XT_NONASSIGN_PATH_SEQUENCE_ELEMENT, xt_nonassign_no_member (), xt_nonassign_no_member (), xt_nonassign_no_label ());
      const bool result = xt_collection_elements_framed_alike (context, &t1->_u.seq.c.element_type->xt, &t2->_u.seq.c.element_type->xt) &&
                          xt_is_strongly_assignable_from (gv, context, &t1->_u.seq.c.element_type->xt, &t2->_u.seq.c.element_type->xt, tce);
      xt_nonassign_path_pop (context, &path);
      return result;
    }
    return xt_non_assignable (context, DDSI_NONASSIGN_BOUND, t1, t2, 0);
  }
  if (t1->_d == DDS_XTypes_TK_MAP && t2->_d == DDS_XTypes_TK_MAP) {
    if (!xt_maps_framed_alike (context, t1, t2))
      return false;
    struct xt_nonassign_path key_path;
    xt_nonassign_path_push (context, &key_path, XT_NONASSIGN_PATH_MAP_KEY, xt_nonassign_no_member (), xt_nonassign_no_member (), xt_nonassign_no_label ());
    const bool key_assignable = xt_is_strongly_assignable_from (gv, context, &t1->_u.map.key_type->xt, &t2->_u.map.key_type->xt, tce);
    xt_nonassign_path_pop (context, &key_path);
    if (!key_assignable)
      return false;
    struct xt_nonassign_path value_path;
    xt_nonassign_path_push (context, &value_path, XT_NONASSIGN_PATH_MAP_VALUE, xt_nonassign_no_member (), xt_nonassign_no_member (), xt_nonassign_no_label ());
    const bool value_assignable = xt_is_strongly_assignable_from (gv, context, &t1->_u.map.c.element_type->xt, &t2->_u.map.c.element_type->xt, tce);
    xt_nonassign_path_pop (context, &value_path);
    return value_assignable;
  }

  // Aggregated types
  if (t1->_d == DDS_XTypes_TK_UNION && t2->_d == DDS_XTypes_TK_UNION)
    return xt_is_assignable_from_union (gv, context, t1, t2, tce);
  if (t1->_d == DDS_XTypes_TK_STRUCTURE && t2->_d == DDS_XTypes_TK_STRUCTURE)
    return xt_is_assignable_from_struct (gv, context, t1, t2, tce);

  return xt_non_assignable (context, DDSI_NONASSIGN_INCOMPATIBLE_TYPE, t1, t2, 0);
}

static bool xt_is_assignable_from_view (struct ddsi_domaingv *gv, struct xt_assignability_context *context, const struct xt_type *rd_xt, const struct xt_type *wr_xt, const dds_type_consistency_enforcement_qospolicy_t *tce, enum xt_assignability_view view)
{
  const struct xt_type *t1 = ddsi_xt_unalias (rd_xt), *t2 = ddsi_xt_unalias (wr_xt);
  if (!xt_is_assignable_check_has_definition (context, t1, NULL, 0) || !xt_is_assignable_check_has_definition (context, t2, NULL, 0))
    return false;

  /* The pair and view identify the check. Every failed obligation returns
     to the caller immediately. Equivalent types admit every writer value, so
     they also satisfy the key path. */
  const struct xt_assignability_node key = { .rd_type = t1, .wr_type = t2, .view = view };
  if (!ddsrt_ehh_add (context->visited, &key) || xt_is_equivalent_minimal (context, t1, t2))
    return true;
  /* Each pair nests in the previous one on both sides, so for valid types
     this exceeds DDS_MAX_TYPE_NESTING_DEPTH only if both are recursive,
     with cycles of different lengths that align again only after many
     steps. Such a pair is not worth the stack space. */
  if (context->depth >= XT_ASSIGNABILITY_MAX_DEPTH)
    return xt_non_assignable (context, DDSI_NONASSIGN_TOO_DEEP, t1, t2, 0);
  context->depth++;
  const bool result = (view == XT_ASSIGN_KEY) ? xt_key_faithful_body (gv, context, t1, t2, tce) : xt_is_assignable_from_impl_body (gv, context, t1, t2, tce);
  context->depth--;
  return result;
}

static bool typeid_kind_to_equiv_kind (ddsi_typeid_kind_t kind, DDS_XTypes_EquivalenceKind *ek)
{
  switch (kind)
  {
    case DDSI_TYPEID_KIND_MINIMAL:
    case DDSI_TYPEID_KIND_PLAIN_COLLECTION_MINIMAL:
      *ek = DDS_XTypes_EK_MINIMAL;
      return true;
    case DDSI_TYPEID_KIND_COMPLETE:
    case DDSI_TYPEID_KIND_PLAIN_COLLECTION_COMPLETE:
      *ek = DDS_XTypes_EK_COMPLETE;
      return true;
    case DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE:
      *ek = DDS_XTypes_EK_BOTH;
      return true;
    case DDSI_TYPEID_KIND_INVALID:
      return false;
  }
  return false;
}

static ddsi_typeid_kind_t collection_kind_from_equiv_kind (DDS_XTypes_EquivalenceKind ek)
{
  switch (ek)
  {
    case DDS_XTypes_EK_MINIMAL:
      return DDSI_TYPEID_KIND_PLAIN_COLLECTION_MINIMAL;
    case DDS_XTypes_EK_COMPLETE:
      return DDSI_TYPEID_KIND_PLAIN_COLLECTION_COMPLETE;
    case DDS_XTypes_EK_BOTH:
      return DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE;
    default:
      return DDSI_TYPEID_KIND_INVALID;
  }
}

static ddsi_typeid_kind_t ddsi_typeid_kind_impl (const struct DDS_XTypes_TypeIdentifier *type_id)
{
  ddsi_typeid_kind_t kind = DDSI_TYPEID_KIND_INVALID;
  const bool is_scc = type_id->_d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT;
  const bool is_minimal = ddsi_typeid_is_minimal_impl (type_id) ||
    (is_scc && type_id->_u.sc_component_id.sc_component_id._d == DDS_XTypes_EK_MINIMAL);
  const bool is_complete = ddsi_typeid_is_complete_impl (type_id) ||
    (is_scc && type_id->_u.sc_component_id.sc_component_id._d == DDS_XTypes_EK_COMPLETE);

  if (is_minimal)
    kind = DDSI_TYPEID_KIND_MINIMAL;
  else if (is_complete)
    kind = DDSI_TYPEID_KIND_COMPLETE;
  else if (is_scc)
    kind = DDSI_TYPEID_KIND_INVALID;
  else
  {
    if (type_id->_d < DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL)
      kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE;
    else
    {
      DDS_XTypes_EquivalenceKind header_ek, element_ek;
      ddsi_typeid_kind_t element_kind = DDSI_TYPEID_KIND_INVALID;
      switch (type_id->_d)
      {
        case DDS_XTypes_TI_PLAIN_ARRAY_SMALL:
          header_ek = type_id->_u.array_sdefn.header.equiv_kind;
          element_kind = ddsi_typeid_kind_impl (type_id->_u.array_sdefn.element_identifier);
          break;
        case DDS_XTypes_TI_PLAIN_ARRAY_LARGE:
          header_ek = type_id->_u.array_ldefn.header.equiv_kind;
          element_kind = ddsi_typeid_kind_impl (type_id->_u.array_ldefn.element_identifier);
          break;
        case DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL:
          header_ek = type_id->_u.seq_sdefn.header.equiv_kind;
          element_kind = ddsi_typeid_kind_impl (type_id->_u.seq_sdefn.element_identifier);
          break;
        case DDS_XTypes_TI_PLAIN_SEQUENCE_LARGE:
          header_ek = type_id->_u.seq_ldefn.header.equiv_kind;
          element_kind = ddsi_typeid_kind_impl (type_id->_u.seq_ldefn.element_identifier);
          break;
        case DDS_XTypes_TI_PLAIN_MAP_SMALL: {
          header_ek = type_id->_u.map_sdefn.header.equiv_kind;
          DDS_XTypes_EquivalenceKind key_ek;
          if (!typeid_kind_to_equiv_kind (ddsi_typeid_kind_impl (type_id->_u.map_sdefn.key_identifier), &key_ek) ||
              !typeid_kind_to_equiv_kind (ddsi_typeid_kind_impl (type_id->_u.map_sdefn.element_identifier), &element_ek))
            return DDSI_TYPEID_KIND_INVALID;
          if (key_ek != DDS_XTypes_EK_BOTH && element_ek != DDS_XTypes_EK_BOTH && key_ek != element_ek)
            return DDSI_TYPEID_KIND_INVALID;
          element_ek = key_ek == DDS_XTypes_EK_BOTH ? element_ek : key_ek;
          if (header_ek != element_ek)
            return DDSI_TYPEID_KIND_INVALID;
          return collection_kind_from_equiv_kind (header_ek);
        }
        case DDS_XTypes_TI_PLAIN_MAP_LARGE: {
          header_ek = type_id->_u.map_ldefn.header.equiv_kind;
          DDS_XTypes_EquivalenceKind key_ek;
          if (!typeid_kind_to_equiv_kind (ddsi_typeid_kind_impl (type_id->_u.map_ldefn.key_identifier), &key_ek) ||
              !typeid_kind_to_equiv_kind (ddsi_typeid_kind_impl (type_id->_u.map_ldefn.element_identifier), &element_ek))
            return DDSI_TYPEID_KIND_INVALID;
          if (key_ek != DDS_XTypes_EK_BOTH && element_ek != DDS_XTypes_EK_BOTH && key_ek != element_ek)
            return DDSI_TYPEID_KIND_INVALID;
          element_ek = key_ek == DDS_XTypes_EK_BOTH ? element_ek : key_ek;
          if (header_ek != element_ek)
            return DDSI_TYPEID_KIND_INVALID;
          return collection_kind_from_equiv_kind (header_ek);
        }
          break;
        default:
          return DDSI_TYPEID_KIND_INVALID;
      }
      if (!typeid_kind_to_equiv_kind (element_kind, &element_ek) || header_ek != element_ek)
        return DDSI_TYPEID_KIND_INVALID;
      kind = collection_kind_from_equiv_kind (header_ek);
    }
  }
  return kind;
}

bool ddsi_typeid_contains_scc_impl (const struct DDS_XTypes_TypeIdentifier *type_id)
{
  if (type_id == NULL)
    return false;

  switch (type_id->_d)
  {
    case DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT:
      return true;
    case DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL:
      return ddsi_typeid_contains_scc_impl (type_id->_u.seq_sdefn.element_identifier);
    case DDS_XTypes_TI_PLAIN_SEQUENCE_LARGE:
      return ddsi_typeid_contains_scc_impl (type_id->_u.seq_ldefn.element_identifier);
    case DDS_XTypes_TI_PLAIN_ARRAY_SMALL:
      return ddsi_typeid_contains_scc_impl (type_id->_u.array_sdefn.element_identifier);
    case DDS_XTypes_TI_PLAIN_ARRAY_LARGE:
      return ddsi_typeid_contains_scc_impl (type_id->_u.array_ldefn.element_identifier);
    case DDS_XTypes_TI_PLAIN_MAP_SMALL:
      return ddsi_typeid_contains_scc_impl (type_id->_u.map_sdefn.key_identifier) ||
        ddsi_typeid_contains_scc_impl (type_id->_u.map_sdefn.element_identifier);
    case DDS_XTypes_TI_PLAIN_MAP_LARGE:
      return ddsi_typeid_contains_scc_impl (type_id->_u.map_ldefn.key_identifier) ||
        ddsi_typeid_contains_scc_impl (type_id->_u.map_ldefn.element_identifier);
    default:
      return false;
  }
}

bool ddsi_xt_is_assignable_from (struct ddsi_domaingv *gv, const struct xt_type *rd_xt, const struct xt_type *wr_xt, const dds_type_consistency_enforcement_qospolicy_t *tce, enum ddsi_strong_assignability strong_assignability, struct ddsi_non_assignability_reason *reason, uint32_t reason_flags)
{
  reason->code = DDSI_NONASSIGN_ASSIGNABLE;
  reason->t1_id._d = DDS_XTypes_TK_NONE;
  reason->t2_id._d = DDS_XTypes_TK_NONE;
  reason->t1_typekind = DDS_XTypes_TK_NONE;
  reason->t2_typekind = DDS_XTypes_TK_NONE;
  reason->id = 0;
  reason->equal_if_relaxed = false;
  reason->detailed = false;
  reason->path_truncated = false;
  reason->path[0] = 0;
  reason->detail[0] = 0;
  struct ddsrt_ehh *sorted_copy_memo = gv->config.allow_unsorted_literals ?
    ddsrt_ehh_new (sizeof (struct xt_sorted_copy_memo_entry), 1, xt_sorted_copy_memo_hash, xt_sorted_copy_memo_equal) : NULL;
  struct xt_assignability_context context = {
    .visited = ddsrt_ehh_new (sizeof (struct xt_assignability_node), 1, xt_assignability_node_hash, xt_assignability_node_equal),
    .rd_ids.root = ddsi_xt_unalias (rd_xt), .wr_ids.root = ddsi_xt_unalias (wr_xt),
    .rd_ids.sorted_copy_memo = sorted_copy_memo, .wr_ids.sorted_copy_memo = sorted_copy_memo,
    .rd_topic = ddsi_xt_unalias (rd_xt), .wr_topic = ddsi_xt_unalias (wr_xt),
    .strong_assignability = strong_assignability,
    .reason = reason, .collect_reason_detail = (reason_flags & DDSI_NONASSIGN_REASON_DETAIL_PATH) != 0
  };
  xt_erased_ids_init (&context.erased, ddsi_xt_relaxed_erasure (tce), sorted_copy_memo);
  bool assignable = xt_is_assignable_from_impl (gv, &context, rd_xt, wr_xt, tce);
  if (assignable)
  {
    /* A union topic type has a key only if its discriminator is a key. The
       ordinary union rules let a discriminator take its default value, and
       they do not look at key designations, so the key needs the key path as
       well, also to reject a discriminator that is a key on one side only.
       The structure rules apply the key path to the key members of a topic
       struct. */
    const struct xt_type *t1 = ddsi_xt_unalias (rd_xt), *t2 = ddsi_xt_unalias (wr_xt);
    if (t1->_d == DDS_XTypes_TK_UNION && t2->_d == DDS_XTypes_TK_UNION &&
        ((t1->_u.union_type.disc_flags | t2->_u.union_type.disc_flags) & DDS_XTypes_IS_KEY))
      assignable = xt_is_assignable_from_view (gv, &context, t1, t2, tce, XT_ASSIGN_KEY);
  }
  ddsrt_ehh_free (context.visited);
  xt_typeid_gen_context_fini (&context.rd_ids.gen);
  xt_typeid_gen_context_fini (&context.wr_ids.gen);
  xt_erased_ids_fini (&context.erased);
  if (sorted_copy_memo)
    ddsrt_ehh_free (sorted_copy_memo);
  if (assignable)
    return true;
  if (reason->code == DDSI_NONASSIGN_ASSIGNABLE)
    xt_non_assignable_reason (NULL, reason, DDSI_NONASSIGN_UNKNOWN, rd_xt, wr_xt, 0);
  return false;
}

ddsi_typeid_kind_t ddsi_typeid_kind (const ddsi_typeid_t *type_id)
{
  return ddsi_typeid_kind_impl (&type_id->x);
}

static bool xt_is_non_hash (const struct xt_type *xt)
{
  return xt_is_fully_descriptive (xt) || xt_is_plain_collection (xt);
}

static bool xt_typeid_gen_is_non_hash (const struct xt_typeid_gen_context *context, const struct xt_type *xt)
{
  /* A received collection may have a TypeObject because of an annotation,
     even when its element flags alone would allow a plain identifier. One
     with a minimal identifier gets here only if it depends on a sorted copy
     of an enum or bitmask, otherwise its identifier is reused. Erased
     identifiers keep it hash-identified as well, as the comparison of the
     published identifiers does. */
  if ((context->reuse_minimal_ids || context->erase) && ddsi_typeid_is_hash (&xt->id))
    return false;
  return xt_is_non_hash (xt);
}

static bool xt_has_minimal_id (const struct xt_type *xt)
{
  if (ddsi_typeid_is_none (&xt->id))
    return false;
  const ddsi_typeid_kind_t kind = ddsi_typeid_kind_impl (&xt->id.x);
  return kind == DDSI_TYPEID_KIND_MINIMAL || kind == DDSI_TYPEID_KIND_PLAIN_COLLECTION_MINIMAL ||
    kind == DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE;
}

static uint32_t xt_typeid_gen_node_hash (const void *vnode)
{
  const struct xt_typeid_gen_node *node = vnode;
  const uintptr_t x = (uintptr_t) node->type;
  return ddsrt_mh3 (&x, sizeof (x), 0);
}

static bool xt_typeid_gen_node_equal (const void *vnode_a, const void *vnode_b)
{
  const struct xt_typeid_gen_node *a = vnode_a;
  const struct xt_typeid_gen_node *b = vnode_b;
  return a->type == b->type;
}

static dds_return_t xt_typeid_gen_nodes_append (struct xt_typeid_gen_context *context, struct xt_typeid_gen_node *node)
{
  if (context->n_nodes == context->node_seq_size)
  {
    const uint32_t size = context->node_seq_size ? 2 * context->node_seq_size : 8;
    struct xt_typeid_gen_node **node_seq = ddsrt_realloc (context->node_seq, size * sizeof (*node_seq));
    if (node_seq == NULL)
      return DDS_RETCODE_OUT_OF_RESOURCES;
    context->node_seq = node_seq;
    context->node_seq_size = size;
  }
  context->node_seq[context->n_nodes++] = node;
  return DDS_RETCODE_OK;
}

static dds_return_t xt_typeid_gen_deps_append (struct xt_typeid_gen_node *node, struct xt_typeid_gen_node *dep)
{
  if (node->n_deps == node->deps_size)
  {
    const uint32_t size = node->deps_size ? 2 * node->deps_size : 4;
    struct xt_typeid_gen_node **deps = ddsrt_realloc (node->deps, size * sizeof (*deps));
    if (deps == NULL)
      return DDS_RETCODE_OUT_OF_RESOURCES;
    node->deps = deps;
    node->deps_size = size;
  }
  node->deps[node->n_deps++] = dep;
  return DDS_RETCODE_OK;
}

static dds_return_t xt_typeid_gen_sccs_append (struct xt_typeid_gen_context *context, struct xt_typeid_gen_scc *scc)
{
  if (context->n_sccs == context->sccs_size)
  {
    const uint32_t size = context->sccs_size ? 2 * context->sccs_size : 4;
    struct xt_typeid_gen_scc **sccs = ddsrt_realloc (context->sccs, size * sizeof (*sccs));
    if (sccs == NULL)
      return DDS_RETCODE_OUT_OF_RESOURCES;
    context->sccs = sccs;
    context->sccs_size = size;
  }
  context->sccs[context->n_sccs++] = scc;
  return DDS_RETCODE_OK;
}

static dds_return_t xt_typeid_gen_scc_work_append (struct xt_typeid_gen_context *context, struct xt_typeid_gen_scc *scc)
{
  if (context->n_scc_work == context->scc_work_size)
  {
    const uint32_t size = context->scc_work_size ? 2 * context->scc_work_size : 4;
    struct xt_typeid_gen_scc **scc_work = ddsrt_realloc (context->scc_work, size * sizeof (*scc_work));
    if (scc_work == NULL)
      return DDS_RETCODE_OUT_OF_RESOURCES;
    context->scc_work = scc_work;
    context->scc_work_size = size;
  }
  scc->order = context->n_scc_work;
  context->scc_work[context->n_scc_work++] = scc;
  return DDS_RETCODE_OK;
}

static dds_return_t xt_typeid_gen_stack_push (struct xt_typeid_gen_context *context, struct xt_typeid_gen_node *node)
{
  if (context->stack_len == context->stack_size)
  {
    const uint32_t size = context->stack_size ? 2 * context->stack_size : 8;
    struct xt_typeid_gen_node **stack = ddsrt_realloc (context->stack, size * sizeof (*stack));
    if (stack == NULL)
      return DDS_RETCODE_OUT_OF_RESOURCES;
    context->stack = stack;
    context->stack_size = size;
  }
  context->stack[context->stack_len++] = node;
  node->on_stack = true;
  return DDS_RETCODE_OK;
}

static void xt_typeid_gen_node_free (void *vnode, void *arg)
{
  struct xt_typeid_gen_node *node = vnode;
  (void) arg;
  if (node->type_id_valid)
    ddsi_typeid_fini_impl (&node->type_id);
  ddsrt_free (node->deps);
  ddsrt_free (node);
}

static void xt_typeid_gen_context_fini (struct xt_typeid_gen_context *context)
{
  if (context->nodes != NULL)
  {
    ddsrt_hh_enum (context->nodes, xt_typeid_gen_node_free, NULL);
    ddsrt_hh_free (context->nodes);
  }
  for (uint32_t n = 0; n < context->n_sccs; n++)
  {
    ddsrt_free (context->sccs[n]->nodes);
    ddsrt_free (context->sccs[n]);
  }
  ddsrt_free (context->sccs);
  ddsrt_free (context->scc_work);
  ddsrt_free (context->stack);
  ddsrt_free (context->node_seq);
}

static dds_return_t xt_typeid_gen_node_get (struct xt_typeid_gen_context *context, const struct xt_type *type, struct xt_typeid_gen_node **node)
{
  const struct xt_typeid_gen_node templ = { .type = type };
  if ((*node = ddsrt_hh_lookup (context->nodes, &templ)) != NULL)
    return DDS_RETCODE_OK;

  if ((*node = ddsrt_calloc (1, sizeof (**node))) == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;
  (*node)->type = type;
  (*node)->index = UINT32_MAX;
  (*node)->lowlink = UINT32_MAX;
  ddsrt_hh_add_absent (context->nodes, *node);
  dds_return_t ret;
  if ((ret = xt_typeid_gen_nodes_append (context, *node)) != DDS_RETCODE_OK)
  {
    ddsrt_hh_remove_present (context->nodes, *node);
    xt_typeid_gen_node_free (*node, NULL);
    *node = NULL;
  }
  return ret;
}

static struct xt_typeid_gen_node *xt_typeid_gen_node_lookup (const struct xt_typeid_gen_context *context, const struct xt_type *type)
{
  if (context->nodes == NULL)
    return NULL;
  const struct xt_typeid_gen_node templ = { .type = type };
  return ddsrt_hh_lookup (context->nodes, &templ);
}

static dds_return_t xt_typeid_gen_add_dep (struct xt_typeid_gen_context *context, struct xt_typeid_gen_node *src, const struct xt_type *dep);

static dds_return_t xt_typeid_gen_add_dep_non_hash (struct xt_typeid_gen_context *context, struct xt_typeid_gen_node *src, const struct xt_type *dep)
{
  assert (xt_typeid_gen_is_non_hash (context, dep));
  /* Plain collections and fully descriptive types have TypeIdentifiers without
     generated TypeObjects, so they are not SCC nodes. Collection dependencies
     are forwarded to their hash-identified element/key types; this can turn,
     for example, sequence recursion into a self-loop on the aggregate node. */
  switch (dep->_d)
  {
    case DDS_XTypes_TK_SEQUENCE:
      return xt_typeid_gen_add_dep (context, src, &dep->_u.seq.c.element_type->xt);
    case DDS_XTypes_TK_ARRAY:
      return xt_typeid_gen_add_dep (context, src, &dep->_u.array.c.element_type->xt);
    case DDS_XTypes_TK_MAP:
    {
      dds_return_t ret;
      if ((ret = xt_typeid_gen_add_dep (context, src, &dep->_u.map.key_type->xt)) != DDS_RETCODE_OK)
        return ret;
      return xt_typeid_gen_add_dep (context, src, &dep->_u.map.c.element_type->xt);
    }
    default:
      return DDS_RETCODE_OK;
  }
}

static dds_return_t xt_typeid_gen_node_add_deps (struct xt_typeid_gen_context *context, struct xt_typeid_gen_node *node)
{
  dds_return_t ret = DDS_RETCODE_OK;
  if (node->deps_done)
    return ret;
  node->deps_done = true;

  switch (node->type->_d)
  {
    case DDS_XTypes_TK_ALIAS:
      ret = xt_typeid_gen_add_dep (context, node, &node->type->_u.alias.related_type->xt);
      break;
    case DDS_XTypes_TK_STRUCTURE:
      if (node->type->_u.structure.base_type != NULL)
        ret = xt_typeid_gen_add_dep (context, node, &node->type->_u.structure.base_type->xt);
      for (uint32_t n = 0; ret == DDS_RETCODE_OK && n < node->type->_u.structure.members.length; n++)
        ret = xt_typeid_gen_add_dep (context, node, &node->type->_u.structure.members.seq[n].type->xt);
      break;
    case DDS_XTypes_TK_UNION:
      ret = xt_typeid_gen_add_dep (context, node, &node->type->_u.union_type.disc_type->xt);
      for (uint32_t n = 0; ret == DDS_RETCODE_OK && n < node->type->_u.union_type.members.length; n++)
        ret = xt_typeid_gen_add_dep (context, node, &node->type->_u.union_type.members.seq[n].type->xt);
      break;
    case DDS_XTypes_TK_SEQUENCE:
      ret = xt_typeid_gen_add_dep (context, node, &node->type->_u.seq.c.element_type->xt);
      break;
    case DDS_XTypes_TK_ARRAY:
      ret = xt_typeid_gen_add_dep (context, node, &node->type->_u.array.c.element_type->xt);
      break;
    case DDS_XTypes_TK_MAP:
      if ((ret = xt_typeid_gen_add_dep (context, node, &node->type->_u.map.key_type->xt)) == DDS_RETCODE_OK)
        ret = xt_typeid_gen_add_dep (context, node, &node->type->_u.map.c.element_type->xt);
      break;
    case DDS_XTypes_TK_ENUM:
    case DDS_XTypes_TK_BITMASK:
    case DDS_XTypes_TK_BITSET:
      break;
    default:
      if (context->reuse_minimal_ids || context->erase)
        ret = DDS_RETCODE_UNSUPPORTED;
      break;
  }
  return ret;
}

/* Whether an erased identifier leaves out this alias. XTypes 1.3 has units
   and ranges on an alias only in complete type objects, which minimal
   identifiers do not cover. If they appear in minimal ones (XTypes 1.4),
   such an alias is more than another name for its related type. */
static bool xt_alias_is_transparent (const struct xt_type *alias)
{
  assert (alias->_d == DDS_XTypes_TK_ALIAS);
  (void) alias;
  return true;
}

/* The type an erased identifier uses for XT: with DDSI_XT_ERASE_ALIASES,
   aliases are replaced by their related types */
static const struct xt_type *xt_typeid_gen_erase_alias (const struct xt_typeid_gen_context *context, const struct xt_type *xt)
{
  if (context->erase & DDSI_XT_ERASE_ALIASES)
    while (xt->_d == DDS_XTypes_TK_ALIAS && xt_alias_is_transparent (xt))
      xt = &xt->_u.alias.related_type->xt;
  return xt;
}

static dds_return_t xt_typeid_gen_add_dep (struct xt_typeid_gen_context *context, struct xt_typeid_gen_node *src, const struct xt_type *dep)
{
  /* Forwarding the edge keeps an erased alias out of the graph, so that it
     is not part of an SCC either */
  dep = xt_typeid_gen_erase_alias (context, dep);
  if (xt_typeid_gen_reuse_minimal_id (context, dep))
    return DDS_RETCODE_OK;
  if (ddsi_xt_missing_definition (dep))
    return (context->reuse_minimal_ids || context->erase) ? DDS_RETCODE_BAD_PARAMETER : DDS_RETCODE_OK;
  if (xt_typeid_gen_is_non_hash (context, dep))
    return xt_typeid_gen_add_dep_non_hash (context, src, dep);

  struct xt_typeid_gen_node *dep_node;
  dds_return_t ret;
  if ((ret = xt_typeid_gen_node_get (context, dep, &dep_node)) != DDS_RETCODE_OK)
    return ret;
  if (src != NULL && (ret = xt_typeid_gen_deps_append (src, dep_node)) != DDS_RETCODE_OK)
    return ret;
  return xt_typeid_gen_node_add_deps (context, dep_node);
}

static dds_return_t xt_typeid_gen_component_new (struct xt_typeid_gen_context *context, struct xt_typeid_gen_node *root)
{
  struct xt_typeid_gen_scc *scc = ddsrt_calloc (1, sizeof (*scc));
  if (scc == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;

  uint32_t n_nodes = 0;
  for (uint32_t n = context->stack_len; n > 0; n--)
  {
    n_nodes++;
    if (context->stack[n - 1] == root)
      break;
  }
  scc->nodes = ddsrt_malloc (n_nodes * sizeof (*scc->nodes));
  if (scc->nodes == NULL)
  {
    ddsrt_free (scc);
    return DDS_RETCODE_OUT_OF_RESOURCES;
  }
  scc->n_nodes = n_nodes;

  for (uint32_t n = n_nodes; n > 0; n--)
  {
    struct xt_typeid_gen_node *node = context->stack[--context->stack_len];
    node->on_stack = false;
    node->scc = scc;
    scc->nodes[n - 1] = node;
  }

  dds_return_t ret = xt_typeid_gen_sccs_append (context, scc);
  if (ret != DDS_RETCODE_OK)
  {
    ddsrt_free (scc->nodes);
    ddsrt_free (scc);
  }
  return ret;
}

static dds_return_t xt_typeid_gen_strongconnect (struct xt_typeid_gen_context *context, struct xt_typeid_gen_node *node)
{
  dds_return_t ret;
  node->index = context->next_index;
  node->lowlink = context->next_index++;
  if ((ret = xt_typeid_gen_stack_push (context, node)) != DDS_RETCODE_OK)
    return ret;

  for (uint32_t n = 0; n < node->n_deps; n++)
  {
    struct xt_typeid_gen_node *dep = node->deps[n];
    if (dep->index == UINT32_MAX)
    {
      if ((ret = xt_typeid_gen_strongconnect (context, dep)) != DDS_RETCODE_OK)
        return ret;
      if (dep->lowlink < node->lowlink)
        node->lowlink = dep->lowlink;
    }
    else if (dep->on_stack && dep->index < node->lowlink)
      node->lowlink = dep->index;
  }

  return node->lowlink == node->index ? xt_typeid_gen_component_new (context, node) : DDS_RETCODE_OK;
}

static bool xt_typeid_gen_scc_is_recursive (const struct xt_typeid_gen_scc *scc)
{
  if (scc->n_nodes > 1)
    return true;
  for (uint32_t n = 0; n < scc->nodes[0]->n_deps; n++)
    if (scc->nodes[0]->deps[n] == scc->nodes[0])
      return true;
  return false;
}

static dds_return_t xt_typeid_gen_schedule_scc (struct xt_typeid_gen_context *context, struct xt_typeid_gen_scc *scc)
{
  if (scc->scheduled)
    return DDS_RETCODE_OK;
  if (scc->scheduling)
    return DDS_RETCODE_BAD_PARAMETER;

  scc->scheduling = true;
  dds_return_t ret = DDS_RETCODE_OK;
  /* TypeObjects for a component may refer to identifiers from other components,
     so finalize dependencies before users of those identifiers. Cycles inside
     one component are handled by SCC identifiers below. */
  for (uint32_t n = 0; ret == DDS_RETCODE_OK && n < scc->n_nodes; n++)
  {
    struct xt_typeid_gen_node *node = scc->nodes[n];
    for (uint32_t d = 0; ret == DDS_RETCODE_OK && d < node->n_deps; d++)
      if (node->deps[d]->scc != scc)
        ret = xt_typeid_gen_schedule_scc (context, node->deps[d]->scc);
  }
  scc->scheduling = false;
  if (ret != DDS_RETCODE_OK)
    return ret;

  scc->recursive = xt_typeid_gen_scc_is_recursive (scc);
  scc->scheduled = true;
  return xt_typeid_gen_scc_work_append (context, scc);
}

static dds_return_t xt_typeid_gen_schedule_sccs (struct xt_typeid_gen_context *context)
{
  dds_return_t ret = DDS_RETCODE_OK;
  for (uint32_t n = 0; ret == DDS_RETCODE_OK && n < context->n_sccs; n++)
    ret = xt_typeid_gen_schedule_scc (context, context->sccs[n]);
  return ret;
}

static dds_return_t xt_typeid_gen_context_init_erase (struct xt_typeid_gen_context *context, const struct xt_type *root, ddsi_typeid_kind_t kind, bool reuse_minimal_ids, struct ddsrt_ehh *sorted_copy_memo, uint32_t erase)
{
  dds_return_t ret = DDS_RETCODE_OK;
  memset (context, 0, sizeof (*context));
  context->kind = kind == DDSI_TYPEID_KIND_MINIMAL || kind == DDSI_TYPEID_KIND_PLAIN_COLLECTION_MINIMAL
    ? DDSI_TYPEID_KIND_MINIMAL : DDSI_TYPEID_KIND_COMPLETE;
  /* Erased identifiers are minimal ones derived from the definitions */
  assert (erase == 0 || (context->kind == DDSI_TYPEID_KIND_MINIMAL && !reuse_minimal_ids));
  context->reuse_minimal_ids = reuse_minimal_ids;
  context->erase = erase;
  assert (sorted_copy_memo == NULL || reuse_minimal_ids || erase);
  context->sorted_copy_memo = sorted_copy_memo;
  if ((context->nodes = ddsrt_hh_new (1, xt_typeid_gen_node_hash, xt_typeid_gen_node_equal)) == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;

  ret = xt_typeid_gen_add_dep (context, NULL, root);
  /* Find SCCs after all reachable hash TypeObjects have been added. Recursive
     SCCs are the points where XTypes requires SCC TypeIdentifiers instead of
     ordinary hash identifiers. */
  for (uint32_t n = 0; ret == DDS_RETCODE_OK && n < context->n_nodes; n++)
    if (context->node_seq[n]->index == UINT32_MAX)
      ret = xt_typeid_gen_strongconnect (context, context->node_seq[n]);
  if (ret == DDS_RETCODE_OK)
    ret = xt_typeid_gen_schedule_sccs (context);
  return ret;
}

static dds_return_t xt_typeid_gen_context_init (struct xt_typeid_gen_context *context, const struct xt_type *root, ddsi_typeid_kind_t kind, bool reuse_minimal_ids, struct ddsrt_ehh *sorted_copy_memo)
{
  return xt_typeid_gen_context_init_erase (context, root, kind, reuse_minimal_ids, sorted_copy_memo, 0);
}

ddsrt_nonnull_all
static void xt_typeid_gen_emit_typeid (struct xt_typeid_gen_context *context, const struct xt_type *xt, struct DDS_XTypes_TypeIdentifier *ti, ddsi_typeid_kind_t kind);
ddsrt_nonnull_all
static void xt_typeid_gen_emit_typeobject (struct xt_typeid_gen_context *context, const struct xt_type *xt, struct DDS_XTypes_TypeObject *to, ddsi_typeid_kind_t kind);

static const char *xt_typeid_gen_type_name (const struct xt_type *type)
{
  switch (type->_d)
  {
    case DDS_XTypes_TK_SEQUENCE: return type->_u.seq.c.detail.type_name;
    case DDS_XTypes_TK_ARRAY: return type->_u.array.c.detail.type_name;
    case DDS_XTypes_TK_MAP: return type->_u.map.c.detail.type_name;
    case DDS_XTypes_TK_ALIAS: return type->_u.alias.detail.type_name;
    case DDS_XTypes_TK_STRUCTURE: return type->_u.structure.detail.type_name;
    case DDS_XTypes_TK_UNION: return type->_u.union_type.detail.type_name;
    case DDS_XTypes_TK_BITSET: return type->_u.bitset.detail.type_name;
    case DDS_XTypes_TK_ENUM: return type->_u.enum_type.detail.type_name;
    case DDS_XTypes_TK_BITMASK: return type->_u.bitmask.detail.type_name;
    default: return "";
  }
}

static int xt_typeid_gen_node_name_cmp (const void *va, const void *vb)
{
  const struct xt_typeid_gen_node *a = *(struct xt_typeid_gen_node * const *) va;
  const struct xt_typeid_gen_node *b = *(struct xt_typeid_gen_node * const *) vb;
  int cmp = strcmp (xt_typeid_gen_type_name (a->type), xt_typeid_gen_type_name (b->type));
  if (cmp != 0)
    return cmp;
  if (a->type->_d != b->type->_d)
    return a->type->_d < b->type->_d ? -1 : 1;
  return a->index < b->index ? -1 : a->index > b->index;
}

/* Order of the nodes of an SCC in an erased identifier. Nodes of the same
   stored minimal SCC keep their stored order. That order is the name order
   of the complete types if Cyclone derived it, so it matches the order the
   fallback to xt_typeid_gen_node_name_cmp gives the same types when they
   are complete. Erasing aliases removes nodes from an SCC but does not
   change the relative order of the others. */
static int xt_typeid_gen_node_stored_scc_cmp (const void *va, const void *vb)
{
  const struct xt_typeid_gen_node *a = *(struct xt_typeid_gen_node * const *) va;
  const struct xt_typeid_gen_node *b = *(struct xt_typeid_gen_node * const *) vb;
  const struct DDS_XTypes_TypeIdentifier *ia = &a->type->id.x, *ib = &b->type->id.x;
  if (ia->_d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT && ib->_d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT &&
      ia->_u.sc_component_id.sc_component_id._d == DDS_XTypes_EK_MINIMAL &&
      ib->_u.sc_component_id.sc_component_id._d == DDS_XTypes_EK_MINIMAL &&
      memcmp (ia->_u.sc_component_id.sc_component_id._u.hash, ib->_u.sc_component_id.sc_component_id._u.hash,
              sizeof (ia->_u.sc_component_id.sc_component_id._u.hash)) == 0)
  {
    const int32_t x = ia->_u.sc_component_id.scc_index, y = ib->_u.sc_component_id.scc_index;
    return x < y ? -1 : x > y;
  }
  return xt_typeid_gen_node_name_cmp (va, vb);
}

static DDS_XTypes_EquivalenceKind xt_typeid_gen_equiv_kind (ddsi_typeid_kind_t kind)
{
  assert (kind == DDSI_TYPEID_KIND_MINIMAL || kind == DDSI_TYPEID_KIND_COMPLETE);
  return kind == DDSI_TYPEID_KIND_MINIMAL ? DDS_XTypes_EK_MINIMAL : DDS_XTypes_EK_COMPLETE;
}

static void xt_typeid_gen_set_scc_id (struct xt_typeid_gen_node *node, DDS_XTypes_EquivalenceKind equiv_kind, int32_t scc_length, int32_t scc_index, const DDS_XTypes_EquivalenceHash *hash)
{
  if (node->type_id_valid)
    ddsi_typeid_fini_impl (&node->type_id);
  memset (&node->type_id, 0, sizeof (node->type_id));
  node->type_id._d = DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT;
  node->type_id._u.sc_component_id.sc_component_id._d = equiv_kind;
  if (hash != NULL)
    memcpy (node->type_id._u.sc_component_id.sc_component_id._u.hash, *hash, sizeof (*hash));
  node->type_id._u.sc_component_id.scc_length = scc_length;
  node->type_id._u.sc_component_id.scc_index = scc_index;
  node->type_id_valid = true;
}

static bool xt_typeid_gen_finalize_runtime_scc (struct xt_typeid_gen_context *context, struct xt_typeid_gen_scc *scc)
{
  const DDS_XTypes_EquivalenceKind equiv_kind = xt_typeid_gen_equiv_kind (context->kind);
  const struct ddsi_type_scc *runtime_scc = NULL;
  struct xt_typeid_gen_node **ordered_nodes = ddsrt_calloc (scc->n_nodes, sizeof (*ordered_nodes));
  if (ordered_nodes == NULL)
    abort ();

  for (uint32_t n = 0; n < scc->n_nodes; n++)
  {
    const struct ddsi_type *type = ddsi_type_from_xt_type (scc->nodes[n]->type);
    if (type->scc == NULL || type->xt.id.x._d != DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT ||
        type->xt.id.x._u.sc_component_id.sc_component_id._d != equiv_kind ||
        type->scc->sc_component_id._d != equiv_kind ||
        type->scc->n_wire_types != scc->n_nodes)
    {
      ddsrt_free (ordered_nodes);
      return false;
    }
    for (uint32_t i = 0; i < type->scc->n_wire_types; i++)
    {
      if (type->scc->types[i] == NULL)
      {
        ddsrt_free (ordered_nodes);
        return false;
      }
    }
    if (runtime_scc == NULL)
      runtime_scc = type->scc;
    else if (runtime_scc != type->scc)
    {
      ddsrt_free (ordered_nodes);
      return false;
    }

    const int32_t scc_index = type->xt.id.x._u.sc_component_id.scc_index;
    if (scc_index <= 0 || (uint32_t) scc_index > scc->n_nodes || ordered_nodes[scc_index - 1] != NULL)
    {
      ddsrt_free (ordered_nodes);
      return false;
    }
    ordered_nodes[scc_index - 1] = scc->nodes[n];
  }

  for (uint32_t n = 0; n < scc->n_nodes; n++)
  {
    if (ordered_nodes[n] == NULL)
    {
      ddsrt_free (ordered_nodes);
      return false;
    }
  }

  memcpy (scc->nodes, ordered_nodes, scc->n_nodes * sizeof (*scc->nodes));
  for (uint32_t n = 0; n < scc->n_nodes; n++)
    xt_typeid_gen_set_scc_id (scc->nodes[n], equiv_kind, (int32_t) scc->n_nodes, (int32_t) n + 1, &runtime_scc->sc_component_id._u.hash);
  ddsrt_free (ordered_nodes);
  return true;
}

static void put_uint32_le (unsigned char *dst, uint32_t v)
{
  dst[0] = (unsigned char) (v & 0xff);
  dst[1] = (unsigned char) ((v >> 8) & 0xff);
  dst[2] = (unsigned char) ((v >> 16) & 0xff);
  dst[3] = (unsigned char) ((v >> 24) & 0xff);
}

bool ddsi_typeobj_seq_serializeLE (struct dds_ostreamLE *os, const struct dds_cdrstream_allocator *allocator, const struct DDS_XTypes_TypeObject * const *type_objects, uint32_t n_type_objects)
{
  /* DHEADER and length first; the elements are appendable unions, so the
     sequence has a DHEADER in XCDR2. No element needs an alignment beyond 4,
     so writing them from offset 8 of the buffer gives the layout of the
     serialized sequence. */
  const uint32_t hdrsize = 2 * sizeof (uint32_t);
  dds_ostreamLE_init (os, allocator, hdrsize, DDSI_RTPS_CDR_ENC_VERSION_2);
  if (os->x.m_buffer == NULL)
    return false;
  os->x.m_index = hdrsize;
  for (uint32_t n = 0; n < n_type_objects; n++)
  {
    if (!dds_stream_writeLE (os, allocator, (const char *) type_objects[n], DDS_XTypes_TypeObject_desc.m_ops))
      return false;
  }
  put_uint32_le (os->x.m_buffer, os->x.m_index - (uint32_t) sizeof (uint32_t));
  put_uint32_le (os->x.m_buffer + sizeof (uint32_t), n_type_objects);
  return true;
}

ddsrt_nonnull_all
dds_return_t ddsi_typeobj_get_scc_hash (DDS_XTypes_EquivalenceHash hash, const struct DDS_XTypes_TypeObject *type_objects, uint32_t n_type_objects)
{
  const struct DDS_XTypes_TypeObject **ptrs = ddsrt_malloc_s ((n_type_objects > 0 ? n_type_objects : 1) * sizeof (*ptrs));
  if (ptrs == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;
  for (uint32_t n = 0; n < n_type_objects; n++)
    ptrs[n] = &type_objects[n];

  dds_ostreamLE_t os;
  const bool ok = ddsi_typeobj_seq_serializeLE (&os, &dds_cdrstream_default_allocator, ptrs, n_type_objects);
  ddsrt_free (ptrs);
  if (!ok)
  {
    const dds_return_t ret = (os.x.m_buffer == NULL) ? DDS_RETCODE_OUT_OF_RESOURCES : DDS_RETCODE_BAD_PARAMETER;
    dds_ostreamLE_fini (&os, &dds_cdrstream_default_allocator);
    return ret;
  }

  /* XTypes 1.3 7.3.4.9.2 steps 4.d and 4.e: the hash covers the serialized
     sequence, including its DHEADER */
  char buf[16];
  ddsrt_md5_state_t md5st;
  ddsrt_md5_init (&md5st);
  ddsrt_md5_append (&md5st, (ddsrt_md5_byte_t *) os.x.m_buffer, os.x.m_index);
  ddsrt_md5_finish (&md5st, (ddsrt_md5_byte_t *) buf);
  memcpy (hash, buf, sizeof (DDS_XTypes_EquivalenceHash));
  dds_ostreamLE_fini (&os, &dds_cdrstream_default_allocator);
  return DDS_RETCODE_OK;
}

static dds_return_t type_scc_graph_add_typeid (
    bool edges[DDSI_TYPE_SCC_MAX_WIRE_TYPES][DDSI_TYPE_SCC_MAX_WIRE_TYPES],
    const struct DDS_XTypes_StronglyConnectedComponentId *scc_id,
    const struct DDS_XTypes_TypeIdentifier *type_id,
    uint32_t src,
    bool *has_internal_edge)
{
  if (type_id == NULL)
    return DDS_RETCODE_OK;

  switch (type_id->_d)
  {
    case DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL:
      return type_scc_graph_add_typeid (edges, scc_id, type_id->_u.seq_sdefn.element_identifier, src, has_internal_edge);
    case DDS_XTypes_TI_PLAIN_SEQUENCE_LARGE:
      return type_scc_graph_add_typeid (edges, scc_id, type_id->_u.seq_ldefn.element_identifier, src, has_internal_edge);
    case DDS_XTypes_TI_PLAIN_ARRAY_SMALL:
      return type_scc_graph_add_typeid (edges, scc_id, type_id->_u.array_sdefn.element_identifier, src, has_internal_edge);
    case DDS_XTypes_TI_PLAIN_ARRAY_LARGE:
      return type_scc_graph_add_typeid (edges, scc_id, type_id->_u.array_ldefn.element_identifier, src, has_internal_edge);
    case DDS_XTypes_TI_PLAIN_MAP_SMALL:
    {
      dds_return_t ret = type_scc_graph_add_typeid (edges, scc_id, type_id->_u.map_sdefn.key_identifier, src, has_internal_edge);
      return ret != DDS_RETCODE_OK ? ret :
        type_scc_graph_add_typeid (edges, scc_id, type_id->_u.map_sdefn.element_identifier, src, has_internal_edge);
    }
    case DDS_XTypes_TI_PLAIN_MAP_LARGE:
    {
      dds_return_t ret = type_scc_graph_add_typeid (edges, scc_id, type_id->_u.map_ldefn.key_identifier, src, has_internal_edge);
      return ret != DDS_RETCODE_OK ? ret :
        type_scc_graph_add_typeid (edges, scc_id, type_id->_u.map_ldefn.element_identifier, src, has_internal_edge);
    }
    case DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT:
      if (!ddsi_type_scc_id_is_valid_impl (&type_id->_u.sc_component_id))
        return DDS_RETCODE_BAD_PARAMETER;
      if (ddsi_typeobject_hashid_equal_impl (&type_id->_u.sc_component_id.sc_component_id, &scc_id->sc_component_id))
      {
        if (!ddsi_type_scc_id_same_component_impl (&type_id->_u.sc_component_id, scc_id))
          return DDS_RETCODE_BAD_PARAMETER;
        const uint32_t dst = (uint32_t) type_id->_u.sc_component_id.scc_index - 1;
        edges[src][dst] = true;
        *has_internal_edge = true;
      }
      return DDS_RETCODE_OK;
    default:
      return DDS_RETCODE_OK;
  }
}

static dds_return_t type_scc_graph_add_complete_typeobj (
    bool edges[DDSI_TYPE_SCC_MAX_WIRE_TYPES][DDSI_TYPE_SCC_MAX_WIRE_TYPES],
    const struct DDS_XTypes_StronglyConnectedComponentId *scc_id,
    const struct DDS_XTypes_CompleteTypeObject *type_obj,
    uint32_t src,
    bool *has_internal_edge)
{
  dds_return_t ret = DDS_RETCODE_OK;
  switch (type_obj->_d)
  {
    case DDS_XTypes_TK_ALIAS:
      return type_scc_graph_add_typeid (edges, scc_id, &type_obj->_u.alias_type.body.common.related_type, src, has_internal_edge);
    case DDS_XTypes_TK_ANNOTATION:
      for (uint32_t n = 0; ret == DDS_RETCODE_OK && n < type_obj->_u.annotation_type.member_seq._length; n++)
        ret = type_scc_graph_add_typeid (edges, scc_id, &type_obj->_u.annotation_type.member_seq._buffer[n].common.member_type_id, src, has_internal_edge);
      return ret;
    case DDS_XTypes_TK_STRUCTURE:
      if ((ret = type_scc_graph_add_typeid (edges, scc_id, &type_obj->_u.struct_type.header.base_type, src, has_internal_edge)) != DDS_RETCODE_OK)
        return ret;
      for (uint32_t n = 0; ret == DDS_RETCODE_OK && n < type_obj->_u.struct_type.member_seq._length; n++)
        ret = type_scc_graph_add_typeid (edges, scc_id, &type_obj->_u.struct_type.member_seq._buffer[n].common.member_type_id, src, has_internal_edge);
      return ret;
    case DDS_XTypes_TK_UNION:
      if ((ret = type_scc_graph_add_typeid (edges, scc_id, &type_obj->_u.union_type.discriminator.common.type_id, src, has_internal_edge)) != DDS_RETCODE_OK)
        return ret;
      for (uint32_t n = 0; ret == DDS_RETCODE_OK && n < type_obj->_u.union_type.member_seq._length; n++)
        ret = type_scc_graph_add_typeid (edges, scc_id, &type_obj->_u.union_type.member_seq._buffer[n].common.type_id, src, has_internal_edge);
      return ret;
    case DDS_XTypes_TK_SEQUENCE:
      return type_scc_graph_add_typeid (edges, scc_id, &type_obj->_u.sequence_type.element.common.type, src, has_internal_edge);
    case DDS_XTypes_TK_ARRAY:
      return type_scc_graph_add_typeid (edges, scc_id, &type_obj->_u.array_type.element.common.type, src, has_internal_edge);
    case DDS_XTypes_TK_MAP:
      if ((ret = type_scc_graph_add_typeid (edges, scc_id, &type_obj->_u.map_type.key.common.type, src, has_internal_edge)) != DDS_RETCODE_OK)
        return ret;
      return type_scc_graph_add_typeid (edges, scc_id, &type_obj->_u.map_type.element.common.type, src, has_internal_edge);
    default:
      return DDS_RETCODE_OK;
  }
}

static dds_return_t type_scc_graph_add_minimal_typeobj (
    bool edges[DDSI_TYPE_SCC_MAX_WIRE_TYPES][DDSI_TYPE_SCC_MAX_WIRE_TYPES],
    const struct DDS_XTypes_StronglyConnectedComponentId *scc_id,
    const struct DDS_XTypes_MinimalTypeObject *type_obj,
    uint32_t src,
    bool *has_internal_edge)
{
  dds_return_t ret = DDS_RETCODE_OK;
  switch (type_obj->_d)
  {
    case DDS_XTypes_TK_ALIAS:
      return type_scc_graph_add_typeid (edges, scc_id, &type_obj->_u.alias_type.body.common.related_type, src, has_internal_edge);
    case DDS_XTypes_TK_ANNOTATION:
      for (uint32_t n = 0; ret == DDS_RETCODE_OK && n < type_obj->_u.annotation_type.member_seq._length; n++)
        ret = type_scc_graph_add_typeid (edges, scc_id, &type_obj->_u.annotation_type.member_seq._buffer[n].common.member_type_id, src, has_internal_edge);
      return ret;
    case DDS_XTypes_TK_STRUCTURE:
      if ((ret = type_scc_graph_add_typeid (edges, scc_id, &type_obj->_u.struct_type.header.base_type, src, has_internal_edge)) != DDS_RETCODE_OK)
        return ret;
      for (uint32_t n = 0; ret == DDS_RETCODE_OK && n < type_obj->_u.struct_type.member_seq._length; n++)
        ret = type_scc_graph_add_typeid (edges, scc_id, &type_obj->_u.struct_type.member_seq._buffer[n].common.member_type_id, src, has_internal_edge);
      return ret;
    case DDS_XTypes_TK_UNION:
      if ((ret = type_scc_graph_add_typeid (edges, scc_id, &type_obj->_u.union_type.discriminator.common.type_id, src, has_internal_edge)) != DDS_RETCODE_OK)
        return ret;
      for (uint32_t n = 0; ret == DDS_RETCODE_OK && n < type_obj->_u.union_type.member_seq._length; n++)
        ret = type_scc_graph_add_typeid (edges, scc_id, &type_obj->_u.union_type.member_seq._buffer[n].common.type_id, src, has_internal_edge);
      return ret;
    case DDS_XTypes_TK_SEQUENCE:
      return type_scc_graph_add_typeid (edges, scc_id, &type_obj->_u.sequence_type.element.common.type, src, has_internal_edge);
    case DDS_XTypes_TK_ARRAY:
      return type_scc_graph_add_typeid (edges, scc_id, &type_obj->_u.array_type.element.common.type, src, has_internal_edge);
    case DDS_XTypes_TK_MAP:
      if ((ret = type_scc_graph_add_typeid (edges, scc_id, &type_obj->_u.map_type.key.common.type, src, has_internal_edge)) != DDS_RETCODE_OK)
        return ret;
      return type_scc_graph_add_typeid (edges, scc_id, &type_obj->_u.map_type.element.common.type, src, has_internal_edge);
    default:
      return DDS_RETCODE_OK;
  }
}

static dds_return_t type_scc_graph_add_typeobj (
    bool edges[DDSI_TYPE_SCC_MAX_WIRE_TYPES][DDSI_TYPE_SCC_MAX_WIRE_TYPES],
    const struct DDS_XTypes_StronglyConnectedComponentId *scc_id,
    const struct DDS_XTypes_TypeObject *type_obj,
    uint32_t src,
    bool *has_internal_edge)
{
  if (type_obj->_d == DDS_XTypes_EK_COMPLETE)
    return type_scc_graph_add_complete_typeobj (edges, scc_id, &type_obj->_u.complete, src, has_internal_edge);
  else if (type_obj->_d == DDS_XTypes_EK_MINIMAL)
    return type_scc_graph_add_minimal_typeobj (edges, scc_id, &type_obj->_u.minimal, src, has_internal_edge);
  else
    return DDS_RETCODE_BAD_PARAMETER;
}

static void type_scc_graph_reach (
    bool reachable[DDSI_TYPE_SCC_MAX_WIRE_TYPES],
    bool edges[DDSI_TYPE_SCC_MAX_WIRE_TYPES][DDSI_TYPE_SCC_MAX_WIRE_TYPES],
    uint32_t nslots,
    uint32_t src,
    bool reverse)
{
  if (reachable[src])
    return;
  reachable[src] = true;
  for (uint32_t n = 0; n < nslots; n++)
  {
    if (reverse ? edges[n][src] : edges[src][n])
      type_scc_graph_reach (reachable, edges, nslots, n, reverse);
  }
}

ddsrt_nonnull_all
dds_return_t ddsi_typeobj_scc_verify_strongly_connected (
    const struct DDS_XTypes_StronglyConnectedComponentId *scc_id,
    const struct DDS_XTypes_TypeIdentifierTypeObjectPair * const *slots)
{
  if (!ddsi_type_scc_id_is_valid_impl (scc_id))
    return DDS_RETCODE_BAD_PARAMETER;

  const uint32_t nslots = (uint32_t) scc_id->scc_length;
  bool edges[DDSI_TYPE_SCC_MAX_WIRE_TYPES][DDSI_TYPE_SCC_MAX_WIRE_TYPES] = {{ false }};
  bool has_internal_edge = false;

  for (uint32_t n = 0; n < nslots; n++)
  {
    if (slots[n] == NULL)
      return DDS_RETCODE_BAD_PARAMETER;
    dds_return_t ret = type_scc_graph_add_typeobj (edges, scc_id, &slots[n]->type_object, n, &has_internal_edge);
    if (ret != DDS_RETCODE_OK)
      return ret;
  }
  if (!has_internal_edge)
    return DDS_RETCODE_BAD_PARAMETER;

  bool reachable[DDSI_TYPE_SCC_MAX_WIRE_TYPES] = { false };
  type_scc_graph_reach (reachable, edges, nslots, 0, false);
  for (uint32_t n = 0; n < nslots; n++)
    if (!reachable[n])
      return DDS_RETCODE_BAD_PARAMETER;

  memset (reachable, 0, sizeof (reachable));
  type_scc_graph_reach (reachable, edges, nslots, 0, true);
  for (uint32_t n = 0; n < nslots; n++)
    if (!reachable[n])
      return DDS_RETCODE_BAD_PARAMETER;

  return DDS_RETCODE_OK;
}

static dds_return_t xt_typeid_gen_finalize_node (struct xt_typeid_gen_context *context, struct xt_typeid_gen_node *node)
{
  assert (!node->type_id_valid);

  struct DDS_XTypes_TypeObject type_object;
  xt_typeid_gen_emit_typeobject (context, node->type, &type_object, context->kind);
  const dds_return_t ret = ddsi_typeobj_get_hash_id_impl1 (&type_object, &node->type_id);
  ddsi_typeobj_fini_impl (&type_object);
  node->type_id_valid = ret == DDS_RETCODE_OK;
  return ret;
}

static dds_return_t xt_typeid_gen_finalize_recursive_scc (struct xt_typeid_gen_context *context, struct xt_typeid_gen_scc *scc)
{
  assert (scc->recursive);
  assert (scc->n_nodes <= INT32_MAX);
  /* An erased identifier has the hash of the erased type objects, so it
     cannot use the stored hash */
  if (!context->reuse_minimal_ids && !context->erase && xt_typeid_gen_finalize_runtime_scc (context, scc))
    return DDS_RETCODE_OK;
  qsort (scc->nodes, scc->n_nodes, sizeof (*scc->nodes), context->erase ? xt_typeid_gen_node_stored_scc_cmp : xt_typeid_gen_node_name_cmp);

  const int32_t scc_length = (int32_t) scc->n_nodes;
  const DDS_XTypes_EquivalenceKind equiv_kind = xt_typeid_gen_equiv_kind (context->kind);
  struct DDS_XTypes_TypeObject *type_objects = ddsrt_calloc_s (scc->n_nodes, sizeof (*type_objects));
  if (type_objects == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;

  /* SCC identifiers include the hash of the ordered TypeObject list, but those
     TypeObjects themselves contain SCC references for edges within the same
     component. First assign placeholder SCC ids, emit and hash the list, then
     replace the placeholders with SCC ids carrying the final hash. */
  for (int32_t n = 0; n < scc_length; n++)
    xt_typeid_gen_set_scc_id (scc->nodes[n], equiv_kind, scc_length, n + 1, NULL);
  for (uint32_t n = 0; n < scc->n_nodes; n++)
    xt_typeid_gen_emit_typeobject (context, scc->nodes[n]->type, &type_objects[n], context->kind);

  DDS_XTypes_EquivalenceHash hash;
  const dds_return_t ret = ddsi_typeobj_get_scc_hash (hash, type_objects, scc->n_nodes);
  if (ret == DDS_RETCODE_OK)
    for (int32_t n = 0; n < scc_length; n++)
      xt_typeid_gen_set_scc_id (scc->nodes[n], equiv_kind, scc_length, n + 1, &hash);

  for (uint32_t n = 0; n < scc->n_nodes; n++)
    ddsi_typeobj_fini_impl (&type_objects[n]);
  ddsrt_free (type_objects);
  return ret;
}

static dds_return_t xt_typeid_gen_finalize_sccs (struct xt_typeid_gen_context *context)
{
  dds_return_t ret = DDS_RETCODE_OK;
  for (uint32_t n = 0; ret == DDS_RETCODE_OK && n < context->n_scc_work; n++)
  {
    struct xt_typeid_gen_scc *scc = context->scc_work[n];
    if (scc->recursive)
      ret = xt_typeid_gen_finalize_recursive_scc (context, scc);
    else
      ret = xt_typeid_gen_finalize_node (context, scc->nodes[0]);
  }
  return ret;
}

static void get_plain_collection_element_id (struct xt_typeid_gen_context *context, const struct xt_type *xt_el, struct DDS_XTypes_TypeIdentifier *ti, DDS_XTypes_EquivalenceKind *equiv_kind, ddsi_typeid_kind_t kind)
{
  xt_typeid_gen_emit_typeid (context, xt_el, ti, kind);
  if (!typeid_kind_to_equiv_kind (ddsi_typeid_kind_impl (ti), equiv_kind))
    /* The TypeIdentifier was just generated from a validated xt_type.  If it
       cannot be classified, the generator has produced an internally invalid
       collection element identifier rather than rejecting malformed input. */
    abort ();
}

static DDS_XTypes_EquivalenceKind map_plain_collection_equiv_kind (DDS_XTypes_EquivalenceKind key_equiv_kind, DDS_XTypes_EquivalenceKind element_equiv_kind)
{
  if (key_equiv_kind == DDS_XTypes_EK_BOTH)
    return element_equiv_kind;
  if (element_equiv_kind == DDS_XTypes_EK_BOTH)
    return key_equiv_kind;
  assert (key_equiv_kind == element_equiv_kind);
  return key_equiv_kind;
}

ddsrt_nonnull_all
static void ddsi_xt_get_non_hash_id (struct xt_typeid_gen_context *context, const struct xt_type *xt, struct DDS_XTypes_TypeIdentifier *ti, ddsi_typeid_kind_t kind)
{
  assert (xt_typeid_gen_is_non_hash (context, xt));

  memset (ti, 0, sizeof (*ti));
  if (xt->_d <= DDS_XTypes_TK_CHAR16)
  {
    ti->_d = xt->_d;
  }
  else
  {
    switch (xt->_d)
    {
      case DDS_XTypes_TK_STRING8:
        if (xt->_u.str8.bound <= 255)
        {
          ti->_d = DDS_XTypes_TI_STRING8_SMALL;
          ti->_u.string_sdefn.bound = (DDS_XTypes_SBound) xt->_u.str8.bound;
        }
        else
        {
          ti->_d = DDS_XTypes_TI_STRING8_LARGE;
          ti->_u.string_ldefn.bound = xt->_u.str8.bound;
        }
        break;
      case DDS_XTypes_TK_STRING16:
        if (xt->_u.str16.bound <= 255)
        {
          ti->_d = DDS_XTypes_TI_STRING16_SMALL;
          ti->_u.string_sdefn.bound = (DDS_XTypes_SBound) xt->_u.str16.bound;
        }
        else
        {
          ti->_d = DDS_XTypes_TI_STRING16_LARGE;
          ti->_u.string_ldefn.bound = xt->_u.str16.bound;
        }
        break;
      case DDS_XTypes_TK_SEQUENCE:
        if (xt->_u.seq.bound <= 255)
        {
          ti->_d = DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL;
          ti->_u.seq_sdefn.bound = (DDS_XTypes_SBound) xt->_u.seq.bound;
          ti->_u.seq_sdefn.header.element_flags = xt->_u.seq.c.element_flags;
          ti->_u.seq_sdefn.element_identifier = ddsrt_malloc (sizeof (*ti->_u.seq_sdefn.element_identifier));
          get_plain_collection_element_id (context, &xt->_u.seq.c.element_type->xt, ti->_u.seq_sdefn.element_identifier, &ti->_u.seq_sdefn.header.equiv_kind, kind);
        }
        else
        {
          ti->_d = DDS_XTypes_TI_PLAIN_SEQUENCE_LARGE;
          ti->_u.seq_ldefn.bound = (DDS_XTypes_LBound) xt->_u.seq.bound;
          ti->_u.seq_ldefn.header.element_flags = xt->_u.seq.c.element_flags;
          ti->_u.seq_ldefn.element_identifier = ddsrt_malloc (sizeof (*ti->_u.seq_ldefn.element_identifier));
          get_plain_collection_element_id (context, &xt->_u.seq.c.element_type->xt, ti->_u.seq_ldefn.element_identifier, &ti->_u.seq_ldefn.header.equiv_kind, kind);
        }
        break;
      case DDS_XTypes_TK_ARRAY: {
        bool sdefn = true;
        for (uint32_t n = 0; sdefn && n < xt->_u.array.bounds._length; n++)
          sdefn = xt->_u.array.bounds._buffer[n] <= 255;
        if (sdefn)
        {
          ti->_d = DDS_XTypes_TI_PLAIN_ARRAY_SMALL;
          xt_lbounds_to_sbounds (&ti->_u.array_sdefn.array_bound_seq, &xt->_u.array.bounds);
          ti->_u.array_sdefn.header.element_flags = xt->_u.array.c.element_flags;
          ti->_u.array_sdefn.element_identifier = ddsrt_malloc (sizeof (*ti->_u.array_sdefn.element_identifier));
          get_plain_collection_element_id (context, &xt->_u.array.c.element_type->xt, ti->_u.array_sdefn.element_identifier, &ti->_u.array_sdefn.header.equiv_kind, kind);
        }
        else
        {
          ti->_d = DDS_XTypes_TI_PLAIN_ARRAY_LARGE;
          xt_lbounds_dup (&ti->_u.array_ldefn.array_bound_seq, &xt->_u.array.bounds);
          ti->_u.array_ldefn.header.element_flags = xt->_u.array.c.element_flags;
          ti->_u.array_ldefn.element_identifier = ddsrt_malloc (sizeof (*ti->_u.array_ldefn.element_identifier));
          get_plain_collection_element_id (context, &xt->_u.array.c.element_type->xt, ti->_u.array_ldefn.element_identifier, &ti->_u.array_ldefn.header.equiv_kind, kind);
        }
        break;
      }

      case DDS_XTypes_TK_MAP: {
        DDS_XTypes_EquivalenceKind key_equiv_kind, element_equiv_kind;
        if (xt->_u.map.bound <= 255)
        {
          ti->_d = DDS_XTypes_TI_PLAIN_MAP_SMALL;
          ti->_u.map_sdefn.bound = (DDS_XTypes_SBound) xt->_u.map.bound;
          ti->_u.map_sdefn.key_flags = xt->_u.map.key_flags;
          ti->_u.map_sdefn.header.element_flags = xt->_u.map.c.element_flags;
          ti->_u.map_sdefn.key_identifier = ddsrt_malloc (sizeof (*ti->_u.map_sdefn.key_identifier));
          get_plain_collection_element_id (context, &xt->_u.map.key_type->xt, ti->_u.map_sdefn.key_identifier, &key_equiv_kind, kind);
          ti->_u.map_sdefn.element_identifier = ddsrt_malloc (sizeof (*ti->_u.map_sdefn.element_identifier));
          get_plain_collection_element_id (context, &xt->_u.map.c.element_type->xt, ti->_u.map_sdefn.element_identifier, &element_equiv_kind, kind);
          ti->_u.map_sdefn.header.equiv_kind = map_plain_collection_equiv_kind (key_equiv_kind, element_equiv_kind);
        }
        else
        {
          ti->_d = DDS_XTypes_TI_PLAIN_MAP_LARGE;
          ti->_u.map_ldefn.bound = (DDS_XTypes_LBound) xt->_u.map.bound;
          ti->_u.map_ldefn.key_flags = xt->_u.map.key_flags;
          ti->_u.map_ldefn.header.element_flags = xt->_u.map.c.element_flags;
          ti->_u.map_ldefn.key_identifier = ddsrt_malloc (sizeof (*ti->_u.map_ldefn.key_identifier));
          get_plain_collection_element_id (context, &xt->_u.map.key_type->xt, ti->_u.map_ldefn.key_identifier, &key_equiv_kind, kind);
          ti->_u.map_ldefn.element_identifier = ddsrt_malloc (sizeof (*ti->_u.map_ldefn.element_identifier));
          get_plain_collection_element_id (context, &xt->_u.map.c.element_type->xt, ti->_u.map_ldefn.element_identifier, &element_equiv_kind, kind);
          ti->_u.map_ldefn.header.equiv_kind = map_plain_collection_equiv_kind (key_equiv_kind, element_equiv_kind);
        }
        break;
      }
    }
  }
}

ddsrt_nonnull_all
static void xt_typeid_gen_emit_typeid (struct xt_typeid_gen_context *context, const struct xt_type *xt, struct DDS_XTypes_TypeIdentifier *ti, ddsi_typeid_kind_t kind)
{
  xt = xt_typeid_gen_erase_alias (context, xt);
  if (xt_typeid_gen_reuse_minimal_id (context, xt))
    ddsi_typeid_copy_to_impl (ti, &xt->id);
  else if (xt_typeid_gen_is_non_hash (context, xt))
  {
    /* Get the non hash type ID: plain collection or fully descriptive */
    ddsi_xt_get_non_hash_id (context, xt, ti, kind);
  }
  else if (ddsi_xt_missing_definition (xt))
  {
    /* Copy the hash type id from an xt_type missing its definition; complete/minimal
       kind must match because there is no type object available to derive it from. */
    assert (xt->kind == kind);
    ddsi_typeid_copy_to_impl (ti, &xt->id);
  }
  else
  {
    struct xt_typeid_gen_node *node = xt_typeid_gen_node_lookup (context, xt);
    if (node != NULL && node->type_id_valid)
    {
      ddsi_typeid_copy_impl (ti, &node->type_id);
      return;
    }

    /* Calculate the hash type identifier from the type object. In case the type has a complete
       type object, both minimal and complete type ids can be extracted. */
    struct DDS_XTypes_TypeObject to;
    xt_typeid_gen_emit_typeobject (context, xt, &to, kind);
    ddsi_typeobj_get_hash_id_impl (&to, ti);
    ddsi_typeobj_fini_impl (&to);
  }
}

/* Borrow stored minimal identities (including their SCC slot), or derive
   them once for all hash-identified types in this graph. Only a generated
   plain or fully descriptive identifier uses the caller's scratch space. */
static const struct DDS_XTypes_TypeIdentifier *xt_assignability_minimal_id (struct xt_assignability_ids *ids, const struct xt_type *xt, struct DDS_XTypes_TypeIdentifier *scratch)
{
  if (xt_has_minimal_id (xt) && !xt_depends_on_sorted_copy (ids->sorted_copy_memo, xt))
    return &xt->id.x;
  if (ids->root != NULL)
  {
    ids->available = xt_typeid_gen_context_init (&ids->gen, ids->root, DDSI_TYPEID_KIND_MINIMAL, true, ids->sorted_copy_memo) == DDS_RETCODE_OK &&
      xt_typeid_gen_finalize_sccs (&ids->gen) == DDS_RETCODE_OK;
    ids->root = NULL;
  }
  if (!ids->available)
    return NULL;
  if (xt_typeid_gen_is_non_hash (&ids->gen, xt))
  {
    ddsi_xt_get_non_hash_id (&ids->gen, xt, scratch, DDSI_TYPEID_KIND_MINIMAL);
    return scratch;
  }
  const struct xt_typeid_gen_node *node = xt_typeid_gen_node_lookup (&ids->gen, xt);
  return node && node->type_id_valid ? &node->type_id : NULL;
}

static uint32_t xt_erased_id_hash (const void *ventry)
{
  const struct xt_erased_id *entry = ventry;
  const uintptr_t x = (uintptr_t) entry->xt;
  return ddsrt_mh3 (&x, sizeof (x), 0);
}

static bool xt_erased_id_equal (const void *ventry_a, const void *ventry_b)
{
  const struct xt_erased_id *a = ventry_a;
  const struct xt_erased_id *b = ventry_b;
  return a->xt == b->xt;
}

static void xt_erased_id_free (void *ventry, void *arg)
{
  struct xt_erased_id *entry = ventry;
  (void) arg;
  if (entry->valid)
    ddsi_typeid_fini_impl (&entry->id);
  ddsrt_free (entry);
}

static void xt_erased_ids_init (struct xt_erased_ids *ids, uint32_t erase, struct ddsrt_ehh *sorted_copy_memo)
{
  ids->erase = erase;
  ids->sorted_copy_memo = sorted_copy_memo;
  ids->ids = NULL;
}

static void xt_erased_ids_fini (struct xt_erased_ids *ids)
{
  if (ids->ids == NULL)
    return;
  ddsrt_hh_enum (ids->ids, xt_erased_id_free, NULL);
  ddsrt_hh_free (ids->ids);
  ids->ids = NULL;
}

/* The minimal identifier of XT with the erasures of IDS applied, or NULL if
   it cannot be derived because a definition is missing. It is generated
   from the graph reachable from XT itself: the fallback order of the nodes
   of an SCC then depends only on that graph, and each type has one erased
   identifier. Erased identifiers are compared, never published. */
static const struct DDS_XTypes_TypeIdentifier *xt_erased_minimal_id (struct xt_erased_ids *ids, const struct xt_type *xt)
{
  assert (ids->erase != 0);
  if (ids->ids == NULL)
    ids->ids = ddsrt_hh_new (1, xt_erased_id_hash, xt_erased_id_equal);
  const struct xt_erased_id templ = { .xt = xt };
  struct xt_erased_id *entry;
  if ((entry = ddsrt_hh_lookup (ids->ids, &templ)) == NULL)
  {
    entry = ddsrt_malloc (sizeof (*entry));
    entry->xt = xt;
    entry->valid = false;
    struct xt_typeid_gen_context gen;
    if (xt_typeid_gen_context_init_erase (&gen, xt, DDSI_TYPEID_KIND_MINIMAL, false, ids->sorted_copy_memo, ids->erase) == DDS_RETCODE_OK &&
        xt_typeid_gen_finalize_sccs (&gen) == DDS_RETCODE_OK)
    {
      xt_typeid_gen_emit_typeid (&gen, xt, &entry->id, DDSI_TYPEID_KIND_MINIMAL);
      entry->valid = true;
    }
    xt_typeid_gen_context_fini (&gen);
    ddsrt_hh_add_absent (ids->ids, entry);
  }
  return entry->valid ? &entry->id : NULL;
}

ddsrt_nonnull_all
void ddsi_xt_get_typeid_impl (const struct xt_type *xt, struct DDS_XTypes_TypeIdentifier *ti, ddsi_typeid_kind_t kind)
{
  struct xt_typeid_gen_context context;
  if (xt_typeid_gen_context_init (&context, xt, kind, false, NULL) == DDS_RETCODE_OK &&
      xt_typeid_gen_finalize_sccs (&context) != DDS_RETCODE_OK)
    abort ();
  xt_typeid_gen_emit_typeid (&context, xt, ti, kind);
  xt_typeid_gen_context_fini (&context);
}

uint32_t ddsi_xt_relaxed_erasure (const dds_type_consistency_enforcement_qospolicy_t *tce)
{
  uint32_t erase = DDSI_XT_ERASE_TYPE_FLAGS | DDSI_XT_ERASE_ALIASES | DDSI_XT_ERASE_UNION_LABEL_ORDER | DDSI_XT_ERASE_DEFAULT_MEMBER_LABELS |
    DDSI_XT_ERASE_KEY_MU_FLAGS;
  /* Key and must-understand flags: if the identifiers are otherwise equal,
     both types have the same members at every depth, so nothing is left to
     be understood, and the key is compared by the key rules, which do not
     use erased identifiers.
     Member names only for struct and union members: enum literals and
     bitmask flags keep their names, as they do in the ordinary rules. */
  if (tce->ignore_member_names)
    erase |= DDSI_XT_ERASE_MEMBER_NAMES;
  return erase;
}

ddsrt_nonnull_all
dds_return_t ddsi_xt_get_erased_minimal_typeid_impl (const struct xt_type *xt, struct DDS_XTypes_TypeIdentifier *ti, uint32_t erase)
{
  struct xt_erased_ids ids;
  xt_erased_ids_init (&ids, erase, NULL);
  const struct DDS_XTypes_TypeIdentifier *id = xt_erased_minimal_id (&ids, xt);
  if (id != NULL)
    ddsi_typeid_copy_impl (ti, id);
  xt_erased_ids_fini (&ids);
  return id != NULL ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER;
}

/* The literal of an enum at position N in the type object it was created
   from, and its flags in that type object, or if SORTED, at position N in
   the sorted copy with its flags there */
static const struct xt_enum_literal *xt_enum_received_literal (const struct xt_enum *e, uint32_t n, bool sorted, DDS_XTypes_EnumeratedLiteralFlag *flags)
{
  if (e->received_order == NULL || sorted)
  {
    *flags = e->literals.seq[n].flags;
    return &e->literals.seq[n];
  }
  const struct xt_enum_literal *l = &e->literals.seq[e->received_order[n]];
  *flags = l->flags;
  if (n == 0 && e->implicit_default)
    *flags &= (DDS_XTypes_EnumeratedLiteralFlag) ~DDS_XTypes_IS_DEFAULT;
  return l;
}

/* The flag of a bitmask at position N in the type object it was created
   from, or if SORTED, in the sorted copy */
static const struct xt_bitflag *xt_bitmask_received_flag (const struct xt_bitmask *b, uint32_t n, bool sorted)
{
  return &b->bitflags.seq[(b->received_order == NULL || sorted) ? n : b->received_order[n]];
}

/* Whether the struct or union flags of XT go in its minimal type object
   with only the extensibility. A minimal type object derived from a complete
   definition leaves out nestedness and the kind of automatic member ids, as
   idlc does: they do not affect assignability, and the minimal type object
   only holds what does. A minimal definition keeps the flags it came with,
   so that it reproduces the identifier it was received or registered with,
   also from peers and generated code that keep these flags. */
static bool xt_typeid_gen_mask_type_flags (const struct xt_typeid_gen_context *context, const struct xt_type *xt)
{
  return (context->erase & DDSI_XT_ERASE_TYPE_FLAGS) || xt->kind == DDSI_TYPEID_KIND_COMPLETE;
}

ddsrt_nonnull_all
static void xt_typeid_gen_emit_typeobject (struct xt_typeid_gen_context *context, const struct xt_type *xt, struct DDS_XTypes_TypeObject *to, ddsi_typeid_kind_t kind)
{
  assert (ddsi_xt_has_definition (xt));
  assert (!xt_typeid_gen_is_non_hash (context, xt));

  memset (to, 0, sizeof (*to));
  if (kind == DDSI_TYPEID_KIND_MINIMAL)
  {
    to->_d = DDS_XTypes_EK_MINIMAL;
    struct DDS_XTypes_MinimalTypeObject *mto = &to->_u.minimal;
    mto->_d = xt->_d;
    switch (xt->_d)
    {
      case DDS_XTypes_TK_ALIAS:
      {
        struct DDS_XTypes_MinimalAliasType *malias = &mto->_u.alias_type;
        malias->alias_flags = xt->_u.alias.flags;
        xt_typeid_gen_emit_typeid (context, &xt->_u.alias.related_type->xt, &malias->body.common.related_type, DDSI_TYPEID_KIND_MINIMAL);
        malias->body.common.related_flags = xt->_u.alias.related_flags;
        break;
      }
      case DDS_XTypes_TK_ANNOTATION:
        abort (); /* FIXME: not implemented */
        break;
      case DDS_XTypes_TK_STRUCTURE:
      {
        struct DDS_XTypes_MinimalStructType *mstruct = &mto->_u.struct_type;
        mstruct->struct_flags = xt->_u.structure.flags;
        if (xt_typeid_gen_mask_type_flags (context, xt))
          mstruct->struct_flags &= DDS_XTypes_TypeFlagMinimalMask;
        if (xt->_u.structure.base_type)
          xt_typeid_gen_emit_typeid (context, &xt->_u.structure.base_type->xt, &mstruct->header.base_type, DDSI_TYPEID_KIND_MINIMAL);
        mstruct->member_seq._buffer = ddsrt_malloc (xt->_u.structure.members.length * sizeof (*mstruct->member_seq._buffer));
        mstruct->member_seq._length = mstruct->member_seq._maximum = xt->_u.structure.members.length;
        mstruct->member_seq._release = true;
        for (uint32_t n = 0; n < xt->_u.structure.members.length; n++)
        {
          mstruct->member_seq._buffer[n].common.member_id = xt->_u.structure.members.seq[n].id;
          mstruct->member_seq._buffer[n].common.member_flags = xt->_u.structure.members.seq[n].flags;
          if (context->erase & DDSI_XT_ERASE_KEY_MU_FLAGS)
            mstruct->member_seq._buffer[n].common.member_flags &= (DDS_XTypes_StructMemberFlag) ~(DDS_XTypes_IS_KEY | DDS_XTypes_IS_MUST_UNDERSTAND);
          xt_typeid_gen_emit_typeid (context, &xt->_u.structure.members.seq[n].type->xt, &mstruct->member_seq._buffer[n].common.member_type_id, DDSI_TYPEID_KIND_MINIMAL);
          get_minimal_member_detail (&mstruct->member_seq._buffer[n].detail, &xt->_u.structure.members.seq[n].detail);
          if (context->erase & DDSI_XT_ERASE_MEMBER_NAMES)
            memset (mstruct->member_seq._buffer[n].detail.name_hash, 0, sizeof (mstruct->member_seq._buffer[n].detail.name_hash));
        }
        break;
      }
      case DDS_XTypes_TK_UNION:
      {
        struct DDS_XTypes_MinimalUnionType *munion = &mto->_u.union_type;
        munion->union_flags = xt->_u.union_type.flags;
        if (xt_typeid_gen_mask_type_flags (context, xt))
          munion->union_flags &= DDS_XTypes_TypeFlagMinimalMask;
        xt_typeid_gen_emit_typeid (context, &xt->_u.union_type.disc_type->xt, &munion->discriminator.common.type_id, DDSI_TYPEID_KIND_MINIMAL);
        munion->discriminator.common.member_flags = xt->_u.union_type.disc_flags;
        if (context->erase & DDSI_XT_ERASE_KEY_MU_FLAGS)
          munion->discriminator.common.member_flags &= (DDS_XTypes_UnionDiscriminatorFlag) ~(DDS_XTypes_IS_KEY | DDS_XTypes_IS_MUST_UNDERSTAND);
        munion->member_seq._buffer = ddsrt_malloc (xt->_u.union_type.members.length * sizeof (*munion->member_seq._buffer));
        munion->member_seq._length = munion->member_seq._maximum = xt->_u.union_type.members.length;
        munion->member_seq._release = true;
        for (uint32_t n = 0; n < xt->_u.union_type.members.length; n++)
        {
          munion->member_seq._buffer[n].common.member_id = xt->_u.union_type.members.seq[n].id;
          munion->member_seq._buffer[n].common.member_flags = xt->_u.union_type.members.seq[n].flags;
          xt_typeid_gen_emit_typeid (context, &xt->_u.union_type.members.seq[n].type->xt, &munion->member_seq._buffer[n].common.type_id, DDSI_TYPEID_KIND_MINIMAL);
          munion->member_seq._buffer[n].common.label_seq._length = xt->_u.union_type.members.seq[n].label_seq._length;
          /* Labels on the default member select the same member as the
             default does, so they can be left out */
          if ((context->erase & DDSI_XT_ERASE_DEFAULT_MEMBER_LABELS) && (xt->_u.union_type.members.seq[n].flags & DDS_XTypes_IS_DEFAULT))
            munion->member_seq._buffer[n].common.label_seq._length = 0;
          if (munion->member_seq._buffer[n].common.label_seq._length > 0) {
            munion->member_seq._buffer[n].common.label_seq._buffer =
              ddsrt_memdup (xt->_u.union_type.members.seq[n].label_seq._buffer,
                            xt->_u.union_type.members.seq[n].label_seq._length * sizeof (*xt->_u.union_type.members.seq[n].label_seq._buffer));
            munion->member_seq._buffer[n].common.label_seq._maximum = munion->member_seq._buffer[n].common.label_seq._length;
            munion->member_seq._buffer[n].common.label_seq._release = true;
            /* The labels of a member are a set: sort them as Annex B
               requires, whatever the order in the type */
            if (context->erase & DDSI_XT_ERASE_UNION_LABEL_ORDER)
              qsort (munion->member_seq._buffer[n].common.label_seq._buffer, munion->member_seq._buffer[n].common.label_seq._length,
                     sizeof (*munion->member_seq._buffer[n].common.label_seq._buffer), xt_union_stored_label_cmp);
          } else {
            munion->member_seq._buffer[n].common.label_seq._buffer = NULL;
            munion->member_seq._buffer[n].common.label_seq._release = false;
          }
          get_minimal_member_detail (&munion->member_seq._buffer[n].detail, &xt->_u.union_type.members.seq[n].detail);
          if (context->erase & DDSI_XT_ERASE_MEMBER_NAMES)
            memset (munion->member_seq._buffer[n].detail.name_hash, 0, sizeof (munion->member_seq._buffer[n].detail.name_hash));
        }
        break;
      }
      case DDS_XTypes_TK_BITSET:
      {
        struct DDS_XTypes_MinimalBitsetType *mbitset = &mto->_u.bitset_type;
        mbitset->bitset_flags = xt->_u.bitset.flags;
        mbitset->field_seq._length = mbitset->field_seq._maximum = xt->_u.bitset.fields.length;
        mbitset->field_seq._buffer = ddsrt_malloc (xt->_u.bitset.fields.length * sizeof (*mbitset->field_seq._buffer));
        mbitset->field_seq._release = true;
        for (uint32_t n = 0; n < xt->_u.bitset.fields.length; n++)
        {
          mbitset->field_seq._buffer[n].common.position = xt->_u.bitset.fields.seq[n].position;
          mbitset->field_seq._buffer[n].common.flags = xt->_u.bitset.fields.seq[n].flags;
          mbitset->field_seq._buffer[n].common.bitcount = xt->_u.bitset.fields.seq[n].bitcount;
          mbitset->field_seq._buffer[n].common.holder_type = xt->_u.bitset.fields.seq[n].holder_type;
          memcpy (mbitset->field_seq._buffer[n].name_hash, xt->_u.bitset.fields.seq[n].detail.name_hash, sizeof (mbitset->field_seq._buffer[n].name_hash));
        }
        break;
      }
      case DDS_XTypes_TK_SEQUENCE:
        xt_typeid_gen_emit_typeid (context, &xt->_u.seq.c.element_type->xt, &mto->_u.sequence_type.element.common.type, DDSI_TYPEID_KIND_MINIMAL);
        mto->_u.sequence_type.collection_flag = xt->_u.seq.c.flags;
        mto->_u.sequence_type.element.common.element_flags = xt->_u.seq.c.element_flags;
        mto->_u.sequence_type.header.common.bound = xt->_u.seq.bound;
        break;
      case DDS_XTypes_TK_ARRAY:
        xt_typeid_gen_emit_typeid (context, &xt->_u.array.c.element_type->xt, &mto->_u.array_type.element.common.type, DDSI_TYPEID_KIND_MINIMAL);
        mto->_u.array_type.collection_flag = xt->_u.array.c.flags;
        mto->_u.array_type.element.common.element_flags = xt->_u.array.c.element_flags;
        xt_lbounds_dup (&mto->_u.array_type.header.common.bound_seq, &xt->_u.array.bounds);
        break;
      case DDS_XTypes_TK_MAP:
        xt_typeid_gen_emit_typeid (context, &xt->_u.map.c.element_type->xt, &mto->_u.map_type.element.common.type, DDSI_TYPEID_KIND_MINIMAL);
        mto->_u.map_type.collection_flag = xt->_u.map.c.flags;
        mto->_u.map_type.element.common.element_flags = xt->_u.map.c.element_flags;
        xt_typeid_gen_emit_typeid (context, &xt->_u.map.key_type->xt, &mto->_u.map_type.key.common.type, DDSI_TYPEID_KIND_MINIMAL);
        mto->_u.map_type.key.common.element_flags = xt->_u.map.key_flags;
        mto->_u.map_type.header.common.bound = xt->_u.map.bound;
        break;
      case DDS_XTypes_TK_ENUM:
      {
        struct DDS_XTypes_MinimalEnumeratedType *menum = &mto->_u.enumerated_type;
        menum->enum_flags = xt->_u.enum_type.flags;
        menum->header.common.bit_bound = xt->_u.enum_type.bit_bound;
        menum->literal_seq._length = menum->literal_seq._maximum = xt->_u.enum_type.literals.length;
        menum->literal_seq._buffer = ddsrt_malloc (xt->_u.enum_type.literals.length * sizeof (*menum->literal_seq._buffer));
        menum->literal_seq._release = true;
        for (uint32_t n = 0; n < xt->_u.enum_type.literals.length; n++)
        {
          const struct xt_enum_literal *l = xt_enum_received_literal (&xt->_u.enum_type, n, context->sorted_copy_memo != NULL, &menum->literal_seq._buffer[n].common.flags);
          menum->literal_seq._buffer[n].common.value = l->value;
          get_minimal_member_detail (&menum->literal_seq._buffer[n].detail, &l->detail);
        }
        break;
      }
      case DDS_XTypes_TK_BITMASK:
      {
        struct DDS_XTypes_MinimalBitmaskType *mbitmask = &mto->_u.bitmask_type;
        mbitmask->bitmask_flags = xt->_u.bitmask.flags;
        mbitmask->header.common.bit_bound = xt->_u.bitmask.bit_bound;
        mbitmask->flag_seq._length = mbitmask->flag_seq._maximum = xt->_u.bitmask.bitflags.length;
        mbitmask->flag_seq._buffer = ddsrt_malloc (xt->_u.bitmask.bitflags.length * sizeof (*mbitmask->flag_seq._buffer));
        mbitmask->flag_seq._release = true;
        for (uint32_t n = 0; n < xt->_u.bitmask.bitflags.length; n++)
        {
          const struct xt_bitflag *f = xt_bitmask_received_flag (&xt->_u.bitmask, n, context->sorted_copy_memo != NULL);
          mbitmask->flag_seq._buffer[n].common.position = f->position;
          mbitmask->flag_seq._buffer[n].common.flags = f->flags;
          get_minimal_member_detail (&mbitmask->flag_seq._buffer[n].detail, &f->detail);
        }
        break;
      }
      default:
        abort (); /* not supported */
        break;
    }
  }
  else
  {
    assert (xt->kind == DDSI_TYPEID_KIND_COMPLETE);
    to->_d = DDS_XTypes_EK_COMPLETE;
    struct DDS_XTypes_CompleteTypeObject *cto = &to->_u.complete;
    cto->_d = xt->_d;
    switch (xt->_d)
    {
      case DDS_XTypes_TK_ALIAS:
      {
        struct DDS_XTypes_CompleteAliasType *calias = &cto->_u.alias_type;
        calias->alias_flags = xt->_u.alias.flags;
        get_type_detail (&calias->header.detail, &xt->_u.alias.detail);
        xt_typeid_gen_emit_typeid (context, &xt->_u.alias.related_type->xt, &calias->body.common.related_type, DDSI_TYPEID_KIND_COMPLETE);
        calias->body.common.related_flags = xt->_u.alias.related_flags;
        break;
      }
      case DDS_XTypes_TK_ANNOTATION:
        abort (); /* FIXME: not implemented */
        break;
      case DDS_XTypes_TK_STRUCTURE:
      {
        struct DDS_XTypes_CompleteStructType *cstruct = &cto->_u.struct_type;
        cstruct->struct_flags = xt->_u.structure.flags;
        if (xt->_u.structure.base_type)
          xt_typeid_gen_emit_typeid (context, &xt->_u.structure.base_type->xt, &cstruct->header.base_type, DDSI_TYPEID_KIND_COMPLETE);

        get_type_detail (&cstruct->header.detail, &xt->_u.structure.detail);
        cstruct->member_seq._buffer = ddsrt_malloc (xt->_u.structure.members.length * sizeof (*cstruct->member_seq._buffer));
        cstruct->member_seq._length = cstruct->member_seq._maximum = xt->_u.structure.members.length;
        cstruct->member_seq._release = true;
        for (uint32_t n = 0; n < xt->_u.structure.members.length; n++)
        {
          cstruct->member_seq._buffer[n].common.member_id = xt->_u.structure.members.seq[n].id;
          cstruct->member_seq._buffer[n].common.member_flags = xt->_u.structure.members.seq[n].flags;
          xt_typeid_gen_emit_typeid (context, &xt->_u.structure.members.seq[n].type->xt, &cstruct->member_seq._buffer[n].common.member_type_id, DDSI_TYPEID_KIND_COMPLETE);
          get_member_detail (&cstruct->member_seq._buffer[n].detail, &xt->_u.structure.members.seq[n].detail);
        }
        break;
      }
      case DDS_XTypes_TK_UNION:
      {
        struct DDS_XTypes_CompleteUnionType *cunion = &cto->_u.union_type;
        cunion->union_flags = xt->_u.union_type.flags;
        get_type_detail (&cunion->header.detail, &xt->_u.union_type.detail);
        xt_typeid_gen_emit_typeid (context, &xt->_u.union_type.disc_type->xt, &cunion->discriminator.common.type_id, DDSI_TYPEID_KIND_COMPLETE);
        cunion->discriminator.common.member_flags = xt->_u.union_type.disc_flags;
        if (xt->_u.union_type.disc_annotations.ann_builtin)
        {
          cunion->discriminator.ann_builtin = ddsrt_calloc (1, sizeof (*cunion->discriminator.ann_builtin));
          DDS_XTypes_AppliedBuiltinTypeAnnotations_copy (cunion->discriminator.ann_builtin, xt->_u.union_type.disc_annotations.ann_builtin);
        }
        if (xt->_u.union_type.disc_annotations.ann_custom)
        {
          cunion->discriminator.ann_custom = ddsrt_calloc (1, sizeof (*cunion->discriminator.ann_custom));
          DDS_XTypes_AppliedAnnotationSeq_copy (cunion->discriminator.ann_custom, xt->_u.union_type.disc_annotations.ann_custom);
        }
        cunion->member_seq._buffer = ddsrt_malloc (xt->_u.union_type.members.length * sizeof (*cunion->member_seq._buffer));
        cunion->member_seq._length = cunion->member_seq._maximum = xt->_u.union_type.members.length;
        cunion->member_seq._release = true;
        for (uint32_t n = 0; n < xt->_u.union_type.members.length; n++)
        {
          cunion->member_seq._buffer[n].common.member_id = xt->_u.union_type.members.seq[n].id;
          cunion->member_seq._buffer[n].common.member_flags = xt->_u.union_type.members.seq[n].flags;
          xt_typeid_gen_emit_typeid (context, &xt->_u.union_type.members.seq[n].type->xt, &cunion->member_seq._buffer[n].common.type_id, DDSI_TYPEID_KIND_COMPLETE);
          cunion->member_seq._buffer[n].common.label_seq._length = xt->_u.union_type.members.seq[n].label_seq._length;
          if (cunion->member_seq._buffer[n].common.label_seq._length > 0) {
            cunion->member_seq._buffer[n].common.label_seq._buffer =
              ddsrt_memdup (xt->_u.union_type.members.seq[n].label_seq._buffer,
                            xt->_u.union_type.members.seq[n].label_seq._length * sizeof (*xt->_u.union_type.members.seq[n].label_seq._buffer));
            cunion->member_seq._buffer[n].common.label_seq._maximum = cunion->member_seq._buffer[n].common.label_seq._length;
            cunion->member_seq._buffer[n].common.label_seq._release = true;
          } else {
            cunion->member_seq._buffer[n].common.label_seq._buffer = NULL;
            cunion->member_seq._buffer[n].common.label_seq._release = false;
          }
          get_member_detail (&cunion->member_seq._buffer[n].detail, &xt->_u.union_type.members.seq[n].detail);
        }
        break;
      }
      case DDS_XTypes_TK_BITSET:
      {
        struct DDS_XTypes_CompleteBitsetType *cbitset = &cto->_u.bitset_type;
        cbitset->bitset_flags = xt->_u.bitset.flags;
        get_type_detail (&cbitset->header.detail, &xt->_u.bitset.detail);
        cbitset->field_seq._length = cbitset->field_seq._maximum = xt->_u.bitset.fields.length;
        cbitset->field_seq._buffer = ddsrt_malloc (xt->_u.bitset.fields.length * sizeof (*cbitset->field_seq._buffer));
        cbitset->field_seq._release = true;
        for (uint32_t n = 0; n < xt->_u.bitset.fields.length; n++)
        {
          cbitset->field_seq._buffer[n].common.position = xt->_u.bitset.fields.seq[n].position;
          cbitset->field_seq._buffer[n].common.flags = xt->_u.bitset.fields.seq[n].flags;
          cbitset->field_seq._buffer[n].common.bitcount = xt->_u.bitset.fields.seq[n].bitcount;
          cbitset->field_seq._buffer[n].common.holder_type = xt->_u.bitset.fields.seq[n].holder_type;
          get_member_detail (&cbitset->field_seq._buffer[n].detail, &xt->_u.bitset.fields.seq[n].detail);
        }
        break;
      }
      case DDS_XTypes_TK_SEQUENCE:
        xt_typeid_gen_emit_typeid (context, &xt->_u.seq.c.element_type->xt, &cto->_u.sequence_type.element.common.type, DDSI_TYPEID_KIND_COMPLETE);
        cto->_u.sequence_type.collection_flag = xt->_u.seq.c.flags;
        cto->_u.sequence_type.header.common.bound = xt->_u.seq.bound;
        cto->_u.sequence_type.header.detail = ddsrt_calloc (1, sizeof (*cto->_u.sequence_type.header.detail));
        get_type_detail (cto->_u.sequence_type.header.detail, &xt->_u.seq.c.detail);
        cto->_u.sequence_type.element.common.element_flags = xt->_u.seq.c.element_flags;
        get_element_detail (&cto->_u.sequence_type.element.detail, &xt->_u.seq.c.element_annotations);
        break;
      case DDS_XTypes_TK_ARRAY:
        xt_typeid_gen_emit_typeid (context, &xt->_u.array.c.element_type->xt, &cto->_u.array_type.element.common.type, DDSI_TYPEID_KIND_COMPLETE);
        cto->_u.array_type.element.common.element_flags = xt->_u.array.c.element_flags;
        xt_lbounds_dup (&cto->_u.array_type.header.common.bound_seq, &xt->_u.array.bounds);
        get_type_detail (&cto->_u.array_type.header.detail, &xt->_u.array.c.detail);
        get_element_detail (&cto->_u.array_type.element.detail, &xt->_u.array.c.element_annotations);
        break;
      case DDS_XTypes_TK_MAP:
        xt_typeid_gen_emit_typeid (context, &xt->_u.map.c.element_type->xt, &cto->_u.map_type.element.common.type, DDSI_TYPEID_KIND_COMPLETE);
        cto->_u.map_type.element.common.element_flags = xt->_u.map.c.element_flags;
        xt_typeid_gen_emit_typeid (context, &xt->_u.map.key_type->xt, &cto->_u.map_type.key.common.type, DDSI_TYPEID_KIND_COMPLETE);
        cto->_u.map_type.key.common.element_flags = xt->_u.map.key_flags;
        cto->_u.map_type.header.common.bound = xt->_u.map.bound;
        cto->_u.map_type.header.detail = ddsrt_calloc (1, sizeof (*cto->_u.map_type.header.detail));
        get_type_detail (cto->_u.map_type.header.detail, &xt->_u.map.c.detail);
        get_element_detail (&cto->_u.map_type.element.detail, &xt->_u.map.c.element_annotations);
        get_element_detail (&cto->_u.map_type.key.detail, &xt->_u.map.key_annotations);
        break;
      case DDS_XTypes_TK_ENUM:
      {
        struct DDS_XTypes_CompleteEnumeratedType *cenum = &cto->_u.enumerated_type;
        get_type_detail (&cenum->header.detail, &xt->_u.enum_type.detail);
        cenum->enum_flags = xt->_u.enum_type.flags;
        cenum->header.common.bit_bound = xt->_u.enum_type.bit_bound;
        cenum->literal_seq._length = cenum->literal_seq._maximum = xt->_u.enum_type.literals.length;
        cenum->literal_seq._buffer = ddsrt_malloc (xt->_u.enum_type.literals.length * sizeof (*cenum->literal_seq._buffer));
        cenum->literal_seq._release = true;
        for (uint32_t n = 0; n < xt->_u.enum_type.literals.length; n++)
        {
          const struct xt_enum_literal *l = xt_enum_received_literal (&xt->_u.enum_type, n, context->sorted_copy_memo != NULL, &cenum->literal_seq._buffer[n].common.flags);
          cenum->literal_seq._buffer[n].common.value = l->value;
          get_member_detail (&cenum->literal_seq._buffer[n].detail, &l->detail);
        }
        break;
      }
      case DDS_XTypes_TK_BITMASK:
      {
        struct DDS_XTypes_CompleteBitmaskType *cbitmask = &cto->_u.bitmask_type;
        get_type_detail (&cbitmask->header.detail, &xt->_u.bitmask.detail);
        cbitmask->bitmask_flags = xt->_u.bitmask.flags;
        cbitmask->header.common.bit_bound = xt->_u.bitmask.bit_bound;
        cbitmask->flag_seq._length = cbitmask->flag_seq._maximum = xt->_u.bitmask.bitflags.length;
        cbitmask->flag_seq._buffer = ddsrt_malloc (xt->_u.bitmask.bitflags.length * sizeof (*cbitmask->flag_seq._buffer));
        cbitmask->flag_seq._release = true;
        for (uint32_t n = 0; n < xt->_u.bitmask.bitflags.length; n++)
        {
          const struct xt_bitflag *f = xt_bitmask_received_flag (&xt->_u.bitmask, n, context->sorted_copy_memo != NULL);
          cbitmask->flag_seq._buffer[n].common.position = f->position;
          cbitmask->flag_seq._buffer[n].common.flags = f->flags;
          get_member_detail (&cbitmask->flag_seq._buffer[n].detail, &f->detail);
        }
        break;
      }
      default:
        abort (); /* not supported */
        break;
    }
  }
}

ddsrt_nonnull_all
void ddsi_xt_get_typeobject_kind_impl (const struct xt_type *xt, struct DDS_XTypes_TypeObject *to, ddsi_typeid_kind_t kind)
{
  struct xt_typeid_gen_context context;
  if (xt_typeid_gen_context_init (&context, xt, kind, false, NULL) == DDS_RETCODE_OK &&
      xt_typeid_gen_finalize_sccs (&context) != DDS_RETCODE_OK)
    abort ();
  xt_typeid_gen_emit_typeobject (&context, xt, to, kind);
  xt_typeid_gen_context_fini (&context);
}

ddsrt_nonnull_all
void ddsi_xt_get_typeobject_impl (const struct xt_type *xt, struct DDS_XTypes_TypeObject *to)
{
  ddsi_xt_get_typeobject_kind_impl (xt, to, xt->kind);
}

ddsrt_nonnull_all
void ddsi_xt_get_typeobject (const struct xt_type *xt, ddsi_typeobj_t *to)
{
  ddsi_xt_get_typeobject_impl (xt, &to->x);
}
