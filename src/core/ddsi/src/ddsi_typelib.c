// Copyright(c) 2006 to 2023 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#include "dds/features.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "dds/ddsrt/heap.h"
#include "dds/ddsrt/hopscotch.h"
#include "dds/ddsrt/mh3.h"
#include "dds/ddsrt/string.h"
#include "dds/ddsi/ddsi_domaingv.h"
#include "dds/ddsi/ddsi_log.h"
#include "dds/ddsi/ddsi_sertype.h"
#include "dds/ddsi/ddsi_xt_typemap.h"
#include "ddsi__entity.h"
#include "ddsi__endpoint_match.h"
#include "ddsi__misc.h"
#include "ddsi__thread.h"
#include "ddsi__entity_index.h"
#include "ddsi__xt_impl.h"
#include "ddsi__typelookup.h"
#include "ddsi__serdata_cdr.h"
#include "ddsi__list_tmpl.h"
#include "ddsi__topic.h"
#include "ddsi__typelib.h"
#include "ddsi__typewrap.h"
#include "dds/cdr/dds_cdrstream.h"
#include "dds/ddsc/dds_public_impl.h"

DDSI_LIST_DECLS_TMPL(static, ddsi_type_proxy_guid_list, ddsi_guid_t, ddsrt_attribute_unused)
DDSI_LIST_CODE_TMPL(static, ddsi_type_proxy_guid_list, ddsi_guid_t, ddsi_nullguid, ddsrt_malloc, ddsrt_free)

static int ddsi_type_compare_wrap (const void *type_a, const void *type_b);
const ddsrt_avl_treedef_t ddsi_typelib_treedef = DDSRT_AVL_TREEDEF_INITIALIZER (offsetof (struct ddsi_type, avl_node), 0, ddsi_type_compare_wrap, 0);

static int ddsi_typeid_compare_src_dep (const void *typedep_a, const void *typedep_b);
static int ddsi_typeid_compare_dep_src (const void *typedep_a, const void *typedep_b);
const ddsrt_avl_treedef_t ddsi_typedeps_treedef = DDSRT_AVL_TREEDEF_INITIALIZER (offsetof (struct ddsi_type_dep, src_avl_node), 0, ddsi_typeid_compare_src_dep, 0);
const ddsrt_avl_treedef_t ddsi_typedeps_reverse_treedef = DDSRT_AVL_TREEDEF_INITIALIZER (offsetof (struct ddsi_type_dep, dep_avl_node), 0, ddsi_typeid_compare_dep_src, 0);

// Some tests check the type library, on Windows exporting the corresponding tree
// definitions is a pain, so provide a set of accessor functions.
const ddsrt_avl_treedef_t *ddsi_get_typelib_treedef (void) { return &ddsi_typelib_treedef; }
const ddsrt_avl_treedef_t *ddsi_get_typedeps_treedef (void) { return &ddsi_typedeps_treedef; }
const ddsrt_avl_treedef_t *ddsi_get_typedeps_reverse_treedef (void) { return &ddsi_typedeps_reverse_treedef; }

#ifndef NDEBUG
void ddsi_typelib_dump_if_not_empty (struct ddsi_domaingv *gv)
{
  if (ddsrt_avl_is_empty (&gv->typelib))
    return;

  GVERROR ("typelib not empty at shutdown:\n");
  ddsrt_avl_iter_t it;
  for (struct ddsi_type *type = ddsrt_avl_iter_first (&ddsi_typelib_treedef, &gv->typelib, &it);
       type != NULL; type = ddsrt_avl_iter_next (&it))
  {
    if (type->scc)
      GVERROR ("  type=%p state=%d kind=%d refc=%"PRIu32" scc=%p scc_refc=%"PRIu32" active=%d freeing=%d nwire=%"PRIu32" ntypes=%"PRIu32" generated_minimal_ref=%p\n",
               (void *) type, type->state, type->xt.id.x._d, type->refc, (void *) type->scc,
               type->scc->refc, type->scc->active, type->scc->freeing,
               type->scc->n_wire_types, type->scc->n_types,
               (void *) type->scc->generated_minimal_ref);
    else
      GVERROR ("  type=%p state=%d kind=%d refc=%"PRIu32" scc=%p\n",
               (void *) type, type->state, type->xt.id.x._d, type->refc, (void *) type->scc);
  }
}
#endif

static const char *type_state_str (enum ddsi_type_state state)
{
  switch (state)
  {
    case DDSI_TYPE_UNRESOLVED: return "UNRESOLVED";
    case DDSI_TYPE_REQUESTED: return "REQUESTED";
    case DDSI_TYPE_PARTIAL_RESOLVED: return "PARTIAL_RESOLVED";
    case DDSI_TYPE_RESOLVED: return "RESOLVED";
    case DDSI_TYPE_INVALID: return "INVALID";
    case DDSI_TYPE_CONSTRUCTING: return "CONSTRUCTING";
    case DDSI_TYPE_COMPLETING: return "COMPLETING";
    case DDSI_TYPE_REPLACED: return "REPLACED";
  }
  return "UNKNOWN";
}

struct typelib_trace_typeid_str {
  char str[96];
};

static const char *typelib_trace_scc_kind_str (uint8_t kind)
{
  switch (kind)
  {
    case DDS_XTypes_EK_MINIMAL: return "MINIMAL";
    case DDS_XTypes_EK_COMPLETE: return "COMPLETE";
    default: return "INVALID";
  }
}

static char *typelib_trace_make_typeid_str (struct typelib_trace_typeid_str *buf, const struct DDS_XTypes_TypeIdentifier *type_id)
{
  if (type_id->_d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
  {
    const struct DDS_XTypes_StronglyConnectedComponentId *id = &type_id->_u.sc_component_id;
    const unsigned char *hash = id->sc_component_id._u.hash;
    snprintf (buf->str, sizeof (buf->str),
              "[SCC %s len=%d idx=%d %02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x]",
              typelib_trace_scc_kind_str (id->sc_component_id._d),
              (int) id->scc_length, (int) id->scc_index,
              hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6],
              hash[7], hash[8], hash[9], hash[10], hash[11], hash[12], hash[13]);
    return buf->str;
  }
  else
  {
    struct ddsi_typeid_str tistr;
    snprintf (buf->str, sizeof (buf->str), "%s", ddsi_make_typeid_str_impl (&tistr, type_id));
    return buf->str;
  }
}

#define TYPELIB_TRACE(...) do { \
    struct typelib_trace_typeid_str tistr; \
    (void) tistr; \
    DDS_CLOG (DDS_LC_TYPELIB, &gv->logconfig, __VA_ARGS__); \
  } while (0)
#define TYPELIB_IMPORT_TRACE(...) TYPELIB_TRACE ("import: " __VA_ARGS__)

struct ddsi_type_visit_node {
  const struct ddsi_type *type;
};

static uint32_t ddsi_type_visit_node_hash (const void *vnode)
{
  const struct ddsi_type_visit_node *node = vnode;
  const uintptr_t x = (uintptr_t) node->type;
  return ddsrt_mh3 (&x, sizeof (x), 0);
}

static bool ddsi_type_visit_node_equal (const void *vnode_a, const void *vnode_b)
{
  const struct ddsi_type_visit_node *a = vnode_a;
  const struct ddsi_type_visit_node *b = vnode_b;
  return a->type == b->type;
}

static void ddsi_type_visit_node_free (void *vnode, void *arg)
{
  (void) arg;
  ddsrt_free (vnode);
}

bool ddsi_type_visit_seen (struct ddsrt_hh *visited, const struct ddsi_type *type)
{
  const struct ddsi_type_visit_node templ = { .type = type };
  if (ddsrt_hh_lookup (visited, &templ) != NULL)
    return true;

  struct ddsi_type_visit_node *node = ddsrt_malloc (sizeof (*node));
  node->type = type;
  ddsrt_hh_add_absent (visited, node);
  return false;
}

struct ddsrt_hh *ddsi_type_visit_new (void)
{
  return ddsrt_hh_new (1, ddsi_type_visit_node_hash, ddsi_type_visit_node_equal);
}

void ddsi_type_visit_free (struct ddsrt_hh *visited)
{
  ddsrt_hh_enum (visited, ddsi_type_visit_node_free, NULL);
  ddsrt_hh_free (visited);
}

bool ddsi_typeinfo_equal (const ddsi_typeinfo_t *a, const ddsi_typeinfo_t *b, enum ddsi_type_include_deps deps)
{
  if (a == NULL || b == NULL)
    return a == b;
  return ddsi_type_id_with_deps_equal (&a->x.minimal, &b->x.minimal, deps) && ddsi_type_id_with_deps_equal (&a->x.complete, &b->x.complete, deps);
}

ddsi_typeinfo_t * ddsi_typeinfo_dup (const ddsi_typeinfo_t *src)
{
  ddsi_typeinfo_t *dst = ddsrt_calloc (1, sizeof (*dst));
  ddsi_typeid_copy_impl (&dst->x.minimal.typeid_with_size.type_id, &src->x.minimal.typeid_with_size.type_id);
  dst->x.minimal.dependent_typeid_count = src->x.minimal.dependent_typeid_count;
  dst->x.minimal.dependent_typeids._length = dst->x.minimal.dependent_typeids._maximum = src->x.minimal.dependent_typeids._length;
  if (dst->x.minimal.dependent_typeids._length > 0)
  {
    dst->x.minimal.dependent_typeids._release = true;
    dst->x.minimal.dependent_typeids._buffer = ddsrt_calloc (dst->x.minimal.dependent_typeids._length, sizeof (*dst->x.minimal.dependent_typeids._buffer));
    for (uint32_t n = 0; n < dst->x.minimal.dependent_typeids._length; n++)
    {
      ddsi_typeid_copy_impl (&dst->x.minimal.dependent_typeids._buffer[n].type_id, &src->x.minimal.dependent_typeids._buffer[n].type_id);
      dst->x.minimal.dependent_typeids._buffer[n].typeobject_serialized_size = src->x.minimal.dependent_typeids._buffer[n].typeobject_serialized_size;
    }
  }

  ddsi_typeid_copy_impl (&dst->x.complete.typeid_with_size.type_id, &src->x.complete.typeid_with_size.type_id);
  dst->x.complete.dependent_typeid_count = src->x.complete.dependent_typeid_count;
  dst->x.complete.dependent_typeids._length = dst->x.complete.dependent_typeids._maximum = src->x.complete.dependent_typeids._length;
  if (dst->x.complete.dependent_typeids._length > 0)
  {
    dst->x.complete.dependent_typeids._release = true;
    dst->x.complete.dependent_typeids._buffer = ddsrt_calloc (dst->x.complete.dependent_typeids._length, sizeof (*dst->x.complete.dependent_typeids._buffer));
    for (uint32_t n = 0; n < dst->x.complete.dependent_typeids._length; n++)
    {
      ddsi_typeid_copy_impl (&dst->x.complete.dependent_typeids._buffer[n].type_id, &src->x.complete.dependent_typeids._buffer[n].type_id);
      dst->x.complete.dependent_typeids._buffer[n].typeobject_serialized_size = src->x.complete.dependent_typeids._buffer[n].typeobject_serialized_size;
    }
  }

  return dst;
}

ddsi_typeinfo_t *ddsi_typeinfo_deser (const unsigned char *data, uint32_t sz)
{
  unsigned char *data_norm;
  uint32_t srcoff = 0;

  if (sz == 0 || data == NULL)
    return NULL;

  /* Type objects are stored as a LE serialized CDR blob in the topic descriptor */
  DDSRT_WARNING_MSVC_OFF(6326)
  bool bswap = (DDSRT_ENDIAN != DDSRT_LITTLE_ENDIAN);
  DDSRT_WARNING_MSVC_ON(6326)
  data_norm = ddsrt_memdup (data, sz);
  dds_istream_t is;
  if (dds_stream_normalize_xcdr2_data_to_istream (&is, (char *) data_norm, &srcoff, sz, bswap, DDS_XTypes_TypeInformation_desc.m_ops) != DDS_STREAM_NORMALIZE_SUCCESS)
  {
    ddsrt_free (data_norm);
    return NULL;
  }

  ddsi_typeinfo_t *typeinfo = ddsrt_calloc (1, sizeof (*typeinfo));
  dds_stream_read (&is, (void *) typeinfo, &dds_cdrstream_default_allocator, DDS_XTypes_TypeInformation_desc.m_ops);
  ddsrt_free (data_norm);
  return typeinfo;
}

ddsi_typeid_t *ddsi_typeinfo_typeid (const ddsi_typeinfo_t *type_info, ddsi_typeid_kind_t kind)
{
  ddsi_typeid_t *type_id = NULL;
  if (kind == DDSI_TYPEID_KIND_MINIMAL && !ddsi_typeid_is_none (ddsi_typeinfo_minimal_typeid (type_info)))
    type_id = ddsi_typeid_dup (ddsi_typeinfo_minimal_typeid (type_info));
  else if (!ddsi_typeid_is_none (ddsi_typeinfo_complete_typeid (type_info)))
    type_id = ddsi_typeid_dup (ddsi_typeinfo_complete_typeid (type_info));
  return type_id;
}

void ddsi_typeinfo_fini (ddsi_typeinfo_t *typeinfo)
{
  dds_stream_free_sample (typeinfo, &dds_cdrstream_default_allocator, DDS_XTypes_TypeInformation_desc.m_ops);
}

void ddsi_typeinfo_free (ddsi_typeinfo_t *typeinfo)
{
  ddsi_typeinfo_fini (typeinfo);
  ddsrt_free (typeinfo);
}

const ddsi_typeid_t *ddsi_typeinfo_minimal_typeid (const ddsi_typeinfo_t *typeinfo)
{
  if (typeinfo == NULL)
    return NULL;
  return (const ddsi_typeid_t *) &typeinfo->x.minimal.typeid_with_size.type_id;
}

const ddsi_typeid_t *ddsi_typeinfo_complete_typeid (const ddsi_typeinfo_t *typeinfo)
{
  if (typeinfo == NULL)
    return NULL;
  return (const ddsi_typeid_t *) &typeinfo->x.complete.typeid_with_size.type_id;
}

static bool typeinfo_dependent_typeids_valid (const struct DDS_XTypes_TypeIdentifierWithDependencies *t, ddsi_typeid_kind_t kind)
{
  // A count of -1 means the number of dependencies is not provided.  The list may
  // still contain some of them, its length is limited by the count only if there is
  // one (DDS XTypes 1.3 7.6.3.2.1).  The entries themselves are never exempt from
  // the checks.
  if (t->dependent_typeid_count < -1 ||
      t->dependent_typeids._length > INT32_MAX ||
      (t->dependent_typeids._length > 0 && t->dependent_typeids._buffer == NULL))
    return false;
  if (t->dependent_typeid_count >= 0 && t->dependent_typeid_count < (int32_t) t->dependent_typeids._length)
    return false;
  for (uint32_t n = 0; n < t->dependent_typeids._length; n++)
  {
    if (ddsi_typeid_kind ((const ddsi_typeid_t *) &t->dependent_typeids._buffer[n].type_id) != kind
        || t->dependent_typeids._buffer[n].typeobject_serialized_size == 0)
      return false;
  }
  return true;
}

bool ddsi_typeinfo_present (const ddsi_typeinfo_t *typeinfo)
{
  const ddsi_typeid_t *tid_min = ddsi_typeinfo_minimal_typeid (typeinfo), *tid_compl = ddsi_typeinfo_complete_typeid (typeinfo);
  return !ddsi_typeid_is_none (tid_min) || !ddsi_typeid_is_none (tid_compl);
}

bool ddsi_typeinfo_valid (const ddsi_typeinfo_t *typeinfo)
{
  const ddsi_typeid_t *tid_min = ddsi_typeinfo_minimal_typeid (typeinfo);
  const ddsi_typeid_t *tid_compl = ddsi_typeinfo_complete_typeid (typeinfo);
  // Based on DDS XTypes 1.3 7.6.3.2.1, one would think the minimal/complete part may contain
  // only MINIMAL/COMPLETE hash identifiers. However, it also says:
  //
  //   The TypeIdentifiers included in the TypeInformation shall include only direct HASH
  //   TypeIdentifiers (see Clause 7.3.4.6.3). In addition it shall not contain individual
  //   type identifiers for types belonging to Strongly Connected Component (i.e. those
  //   with discriminator TI_STRONG_COMPONENT), instead it shall include the identifier
  //   of the whole Strongly-Connected Component (SCCIdentifier, see Clause 7.3.4.9.3).
  //
  // which suggests we should also allow TI_STRONG_COMPONENT.  The equivalence kind in
  // the SCC identifier tells us whether it belongs in the minimal or complete half.
  return (ddsi_typeid_kind (tid_min) == DDSI_TYPEID_KIND_MINIMAL && ddsi_typeid_kind (tid_compl) == DDSI_TYPEID_KIND_COMPLETE &&
          typeinfo_dependent_typeids_valid (&typeinfo->x.minimal, DDSI_TYPEID_KIND_MINIMAL) &&
          typeinfo_dependent_typeids_valid (&typeinfo->x.complete, DDSI_TYPEID_KIND_COMPLETE));
}

static const dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair *typemap_typeobj_pairseq (const ddsi_typemap_t *tmap, const struct DDS_XTypes_TypeIdentifier *type_id)
{
  assert (type_id);
  assert (tmap);
  if (!ddsi_typeid_is_hash_impl (type_id))
    return NULL;
  const bool is_minimal = ddsi_typeid_is_minimal_impl (type_id) ||
    (type_id->_d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT &&
     type_id->_u.sc_component_id.sc_component_id._d == DDS_XTypes_EK_MINIMAL);
  return is_minimal ?
    &tmap->x.identifier_object_pair_minimal : &tmap->x.identifier_object_pair_complete;
}

const struct DDS_XTypes_TypeObject * ddsi_typemap_typeobj (const ddsi_typemap_t *tmap, const struct DDS_XTypes_TypeIdentifier *type_id)
{
  const dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair *list = typemap_typeobj_pairseq (tmap, type_id);
  if (list == NULL)
    return NULL;
  for (uint32_t i = 0; i < list->_length; i++)
  {
    DDS_XTypes_TypeIdentifierTypeObjectPair *pair = &list->_buffer[i];
    if (!ddsi_typeid_compare_impl (type_id, &pair->type_identifier))
      return &pair->type_object;
  }
  return NULL;
}

const char * ddsi_typemap_get_type_name (const ddsi_typemap_t *typemap, const ddsi_typeid_t *type_id)
{
  const struct DDS_XTypes_TypeObject *type_obj = ddsi_typemap_typeobj (typemap, &type_id->x);
  if (type_obj == NULL)
    return NULL;
  return ddsi_typeobj_get_type_name_impl (type_obj);
}

ddsi_typemap_t *ddsi_typemap_deser (const unsigned char *data, uint32_t sz)
{
  unsigned char *data_norm;
  uint32_t srcoff = 0;

  if (sz == 0 || data == NULL)
    return NULL;

  DDSRT_WARNING_MSVC_OFF(6326)
  bool bswap = (DDSRT_ENDIAN != DDSRT_LITTLE_ENDIAN);
  DDSRT_WARNING_MSVC_ON(6326)
  data_norm = ddsrt_memdup (data, sz);
  dds_istream_t is;
  if (dds_stream_normalize_xcdr2_data_to_istream (&is, (char *) data_norm, &srcoff, sz, bswap, DDS_XTypes_TypeMapping_desc.m_ops) != DDS_STREAM_NORMALIZE_SUCCESS)
  {
    ddsrt_free (data_norm);
    return NULL;
  }

  ddsi_typemap_t *typemap = ddsrt_calloc (1, sizeof (*typemap));
  dds_stream_read (&is, (void *) typemap, &dds_cdrstream_default_allocator, DDS_XTypes_TypeMapping_desc.m_ops);
  ddsrt_free (data_norm);
  return typemap;
}

void ddsi_typemap_fini (ddsi_typemap_t *typemap)
{
  dds_stream_free_sample (typemap, &dds_cdrstream_default_allocator, DDS_XTypes_TypeMapping_desc.m_ops);
}

/* Serializes a type object, which may nest deeper than samples may: that
   of a type of the maximum nesting depth with plain collections nests about
   twice as deep (see DDS_STREAM_NORMALIZE_PRIVATE_FLAG_TYPE_DATA), so not
   with the limit of dds_stream_write_sample */
static bool typeobj_ser (dds_ostream_t *os, const struct DDS_XTypes_TypeObject *obj)
{
  const struct dds_cdrstream_desc *desc = &DDS_XTypes_TypeObject_cdrstream_desc;
  return dds_stream_write_with_mid (os, &dds_cdrstream_default_allocator, &desc->member_ids, (const char *) obj, desc->ops.ops) != NULL;
}

static bool ti_to_pairs_equal (const dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair *a, const dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair *b)
{
  if (a->_length != b->_length)
    return false;

  bool equal = true;
  for (uint32_t n = 0; equal && n < a->_length; n++)
  {
    struct DDS_XTypes_TypeObject *to_b = NULL;
    for (uint32_t m = 0; !to_b && m < b->_length; m++)
    {
      if (!ddsi_typeid_compare_impl (&a->_buffer[n].type_identifier, &b->_buffer[m].type_identifier))
        to_b = &b->_buffer[m].type_object;
    }
    if (to_b == NULL)
      equal = false;
    else
    {
      dds_ostream_t to_a_ser = { NULL, 0, 0, DDSI_RTPS_CDR_ENC_VERSION_2 };
      dds_ostream_t to_b_ser = { NULL, 0, 0, DDSI_RTPS_CDR_ENC_VERSION_2 };
      if (typeobj_ser (&to_a_ser, &a->_buffer[n].type_object) && typeobj_ser (&to_b_ser, to_b))
      {
        equal = (to_a_ser.m_index == to_b_ser.m_index) && memcmp (to_a_ser.m_buffer, to_b_ser.m_buffer, to_a_ser.m_index) == 0;
      }
      else
      {
        // type objects should always be valid, so serialization should succeed
        abort ();
      }
      dds_ostream_fini (&to_a_ser, &dds_cdrstream_default_allocator);
      dds_ostream_fini (&to_b_ser, &dds_cdrstream_default_allocator);
    }
  }
  return equal;
}

static bool ti_pairs_equal (const dds_sequence_DDS_XTypes_TypeIdentifierPair *a, const dds_sequence_DDS_XTypes_TypeIdentifierPair *b)
{
  if (a->_length != b->_length)
    return false;
  for (uint32_t n = 0; n < a->_length; n++)
  {
    bool found = false;
    for (uint32_t m = 0; !found && m < b->_length; m++)
    {
      if (!ddsi_typeid_compare_impl (&a->_buffer[n].type_identifier1, &b->_buffer[m].type_identifier1))
      {
        if (ddsi_typeid_compare_impl (&a->_buffer[n].type_identifier2, &b->_buffer[m].type_identifier2))
          return false;
        found = true;
      }
    }
    if (!found)
      return false;
  }
  return true;
}

bool ddsi_typemap_equal (const ddsi_typemap_t *a, const ddsi_typemap_t *b)
{
  if (a == NULL || b == NULL)
    return a == b;
  return ti_to_pairs_equal (&a->x.identifier_object_pair_minimal, &b->x.identifier_object_pair_minimal)
      && ti_to_pairs_equal (&a->x.identifier_object_pair_complete, &b->x.identifier_object_pair_complete)
      && ti_pairs_equal (&a->x.identifier_complete_minimal, &b->x.identifier_complete_minimal);
}

static bool ddsi_type_proxy_guid_exists (struct ddsi_type *type, const ddsi_guid_t *proxy_guid)
{
  struct ddsi_type_proxy_guid_list_iter it;
  for (ddsi_guid_t guid = ddsi_type_proxy_guid_list_iter_first (&type->proxy_guids, &it); !ddsi_is_null_guid (&guid); guid = ddsi_type_proxy_guid_list_iter_next (&it))
  {
    if (ddsi_guid_eq (&guid, proxy_guid))
      return true;
  }
  return false;
}

static int ddsi_type_proxy_guids_eq (const struct ddsi_guid a, const struct ddsi_guid b)
{
  return ddsi_guid_eq (&a, &b);
}

int ddsi_type_compare (const struct ddsi_type *a, const struct ddsi_type *b)
{
  return ddsi_typeid_compare (&a->xt.id, &b->xt.id);
}

static int ddsi_type_compare_wrap (const void *type_a, const void *type_b)
{
  return ddsi_type_compare (type_a, type_b);
}

static int ddsi_typeid_compare_src_dep (const void *typedep_a, const void *typedep_b)
{
  const struct ddsi_type_dep *a = (const struct ddsi_type_dep *) typedep_a, *b = (const struct ddsi_type_dep *) typedep_b;
  int cmp;
  if ((cmp = ddsi_typeid_compare (&a->src_type_id, &b->src_type_id)))
    return cmp;
  return ddsi_typeid_compare (&a->dep_type_id, &b->dep_type_id);
}

static int ddsi_typeid_compare_dep_src (const void *typedep_a, const void *typedep_b)
{
  const struct ddsi_type_dep *a = (const struct ddsi_type_dep *) typedep_a, *b = (const struct ddsi_type_dep *) typedep_b;
  int cmp;
  if ((cmp = ddsi_typeid_compare (&a->dep_type_id, &b->dep_type_id)))
    return cmp;
  return ddsi_typeid_compare (&a->src_type_id, &b->src_type_id);
}

static void type_dep_trace (struct ddsi_domaingv *gv, const char *prefix, struct ddsi_type_dep *dep)
{
  struct typelib_trace_typeid_str tistrdep;
  TYPELIB_TRACE ("%sdep <%s, %s>\n", prefix,
                 typelib_trace_make_typeid_str (&tistr, &dep->src_type_id.x),
                 typelib_trace_make_typeid_str (&tistrdep, &dep->dep_type_id.x));
}

/* A received TypeMap carries TypeObjects with final SCC identifiers. The SCC
   hash, however, is computed over those TypeObjects while same-component SCC
   references still contain the placeholder zero hash used during generation. */
static void type_scc_normalize_typeid (struct DDS_XTypes_TypeIdentifier *type_id, const struct DDS_XTypes_StronglyConnectedComponentId *scc_id)
{
  if (type_id == NULL)
    return;

  switch (type_id->_d)
  {
    case DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL:
      type_scc_normalize_typeid (type_id->_u.seq_sdefn.element_identifier, scc_id);
      break;
    case DDS_XTypes_TI_PLAIN_SEQUENCE_LARGE:
      type_scc_normalize_typeid (type_id->_u.seq_ldefn.element_identifier, scc_id);
      break;
    case DDS_XTypes_TI_PLAIN_ARRAY_SMALL:
      type_scc_normalize_typeid (type_id->_u.array_sdefn.element_identifier, scc_id);
      break;
    case DDS_XTypes_TI_PLAIN_ARRAY_LARGE:
      type_scc_normalize_typeid (type_id->_u.array_ldefn.element_identifier, scc_id);
      break;
    case DDS_XTypes_TI_PLAIN_MAP_SMALL:
      type_scc_normalize_typeid (type_id->_u.map_sdefn.element_identifier, scc_id);
      type_scc_normalize_typeid (type_id->_u.map_sdefn.key_identifier, scc_id);
      break;
    case DDS_XTypes_TI_PLAIN_MAP_LARGE:
      type_scc_normalize_typeid (type_id->_u.map_ldefn.element_identifier, scc_id);
      type_scc_normalize_typeid (type_id->_u.map_ldefn.key_identifier, scc_id);
      break;
    case DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT:
      if (ddsi_type_scc_id_same_component_impl (&type_id->_u.sc_component_id, scc_id))
        memset (type_id->_u.sc_component_id.sc_component_id._u.hash, 0, sizeof (type_id->_u.sc_component_id.sc_component_id._u.hash));
      break;
    default:
      break;
  }
}

static void type_scc_normalize_complete_typeobj (struct DDS_XTypes_CompleteTypeObject *type_obj, const struct DDS_XTypes_StronglyConnectedComponentId *scc_id)
{
  switch (type_obj->_d)
  {
    case DDS_XTypes_TK_ALIAS:
      type_scc_normalize_typeid (&type_obj->_u.alias_type.body.common.related_type, scc_id);
      break;
    case DDS_XTypes_TK_ANNOTATION:
      for (uint32_t n = 0; n < type_obj->_u.annotation_type.member_seq._length; n++)
        type_scc_normalize_typeid (&type_obj->_u.annotation_type.member_seq._buffer[n].common.member_type_id, scc_id);
      break;
    case DDS_XTypes_TK_STRUCTURE:
      type_scc_normalize_typeid (&type_obj->_u.struct_type.header.base_type, scc_id);
      for (uint32_t n = 0; n < type_obj->_u.struct_type.member_seq._length; n++)
        type_scc_normalize_typeid (&type_obj->_u.struct_type.member_seq._buffer[n].common.member_type_id, scc_id);
      break;
    case DDS_XTypes_TK_UNION:
      type_scc_normalize_typeid (&type_obj->_u.union_type.discriminator.common.type_id, scc_id);
      for (uint32_t n = 0; n < type_obj->_u.union_type.member_seq._length; n++)
        type_scc_normalize_typeid (&type_obj->_u.union_type.member_seq._buffer[n].common.type_id, scc_id);
      break;
    case DDS_XTypes_TK_SEQUENCE:
      type_scc_normalize_typeid (&type_obj->_u.sequence_type.element.common.type, scc_id);
      break;
    case DDS_XTypes_TK_ARRAY:
      type_scc_normalize_typeid (&type_obj->_u.array_type.element.common.type, scc_id);
      break;
    case DDS_XTypes_TK_MAP:
      type_scc_normalize_typeid (&type_obj->_u.map_type.key.common.type, scc_id);
      type_scc_normalize_typeid (&type_obj->_u.map_type.element.common.type, scc_id);
      break;
    default:
      break;
  }
}

static void type_scc_normalize_minimal_typeobj (struct DDS_XTypes_MinimalTypeObject *type_obj, const struct DDS_XTypes_StronglyConnectedComponentId *scc_id)
{
  switch (type_obj->_d)
  {
    case DDS_XTypes_TK_ALIAS:
      type_scc_normalize_typeid (&type_obj->_u.alias_type.body.common.related_type, scc_id);
      break;
    case DDS_XTypes_TK_ANNOTATION:
      for (uint32_t n = 0; n < type_obj->_u.annotation_type.member_seq._length; n++)
        type_scc_normalize_typeid (&type_obj->_u.annotation_type.member_seq._buffer[n].common.member_type_id, scc_id);
      break;
    case DDS_XTypes_TK_STRUCTURE:
      type_scc_normalize_typeid (&type_obj->_u.struct_type.header.base_type, scc_id);
      for (uint32_t n = 0; n < type_obj->_u.struct_type.member_seq._length; n++)
        type_scc_normalize_typeid (&type_obj->_u.struct_type.member_seq._buffer[n].common.member_type_id, scc_id);
      break;
    case DDS_XTypes_TK_UNION:
      type_scc_normalize_typeid (&type_obj->_u.union_type.discriminator.common.type_id, scc_id);
      for (uint32_t n = 0; n < type_obj->_u.union_type.member_seq._length; n++)
        type_scc_normalize_typeid (&type_obj->_u.union_type.member_seq._buffer[n].common.type_id, scc_id);
      break;
    case DDS_XTypes_TK_SEQUENCE:
      type_scc_normalize_typeid (&type_obj->_u.sequence_type.element.common.type, scc_id);
      break;
    case DDS_XTypes_TK_ARRAY:
      type_scc_normalize_typeid (&type_obj->_u.array_type.element.common.type, scc_id);
      break;
    case DDS_XTypes_TK_MAP:
      type_scc_normalize_typeid (&type_obj->_u.map_type.key.common.type, scc_id);
      type_scc_normalize_typeid (&type_obj->_u.map_type.element.common.type, scc_id);
      break;
    default:
      break;
  }
}

static void type_scc_normalize_typeobj (struct DDS_XTypes_TypeObject *type_obj, const struct DDS_XTypes_StronglyConnectedComponentId *scc_id)
{
  if (type_obj->_d == DDS_XTypes_EK_COMPLETE)
    type_scc_normalize_complete_typeobj (&type_obj->_u.complete, scc_id);
  else if (type_obj->_d == DDS_XTypes_EK_MINIMAL)
    type_scc_normalize_minimal_typeobj (&type_obj->_u.minimal, scc_id);
}

static dds_return_t typeobj_deep_copy (struct DDS_XTypes_TypeObject *dst, const struct DDS_XTypes_TypeObject *src)
{
  dds_ostream_t os = { NULL, 0, 0, DDSI_RTPS_CDR_ENC_VERSION_2 };
  if (!typeobj_ser (&os, src))
  {
    dds_ostream_fini (&os, &dds_cdrstream_default_allocator);
    return DDS_RETCODE_BAD_PARAMETER;
  }
  dds_istream_t is = { .m_buffer = os.m_buffer, .m_index = 0, .m_size = os.m_index, .m_xcdr_version = DDSI_RTPS_CDR_ENC_VERSION_2 };
  dds_stream_read (&is, (char *) dst, &dds_cdrstream_default_allocator, DDS_XTypes_TypeObject_desc.m_ops);
  dds_ostream_fini (&os, &dds_cdrstream_default_allocator);
  return DDS_RETCODE_OK;
}

static dds_return_t type_scc_collect_component_pairs (
    struct ddsi_domaingv *gv,
    const dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair *pairs,
    const struct DDS_XTypes_StronglyConnectedComponentId *scc_id,
    const struct DDS_XTypes_TypeIdentifierTypeObjectPair ***slots,
    bool *complete)
{
  assert (pairs);
  assert (slots);
  assert (complete);
  *slots = NULL;
  *complete = false;
  if (!ddsi_type_scc_id_is_valid_impl (scc_id))
    return DDS_RETCODE_BAD_PARAMETER;

  const uint32_t nslots = (uint32_t) scc_id->scc_length;
  const struct DDS_XTypes_TypeIdentifierTypeObjectPair **xs = ddsrt_calloc_s (nslots, sizeof (*xs));
  if (xs == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;

  for (uint32_t n = 0; n < pairs->_length; n++)
  {
    const struct DDS_XTypes_TypeIdentifierTypeObjectPair *pair = &pairs->_buffer[n];
    const struct DDS_XTypes_TypeIdentifier *type_id = &pair->type_identifier;
    if (type_id->_d != DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT ||
        !ddsi_type_scc_id_same_component_impl (&type_id->_u.sc_component_id, scc_id))
      continue;
    if (type_id->_u.sc_component_id.scc_index == 0)
    {
      /* The spec doesn't say how a reply to a request for an SCCIdentifier
         keys its TypeObjects. One keyed by the SCCIdentifier can only be
         placed by its position, so rely on the member pairs instead. */
      TYPELIB_IMPORT_TRACE ("skip SCCIdentifier pair %s\n", typelib_trace_make_typeid_str (&tistr, type_id));
      continue;
    }
    if (!ddsi_type_scc_id_is_valid_impl (&type_id->_u.sc_component_id) || pair->type_object._d != scc_id->sc_component_id._d)
    {
      ddsrt_free (xs);
      return DDS_RETCODE_BAD_PARAMETER;
    }
    const uint32_t idx = (uint32_t) type_id->_u.sc_component_id.scc_index - 1;
    if (xs[idx] != NULL)
    {
      ddsrt_free (xs);
      return DDS_RETCODE_BAD_PARAMETER;
    }
    xs[idx] = pair;
  }

  for (uint32_t n = 0; n < nslots; n++)
  {
    if (xs[n] == NULL)
    {
      ddsrt_free (xs);
      return DDS_RETCODE_OK;
    }
  }

  *slots = xs;
  *complete = true;
  return DDS_RETCODE_OK;
}

/* A hash that doesn't match is reported via hash_matches rather than as an
   error: whether that is acceptable is up to the caller, unlike a failure to
   compute it. */
static dds_return_t type_scc_verify_component_hash (
    const struct DDS_XTypes_StronglyConnectedComponentId *scc_id,
    const struct DDS_XTypes_TypeIdentifierTypeObjectPair * const *slots,
    bool *hash_matches)
{
  *hash_matches = false;
  const uint32_t nslots = (uint32_t) scc_id->scc_length;
  struct DDS_XTypes_TypeObject *type_objects = ddsrt_calloc_s (nslots, sizeof (*type_objects));
  if (type_objects == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;

  dds_return_t ret = DDS_RETCODE_OK;
  for (uint32_t n = 0; ret == DDS_RETCODE_OK && n < nslots; n++)
  {
    if ((ret = typeobj_deep_copy (&type_objects[n], &slots[n]->type_object)) == DDS_RETCODE_OK)
      type_scc_normalize_typeobj (&type_objects[n], scc_id);
  }

  if (ret == DDS_RETCODE_OK)
  {
    DDS_XTypes_EquivalenceHash hash;
    if ((ret = ddsi_typeobj_get_scc_hash (hash, type_objects, nslots)) == DDS_RETCODE_OK)
    {
      struct DDS_XTypes_TypeObjectHashId hash_id = { ._d = scc_id->sc_component_id._d };
      memcpy (hash_id._u.hash, hash, sizeof (hash_id._u.hash));
      *hash_matches = ddsi_typeobject_hashid_equal_impl (&hash_id, &scc_id->sc_component_id);
    }
  }

  for (uint32_t n = 0; n < nslots; n++)
    ddsi_typeobj_fini_impl (&type_objects[n]);
  ddsrt_free (type_objects);
  return ret;
}

static dds_return_t type_scc_verify_component_pairs (
    struct ddsi_domaingv *gv,
    const dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair *pairs,
    const struct DDS_XTypes_StronglyConnectedComponentId *scc_id,
    bool local_type_map,
    const struct DDS_XTypes_TypeIdentifierTypeObjectPair ***slots,
    bool *complete)
{
  dds_return_t ret = type_scc_collect_component_pairs (gv, pairs, scc_id, slots, complete);
  if (ret != DDS_RETCODE_OK || !*complete)
    return ret;
  bool hash_matches;
  if ((ret = type_scc_verify_component_hash (scc_id, *slots, &hash_matches)) == DDS_RETCODE_OK)
  {
    if (!hash_matches && !gv->config.allow_mismatching_typeid)
    {
      /* Cyclone DDS 11.1.0 left the DHEADER of the sequence out of the hash,
         and that is by far the most likely cause for a local type map */
      if (local_type_map)
      {
        struct typelib_trace_typeid_str tistr;
        GVWARNING ("TypeObjects of recursive type %s do not reproduce its hash: type support code generated by Cyclone DDS 11.1.0 for recursive types must be regenerated\n",
                   typelib_trace_make_typeid_str (&tistr, &(*slots)[0]->type_identifier));
      }
      ret = DDS_RETCODE_BAD_PARAMETER;
    }
    else
      ret = ddsi_typeobj_scc_verify_strongly_connected (scc_id, *slots);
  }
  if (ret == DDS_RETCODE_OK && !hash_matches)
  {
    /* The component is stored under the hash it was received with, which is
       also the one its members use to refer to each other. */
    struct typelib_trace_typeid_str tistr;
    GVWARNING ("TypeObjects of SCC %s do not reproduce its hash, ignoring this because of AllowMismatchingTypeId\n",
               typelib_trace_make_typeid_str (&tistr, &(*slots)[0]->type_identifier));
  }
  if (ret != DDS_RETCODE_OK)
  {
    ddsrt_free ((void *) *slots);
    *slots = NULL;
    *complete = false;
  }
  return ret;
}

/* An SCC that exists has a member in the type library: its suffix types lead
   to one, holding a reference to it while it is not active, and all its types
   go together once it is. So it suffices to look up its members. */
static struct ddsi_type_scc *ddsi_type_scc_lookup_locked (struct ddsi_domaingv *gv, const struct DDS_XTypes_StronglyConnectedComponentId *id)
{
  struct DDS_XTypes_TypeIdentifier type_id = { ._d = DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT, ._u.sc_component_id = *id };
  for (int32_t index = 1; index <= id->scc_length; index++)
  {
    type_id._u.sc_component_id.scc_index = index;
    const struct ddsi_type *type = ddsi_type_lookup_locked_impl (gv, &type_id);
    struct ddsi_type_scc *scc = (type != NULL) ? type->scc : NULL;
    if (scc != NULL && scc->n_wire_types == (uint32_t) id->scc_length && ddsi_typeobject_hashid_equal_impl (&scc->sc_component_id, &id->sc_component_id))
      return scc;
  }
  return NULL;
}

static dds_return_t ddsi_type_scc_find_or_create_locked (struct ddsi_domaingv *gv, const struct DDS_XTypes_StronglyConnectedComponentId *id, struct ddsi_type_scc **scc)
{
  if ((*scc = ddsi_type_scc_lookup_locked (gv, id)) != NULL)
    return DDS_RETCODE_OK;

  if ((*scc = ddsrt_calloc_s (1, sizeof (**scc))) == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;
  (*scc)->types = ddsrt_calloc_s ((size_t) id->scc_length, sizeof ((*scc)->types[0]));
  if ((*scc)->types == NULL)
  {
    ddsrt_free (*scc);
    *scc = NULL;
    return DDS_RETCODE_OUT_OF_RESOURCES;
  }
  (*scc)->gv = gv;
  (*scc)->sc_component_id = id->sc_component_id;
  (*scc)->n_wire_types = (uint32_t) id->scc_length;
  (*scc)->n_types = (*scc)->n_wire_types;
  (*scc)->types_size = (*scc)->n_wire_types;
  /* Its types have no dependencies yet */
  (*scc)->suffix_gen = gv->typelib_suffix_gen;
  (*scc)->suffix_dead = ++gv->typelib_suffix_stamp;
  return DDS_RETCODE_OK;
}

dds_return_t ddsi_type_scc_attach_locked (struct ddsi_domaingv *gv, struct ddsi_type *type, const struct DDS_XTypes_StronglyConnectedComponentId *id)
{
  assert (type->scc == NULL);
  if (!ddsi_type_scc_id_is_valid_impl (id))
    return DDS_RETCODE_BAD_PARAMETER;

  struct ddsi_type_scc *scc;
  dds_return_t ret = ddsi_type_scc_find_or_create_locked (gv, id, &scc);
  if (ret != DDS_RETCODE_OK)
    return ret;

  const uint32_t index = (uint32_t) id->scc_index - 1;
  if (scc->types[index] != NULL && scc->types[index] != type)
    return DDS_RETCODE_BAD_PARAMETER;
  if (scc->types[index] == NULL)
    scc->n_present++;
  scc->types[index] = type;
  type->scc = scc;
  type->scc_pos = index;
  return DDS_RETCODE_OK;
}

#ifndef NDEBUG
static bool ddsi_type_scc_has_type (const struct ddsi_type_scc *scc, const struct ddsi_type *type)
{
  for (uint32_t n = 0; n < scc->n_types; n++)
  {
    if (scc->types[n] == type)
      return true;
  }
  return false;
}
#endif

static bool ddsi_type_scc_can_include_suffix_type (const struct ddsi_type *type)
{
  switch (type->xt.kind)
  {
    case DDSI_TYPEID_KIND_PLAIN_COLLECTION_MINIMAL:
    case DDSI_TYPEID_KIND_PLAIN_COLLECTION_COMPLETE:
      return true;
    case DDSI_TYPEID_KIND_MINIMAL:
    case DDSI_TYPEID_KIND_COMPLETE:
      return type->xt._d == DDS_XTypes_TK_ALIAS;
    case DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE:
    case DDSI_TYPEID_KIND_INVALID:
      return false;
  }
  return false;
}

static dds_return_t ddsi_type_scc_append_suffix_type (struct ddsi_type_scc *scc, struct ddsi_type *type)
{
  assert (type->scc == NULL);
  assert (ddsi_type_scc_can_include_suffix_type (type));
  assert (!ddsi_type_scc_has_type (scc, type));

  if (scc->active)
    return DDS_RETCODE_BAD_PARAMETER;
  if (scc->n_types == UINT32_MAX)
    return DDS_RETCODE_OUT_OF_RESOURCES;

  if (scc->n_types == scc->types_size)
  {
    /* Growing it geometrically, as a component can get many */
    const uint32_t size = (scc->types_size > UINT32_MAX / 3 * 2) ? UINT32_MAX : scc->types_size + (scc->types_size < 2 ? 1 : scc->types_size / 2);
    struct ddsi_type **types = ddsrt_realloc_s (scc->types, (size_t) size * sizeof (*scc->types));
    if (types == NULL)
      return DDS_RETCODE_OUT_OF_RESOURCES;
    scc->types = types;
    scc->types_size = size;
  }
  type->scc_pos = scc->n_types;
  scc->types[scc->n_types++] = type;
  scc->n_present++;
  type->scc = scc;
  return DDS_RETCODE_OK;
}

static void ddsi_type_scc_rollback_suffix_types (struct ddsi_type_scc *scc, uint32_t n_types)
{
  assert (!scc->active);
  assert (n_types >= scc->n_wire_types);
  assert (n_types <= scc->n_types);

  /* The types removed can be on cycles through the members of components
     that have found theirs, this one included */
  if (scc->n_types > n_types)
    scc->gv->typelib_suffix_gen++;
  while (scc->n_types > n_types)
  {
    struct ddsi_type *type = scc->types[--scc->n_types];
    if (type != NULL)
    {
      scc->n_present--;
      if (type->scc == scc)
        type->scc = NULL;
    }
    scc->types[scc->n_types] = NULL;
  }
}

/* The suffix types of an SCC are the collections and aliases that are on a
   cycle through its members, for example the sequence in a struct that has
   a member that is a sequence of itself. The type identifiers of the SCC do
   not include them, but they are as much a part of the recursive type as
   its members: their references to each other form cycles that the SCC owns
   once it is active, and they are validated together.

   They are the types that can be included (no SCC, a plain collection or an
   alias, "free" below) that are reachable from a member through such types
   and lead back to a member through such types. While the SCC is not yet
   active, any change to a dependency of a type in it or to it gets them
   all, and so does any later change in types reachable from it.

   Looking for them from all types in the SCC each time takes time quadratic
   in the number of dependencies of the members. Instead, in between, only
   what can have changed is examined:

   - a new dependency of a type in the SCC: from there;
   - a new dependency on a type in the SCC of a free type: the types that
     lead to it, which are only those of which it is being defined, as a
     free type with a new dependency that is not a plain collection being
     created changes the generation below;
   - the types found to be in it: their dependencies are followed when they
     are found.

   The free types found not to lead back to it remain so until a free type
   gets a new dependency (other than as it is created, then nothing can yet
   lead to it), or a type becomes free, as an alias does when it gets its
   definition, and a suffix type does when an SCC gives it up. Those
   change gv->typelib_suffix_gen, after which the next change looks for
   them from all its types again, as before. That marks the free types it
   finds do not lead back with a value unique to this SCC, so that they are
   not followed again until the generation changes. */

static bool ddsi_type_scc_free_type (const struct ddsi_type *type)
{
  return type->scc == NULL && ddsi_type_scc_can_include_suffix_type (type);
}

struct type_vec {
  struct ddsi_type **xs;
  uint32_t n, size;
};

static dds_return_t type_vec_push (struct type_vec *v, struct ddsi_type *type)
{
  if (v->n == v->size)
  {
    if (v->size == UINT32_MAX)
      return DDS_RETCODE_OUT_OF_RESOURCES;
    const uint32_t size = (v->size == 0) ? 16 : ((v->size > UINT32_MAX / 2) ? UINT32_MAX : 2 * v->size);
    struct ddsi_type **xs = ddsrt_realloc_s (v->xs, (size_t) size * sizeof (*xs));
    if (xs == NULL)
      return DDS_RETCODE_OUT_OF_RESOURCES;
    v->xs = xs;
    v->size = size;
  }
  v->xs[v->n++] = type;
  return DDS_RETCODE_OK;
}

static void type_vec_fini (struct type_vec *v)
{
  ddsrt_free (v->xs);
}

struct scc_suffix_search {
  struct ddsi_domaingv *gv;
  struct ddsi_type_scc *scc;
  uint64_t visited, leads_back, ancestor;  /* values of ddsi_type::suffix_mark */
  uint64_t dead;                           /* ddsi_type::suffix_dead value to skip, or 0 */
  struct type_vec found;                   /* the free types visited, in order */
  struct type_vec back;                    /* found types leading back, to look at what leads to them */
};

static void scc_suffix_search_init (struct scc_suffix_search *st, struct ddsi_domaingv *gv, struct ddsi_type_scc *scc, uint64_t dead)
{
  memset (st, 0, sizeof (*st));
  st->gv = gv;
  st->scc = scc;
  st->visited = ++gv->typelib_suffix_stamp;
  st->leads_back = ++gv->typelib_suffix_stamp;
  st->ancestor = ++gv->typelib_suffix_stamp;
  st->dead = dead;
}

static void scc_suffix_search_fini (struct scc_suffix_search *st)
{
  type_vec_fini (&st->found);
  type_vec_fini (&st->back);
}

static struct ddsi_type_dep *type_dep_first (struct ddsi_domaingv *gv, const struct ddsi_type *type)
{
  const struct ddsi_type_dep key = { .src_type_id = type->xt.id };
  struct ddsi_type_dep *dep = ddsrt_avl_lookup_succ_eq (&ddsi_typedeps_treedef, &gv->typedeps, &key);
  return (dep != NULL && !ddsi_typeid_compare (&dep->src_type_id, &type->xt.id)) ? dep : NULL;
}

static struct ddsi_type_dep *type_dep_next (struct ddsi_domaingv *gv, const struct ddsi_type *type, struct ddsi_type_dep *dep)
{
  dep = ddsrt_avl_find_succ (&ddsi_typedeps_treedef, &gv->typedeps, dep);
  return (dep != NULL && !ddsi_typeid_compare (&dep->src_type_id, &type->xt.id)) ? dep : NULL;
}

/* Visits TYPE if it is free, not visited yet and not known not to lead back,
   unless it leads to the type of which the search started from the types
   leading to it */
static dds_return_t scc_suffix_visit (struct scc_suffix_search *st, struct ddsi_type *type)
{
  if (!ddsi_type_scc_free_type (type) || type->suffix_mark == st->visited || type->suffix_mark == st->leads_back)
    return DDS_RETCODE_OK;
  if (st->dead != 0 && type->suffix_dead == st->dead && type->suffix_mark != st->ancestor)
    return DDS_RETCODE_OK;
  type->suffix_mark = st->visited;
  return type_vec_push (&st->found, type);
}

static dds_return_t scc_suffix_visit_deps (struct scc_suffix_search *st, const struct ddsi_type *type)
{
  dds_return_t ret = DDS_RETCODE_OK;
  for (struct ddsi_type_dep *dep = type_dep_first (st->gv, type); dep != NULL && ret == DDS_RETCODE_OK; dep = type_dep_next (st->gv, type, dep))
  {
    struct ddsi_type *dep_type;
    if (dep->from_definition && (dep_type = ddsi_type_lookup_locked (st->gv, &dep->dep_type_id)) != NULL)
      ret = scc_suffix_visit (st, dep_type);
  }
  return ret;
}

/* Visits the free types that lead to TYPE (itself included) to which a type
   in the SCC refers, and marks all free types leading to it as ancestors.
   Sets *found to whether there is one. */
static dds_return_t scc_suffix_visit_entries_to (struct scc_suffix_search *st, struct ddsi_type *type, bool *found)
{
  struct type_vec anc = { 0 }, entries = { 0 };
  dds_return_t ret = DDS_RETCODE_OK;
  *found = false;
  if (!ddsi_type_scc_free_type (type))
    return ret;
  type->suffix_mark = st->ancestor;
  ret = type_vec_push (&anc, type);
  for (uint32_t i = 0; ret == DDS_RETCODE_OK && i < anc.n; i++)
  {
    struct ddsi_type * const a = anc.xs[i];
    const struct ddsi_type_dep key = { .dep_type_id = a->xt.id };
    ddsrt_avl_iter_t it;
    bool entry = false;
    for (struct ddsi_type_dep *dep = ddsrt_avl_iter_succ_eq (&ddsi_typedeps_reverse_treedef, &st->gv->typedeps_reverse, &it, &key);
         dep && !ddsi_typeid_compare (&dep->dep_type_id, &a->xt.id) && ret == DDS_RETCODE_OK;
         dep = ddsrt_avl_iter_next (&it))
    {
      struct ddsi_type *src;
      if (!dep->from_definition || (src = ddsi_type_lookup_locked (st->gv, &dep->src_type_id)) == NULL)
        continue;
      if (src->scc == st->scc)
        entry = true;
      else if (ddsi_type_scc_free_type (src) && src->suffix_mark != st->ancestor)
      {
        src->suffix_mark = st->ancestor;
        ret = type_vec_push (&anc, src);
      }
    }
    if (entry && ret == DDS_RETCODE_OK)
      ret = type_vec_push (&entries, a);
  }
  /* Visiting them changes the marks, so only after finding all ancestors */
  for (uint32_t i = 0; ret == DDS_RETCODE_OK && i < entries.n; i++)
    ret = scc_suffix_visit (st, entries.xs[i]);
  *found = (entries.n > 0);
  type_vec_fini (&entries);
  type_vec_fini (&anc);
  return ret;
}

/* Follows the free types visited to all free types reachable from them, and
   marks those that lead back to the SCC */
static dds_return_t scc_suffix_explore (struct scc_suffix_search *st)
{
  dds_return_t ret = DDS_RETCODE_OK;
  for (uint32_t i = 0; ret == DDS_RETCODE_OK && i < st->found.n; i++)
  {
    struct ddsi_type * const type = st->found.xs[i];
    for (struct ddsi_type_dep *dep = type_dep_first (st->gv, type); dep != NULL && ret == DDS_RETCODE_OK; dep = type_dep_next (st->gv, type, dep))
    {
      struct ddsi_type *dep_type;
      if (!dep->from_definition || (dep_type = ddsi_type_lookup_locked (st->gv, &dep->dep_type_id)) == NULL)
        continue;
      if (dep_type->scc != st->scc)
        ret = scc_suffix_visit (st, dep_type);
      else if (type->suffix_mark != st->leads_back)
      {
        type->suffix_mark = st->leads_back;
        ret = type_vec_push (&st->back, type);
      }
    }
  }
  while (ret == DDS_RETCODE_OK && st->back.n > 0)
  {
    struct ddsi_type * const type = st->back.xs[--st->back.n];
    const struct ddsi_type_dep key = { .dep_type_id = type->xt.id };
    ddsrt_avl_iter_t it;
    for (struct ddsi_type_dep *dep = ddsrt_avl_iter_succ_eq (&ddsi_typedeps_reverse_treedef, &st->gv->typedeps_reverse, &it, &key);
         dep && !ddsi_typeid_compare (&dep->dep_type_id, &type->xt.id) && ret == DDS_RETCODE_OK;
         dep = ddsrt_avl_iter_next (&it))
    {
      struct ddsi_type *src;
      if (dep->from_definition && (src = ddsi_type_lookup_locked (st->gv, &dep->src_type_id)) != NULL && src->suffix_mark == st->visited)
      {
        src->suffix_mark = st->leads_back;
        ret = type_vec_push (&st->back, src);
      }
    }
  }
  return ret;
}

/* Includes the types found to lead back in the SCC, and marks the others,
   if the search was for that */
static dds_return_t scc_suffix_include (struct scc_suffix_search *st)
{
  dds_return_t ret = DDS_RETCODE_OK;
  for (uint32_t i = 0; ret == DDS_RETCODE_OK && i < st->found.n; i++)
  {
    struct ddsi_type * const type = st->found.xs[i];
    if (type->suffix_mark == st->leads_back)
      ret = ddsi_type_scc_append_suffix_type (st->scc, type);
    else if (st->dead != 0)
      type->suffix_dead = st->dead;
  }
  return ret;
}

/* Adds the suffix types to inactive SCC after a change in the dependencies
   of the types reachable from it, with ROOT the type of a new dependency of
   a type in it, and FROM the type with a new dependency on a type in it */
static dds_return_t ddsi_type_scc_find_suffix_types_locked (struct ddsi_domaingv *gv, struct ddsi_type_scc *scc, struct ddsi_type *root, struct ddsi_type *from)
{
  assert (!scc->active);
  const bool from_all = (scc->suffix_gen != gv->typelib_suffix_gen);
  if (from_all)
    scc->suffix_dead = ++gv->typelib_suffix_stamp;
  struct scc_suffix_search st;
  scc_suffix_search_init (&st, gv, scc, scc->suffix_dead);
  dds_return_t ret = DDS_RETCODE_OK;
  if (from_all)
  {
    for (uint32_t n = 0; ret == DDS_RETCODE_OK && n < scc->n_types; n++)
    {
      if (scc->types[n] != NULL)
        ret = scc_suffix_visit_deps (&st, scc->types[n]);
    }
  }
  else if (from != NULL)
  {
    bool found;
    ret = scc_suffix_visit_entries_to (&st, from, &found);
  }
  if (ret == DDS_RETCODE_OK && root != NULL)
    ret = scc_suffix_visit (&st, root);
  if (ret == DDS_RETCODE_OK)
    ret = scc_suffix_explore (&st);
  if (ret == DDS_RETCODE_OK)
    ret = scc_suffix_include (&st);
  scc_suffix_search_fini (&st);
  /* After a failure, the next one must start over */
  scc->suffix_gen = (ret == DDS_RETCODE_OK) ? gv->typelib_suffix_gen : 0;
  return ret;
}

/* Whether a new dependency between SRC and DEP would make free types part of
   the active SCC of one of them, which it can't be anymore */
static bool ddsi_type_scc_active_would_grow_locked (struct ddsi_domaingv *gv, struct ddsi_type *src, struct ddsi_type *dep, dds_return_t *ret)
{
  struct ddsi_type_scc *scc = (src->scc != NULL) ? src->scc : dep->scc;
  assert (scc != NULL && scc->active);
  struct scc_suffix_search st;
  bool grow = false;
  scc_suffix_search_init (&st, gv, scc, 0);
  if (src->scc != NULL && dep->scc == NULL)
  {
    /* A new dependency of a type in it */
    if ((*ret = scc_suffix_visit (&st, dep)) == DDS_RETCODE_OK && (*ret = scc_suffix_explore (&st)) == DDS_RETCODE_OK)
      grow = (dep->suffix_mark == st.leads_back);
  }
  else if (dep->scc != NULL && src->scc == NULL)
  {
    /* A new dependency on a type in it */
    *ret = scc_suffix_visit_entries_to (&st, src, &grow);
  }
  scc_suffix_search_fini (&st);
  return grow;
}

/* Keeps the suffix types of the SCC of SRC or DEP complete after adding or
   confirming the dependency of SRC on DEP, NEW_DEP if it was added */
static dds_return_t ddsi_type_scc_update_for_dep_locked (struct ddsi_domaingv *gv, struct ddsi_type *src_type, struct ddsi_type *dep_type, bool new_dep)
{
  dds_return_t ret = DDS_RETCODE_OK;
  if (src_type == NULL || dep_type == NULL || src_type == dep_type)
    return ret;

  struct ddsi_type_scc *scc = src_type->scc != NULL ? src_type->scc : dep_type->scc;
  if (scc == NULL)
    return ret;
  if (scc->active)
  {
    if (ddsi_type_scc_active_would_grow_locked (gv, src_type, dep_type, &ret))
      ret = DDS_RETCODE_BAD_PARAMETER;
    return ret;
  }

  const uint32_t n_types = scc->n_types;
  ret = ddsi_type_scc_find_suffix_types_locked (gv, scc,
    (new_dep && src_type->scc == scc) ? dep_type : NULL,
    (new_dep && src_type->scc == NULL) ? src_type : NULL);
  if (ret != DDS_RETCODE_OK)
    ddsi_type_scc_rollback_suffix_types (scc, n_types);
  return ret;
}


static bool ddsi_type_scc_wire_complete (const struct ddsi_type_scc *scc)
{
  for (uint32_t n = 0; n < scc->n_wire_types; n++)
  {
    if (scc->types[n] == NULL)
      return false;
  }
  return true;
}

static bool ddsi_type_scc_materialized (const struct ddsi_type *type)
{
  return type != NULL && type->scc != NULL && ddsi_type_scc_wire_complete (type->scc);
}

static bool type_state_has_valid_typeobj (enum ddsi_type_state state);

#ifndef NDEBUG
static void assert_scc_materialized (
    struct ddsi_domaingv *gv,
    const struct ddsi_type *type,
    const struct DDS_XTypes_TypeIdentifier *type_id,
    const char *where)
{
  if (type_id->_d != DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
    return;

  const bool ok = ddsi_type_scc_materialized (type);
  if (!ok)
  {
    struct typelib_trace_typeid_str tistr;
    GVWARNING ("SCC type %s should be materialized after %s\n",
               typelib_trace_make_typeid_str (&tistr, type_id), where);
    assert (ok);
  }
}
#else
#define assert_scc_materialized(gv, type, type_id, where) ((void) 0)
#endif

static void ddsi_type_scc_detach (struct ddsi_type *type)
{
  struct ddsi_type_scc *scc = type->scc;
  if (scc == NULL)
    return;

  /* A type is in it once, at the position it was given, so that freeing a
     large one does not take quadratic time */
  assert (type->scc_pos < scc->n_types && scc->types[type->scc_pos] == type);
  if (type->scc_pos < scc->n_types && scc->types[type->scc_pos] == type)
  {
    scc->types[type->scc_pos] = NULL;
    scc->n_present--;
  }
  type->scc = NULL;
  if (!scc->active && scc->n_present == 0)
  {
    ddsrt_free (scc->types);
    ddsrt_free (scc);
  }
}

static bool ddsi_type_dep_is_active_scc_internal (const struct ddsi_type *owner, const struct ddsi_type *type)
{
  return owner != NULL && type != NULL && owner->scc != NULL && owner->scc == type->scc && owner->scc->active;
}

static uint32_t ddsi_type_scc_count_dep_ref (const struct ddsi_type_scc *scc, const struct ddsi_type *type)
{
  return type != NULL && type->scc == scc ? 1u : 0u;
}

static uint32_t ddsi_type_scc_count_xt_refs (const struct ddsi_type_scc *scc, const struct xt_type *xt)
{
  uint32_t nrefs = 0;
  switch (xt->_d)
  {
    case DDS_XTypes_TK_ALIAS:
      nrefs += ddsi_type_scc_count_dep_ref (scc, xt->_u.alias.related_type);
      break;
    case DDS_XTypes_TK_STRUCTURE:
      nrefs += ddsi_type_scc_count_dep_ref (scc, xt->_u.structure.base_type);
      for (uint32_t n = 0; n < xt->_u.structure.members.length; n++)
        nrefs += ddsi_type_scc_count_dep_ref (scc, xt->_u.structure.members.seq[n].type);
      break;
    case DDS_XTypes_TK_UNION:
      nrefs += ddsi_type_scc_count_dep_ref (scc, xt->_u.union_type.disc_type);
      for (uint32_t n = 0; n < xt->_u.union_type.members.length; n++)
        nrefs += ddsi_type_scc_count_dep_ref (scc, xt->_u.union_type.members.seq[n].type);
      break;
    case DDS_XTypes_TK_SEQUENCE:
      nrefs += ddsi_type_scc_count_dep_ref (scc, xt->_u.seq.c.element_type);
      break;
    case DDS_XTypes_TK_ARRAY:
      nrefs += ddsi_type_scc_count_dep_ref (scc, xt->_u.array.c.element_type);
      break;
    case DDS_XTypes_TK_MAP:
      nrefs += ddsi_type_scc_count_dep_ref (scc, xt->_u.map.c.element_type);
      nrefs += ddsi_type_scc_count_dep_ref (scc, xt->_u.map.key_type);
      break;
    default:
      break;
  }
  return nrefs;
}

static uint32_t ddsi_type_scc_count_typeinfo_refs_locked (struct ddsi_domaingv *gv, const struct ddsi_type_scc *scc, const struct ddsi_type *type)
{
  uint32_t nrefs = 0;
  struct ddsi_type_dep tmpl, *dep = &tmpl;
  memset (&tmpl, 0, sizeof (tmpl));
  ddsi_typeid_copy (&tmpl.src_type_id, &type->xt.id);
  while ((dep = ddsrt_avl_lookup_succ (&ddsi_typedeps_treedef, &gv->typedeps, dep)) != NULL && !ddsi_typeid_compare (&type->xt.id, &dep->src_type_id))
  {
    if (dep->from_type_info)
    {
      struct ddsi_type *dep_type = ddsi_type_lookup_locked (gv, &dep->dep_type_id);
      nrefs += ddsi_type_scc_count_dep_ref (scc, dep_type);
    }
  }
  ddsi_typeid_fini (&tmpl.src_type_id);
  return nrefs;
}

static bool ddsi_type_scc_ready_to_activate (const struct ddsi_type_scc *scc)
{
  assert (!scc->active);
  /* Activation only changes ownership of references inside the component. It
     can run before dependencies outside the SCC have been resolved. */
  for (uint32_t n = 0; n < scc->n_types; n++)
  {
    if (scc->types[n] == NULL || !type_state_has_valid_typeobj (scc->types[n]->state))
      return false;
  }
  return true;
}

static void ddsi_type_scc_try_activate_locked (struct ddsi_domaingv *gv, struct ddsi_type_scc *scc)
{
  if (scc == NULL || scc->active || !ddsi_type_scc_ready_to_activate (scc))
    return;

  /* Before activation, dependency edges inside the SCC were ordinary type
     references.  Convert the accumulated per-type counts to one component
     count by subtracting those internal references. */
  uint32_t refc = 0, internal_refs = 0;
  for (uint32_t n = 0; n < scc->n_types; n++)
  {
    refc += scc->types[n]->refc;
    internal_refs += ddsi_type_scc_count_xt_refs (scc, &scc->types[n]->xt);
    internal_refs += ddsi_type_scc_count_typeinfo_refs_locked (gv, scc, scc->types[n]);
  }
  if (refc < internal_refs)
    return;

  scc->refc = refc - internal_refs;
  scc->active = true;
  for (uint32_t n = 0; n < scc->n_types; n++)
    scc->types[n]->refc = 0;
}

static void ddsi_type_fini (struct ddsi_type *type, bool detach_scc)
{
  struct ddsi_domaingv *gv = type->gv;
  struct ddsi_type_dep key;
  memset (&key, 0, sizeof (key));
  ddsi_typeid_copy (&key.src_type_id, &type->xt.id);
  ddsi_xt_type_fini_owned (gv, type, &type->xt, true);

  struct ddsi_type_dep *dep;
  while ((dep = ddsrt_avl_lookup_succ_eq (&ddsi_typedeps_treedef, &gv->typedeps, &key)) != NULL && !ddsi_typeid_compare (&dep->src_type_id, &key.src_type_id))
  {
    type_dep_trace (gv, "ddsi_type_free ", dep);
    ddsrt_avl_delete (&ddsi_typedeps_treedef, &gv->typedeps, dep);
    ddsrt_avl_delete (&ddsi_typedeps_reverse_treedef, &gv->typedeps_reverse, dep);
    if (dep->from_type_info)
    {
      /* This dependency record was added based on dependencies from a type-info object,
         and the dep-type was ref-counted when creating the dependency. Therefore, an
         unref is required at this point when the from_type_info flag is set. */
      struct ddsi_type *dep_type = ddsi_type_lookup_locked (gv, &dep->dep_type_id);
      if (!ddsi_type_dep_is_active_scc_internal (type, dep_type))
        ddsi_type_unref_locked (gv, dep_type);
    }
    ddsi_typeid_fini (&dep->src_type_id);
    ddsi_typeid_fini (&dep->dep_type_id);
    ddsrt_free (dep);
  }
#ifndef NDEBUG
  assert (!ddsi_type_proxy_guid_list_count (&type->proxy_guids));
#endif
  ddsi_typeid_fini (&key.src_type_id);
  if (type->replacement != NULL)
  {
    struct ddsi_type *replacement = type->replacement;
    type->replacement = NULL;
    ddsi_type_unref_locked (gv, replacement);
  }
  if (detach_scc)
    ddsi_type_scc_detach (type);
}

void ddsi_type_free (struct ddsi_type *type)
{
  ddsi_type_fini (type, true);
  ddsrt_free (type);
}

void ddsi_type_replace_locked (struct ddsi_domaingv *gv, struct ddsi_type *type, const struct ddsi_type *replacement)
{
  assert (type);
  assert (replacement);
  assert (type != replacement);
  assert (type->gv == gv);
  assert (replacement->gv == gv);
  assert (type->replacement == NULL);
  assert (type->state == DDSI_TYPE_CONSTRUCTING || type->state == DDSI_TYPE_COMPLETING);
  assert (replacement->state != DDSI_TYPE_REPLACED);
  /* Dynamic construction can discover that an equivalent type already exists while
     other dynamic handles still reference the construction record. Keep that record
     alive as a forwarding node until those references are released or canonicalized. */
  ddsi_type_ref_locked (gv, &type->replacement, replacement);
  type->state = DDSI_TYPE_REPLACED;
}

void ddsi_type_canonicalize_locked (struct ddsi_domaingv *gv, struct ddsi_type **type)
{
  assert (type);
  while (*type != NULL && (*type)->state == DDSI_TYPE_REPLACED)
  {
    struct ddsi_type *old = *type;
    assert (old->gv == gv);
    assert (old->replacement != NULL);
    assert (old->replacement->gv == gv);
    ddsi_type_ref_locked (gv, type, old->replacement);
    ddsi_type_unref_locked (gv, old);
  }
}

struct ddsi_type * ddsi_type_lookup_locked_impl (struct ddsi_domaingv *gv, const struct DDS_XTypes_TypeIdentifier *type_id)
{
  assert (type_id);
  /* The type identifier field is at offset 0 in struct ddsi_type and the compare
     function only uses this field, so we can safely cast to a ddsi_type here. */
  return ddsrt_avl_lookup (&ddsi_typelib_treedef, &gv->typelib, type_id);
}

struct ddsi_type * ddsi_type_lookup_locked (struct ddsi_domaingv *gv, const ddsi_typeid_t *type_id)
{
  return ddsi_type_lookup_locked_impl (gv, &type_id->x);
}

struct ddsi_type * ddsi_type_lookup (struct ddsi_domaingv *gv, const ddsi_typeid_t *type_id)
{
  ddsrt_mutex_lock (&gv->typelib_lock);
  struct ddsi_type *type = ddsi_type_lookup_locked_impl (gv, &type_id->x);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  return type;
}

static bool type_state_has_valid_typeobj (enum ddsi_type_state state)
{
  return state == DDSI_TYPE_PARTIAL_RESOLVED || state == DDSI_TYPE_RESOLVED;
}

/* Both worklists run under typelib_lock. Only state changes during a walk,
   so the reverse index and the records it names remain stable. */
typedef struct ddsi_type *type_ptr;
DDSI_LIST_TYPES_TMPL(type_worklist, type_ptr, , 16)
DDSI_LIST_DECLS_TMPL(static, type_worklist, type_ptr, ddsrt_attribute_unused)
DDSI_LIST_CODE_TMPL(static, type_worklist, type_ptr, NULL, ddsrt_malloc, ddsrt_free)

static void enqueue_dependents (struct ddsi_domaingv *gv, struct type_worklist *work, struct ddsi_type *type, bool invalidate)
{
  struct ddsi_type_dep key = { .dep_type_id = type->xt.id };
  ddsrt_avl_iter_t it;
  for (struct ddsi_type_dep *dep = ddsrt_avl_iter_succ_eq (&ddsi_typedeps_reverse_treedef, &gv->typedeps_reverse, &it, &key);
       dep && !ddsi_typeid_compare (&dep->dep_type_id, &key.dep_type_id); dep = ddsrt_avl_iter_next (&it))
  {
    if (!dep->from_definition)
      continue;
    struct ddsi_type *parent = ddsi_type_lookup_locked (gv, &dep->src_type_id);
    if (parent == NULL || parent->state == DDSI_TYPE_INVALID)
      continue;
    if (invalidate)
    {
      /* Every dependency of a published type was validated before publication. */
      assert (parent->state != DDSI_TYPE_RESOLVED);
      parent->state = DDSI_TYPE_INVALID;
      parent->retry_validation = false;
    }
    else if (parent->state != DDSI_TYPE_PARTIAL_RESOLVED || (type->scc && type->scc == parent->scc))
    {
      /* Only a partially resolved parent has an installed definition awaiting
         validation. The caller validates an SCC as a unit, so an internal edge
         would enqueue the component it just processed. */
      continue;
    }
    type_worklist_append (work, parent);
  }
}

static void set_type_invalid (struct ddsi_domaingv *gv, struct ddsi_type *type)
{
  struct type_worklist work = { 0 };
  assert (type->state != DDSI_TYPE_RESOLVED);
  type->state = DDSI_TYPE_INVALID;
  type->retry_validation = false;
  do {
    enqueue_dependents (gv, &work, type, true);
  } while ((type = type_worklist_take_first (&work)) != NULL);
  ddsrt_cond_etime_broadcast (&gv->typelib_resolved_cond);
}

/* Whether all dependencies of TYPE outside its component are resolved.
   Resolved types remain so, and so it continues from the dependency last
   found unresolved and remembers when all were, which takes time linear in
   the number of dependencies however often it is checked, also for the
   members of a component, which are checked whenever a dependency of any
   of them resolves. */
static bool external_deps_resolved (struct ddsi_domaingv *gv, struct ddsi_type *type)
{
  struct ddsi_type_dep *dep;
  if (type->deps_resolved)
    return true;
  if ((dep = type->unresolved_dep) == NULL)
  {
    struct ddsi_type_dep key = { .src_type_id = type->xt.id };
    dep = ddsrt_avl_lookup_succ_eq (&ddsi_typedeps_treedef, &gv->typedeps, &key);
  }
  for (; dep && !ddsi_typeid_compare (&dep->src_type_id, &type->xt.id); dep = ddsrt_avl_find_succ (&ddsi_typedeps_treedef, &gv->typedeps, dep))
  {
    if (!dep->from_definition)
      continue;
    const struct ddsi_type *child = ddsi_type_lookup_locked (gv, &dep->dep_type_id);
    assert (child != NULL);
    /* SCC members resolve together after validation. Waiting for an internal
       dependency to resolve first would leave the whole component pending. */
    if (child->state != DDSI_TYPE_RESOLVED && (!type->scc || child->scc != type->scc))
    {
      type->unresolved_dep = dep;
      return false;
    }
  }
  type->unresolved_dep = NULL;
  type->deps_resolved = true;
  return true;
}

static bool component_deps_resolved (struct ddsi_domaingv *gv, struct ddsi_type **members, uint32_t count)
{
  for (uint32_t i = 0; i < count; i++)
  {
    if (!external_deps_resolved (gv, members[i]))
      return false;
  }
  return true;
}

static void record_dependency_use (void *varg, const struct ddsi_type *dep_type, uint32_t uses)
{
  const struct ddsi_type *type = varg;
  struct ddsi_type_dep key = { .src_type_id = type->xt.id, .dep_type_id = dep_type->xt.id };
  struct ddsi_type_dep *dep;
  if ((dep = ddsrt_avl_lookup (&ddsi_typedeps_treedef, &type->gv->typedeps, &key)) != NULL)
    dep->uses |= (uint8_t) uses;
}

/* Records how the definition of TYPE, which is valid, uses the types it
   refers to, for the changes to those that matter to TYPE */
static void record_dependency_uses (struct ddsi_domaingv *gv, struct ddsi_type *type)
{
  struct ddsi_type_dep key = { .src_type_id = type->xt.id };
  ddsrt_avl_iter_t it;
  for (struct ddsi_type_dep *dep = ddsrt_avl_iter_succ_eq (&ddsi_typedeps_treedef, &gv->typedeps, &it, &key);
       dep && !ddsi_typeid_compare (&dep->src_type_id, &key.src_type_id); dep = ddsrt_avl_iter_next (&it))
    dep->uses = 0;
  ddsi_xt_get_dependency_uses (gv, &type->xt, record_dependency_use, type);
}

/* Validates the members of a component, or a single type, recording their
   nesting depth for when they are resolved. The verdict and the depth are
   provisional while dependencies are missing. */
static dds_return_t validate_component (struct ddsi_domaingv *gv, struct ddsi_type **members, uint32_t count)
{
  for (uint32_t i = 0; i < count; i++)
  {
    uint32_t depth;
    dds_return_t ret = ddsi_xt_validate_for_resolution (gv, members[i], &depth);
    if (ret != DDS_RETCODE_OK)
      return ret;
    members[i]->nesting_depth = depth;
    record_dependency_uses (gv, members[i]);
  }
  return DDS_RETCODE_OK;
}

static void ddsi_type_get_gpe_matches_impl (struct ddsi_domaingv *gv, const struct ddsi_type *type, struct ddsi_generic_proxy_endpoint ***gpe_match_upd, uint32_t *n_match_upd);

/* What changed about a type that can matter to the types containing it */
#define TYPE_CHANGED_DEFINITION 1u /* it got its definition */
#define TYPE_CHANGED_DEPTH 2u      /* its nesting depth increased */
#define TYPE_CHANGED_VIEW 4u       /* a definition seen through it changed, see DDSI_XT_USE_DEFINITION */
#define TYPE_CHANGED_RESOLVED 8u   /* it was resolved */
#define TYPE_CHANGED_UNKNOWN 16u   /* its validation ran out of resources */

static void type_changed (struct type_worklist *changed, struct ddsi_type *type, uint8_t what)
{
  if (what == 0)
    return;
  if (type->changes == 0)
    type_worklist_append (changed, type);
  type->changes |= what;
}

/* Marks TYPE as invalid in a key, and so also the types that contain it in
   their keys, and makes the topic types with it in the key invalid */
static void set_type_key_invalid (struct ddsi_domaingv *gv, struct ddsi_type *type)
{
  struct type_worklist work = { 0 };
  type->key_validity = DDSI_TYPE_KEY_INVALID;
  do {
    struct ddsi_type_dep key = { .dep_type_id = type->xt.id };
    ddsrt_avl_iter_t it;
    for (struct ddsi_type_dep *dep = ddsrt_avl_iter_succ_eq (&ddsi_typedeps_reverse_treedef, &gv->typedeps_reverse, &it, &key);
         dep && !ddsi_typeid_compare (&dep->dep_type_id, &key.dep_type_id); dep = ddsrt_avl_iter_next (&it))
    {
      if (!dep->from_definition)
        continue;
      struct ddsi_type *parent = ddsi_type_lookup_locked (gv, &dep->src_type_id);
      if (parent == NULL || parent->state == DDSI_TYPE_INVALID)
        continue;
      if ((dep->uses & DDSI_XT_USE_KEY) && parent->state == DDSI_TYPE_PARTIAL_RESOLVED)
        set_type_invalid (gv, parent);
      else if ((dep->uses & DDSI_XT_USE_IN_KEY) && parent->key_validity == DDSI_TYPE_KEY_VALID)
      {
        parent->key_validity = DDSI_TYPE_KEY_INVALID;
        type_worklist_append (&work, parent);
      }
    }
  } while ((type = type_worklist_take_first (&work)) != NULL);
}

/* Whether TYPE is valid in a key, finding out if that is not known yet */
static enum ddsi_type_key_validity type_key_validity (struct ddsi_domaingv *gv, struct ddsi_type *type)
{
  if (type->key_validity == DDSI_TYPE_KEY_UNKNOWN && type->state != DDSI_TYPE_INVALID && !type->retry_validation)
  {
    assert (type->state == DDSI_TYPE_PARTIAL_RESOLVED || type->state == DDSI_TYPE_RESOLVED);
    const dds_return_t ret = ddsi_xt_validate_key (gv, type);
    if (ret != DDS_RETCODE_OK && ret != DDS_RETCODE_OUT_OF_RESOURCES)
      set_type_key_invalid (gv, type);
  }
  return type->key_validity;
}

/* Validates the component of TYPE, resolving it if READY, and adds its
   members to CHANGED with WHAT changed about them */
static void check_component (struct ddsi_domaingv *gv, struct type_worklist *changed, struct ddsi_type *type, bool ready, bool validated, uint8_t what)
{
  struct ddsi_type *self = type;
  struct ddsi_type **members = type->scc ? type->scc->types : &self;
  const uint32_t count = type->scc ? type->scc->n_types : 1;
  const uint32_t old_depth = type->nesting_depth;
  const dds_return_t ret = validated ? DDS_RETCODE_OK : validate_component (gv, members, count);
  if (ret != DDS_RETCODE_OK && ret != DDS_RETCODE_OUT_OF_RESOURCES)
  {
    set_type_invalid (gv, type);
    return;
  }
  for (uint32_t i = 0; i < count; i++)
  {
    assert (members[i]->state == DDSI_TYPE_PARTIAL_RESOLVED);
    members[i]->retry_validation = ret != DDS_RETCODE_OK;
    if (ready && ret == DDS_RETCODE_OK)
    {
      members[i]->state = DDSI_TYPE_RESOLVED;
      if (gv->typelib_match_updates)
        ddsi_type_get_gpe_matches_impl (gv, members[i], &gv->typelib_match_updates->endpoints, &gv->typelib_match_updates->count);
    }
  }
  if (ret != DDS_RETCODE_OK)
    what = TYPE_CHANGED_UNKNOWN;
  else
  {
    if (type->nesting_depth > old_depth)
      what |= TYPE_CHANGED_DEPTH;
    if (ready)
    {
      what |= TYPE_CHANGED_RESOLVED;
      /* What was found about it in a key before may no longer hold, and
         while that is followed up, the types containing it can be resolved
         using it. The types it contains are resolved, so this is final. */
      for (uint32_t i = 0; i < count && type->state != DDSI_TYPE_INVALID; i++)
      {
        if (members[i]->key_validity == DDSI_TYPE_KEY_VALID)
        {
          members[i]->key_validity = DDSI_TYPE_KEY_UNKNOWN;
          (void) type_key_validity (gv, members[i]);
        }
      }
    }
  }
  for (uint32_t i = 0; i < count; i++)
    type_changed (changed, members[i], what);
}

/* Handles the consequences of what changed about CHILD for PARENT, a type
   containing it directly, as described by DEP */
static void child_changed (struct ddsi_domaingv *gv, struct type_worklist *changed, struct ddsi_type *parent, const struct ddsi_type_dep *dep, struct ddsi_type *child, uint8_t what)
{
  /* Its validity in a key matters to a type that has it in its key, so for
     the topic types with it in the key and to the types that are known to
     be valid in a key, a new definition and a changed view need checking.
     For all others, it is checked when it is needed. */
  if ((what & (TYPE_CHANGED_DEFINITION | TYPE_CHANGED_VIEW)) &&
      ((dep->uses & DDSI_XT_USE_KEY) || ((dep->uses & DDSI_XT_USE_IN_KEY) && parent->key_validity == DDSI_TYPE_KEY_VALID)))
  {
    (void) type_key_validity (gv, child);
  }

  /* A component is validated as a whole, so it does not matter to itself */
  if (parent->scc && parent->scc == child->scc)
    return;
  struct ddsi_type *self = parent;
  struct ddsi_type **members = parent->scc ? parent->scc->types : &self;
  const uint32_t count = parent->scc ? parent->scc->n_types : 1;
  const bool view = (what & (TYPE_CHANGED_DEFINITION | TYPE_CHANGED_VIEW)) && (dep->uses & DDSI_XT_USE_DEFINITION);
  if (parent->state == DDSI_TYPE_RESOLVED)
  {
    /* Resolved after the change, as it contains CHILD, but what it is in a
       key may have been found before */
    if (view)
    {
      for (uint32_t i = 0; i < count; i++)
        type_changed (changed, members[i], TYPE_CHANGED_VIEW);
    }
    return;
  }
  if (parent->state != DDSI_TYPE_PARTIAL_RESOLVED || (parent->scc && !parent->scc->active))
    return;

  const bool ready = (what & TYPE_CHANGED_RESOLVED) && component_deps_resolved (gv, members, count);
  /* Apart from what it is in a key, which is handled above, the validity of
     a type depends only on its definition, the nesting depth of the types it
     contains, and the definitions it looks at through those, so that only a
     change in those can change its validity. The depth of a component of a
     recursive type is that of its deepest member plus the number of other
     members. */
  const uint32_t internal = parent->scc ? parent->scc->n_types - 1 : 0;
  const bool deeper = (what & (TYPE_CHANGED_DEFINITION | TYPE_CHANGED_DEPTH)) && child->nesting_depth + 1 + internal > parent->nesting_depth;
  if (ready || view || deeper || (what & TYPE_CHANGED_UNKNOWN))
    check_component (gv, changed, parent, ready, false, view ? TYPE_CHANGED_VIEW : 0);
}

static dds_return_t update_type_state_locked (struct ddsi_domaingv *gv, struct ddsi_type *type, bool root_validated)
{
  assert (type->state == DDSI_TYPE_UNRESOLVED || type->state == DDSI_TYPE_REQUESTED || type->state == DDSI_TYPE_PARTIAL_RESOLVED);
  if (ddsi_xt_missing_definition (&type->xt))
    return DDS_RETCODE_OK;

  type->state = DDSI_TYPE_PARTIAL_RESOLVED;
  ddsi_type_scc_try_activate_locked (gv, type->scc);
  if (type->scc != NULL && !type->scc->active)
    return DDS_RETCODE_OK; /* Other members are still being constructed. */

  /* Validating each type containing it again, as was done before, takes time
     quadratic in the number of types when they arrive with the types that
     contain others first. Instead, the change is followed to the types that
     contain it as far as it matters. */
  struct type_worklist changed = { 0 };
  {
    struct ddsi_type *self = type;
    struct ddsi_type **members = type->scc ? type->scc->types : &self;
    const uint32_t count = type->scc ? type->scc->n_types : 1;
    for (uint32_t i = 0; i < count; i++)
    {
      members[i]->unresolved_dep = NULL;
      members[i]->deps_resolved = false;
      members[i]->key_validity = DDSI_TYPE_KEY_UNKNOWN;
    }
    const bool ready = component_deps_resolved (gv, members, count);
    check_component (gv, &changed, type, ready, root_validated, TYPE_CHANGED_DEFINITION | TYPE_CHANGED_VIEW);
  }

  struct ddsi_type *child;
  while ((child = type_worklist_take_first (&changed)) != NULL)
  {
    const uint8_t what = child->changes;
    child->changes = 0;
    if (child->state == DDSI_TYPE_INVALID)
      continue;
    /* A changed view can change what is in the key */
    if ((what & TYPE_CHANGED_VIEW) && child->key_validity == DDSI_TYPE_KEY_VALID)
    {
      child->key_validity = DDSI_TYPE_KEY_UNKNOWN;
      if (type_key_validity (gv, child) == DDSI_TYPE_KEY_UNKNOWN)
        child->key_validity = DDSI_TYPE_KEY_VALID; /* out of resources, keep what was known */
    }
    struct ddsi_type_dep key = { .dep_type_id = child->xt.id };
    ddsrt_avl_iter_t it;
    for (struct ddsi_type_dep *dep = ddsrt_avl_iter_succ_eq (&ddsi_typedeps_reverse_treedef, &gv->typedeps_reverse, &it, &key);
         dep && !ddsi_typeid_compare (&dep->dep_type_id, &key.dep_type_id) && child->state != DDSI_TYPE_INVALID;
         dep = ddsrt_avl_iter_next (&it))
    {
      struct ddsi_type *parent;
      if (dep->from_definition && (parent = ddsi_type_lookup_locked (gv, &dep->src_type_id)) != NULL && parent->state != DDSI_TYPE_INVALID)
        child_changed (gv, &changed, parent, dep, child, what);
    }
  }
  type_worklist_free (&changed);
  ddsrt_cond_etime_broadcast (&gv->typelib_resolved_cond);
  if (type->state == DDSI_TYPE_INVALID)
    return DDS_RETCODE_BAD_PARAMETER;
  return type->retry_validation ? DDS_RETCODE_OUT_OF_RESOURCES : DDS_RETCODE_OK;
}

dds_return_t ddsi_type_update_state_locked (struct ddsi_domaingv *gv, struct ddsi_type *type)
{
  return update_type_state_locked (gv, type, false);
}

/* On success, *type owns one reference; on failure, *type is NULL. */
static dds_return_t ddsi_type_new_impl (struct ddsi_domaingv *gv, struct ddsi_type **type, const struct DDS_XTypes_TypeIdentifier *type_id, const struct DDS_XTypes_TypeObject *type_obj, bool scc_component_verified)
  ddsrt_attribute_warn_unused_result ddsrt_nonnull((1,2,3));

static void ddsi_type_remove_typeobj_deps_locked (struct ddsi_domaingv *gv, struct ddsi_type *type);

/* An ordinary TypeObject hash includes its dependency IDs. A cycle outside a
   verified SCC would make a hash depend on itself through those IDs. We assume
   finding matching hashes for such a cycle is infeasible. A verified SCC owns
   its internal cycles, including those through aliases and plain collections.

   If the domain permits mismatched IDs, even a correctly hashed definition
   can close a cycle through an earlier mismatched binding. Check for such a
   cycle before committing the new field references. */
static bool type_has_unowned_cycle (struct ddsi_domaingv *gv, struct ddsi_type *type)
{
  if (!gv->config.allow_mismatching_typeid)
    return false;

  struct type_worklist work = { 0 };
  struct ddsrt_hh *visited = ddsi_type_visit_new ();
  const struct ddsi_type_scc *scc = type->scc;
  if (scc == NULL)
    type_worklist_append (&work, type);
  else
  {
    for (uint32_t i = 0; i < scc->n_types; i++)
      if (scc->types[i] != NULL)
        type_worklist_append (&work, scc->types[i]);
  }

  bool cycle = false;
  struct ddsi_type *node;
  while (!cycle && (node = type_worklist_take_first (&work)) != NULL)
  {
    if (ddsi_type_visit_seen (visited, node))
      continue;
    struct ddsi_type_dep key = { .src_type_id = node->xt.id };
    ddsrt_avl_iter_t it;
    for (struct ddsi_type_dep *dep = ddsrt_avl_iter_succ_eq (&ddsi_typedeps_treedef, &gv->typedeps, &it, &key);
         dep && !ddsi_typeid_compare (&dep->src_type_id, &key.src_type_id); dep = ddsrt_avl_iter_next (&it))
    {
      if (!dep->from_definition)
        continue;
      struct ddsi_type *child = ddsi_type_lookup_locked (gv, &dep->dep_type_id);
      assert (child != NULL);
      if (child == type || (scc != NULL && child->scc == scc))
      {
        if (scc == NULL || node->scc != scc)
        {
          cycle = true;
          break;
        }
      }
      else if (child->state != DDSI_TYPE_RESOLVED)
        type_worklist_append (&work, child);
    }
  }
  type_worklist_free (&work);
  ddsi_type_visit_free (visited);
  return cycle;
}

static bool type_id_matches_type_obj_id (const struct DDS_XTypes_TypeIdentifier *type_id, const ddsi_typeid_t *type_obj_id)
{
  if (!ddsi_typeid_compare_impl (&type_obj_id->x, type_id))
    return true;

  if (type_id->_d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
  {
    /* An SCC TypeIdentifier identifies the component, not the individual
       TypeObject. The caller must verify the component hash before allowing this
       minimal/complete-kind-only match to install a TypeObject. */
    return type_id->_u.sc_component_id.sc_component_id._d == type_obj_id->x._d;
  }

  return false;
}

static bool type_id_acceptable_for_type_obj_id (const struct ddsi_domaingv *gv, const struct DDS_XTypes_TypeIdentifier *type_id, const ddsi_typeid_t *type_obj_id)
{
  if (type_id_matches_type_obj_id (type_id, type_obj_id))
    return true;
  /* The hash may be ignored, but not the kind of the identifier */
  return gv->config.allow_mismatching_typeid && type_id->_d == type_obj_id->x._d;
}

static dds_return_t ddsi_type_new_impl (struct ddsi_domaingv *gv, struct ddsi_type **type, const struct DDS_XTypes_TypeIdentifier *type_id, const struct DDS_XTypes_TypeObject *type_obj, bool scc_component_verified)
{
  dds_return_t ret;
  assert (type);
  assert (!ddsi_typeid_is_none_impl (type_id));
  assert (!ddsi_type_lookup_locked_impl (gv, type_id));

  if (!gv->config.allow_recursive_types && ddsi_typeid_contains_scc_impl (type_id))
  {
    *type = NULL;
    return DDS_RETCODE_UNSUPPORTED;
  }

  if (type_obj != NULL && type_id->_d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT && !scc_component_verified)
  {
    TYPELIB_TRACE ("SCC type object for %s without component verification\n",
                   typelib_trace_make_typeid_str (&tistr, type_id));
    *type = NULL;
    return DDS_RETCODE_BAD_PARAMETER;
  }

  ddsi_typeid_t type_obj_id;
  memset (&type_obj_id, 0, sizeof (type_obj_id));
  if (type_obj && ((ret = ddsi_typeobj_get_hash_id (type_obj, &type_obj_id))
      || (ret = (type_id_acceptable_for_type_obj_id (gv, type_id, &type_obj_id) ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER))))
  {
    struct typelib_trace_typeid_str type_id_str, type_obj_id_str;
    GVWARNING ("non-matching type identifier (%s) and type object (%s)\n",
               typelib_trace_make_typeid_str (&type_id_str, type_id),
               typelib_trace_make_typeid_str (&type_obj_id_str, &type_obj_id.x));
    *type = NULL;
    return ret;
  }

  if ((*type = ddsrt_calloc (1, sizeof (**type))) == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;
  (*type)->gv = gv;
  (*type)->state = DDSI_TYPE_CONSTRUCTING;
  /* Recursive TypeObjects can refer back to the type currently being
     initialized. Insert it before loading dependencies so self-references find
     this object instead of creating an unresolved duplicate. The shallow id copy
     is only the AVL key until ddsi_xt_type_init_impl deep-copies it. */
  (*type)->xt.id.x = *type_id;
  if (type_id->_d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT &&
      (ret = ddsi_type_scc_attach_locked (gv, *type, &type_id->_u.sc_component_id)) != DDS_RETCODE_OK)
  {
    ddsi_type_free (*type);
    *type = NULL;
    return ret;
  }
  ddsrt_avl_insert (&ddsi_typelib_treedef, &gv->typelib, *type);

  /* Initialization and its error paths can release dependencies that refer back
     to this object. Keep a construction reference until its contents are either
     committed or completely unwound. CONSTRUCTING prevents SCC activation, so
     these references remain ordinary per-type references throughout rollback. */
  ddsi_type_ref_locked (gv, NULL, *type);
  TYPELIB_TRACE (" new %p", *type);
  ret = ddsi_xt_type_init_impl (gv, *type, type_id, type_obj);
  if (ret == DDS_RETCODE_OK && type_obj != NULL && !scc_component_verified && type_has_unowned_cycle (gv, *type))
    ret = DDS_RETCODE_BAD_PARAMETER;
  if (ret != DDS_RETCODE_OK)
  {
    assert ((*type)->scc == NULL || !(*type)->scc->active);
    ddsrt_avl_delete (&ddsi_typelib_treedef, &gv->typelib, *type);
    (*type)->state = DDSI_TYPE_INVALID;
    ddsi_type_remove_typeobj_deps_locked (gv, *type);
    ddsi_xt_type_fini_owned (gv, *type, &(*type)->xt, false);
    /* Back-references have been released without re-entering finalization.
       Let the last reference free the record and detach it from its SCC. */
    ddsi_type_unref_locked (gv, *type);
    *type = NULL;
    return ret;
  }
  /* Transfer the construction reference to the caller. If updating the state
     activates an SCC, this becomes an external reference to the component. */
  if (scc_component_verified)
  {
    /* The importer publishes the complete component after the last slot. */
    (*type)->state = DDSI_TYPE_PARTIAL_RESOLVED;
    return DDS_RETCODE_OK;
  }
  (*type)->state = DDSI_TYPE_UNRESOLVED;
  ret = ddsi_type_update_state_locked (gv, *type);
  if (ret != DDS_RETCODE_OK)
  {
    ddsi_type_unref_locked (gv, *type);
    *type = NULL;
  }
  return ret;
}

static dds_return_t ddsi_type_new (struct ddsi_domaingv *gv, struct ddsi_type **type, const struct DDS_XTypes_TypeIdentifier *type_id, const struct DDS_XTypes_TypeObject *type_obj)
  ddsrt_attribute_warn_unused_result ddsrt_nonnull((1,2,3));

static dds_return_t ddsi_type_new (struct ddsi_domaingv *gv, struct ddsi_type **type, const struct DDS_XTypes_TypeIdentifier *type_id, const struct DDS_XTypes_TypeObject *type_obj)
{
  return ddsi_type_new_impl (gv, type, type_id, type_obj, false);
}

static dds_return_t ddsi_type_add_typeobj_impl_common (
    struct ddsi_domaingv *gv,
    struct ddsi_type *type,
    const struct DDS_XTypes_TypeObject *type_obj,
    bool scc_component_verified,
    bool invalidate_on_failure)
{
  if (type->state == DDSI_TYPE_INVALID)
    return DDS_RETCODE_BAD_PARAMETER;
  if (type_state_has_valid_typeobj (type->state))
    return type->retry_validation ? ddsi_type_update_state_locked (gv, type) : DDS_RETCODE_OK;

  if (type->xt.id.x._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT && !scc_component_verified)
  {
    TYPELIB_TRACE ("SCC type object for %s without component verification\n",
                   typelib_trace_make_typeid_str (&tistr, &type->xt.id.x));
    return DDS_RETCODE_BAD_PARAMETER;
  }

  dds_return_t ret;
  ddsi_typeid_t type_id;
  ret = ddsi_typeobj_get_hash_id (type_obj, &type_id);
  if (ret != DDS_RETCODE_OK)
  {
    /* In case the object does not match the type id, reset the type's state to
       unresolved so that it can de resolved in case the correct type object
       is received */
    type->state = DDSI_TYPE_UNRESOLVED;
    return ret;
  }

  if (!type_id_acceptable_for_type_obj_id (gv, &type->xt.id.x, &type_id))
  {
    /* In case the object does not match the type id, reset the type's state to
       unresolved so that it can de resolved in case the correct type object
       is received */
    type->state = DDSI_TYPE_UNRESOLVED;
    return DDS_RETCODE_BAD_PARAMETER;
  }

  const enum ddsi_type_state prev_state = type->state;
  const bool typeobj_pending = prev_state == DDSI_TYPE_UNRESOLVED || prev_state == DDSI_TYPE_REQUESTED;
  /* Installing a TypeObject can recursively validate dependencies that refer
     back to this type. Mark it as in-progress so those nested validations don't
     inspect members that are still being filled in. */
  if (typeobj_pending)
    type->state = DDSI_TYPE_COMPLETING;

  ret = ddsi_xt_type_add_typeobj (gv, type, type_obj);
  if (ret == DDS_RETCODE_OK && !scc_component_verified && type_has_unowned_cycle (gv, type))
  {
    ddsi_xt_type_fini_owned (gv, type, &type->xt, false);
    ret = DDS_RETCODE_BAD_PARAMETER;
  }
  if (ret != DDS_RETCODE_OK)
  {
    if (typeobj_pending && type->state == DDSI_TYPE_COMPLETING)
      type->state = prev_state;
    ddsi_type_remove_typeobj_deps_locked (gv, type);
    if (invalidate_on_failure && ret != DDS_RETCODE_OUT_OF_RESOURCES)
    {
      /* Mark this type and all types that (indirectly) depend on this type
         invalid, because at this point we know that the type object that matches
         the type id for this type is invalid (except in case of a hash collision
         and a different valid type object exists with the same id) */
      set_type_invalid (gv, type);
    }
    return ret;
  }

  if (typeobj_pending && type->state == DDSI_TYPE_COMPLETING)
    type->state = prev_state;
  if (scc_component_verified)
  {
    type->state = DDSI_TYPE_PARTIAL_RESOLVED;
    return DDS_RETCODE_OK;
  }
  return ddsi_type_update_state_locked (gv, type);
}

static dds_return_t ddsi_type_add_typeobj_impl (struct ddsi_domaingv *gv, struct ddsi_type *type, const struct DDS_XTypes_TypeObject *type_obj, bool scc_component_verified)
{
  return ddsi_type_add_typeobj_impl_common (gv, type, type_obj, scc_component_verified, true);
}

dds_return_t ddsi_type_add_typeobj (struct ddsi_domaingv *gv, struct ddsi_type *type, const struct DDS_XTypes_TypeObject *type_obj)
{
  return ddsi_type_add_typeobj_impl (gv, type, type_obj, false);
}

struct type_scc_import_slot {
  struct ddsi_type *type;
  enum ddsi_type_state state;
  bool touched;
  bool created;
};

static bool type_scc_slot_has_valid_typeobj (
    const struct ddsi_type *type,
    const struct DDS_XTypes_TypeIdentifier *slot_type_id)
{
  return type != NULL &&
    type->xt.id.x._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT &&
    !ddsi_typeid_compare_impl (&type->xt.id.x, slot_type_id) &&
    type->scc != NULL &&
    ddsi_type_scc_materialized (type) &&
    type_state_has_valid_typeobj (type->state);
}

static dds_return_t type_scc_prepare_import_locked (
    struct ddsi_domaingv *gv,
    const struct DDS_XTypes_TypeIdentifierTypeObjectPair * const *slots,
    uint32_t nslots,
    struct type_scc_import_slot *import_slots,
    bool *already_installed)
{
  bool any_valid = false;
  bool all_valid = true;

  for (uint32_t n = 0; n < nslots; n++)
  {
    const struct DDS_XTypes_TypeIdentifier *slot_type_id = &slots[n]->type_identifier;
    struct ddsi_type *slot_type = ddsi_type_lookup_locked_impl (gv, slot_type_id);
    import_slots[n] = (struct type_scc_import_slot) {
      .type = slot_type,
      .state = slot_type ? slot_type->state : DDSI_TYPE_UNRESOLVED
    };

    if (slot_type == NULL)
    {
      all_valid = false;
      continue;
    }

    if (slot_type->xt.id.x._d != DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT ||
        ddsi_typeid_compare_impl (&slot_type->xt.id.x, slot_type_id) ||
        slot_type->scc == NULL ||
        !ddsi_type_scc_id_same_component_impl (&slot_type->xt.id.x._u.sc_component_id, &slot_type_id->_u.sc_component_id))
      return DDS_RETCODE_BAD_PARAMETER;

    if (type_state_has_valid_typeobj (slot_type->state))
    {
      if (!type_scc_slot_has_valid_typeobj (slot_type, slot_type_id))
        return DDS_RETCODE_BAD_PARAMETER;
      any_valid = true;
    }
    else
    {
      all_valid = false;
      if (slot_type->state != DDSI_TYPE_UNRESOLVED && slot_type->state != DDSI_TYPE_REQUESTED)
        return DDS_RETCODE_BAD_PARAMETER;
    }
  }

  /* A slot with a valid TypeObject is acceptable only when the whole verified
     component is already materialized.  Mixing valid slots with missing or
     unresolved slots would mean this import is trying to merge into a partial
     SCC, but the verified component is supposed to be exactly these slots. */
  if (any_valid && !all_valid)
    return DDS_RETCODE_BAD_PARAMETER;

  *already_installed = all_valid;
  return DDS_RETCODE_OK;
}

static void ddsi_type_remove_typeobj_deps_locked (struct ddsi_domaingv *gv, struct ddsi_type *type)
{
  type->unresolved_dep = NULL;
  type->deps_resolved = false;
  struct ddsi_type_dep cursor;
  memset (&cursor, 0, sizeof (cursor));
  ddsi_typeid_copy (&cursor.src_type_id, &type->xt.id);

  struct ddsi_type_dep *dep = &cursor;
  while ((dep = ddsrt_avl_lookup_succ (&ddsi_typedeps_treedef, &gv->typedeps, dep)) != NULL &&
         !ddsi_typeid_compare (&type->xt.id, &dep->src_type_id))
  {
    /* TypeInformation dependencies can predate the TypeObject install attempt;
       rollback only removes dependency records owned by this TypeObject. */
    if (!dep->from_definition)
      continue;
    if (dep->from_type_info)
    {
      dep->from_definition = false;
      continue;
    }

    ddsi_typeid_fini (&cursor.src_type_id);
    ddsi_typeid_fini (&cursor.dep_type_id);
    ddsi_typeid_copy (&cursor.src_type_id, &dep->src_type_id);
    ddsi_typeid_copy (&cursor.dep_type_id, &dep->dep_type_id);

    type_dep_trace (gv, "rollback ", dep);
    ddsrt_avl_delete (&ddsi_typedeps_treedef, &gv->typedeps, dep);
    ddsrt_avl_delete (&ddsi_typedeps_reverse_treedef, &gv->typedeps_reverse, dep);
    ddsi_typeid_fini (&dep->src_type_id);
    ddsi_typeid_fini (&dep->dep_type_id);
    ddsrt_free (dep);
    dep = &cursor;
  }

  ddsi_typeid_fini (&cursor.src_type_id);
  ddsi_typeid_fini (&cursor.dep_type_id);
}

static void type_scc_import_rollback_locked (
    struct ddsi_domaingv *gv,
    struct type_scc_import_slot *import_slots,
    uint32_t nslots)
{
  /* The import owns a reference to every touched slot, so finalizing one slot
     cannot free another slot still scheduled for cleanup. */
  for (uint32_t n = 0; n < nslots; n++)
  {
    struct ddsi_type *type = import_slots[n].type;
    if (!import_slots[n].touched || type == NULL)
      continue;

    assert (type->scc == NULL || !type->scc->active);
    ddsi_type_remove_typeobj_deps_locked (gv, type);
    ddsi_xt_type_fini_owned (gv, type, &type->xt, false);
    if (!import_slots[n].created)
      type->state = import_slots[n].state;
  }

  for (uint32_t n = 0; n < nslots; n++)
  {
    struct ddsi_type *type = import_slots[n].type;
    if (!import_slots[n].touched || !import_slots[n].created || type == NULL)
      continue;

    if (!ddsi_typeid_is_none (&type->xt.id) && ddsi_type_lookup_locked (gv, &type->xt.id) == type)
      ddsrt_avl_delete (&ddsi_typelib_treedef, &gv->typelib, type);
    ddsi_type_scc_detach (type);
  }
}

dds_return_t ddsi_type_add_scc_typeobjs_locked (
    struct ddsi_domaingv *gv,
    const dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair *pairs,
    const struct DDS_XTypes_TypeIdentifier *type_id,
    bool require_complete,
    bool *complete)
{
  assert (type_id->_d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
  if (!gv->config.allow_recursive_types)
    return DDS_RETCODE_UNSUPPORTED;
  const uint32_t nslots = (uint32_t) type_id->_u.sc_component_id.scc_length;
  const struct DDS_XTypes_TypeIdentifierTypeObjectPair **slots = NULL;
  *complete = false;
  dds_return_t ret = nslots == 0 ? DDS_RETCODE_BAD_PARAMETER :
    type_scc_verify_component_pairs (gv, pairs, &type_id->_u.sc_component_id, require_complete, &slots, complete);
  TYPELIB_IMPORT_TRACE ("SCC import verify %s pairs=%"PRIu32" require-complete=%d ret=%d complete=%d\n",
                        typelib_trace_make_typeid_str (&tistr, type_id), pairs->_length,
                        require_complete, ret, *complete);
  if (ret != DDS_RETCODE_OK || !*complete)
    return (ret != DDS_RETCODE_OK || !require_complete) ? ret : DDS_RETCODE_BAD_PARAMETER;

  struct type_scc_import_slot import_slots[DDSI_TYPE_SCC_MAX_WIRE_TYPES] = { 0 };
  bool already_installed = false;
  ret = type_scc_prepare_import_locked (gv, slots, nslots, import_slots, &already_installed);
  if (ret != DDS_RETCODE_OK || already_installed)
  {
    ddsrt_free (slots);
    if (already_installed && import_slots[0].type->retry_validation)
      return ddsi_type_update_state_locked (gv, import_slots[0].type);
    return ret;
  }

  struct ddsi_type_scc *import_scc = NULL;
  uint32_t import_scc_n_types = 0;
  for (uint32_t n = 0; import_scc == NULL && n < nslots; n++)
  {
    if (import_slots[n].type != NULL && import_slots[n].type->scc != NULL)
    {
      import_scc = import_slots[n].type->scc;
      import_scc_n_types = import_scc->n_types;
    }
  }

  for (uint32_t n = 0; ret == DDS_RETCODE_OK && n < nslots; n++)
  {
    const struct DDS_XTypes_TypeIdentifier *slot_type_id = &slots[n]->type_identifier;
    /* Earlier slots can create unresolved dependencies for later slots. */
    struct ddsi_type *slot_type = ddsi_type_lookup_locked_impl (gv, slot_type_id);
    import_slots[n].created = import_slots[n].type == NULL;
    TYPELIB_IMPORT_TRACE ("SCC import slot %"PRIu32"/%"PRIu32" %s existing=%p state=%s scc=%p materialized=%d\n",
                          n + 1, nslots, typelib_trace_make_typeid_str (&tistr, slot_type_id),
                          (void *) slot_type, slot_type ? type_state_str (slot_type->state) : "(new)",
                          slot_type ? (void *) slot_type->scc : NULL, ddsi_type_scc_materialized (slot_type));
    if (slot_type == NULL)
    {
      ret = ddsi_type_new_impl (gv, &slot_type, slot_type_id, &slots[n]->type_object, true);
      if (ret == DDS_RETCODE_OK)
      {
        import_slots[n].type = slot_type;
        import_slots[n].touched = true;
      }
    }
    else
    {
      ddsi_type_ref_locked (gv, &import_slots[n].type, slot_type);
      import_slots[n].touched = true;
      ret = ddsi_type_add_typeobj_impl_common (gv, slot_type, &slots[n]->type_object, true, false);
    }
    if (ret == DDS_RETCODE_OK && import_scc == NULL && slot_type != NULL && slot_type->scc != NULL)
    {
      import_scc = slot_type->scc;
      import_scc_n_types = import_scc->n_wire_types;
    }
    TYPELIB_IMPORT_TRACE ("SCC import slot %"PRIu32"/%"PRIu32" %s ret=%d state=%s scc=%p materialized=%d\n",
                          n + 1, nslots, typelib_trace_make_typeid_str (&tistr, slot_type_id), ret,
                          slot_type ? type_state_str (slot_type->state) : "(none)",
                          slot_type ? (void *) slot_type->scc : NULL, ddsi_type_scc_materialized (slot_type));
  }
  if (ret == DDS_RETCODE_OK)
  {
    assert (import_scc != NULL && !import_scc->active);
    /* Slot validation during decoding may have deferred cross-slot checks.
       Recheck the materialized component while the import can still roll back. */
    if (type_has_unowned_cycle (gv, import_slots[0].type))
      ret = DDS_RETCODE_BAD_PARAMETER;
    else
      ret = validate_component (gv, import_scc->types, import_scc->n_types);
  }
  if (ret != DDS_RETCODE_OK)
  {
    if (import_scc != NULL && !import_scc->active)
      ddsi_type_scc_rollback_suffix_types (import_scc, import_scc_n_types);
    type_scc_import_rollback_locked (gv, import_slots, nslots);
    if (ret == DDS_RETCODE_BAD_PARAMETER || ret == DDS_RETCODE_UNSUPPORTED)
    {
      /* All slots belong to the verified component. Release staged fields
         first, then reject surviving placeholders and their actual users. */
      for (uint32_t n = 0; n < nslots; n++)
      {
        struct ddsi_type *member = ddsi_type_lookup_locked_impl (gv, &slots[n]->type_identifier);
        if (member && member->state != DDSI_TYPE_INVALID)
          set_type_invalid (gv, member);
      }
    }
  }
  else
    ret = update_type_state_locked (gv, import_slots[0].type, true);
  for (uint32_t n = 0; n < nslots; n++)
  {
    if (import_slots[n].touched)
      ddsi_type_unref_locked (gv, import_slots[n].type);
  }
  ddsrt_free (slots);
  return ret;
}

static dds_return_t ddsi_type_register_dep_impl (struct ddsi_domaingv *gv, const ddsi_typeid_t *src_type_id, struct ddsi_type **dst_dep_type, const struct DDS_XTypes_TypeIdentifier *dep_tid, bool from_type_info)
  ddsrt_nonnull((1,2,3,4));

static dds_return_t ddsi_type_register_dep_impl (struct ddsi_domaingv *gv, const ddsi_typeid_t *src_type_id, struct ddsi_type **dst_dep_type, const struct DDS_XTypes_TypeIdentifier *dep_tid, bool from_type_info)
{
  if (ddsi_typeid_is_none_impl (dep_tid))
    return DDS_RETCODE_BAD_PARAMETER;
  if (!gv->config.allow_recursive_types && ddsi_typeid_contains_scc_impl (dep_tid))
    return DDS_RETCODE_UNSUPPORTED;

  const struct ddsi_type_dep key = { .src_type_id = *src_type_id, .dep_type_id = { .x = *dep_tid } };
  struct ddsi_type_dep *dep = ddsrt_avl_lookup (&ddsi_typedeps_treedef, &gv->typedeps, &key);
  const bool new_edge = dep == NULL;
  if (new_edge)
  {
    dep = ddsrt_calloc (1, sizeof (*dep));
    ddsi_typeid_copy (&dep->src_type_id, &key.src_type_id);
    ddsi_typeid_copy (&dep->dep_type_id, &key.dep_type_id);
    dep->from_type_info = from_type_info;
    ddsrt_avl_insert (&ddsi_typedeps_treedef, &gv->typedeps, dep);
    ddsrt_avl_insert (&ddsi_typedeps_reverse_treedef, &gv->typedeps_reverse, dep);
  }
  type_dep_trace (gv, new_edge ? "add " : "has ", dep);

  /* A TypeInformation entry owns at most one reference. Each field in a
     definition owns its own reference, including fields first seen as hints. */
  const bool acquire_ref = new_edge || !from_type_info;
  const bool was_from_definition = dep->from_definition;
  dep->from_definition |= !from_type_info;
  dds_return_t ret = DDS_RETCODE_OK;
  bool release_ref = false;
  if (acquire_ref)
    ret = ddsi_type_ref_id_locked (gv, dst_dep_type, &key.dep_type_id);
  else if ((*dst_dep_type = ddsi_type_lookup_locked (gv, &key.dep_type_id)) == NULL)
    ret = DDS_RETCODE_ERROR;

  if (ret == DDS_RETCODE_OK)
  {
    struct ddsi_type *src_type = ddsi_type_lookup_locked (gv, src_type_id);
    if ((*dst_dep_type)->state == DDSI_TYPE_INVALID)
      ret = DDS_RETCODE_BAD_PARAMETER;
    else if (!from_type_info)
      ret = ddsi_type_scc_update_for_dep_locked (gv, src_type, *dst_dep_type, new_edge || !was_from_definition);

    if (ret == DDS_RETCODE_OK)
    {
      const bool was_internal_active_scc_ref = ddsi_type_dep_is_active_scc_internal (src_type, *dst_dep_type);
      if (src_type != NULL)
        ddsi_type_scc_try_activate_locked (gv, src_type->scc);
      ddsi_type_scc_try_activate_locked (gv, (*dst_dep_type)->scc);
      if (acquire_ref && was_internal_active_scc_ref)
      {
        ddsi_type_unref_locked (gv, *dst_dep_type);
        if (new_edge)
          dep->from_type_info = false;
      }
      return DDS_RETCODE_OK;
    }
    release_ref = acquire_ref;
  }

  dep->from_definition = was_from_definition;
  if (new_edge)
  {
    ddsrt_avl_delete (&ddsi_typedeps_treedef, &gv->typedeps, dep);
    ddsrt_avl_delete (&ddsi_typedeps_reverse_treedef, &gv->typedeps_reverse, dep);
    ddsi_typeid_fini (&dep->src_type_id);
    ddsi_typeid_fini (&dep->dep_type_id);
    ddsrt_free (dep);
  }
  if (release_ref)
    ddsi_type_unref_locked (gv, *dst_dep_type);
  *dst_dep_type = NULL;
  return ret;
}

/* Whether the definition of TYPE can make types that were examined for the
   suffix types of a component lead back to it (see ddsi_type_scc_free_type):
   that of a type that can be a suffix type, except for a plain collection,
   which gets its definition when it is created, when only the types being
   defined that contain it can lead to it. */
static bool type_definition_can_extend_suffixes (const struct ddsi_type *type)
{
  if (type == NULL)
    return true;
  switch (type->xt.kind)
  {
    case DDSI_TYPEID_KIND_PLAIN_COLLECTION_MINIMAL:
    case DDSI_TYPEID_KIND_PLAIN_COLLECTION_COMPLETE:
      return false;
    default:
      return ddsi_type_scc_free_type (type);
  }
}

dds_return_t ddsi_type_register_dep (struct ddsi_domaingv *gv, const ddsi_typeid_t *src_type_id, struct ddsi_type **dst_dep_type, const struct DDS_XTypes_TypeIdentifier *dep_tid)
{
  /* Before, for the components found to include it while the type it
     depends on is created, and after, for those that may now lead to it */
  const bool extends = type_definition_can_extend_suffixes (ddsi_type_lookup_locked (gv, src_type_id));
  if (extends)
    gv->typelib_suffix_gen++;
  dds_return_t ret = ddsi_type_register_dep_impl (gv, src_type_id, dst_dep_type, dep_tid, false);
  if (extends)
    gv->typelib_suffix_gen++;
  return ret;
}

static void type_unref_many_locked (struct ddsi_domaingv *gv, struct ddsi_type **types, uint32_t ntypes)
{
  if (types == NULL)
    return;
  for (uint32_t n = 0; n < ntypes; n++)
    ddsi_type_unref_locked (gv, types[n]);
  ddsrt_free (types);
}

static dds_return_t type_ref_scc_pairseq_locked (
    struct ddsi_domaingv *gv,
    const dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair *pairs,
    struct ddsi_type ***types,
    uint32_t *ntypes)
{
  dds_return_t ret = DDS_RETCODE_OK;
  *types = NULL;
  *ntypes = 0;
  if (pairs->_length == 0)
    return ret;

  struct ddsi_type **refs = ddsrt_calloc (pairs->_length, sizeof (*refs));
  if (refs == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;

  for (uint32_t n = 0; n < pairs->_length && ret == DDS_RETCODE_OK; n++)
  {
    const struct DDS_XTypes_TypeIdentifier *type_id = &pairs->_buffer[n].type_identifier;
    if (type_id->_d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT && type_id->_u.sc_component_id.scc_index == 0)
    {
      /* Not a type: the component is imported from its member pairs */
      TYPELIB_IMPORT_TRACE ("skip SCCIdentifier pair %s\n", typelib_trace_make_typeid_str (&tistr, type_id));
      continue;
    }
    struct ddsi_type *type = NULL;
    ret = ddsi_type_ref_id_locked_impl (gv, &type, type_id);
    if (ret == DDS_RETCODE_OK && type != NULL)
      refs[(*ntypes)++] = type;
  }
  if (ret != DDS_RETCODE_OK)
  {
    type_unref_many_locked (gv, refs, *ntypes);
    *ntypes = 0;
    return ret;
  }

  *types = refs;
  return ret;
}

static dds_return_t type_add_dep (
    struct ddsi_domaingv *gv,
    struct ddsi_type *type,
    const ddsi_typemap_t *type_map,
    const struct DDS_XTypes_TypeIdentifier *dep_type_id,
    uint32_t *n_match_upd,
    struct ddsi_generic_proxy_endpoint ***gpe_match_upd)
{
  dds_return_t ret;

  if (!ddsi_typeid_compare_impl (&type->xt.id.x, dep_type_id))
  {
    TYPELIB_IMPORT_TRACE ("skip self dependency %s\n", typelib_trace_make_typeid_str (&tistr, dep_type_id));
    return DDS_RETCODE_OK;
  }

  struct ddsi_type *dst_dep_type = NULL;
  if ((ret = ddsi_type_register_dep_impl (gv, &type->xt.id, &dst_dep_type, dep_type_id, true)) != DDS_RETCODE_OK)
    return ret;
  assert (dst_dep_type);
  {
    struct typelib_trace_typeid_str depstr;
    TYPELIB_IMPORT_TRACE ("registered dep %s -> %s dst=%p state=%s scc=%p materialized=%d typemap=%d\n",
                          typelib_trace_make_typeid_str (&tistr, &type->xt.id.x),
                          typelib_trace_make_typeid_str (&depstr, dep_type_id),
                          (void *) dst_dep_type, type_state_str (dst_dep_type->state),
                          (void *) dst_dep_type->scc, ddsi_type_scc_materialized (dst_dep_type),
                          type_map != NULL);
  }
  if (!type_map)
  {
    TYPELIB_IMPORT_TRACE ("skip dep import for %s: no TypeMap\n",
                          typelib_trace_make_typeid_str (&tistr, dep_type_id));
    return DDS_RETCODE_OK;
  }
  const bool dep_is_scc = dep_type_id->_d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT;
  if (ddsi_type_resolved_locked (gv, dst_dep_type, DDSI_TYPE_IGNORE_DEPS) &&
      (!dep_is_scc || ddsi_type_scc_materialized (dst_dep_type)))
  {
    TYPELIB_IMPORT_TRACE ("skip dep import for %s: resolved-ignore-deps state=%s materialized=%d\n",
                          typelib_trace_make_typeid_str (&tistr, dep_type_id),
                          type_state_str (dst_dep_type->state), ddsi_type_scc_materialized (dst_dep_type));
    assert_scc_materialized (gv, dst_dep_type, dep_type_id, "dependency import");
    return DDS_RETCODE_OK;
  }

  if (dep_is_scc)
  {
    bool complete = false;
    uint32_t nrefs = 0;
    struct ddsi_type **refs = NULL;
    const dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair *pairs = typemap_typeobj_pairseq (type_map, dep_type_id);
    assert (pairs);
    assert (n_match_upd && gpe_match_upd);
    TYPELIB_IMPORT_TRACE ("import SCC dep %s pairs=%"PRIu32"\n",
                          typelib_trace_make_typeid_str (&tistr, dep_type_id), pairs->_length);
    if ((ret = type_ref_scc_pairseq_locked (gv, pairs, &refs, &nrefs)) == DDS_RETCODE_OK &&
        (ret = ddsi_type_add_scc_typeobjs_locked (gv, pairs, dep_type_id, true, &complete)) == DDS_RETCODE_OK)
    {
      assert (complete);
      const struct ddsi_type *dep_type = ddsi_type_lookup_locked_impl (gv, dep_type_id);
      TYPELIB_IMPORT_TRACE ("import SCC dep %s complete=%d dep=%p state=%s materialized=%d\n",
                            typelib_trace_make_typeid_str (&tistr, dep_type_id), complete,
                            (const void *) dep_type, dep_type ? type_state_str (dep_type->state) : "(none)",
                            ddsi_type_scc_materialized (dep_type));
      assert_scc_materialized (gv, dep_type, dep_type_id, "dependency SCC import");
      if (!ddsi_type_scc_materialized (dep_type))
        ret = DDS_RETCODE_BAD_PARAMETER;
      else
        ddsi_type_get_gpe_matches (gv, type, gpe_match_upd, n_match_upd);
    }
    type_unref_many_locked (gv, refs, nrefs);
  }
  else
  {
    const struct DDS_XTypes_TypeObject *dep_type_obj = ddsi_typemap_typeobj (type_map, dep_type_id);
    if (dep_type_obj)
    {
      assert (n_match_upd && gpe_match_upd);
      if ((ret = ddsi_type_add_typeobj (gv, dst_dep_type, dep_type_obj)) == DDS_RETCODE_OK)
        ddsi_type_get_gpe_matches (gv, type, gpe_match_upd, n_match_upd);
      TYPELIB_IMPORT_TRACE ("import dep TypeObject %s ret=%d state=%s materialized=%d\n",
                            typelib_trace_make_typeid_str (&tistr, dep_type_id), ret,
                            type_state_str (dst_dep_type->state), ddsi_type_scc_materialized (dst_dep_type));
    }
    else
    {
      TYPELIB_IMPORT_TRACE ("skip dep import for %s: TypeMap has no TypeObject\n",
                            typelib_trace_make_typeid_str (&tistr, dep_type_id));
    }
  }
  return ret;
}

static void warn_invalid_scc_dependency (struct ddsi_domaingv *gv, const struct ddsi_type *type, const struct DDS_XTypes_TypeIdentifier *dep_type_id, const ddsi_guid_t *proxy_guid)
{
  struct typelib_trace_typeid_str depstr;
  if (proxy_guid != NULL)
    GVWARNING ("endpoint "PGUIDFMT": invalid SCC dependency %s\n", PGUID (*proxy_guid),
               typelib_trace_make_typeid_str (&depstr, dep_type_id));
  else
  {
    struct typelib_trace_typeid_str typestr;
    GVWARNING ("type %s: invalid SCC dependency %s\n", typelib_trace_make_typeid_str (&typestr, &type->xt.id.x),
               typelib_trace_make_typeid_str (&depstr, dep_type_id));
  }
}

static dds_return_t type_add_deps (struct ddsi_domaingv *gv, struct ddsi_type *type, const ddsi_typeinfo_t *type_info, const ddsi_typemap_t *type_map, ddsi_typeid_kind_t kind, const ddsi_guid_t *proxy_guid, uint32_t *n_match_upd, struct ddsi_generic_proxy_endpoint ***gpe_match_upd)
{
  assert (type_info);
  assert (kind == DDSI_TYPEID_KIND_MINIMAL || kind == DDSI_TYPEID_KIND_COMPLETE);
  dds_return_t ret = DDS_RETCODE_OK;
  if ((kind == DDSI_TYPEID_KIND_MINIMAL && !type_info->x.minimal.dependent_typeid_count)
    || (kind == DDSI_TYPEID_KIND_COMPLETE && !type_info->x.complete.dependent_typeid_count))
    return ret;

  const dds_sequence_DDS_XTypes_TypeIdentifierWithSize *dep_ids =
    (kind == DDSI_TYPEID_KIND_COMPLETE) ? &type_info->x.complete.dependent_typeids : &type_info->x.minimal.dependent_typeids;

  for (uint32_t n = 0; dep_ids && n < dep_ids->_length && ret == DDS_RETCODE_OK; n++)
  {
    const struct DDS_XTypes_TypeIdentifier *dep_type_id = &dep_ids->_buffer[n].type_id;
    if (!gv->config.allow_recursive_types && ddsi_typeid_contains_scc_impl (dep_type_id))
      return DDS_RETCODE_UNSUPPORTED;
    if (dep_type_id->_d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
    {
      /* Either a member or the SCCIdentifier (index 0) of a component
         (XTypes 1.3 7.6.3.2.1). Both stand for all members of the component,
         because a member cannot be resolved without the others. */
      if (!ddsi_type_scc_ref_is_valid_impl (&dep_type_id->_u.sc_component_id))
      {
        warn_invalid_scc_dependency (gv, type, dep_type_id, proxy_guid);
        return DDS_RETCODE_BAD_PARAMETER;
      }
      for (int32_t i = 1; i <= dep_type_id->_u.sc_component_id.scc_length && ret == DDS_RETCODE_OK; i++)
      {
        struct DDS_XTypes_TypeIdentifier dep_type_id_i = *dep_type_id;
        dep_type_id_i._u.sc_component_id.scc_index = i;
        ret = type_add_dep (gv, type, type_map, &dep_type_id_i, n_match_upd, gpe_match_upd);
      }
    }
    else
      ret = type_add_dep (gv, type, type_map, dep_type_id, n_match_upd, gpe_match_upd);
  }
  return ret;
}

void ddsi_type_ref_locked (struct ddsi_domaingv *gv, struct ddsi_type **type, const struct ddsi_type *src)
{
  assert (src);
  struct ddsi_type *t = (struct ddsi_type *) src;
  if (t->scc != NULL && t->scc->active)
  {
    assert (!t->scc->freeing);
    t->scc->refc++;
    TYPELIB_TRACE ("ref ddsi_type %p scc %p refc %"PRIu32"\n", t, t->scc, t->scc->refc);
  }
  else
  {
    t->refc++;
    TYPELIB_TRACE ("ref ddsi_type %p refc %"PRIu32"\n", t, t->refc);
  }
  if (type)
    *type = t;
}

void ddsi_type_ref_dep_locked (struct ddsi_domaingv *gv, const struct ddsi_type *owner, struct ddsi_type **type, const struct ddsi_type *src)
{
  if (ddsi_type_dep_is_active_scc_internal (owner, src))
  {
    *type = (struct ddsi_type *) src;
  }
  else
    ddsi_type_ref_locked (gv, type, src);
}

void ddsi_type_ref (struct ddsi_domaingv *gv, struct ddsi_type **type, const struct ddsi_type *src)
{
  ddsrt_mutex_lock (&gv->typelib_lock);
  ddsi_type_ref_locked (gv, type, src);
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

dds_return_t ddsi_type_ref_id_locked_impl (struct ddsi_domaingv *gv, struct ddsi_type **type, const struct DDS_XTypes_TypeIdentifier *type_id)
{
  dds_return_t ret = DDS_RETCODE_OK;
  if (ddsi_typeid_is_none_impl (type_id))
    return DDS_RETCODE_BAD_PARAMETER;
  if (!gv->config.allow_recursive_types && ddsi_typeid_contains_scc_impl (type_id))
  {
    if (type)
      *type = NULL;
    return DDS_RETCODE_UNSUPPORTED;
  }

  TYPELIB_TRACE ("ref ddsi_type type-id %s", typelib_trace_make_typeid_str (&tistr, type_id));
  struct ddsi_type *t = ddsi_type_lookup_locked_impl (gv, type_id);
  if (t != NULL)
    ddsi_type_ref_locked (gv, NULL, t);
  else
    ret = ddsi_type_new (gv, &t, type_id, NULL);
  if (type)
    *type = t;
  return ret;
}

dds_return_t ddsi_type_ref_id_locked (struct ddsi_domaingv *gv, struct ddsi_type **type, const ddsi_typeid_t *type_id)
{
  return ddsi_type_ref_id_locked_impl (gv, type, &type_id->x);
}

/* An SCCIdentifier (scc_index 0) identifies a component, not one of its
   types (XTypes 1.3 7.3.4.9.3), so it can't be the type of a topic. */
static bool typeid_is_scc_identifier (const struct DDS_XTypes_TypeIdentifier *type_id)
{
  return type_id->_d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT && type_id->_u.sc_component_id.scc_index == 0;
}

static void warn_scc_identifier_root (struct ddsi_domaingv *gv, const struct DDS_XTypes_TypeIdentifier *type_id, const ddsi_guid_t *proxy_guid)
{
  struct typelib_trace_typeid_str idstr;
  if (proxy_guid != NULL)
    GVWARNING ("endpoint "PGUIDFMT": topic type %s is an SCCIdentifier (scc_index 0), which does not identify a type\n",
               PGUID (*proxy_guid), typelib_trace_make_typeid_str (&idstr, type_id));
  else
    GVWARNING ("topic type %s is an SCCIdentifier (scc_index 0), which does not identify a type\n",
               typelib_trace_make_typeid_str (&idstr, type_id));
}

bool ddsi_typeinfo_root_is_scc_identifier (struct ddsi_domaingv *gv, const ddsi_typeinfo_t *type_info, const ddsi_guid_t *proxy_guid)
{
  const struct DDS_XTypes_TypeIdentifier *roots[] = {
    &type_info->x.minimal.typeid_with_size.type_id,
    &type_info->x.complete.typeid_with_size.type_id
  };
  for (size_t n = 0; n < sizeof (roots) / sizeof (roots[0]); n++)
  {
    if (typeid_is_scc_identifier (roots[n]))
    {
      warn_scc_identifier_root (gv, roots[n], proxy_guid);
      return true;
    }
  }
  return false;
}

static bool valid_top_level_type (const struct ddsi_type *type)
{
  if (type->state == DDSI_TYPE_INVALID)
    return false;
  if (type->xt.kind != DDSI_TYPEID_KIND_COMPLETE && type->xt.kind != DDSI_TYPEID_KIND_MINIMAL)
    return false;
  while (ddsi_xt_has_definition (&type->xt) && type->xt._d == DDS_XTypes_TK_ALIAS)
    type = type->xt._u.alias.related_type;
  return (ddsi_xt_missing_definition (&type->xt) || type->xt._d == DDS_XTypes_TK_STRUCTURE || type->xt._d == DDS_XTypes_TK_UNION);
}

static int compare_proxy_endpoints (const void *va, const void *vb)
{
  struct ddsi_generic_proxy_endpoint * const *a = va;
  struct ddsi_generic_proxy_endpoint * const *b = vb;
  return ddsi_compare_guid (&(*a)->e.guid, &(*b)->e.guid);
}

void ddsi_type_rematch_endpoints (const struct ddsi_domaingv *gv, struct ddsi_type_match_updates *matches)
{
  /* Both representations and validation retries can name the same endpoint. */
  if (matches->count > 1)
    qsort (matches->endpoints, matches->count, sizeof (*matches->endpoints), compare_proxy_endpoints);
  for (uint32_t i = 0; i < matches->count; i++)
    if (i == 0 || matches->endpoints[i] != matches->endpoints[i - 1])
      ddsi_update_proxy_endpoint_matching (gv, matches->endpoints[i]);
  ddsrt_free (matches->endpoints);
}

static dds_return_t type_add_ref_impl (struct ddsi_domaingv *gv, struct ddsi_type **type, const ddsi_typeinfo_t *type_info, const ddsi_typemap_t *type_map, ddsi_typeid_kind_t kind)
{
  struct ddsi_type_match_updates matches = { 0 };
  dds_return_t ret = DDS_RETCODE_OK;
  bool resolved = false;
  uint32_t n_scc_import_refs = 0;
  struct ddsi_type **scc_import_refs = NULL;
  const struct DDS_XTypes_TypeIdentifier *type_id = (kind == DDSI_TYPEID_KIND_MINIMAL) ? &type_info->x.minimal.typeid_with_size.type_id : &type_info->x.complete.typeid_with_size.type_id;
  /* The type objects are needed for a local type: a type map that is missing
     or could not be read means its type information is unusable */
  if (type_map == NULL)
    return DDS_RETCODE_BAD_PARAMETER;
  const struct DDS_XTypes_TypeObject *type_obj = ddsi_typemap_typeobj (type_map, type_id);

  assert (kind == DDSI_TYPEID_KIND_MINIMAL || kind == DDSI_TYPEID_KIND_COMPLETE);
  /* Keep collected proxy endpoints alive through their matching updates. */
  struct ddsi_thread_state *thrst = ddsi_lookup_thread_state ();
  ddsi_thread_state_awake (thrst, gv);
  ddsrt_mutex_lock (&gv->typelib_lock);
  /* A TypeObject in this map can resolve a proxy using a different root. */
  assert (gv->typelib_match_updates == NULL);
  gv->typelib_match_updates = &matches;
  struct ddsi_type *t = ddsi_type_lookup_locked_impl (gv, type_id);
  const bool resolved_ignore_deps = t != NULL && ddsi_type_resolved_locked (gv, t, DDSI_TYPE_IGNORE_DEPS);
  TYPELIB_IMPORT_TRACE ("top-level add kind=%s id=%s existing=%p state=%s resolved-ignore-deps=%d scc=%p materialized=%d typeobj=%d\n",
                        kind == DDSI_TYPEID_KIND_MINIMAL ? "minimal" : "complete",
                        typelib_trace_make_typeid_str (&tistr, type_id),
                        (void *) t, t ? type_state_str (t->state) : "(new)",
                        resolved_ignore_deps, t ? (void *) t->scc : NULL,
                        ddsi_type_scc_materialized (t), type_obj != NULL);
  if (!gv->config.allow_recursive_types && ddsi_typeid_contains_scc_impl (type_id))
  {
    ret = DDS_RETCODE_UNSUPPORTED;
    goto unlock;
  }
  if (typeid_is_scc_identifier (type_id))
  {
    warn_scc_identifier_root (gv, type_id, NULL);
    ret = DDS_RETCODE_BAD_PARAMETER;
    goto unlock;
  }
  if (type_id->_d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
  {
    if (t == NULL || !ddsi_type_resolved_locked (gv, t, DDSI_TYPE_IGNORE_DEPS) || !ddsi_type_scc_materialized (t))
    {
      bool complete = false;
      const dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair *pairs = typemap_typeobj_pairseq (type_map, type_id);
      assert (pairs);
      TYPELIB_IMPORT_TRACE ("top-level SCC import %s pairs=%"PRIu32"\n",
                            typelib_trace_make_typeid_str (&tistr, type_id), pairs->_length);
      if ((ret = type_ref_scc_pairseq_locked (gv, pairs, &scc_import_refs, &n_scc_import_refs)) != DDS_RETCODE_OK ||
          (ret = ddsi_type_add_scc_typeobjs_locked (gv, pairs, type_id, true, &complete)) != DDS_RETCODE_OK)
      {
        type_unref_many_locked (gv, scc_import_refs, n_scc_import_refs);
        goto unlock;
      }
      assert (complete);
      resolved = true;
      t = ddsi_type_lookup_locked_impl (gv, type_id);
      if (t == NULL)
      {
        ret = DDS_RETCODE_ERROR;
        type_unref_many_locked (gv, scc_import_refs, n_scc_import_refs);
        goto unlock;
      }
      if (!ddsi_type_scc_materialized (t))
      {
        assert_scc_materialized (gv, t, type_id, "top-level SCC import");
        ret = DDS_RETCODE_BAD_PARAMETER;
        type_unref_many_locked (gv, scc_import_refs, n_scc_import_refs);
        goto unlock;
      }
      TYPELIB_IMPORT_TRACE ("top-level SCC import %s complete=%d top=%p state=%s materialized=%d\n",
                            typelib_trace_make_typeid_str (&tistr, type_id), complete,
                            (void *) t, type_state_str (t->state), ddsi_type_scc_materialized (t));
    }
    else
    {
      TYPELIB_IMPORT_TRACE ("skip top-level SCC import %s: existing=%p state=%s materialized=%d\n",
                            typelib_trace_make_typeid_str (&tistr, type_id),
                            (void *) t, t ? type_state_str (t->state) : "(none)",
                            ddsi_type_scc_materialized (t));
    }
    type_obj = NULL;
    assert_scc_materialized (gv, t, type_id, "top-level SCC import");
  }
  if (!t)
  {
    TYPELIB_IMPORT_TRACE ("create top-level type %s typeobj=%d\n",
                          typelib_trace_make_typeid_str (&tistr, type_id), type_obj != NULL);
    ret = ddsi_type_new (gv, &t, type_id, type_obj);
    resolved = true;
  }
  else
  {
    if (type_obj)
    {
      enum ddsi_type_state s = t->state;
      ret = ddsi_type_add_typeobj (gv, t, type_obj);
      resolved = (t->state == DDSI_TYPE_RESOLVED && t->state != s);
      TYPELIB_IMPORT_TRACE ("add top-level TypeObject %s ret=%d state %s -> %s materialized=%d\n",
                            typelib_trace_make_typeid_str (&tistr, type_id), ret,
                            type_state_str (s), type_state_str (t->state), ddsi_type_scc_materialized (t));
    }
    if (ret == DDS_RETCODE_OK)
      ddsi_type_ref_locked (gv, NULL, t);
  }
  if (ret != DDS_RETCODE_OK)
  {
    type_unref_many_locked (gv, scc_import_refs, n_scc_import_refs);
    goto unlock;
  }

  type_unref_many_locked (gv, scc_import_refs, n_scc_import_refs);
  scc_import_refs = NULL;
  n_scc_import_refs = 0;

  if ((ret = type_add_deps (gv, t, type_info, type_map, kind, NULL, &matches.count, &matches.endpoints))
      || (t->state == DDSI_TYPE_PARTIAL_RESOLVED &&
          (ret = ddsi_type_retry_validation_locked (gv, t, &matches.endpoints, &matches.count)) != DDS_RETCODE_OK)
      || (ret = valid_top_level_type (t) ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER))
  {
    struct typelib_trace_typeid_str invalidstr;
    GVWARNING ("invalid top-level type %s\n", typelib_trace_make_typeid_str (&invalidstr, &t->xt.id.x));
    ddsi_type_unref_locked (gv, t);
    goto unlock;
  }

  TYPELIB_IMPORT_TRACE ("top-level add done id=%s state=%s materialized=%d matches=%"PRIu32"\n",
                        typelib_trace_make_typeid_str (&tistr, type_id), type_state_str (t->state),
                        ddsi_type_scc_materialized (t), matches.count);

#ifdef DDS_HAS_TYPELIB
  if (resolved)
  {
    TYPELIB_TRACE ("type %s resolved\n", typelib_trace_make_typeid_str (&tistr, type_id));
    ddsrt_cond_etime_broadcast (&gv->typelib_resolved_cond);
  }
#else
  (void) resolved;
#endif
  if (type)
    *type = t;
unlock:
  gv->typelib_match_updates = NULL;
  ddsrt_mutex_unlock (&gv->typelib_lock);
  /* An installed dependency can match endpoints even when a later check
     of the topic type failed. */
  ddsi_type_rematch_endpoints (gv, &matches);
  ddsi_thread_state_asleep (thrst);
  return ret;
}

dds_return_t ddsi_type_add (struct ddsi_domaingv *gv, struct ddsi_type **type_minimal, struct ddsi_type **type_complete, const ddsi_typeinfo_t *type_info, const ddsi_typemap_t *type_map)
{
  dds_return_t ret;
  struct ddsi_type *minimal = NULL, *complete = NULL;
  if (type_minimal != NULL)
    *type_minimal = NULL;
  if (type_complete != NULL)
    *type_complete = NULL;

  if ((ret = type_add_ref_impl (gv, &minimal, type_info, type_map, DDSI_TYPEID_KIND_MINIMAL)) == DDS_RETCODE_OK)
  {
    assert (minimal != NULL);
    ret = type_add_ref_impl (gv, &complete, type_info, type_map, DDSI_TYPEID_KIND_COMPLETE);
    if (ret != DDS_RETCODE_OK)
    {
      ddsi_type_unref (gv, minimal);
      minimal = NULL;
    }
    else
    {
      if (type_minimal != NULL)
        *type_minimal = minimal;
      else
        ddsi_type_unref (gv, minimal);
      if (type_complete != NULL)
        *type_complete = complete;
      else
        ddsi_type_unref (gv, complete);
    }
  }
  return ret;
}

static void type_worklist_append_if (struct type_worklist *work, struct ddsi_type *type)
{
  if (type != NULL)
    type_worklist_append (work, type);
}

/* Name of a complete struct or union type, looking through aliases */
static const char *derived_key_type_name (const struct ddsi_type *type)
{
  while (type != NULL && ddsi_xt_has_definition (&type->xt) && type->xt._d == DDS_XTypes_TK_ALIAS)
    type = type->xt._u.alias.related_type;
  if (type == NULL || !ddsi_xt_has_definition (&type->xt))
    return "?";
  switch (type->xt._d)
  {
    case DDS_XTypes_TK_STRUCTURE: return type->xt._u.structure.detail.type_name;
    case DDS_XTypes_TK_UNION: return type->xt._u.union_type.detail.type_name;
    default: return "?";
  }
}

dds_return_t ddsi_type_check_local_use (struct ddsi_domaingv *gv, const struct ddsi_type *type)
{
  /* XTypes 1.3 (7.2.2.4.5) forbids key members in a derived struct, so that
     its key is that of its base; 1.4 Beta 1 allows them. Only the types of
     topics that the application creates are checked: remote types and
     matching do not depend on the setting. Members that are keys because
     the struct they are in is a key member without explicit keys do not
     count, only the declared key flags do. */
  if (type == NULL || gv->config.allow_derived_keys)
    return DDS_RETCODE_OK;

  dds_return_t ret = DDS_RETCODE_OK;
  struct type_worklist work = { 0 };
  struct ddsrt_hh *visited = ddsi_type_visit_new ();
  ddsrt_mutex_lock (&gv->typelib_lock);
  type_worklist_append (&work, (struct ddsi_type *) type);
  struct ddsi_type *node;
  while (ret == DDS_RETCODE_OK && (node = type_worklist_take_first (&work)) != NULL)
  {
    if (ddsi_type_visit_seen (visited, node) || !ddsi_xt_has_definition (&node->xt))
      continue;
    const struct xt_type *xt = &node->xt;
    switch (xt->_d)
    {
      case DDS_XTypes_TK_STRUCTURE:
        type_worklist_append_if (&work, xt->_u.structure.base_type);
        for (uint32_t n = 0; n < xt->_u.structure.members.length; n++)
        {
          const struct xt_struct_member *m = &xt->_u.structure.members.seq[n];
          if (xt->_u.structure.base_type != NULL && (m->flags & DDS_XTypes_IS_KEY))
          {
            /* Once per topic type, as the application may retry */
            if (ddsi_xt_warn_refused_type (gv, &type->xt))
              GVWARNING ("type %s: struct %s derives from %s and declares key member %s (XTypes 1.3 7.2.2.4.5), which requires Compatibility/AllowDerivedKeys\n",
                         derived_key_type_name (type), xt->_u.structure.detail.type_name,
                         derived_key_type_name (xt->_u.structure.base_type), m->detail.name);
            else
              GVTRACE ("type %s: struct %s derives from %s and declares key member %s (XTypes 1.3 7.2.2.4.5), which requires Compatibility/AllowDerivedKeys\n",
                       derived_key_type_name (type), xt->_u.structure.detail.type_name,
                       derived_key_type_name (xt->_u.structure.base_type), m->detail.name);
            ret = DDS_RETCODE_BAD_PARAMETER;
            break;
          }
          type_worklist_append_if (&work, m->type);
        }
        break;
      case DDS_XTypes_TK_UNION:
        type_worklist_append_if (&work, xt->_u.union_type.disc_type);
        for (uint32_t n = 0; n < xt->_u.union_type.members.length; n++)
          type_worklist_append_if (&work, xt->_u.union_type.members.seq[n].type);
        break;
      case DDS_XTypes_TK_ALIAS:
        type_worklist_append_if (&work, xt->_u.alias.related_type);
        break;
      case DDS_XTypes_TK_SEQUENCE:
        type_worklist_append_if (&work, xt->_u.seq.c.element_type);
        break;
      case DDS_XTypes_TK_ARRAY:
        type_worklist_append_if (&work, xt->_u.array.c.element_type);
        break;
      case DDS_XTypes_TK_MAP:
        type_worklist_append_if (&work, xt->_u.map.key_type);
        type_worklist_append_if (&work, xt->_u.map.c.element_type);
        break;
      default:
        break;
    }
  }
  ddsrt_mutex_unlock (&gv->typelib_lock);
  type_worklist_free (&work);
  ddsi_type_visit_free (visited);
  return ret;
}

dds_return_t ddsi_type_ref_local (struct ddsi_domaingv *gv, struct ddsi_type **type, const struct ddsi_sertype *sertype, ddsi_typeid_kind_t kind)
{
  dds_return_t ret = DDS_RETCODE_OK;
  assert (sertype);
  ddsi_typeinfo_t *type_info = ddsi_sertype_typeinfo (sertype);
  if (!type_info)
  {
    if (type)
      *type = NULL;
  }
  else
  {
    ddsi_typemap_t *type_map = ddsi_sertype_typemap (sertype);
    const struct DDS_XTypes_TypeIdentifier *type_id = (kind == DDSI_TYPEID_KIND_MINIMAL) ? &type_info->x.minimal.typeid_with_size.type_id : &type_info->x.complete.typeid_with_size.type_id;
    TYPELIB_TRACE ("ref ddsi_type local sertype %p id %s", sertype, typelib_trace_make_typeid_str (&tistr, type_id));
    ret = type_add_ref_impl (gv, type, type_info, type_map, kind);
    if (type_map)
    {
      ddsi_typemap_fini (type_map);
      ddsrt_free (type_map);
    }
    ddsi_typeinfo_fini (type_info);
    ddsrt_free (type_info);
  }
  return ret;
}
dds_return_t ddsi_type_ref_proxy (struct ddsi_domaingv *gv, struct ddsi_type **type, const ddsi_typeinfo_t *type_info, ddsi_typeid_kind_t kind, const ddsi_guid_t *proxy_guid)
{
  dds_return_t ret = DDS_RETCODE_OK;
  assert (type_info);
  assert (kind == DDSI_TYPEID_KIND_MINIMAL || kind == DDSI_TYPEID_KIND_COMPLETE);
  const struct DDS_XTypes_TypeIdentifier *type_id = (kind == DDSI_TYPEID_KIND_MINIMAL) ? &type_info->x.minimal.typeid_with_size.type_id : &type_info->x.complete.typeid_with_size.type_id;

  ddsrt_mutex_lock (&gv->typelib_lock);

  TYPELIB_TRACE ("ref ddsi_type proxy id %s", typelib_trace_make_typeid_str (&tistr, type_id));
  struct ddsi_type *t;
  if (typeid_is_scc_identifier (type_id))
  {
    TYPELIB_TRACE ("\n");
    warn_scc_identifier_root (gv, type_id, proxy_guid);
    ret = DDS_RETCODE_BAD_PARAMETER;
    goto err;
  }
  if ((ret = ddsi_type_ref_id_locked_impl (gv, &t, type_id)) != DDS_RETCODE_OK)
    goto err;
  if (!valid_top_level_type (t))
  {
    ret = DDS_RETCODE_BAD_PARAMETER;
    ddsi_type_unref_locked (gv, t);
    TYPELIB_TRACE (" invalid top-level type\n");
    goto err;
  }

  if ((ret = type_add_deps (gv, t, type_info, NULL, kind, proxy_guid, NULL, NULL)) != DDS_RETCODE_OK)
  {
    ddsi_type_unref_locked (gv, t);
    goto err;
  }

  if (proxy_guid != NULL && !ddsi_type_proxy_guid_exists (t, proxy_guid))
  {
    ddsi_type_proxy_guid_list_insert (&t->proxy_guids, *proxy_guid);
    TYPELIB_TRACE ("type %s add ep "PGUIDFMT"\n", typelib_trace_make_typeid_str (&tistr, type_id), PGUID (*proxy_guid));
  }
  if (type)
    *type = t;
err:
  ddsrt_mutex_unlock (&gv->typelib_lock);
  return ret;
}

static dds_return_t xcdr2_ser (const void *obj, const struct dds_cdrstream_desc *desc, dds_ostreamLE_t *os)
{
  os->x.m_buffer = NULL;
  os->x.m_index = 0;
  os->x.m_size = 0;
  os->x.m_xcdr_version = DDSI_RTPS_CDR_ENC_VERSION_2;
  /* Type information and type mappings nest deeper than samples may, see
     typeobj_ser */
  if (dds_stream_write_with_midLE (os, &dds_cdrstream_default_allocator, &desc->member_ids, obj, desc->ops.ops) == NULL)
  {
    dds_ostreamLE_fini (os, &dds_cdrstream_default_allocator);
    os->x.m_buffer = NULL;
    os->x.m_index = 0;
    os->x.m_size = 0;
    return DDS_RETCODE_BAD_PARAMETER;
  }
  return DDS_RETCODE_OK;
}

static dds_return_t get_typeid_with_size (DDS_XTypes_TypeIdentifierWithSize *typeid_with_size, const DDS_XTypes_TypeIdentifier *ti, const DDS_XTypes_TypeObject *to)
{
  dds_return_t ret;
  dds_ostreamLE_t os;
  ddsi_typeid_copy_impl (&typeid_with_size->type_id, ti);
  if ((ret = xcdr2_ser (to, &DDS_XTypes_TypeObject_cdrstream_desc, &os)) < 0)
  {
    ddsi_typeid_fini_impl (&typeid_with_size->type_id);
    memset (typeid_with_size, 0, sizeof (*typeid_with_size));
    return ret;
  }
  typeid_with_size->typeobject_serialized_size = os.x.m_index;
  dds_ostreamLE_fini (&os, &dds_cdrstream_default_allocator);
  return DDS_RETCODE_OK;
}

static dds_return_t DDS_XTypes_TypeIdentifierWithDependencies_deps_init (DDS_XTypes_TypeIdentifierWithDependencies *x, uint32_t n_deps)
  ddsrt_attribute_warn_unused_result ddsrt_nonnull_all;

static dds_return_t DDS_XTypes_TypeIdentifierWithDependencies_deps_init (DDS_XTypes_TypeIdentifierWithDependencies *x, uint32_t n_deps)
{
  x->dependent_typeid_count = 0;
  x->dependent_typeids._release = true;
  x->dependent_typeids._length = 0;
  x->dependent_typeids._maximum = n_deps;
  if (n_deps == 0)
    x->dependent_typeids._buffer = NULL;
  else
  {
    if ((x->dependent_typeids._buffer = ddsrt_calloc (n_deps, sizeof (*x->dependent_typeids._buffer))) == NULL)
      return DDS_RETCODE_OUT_OF_RESOURCES;
  }
  return DDS_RETCODE_OK;
}

static dds_return_t DDS_XTypes_TypeIdentifierWithDependencies_deps_append_with_size (DDS_XTypes_TypeIdentifierWithDependencies *x, const DDS_XTypes_TypeIdentifierWithSize *typeid_with_size)
  ddsrt_attribute_warn_unused_result ddsrt_nonnull_all;

static dds_return_t DDS_XTypes_TypeIdentifierWithDependencies_deps_append_with_size (DDS_XTypes_TypeIdentifierWithDependencies *x, const DDS_XTypes_TypeIdentifierWithSize *typeid_with_size)
{
  assert (x->dependent_typeid_count >= 0  && (uint32_t) x->dependent_typeid_count == x->dependent_typeids._length);
  // if identical to one already present, ignore it
  for (uint32_t i = 0; i < x->dependent_typeids._length; i++)
  {
    if (ddsi_typeid_compare_impl (&x->dependent_typeids._buffer[i].type_id, &typeid_with_size->type_id) == 0)
    {
      assert (x->dependent_typeids._buffer[i].typeobject_serialized_size == typeid_with_size->typeobject_serialized_size);
      return DDS_RETCODE_OK;
    }
  }
  assert (x->dependent_typeids._length < x->dependent_typeids._maximum);
  ddsi_typeid_copy_impl (&x->dependent_typeids._buffer[x->dependent_typeids._length].type_id, &typeid_with_size->type_id);
  x->dependent_typeids._buffer[x->dependent_typeids._length].typeobject_serialized_size = typeid_with_size->typeobject_serialized_size;
  x->dependent_typeid_count++;
  x->dependent_typeids._length++;
  return DDS_RETCODE_OK;
}

static dds_return_t DDS_XTypes_TypeIdentifierWithDependencies_deps_append (DDS_XTypes_TypeIdentifierWithDependencies *x, const DDS_XTypes_TypeIdentifier *ti, const DDS_XTypes_TypeObject *to)
  ddsrt_attribute_warn_unused_result ddsrt_nonnull_all;

static dds_return_t DDS_XTypes_TypeIdentifierWithDependencies_deps_append (DDS_XTypes_TypeIdentifierWithDependencies *x, const DDS_XTypes_TypeIdentifier *ti, const DDS_XTypes_TypeObject *to)
{
  assert (x->dependent_typeid_count >= 0  && (uint32_t) x->dependent_typeid_count == x->dependent_typeids._length);
  assert (x->dependent_typeids._length < x->dependent_typeids._maximum);
  dds_return_t ret;
  if ((ret = get_typeid_with_size (&x->dependent_typeids._buffer[x->dependent_typeids._length], ti, to)))
    return ret;
  // if identical to one already present, ignore it (needed for minimal typeobjects)
  for (uint32_t i = 0; i < x->dependent_typeids._length; i++)
  {
    if (ddsi_typeid_compare_impl (&x->dependent_typeids._buffer[i].type_id,
        &x->dependent_typeids._buffer[x->dependent_typeids._length].type_id) == 0)
    {
      assert (x->dependent_typeids._buffer[i].typeobject_serialized_size == x->dependent_typeids._buffer[x->dependent_typeids._length].typeobject_serialized_size);
      ddsi_typeid_fini_impl (&x->dependent_typeids._buffer[x->dependent_typeids._length].type_id);
      memset (&x->dependent_typeids._buffer[x->dependent_typeids._length], 0, sizeof (x->dependent_typeids._buffer[x->dependent_typeids._length]));
      return DDS_RETCODE_OK;
    }
  }
  x->dependent_typeid_count++;
  x->dependent_typeids._length++;
  return DDS_RETCODE_OK;
}

static void DDS_XTypes_TypeIdentifierWithDependencies_deps_fini (DDS_XTypes_TypeIdentifierWithDependencies *x)
{
  for (uint32_t i = 0; i < x->dependent_typeids._length; i++)
    ddsi_typeid_fini_impl (&x->dependent_typeids._buffer[i].type_id);
  ddsrt_free (x->dependent_typeids._buffer);
  x->dependent_typeid_count = 0;
  memset (&x->dependent_typeids, 0, sizeof (x->dependent_typeids));
}

static dds_return_t ddsi_typeinfo_deps_init (struct ddsi_typeinfo *type_info, uint32_t n_deps)
  ddsrt_attribute_warn_unused_result ddsrt_nonnull_all;

static dds_return_t ddsi_typeinfo_deps_init (struct ddsi_typeinfo *type_info, uint32_t n_deps)
{
  dds_return_t ret;
  if ((ret = DDS_XTypes_TypeIdentifierWithDependencies_deps_init (&type_info->x.minimal, n_deps)) != 0)
    return ret;
  if ((ret = DDS_XTypes_TypeIdentifierWithDependencies_deps_init (&type_info->x.complete, n_deps)) != 0)
    DDS_XTypes_TypeIdentifierWithDependencies_deps_fini (&type_info->x.minimal);
  return ret;
}

static bool ddsi_type_scc_generated_minimal_matches (
    const struct ddsi_type_scc *scc,
    const struct DDS_XTypes_TypeIdentifier *type_id_m)
{
  const struct ddsi_type *type_m = scc->generated_minimal_ref;
  return type_m != NULL &&
    type_m->xt.id.x._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT &&
    ddsi_type_scc_id_same_component_impl (&type_m->xt.id.x._u.sc_component_id, &type_id_m->_u.sc_component_id);
}

static dds_return_t ddsi_type_materialize_minimal_scc_locked (struct ddsi_domaingv *gv, struct ddsi_type *type_c, const struct DDS_XTypes_TypeIdentifier *type_id_m)
{
  assert (type_id_m->_d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
  struct ddsi_type_scc * const scc_c = type_c->scc;
  if (scc_c == NULL || !ddsi_type_scc_id_is_valid_impl (&type_id_m->_u.sc_component_id) || !ddsi_type_scc_wire_complete (scc_c))
    return DDS_RETCODE_BAD_PARAMETER;

  if (scc_c->generated_minimal_ref != NULL)
    return ddsi_type_scc_generated_minimal_matches (scc_c, type_id_m) &&
      ddsi_type_scc_materialized (scc_c->generated_minimal_ref) ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER;

  const uint32_t scc_length = (uint32_t) type_id_m->_u.sc_component_id.scc_length;
  dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair pairs = {
    ._maximum = scc_length,
    ._length = scc_length,
    ._buffer = ddsrt_calloc_s (scc_length, sizeof (*pairs._buffer)),
    ._release = false
  };
  if (pairs._buffer == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;
  uint32_t nseen = 0;
  dds_return_t ret = DDS_RETCODE_OK;

  /* Generate the whole component before importing any of its TypeObjects, so
     the transactional importer can roll back all slots if a later one fails. */
  for (uint32_t n = 0; ret == DDS_RETCODE_OK && n < scc_c->n_wire_types; n++)
  {
    const struct ddsi_type *slot_type_c = scc_c->types[n];
    if (slot_type_c == NULL)
    {
      ret = DDS_RETCODE_BAD_PARAMETER;
      break;
    }

    struct DDS_XTypes_TypeIdentifier slot_type_id_m;
    ddsi_xt_get_typeid_impl (&slot_type_c->xt, &slot_type_id_m, DDSI_TYPEID_KIND_MINIMAL);
    if (slot_type_id_m._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT &&
        ddsi_type_scc_id_same_component_impl (&slot_type_id_m._u.sc_component_id, &type_id_m->_u.sc_component_id))
    {
      if (!ddsi_type_scc_id_is_valid_impl (&slot_type_id_m._u.sc_component_id))
        ret = DDS_RETCODE_BAD_PARAMETER;
      else
      {
        const uint32_t index = (uint32_t) slot_type_id_m._u.sc_component_id.scc_index - 1;
        if (index >= scc_length)
          ret = DDS_RETCODE_BAD_PARAMETER;
        else if (pairs._buffer[index].type_identifier._d == DDS_XTypes_TK_NONE)
        {
          pairs._buffer[index].type_identifier = slot_type_id_m;
          memset (&slot_type_id_m, 0, sizeof (slot_type_id_m));
          ddsi_xt_get_typeobject_kind_impl (&slot_type_c->xt, &pairs._buffer[index].type_object, DDSI_TYPEID_KIND_MINIMAL);
          nseen++;
        }
      }
    }
    ddsi_typeid_fini_impl (&slot_type_id_m);
  }

  struct ddsi_type *type_m = NULL;
  if (ret == DDS_RETCODE_OK && nseen != scc_length)
    ret = DDS_RETCODE_BAD_PARAMETER;
  if (ret == DDS_RETCODE_OK)
  {
    /* Keep one representative alive while the importer releases its temporary
       slot references. Only a successful import transfers it to the cache. */
    ret = ddsi_type_ref_id_locked_impl (gv, &type_m, &pairs._buffer[0].type_identifier);
    if (ret == DDS_RETCODE_OK)
    {
      bool complete;
      ret = ddsi_type_add_scc_typeobjs_locked (gv, &pairs, &pairs._buffer[0].type_identifier, true, &complete);
      if (ret == DDS_RETCODE_OK)
      {
        assert (complete && ddsi_type_scc_materialized (type_m));
        scc_c->generated_minimal_ref = type_m;
        type_m = NULL;
      }
    }
  }
  ddsi_type_unref_locked (gv, type_m);
  for (uint32_t n = 0; n < scc_length; n++)
  {
    ddsi_typeid_fini_impl (&pairs._buffer[n].type_identifier);
    ddsi_typeobj_fini_impl (&pairs._buffer[n].type_object);
  }
  ddsrt_free (pairs._buffer);
  return ret;
}

/* Materialize the minimal type and return one owned reference. */
static dds_return_t ddsi_type_ref_minimal_locked (
    struct ddsi_domaingv *gv,
    struct ddsi_type **type_m,
    struct ddsi_type *type_c,
    const struct DDS_XTypes_TypeIdentifier *type_id_m,
    const struct DDS_XTypes_TypeObject *type_obj_m)
{
  dds_return_t ret;
  *type_m = NULL;
  if (type_id_m->_d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
  {
    if ((ret = ddsi_type_materialize_minimal_scc_locked (gv, type_c, type_id_m)) != DDS_RETCODE_OK)
      return ret;
    struct ddsi_type *t = ddsi_type_lookup_locked_impl (gv, type_id_m);
    if (t == NULL)
      return DDS_RETCODE_ERROR;
    ddsi_type_ref_locked (gv, type_m, t);
    return DDS_RETCODE_OK;
  }

  struct ddsi_type *t = ddsi_type_lookup_locked_impl (gv, type_id_m);
  if (t == NULL)
    return ddsi_type_new (gv, type_m, type_id_m, type_obj_m);
  if ((ret = ddsi_type_add_typeobj (gv, t, type_obj_m)) != DDS_RETCODE_OK)
    return ret;
  ddsi_type_ref_locked (gv, type_m, t);
  return DDS_RETCODE_OK;
}

/* The SCCIdentifier (scc_index 0) of the component of MEMBER, with the size
   of the serialized TypeObjectSeq of the component in index order: the input
   of the hash (XTypes 1.3 7.3.4.9.2) */
static dds_return_t type_scc_identifier_with_size (const struct ddsi_type *member, DDS_XTypes_TypeIdentifierWithSize *typeid_with_size)
  ddsrt_attribute_warn_unused_result ddsrt_nonnull_all;

static dds_return_t type_scc_identifier_with_size (const struct ddsi_type *member, DDS_XTypes_TypeIdentifierWithSize *typeid_with_size)
{
  const struct ddsi_type_scc *scc = member->scc;
  assert (member->xt.id.x._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
  memset (typeid_with_size, 0, sizeof (*typeid_with_size));
  if (scc == NULL || !ddsi_type_scc_wire_complete (scc))
    return DDS_RETCODE_BAD_PARAMETER;
  for (uint32_t n = 0; n < scc->n_wire_types; n++)
  {
    if (!type_state_has_valid_typeobj (scc->types[n]->state))
      return DDS_RETCODE_BAD_PARAMETER;
  }

  DDS_XTypes_TypeObject *type_objs = ddsrt_calloc_s (scc->n_wire_types, sizeof (*type_objs));
  const DDS_XTypes_TypeObject **ptrs = ddsrt_malloc_s (scc->n_wire_types * sizeof (*ptrs));
  if (type_objs == NULL || ptrs == NULL)
  {
    ddsrt_free (type_objs);
    ddsrt_free (ptrs);
    return DDS_RETCODE_OUT_OF_RESOURCES;
  }
  for (uint32_t n = 0; n < scc->n_wire_types; n++)
  {
    ddsi_xt_get_typeobject_impl (&scc->types[n]->xt, &type_objs[n]);
    ptrs[n] = &type_objs[n];
  }
  dds_ostreamLE_t os;
  dds_return_t ret = DDS_RETCODE_OK;
  if (!ddsi_typeobj_seq_serializeLE (&os, &dds_cdrstream_default_allocator, ptrs, scc->n_wire_types))
    ret = (os.x.m_buffer == NULL) ? DDS_RETCODE_OUT_OF_RESOURCES : DDS_RETCODE_BAD_PARAMETER;
  else
  {
    ddsi_typeid_copy_impl (&typeid_with_size->type_id, &member->xt.id.x);
    typeid_with_size->type_id._u.sc_component_id.scc_index = 0;
    typeid_with_size->typeobject_serialized_size = os.x.m_index;
  }
  dds_ostreamLE_fini (&os, &dds_cdrstream_default_allocator);
  for (uint32_t n = 0; n < scc->n_wire_types; n++)
    ddsi_typeobj_fini_impl (&type_objs[n]);
  ddsrt_free (type_objs);
  ddsrt_free (ptrs);
  return ret;
}

/* Appends TYPE, or for a member of a strongly connected component its
   SCCIdentifier, to the dependencies, unless it is there already */
static dds_return_t typeinfo_deps_append_type (DDS_XTypes_TypeIdentifierWithDependencies *x, const struct ddsi_type *type)
  ddsrt_attribute_warn_unused_result ddsrt_nonnull_all;

static dds_return_t typeinfo_deps_append_type (DDS_XTypes_TypeIdentifierWithDependencies *x, const struct ddsi_type *type)
{
  dds_return_t ret;
  if (type->xt.id.x._d != DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
  {
    DDS_XTypes_TypeObject to;
    ddsi_xt_get_typeobject_impl (&type->xt, &to);
    ret = DDS_XTypes_TypeIdentifierWithDependencies_deps_append (x, &type->xt.id.x, &to);
    ddsi_typeobj_fini_impl (&to);
    return ret;
  }
  DDS_XTypes_TypeIdentifierWithSize scc_id;
  if ((ret = type_scc_identifier_with_size (type, &scc_id)) != DDS_RETCODE_OK)
    return ret;
  ret = DDS_XTypes_TypeIdentifierWithDependencies_deps_append_with_size (x, &scc_id);
  ddsi_typeid_fini_impl (&scc_id.type_id);
  return ret;
}

/* On success, return one owned minimal reference for the dependency traversal. */
static dds_return_t ddsi_typeinfo_deps_append (struct ddsi_domaingv *gv, struct ddsi_typeinfo *type_info, struct ddsi_type *dep_type_c, struct ddsi_type **dep_type_m)
  ddsrt_attribute_warn_unused_result ddsrt_nonnull_all;

static dds_return_t ddsi_typeinfo_deps_append (struct ddsi_domaingv *gv, struct ddsi_typeinfo *type_info, struct ddsi_type *dep_type_c, struct ddsi_type **dep_type_m)
{
  DDS_XTypes_TypeObject to_dep_m;
  ddsi_typeid_t ti_dep_m;
  dds_return_t ret;

  ddsi_xt_get_typeobject_kind_impl (&dep_type_c->xt, &to_dep_m, DDSI_TYPEID_KIND_MINIMAL);
  ddsi_xt_get_typeid_impl (&dep_type_c->xt, &ti_dep_m.x, DDSI_TYPEID_KIND_MINIMAL);

  if ((ret = ddsi_type_ref_minimal_locked (gv, dep_type_m, dep_type_c, &ti_dep_m.x, &to_dep_m)) != DDS_RETCODE_OK)
    goto err_dep_type_m;

  // append dedups because two different complete type ids can map to the same minimal type id,
  // and because all members of a strongly connected component give the same SCCIdentifier
  // (it does so inefficiently, but ... well ... good enough for now)
  if ((ret = typeinfo_deps_append_type (&type_info->x.minimal, *dep_type_m)) == DDS_RETCODE_OK)
    ret = typeinfo_deps_append_type (&type_info->x.complete, dep_type_c);

err_dep_type_m:
  if (ret != DDS_RETCODE_OK)
  {
    ddsi_type_unref_locked (gv, *dep_type_m);
    *dep_type_m = NULL;
  }
  ddsi_typeid_fini (&ti_dep_m);
  ddsi_typeobj_fini_impl (&to_dep_m);
  return ret;
}

static void ddsi_typeinfo_deps_fini (struct ddsi_typeinfo *type_info)
{
  DDS_XTypes_TypeIdentifierWithDependencies_deps_fini (&type_info->x.minimal);
  DDS_XTypes_TypeIdentifierWithDependencies_deps_fini (&type_info->x.complete);
}

static void ddsi_typeinfo_toplevel_fini (struct ddsi_typeinfo *type_info)
{
  ddsi_typeid_fini_impl (&type_info->x.minimal.typeid_with_size.type_id);
  ddsi_typeid_fini_impl (&type_info->x.complete.typeid_with_size.type_id);
  memset (&type_info->x.minimal.typeid_with_size, 0, sizeof (type_info->x.minimal.typeid_with_size));
  memset (&type_info->x.complete.typeid_with_size, 0, sizeof (type_info->x.complete.typeid_with_size));
}

static dds_return_t ddsi_type_get_typeinfo_toplevel (struct ddsi_domaingv *gv, struct ddsi_type *type_c, struct ddsi_typeinfo *type_info, struct ddsi_type **type_m)
{
  DDS_XTypes_TypeObject to_c, to_m;
  ddsi_typeid_t ti_m;
  dds_return_t ret;

  assert (type_c && type_m && type_info);
  ddsi_xt_get_typeobject_kind_impl (&type_c->xt, &to_c, DDSI_TYPEID_KIND_COMPLETE);
  ddsi_xt_get_typeobject_kind_impl (&type_c->xt, &to_m, DDSI_TYPEID_KIND_MINIMAL);
  ddsi_xt_get_typeid_impl (&type_c->xt, &ti_m.x, DDSI_TYPEID_KIND_MINIMAL);

  if ((ret = ddsi_type_ref_minimal_locked (gv, type_m, type_c, &ti_m.x, &to_m)) != DDS_RETCODE_OK)
    goto err_type_new;

  ddsi_type_ref_locked (gv, NULL, type_c);

#ifndef NDEBUG
  {
    ddsi_typeid_t ti_c;
    ddsi_xt_get_typeid_impl (&type_c->xt, &ti_c.x, DDSI_TYPEID_KIND_COMPLETE);
    assert (ddsi_typeid_compare (&type_c->xt.id, &ti_c) == 0);
    ddsi_typeid_fini (&ti_c);
  }
#endif

  if ((ret = get_typeid_with_size (&type_info->x.minimal.typeid_with_size, &ti_m.x, &to_m)) == 0)
    ret = get_typeid_with_size (&type_info->x.complete.typeid_with_size, &type_c->xt.id.x, &to_c);
  if (ret != DDS_RETCODE_OK)
  {
    ddsi_typeinfo_toplevel_fini (type_info);
    ddsi_type_unref_locked (gv, *type_m);
    *type_m = NULL;
    ddsi_type_unref_locked (gv, type_c);
  }

err_type_new:
  ddsi_typeid_fini (&ti_m);
  ddsi_typeobj_fini_impl (&to_c);
  ddsi_typeobj_fini_impl (&to_m);
  return ret;
}

static bool type_id_kind_is_hash_dependency (ddsi_typeid_kind_t kind)
{
  /* SCC identifiers are classified as minimal/complete by ddsi_typeid_kind:
     they are TypeObject-bearing dependencies even though their discriminator is
     not EK_MINIMAL/EK_COMPLETE. */
  return kind == DDSI_TYPEID_KIND_MINIMAL || kind == DDSI_TYPEID_KIND_COMPLETE;
}

#ifndef NDEBUG
static bool debug_typeinfo_minimal_contains (const struct ddsi_typeinfo *type_info, const struct DDS_XTypes_TypeIdentifier *type_id)
{
  if (type_id->_d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
  {
    if (type_info->x.minimal.typeid_with_size.type_id._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT &&
    ddsi_type_scc_id_same_component_impl (&type_info->x.minimal.typeid_with_size.type_id._u.sc_component_id, &type_id->_u.sc_component_id))
      return true;
    for (uint32_t n = 0; n < type_info->x.minimal.dependent_typeids._length; n++)
    {
      const struct DDS_XTypes_TypeIdentifier *dep_type_id = &type_info->x.minimal.dependent_typeids._buffer[n].type_id;
      if (dep_type_id->_d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT &&
          ddsi_type_scc_id_same_component_impl (&dep_type_id->_u.sc_component_id, &type_id->_u.sc_component_id))
        return true;
    }
  }
  else
  {
    if (ddsi_typeid_compare_impl (&type_info->x.minimal.typeid_with_size.type_id, type_id) == 0)
      return true;
    for (uint32_t n = 0; n < type_info->x.minimal.dependent_typeids._length; n++)
      if (ddsi_typeid_compare_impl (&type_info->x.minimal.dependent_typeids._buffer[n].type_id, type_id) == 0)
        return true;
  }
  return false;
}

static void debug_typeinfo_assert_minimal_ref (struct ddsi_domaingv *gv, const struct ddsi_typeinfo *type_info, const struct DDS_XTypes_TypeIdentifier *type_id)
{
  if (type_id == NULL || ddsi_typeid_is_none_impl (type_id))
    return;

  switch (type_id->_d)
  {
    case DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL:
      debug_typeinfo_assert_minimal_ref (gv, type_info, type_id->_u.seq_sdefn.element_identifier);
      return;
    case DDS_XTypes_TI_PLAIN_SEQUENCE_LARGE:
      debug_typeinfo_assert_minimal_ref (gv, type_info, type_id->_u.seq_ldefn.element_identifier);
      return;
    case DDS_XTypes_TI_PLAIN_ARRAY_SMALL:
      debug_typeinfo_assert_minimal_ref (gv, type_info, type_id->_u.array_sdefn.element_identifier);
      return;
    case DDS_XTypes_TI_PLAIN_ARRAY_LARGE:
      debug_typeinfo_assert_minimal_ref (gv, type_info, type_id->_u.array_ldefn.element_identifier);
      return;
    case DDS_XTypes_TI_PLAIN_MAP_SMALL:
      debug_typeinfo_assert_minimal_ref (gv, type_info, type_id->_u.map_sdefn.key_identifier);
      debug_typeinfo_assert_minimal_ref (gv, type_info, type_id->_u.map_sdefn.element_identifier);
      return;
    case DDS_XTypes_TI_PLAIN_MAP_LARGE:
      debug_typeinfo_assert_minimal_ref (gv, type_info, type_id->_u.map_ldefn.key_identifier);
      debug_typeinfo_assert_minimal_ref (gv, type_info, type_id->_u.map_ldefn.element_identifier);
      return;
    case DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT:
      break;
    default:
      break;
  }

  if (ddsi_typeid_kind ((const ddsi_typeid_t *) type_id) == DDSI_TYPEID_KIND_MINIMAL)
  {
    if (!debug_typeinfo_minimal_contains (type_info, type_id))
    {
      struct typelib_trace_typeid_str tistr;
      GVWARNING ("generated minimal TypeObject references %s, which is missing from generated TypeInformation.minimal\n",
                 typelib_trace_make_typeid_str (&tistr, type_id));
      assert (false);
    }
    if (type_id->_d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
      assert_scc_materialized (gv, ddsi_type_lookup_locked_impl (gv, type_id), type_id, "TypeInformation minimal reference generation");
  }
}

static void debug_typeinfo_visit_minimal_typeobj_refs (struct ddsi_domaingv *gv, const struct ddsi_typeinfo *type_info, const struct DDS_XTypes_MinimalTypeObject *type_obj)
{
  switch (type_obj->_d)
  {
    case DDS_XTypes_TK_ALIAS:
      debug_typeinfo_assert_minimal_ref (gv, type_info, &type_obj->_u.alias_type.body.common.related_type);
      break;
    case DDS_XTypes_TK_ANNOTATION:
      for (uint32_t n = 0; n < type_obj->_u.annotation_type.member_seq._length; n++)
        debug_typeinfo_assert_minimal_ref (gv, type_info, &type_obj->_u.annotation_type.member_seq._buffer[n].common.member_type_id);
      break;
    case DDS_XTypes_TK_STRUCTURE:
      debug_typeinfo_assert_minimal_ref (gv, type_info, &type_obj->_u.struct_type.header.base_type);
      for (uint32_t n = 0; n < type_obj->_u.struct_type.member_seq._length; n++)
        debug_typeinfo_assert_minimal_ref (gv, type_info, &type_obj->_u.struct_type.member_seq._buffer[n].common.member_type_id);
      break;
    case DDS_XTypes_TK_UNION:
      debug_typeinfo_assert_minimal_ref (gv, type_info, &type_obj->_u.union_type.discriminator.common.type_id);
      for (uint32_t n = 0; n < type_obj->_u.union_type.member_seq._length; n++)
        debug_typeinfo_assert_minimal_ref (gv, type_info, &type_obj->_u.union_type.member_seq._buffer[n].common.type_id);
      break;
    case DDS_XTypes_TK_SEQUENCE:
      debug_typeinfo_assert_minimal_ref (gv, type_info, &type_obj->_u.sequence_type.element.common.type);
      break;
    case DDS_XTypes_TK_ARRAY:
      debug_typeinfo_assert_minimal_ref (gv, type_info, &type_obj->_u.array_type.element.common.type);
      break;
    case DDS_XTypes_TK_MAP:
      debug_typeinfo_assert_minimal_ref (gv, type_info, &type_obj->_u.map_type.key.common.type);
      debug_typeinfo_assert_minimal_ref (gv, type_info, &type_obj->_u.map_type.element.common.type);
      break;
    default:
      break;
  }
}

static void debug_typeinfo_assert_generated_minimal_typeobj (struct ddsi_domaingv *gv, const struct ddsi_typeinfo *type_info, const struct ddsi_type *type_c)
{
  struct DDS_XTypes_TypeIdentifier type_id;
  struct DDS_XTypes_TypeObject type_obj;
  ddsi_xt_get_typeid_impl (&type_c->xt, &type_id, DDSI_TYPEID_KIND_MINIMAL);
  ddsi_xt_get_typeobject_kind_impl (&type_c->xt, &type_obj, DDSI_TYPEID_KIND_MINIMAL);
  if (!debug_typeinfo_minimal_contains (type_info, &type_id))
  {
    struct typelib_trace_typeid_str tistr;
    GVWARNING ("generated TypeInformation.minimal is missing locally generated minimal TypeObject %s\n",
               typelib_trace_make_typeid_str (&tistr, &type_id));
    assert (false);
  }
  if (type_id._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
    assert_scc_materialized (gv, ddsi_type_lookup_locked_impl (gv, &type_id), &type_id, "TypeInformation top-level generation");

  assert (type_obj._d == DDS_XTypes_EK_MINIMAL);
  debug_typeinfo_visit_minimal_typeobj_refs (gv, type_info, &type_obj._u.minimal);
  ddsi_typeobj_fini_impl (&type_obj);
  ddsi_typeid_fini_impl (&type_id);
}

static void debug_typeinfo_assert_minimal_closure_r (struct ddsi_domaingv *gv, const ddsi_typeid_t *type_id_c, const struct ddsi_typeinfo *type_info, struct ddsrt_hh *visited, bool include_self)
{
  const struct ddsi_type *type_c = ddsi_type_lookup_locked (gv, type_id_c);
  if (type_c == NULL)
  {
    struct typelib_trace_typeid_str tistr;
    GVWARNING ("generated TypeInformation dependency %s is not in the local type library\n",
               typelib_trace_make_typeid_str (&tistr, &type_id_c->x));
    assert (false);
    return;
  }
  if (ddsi_type_visit_seen (visited, type_c))
    return;

  struct ddsi_type_dep tmpl, *dep = &tmpl;
  memset (&tmpl, 0, sizeof (tmpl));
  ddsi_typeid_copy (&tmpl.src_type_id, type_id_c);
  while ((dep = ddsrt_avl_lookup_succ (&ddsi_typedeps_treedef, &gv->typedeps, dep)) && ddsi_typeid_compare (type_id_c, &dep->src_type_id) == 0)
  {
    if (!dep->from_definition)
      continue;
    switch (ddsi_typeid_kind (&dep->dep_type_id))
    {
      case DDSI_TYPEID_KIND_PLAIN_COLLECTION_MINIMAL:
      case DDSI_TYPEID_KIND_PLAIN_COLLECTION_COMPLETE:
        debug_typeinfo_assert_minimal_closure_r (gv, &dep->dep_type_id, type_info, visited, false);
        break;

      case DDSI_TYPEID_KIND_MINIMAL:
      case DDSI_TYPEID_KIND_COMPLETE:
        debug_typeinfo_assert_minimal_closure_r (gv, &dep->dep_type_id, type_info, visited, true);
        break;

      case DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE:
        break;

      case DDSI_TYPEID_KIND_INVALID:
        assert (false);
        break;
    }
  }
  ddsi_typeid_fini (&tmpl.src_type_id);

  if (include_self && type_id_kind_is_hash_dependency (ddsi_typeid_kind (type_id_c)))
    debug_typeinfo_assert_generated_minimal_typeobj (gv, type_info, type_c);
}

static void debug_typeinfo_assert_minimal_closure (struct ddsi_domaingv *gv, const struct ddsi_type *type_c, const struct ddsi_typeinfo *type_info)
{
  struct ddsrt_hh *visited = ddsi_type_visit_new ();
  debug_typeinfo_assert_generated_minimal_typeobj (gv, type_info, type_c);
  debug_typeinfo_assert_minimal_closure_r (gv, &type_c->xt.id, type_info, visited, false);
  ddsi_type_visit_free (visited);
}
#endif

static bool type_id_visit_seen (struct ddsi_domaingv *gv, const ddsi_typeid_t *type_id, struct ddsrt_hh *visited)
{
  const struct ddsi_type *type = ddsi_type_lookup_locked (gv, type_id);
  return type != NULL && ddsi_type_visit_seen (visited, type);
}

static uint32_t get_type_ndeps_hash_r (struct ddsi_domaingv *gv, const ddsi_typeid_t *type_id, struct ddsrt_hh *visited, bool include_self)
{
  if (type_id_visit_seen (gv, type_id, visited))
    return 0;

  uint32_t n_deps = include_self && type_id_kind_is_hash_dependency (ddsi_typeid_kind (type_id)) ? 1 : 0;
  struct ddsi_type_dep tmpl;
  memset (&tmpl, 0, sizeof (tmpl));
  ddsi_typeid_copy (&tmpl.src_type_id, type_id);

  struct ddsi_type_dep *dep = &tmpl;
  while ((dep = ddsrt_avl_lookup_succ (&ddsi_typedeps_treedef, &gv->typedeps, dep)) && ddsi_typeid_compare (type_id, &dep->src_type_id) == 0)
  {
    if (!dep->from_definition)
      continue;
    switch (ddsi_typeid_kind (&dep->dep_type_id))
    {
      case DDSI_TYPEID_KIND_PLAIN_COLLECTION_MINIMAL:
      case DDSI_TYPEID_KIND_PLAIN_COLLECTION_COMPLETE:
        n_deps += get_type_ndeps_hash_r (gv, &dep->dep_type_id, visited, false);
        break;

      case DDSI_TYPEID_KIND_MINIMAL:
      case DDSI_TYPEID_KIND_COMPLETE:
        n_deps += get_type_ndeps_hash_r (gv, &dep->dep_type_id, visited, true);
        break;

      case DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE:
      case DDSI_TYPEID_KIND_INVALID:
        break;
    }
  }
  assert (n_deps <= INT32_MAX);
  ddsi_typeid_fini (&tmpl.src_type_id);
  return n_deps;
}

struct type_walk_hash_deps {
  struct ddsi_domaingv *gv;
  struct ddsrt_hh *visited;
  struct ddsrt_hh *sccs_visited;
  ddsi_type_walk_hash_deps_visit_t visit;
  void *arg;
};

static dds_return_t type_walk_hash_deps_r (struct type_walk_hash_deps *w, const ddsi_typeid_t *type_id, bool include_self)
{
  dds_return_t ret = DDS_RETCODE_OK;
  if (type_id_visit_seen (w->gv, type_id, w->visited))
    return ret;

  struct ddsi_type_dep tmpl;
  memset (&tmpl, 0, sizeof (tmpl));
  ddsi_typeid_copy (&tmpl.src_type_id, type_id);

  struct ddsi_type_dep *dep = &tmpl;
  while (ret == DDS_RETCODE_OK
      && (dep = ddsrt_avl_lookup_succ (&ddsi_typedeps_treedef, &w->gv->typedeps, dep))
      && ddsi_typeid_compare (type_id, &dep->src_type_id) == 0)
  {
    if (!dep->from_definition)
      continue;
    /* XTypes spec 7.6.3.2.1: The TypeIdentifiers included in the TypeInformation shall include only direct HASH TypeIdentifiers,
     so we'll skip fully descriptive and indirect hash identifiers (kind DDSI_TYPEID_KIND_PLAIN_COLLECTION_MINIMAL and
     DDSI_TYPEID_KIND_PLAIN_COLLECTION_COMPLETE), but we need to include the element type (in case this is a HASH type) and its
     dependent types */
    switch (ddsi_typeid_kind (&dep->dep_type_id))
    {
      case DDSI_TYPEID_KIND_PLAIN_COLLECTION_MINIMAL:
      case DDSI_TYPEID_KIND_PLAIN_COLLECTION_COMPLETE:
        ret = type_walk_hash_deps_r (w, &dep->dep_type_id, false);
        break;

      case DDSI_TYPEID_KIND_MINIMAL:
      case DDSI_TYPEID_KIND_COMPLETE:
        ret = type_walk_hash_deps_r (w, &dep->dep_type_id, true);
        break;

      case DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE:
        break;

      case DDSI_TYPEID_KIND_INVALID:
        ret = DDS_RETCODE_BAD_PARAMETER;
        break;
    }
  }
  ddsi_typeid_fini (&tmpl.src_type_id);
  if (ret == DDS_RETCODE_OK && include_self && type_id_kind_is_hash_dependency (ddsi_typeid_kind (type_id)))
  {
    struct ddsi_type *type = ddsi_type_lookup_locked (w->gv, type_id);
    if (type == NULL)
      ret = DDS_RETCODE_ERROR;
    else if (type->scc != NULL && type->scc->n_wire_types > 0 && type->scc->types[0] != NULL && ddsi_type_visit_seen (w->sccs_visited, type->scc->types[0]))
      ; /* another member of its component was visited */
    else
      ret = w->visit (w->gv, type, w->arg);
  }
  return ret;
}

dds_return_t ddsi_type_walk_hash_deps_locked (struct ddsi_domaingv *gv, const struct ddsi_type *root, ddsi_type_walk_hash_deps_visit_t visit, void *arg)
{
  struct type_walk_hash_deps w = {
    .gv = gv, .visited = ddsi_type_visit_new (), .sccs_visited = ddsi_type_visit_new (), .visit = visit, .arg = arg
  };
  /* The root's own component counts as visited only if a dependency is in it */
  const dds_return_t ret = type_walk_hash_deps_r (&w, &root->xt.id, false);
  ddsi_type_visit_free (w.sccs_visited);
  ddsi_type_visit_free (w.visited);
  return ret;
}

struct add_type_info_hash_deps_arg {
  struct ddsi_typeinfo *type_info;
  struct ddsi_type **minimal_deps;
  uint32_t n_minimal_deps;
};

static dds_return_t add_type_info_hash_dep (struct ddsi_domaingv *gv, struct ddsi_type *dep_type_c, void *varg)
{
  struct add_type_info_hash_deps_arg * const arg = varg;
  assert (arg->n_minimal_deps < arg->type_info->x.complete.dependent_typeids._maximum);
  dds_return_t ret = ddsi_typeinfo_deps_append (gv, arg->type_info, dep_type_c, &arg->minimal_deps[arg->n_minimal_deps]);
  if (ret == DDS_RETCODE_OK)
    arg->n_minimal_deps++;
  return ret;
}

dds_return_t ddsi_type_get_typeinfo_locked (struct ddsi_domaingv *gv, struct ddsi_type *type_c, struct ddsi_typeinfo *type_info, struct ddsi_type **type_m)
{
  dds_return_t ret;

  assert (ddsi_typeid_kind (&type_c->xt.id) == DDSI_TYPEID_KIND_COMPLETE);
  memset (type_info, 0, sizeof (*type_info));
  *type_m = NULL;
  if ((ret = ddsi_type_get_typeinfo_toplevel (gv, type_c, type_info, type_m)) != DDS_RETCODE_OK)
    return ret;

  struct ddsrt_hh *visited = ddsi_type_visit_new ();
  uint32_t n_deps = get_type_ndeps_hash_r (gv, &type_c->xt.id, visited, false);
  ddsi_type_visit_free (visited);
  /* plus the SCCIdentifier of the topic type's own component */
  const bool root_in_scc = type_c->xt.id.x._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT;
  if (root_in_scc)
    n_deps++;
  if ((ret = ddsi_typeinfo_deps_init (type_info, n_deps)) != DDS_RETCODE_OK)
  {
    ddsi_typeinfo_deps_fini (type_info);
    goto err_toplevel;
  }

  /* Dependencies are materialized before their parents. Keep each minimal type
     alive until its parents have acquired their references, including when two
     complete dependencies map to the same minimal type. */
  struct ddsi_type *minimal_deps_dummy = NULL;
  struct ddsi_type **minimal_deps = n_deps ? ddsrt_calloc (n_deps, sizeof (*minimal_deps)) : &minimal_deps_dummy;
  if (minimal_deps == NULL)
  {
    ret = DDS_RETCODE_OUT_OF_RESOURCES;
    ddsi_typeinfo_deps_fini (type_info);
    goto err_toplevel;
  }
  struct add_type_info_hash_deps_arg arg = { .type_info = type_info, .minimal_deps = minimal_deps, .n_minimal_deps = 0 };
  ret = ddsi_type_walk_hash_deps_locked (gv, type_c, add_type_info_hash_dep, &arg);
  /* The topic type's own SCCIdentifier is announced also if it is the only
     member of its component; if there are others, they are dependencies and
     have added it already. The minimal type was materialized for the
     top-level information. */
  if (ret == DDS_RETCODE_OK && root_in_scc)
  {
    if ((ret = typeinfo_deps_append_type (&type_info->x.minimal, *type_m)) == DDS_RETCODE_OK)
      ret = typeinfo_deps_append_type (&type_info->x.complete, type_c);
  }
  if (minimal_deps != &minimal_deps_dummy)
    type_unref_many_locked (gv, minimal_deps, arg.n_minimal_deps);
#ifndef NDEBUG
  if (ret == DDS_RETCODE_OK)
    debug_typeinfo_assert_minimal_closure (gv, type_c, type_info);
#endif
  if (ret != DDS_RETCODE_OK)
  {
    // release memory allocated for partial set of dependencies
    ddsi_typeinfo_deps_fini (type_info);
    goto err_toplevel;
  }
  return ret;

err_toplevel:
  ddsi_typeinfo_toplevel_fini (type_info);
  ddsi_type_unref_locked (gv, type_c);
  ddsi_type_unref_locked (gv, *type_m);
  *type_m = NULL;
  return ret;
}

static dds_return_t type_get_typeinfo (struct ddsi_domaingv *gv, struct ddsi_type *type_c, struct ddsi_typeinfo *type_info)
{
  struct ddsi_type_match_updates matches = { 0 };
  struct ddsi_thread_state *thrst = ddsi_lookup_thread_state ();
  ddsi_thread_state_awake (thrst, gv);
  ddsrt_mutex_lock (&gv->typelib_lock);
  /* Generating minimal TypeObjects can resolve a proxy that shares a dependency. */
  assert (gv->typelib_match_updates == NULL);
  gv->typelib_match_updates = &matches;
  struct ddsi_type *type_m;
  const dds_return_t ret = ddsi_type_get_typeinfo_locked (gv, type_c, type_info, &type_m);
  if (ret == DDS_RETCODE_OK)
  {
    ddsi_type_unref_locked (gv, type_c);
    ddsi_type_unref_locked (gv, type_m);
  }
  gv->typelib_match_updates = NULL;
  ddsrt_mutex_unlock (&gv->typelib_lock);
  ddsi_type_rematch_endpoints (gv, &matches);
  ddsi_thread_state_asleep (thrst);
  return ret;
}

dds_return_t ddsi_type_get_typeinfo_ser (struct ddsi_domaingv *gv, const struct ddsi_type *type_c, unsigned char **data, uint32_t *sz)
{
  dds_return_t ret;
  dds_ostreamLE_t os = { .x = { NULL, 0, 0, DDSI_RTPS_CDR_ENC_VERSION_2 } };
  struct ddsi_typeinfo type_info;

  *data = NULL;
  *sz = 0;

  if ((ret = type_get_typeinfo (gv, (struct ddsi_type *) type_c, &type_info)) != DDS_RETCODE_OK)
    return ret;

  if ((ret = xcdr2_ser (&type_info.x, &DDS_XTypes_TypeInformation_cdrstream_desc, &os)) != DDS_RETCODE_OK)
    goto err_ser;
  *data = os.x.m_buffer;
  *sz = os.x.m_index;

err_ser:
  ddsi_typeinfo_fini (&type_info);
  return ret;
}

static void typemap_add_type (struct ddsi_typemap *type_map, const struct ddsi_type *type_c)
{
  // if identical to one already present, ignore it
  for (uint32_t i = 0; i < type_map->x.identifier_complete_minimal._length; i++)
  {
    if (ddsi_typeid_compare_impl (&type_map->x.identifier_complete_minimal._buffer[i].type_identifier1, &type_c->xt.id.x) == 0)
      return;
  }

  uint32_t n = type_map->x.identifier_complete_minimal._length;
  type_map->x.identifier_complete_minimal._length++;
  type_map->x.identifier_complete_minimal._maximum++;

  type_map->x.identifier_object_pair_minimal._length++;
  type_map->x.identifier_object_pair_minimal._maximum++;
  ddsi_xt_get_typeobject_kind_impl (&type_c->xt, &type_map->x.identifier_object_pair_minimal._buffer[n].type_object, DDSI_TYPEID_KIND_MINIMAL);
  ddsi_xt_get_typeid_impl (&type_c->xt, &type_map->x.identifier_object_pair_minimal._buffer[n].type_identifier, DDSI_TYPEID_KIND_MINIMAL);
  ddsi_typeid_copy_impl (&type_map->x.identifier_complete_minimal._buffer[n].type_identifier2, &type_map->x.identifier_object_pair_minimal._buffer[n].type_identifier);

  type_map->x.identifier_object_pair_complete._length++;
  type_map->x.identifier_object_pair_complete._maximum++;
  ddsi_xt_get_typeobject_kind_impl (&type_c->xt, &type_map->x.identifier_object_pair_complete._buffer[n].type_object, DDSI_TYPEID_KIND_COMPLETE);
  ddsi_xt_get_typeid_impl (&type_c->xt, &type_map->x.identifier_object_pair_complete._buffer[n].type_identifier, DDSI_TYPEID_KIND_COMPLETE);
  ddsi_typeid_copy_impl (&type_map->x.identifier_complete_minimal._buffer[n].type_identifier1, &type_map->x.identifier_object_pair_complete._buffer[n].type_identifier);
}

static dds_return_t add_type_map_hash_deps_r (struct ddsi_domaingv *gv, const ddsi_typeid_t *type_id, struct ddsi_typemap *type_map, struct ddsrt_hh *visited, bool include_self)
{
  dds_return_t ret = DDS_RETCODE_OK;
  if (type_id_visit_seen (gv, type_id, visited))
    return ret;

  struct ddsi_type_dep tmpl, *dep_c = &tmpl;
  memset (&tmpl, 0, sizeof (tmpl));
  ddsi_typeid_copy (&tmpl.src_type_id, type_id);

  while (ret == DDS_RETCODE_OK
      && (dep_c = ddsrt_avl_lookup_succ (&ddsi_typedeps_treedef, &gv->typedeps, dep_c))
      && !ddsi_typeid_compare (type_id, &dep_c->src_type_id))
  {
    if (!dep_c->from_definition)
      continue;
    switch (ddsi_typeid_kind (&dep_c->dep_type_id))
    {
      case DDSI_TYPEID_KIND_PLAIN_COLLECTION_MINIMAL:
      case DDSI_TYPEID_KIND_PLAIN_COLLECTION_COMPLETE:
        ret = add_type_map_hash_deps_r (gv, &dep_c->dep_type_id, type_map, visited, false);
        break;

      case DDSI_TYPEID_KIND_MINIMAL:
      case DDSI_TYPEID_KIND_COMPLETE:
        ret = add_type_map_hash_deps_r (gv, &dep_c->dep_type_id, type_map, visited, true);
        break;

      case DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE:
        break;

      case DDSI_TYPEID_KIND_INVALID:
        ret = DDS_RETCODE_BAD_PARAMETER;
        break;
    }
  }
  ddsi_typeid_fini (&tmpl.src_type_id);
  if (ret == DDS_RETCODE_OK && include_self && type_id_kind_is_hash_dependency (ddsi_typeid_kind (type_id)))
  {
    struct ddsi_type *type_c = ddsi_type_lookup_locked (gv, type_id);
    if (type_c == NULL)
      ret = DDS_RETCODE_ERROR;
    else
      typemap_add_type (type_map, type_c);
  }
  return ret;
}

static dds_return_t ddsi_type_get_typemap_locked (struct ddsi_domaingv *gv, const struct ddsi_type *type_c, struct ddsi_typemap *type_map)
{
  dds_return_t ret = DDS_RETCODE_OK;
  bool release_initialized = false;
  memset (type_map, 0, sizeof (*type_map));

  struct ddsrt_hh *visited = ddsi_type_visit_new ();
  uint32_t n_deps = get_type_ndeps_hash_r (gv, &type_c->xt.id, visited, false);
  ddsi_type_visit_free (visited);

  if (!(type_map->x.identifier_complete_minimal._buffer = ddsrt_calloc (1 + n_deps, sizeof (*type_map->x.identifier_complete_minimal._buffer)))
      || !(type_map->x.identifier_object_pair_minimal._buffer = ddsrt_calloc (1 + n_deps, sizeof (*type_map->x.identifier_object_pair_minimal._buffer)))
      || !(type_map->x.identifier_object_pair_complete._buffer = ddsrt_calloc (1 + n_deps, sizeof (*type_map->x.identifier_object_pair_complete._buffer))))
  {
    ret = DDS_RETCODE_OUT_OF_RESOURCES;
    goto err;
  }

  type_map->x.identifier_complete_minimal._release = true;
  type_map->x.identifier_object_pair_minimal._release = true;
  type_map->x.identifier_object_pair_complete._release = true;
  release_initialized = true;

  // add top-level type to typemap
  typemap_add_type (type_map, type_c);

  // add dependent types
  if (n_deps > 0)
  {
    visited = ddsi_type_visit_new ();
    ret = add_type_map_hash_deps_r (gv, &type_c->xt.id, type_map, visited, false);
    ddsi_type_visit_free (visited);
  }

err:
  if (ret != DDS_RETCODE_OK)
  {
    if (release_initialized)
      ddsi_typemap_fini (type_map);
    else
    {
      if (type_map->x.identifier_complete_minimal._buffer)
        ddsrt_free (type_map->x.identifier_complete_minimal._buffer);
      if (type_map->x.identifier_object_pair_minimal._buffer)
        ddsrt_free (type_map->x.identifier_object_pair_minimal._buffer);
      if (type_map->x.identifier_object_pair_complete._buffer)
        ddsrt_free (type_map->x.identifier_object_pair_complete._buffer);
    }
    memset (type_map, 0, sizeof (*type_map));
  }
  return ret;
}

dds_return_t ddsi_type_get_typemap_ser (struct ddsi_domaingv *gv, const struct ddsi_type *type, unsigned char **data, uint32_t *sz)
{
  dds_return_t ret;
  dds_ostreamLE_t os = { .x = { NULL, 0, 0, DDSI_RTPS_CDR_ENC_VERSION_2 } };
  struct ddsi_typemap type_map;

  *data = NULL;
  *sz = 0;

  ddsrt_mutex_lock (&gv->typelib_lock);
  ret = ddsi_type_get_typemap_locked (gv, type, &type_map);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  if (ret != DDS_RETCODE_OK)
    goto err;

  ret = xcdr2_ser (&type_map.x, &DDS_XTypes_TypeMapping_cdrstream_desc, &os);
  ddsi_typemap_fini (&type_map);
  if (ret != DDS_RETCODE_OK)
    goto err;

  *data = os.x.m_buffer;
  *sz = os.x.m_index;
err:
  return ret;
}

struct ddsi_typeobj *ddsi_type_get_typeobj (struct ddsi_domaingv *gv, const struct ddsi_type *type)
{
  if (!ddsi_type_resolved_locked (gv, type, DDSI_TYPE_IGNORE_DEPS))
    return NULL;

  ddsi_typeobj_t *to = ddsrt_malloc (sizeof (*to));
  ddsi_xt_get_typeobject (&type->xt, to);
  return to;
}

struct ddsi_domaingv *ddsi_type_get_gv (const struct ddsi_type *type)
{
  return type->gv;
}

DDS_XTypes_TypeKind ddsi_type_get_kind (const struct ddsi_type *type)
{
  return type->xt._d;
}

const struct ddsi_type *ddsi_type_unalias (const struct ddsi_type *type)
{
  while (type != NULL && type->xt._d == DDS_XTypes_TK_ALIAS)
    type = type->xt._u.alias.related_type;
  return type;
}

/* Freeing a type releases its dependencies, which can free those in turn.
   Doing that recursively would take stack space proportional to the depth
   of nesting or inheritance, which a peer controls, as it controls the type
   objects that are added to the type library before validation refuses
   them. Instead, types and type components of which the last reference is
   dropped are queued, and the outermost unref finalizes everything queued,
   including what that queues, before freeing it all. A finalized type that
   another type still refers to without owning a reference, as in a
   recursive dynamic type, thus remains addressable until then, as it did
   while it was being finalized. */
static void ddsi_typelib_free_queued_locked (struct ddsi_domaingv *gv);

static void ddsi_type_scc_queue_free_locked (struct ddsi_domaingv *gv, struct ddsi_type_scc *scc)
{
  /* Same-SCC fields are non-owning back-pointers after activation.  Keep all
     member objects addressable until every member has been finalized. */
  scc->freeing = true;
  for (uint32_t n = 0; n < scc->n_types; n++)
  {
    struct ddsi_type * const type = scc->types[n];
    if (type == NULL)
      continue;
    type->freeing = true;
    if (!ddsi_typeid_is_none (&type->xt.id) && ddsi_type_lookup_locked (gv, &type->xt.id) == type)
      ddsrt_avl_delete (&ddsi_typelib_treedef, &gv->typelib, type);
  }
  scc->free_next = gv->typelib_fini_sccs;
  gv->typelib_fini_sccs = scc;
  ddsi_typelib_free_queued_locked (gv);
}

static void ddsi_type_scc_fini_locked (struct ddsi_domaingv *gv, struct ddsi_type_scc *scc)
{
  assert (scc->freeing);
  struct ddsi_type *generated_minimal_ref = scc->generated_minimal_ref;
  scc->generated_minimal_ref = NULL;
  assert (generated_minimal_ref == NULL || generated_minimal_ref->scc != scc);
  if (generated_minimal_ref != NULL)
    ddsi_type_unref_locked (gv, generated_minimal_ref);

  const uint32_t n_types = scc->n_types;
  for (uint32_t n = 0; n < n_types; n++)
  {
    if (scc->types[n] != NULL)
      ddsi_type_fini (scc->types[n], false);
  }
  for (uint32_t n = 0; n < n_types; n++)
  {
    struct ddsi_type * const type = scc->types[n];
    if (type != NULL)
    {
      /* An active component is not freed when its last type leaves it */
      ddsi_type_scc_detach (type);
      type->free_next = gv->typelib_free_types;
      gv->typelib_free_types = type;
    }
  }
  scc->free_next = gv->typelib_free_sccs;
  gv->typelib_free_sccs = scc;
}

static void ddsi_typelib_free_queued_locked (struct ddsi_domaingv *gv)
{
  if (gv->typelib_freeing)
    return;
  gv->typelib_freeing = true;
  while (gv->typelib_fini_types != NULL || gv->typelib_fini_sccs != NULL)
  {
    if (gv->typelib_fini_types != NULL)
    {
      struct ddsi_type * const type = gv->typelib_fini_types;
      gv->typelib_fini_types = type->free_next;
      ddsi_type_fini (type, true);
      type->free_next = gv->typelib_free_types;
      gv->typelib_free_types = type;
    }
    else
    {
      struct ddsi_type_scc * const scc = gv->typelib_fini_sccs;
      gv->typelib_fini_sccs = scc->free_next;
      ddsi_type_scc_fini_locked (gv, scc);
    }
  }
  while (gv->typelib_free_types != NULL)
  {
    struct ddsi_type * const type = gv->typelib_free_types;
    gv->typelib_free_types = type->free_next;
    ddsrt_free (type);
  }
  while (gv->typelib_free_sccs != NULL)
  {
    struct ddsi_type_scc * const scc = gv->typelib_free_sccs;
    gv->typelib_free_sccs = scc->free_next;
    ddsrt_free (scc->types);
    ddsrt_free (scc);
  }
  gv->typelib_freeing = false;
}

static void ddsi_type_scc_unref_locked (struct ddsi_domaingv *gv, struct ddsi_type_scc *scc)
{
  if (scc->freeing)
  {
    assert (scc->refc == 0);
    return;
  }
  assert (scc->refc > 0);
  if (--scc->refc == 0)
  {
    TYPELIB_TRACE (" scc %p refc 0 remove type component ", scc);
    ddsi_type_scc_queue_free_locked (gv, scc);
  }
  else
    TYPELIB_TRACE (" scc %p refc %" PRIu32 " ", scc, scc->refc);
}

static void ddsi_type_unref_impl_locked (struct ddsi_domaingv *gv, struct ddsi_type *type)
{
  if (type->scc != NULL && type->scc->active)
  {
    ddsi_type_scc_unref_locked (gv, type->scc);
    return;
  }
  if (type->freeing)
  {
    /* Recursive dynamic types can contain non-owning back-pointers to a type
       currently being finalized.  The object is still valid until the
       outermost unref has finalized everything, but its reference count has
       already reached zero. */
    assert (type->refc == 0);
    return;
  }
  assert (type->refc > 0);
  if (--type->refc == 0)
  {
    type->freeing = true;
    TYPELIB_TRACE (" refc 0 remove type ");
    if (!ddsi_typeid_is_none (&type->xt.id) && ddsi_type_lookup_locked (gv, &type->xt.id) == type)
      ddsrt_avl_delete (&ddsi_typelib_treedef, &gv->typelib, type);
    type->free_next = gv->typelib_fini_types;
    gv->typelib_fini_types = type;
    ddsi_typelib_free_queued_locked (gv);
  }
  else
    TYPELIB_TRACE (" refc %" PRIu32 " ", type->refc);
}

void ddsi_type_unreg_proxy (struct ddsi_domaingv *gv, struct ddsi_type *type, const ddsi_guid_t *proxy_guid)
{
  assert (proxy_guid);
  if (!type)
    return;
  ddsrt_mutex_lock (&gv->typelib_lock);
  TYPELIB_TRACE ("unreg proxy guid " PGUIDFMT " ddsi_type id %s\n", PGUID (*proxy_guid), typelib_trace_make_typeid_str (&tistr, &type->xt.id.x));
  ddsi_type_proxy_guid_list_remove (&type->proxy_guids, *proxy_guid, ddsi_type_proxy_guids_eq);
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

void ddsi_type_unref_locked (struct ddsi_domaingv *gv, struct ddsi_type *type)
{
  if (type == NULL)
    return;
  TYPELIB_TRACE ("unref ddsi_type id %s", typelib_trace_make_typeid_str (&tistr, &type->xt.id.x));
  ddsi_type_unref_impl_locked (gv, type);
  TYPELIB_TRACE ("\n");
}

void ddsi_type_unref_dep_locked (struct ddsi_domaingv *gv, const struct ddsi_type *owner, struct ddsi_type *type)
{
  if (!ddsi_type_dep_is_active_scc_internal (owner, type))
    ddsi_type_unref_locked (gv, type);
}

void ddsi_type_unref (struct ddsi_domaingv *gv, struct ddsi_type *type)
{
  ddsrt_mutex_lock (&gv->typelib_lock);
  ddsi_type_unref_locked (gv, type);
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

static void ddsi_type_get_gpe_matches_impl (struct ddsi_domaingv *gv, const struct ddsi_type *type, struct ddsi_generic_proxy_endpoint ***gpe_match_upd, uint32_t *n_match_upd)
{
  if (!ddsi_type_proxy_guid_list_count (&type->proxy_guids))
    return;

  uint32_t n = 0;
  ddsi_thread_state_awake (ddsi_lookup_thread_state (), gv);
  *gpe_match_upd = ddsrt_realloc (*gpe_match_upd, (*n_match_upd + ddsi_type_proxy_guid_list_count (&type->proxy_guids)) * sizeof (**gpe_match_upd));
  struct ddsi_type_proxy_guid_list_iter it;
  for (ddsi_guid_t guid = ddsi_type_proxy_guid_list_iter_first (&type->proxy_guids, &it); !ddsi_is_null_guid (&guid); guid = ddsi_type_proxy_guid_list_iter_next (&it))
  {
    if (!ddsi_is_topic_entityid (guid.entityid))
    {
      struct ddsi_entity_common *ec = ddsi_entidx_lookup_guid_untyped (gv->entity_index, &guid);
      if (ec != NULL)
      {
        assert (ec->kind == DDSI_EK_PROXY_READER || ec->kind == DDSI_EK_PROXY_WRITER);
        (*gpe_match_upd)[*n_match_upd + n++] = (struct ddsi_generic_proxy_endpoint *) ec;
      }
    }
  }
  *n_match_upd += n;
  ddsi_thread_state_asleep (ddsi_lookup_thread_state ());
}

void ddsi_type_get_gpe_matches (struct ddsi_domaingv *gv, const struct ddsi_type *type, struct ddsi_generic_proxy_endpoint ***gpe_match_upd, uint32_t *n_match_upd)
{
  /* No check for resolved state of dependencies for this type at this point: matching for
     endpoints using this type as top-level type (or dependent type, via reverse
     dependencies) will be re-tried, and missing dependencies will be requested from there.
     This should be changed so that dependencies are requested from this point, which will
     also fix type resolvind triggered by find_topic, in case an incomplete type lookup
     response is received and additional types need to be requested.

     The types depending on it need not be valid, nor is their number bounded,
     so this is not recursive. */
  struct ddsrt_hh *visited = ddsi_type_visit_new ();
  struct type_worklist work = { 0 };
  struct ddsi_type *t = (struct ddsi_type *) type;
  do {
    if (ddsi_type_visit_seen (visited, t))
      continue;
    ddsi_type_get_gpe_matches_impl (gv, t, gpe_match_upd, n_match_upd);
    struct ddsi_type_dep key = { .dep_type_id = t->xt.id };
    ddsrt_avl_iter_t it;
    for (struct ddsi_type_dep *reverse_dep = ddsrt_avl_iter_succ_eq (&ddsi_typedeps_reverse_treedef, &gv->typedeps_reverse, &it, &key);
         reverse_dep && !ddsi_typeid_compare (&t->xt.id, &reverse_dep->dep_type_id); reverse_dep = ddsrt_avl_iter_next (&it))
    {
      struct ddsi_type *dep_src_type = ddsi_type_lookup_locked (gv, &reverse_dep->src_type_id);
      if (dep_src_type != NULL)
        type_worklist_append (&work, dep_src_type);
    }
  } while ((t = type_worklist_take_first (&work)) != NULL);
  type_worklist_free (&work);
  ddsi_type_visit_free (visited);
}

bool ddsi_type_resolved_locked (struct ddsi_domaingv *gv, const struct ddsi_type *type, enum ddsi_type_include_deps resolved_kind)
{
  (void) gv;
  assert (resolved_kind == DDSI_TYPE_IGNORE_DEPS || resolved_kind == DDSI_TYPE_INCLUDE_DEPS);
  return type && (resolved_kind == DDSI_TYPE_INCLUDE_DEPS ? type->state == DDSI_TYPE_RESOLVED : type_state_has_valid_typeobj (type->state));
}

bool ddsi_type_resolved (struct ddsi_domaingv *gv, const struct ddsi_type *type, enum ddsi_type_include_deps resolved_kind)
{
  ddsrt_mutex_lock (&gv->typelib_lock);
  bool ret = ddsi_type_resolved_locked (gv, type, resolved_kind);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  return ret;
}

bool ddsi_type_minimal_id_derives_from_locked (const struct ddsi_type *type_c, const ddsi_typeid_t *type_id_m)
{
  assert (type_c->state == DDSI_TYPE_RESOLVED);
  assert (type_c->xt.kind == DDSI_TYPEID_KIND_COMPLETE);
  ddsi_typeid_t derived;
  ddsi_xt_get_typeid_impl (&type_c->xt, &derived.x, DDSI_TYPEID_KIND_MINIMAL);
  const bool equal = ddsi_typeid_compare (&derived, type_id_m) == 0;
  ddsi_typeid_fini (&derived);
  return equal;
}

static const char *ddsi_non_assignability_code_str (enum ddsi_non_assignability_code code)
{
  switch (code)
  {
    case DDSI_NONASSIGN_ASSIGNABLE: assert (0); break;
    case DDSI_NONASSIGN_TYPE_UNRESOLVED: return "type unresolved";
    case DDSI_NONASSIGN_INCOMPATIBLE_TYPE: return "incompatible type";
    case DDSI_NONASSIGN_DIFFERENT_EXTENSIBILITY: return "different extensibility";
    case DDSI_NONASSIGN_WR_TYPE_NOT_DELIMITED: return "wr type not delimited";
    case DDSI_NONASSIGN_NAME_HASH_DIFFERS: return "name hash differs for same member id";
    case DDSI_NONASSIGN_MEMBER_ID_DIFFERS: return "member ids differ for same name hash";
    case DDSI_NONASSIGN_MISSING_CASE: return "missing case/enum label";
    case DDSI_NONASSIGN_NUMBER_OF_MEMBERS: return "number of members/enum labels";
    case DDSI_NONASSIGN_KEY_DIFFERS: return "key annotation differs";
    case DDSI_NONASSIGN_NO_OVERLAP: return "no common members/labels";
    case DDSI_NONASSIGN_STRUCT_MUST_UNDERSTAND: return "must understand mismatch";
    case DDSI_NONASSIGN_STRUCT_OPTIONAL: return "optional mismatch";
    case DDSI_NONASSIGN_STRUCT_MEMBER_MISMATCH: return "member mismatch";
    case DDSI_NONASSIGN_KEY_INCOMPATIBLE: return "key incompatible";
    case DDSI_NONASSIGN_BOUND: return "incompatible bound";
    case DDSI_NONASSIGN_LITERAL_VALUE_DIFFERS: return "value differs for same enum literal name";
    case DDSI_NONASSIGN_LITERAL_NAME_DIFFERS: return "name differs for same enum literal value";
    case DDSI_NONASSIGN_CASE_MEMBER_DIFFERS: return "same label selects different members";
    case DDSI_NONASSIGN_WIDENING: return "type widening";
    case DDSI_NONASSIGN_TOO_DEEP: return "nesting too deep";
    case DDSI_NONASSIGN_ELEMENT_FRAMING: return "element types framed differently";
    case DDSI_NONASSIGN_UNKNOWN: return "unknown";
  }
  return "(invalid code)";
};


bool ddsi_is_assignable_from (struct ddsi_domaingv *gv, const struct ddsi_type_pair *rd_type_pair, uint32_t rd_resolved, const struct ddsi_type_pair *wr_type_pair, uint32_t wr_resolved, const dds_type_consistency_enforcement_qospolicy_t *tce, enum ddsi_strong_assignability strong_assignability)
{
  if (!rd_type_pair || !wr_type_pair)
    return false;
  ddsrt_mutex_lock (&gv->typelib_lock);
  const struct xt_type
    *rd_xt = (rd_resolved == DDS_XTypes_EK_BOTH || rd_resolved == DDS_XTypes_EK_MINIMAL) ? &rd_type_pair->minimal->xt : &rd_type_pair->complete->xt,
    *wr_xt = (wr_resolved == DDS_XTypes_EK_BOTH || wr_resolved == DDS_XTypes_EK_MINIMAL) ? &wr_type_pair->minimal->xt : &wr_type_pair->complete->xt;
  struct ddsi_non_assignability_reason reason;
  const uint32_t reason_flags = (gv->logconfig.c.mask & DDS_LC_DISCOVERY) ? DDSI_NONASSIGN_REASON_DETAIL_PATH : 0;
  bool assignable = ddsi_xt_is_assignable_from (gv, rd_xt, wr_xt, tce, strong_assignability, &reason, reason_flags);
  ddsrt_mutex_unlock (&gv->typelib_lock);

  if (!assignable)
  {
    struct typelib_trace_typeid_str trdstr, twrstr;
    struct typelib_trace_typeid_str t1str, t2str;
    // not supposed to perform an assignability check while there are still unresolved types involved
    const uint32_t lc_cat = DDS_LC_DISCOVERY | (reason.code == DDSI_NONASSIGN_TYPE_UNRESOLVED ? DDS_LC_WARNING : 0);
    GVLOG (lc_cat, "assignability check failed (%s): rd type %s wr type %s, t1=%s (%s) t2=%s (%s) id %"PRIu32": %s%s%s%s%s%s\n",
           strong_assignability == DDSI_STRONG_ASSIGNABILITY_STRICT ? "strict" : "relaxed",
           typelib_trace_make_typeid_str (&trdstr, &rd_xt->id.x),
           typelib_trace_make_typeid_str (&twrstr, &wr_xt->id.x),
           reason.t1_id._d != DDS_XTypes_TK_NONE ? typelib_trace_make_typeid_str (&t1str, &reason.t1_id) : "(none)",
           reason.t1_typekind ? ddsi_typekind_descr (reason.t1_typekind) : "",
           reason.t2_id._d != DDS_XTypes_TK_NONE ? typelib_trace_make_typeid_str (&t2str, &reason.t2_id) : "(none)",
           reason.t2_typekind ? ddsi_typekind_descr (reason.t2_typekind) : "",
           reason.id, ddsi_non_assignability_code_str (reason.code),
           reason.detail[0] ? ": " : "", reason.detail,
           reason.path[0] ? ", path " : "", reason.path,
           reason.path_truncated ? " (truncated)" : "");
  }
  return assignable;
}

char *ddsi_make_typeid_str_impl (struct ddsi_typeid_str *buf, const DDS_XTypes_TypeIdentifier *type_id)
{
  if (type_id->_d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
  {
    /* Kind of hash, index/length and the hash: with up to two digits for the
       index and the length, this fits in the buffer */
    const struct DDS_XTypes_StronglyConnectedComponentId *id = &type_id->_u.sc_component_id;
    const unsigned char *h = id->sc_component_id._u.hash;
    snprintf (buf->str, sizeof (buf->str), "[SCC %s %d/%d %02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x]",
              typelib_trace_scc_kind_str (id->sc_component_id._d), (int) id->scc_index, (int) id->scc_length,
              h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7], h[8], h[9], h[10], h[11], h[12], h[13]);
  }
  else
  {
    snprintf (buf->str, sizeof (buf->str), PTYPEIDFMT, PTYPEID (*type_id));
  }
  return buf->str;
}

char *ddsi_make_typeid_str (struct ddsi_typeid_str *buf, const ddsi_typeid_t *type_id)
{
  return ddsi_make_typeid_str_impl (buf, &type_id->x);
}

const ddsi_typeid_t *ddsi_type_pair_minimal_id (const struct ddsi_type_pair *type_pair)
{
  if (type_pair == NULL || type_pair->minimal == NULL)
    return NULL;
  return &type_pair->minimal->xt.id;
}

const ddsi_typeid_t *ddsi_type_pair_complete_id (const struct ddsi_type_pair *type_pair)
{
  if (type_pair == NULL || type_pair->complete == NULL)
    return NULL;
  return &type_pair->complete->xt.id;
}

ddsi_typeinfo_t *ddsi_type_pair_get_typeinfo (struct ddsi_domaingv *gv, const struct ddsi_type_pair *type_pair)
{
  if (type_pair == NULL || type_pair->complete == NULL)
    return NULL;
  ddsi_typeinfo_t *type_info;
  if (!(type_info = ddsrt_malloc (sizeof (*type_info))))
    return NULL;

  if (type_get_typeinfo (gv, type_pair->complete, type_info) != DDS_RETCODE_OK)
  {
    ddsrt_free (type_info);
    type_info = NULL;
  }
  return type_info;
}

struct ddsi_type_pair *ddsi_type_pair_init (const ddsi_typeid_t *type_id_minimal, const ddsi_typeid_t *type_id_complete)
{
  struct ddsi_type_pair *type_pair = ddsrt_calloc (1, sizeof (*type_pair));
  if (type_id_minimal != NULL)
  {
    type_pair->minimal = ddsrt_malloc (sizeof (*type_pair->minimal));
    ddsi_typeid_copy (&type_pair->minimal->xt.id, type_id_minimal);
  }
  if (type_id_complete != NULL)
  {
    type_pair->complete = ddsrt_malloc (sizeof (*type_pair->complete));
    ddsi_typeid_copy (&type_pair->complete->xt.id, type_id_complete);
  }
  return type_pair;
}

void ddsi_type_pair_free (struct ddsi_type_pair *type_pair)
{
  if (type_pair == NULL)
    return;
  if (type_pair->minimal != NULL)
  {
    ddsi_typeid_fini (&type_pair->minimal->xt.id);
    ddsrt_free (type_pair->minimal);
  }
  if (type_pair->complete != NULL)
  {
    ddsi_typeid_fini (&type_pair->complete->xt.id);
    ddsrt_free (type_pair->complete);
  }
  ddsrt_free (type_pair);
}


#ifdef DDS_HAS_TYPELIB

/* A dependency can run out of validation scratch space after its TypeObject
   has arrived. A caller waiting on an ancestor can retry the retained graph
   even when no more TypeObjects will be requested. */
dds_return_t ddsi_type_retry_validation_locked (struct ddsi_domaingv *gv, struct ddsi_type *root,
    struct ddsi_generic_proxy_endpoint ***matches, uint32_t *n_matches)
{
  struct type_worklist work = { 0 };
  struct ddsrt_hh *visited = ddsi_type_visit_new ();
  dds_return_t ret = DDS_RETCODE_OK;
  type_worklist_append (&work, root);
  struct ddsi_type *type;
  while ((type = type_worklist_take_first (&work)) != NULL)
  {
    if (type->state != DDSI_TYPE_PARTIAL_RESOLVED || ddsi_type_visit_seen (visited, type))
      continue;
    if (type->retry_validation)
    {
      (void) ddsi_type_update_state_locked (gv, type);
      if (type->state == DDSI_TYPE_RESOLVED)
        ddsi_type_get_gpe_matches (gv, type, matches, n_matches);
    }
    struct ddsi_type_dep key = { .src_type_id = type->xt.id };
    ddsrt_avl_iter_t it;
    for (struct ddsi_type_dep *dep = ddsrt_avl_iter_succ_eq (&ddsi_typedeps_treedef, &gv->typedeps, &it, &key);
         dep && !ddsi_typeid_compare (&dep->src_type_id, &key.src_type_id); dep = ddsrt_avl_iter_next (&it))
    {
      if (dep->from_definition)
      {
        struct ddsi_type *child = ddsi_type_lookup_locked (gv, &dep->dep_type_id);
        if (child->state == DDSI_TYPE_PARTIAL_RESOLVED)
          type_worklist_append (&work, child);
      }
    }
  }
  if (root->state == DDSI_TYPE_PARTIAL_RESOLVED)
  {
    /* Retrying a child can trigger final validation of a parent already
       visited above. Account for a new scratch failure on that parent. */
    struct ddsrt_hh_iter it;
    for (const struct ddsi_type_visit_node *node = ddsrt_hh_iter_first (visited, &it); node; node = ddsrt_hh_iter_next (&it))
    {
      if (node->type->retry_validation)
      {
        ret = DDS_RETCODE_OUT_OF_RESOURCES;
        break;
      }
    }
  }
  ddsi_type_visit_free (visited);
  return root->state == DDSI_TYPE_INVALID ? DDS_RETCODE_BAD_PARAMETER : ret;
}

/* The caller holds typelib_lock on entry and return. Waiting for a reply may
   release it temporarily. An abstimeout of zero polls without issuing a request.
   Success transfers a reference to the resolved type. */
static dds_return_t wait_for_type_resolved_locked (struct ddsi_domaingv *gv, const ddsi_typeid_t *type_id, ddsrt_etime_t abstimeout, struct ddsi_type **type, enum ddsi_type_include_deps resolved_kind, ddsi_type_request_t request)
{
  assert (type);
  /* One TypeObject can't represent a whole SCC */
  if (ddsi_typeid_is_none (type_id) || !ddsi_typeid_is_hash (type_id) || typeid_is_scc_identifier (&type_id->x))
    return DDS_RETCODE_BAD_PARAMETER;

  struct ddsi_type *t = ddsi_type_lookup_locked (gv, type_id);
  if (t == NULL)
    return DDS_RETCODE_PRECONDITION_NOT_MET;

  /* The endpoint or topic that introduced the type may disappear while we
     send the lookup request or wait for the response. */
  ddsi_type_ref_locked (gv, NULL, t);
  dds_return_t ret = DDS_RETCODE_OK;
#ifdef DDS_HAS_TYPE_DISCOVERY
  bool request_failed = false;
#endif
  do {
    /* A reply received while waiting may have supplied the last definition
       but run out of validation scratch space in one of its dependents. */
    if (t->state == DDSI_TYPE_PARTIAL_RESOLVED && resolved_kind == DDSI_TYPE_INCLUDE_DEPS)
    {
      struct ddsi_generic_proxy_endpoint **matches = NULL;
      uint32_t n_matches = 0;
      struct ddsi_thread_state *thrst = ddsi_lookup_thread_state ();
      ddsi_thread_state_awake (thrst, gv);
      ret = ddsi_type_retry_validation_locked (gv, t, &matches, &n_matches);
      if (n_matches)
      {
        ddsrt_mutex_unlock (&gv->typelib_lock);
        for (uint32_t i = 0; i < n_matches; i++)
          ddsi_update_proxy_endpoint_matching (gv, matches[i]);
        ddsrt_mutex_lock (&gv->typelib_lock);
      }
      ddsi_thread_state_asleep (thrst);
      ddsrt_free (matches);
    }
    if (ret != DDS_RETCODE_OK || ddsi_type_resolved_locked (gv, t, resolved_kind))
      break;
#ifndef DDS_HAS_TYPE_DISCOVERY
    assert (request == DDSI_TYPE_NO_REQUEST);
    (void) request;
#endif
    if (t->state == DDSI_TYPE_INVALID)
      ret = DDS_RETCODE_BAD_PARAMETER;
    else if (abstimeout.v == 0)
      ret = DDS_RETCODE_TIMEOUT;
#ifdef DDS_HAS_TYPE_DISCOVERY
    else if (request == DDSI_TYPE_SEND_REQUEST)
    {
      request = DDSI_TYPE_NO_REQUEST;
      ddsrt_mutex_unlock (&gv->typelib_lock);
      request_failed = !ddsi_tl_request_type (gv, type_id, NULL, resolved_kind);
      ddsrt_mutex_lock (&gv->typelib_lock);
    }
    else if (request_failed)
      ret = DDS_RETCODE_PRECONDITION_NOT_MET;
#endif
    else if (!ddsrt_cond_etime_waituntil (&gv->typelib_resolved_cond, &gv->typelib_lock, abstimeout))
      ret = DDS_RETCODE_TIMEOUT;
  } while (ret == DDS_RETCODE_OK);
  if (ret == DDS_RETCODE_OK)
    *type = t;
  else
    ddsi_type_unref_locked (gv, t);
  return ret;
}

dds_return_t ddsi_wait_for_type_resolved (struct ddsi_domaingv *gv, const ddsi_typeid_t *type_id, ddsrt_etime_t abstimeout, struct ddsi_type **type, enum ddsi_type_include_deps resolved_kind, ddsi_type_request_t request)
{
  ddsrt_mutex_lock (&gv->typelib_lock);
  dds_return_t ret = wait_for_type_resolved_locked (gv, type_id, abstimeout, type, resolved_kind, request);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  return ret;
}

#ifdef DDS_HAS_TYPE_DISCOVERY
dds_return_t ddsi_wait_for_typeobj (struct ddsi_domaingv *gv, const ddsi_typeid_t *type_id, ddsrt_etime_t abstimeout, ddsi_typeobj_t **type_obj)
{
  struct ddsi_type *type;
  ddsrt_mutex_lock (&gv->typelib_lock);
  dds_return_t ret = wait_for_type_resolved_locked (gv, type_id, abstimeout, &type, DDSI_TYPE_IGNORE_DEPS, DDSI_TYPE_SEND_REQUEST);
  if (ret == DDS_RETCODE_OK)
  {
    /* A partially resolved type can still be invalidated by a dependency. */
    *type_obj = ddsi_type_get_typeobj (gv, type);
    assert (*type_obj != NULL);
    ddsi_type_unref_locked (gv, type);
  }
  ddsrt_mutex_unlock (&gv->typelib_lock);
  return ret;
}
#endif

#endif /* DDS_HAS_TYPELIB */
