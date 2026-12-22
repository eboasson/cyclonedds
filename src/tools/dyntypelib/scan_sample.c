// Copyright(c) 2026 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#define _CRT_SECURE_NO_WARNINGS // strcpy, wcscpy

#include <errno.h>

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <assert.h>
#include <wchar.h>

#include "dds/ddsrt/string.h"
#include "dds/ddsrt/heap.h"
#include "dds/ddsi/ddsi_xt_typeinfo.h"

#include "domtree.h"
#include "float128_io.h"
#include "type_cache.h"
#include "dyntypelib.h"
#include "size_and_align.h"

static bool getbool (const char *data, bool *v)
{
  if (ddsrt_strcasecmp (data, "true") == 0) { *v = true; return true; }
  else if (ddsrt_strcasecmp (data, "false") == 0) { *v = false; return true; }
  else return false;
}

static bool getfloat128 (const char *data, unsigned char *v)
{
  dtl_float128_t f128;
  if (!dtl_float128_from_string (data, &f128))
    return false;
  memcpy (v, &f128, sizeof (f128));
  return true;
}

static bool getfloat64 (const char *data, double *v)
{
  return dtl_float64_from_string (data, v);
}

static bool getfloat32 (const char *data, float *v)
{
  return dtl_float32_from_string (data, v);
}

static bool getint64 (const char *data, int64_t *v)
{
  char *endp;
  errno = 0;
  long long x = strtoll (data, &endp, 0);
  if (data != endp && errno != ERANGE && strspn (endp, " \t") == strlen (endp)) {
    *v = (int64_t) x;
    return true;
  }
  return false;
}

static bool getuint64 (const char *data, uint64_t *v)
{
  char *endp;
  errno = 0;
  unsigned long long x = strtoull (data, &endp, 0);
  if (data != endp && errno != ERANGE && data[strspn (data, " \t\n\r\f\v")] != '-' && strspn (endp, " \t") == strlen (endp)) {
    *v = (uint64_t) x;
    return true;
  }
  return false;
}

static bool getint32 (const char *data, int32_t *v)
{
  int64_t x;
  if (!getint64 (data, &x) || x < INT32_MIN || x > INT32_MAX)
    return false;
  *v = (int32_t) x;
  return true;
}

static bool getuint32 (const char *data, uint32_t *v)
{
  uint64_t x;
  if (!getuint64 (data, &x) || x > UINT32_MAX)
    return false;
  *v = (uint32_t) x;
  return true;
}

static bool getint16 (const char *data, int16_t *v)
{
  int64_t x;
  if (!getint64 (data, &x) || x < INT16_MIN || x > INT16_MAX)
    return false;
  *v = (int16_t) x;
  return true;
}

static bool getuint16 (const char *data, uint16_t *v)
{
  uint64_t x;
  if (!getuint64 (data, &x) || x > UINT16_MAX)
    return false;
  *v = (uint16_t) x;
  return true;
}

static bool getint8 (const char *data, int8_t *v)
{
  int64_t x;
  if (!getint64 (data, &x) || x < INT8_MIN || x > INT8_MAX)
    return false;
  *v = (int8_t) x;
  return true;
}

static bool getuint8 (const char *data, uint8_t *v)
{
  uint64_t x;
  if (!getuint64 (data, &x) || x > UINT8_MAX)
    return false;
  *v = (uint8_t) x;
  return true;
}

/* Decodes the UTF-8 encoded code point at S, returning its length in bytes,
   or 0 if S does not start with a valid one: overlong forms, surrogates and
   values beyond 0x10ffff are invalid. A NUL byte ends a sequence, as it is
   not a continuation byte. */
static size_t utf8_decode (const unsigned char *s, uint32_t *v)
{
  uint32_t cp;
  size_t n;
  if (s[0] < 0x80) {
    *v = s[0];
    return 1;
  } else if ((s[0] & 0xe0) == 0xc0) {
    cp = s[0] & 0x1fu; n = 2;
  } else if ((s[0] & 0xf0) == 0xe0) {
    cp = s[0] & 0x0fu; n = 3;
  } else if ((s[0] & 0xf8) == 0xf0) {
    cp = s[0] & 0x07u; n = 4;
  } else {
    return 0;
  }
  for (size_t i = 1; i < n; i++)
  {
    if ((s[i] & 0xc0) != 0x80)
      return 0;
    cp = (cp << 6) | (s[i] & 0x3fu);
  }
  if ((n == 2 && cp < 0x80) || (n == 3 && cp < 0x800) || (n == 4 && (cp < 0x10000 || cp > 0x10ffff)) || (cp >= 0xd800 && cp <= 0xdfff))
    return 0;
  *v = cp;
  return n;
}

/* A char16 is one UTF-8 encoded code point of at most 0xffff, which is how
   printing a sample writes it, whatever the locale */
static bool getchar16 (const char *data, wchar_t *v)
{
  uint32_t cp;
  size_t n;
  if (data[0] == 0 || (n = utf8_decode ((const unsigned char *) data, &cp)) == 0 || data[n] != 0 || cp > 0xffff)
    return false;
  *v = (wchar_t) cp;
  return true;
}

/* A wstring is UTF-8 encoded, which is how printing a sample writes it,
   whatever the locale. A code point beyond 0xffff takes a surrogate pair
   if wchar_t has 16 bits, as in UTF-16, and one wchar_t otherwise. */
static wchar_t *utf8_to_wstring (const char *s)
{
  const unsigned char *u = (const unsigned char *) s;
  size_t n = 0;
  for (size_t i = 0, k; u[i] != 0; i += k)
  {
    uint32_t cp;
    if ((k = utf8_decode (u + i, &cp)) == 0)
      return NULL;
    n += (sizeof (wchar_t) == 2 && cp > 0xffff) ? 2 : 1;
  }
  wchar_t *w = ddsrt_malloc ((n + 1) * sizeof (*w));
  size_t j = 0;
  for (size_t i = 0, k; u[i] != 0; i += k)
  {
    uint32_t cp;
    k = utf8_decode (u + i, &cp);
    if (sizeof (wchar_t) == 2 && cp > 0xffff)
    {
      cp -= 0x10000;
      w[j++] = (wchar_t) (0xd800 + (cp >> 10));
      w[j++] = (wchar_t) (0xdc00 + (cp & 0x3ff));
    }
    else
    {
      w[j++] = (wchar_t) cp;
    }
  }
  w[j] = 0;
  return w;
}

static bool scan_sample1_simple (unsigned char * const base, const uint8_t disc, const char *data)
{
  switch (disc)
  {
    case DDS_XTypes_TK_BOOLEAN:
      return getbool (data, (bool *) base);
    case DDS_XTypes_TK_INT8:
      return getint8 (data, (int8_t *) base);
    case DDS_XTypes_TK_INT16:
      return getint16 (data, (int16_t *) base);
    case DDS_XTypes_TK_INT32:
      return getint32 (data, (int32_t *) base);
    case DDS_XTypes_TK_INT64:
      return getint64 (data, (int64_t *) base);
    case DDS_XTypes_TK_UINT8: case DDS_XTypes_TK_BYTE:
      return getuint8 (data, (uint8_t *) base);
    case DDS_XTypes_TK_UINT16:
      return getuint16 (data, (uint16_t *) base);
    case DDS_XTypes_TK_UINT32:
      return getuint32 (data, (uint32_t *) base);
    case DDS_XTypes_TK_UINT64:
      return getuint64 (data, (uint64_t *) base);
    case DDS_XTypes_TK_CHAR8:
      if (strlen (data) > 1)
        return getuint8 (data, (uint8_t *) base);
      *(char *) base = data[0];
      return data[0] != 0;
    case DDS_XTypes_TK_STRING8:
      *(char **) base = ddsrt_strdup (data);
      return true;
    case DDS_XTypes_TK_FLOAT32:
      return getfloat32 (data, (float *) base);
    case DDS_XTypes_TK_FLOAT64:
      return getfloat64 (data, (double *) base);
    case DDS_XTypes_TK_FLOAT128:
      return getfloat128 (data, base);
    case DDS_XTypes_TK_CHAR16:
      return getchar16 (data, (wchar_t *) base);
    case DDS_XTypes_TK_STRING16:
      return (*((wchar_t **) base) = utf8_to_wstring (data)) != NULL;
  }
  return false;
}

ddsrt_attribute_warn_unused_result
static bool scan_sample1_to (struct dyntypelib *dtl, unsigned char *obj, DDS_XTypes_CompleteTypeObject const * const typeobj, struct elem const * const elem, const bool is_opt_or_ext, const bool ignore_unknown_members, struct dyntypelib_error *err);

ddsrt_attribute_warn_unused_result
static bool scan_sample1_ti (struct dyntypelib *dtl, unsigned char *obj, DDS_XTypes_TypeIdentifier const * const typeid, struct elem const * const elem, const bool is_opt_or_ext, const bool ignore_unknown_members, struct dyntypelib_error *err);

static bool scan_sequence (struct dyntypelib *dtl, struct dds_sequence * const seq, DDS_XTypes_TypeIdentifier const * const typeid, uint32_t bound, struct elem const * const elem, const bool ignore_unknown_members, struct dyntypelib_error *err)
{
  uint32_t n = 0;
  for (const struct elem *it = elem->children; it; n++, it = it->next)
    if (strcmp (it->name, "item") != 0)
      return (dtl_set_error (err, it, "expected \"item\", got \"%s\"\n", it->name) == DDS_RETCODE_OK);
  if (bound && n > bound)
    return (dtl_set_error (err, elem, "%"PRIu32" items but bound is %"PRIu32"\n", n, bound) == DDS_RETCODE_OK);
  seq->_maximum = seq->_length = n;
  seq->_release = true;
  if (n == 0)
    seq->_buffer = NULL;
  else
  {
    seq->_buffer = ddsrt_calloc (seq->_maximum, dtl_get_typeid_size (dtl, typeid));
    size_t off = 0;
    // FIXME: @external, @optional?
    for (const struct elem *it = elem->children; it; n++, it = it->next)
    {
      unsigned char *obj = dtl_advance_ti (dtl, seq->_buffer, &off, typeid, false);
      if (!scan_sample1_ti (dtl, obj, typeid, it, false, ignore_unknown_members, err))
        return false;
    }
  }
  return true;
}

static bool scan_array (struct dyntypelib *dtl, void * const ary, DDS_XTypes_TypeIdentifier const * const typeid, uint32_t bound, struct elem const * const elem, const bool ignore_unknown_members, struct dyntypelib_error *err)
{
  const struct elem *it;
  uint32_t idx = 0;
  size_t off = 0;
  for (it = elem->children; it && idx < bound; idx++, it = it->next)
  {
    if (strcmp (it->name, "item") != 0)
      return (dtl_set_error (err, it, "expected \"item\", got \"%s\"\n", it->name) == DDS_RETCODE_OK);
    if (!scan_sample1_ti (dtl, dtl_advance_ti (dtl, ary, &off, typeid, false), typeid, it, false, ignore_unknown_members, err))
      return false;
  }
  if (it != NULL || idx != bound)
    return (dtl_set_error (err, elem, "wrong number of items\n") == DDS_RETCODE_OK);
  return true;
}

static bool scan_sample1_ti (struct dyntypelib *dtl, unsigned char * obj, DDS_XTypes_TypeIdentifier const * const typeid, struct elem const * const elem, const bool is_opt_or_ext, const bool ignore_unknown_members, struct dyntypelib_error *err)
{
  if (is_opt_or_ext && !dtl_is_unbounded_string_ti (typeid))
  {
    *((void **) obj) = ddsrt_calloc (1, dtl_get_typeid_size (dtl, typeid));
    obj = *((void **) obj);
  }

  switch (typeid->_d)
  {
    case DDS_XTypes_TI_STRING8_SMALL:
    case DDS_XTypes_TI_STRING8_LARGE:
      if (dtl_is_unbounded_string_ti (typeid))
        *(char **) obj = ddsrt_strdup (elem->data ? elem->data : "");
      else if (!elem->data)
        strcpy ((char *) obj, "");
      else if (strlen (elem->data) > dtl_bounded_string_bound_ti (typeid))
        return (dtl_set_error (err, elem, "oversize bounded string\n") == DDS_RETCODE_OK);
      else
        strcpy ((char *) obj, elem->data);
      return true;

    case DDS_XTypes_TI_STRING16_SMALL:
    case DDS_XTypes_TI_STRING16_LARGE: {
      wchar_t *ws = utf8_to_wstring (elem->data ? elem->data : "");
      if (ws == NULL)
        return (dtl_set_error (err, elem, "invalid UTF-8 string\n") == DDS_RETCODE_OK);
      if (dtl_is_unbounded_string_ti (typeid))
        *(wchar_t **) obj = ws;
      else if (wcslen (ws) > dtl_bounded_string_bound_ti (typeid))
      {
        ddsrt_free (ws);
        return (dtl_set_error (err, elem, "oversize bounded string\n") == DDS_RETCODE_OK);
      }
      else
      {
        wcscpy ((wchar_t *) obj, ws);
        ddsrt_free (ws);
      }
      return true;
    }

    case DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL:
      return scan_sequence (dtl, (struct dds_sequence *) obj, typeid->_u.seq_sdefn.element_identifier, typeid->_u.seq_sdefn.bound, elem, ignore_unknown_members, err);

    case DDS_XTypes_TI_PLAIN_SEQUENCE_LARGE:
      return scan_sequence (dtl, (struct dds_sequence *) obj, typeid->_u.seq_ldefn.element_identifier, typeid->_u.seq_ldefn.bound, elem, ignore_unknown_members, err);

    case DDS_XTypes_TI_PLAIN_ARRAY_SMALL: {
      uint32_t nelem = 1;
      for (uint32_t i = 0; i < typeid->_u.array_sdefn.array_bound_seq._length; i++)
        nelem *= typeid->_u.array_sdefn.array_bound_seq._buffer[i];
      return scan_array (dtl, obj, typeid->_u.array_sdefn.element_identifier, nelem, elem, ignore_unknown_members, err);
    }

    case DDS_XTypes_TI_PLAIN_ARRAY_LARGE: {
      uint32_t nelem = 1;
      for (uint32_t i = 0; i < typeid->_u.array_ldefn.array_bound_seq._length; i++)
        nelem *= typeid->_u.array_ldefn.array_bound_seq._buffer[i];
      return scan_array (dtl, obj, typeid->_u.array_ldefn.element_identifier, nelem, elem, ignore_unknown_members, err);
    }

    case DDS_XTypes_EK_COMPLETE:
    case DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT: {
      struct typeinfo *info = type_cache_lookup_typeid (dtl->typecache, typeid);
      return scan_sample1_to (dtl, obj, info->typeobj, elem, false, ignore_unknown_members, err);
    }
  }

  if (!scan_sample1_simple (obj, typeid->_d, elem->data ? elem->data : ""))
    return (dtl_set_error (err, elem, "invalid value for %s\n", elem->name) == DDS_RETCODE_OK);
  return true;
}

static const DDS_XTypes_CompleteStructType *get_base_struct_type_ti (struct dyntypelib *dtl, DDS_XTypes_TypeIdentifier const * const typeid);

static const DDS_XTypes_CompleteStructType *get_base_struct_type_to (struct dyntypelib *dtl, DDS_XTypes_CompleteTypeObject const * const typeobj)
{
  switch (typeobj->_d)
  {
    case DDS_XTypes_TK_ALIAS:
      return get_base_struct_type_ti (dtl, &typeobj->_u.alias_type.body.common.related_type);
    case DDS_XTypes_TK_STRUCTURE:
      return &typeobj->_u.struct_type;
  }
  abort ();
  return NULL;
}

static const DDS_XTypes_CompleteStructType *get_base_struct_type_ti (struct dyntypelib *dtl, DDS_XTypes_TypeIdentifier const * const typeid)
{
  struct typeinfo *info = type_cache_lookup_typeid (dtl->typecache, typeid);
  return get_base_struct_type_to (dtl, info->typeobj);
}

static const DDS_XTypes_CompleteStructMember *find_struct_member (struct dyntypelib *dtl, unsigned char ** const m_base, unsigned char * const obj, DDS_XTypes_CompleteStructType const * const t, const char *name)
{
  size_t off = 0;
  if (t->header.base_type._d != DDS_XTypes_TK_NONE)
  {
    unsigned char *base = dtl_advance_ti (dtl, obj, &off, &t->header.base_type, false);
    DDS_XTypes_CompleteStructType const * const bt = get_base_struct_type_ti (dtl, &t->header.base_type);
    DDS_XTypes_CompleteStructMember const * const m = find_struct_member (dtl, m_base, base, bt, name);
    if (m != NULL)
      return m;
  }
  for (uint32_t i = 0; i < t->member_seq._length; i++)
  {
    const DDS_XTypes_CompleteStructMember *m = &t->member_seq._buffer[i];
    const bool m_is_opt_or_ext = m->common.member_flags & (DDS_XTypes_IS_OPTIONAL | DDS_XTypes_IS_EXTERNAL);
    *m_base = dtl_advance_ti (dtl, obj, &off, &m->common.member_type_id, m_is_opt_or_ext);
    if (strcmp (name, m->detail.name) == 0)
      return m;
  }
  return NULL;
}

static const DDS_XTypes_CompleteUnionMember *find_union_member (DDS_XTypes_CompleteUnionType const * const t, const char *name)
{
  for (uint32_t i = 0; i < t->member_seq._length; i++)
  {
    const DDS_XTypes_CompleteUnionMember *m = &t->member_seq._buffer[i];
    if (strcmp (name, m->detail.name) == 0)
      return m;
  }
  return NULL;
}

static size_t union_data_offset (struct dyntypelib *dtl, DDS_XTypes_CompleteUnionType const * const t)
{
  return type_cache_union_data_offset (dtl->typecache, t);
}

static bool scan_union (struct dyntypelib *dtl, unsigned char *obj, DDS_XTypes_CompleteUnionType const * const t, struct elem const * const elem, bool ignore_unknown_members, struct dyntypelib_error *err)
{
  const size_t disc_size = dtl_get_typeid_size (dtl, &t->discriminator.common.type_id);
  struct elem const * disc_elem = NULL;
  struct elem const * data_elem = NULL;
  for (struct elem const *e = elem->children; e; e = e->next)
  {
    if (strcmp (e->name, "discriminator") == 0)
    {
      if (disc_elem)
        return (dtl_set_error (err, e, "union: multiple discriminator children\n") == DDS_RETCODE_OK);
      disc_elem = e;
    }
    else
    {
      if (data_elem)
        return (dtl_set_error (err, e, "union: multiple data children\n") == DDS_RETCODE_OK);
      data_elem = e;
    }
  }
  if (disc_elem == NULL && data_elem == NULL)
    return (dtl_set_error (err, elem, "union: discriminator and data missing\n") == DDS_RETCODE_OK);

  DDS_XTypes_CompleteUnionMember const *data_member = NULL;
  if (data_elem)
  {
    data_member = find_union_member (t, data_elem->name);
    if (data_member == NULL)
      return (dtl_set_error (err, data_elem, "union: unknown data element\n") == DDS_RETCODE_OK);
  }

  // If discriminant given, convert and store it; if not, store the label value associated
  // with the member that we did get (but only if there's exactly one label value).
  //
  // If either path succeeded, we have the numerical value of the discriminant in the
  // struct we are scanning into and we can extract it and check it against the specified
  // case.
  if (disc_elem)
  {
    if (!scan_sample1_ti (dtl, obj, &t->discriminator.common.type_id, disc_elem, false, false, err))
      return false;
  }
  else
  {
    assert (data_elem != NULL);

    if (data_member->common.label_seq._length != 1)
      return (dtl_set_error (err, data_elem, "union: no discriminant, ambiguous label for data element\n") == DDS_RETCODE_OK);

    const int32_t dv = data_member->common.label_seq._buffer[0];
    switch (type_cache_typeid_unaliased_kind (dtl->typecache, &t->discriminator.common.type_id))
    {
      case DDS_XTypes_TK_INT8:  *((int8_t *) obj) = (int8_t) dv; break;
      case DDS_XTypes_TK_INT16: *((int16_t *) obj) = (int16_t) dv; break;
      case DDS_XTypes_TK_INT32: *((int32_t *) obj) = dv; break;
      case DDS_XTypes_TK_INT64: *((int64_t *) obj) = dv; break;
      default:
        switch (disc_size)
        {
          case 1: *((uint8_t *) obj) = (uint8_t) dv; break;
          case 2: *((uint16_t *) obj) = (uint16_t) dv; break;
          case 4: *((uint32_t *) obj) = (uint32_t) dv; break;
          case 8: *((uint64_t *) obj) = (uint32_t) dv; break;
          default: abort ();
        }
        break;
    }
  }

  /* Only initialize the arm selected by the discriminator. A descriptor must
     also be able to free this value if scanning fails inside that arm. */
  const DDS_XTypes_CompleteUnionMember *selected = type_cache_union_member (dtl->typecache, t, obj);
  if (!data_elem)
    return !selected || (dtl_set_error (err, elem, "union value required") == DDS_RETCODE_OK);
  if (selected != data_member)
    return (dtl_set_error (err, data_elem, "case labels do not include discriminator") == DDS_RETCODE_OK);
  const bool case_is_opt_or_ext = data_member->common.member_flags & (DDS_XTypes_IS_OPTIONAL | DDS_XTypes_IS_EXTERNAL);
  return scan_sample1_ti (dtl, obj + union_data_offset (dtl, t), &data_member->common.type_id, data_elem, case_is_opt_or_ext, ignore_unknown_members, err);
}

static bool scan_sample1_to (struct dyntypelib *dtl, unsigned char *obj, DDS_XTypes_CompleteTypeObject const * const typeobj, struct elem const * const elem, const bool is_opt_or_ext, const bool ignore_unknown_members, struct dyntypelib_error *err)
{
  if (is_opt_or_ext && !dtl_is_unbounded_string_to (typeobj))
  {
    *((void **) obj) = ddsrt_calloc (1, dtl_get_typeobj_size (dtl, typeobj));
    obj = *((void **) obj);
  }

  switch (typeobj->_d)
  {
    case DDS_XTypes_TK_ALIAS:
      return scan_sample1_ti (dtl, obj, &typeobj->_u.alias_type.body.common.related_type, elem, false, ignore_unknown_members, err);

    case DDS_XTypes_TK_SEQUENCE:
      return scan_sequence (dtl, (struct dds_sequence *) obj, &typeobj->_u.sequence_type.element.common.type, typeobj->_u.sequence_type.header.common.bound, elem, ignore_unknown_members, err);

    case DDS_XTypes_TK_STRUCTURE: {
      const DDS_XTypes_CompleteStructType *t = &typeobj->_u.struct_type;
      for (const struct elem *melem = elem->children; melem; melem = melem->next)
      {
        const DDS_XTypes_CompleteStructMember *m;
        unsigned char *m_base;
        if ((m = find_struct_member (dtl, &m_base, obj, t, melem->name)) == NULL)
        {
          if (!ignore_unknown_members)
            return (dtl_set_error (err, melem, "member %s not found\n", melem->name) == DDS_RETCODE_OK);
        }
        else
        {
          /* Scanning a second value into the same storage could orphan an
             allocation or change the active arm of a partially built union. */
          for (const struct elem *p = elem->children; p != melem; p = p->next)
            if (strcmp (p->name, melem->name) == 0)
              return (dtl_set_error (err, melem, "duplicate member %s\n", melem->name) == DDS_RETCODE_OK);
          const bool m_is_opt_or_ext = m->common.member_flags & (DDS_XTypes_IS_OPTIONAL | DDS_XTypes_IS_EXTERNAL);
          if (!scan_sample1_ti (dtl, m_base, &m->common.member_type_id, melem, m_is_opt_or_ext, ignore_unknown_members, err))
            return false;
        }
      }
      return true;
    }

    case DDS_XTypes_TK_ENUM: {
      const DDS_XTypes_CompleteEnumeratedType *t = &typeobj->_u.enumerated_type;
      if (elem->data == NULL)
        return (dtl_set_error (err, elem, "enum value expected\n") == DDS_RETCODE_OK);
      char* endptr = NULL;
      int32_t enum_val = (int32_t) strtol(elem->data, &endptr, 0);
      for (uint32_t l = 0; l < t->literal_seq._length; l++)
      {
        if (*endptr)
        {
          if (strcmp (t->literal_seq._buffer[l].detail.name, elem->data) == 0)
          {
            // FIXME: bit bound
            *((int *) obj) = (int) t->literal_seq._buffer[l].common.value;
            return true;
          }
        } else
        {
          if (t->literal_seq._buffer[l].common.value == enum_val)
          {
            // FIXME: bit bound
            *((int *) obj) = (int) enum_val;
            return true;
          }
        }
      }
      return (dtl_set_error (err, elem, "literal \"%s\" not found in enum\n", elem->data) == DDS_RETCODE_OK);
    }

    case DDS_XTypes_TK_BITMASK: { // FIXME: symbolic names?
      const DDS_XTypes_CompleteBitmaskType *t = &typeobj->_u.bitmask_type;
      uint64_t v;
      if (!elem->data || !getuint64 (elem->data, &v))
        return (dtl_set_error (err, elem, "invalid bitmask value\n") == DDS_RETCODE_OK);
      uint64_t flags = 0;
      for (uint32_t i = 0; i < t->flag_seq._length; i++)
        flags |= (uint64_t)1 << t->flag_seq._buffer[i].common.position;
      if (v & ~flags)
        return (dtl_set_error (err, elem, "bitmask value \"%s\" sets undefined bits\n", elem->data) == DDS_RETCODE_OK);
      if (t->header.common.bit_bound > 32)
        *((uint64_t *) obj) = v;
      else if (t->header.common.bit_bound > 16)
        *((uint32_t *) obj) = (uint32_t) v;
      else if (t->header.common.bit_bound > 8)
        *((uint16_t *) obj) = (uint16_t) v;
      else
        *((uint8_t *) obj) = (uint8_t) v;
      return true;
    }

    case DDS_XTypes_TK_UNION: {
      return scan_union (dtl, obj, &typeobj->_u.union_type, elem, ignore_unknown_members, err);
    }
  }

  if (!scan_sample1_simple (obj, typeobj->_d, elem->data ? elem->data : ""))
    return (dtl_set_error (err, elem, "invalid value for %s\n", elem->name) == DDS_RETCODE_OK);
  return true;
}

void *dtl_scan_sample_with_desc (struct dyntypelib *dtl, const struct elem *input, const DDS_XTypes_CompleteTypeObject *typeobj,
                                 const dds_topic_descriptor_t *desc, bool ignore_unknown_members, struct dyntypelib_error *err)
{
  unsigned char *sample = ddsrt_calloc (1, dtl_get_typeobj_size (dtl, typeobj));
  if (scan_sample1_to (dtl, sample, typeobj, input, false, ignore_unknown_members, err))
    return sample;
  if (desc)
    dds_sample_free (sample, desc, DDS_FREE_ALL);
  else
    ddsrt_free (sample); /* The legacy interface does not supply the descriptor. */
  return NULL;
}

void *dtl_scan_sample (struct dyntypelib *dtl, const struct elem *input, const DDS_XTypes_CompleteTypeObject *typeobj, const bool ignore_unknown_members, struct dyntypelib_error *err)
{
  return dtl_scan_sample_with_desc (dtl, input, typeobj, NULL, ignore_unknown_members, err);
}
