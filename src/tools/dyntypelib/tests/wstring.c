/*
 * Copyright(c) 2026 ZettaScale Technology and others
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License v. 2.0 which is available at
 * http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
 * v. 1.0 which is available at
 * http://www.eclipse.org/org/documents/edl-v10.php.
 *
 * SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause
 */

#include <locale.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#include "CUnit/Test.h"
#include "dds/ddsrt/environ.h"
#include "dds/ddsrt/heap.h"
#include "dyntypelib.h"

struct wide_sample {
  wchar_t *w;
  wchar_t b[5];
  wchar_t c;
};

static struct wide_sample *scan (struct dyntypelib *dtl, const DDS_XTypes_CompleteTypeObject *type, const dds_topic_descriptor_t *desc, const char *w, const char *b, const char *c, struct dyntypelib_error *err)
{
  char vw[64], vb[64], vc[64];
  (void) snprintf (vw, sizeof (vw), "W=%s", w);
  (void) snprintf (vb, sizeof (vb), "B=%s", b);
  (void) snprintf (vc, sizeof (vc), "C=%s", c);
  const char *vars[] = { vw, vb, vc, NULL };
  struct elem *input = domtree_from_file_with_vars (DYNTYPELIB_TEST_DATA_DIR "/wstring_sample.xml", vars);
  CU_ASSERT_NEQ_FATAL (input, NULL);
  struct wide_sample *sample = dtl_scan_sample_with_desc (dtl, input, type, desc, false, err);
  domtree_free (input);
  return sample;
}

/* Wide strings and characters in samples are UTF-8, as printing writes them,
   also in the C locale; a code point beyond 0xffff is a surrogate pair if
   wchar_t has 16 bits, as the wide string literals here are */
CU_Test (dyntypelib, wstring_utf8)
{
  CU_ASSERT_EQ_FATAL (ddsrt_setenv ("LC_ALL", "C"), DDS_RETCODE_OK);
  (void) setlocale (LC_ALL, "C");
  dds_entity_t participant = dds_create_participant (DDS_DOMAIN_DEFAULT, NULL, NULL);
  CU_ASSERT_GT_FATAL (participant, 0);
  struct dyntypelib *dtl = dtl_new (participant);
  struct dyntypelib_error err = { .errmsg = "" };
  CU_ASSERT_EQ_FATAL (dtl_add_xml_type_library (dtl, DYNTYPELIB_TEST_DATA_DIR "/wstring.xml", &err), DDS_RETCODE_OK);
  const struct dyntype *t = dtl_lookup_typename (dtl, "::Wide::S");
  CU_ASSERT_NEQ_FATAL (t, NULL);
  const DDS_XTypes_CompleteTypeObject *type = &t->typeobj->_u.complete;
  dds_topic_descriptor_t *desc;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, participant, t->typeinfo, 0, &desc), DDS_RETCODE_OK);

  /* a, e acute, euro sign, grinning face, z */
  static const char w_utf8[] = "a\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80z";
  static const char b_utf8[] = "\xc3\xa9\xf0\x9f\x98\x80";
  struct wide_sample *sample = scan (dtl, type, desc, w_utf8, b_utf8, "\xe2\x82\xac", &err);
  CU_ASSERT_NEQ_FATAL (sample, NULL);
  CU_ASSERT_EQ (wcscmp (sample->w, L"a\u00e9\u20ac\U0001F600z"), 0);
  CU_ASSERT_EQ (wcscmp (sample->b, L"\u00e9\U0001F600"), 0);
  CU_ASSERT_EQ (sample->c, (wchar_t) 0x20ac);

  /* Printing gives the same UTF-8 back */
  const struct dtl_sample_print_options opts = { .format = DTL_SAMPLE_FORMAT_XML };
  char *str;
  size_t len;
  CU_ASSERT_EQ_FATAL (dtl_print_sample_to_string (dtl, true, sample, type, &opts, &str, &len, &err), DDS_RETCODE_OK);
  char expected[128];
  (void) snprintf (expected, sizeof (expected), "<w>%s</w><b>%s</b><c>\xe2\x82\xac</c>", w_utf8, b_utf8);
  CU_ASSERT_NEQ (strstr (str, expected), NULL);
  ddsrt_free (str);
  dds_sample_free (sample, desc, DDS_FREE_ALL);

  /* Invalid UTF-8: an overlong form, an encoded surrogate, a code point
     beyond 0x10ffff, a lone continuation byte, a truncated sequence and a
     five-byte form, in an unbounded and a bounded string; and a char16
     beyond 0xffff */
  static const char *invalid[] = { "\xc0\xaf", "\xed\xa0\x80", "\xf4\x90\x80\x80", "\x80", "a\xe2\x82", "\xf8\x88\x80\x80\x80" };
  for (size_t i = 0; i < sizeof (invalid) / sizeof (invalid[0]); i++)
  {
    CU_ASSERT_EQ (scan (dtl, type, desc, invalid[i], "", "a", &err), NULL);
    CU_ASSERT_NEQ (strstr (err.errmsg, "invalid UTF-8 string"), NULL);
    CU_ASSERT_EQ (scan (dtl, type, desc, "", invalid[i], "a", &err), NULL);
    CU_ASSERT_NEQ (strstr (err.errmsg, "invalid UTF-8 string"), NULL);
  }
  CU_ASSERT_EQ (scan (dtl, type, desc, "", "", "\xf0\x9f\x98\x80", &err), NULL);
  /* Too long for the bound */
  CU_ASSERT_EQ (scan (dtl, type, desc, "", "abcde", "a", &err), NULL);
  CU_ASSERT_NEQ (strstr (err.errmsg, "oversize bounded string"), NULL);

  dds_delete_topic_descriptor (desc);
  dtl_free (dtl);
  CU_ASSERT_EQ (dds_delete (participant), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsrt_unsetenv ("LC_ALL"), DDS_RETCODE_OK);
}
