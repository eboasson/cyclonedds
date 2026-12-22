// Copyright(c) 2026 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#include <stdio.h>
#include <string.h>
#include <wchar.h>

#include "constants.h"

#include "CUnit/Test.h"

/* The constants of constants.idl as idlc generates them must compile and
   have the values of the IDL literals */
CU_Test(idlc_constants, escaped_characters)
{
  CU_ASSERT_EQ (Consts_C_QUOTE, '\'');
  CU_ASSERT_EQ (Consts_C_DQUOTE, '"');
  CU_ASSERT_EQ (Consts_C_BACKSLASH, '\\');
  CU_ASSERT_EQ (Consts_C_NEWLINE, '\n');
  CU_ASSERT_EQ (Consts_C_DEL, '\x7f');
  CU_ASSERT_EQ (Consts_C_HIGH, '\xe9');
  CU_ASSERT_EQ (Consts_C_QUESTION, '?');
}

CU_Test(idlc_constants, escaped_strings)
{
  static const struct { const char *name; const char *value; size_t size; const char *expected; size_t expected_size; } tests[] = {
#define T(name, expected) { #name, Consts_##name, sizeof (Consts_##name), expected, sizeof (expected) }
    T(S_QUOTES, "a\"b'c"),
    T(S_BACKSLASH, "a\\b\\"),
    T(S_CONTROL, "\t\n\r\001" "1"),
    T(S_TRIGRAPH, "?\?=?\?/?\?'"),
    T(S_UTF8, "\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80" "7"),
    T(S_EMPTY, "")
#undef T
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    printf ("%s\n", tests[i].name);
    CU_ASSERT_MEMEQ (tests[i].value, tests[i].size, tests[i].expected, tests[i].expected_size);
  }
}

/* A wide string constant is a wchar_t array, as a wstring member is a
   wchar_t pointer */
CU_Test(idlc_constants, wide_strings)
{
  static const struct { const char *name; const wchar_t *value; size_t size; const wchar_t *expected; size_t expected_size; } tests[] = {
#define T(name, expected) { #name, Consts_##name, sizeof (Consts_##name), expected, sizeof (expected) }
    T(W_ASCII, L"a\"b'c\\d?\?="),
    T(W_CONCAT, L"abcd"),
    T(W_NARROW, L"ascii"),
    T(W_CONTROL, L"\t\001" L"1\177\200\237"),
    T(W_UNICODE, L"\u00a0\u00e9\u20ac\uffff\U0001F600\U0010FFFF"),
    T(W_UTF8, L"\u00c3\u00a9\u00e9\u20ac\U0001F600"),
    T(W_PAIR, L"\U0001F600"),
    T(W_EMPTY, L""),
    T(W_BOUNDED, L"\U0001F600\U0001F600\U0001F600\U0001F600")
#undef T
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    printf ("%s\n", tests[i].name);
    CU_ASSERT_MEMEQ (tests[i].value, tests[i].size, tests[i].expected, tests[i].expected_size);
  }
}
