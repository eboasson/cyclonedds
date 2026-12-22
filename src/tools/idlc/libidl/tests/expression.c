// Copyright(c) 2020 to 2021 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <stdint.h>
#include <inttypes.h>

#include "idl/processor.h"
#include "idl/retcode.h"
#include "idl/tree.h"
#include "expression.h"
#include "tree.h"

#include "CUnit/Test.h"

#define SYMBOL { \
    .location = { { NULL, NULL, 0, 0 }, { NULL, NULL, 0, 0 } } \
  }

#define NODE(type) { \
    .symbol = SYMBOL, \
    .mask = (IDL_LITERAL|type), \
    .destructor = 0, \
    .iterate = 0, \
    .describe = 0, \
    .references = 0, \
    .annotations = NULL, \
    .declaration = NULL, \
    .parent = NULL, \
    .previous = NULL, \
    .next = NULL \
  }

#define LITERAL(type, assignment) \
  (idl_literal_t){ .node = NODE(type), .value = { assignment } }

#define CHAR(value) LITERAL(IDL_CHAR, .chr = (value))
#define WCHAR(value) LITERAL(IDL_WCHAR, .uint16 = (value))
#define BOOL(value) LITERAL(IDL_BOOL, .bln = (value))
#define OCTET(value) LITERAL(IDL_OCTET, .uint8 = (value))
#define SHORT(value) LITERAL(IDL_SHORT, .int16 = (value))
#define USHORT(value) LITERAL(IDL_USHORT, .uint16 = (value))
#define LONG(value) LITERAL(IDL_LONG, .int32 = (value))
#define ULONG(value) LITERAL(IDL_ULONG, .uint32 = (value))
#define LLONG(value) LITERAL(IDL_LLONG, .int64 = (value))
#define ULLONG(value) LITERAL(IDL_ULLONG, .uint64 = (value))
#define INT8(value) LITERAL(IDL_INT8, .int8 = (value))
#define UINT8(value) LITERAL(IDL_UINT8, .uint8 = (value))
#define INT16(value) LITERAL(IDL_INT16, .int16 = (value))
#define UINT16(value) LITERAL(IDL_UINT16, .uint16 = (value))
#define INT32(value) LITERAL(IDL_INT32, .int32 = (value))
#define UINT32(value) LITERAL(IDL_UINT32, .uint32 = (value))
#define INT64(value) LITERAL(IDL_INT64, .int64 = (value))
#define UINT64(value) LITERAL(IDL_UINT64, .uint64 = (value))
#define STRING(value) LITERAL(IDL_STRING, .str = (char *) (value))
#define WSTRING(value) LITERAL(IDL_WSTRING, .str = (char *) (value))
#define DOUBLE(value) LITERAL(IDL_DOUBLE, .dbl = (value))

static void
test_expr(
  const char *str,
  const idl_retcode_t ret,
  const idl_literal_t *exp)
{
  idl_retcode_t r;
  idl_pstate_t *pstate = NULL;
  idl_const_t *c;
  idl_literal_t *cv;

  r = idl_create_pstate(0u, NULL, &pstate);
  CU_ASSERT_EQ_FATAL (r, IDL_RETCODE_OK);
  r = idl_parse_string(pstate, str);
  CU_ASSERT_EQ (r, ret);
  if (r != IDL_RETCODE_OK) {
    idl_delete_pstate(pstate);
    return;
  }
  CU_ASSERT_NEQ_FATAL (pstate, NULL);
  c = (void *)pstate->root;
  do {
    if (idl_is_const(c) && strcmp(idl_identifier(c), "x") == 0)
      break;
    c = idl_next(c);
  } while (c);
  CU_ASSERT_FATAL (idl_is_const(c));
  CU_ASSERT_NEQ_FATAL (c, NULL);
  cv = c->const_expr;
  CU_ASSERT_FATAL (idl_is_literal(cv));
  CU_ASSERT_EQ (idl_compare(cv, exp), IDL_EQUAL);
  idl_delete_pstate(pstate);
}

#define ok                 (IDL_RETCODE_OK)
#define semantic_error     (IDL_RETCODE_SEMANTIC_ERROR)
#define illegal_expression (IDL_RETCODE_ILLEGAL_EXPRESSION)
#define out_of_range       (IDL_RETCODE_OUT_OF_RANGE)
#define syntax_error       (IDL_RETCODE_SYNTAX_ERROR)

struct expr {
  const char *str;
  const idl_retcode_t ret;
  const idl_literal_t *val;
};

#define x "const char x"
static struct expr chr_exprs[] = {
  {  x " = 'c';",    ok,                  &CHAR('c')  },
  {  x " = '\\n';",  ok,                  &CHAR('\n') },
  /* hexadecimal digits a-f are 10-15, in either case */
  {  x " = '\\xa';",   ok,                &CHAR('\n') },
  {  x " = '\\x4A';",  ok,                &CHAR('J')  },
  {  x " = '\\xe9';",  ok,                &CHAR('\xe9') },
  {  x " = '\\xFF';",  ok,                &CHAR('\xff') },
  {  x " = '\\351';",  ok,                &CHAR('\xe9') },
  {  x " = '\\xg';",   syntax_error,      NULL       },
  {  x " = \"c\";",  illegal_expression,   NULL       },
  /* \u is for wide characters, and too long for a character literal */
  {  x " = '\\u20ac';", syntax_error,     NULL       },
  {  x " = 'abcde';",  syntax_error,       NULL       },
  {  x " = L'c';",     illegal_expression, NULL       }
};
#undef x

CU_Test(idl_expression, character)
{
  const size_t n = (sizeof(chr_exprs)/sizeof(chr_exprs[0]));
  for (size_t i=0; i < n; i++)
    test_expr(chr_exprs[i].str, chr_exprs[i].ret, chr_exprs[i].val);
}

/* A wide character is a wide character literal or a character literal,
   which is ISO 8859-1 and so the same code point, and not an integer */
#define x "const wchar x"
static struct expr wchr_exprs[] = {
  {  x " = L'c';",        ok,                 &WCHAR('c')    },
  {  x " = L'\\u20ac';",  ok,                 &WCHAR(0x20ac) },
  {  x " = 'c';",         ok,                 &WCHAR('c')    },
  {  x " = '\\xe9';",     ok,                 &WCHAR(0xe9)   },
  {  "const wchar y = L'\\uffff'; " x " = y;", ok, &WCHAR(0xffff) },
  {  "typedef wchar w; const w x = L'\\0';", ok, &WCHAR(0)    },
  {  x " = 99;",          illegal_expression, NULL           },
  {  x " = L'c' + 1;",    illegal_expression, NULL           },
  {  x " = \"c\";",       illegal_expression, NULL           },
  {  x " = L'\\ud800';",  syntax_error,       NULL           },
  {  x " = L'\\U20ac';",   ok,                 &WCHAR(0x20ac) },
  /* a wide character is in the Basic Multilingual Plane */
  {  x " = L'\\U1F600';",  syntax_error,       NULL           },
  {  x " = L'\xf0\x9f\x98\x80';", syntax_error, NULL         },
  {  "const long x = L'c';", illegal_expression, NULL        }
};
#undef x

CU_Test(idl_expression, wide_character)
{
  const size_t n = (sizeof(wchr_exprs)/sizeof(wchr_exprs[0]));
  for (size_t i=0; i < n; i++)
    test_expr(wchr_exprs[i].str, wchr_exprs[i].ret, wchr_exprs[i].val);
}

#define x "const string x"
static struct expr str_exprs[] = {
  {  x " = \"\\x41\\xe9\\xBc\\x7\";",  ok,  &STRING("A\xe9\xbc\x07") },
  /* the end of the input ends a string literal too early */
  {  x " = \"abc;",  syntax_error,  NULL }
};
#undef x

CU_Test(idl_expression, string_hex_escapes)
{
  const size_t n = (sizeof(str_exprs)/sizeof(str_exprs[0]));
  for (size_t i=0; i < n; i++)
    test_expr(str_exprs[i].str, str_exprs[i].ret, str_exprs[i].val);
}

/* A string literal cannot contain a null character, whichever escape
   sequence gives it and whatever the type of the constant, but a character
   literal can be one */
static struct expr str_nul_exprs[] = {
  {  "const string x = \"a\\0b\";",        syntax_error,  NULL },
  {  "const string x = \"\\0\";",          syntax_error,  NULL },
  {  "const string x = \"a\\000\";",       syntax_error,  NULL },
  {  "const string x = \"a\\x00\";",       syntax_error,  NULL },
  {  "const string x = \"a\\x0b\";",       ok,            &STRING("a\x0b") },
  {  "const string x = \"a\" \"\\0\";",    syntax_error,  NULL },
  {  "const string<1> x = \"a\\0b\";",     syntax_error,  NULL },
  {  "const wstring x = \"a\\0b\";",       syntax_error,  NULL },
  {  "const char x = '\\0';",              ok,            &CHAR('\0') },
  {  "const char x = '\\x00';",            ok,            &CHAR('\0') }
};

CU_Test(idl_expression, string_null_character)
{
  const size_t n = (sizeof(str_nul_exprs)/sizeof(str_nul_exprs[0]));
  for (size_t i=0; i < n; i++) {
    printf("%s\n", str_nul_exprs[i].str);
    test_expr(str_nul_exprs[i].str, str_nul_exprs[i].ret, str_nul_exprs[i].val);
  }
}

/* A wide string is a wide string literal, with adjacent ones joined, or a
   string literal of ASCII characters only. The value is kept in UTF-8. */
#define x "const wstring x"
static struct expr wstr_exprs[] = {
  {  x " = L\"abc\";",                   ok,                 &WSTRING("abc") },
  {  x " = L\"\";",                      ok,                 &WSTRING("") },
  {  x " = L\"ab\" L\"c\" L\"d\";",      ok,                 &WSTRING("abcd") },
  {  x " = L\"\\\"\\\\\\n\\x41\\101\";", ok,                 &WSTRING("\"\\\nAA") },
  {  x " = L\"\\xe9\\u20ac\";",          ok,                 &WSTRING("\xc3\xa9\xe2\x82\xac") },
  {  x " = L\"\\U0001F600\\U10ffff\";",  ok,                 &WSTRING("\xf0\x9f\x98\x80\xf4\x8f\xbf\xbf") },
  {  x " = L\"\xc3\xa9\xf0\x9f\x98\x80\";", ok,              &WSTRING("\xc3\xa9\xf0\x9f\x98\x80") },
  /* escape sequences for a surrogate pair give the character they encode */
  {  x " = L\"\\ud83d\\ude00\\uD83D\\uDE00\";", ok,       &WSTRING("\xf0\x9f\x98\x80\xf0\x9f\x98\x80") },
  {  x " = L\"\\udbff\\udfffa\";",    ok,                 &WSTRING("\xf4\x8f\xbf\xbf" "a") },
  {  x " = \"abc\";",                    ok,                 &WSTRING("abc") },
  {  "const wstring y = L\"\\u20ac\"; " x " = y;", ok,       &WSTRING("\xe2\x82\xac") },
  {  "typedef wstring w; const w x = L\"a\";", ok,           &WSTRING("a") },
  {  "const wstring<3> x = L\"a\";",     ok,                 &WSTRING("a") },
  /* a string literal is ISO 8859-1, but UTF-8 in most IDL files */
  {  x " = \"\xc3\xa9\";",               illegal_expression, NULL },
  {  x " = \"\\xe9\";",                  illegal_expression, NULL },
  {  x " = L'a';",                       illegal_expression, NULL },
  {  x " = 1;",                          illegal_expression, NULL },
  {  "const string y = \"a\"; " x " = y;", ok,              &WSTRING("a") },
  {  "const string y = \"\\xe9\"; " x " = y;", illegal_expression, NULL },
  /* a wide string cannot contain a null character, a surrogate or a
     character beyond Unicode, and must be valid UTF-8 */
  {  x " = L\"a\\0b\";",                 syntax_error,       NULL },
  {  x " = L\"a\\x00\";",                syntax_error,       NULL },
  {  x " = L\"\\ud800\";",               syntax_error,       NULL },
  {  x " = L\"\\udfff\";",               syntax_error,       NULL },
  {  x " = L\"\\ud83da\";",              syntax_error,       NULL },
  {  x " = L\"\\ude00\\ud83d\";",         syntax_error,       NULL },
  {  x " = L\"\\ud83d\\ud83d\\ude00\";",   syntax_error,       NULL },
  {  x " = L\"\\ud83d\" L\"\\ude00\";",    syntax_error,       NULL },
  {  x " = L\"\\U00110000\";",           syntax_error,       NULL },
  {  x " = L\"\xed\xa0\x80\";",          syntax_error,       NULL },
  {  x " = L\"\xc3\";",                  syntax_error,       NULL },
  {  x " = L\"\xc0\xaf\";",              syntax_error,       NULL },
  {  x " = L\"\xf4\x90\x80\x80\";",      syntax_error,       NULL },
  {  x " = L\"\\q\";",                   syntax_error,       NULL },
  {  x " = L\"\\x\";",                   syntax_error,       NULL },
  {  x " = L\"abc;",                     syntax_error,       NULL },
  /* adjacent wide and narrow string literals are not joined */
  {  x " = L\"a\" \"b\";",               syntax_error,       NULL },
  {  x " = \"a\" L\"b\";",               syntax_error,       NULL },
  {  "const string x = \"a\" L\"b\";",   syntax_error,       NULL },
  /* a wide string literal is not a string */
  {  "const string x = L\"a\";",         illegal_expression, NULL },
  {  "const char x = L\"a\";",           illegal_expression, NULL },
  {  "const long x = L\"a\";",           illegal_expression, NULL }
};
#undef x

/* A string or wide string constant must fit in a bounded type, of which
   the bound counts UTF-16 code units for a wide string */
static struct expr bounded_str_exprs[] = {
  {  "const string<2> x = \"ab\";",                       ok,           &STRING("ab") },
  {  "const string<2> x = \"abc\";",                      out_of_range, NULL },
  {  "const string<2> x = \"\xc3\xa9\xc3\xa9\";",         out_of_range, NULL },
  {  "typedef string<2> s2; const s2 x = \"abc\";",       out_of_range, NULL },
  {  "const string<3> y = \"abc\"; const string<2> x = y;", out_of_range, NULL },
  {  "const wstring<2> x = L\"\xc3\xa9\xe2\x82\xac\";",   ok,           &WSTRING("\xc3\xa9\xe2\x82\xac") },
  {  "const wstring<2> x = L\"\\U0001F600\";",            ok,           &WSTRING("\xf0\x9f\x98\x80") },
  {  "const wstring<1> x = L\"\\U0001F600\";",            out_of_range, NULL },
  {  "const wstring<2> x = L\"abc\";",                    out_of_range, NULL },
  {  "const wstring<2> x = \"abc\";",                     out_of_range, NULL },
  {  "typedef wstring<1> w1; const w1 x = L\"ab\";",      out_of_range, NULL }
};

CU_Test(idl_expression, bounded_string)
{
  const size_t n = (sizeof(bounded_str_exprs)/sizeof(bounded_str_exprs[0]));
  for (size_t i=0; i < n; i++) {
    printf("%s\n", bounded_str_exprs[i].str);
    test_expr(bounded_str_exprs[i].str, bounded_str_exprs[i].ret, bounded_str_exprs[i].val);
  }
}

CU_Test(idl_expression, wide_string)
{
  const size_t n = (sizeof(wstr_exprs)/sizeof(wstr_exprs[0]));
  for (size_t i=0; i < n; i++) {
    printf("%s\n", wstr_exprs[i].str);
    test_expr(wstr_exprs[i].str, wstr_exprs[i].ret, wstr_exprs[i].val);
  }
}

#define x "const octet x"
#define y "const octet y"
static struct expr oct_exprs[] = {
  {  x " = +1;",                   ok,            &OCTET(1)    },
  {  x " = -1;",                   out_of_range,   NULL        },
  {  x " = -1 - -1;",              ok,            &OCTET(0)    },
  {  x " = -1 * -1;",              ok,            &OCTET(1)    },
  {  x " = (65535 * 0) / 1;",      ok,            &OCTET(0)    },
  {  x " = (65535 * 1) / 65535;",  ok,            &OCTET(1)    },
  {  y " = 1; " x " = y;",         ok,            &OCTET(1)    },
  {  x " = 1 - 2;",                out_of_range,   NULL        },
  {  x " = 255;",                  ok,            &OCTET(255)  },
  {  x " = 256;",                  out_of_range,   NULL        },
  {  x " = 256 - 1;",              ok,            &OCTET(255)  },
  {  x " = 1 << 1;",               ok,            &OCTET(2)    },
  {  x " = 1 >> 1;",               ok,            &OCTET(0)    }
};
#undef x
#undef y

CU_Test(idl_expression, octet)
{
  const size_t n = (sizeof(oct_exprs)/sizeof(oct_exprs[0]));
  for (size_t i=0; i < n; i++)
    test_expr(oct_exprs[i].str, oct_exprs[i].ret, oct_exprs[i].val);
}

#define x "const double x"
#define y "const octet y"
static struct expr flt_exprs[] = {
  {  x " = 1.5;",                  ok,                 &DOUBLE(1.5) },
  {  x " = 1 + 2.5;",              ok,                 &DOUBLE(3.5) },
  {  y " = 3; " x " = y;",         ok,                 &DOUBLE(3.0) },
  /* characters, booleans and strings are not numbers */
  {  x " = 'a';",                  illegal_expression, NULL         },
  {  x " = L'a';",                 illegal_expression, NULL         },
  {  x " = TRUE;",                 illegal_expression, NULL         },
  {  x " = \"a\";",                illegal_expression, NULL         },
  {  x " = 1.0 + 'a';",            illegal_expression, NULL         },
  {  x " = -L'a';",                illegal_expression, NULL         },
  {  "const char c = 'a'; " x " = c;", illegal_expression, NULL    },
  {  "const wchar c = L'a'; " x " = c;", illegal_expression, NULL  },
  {  "const float x = 'a';",       illegal_expression, NULL         },
  {  "const float x = L'a';",      illegal_expression, NULL         },
  {  "const long double x = 'a';", illegal_expression, NULL         },
  /* C has no literal for an infinity or a NaN */
  {  "const long double x = 1e5000;",    out_of_range,       NULL    },
  {  "const long double x = -1e5000;",   out_of_range,       NULL    },
  {  "const long double x = 1.0 / 0.0;", illegal_expression, NULL    },
  {  "const long double x = 0.0 / 0.0;", illegal_expression, NULL    }
};
#undef x
#undef y

CU_Test(idl_expression, floating_point)
{
  const size_t n = (sizeof(flt_exprs)/sizeof(flt_exprs[0]));
  for (size_t i=0; i < n; i++)
    test_expr(flt_exprs[i].str, flt_exprs[i].ret, flt_exprs[i].val);
}
