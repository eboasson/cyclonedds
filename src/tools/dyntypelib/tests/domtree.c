/*
 * Copyright(c) 2026 ZettaScale Technology and others
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License v. 2.0 which is available at
 * http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
 * v. 1.0 which is available at http://www.eclipse.org/org/documents/edl-v10.php.
 *
 * SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause
 */

#include "CUnit/Test.h"
#include "dds/ddsrt/environ.h"
#include "domtree.h"

CU_Test (dyntypelib, xml_env)
{
  const char *path = DYNTYPELIB_TEST_DATA_DIR "/env.xml";
  CU_ASSERT_EQ_FATAL (ddsrt_setenv ("DYNTYPELIB_TEST_ATTR", "<a>&\""), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsrt_setenv ("DYNTYPELIB_TEST_TEXT", "<b/>&"), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsrt_unsetenv ("DYNTYPELIB_TEST_UNSET"), DDS_RETCODE_OK);

  struct elem *root = domtree_from_file (path);
  CU_ASSERT_NEQ_FATAL (root, NULL);
  CU_ASSERT_NEQ_FATAL (root->children, NULL);
  CU_ASSERT_STREQ (getattr (root, "label"), "$DYNTYPELIB_TEST_ATTR");
  CU_ASSERT_STREQ (root->children->data, "${DYNTYPELIB_TEST_TEXT:?missing text}|\\$literal");
  domtree_free (root);

  root = domtree_from_file_with_options (path, true);
  CU_ASSERT_NEQ_FATAL (root, NULL);
  const struct elem *item = root->children;
  CU_ASSERT_NEQ_FATAL (item, NULL);
  CU_ASSERT_NEQ_FATAL (item->next, NULL);
  CU_ASSERT_STREQ (getattr (root, "label"), "<a>&\"");
  CU_ASSERT_STREQ (getattr (item, "label"), "<a>&\"");
  CU_ASSERT_STREQ (item->data, "<b/>&|$literal");
  CU_ASSERT_EQ (item->children, NULL);
  CU_ASSERT_STREQ (getattr (item->next, "label"), "fallback");
  CU_ASSERT_STREQ (item->next->data, "");
  domtree_free (root);

  /* Both callback failures must release the partially constructed tree. */
  CU_ASSERT_EQ_FATAL (ddsrt_unsetenv ("DYNTYPELIB_TEST_TEXT"), DDS_RETCODE_OK);
  CU_ASSERT_EQ (domtree_from_file_with_options (path, true), NULL);
  CU_ASSERT_EQ_FATAL (ddsrt_unsetenv ("DYNTYPELIB_TEST_ATTR"), DDS_RETCODE_OK);
  CU_ASSERT_EQ (domtree_from_file_with_options (path, true), NULL);
}
