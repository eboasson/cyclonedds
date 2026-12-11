// Copyright(c) 2026 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#include <string.h>

#include "CUnit/Theory.h"
#include "dds/ddsrt/cdtors.h"
#include "dds/ddsrt/environ.h"
#include "dds/ddsi/ddsi_iid.h"
#include "dds/ddsi/ddsi_domaingv.h"
#include "dds/ddsi/ddsi_thread.h"
#include "dds/ddsi/ddsi_init.h"
#include "ddsi__plist.h"
#include "ddsi__protocol.h"
#include "ddsi__radmin.h"
#include "ddsi__vendor.h"
#include "ddsi__xmsg.h"
#include "mem_ser.h"

/* Vendor-specific parameters and vendor-specific treatment of parameters, for
   what needs an initialized domain */

#define HDR(id, len) SER32BE(((uint32_t)(id) << 16) | (uint32_t)(len))
#define SENTINEL     HDR(DDSI_PID_SENTINEL, 0)

static struct ddsi_cfgst *cfgst;
static struct ddsi_domaingv gv;
static struct ddsi_rbufpool *rbufpool;

static void setup (void)
{
  ddsrt_init ();
  ddsi_iid_init ();
  ddsi_thread_states_init ();
  const char *config = "";
  (void) ddsrt_getenv ("CYCLONEDDS_URI", &config);
  cfgst = ddsi_config_init (config, &gv.config, 0);
  CU_ASSERT_NEQ_FATAL (cfgst, NULL);
  ddsi_config_domain_init (&gv, cfgst);
  rbufpool = ddsi_rbufpool_new (&gv.logconfig, 131072, 65536);
  ddsi_init (&gv, NULL);
}

static void teardown (void)
{
  ddsi_fini (&gv);
  ddsi_rbufpool_free (rbufpool);
  ddsi_config_domain_fini (&gv, cfgst);
  ddsi_iid_fini ();
  ddsi_thread_states_fini ();
  ddsrt_fini ();
}

CU_Test (ddsi_plist_vendor, reader_favours_ssm_ser, .init = setup, .fini = teardown)
{
#ifdef DDSRT_HAVE_SSM
  ddsi_guid_t guid;
  memset (&guid, 0, sizeof (guid));
  struct ddsi_xmsg *m = ddsi_xmsg_new (gv.xmsgpool, &guid, NULL, 64, DDSI_XMSG_KIND_DATA);
  CU_ASSERT_NEQ_FATAL (m, NULL);
  struct ddsi_xmsg_marker marker;
  (void) ddsi_xmsg_append (m, &marker, 0);

  ddsi_plist_t plist;
  ddsi_plist_init_empty (&plist);
  plist.present |= PP_CYCLONE_READER_FAVOURS_SSM;
  plist.reader_favours_ssm.state = 1;
  ddsi_plist_addtomsg_bo (m, &plist, PP_CYCLONE_READER_FAVOURS_SSM, 0, DDSRT_BOSEL_BE, DDSI_PLIST_CONTEXT_ENDPOINT);
  ddsi_xmsg_addpar_sentinel_bo (m, DDSRT_BOSEL_BE);
  ddsi_plist_fini (&plist);

  // PID 0x72, used for this in the past, must never be sent
  const uint8_t expected[] = { HDR (0x801e, 4), SER32BE (1), SENTINEL };
  const unsigned char *cdr = ddsi_xmsg_submsg_from_marker (m, marker);
  CU_ASSERT_MEMEQ (expected, sizeof (expected), cdr, sizeof (expected));

  const ddsi_plist_src_t src = {
    .protocol_version = { 2, 5 },
    .vendorid = DDSI_VENDORID_ECLIPSE,
    .encoding = DDSI_RTPS_PL_CDR_BE,
    .buf = cdr,
    .bufsz = sizeof (expected),
    .strict = true
  };
  const dds_return_t ret = ddsi_plist_init_frommsg (&plist, NULL, ~(uint64_t)0, ~(uint64_t)0, &src, &gv, DDSI_PLIST_CONTEXT_ENDPOINT);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ (plist.present, PP_CYCLONE_READER_FAVOURS_SSM);
  CU_ASSERT_EQ (plist.reader_favours_ssm.state, 1);
  ddsi_plist_fini (&plist);
  ddsi_xmsg_free (m);
#else
  CU_PASS ("SSM not included in build");
#endif
}
