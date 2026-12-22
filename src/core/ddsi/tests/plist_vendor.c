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
#include "dds/ddsrt/heap.h"
#include "dds/ddsi/ddsi_iid.h"
#include "dds/ddsi/ddsi_domaingv.h"
#include "dds/ddsi/ddsi_thread.h"
#include "dds/ddsi/ddsi_init.h"
#include "dds/ddsi/ddsi_serdata.h"
#include "dds/features.h"
#include "ddsi__plist.h"
#include "ddsi__protocol.h"
#include "ddsi__radmin.h"
#include "ddsi__serdata_plist.h"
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

CU_Test (ddsi_plist_vendor, mask_bit)
{
  static const struct {
    ddsi_vendorid_t vendor;
    uint32_t bit;
  } cases[] = {
    { { { 0, 0 } }, 0 },
    { { { 1, 0 } }, 0 },
    { { { 1, 1 } }, 0x1 },
    { { { 1, 16 } }, 0x8000 },
    { { { 1, 32 } }, 0x80000000 },
    { { { 1, 33 } }, 0 },
    { { { 2, 1 } }, 0 }
  };
  for (size_t i = 0; i < sizeof (cases) / sizeof (cases[0]); i++)
  {
    CU_ASSERT_EQ (ddsi_vendor_mask_bit (cases[i].vendor), cases[i].bit);
    CU_ASSERT (!ddsi_vendor_in_mask (cases[i].vendor, 0));
    CU_ASSERT (!ddsi_vendor_in_mask (cases[i].vendor, ~cases[i].bit));
    CU_ASSERT_EQ (ddsi_vendor_in_mask (cases[i].vendor, ~(uint32_t)0), cases[i].bit != 0);
  }
}

static dds_return_t plist_from_be (ddsi_plist_t *plist, ddsi_vendorid_t vendor, const unsigned char *data, size_t size, uint64_t pwanted)
{
  const ddsi_plist_src_t src = {
    .protocol_version = { 2, 5 }, .vendorid = vendor, .encoding = DDSI_RTPS_PL_CDR_BE,
    .buf = data, .bufsz = size, .strict = true
  };
  return ddsi_plist_init_frommsg (plist, NULL, pwanted, ~(uint64_t)0, &src, &gv, DDSI_PLIST_CONTEXT_PARTICIPANT);
}

/* The product versions of RTI Connext and eProsima Fast DDS, vendor-specific
   parameter 0x8000 with the major, minor and patch numbers and one more as
   octets, are understood from those vendors only: other vendors use the same
   id for other things */
CU_Test (ddsi_plist_vendor, product_version, .init = setup, .fini = teardown)
{
  static const struct {
    ddsi_vendorid_t vendor;
    bool understood;
  } cases[] = {
    { DDSI_VENDORID_INIT (RTI), true },
    { DDSI_VENDORID_INIT (EPROSIMA), true },
    { DDSI_VENDORID_INIT (RTI_MICRO), false },
    { DDSI_VENDORID_INIT (TWINOAKS), false },
    { DDSI_VENDORID_INIT (ECLIPSE), false },
    { DDSI_VENDORID_INIT (ADLINK_OSPL), false }
  };
  /* Padding to a multiple of 4 that a longer parameter may have is ignored */
  const unsigned char data4[] = { HDR (DDSI_PID_RTI_PRODUCT_VERSION, 4), 7, 7, 1, 2, SENTINEL };
  const unsigned char data8[] = { HDR (DDSI_PID_RTI_PRODUCT_VERSION, 8), 7, 7, 1, 2, 9, 9, 9, 9, SENTINEL };
  const unsigned char *datas[] = { data4, data8 };
  const size_t sizes[] = { sizeof (data4), sizeof (data8) };
  for (size_t i = 0; i < sizeof (cases) / sizeof (cases[0]); i++)
  {
    for (size_t j = 0; j < sizeof (datas) / sizeof (datas[0]); j++)
    {
      ddsi_plist_t plist;
      CU_ASSERT_EQ_FATAL (plist_from_be (&plist, cases[i].vendor, datas[j], sizes[j], ~(uint64_t)0), DDS_RETCODE_OK);
      CU_ASSERT_EQ (plist.present, cases[i].understood ? PP_PRODUCT_VERSION : 0);
      if (cases[i].understood)
      {
        CU_ASSERT_EQ (plist.product_version.major, 7);
        CU_ASSERT_EQ (plist.product_version.minor, 7);
        CU_ASSERT_EQ (plist.product_version.patch, 1);
        /* A copy has it too */
        ddsi_plist_t *dup = ddsi_plist_dup (&plist);
        CU_ASSERT_EQ (dup->present, PP_PRODUCT_VERSION);
        CU_ASSERT_EQ (dup->product_version.major, 7);
        CU_ASSERT_EQ (dup->product_version.minor, 7);
        CU_ASSERT_EQ (dup->product_version.patch, 1);
        uint64_t pdelta, qdelta;
        ddsi_plist_delta (&pdelta, &qdelta, &plist, dup, ~(uint64_t)0, ~(uint64_t)0);
        CU_ASSERT_EQ (pdelta, 0);
        dup->product_version.patch = 0;
        ddsi_plist_delta (&pdelta, &qdelta, &plist, dup, ~(uint64_t)0, ~(uint64_t)0);
        CU_ASSERT_EQ (pdelta, PP_PRODUCT_VERSION);
        ddsi_plist_fini (dup);
        ddsrt_free (dup);
      }
      ddsi_plist_fini (&plist);
    }
    /* Not interpreted if not wanted */
    ddsi_plist_t plist;
    CU_ASSERT_EQ_FATAL (plist_from_be (&plist, cases[i].vendor, data4, sizeof (data4), ~PP_PRODUCT_VERSION), DDS_RETCODE_OK);
    CU_ASSERT_EQ (plist.present, 0);
    ddsi_plist_fini (&plist);
  }
}

/* A malformed or repeated product version is ignored, leaving the version
   unknown or as the first copy has it, rather than making the message
   invalid: the rest of the message is still interpreted */
CU_Test (ddsi_plist_vendor, product_version_lenient, .init = setup, .fini = teardown)
{
  static const ddsi_version_t v7_7_1 = { 7, 7, 1 }, v6_1_2 = { 6, 1, 2 };
  /* Domain id 3 follows the product version in each case */
#define DOMAIN3 HDR (DDSI_PID_DOMAIN_ID, 4), SER32BE (3)
  /* Parameter lengths are multiples of 4, so the only short one is empty */
  const unsigned char data_short[] = { HDR (DDSI_PID_RTI_PRODUCT_VERSION, 0), DOMAIN3, SENTINEL };
  const unsigned char data_twice[] = {
    HDR (DDSI_PID_RTI_PRODUCT_VERSION, 4), 7, 7, 1, 2,
    HDR (DDSI_PID_RTI_PRODUCT_VERSION, 4), 6, 1, 2, 0, DOMAIN3, SENTINEL
  };
  const unsigned char data_short_first[] = {
    HDR (DDSI_PID_RTI_PRODUCT_VERSION, 0),
    HDR (DDSI_PID_RTI_PRODUCT_VERSION, 4), 6, 1, 2, 0, DOMAIN3, SENTINEL
  };
  const unsigned char data_short_second[] = {
    HDR (DDSI_PID_RTI_PRODUCT_VERSION, 4), 7, 7, 1, 2,
    HDR (DDSI_PID_RTI_PRODUCT_VERSION, 0), DOMAIN3, SENTINEL
  };
#undef DOMAIN3
  const struct {
    const unsigned char *data;
    size_t size;
    const ddsi_version_t *expect; /* NULL: unknown */
  } cases[] = {
    { data_short, sizeof (data_short), NULL },
    { data_twice, sizeof (data_twice), &v7_7_1 },
    { data_short_first, sizeof (data_short_first), &v6_1_2 },
    { data_short_second, sizeof (data_short_second), &v7_7_1 }
  };
  const ddsi_vendorid_t vendors[] = { DDSI_VENDORID (RTI), DDSI_VENDORID (EPROSIMA) };
  for (size_t k = 0; k < sizeof (vendors) / sizeof (vendors[0]); k++)
  {
    for (size_t i = 0; i < sizeof (cases) / sizeof (cases[0]); i++)
    {
      ddsi_plist_t plist;
      CU_ASSERT_EQ_FATAL (plist_from_be (&plist, vendors[k], cases[i].data, cases[i].size, ~(uint64_t)0), DDS_RETCODE_OK);
      CU_ASSERT_EQ (plist.present, PP_DOMAIN_ID | (cases[i].expect ? PP_PRODUCT_VERSION : 0));
      CU_ASSERT_EQ (plist.domain_id, 3);
      if (cases[i].expect)
      {
        CU_ASSERT_EQ (plist.product_version.major, cases[i].expect->major);
        CU_ASSERT_EQ (plist.product_version.minor, cases[i].expect->minor);
        CU_ASSERT_EQ (plist.product_version.patch, cases[i].expect->patch);
      }
      ddsi_plist_fini (&plist);
    }
  }
}

static void put32be (unsigned char *p, uint32_t x)
{
  p[0] = (unsigned char) (x >> 24);
  p[1] = (unsigned char) (x >> 16);
  p[2] = (unsigned char) (x >> 8);
  p[3] = (unsigned char) x;
}

/* Parameter list with only participant version info with the given internals
   string, big-endian; returns the size */
static size_t make_version_info_plist (unsigned char *buf, size_t bufsz, const char *internals)
{
  const size_t n = strlen (internals) + 1, padded = (n + 3) & ~(size_t) 3;
  const size_t parlen = 6 * 4 + padded;
  const size_t size = 4 + parlen + 4;
  CU_ASSERT_FATAL (size <= bufsz);
  memset (buf, 0, size);
  put32be (buf, ((uint32_t) DDSI_PID_ADLINK_PARTICIPANT_VERSION_INFO << 16) | (uint32_t) parlen);
  put32be (buf + 4 + 4, DDSI_CYCLONE_FL_DISCOVERY_TCE_DISALLOW); /* flags, after version 0 */
  put32be (buf + 4 + 20, (uint32_t) n);
  memcpy (buf + 4 + 24, internals, n);
  put32be (buf + 4 + parlen, (uint32_t) DDSI_PID_SENTINEL << 16);
  return size;
}

/* Cyclone DDS and OpenSplice put the version in the internals string of the
   participant version info, as "node/version/host/target", which then gives
   the product version, if it is of the form major.minor or major.minor.patch,
   with an optional suffix; a patch number that is too large, like the date
   OpenSplice puts there, counts as 0 */
CU_Test (ddsi_plist_vendor, product_version_from_internals, .init = setup, .fini = teardown)
{
  static const ddsi_version_t v11_1_0 = { 11, 1, 0 }, v11_1_2 = { 11, 1, 2 }, v0_10_5 = { 0, 10, 5 }, v1_2_0 = { 1, 2, 0 }, v6_9_0 = { 6, 9, 0 }, vmax = { 255, 255, 255 };
  const struct {
    const char *internals;
    const ddsi_version_t *expect; /* NULL: unknown */
  } cases[] = {
    { "node/11.1.0/Darwin/Darwin", &v11_1_0 },
    { "node/11.1.2", &v11_1_2 },
    { "node/0.10.5/Linux/Linux", &v0_10_5 },
    { "node/011.001.002/Linux/Linux", &v11_1_2 },
    { "node/255.255.255/h/t", &vmax },
    /* A suffix or a missing patch number */
    { "node/11.1.2-rc1/h/t", &v11_1_2 },
    { "node/11.1.2rc1/h/t", &v11_1_2 },
    { "node/11.1/h/t", &v11_1_0 },
    { "node/11.1-dev/h/t", &v11_1_0 },
    /* A patch number that does not fit */
    { "node/6.9.190705OSS/h/t", &v6_9_0 },
    { "node/1.2.300/h/t", &v1_2_0 },
    { "node/1.2.99999999999999999999/h/t", &v1_2_0 },
    /* Garbage */
    { "", NULL },
    { "node", NULL },
    { "node/", NULL },
    { "node//11.1.0/h", NULL },
    { "node/11/h/t", NULL },
    { "node/11./h/t", NULL },
    { "node/11.1./h/t", NULL },
    { "node/11.1.2.3/h/t", NULL },
    { "node/.11.1/h/t", NULL },
    { "node/-11.1.2/h/t", NULL },
    { "node/V6.9.2/h/t", NULL },
    { "node/256.0.0/h/t", NULL },
    { "node/1.99999999999999999999/h/t", NULL },
    { "node/1.2.190705.1/h/t", NULL },
    { "node/x11.1.0/h/t", NULL }
  };
  static const struct {
    ddsi_vendorid_t vendor;
    bool understood;
  } vendors[] = {
    { DDSI_VENDORID_INIT (ECLIPSE), true },
    { DDSI_VENDORID_INIT (ADLINK_OSPL), true },
    { DDSI_VENDORID_INIT (ADLINK_LITE), false },
    { DDSI_VENDORID_INIT (RTI), false }
  };
  for (size_t k = 0; k < sizeof (vendors) / sizeof (vendors[0]); k++)
  {
    /* The other vendors listed here do not interpret the version info, or
       do not send it with a version string */
    const bool has_version_info = ddsi_vendor_is_eclipse_or_adlink (vendors[k].vendor);
    for (size_t i = 0; i < sizeof (cases) / sizeof (cases[0]); i++)
    {
      unsigned char buf[128];
      const size_t size = make_version_info_plist (buf, sizeof (buf), cases[i].internals);
      ddsi_plist_t plist;
      CU_ASSERT_EQ_FATAL (plist_from_be (&plist, vendors[k].vendor, buf, size, ~(uint64_t)0), DDS_RETCODE_OK);
      const bool expect = vendors[k].understood && cases[i].expect != NULL;
      printf ("vendor 1.%u internals \"%s\": %s\n", vendors[k].vendor.id[1], cases[i].internals, expect ? "version" : "none");
      CU_ASSERT_EQ ((plist.present & PP_ADLINK_PARTICIPANT_VERSION_INFO) != 0, has_version_info);
      CU_ASSERT_EQ ((plist.present & PP_PRODUCT_VERSION) != 0, expect);
      if (expect)
      {
        CU_ASSERT_EQ (plist.product_version.major, cases[i].expect->major);
        CU_ASSERT_EQ (plist.product_version.minor, cases[i].expect->minor);
        CU_ASSERT_EQ (plist.product_version.patch, cases[i].expect->patch);
      }
      ddsi_plist_fini (&plist);

      /* Not derived if not wanted */
      CU_ASSERT_EQ_FATAL (plist_from_be (&plist, vendors[k].vendor, buf, size, ~PP_PRODUCT_VERSION), DDS_RETCODE_OK);
      CU_ASSERT_EQ (plist.present & PP_PRODUCT_VERSION, 0);
      ddsi_plist_fini (&plist);
    }
  }
}

/* Whether the relaxed interpretation of strong assignability is used towards
   a remote participant, for each value of Compatibility/StrictAssignability */
CU_Test (ddsi_plist_vendor, strong_assignability)
{
  const bool S = false, R = true;
  static const ddsi_version_t v7_7 = { 7, 7, 0 }, v7_0 = { 7, 0, 0 }, v7_9 = { 7, 9, 9 }, v8_0 = { 8, 0, 0 }, v255 = { 255, 255, 255 };
  static const ddsi_version_t v6_1 = { 6, 1, 2 }, v6_max = { 6, 255, 255 }, v0_0 = { 0, 0, 0 }, v11_1 = { 11, 1, 0 };
  const struct {
    ddsi_vendorid_t vendor;
    bool relaxed_flag;
    const ddsi_version_t *version;
    bool expect[3]; /* relaxed with default, false, true */
  } cases[] = {
    /* Cyclone DDS: as it announces, whatever its version, unless strict */
    { DDSI_VENDORID_INIT (ECLIPSE), false, NULL, { S, S, S } },
    { DDSI_VENDORID_INIT (ECLIPSE), true, NULL, { R, R, S } },
    { DDSI_VENDORID_INIT (ECLIPSE), false, &v11_1, { S, S, S } },
    { DDSI_VENDORID_INIT (ECLIPSE), true, &v11_1, { R, R, S } },
    { DDSI_VENDORID_INIT (ECLIPSE), false, &v7_7, { S, S, S } },
    /* RTI Connext 7.0.0 and later are relaxed, earlier or unknown versions
       are strict */
    { DDSI_VENDORID_INIT (RTI), false, &v7_7, { R, R, S } },
    { DDSI_VENDORID_INIT (RTI), false, &v7_0, { R, R, S } },
    { DDSI_VENDORID_INIT (RTI), false, &v7_9, { R, R, S } },
    { DDSI_VENDORID_INIT (RTI), false, &v8_0, { R, R, S } },
    { DDSI_VENDORID_INIT (RTI), false, &v255, { R, R, S } },
    { DDSI_VENDORID_INIT (RTI), true, &v7_7, { R, R, S } },
    { DDSI_VENDORID_INIT (RTI), false, &v6_max, { S, R, S } },
    { DDSI_VENDORID_INIT (RTI), false, &v6_1, { S, R, S } },
    { DDSI_VENDORID_INIT (RTI), false, &v0_0, { S, R, S } },
    { DDSI_VENDORID_INIT (RTI), false, NULL, { S, R, S } },
    { DDSI_VENDORID_INIT (RTI), true, NULL, { S, R, S } },
    /* Everyone else is strict by default, whatever the version */
    { DDSI_VENDORID_INIT (RTI_MICRO), false, &v7_7, { S, R, S } },
    { DDSI_VENDORID_INIT (TWINOAKS), false, &v7_7, { S, R, S } },
    { DDSI_VENDORID_INIT (TWINOAKS), true, NULL, { S, R, S } },
    { DDSI_VENDORID_INIT (EPROSIMA), false, NULL, { S, R, S } },
    { DDSI_VENDORID_INIT (EPROSIMA), false, &v255, { S, R, S } },
    { DDSI_VENDORID_INIT (OCI), false, NULL, { S, R, S } },
    { DDSI_VENDORID_INIT (ADLINK_OSPL), true, NULL, { S, R, S } },
    { DDSI_VENDORID_INIT (ADLINK_OSPL), true, &v11_1, { S, R, S } },
    { DDSI_VENDORID_INIT (ADLINK_LITE), true, NULL, { S, R, S } },
    { DDSI_VENDORID_INIT_UNKNOWN, false, NULL, { S, R, S } },
    { { { 1, 0x7f } }, false, &v7_7, { S, R, S } },
    { { { 2, 1 } }, false, &v7_7, { S, R, S } }
  };
  const enum ddsi_boolean_default settings[] = { DDSI_BOOLDEF_DEFAULT, DDSI_BOOLDEF_FALSE, DDSI_BOOLDEF_TRUE };
  for (size_t i = 0; i < sizeof (cases) / sizeof (cases[0]); i++)
    for (size_t k = 0; k < sizeof (settings) / sizeof (settings[0]); k++)
      CU_ASSERT_EQ (ddsi_vendor_relaxed_assignability (settings[k], cases[i].vendor, cases[i].relaxed_flag, cases[i].version), cases[i].expect[k]);
}

#ifdef DDS_HAS_TYPELIB
CU_TheoryDataPoints (ddsi_plist_vendor, ignore_type_information) = {
  CU_DataPoints (uint8_t, 1, 1, 2, 2, 15, 15, 16, 16, 32, 32),
  CU_DataPoints (bool, false, true, false, true, false, true, false, true, false, true)
};

CU_Theory ((uint8_t minor, bool listed), ddsi_plist_vendor, ignore_type_information, .init = setup, .fini = teardown)
{
  // The type information is invalid, so the sample can only be deserialized if
  // the type information is ignored
  const unsigned char data[] = {
    0, 2, 0, 0, // PL_CDR_BE
    HDR (DDSI_PID_ENDPOINT_GUID, 16), SER32BE (1), SER32BE (2), SER32BE (3), SER32BE (DDSI_ENTITYID_KIND_READER_NO_KEY),
    HDR (DDSI_PID_TYPE_INFORMATION, 0),
    SENTINEL
  };
  const ddsrt_iovec_t iov = { .iov_base = (void *) data, .iov_len = sizeof (data) };
  struct ddsi_serdata *sd = ddsi_serdata_from_ser_iov (gv.sedp_reader_type, SDK_DATA, 1, &iov, sizeof (data));
  CU_ASSERT_NEQ_FATAL (sd, NULL);
  ((struct ddsi_serdata_plist *) sd)->vendorid = (ddsi_vendorid_t) { { 1, minor } };

  gv.config.ignore_type_information = listed ? (uint32_t) 1 << (minor - 1) : 0;
  ddsi_plist_t plist;
  const bool ok = ddsi_serdata_to_sample (sd, &plist, NULL, NULL);
  CU_ASSERT_EQ (ok, listed);
  if (ok)
  {
    CU_ASSERT_EQ (plist.qos.present & DDSI_QP_TYPE_INFORMATION, 0);
    ddsi_plist_fini (&plist);
  }
  ddsi_serdata_unref (sd);
}
#endif
