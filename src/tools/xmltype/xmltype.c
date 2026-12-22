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

#define _CRT_SECURE_NO_WARNINGS // sscanf

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <getopt.h>

#include "dds/dds.h"
#include "dds/cdr/dds_cdrstream.h"
#include "dds/ddsrt/heap.h"

#include "check.h"
#include "dyntypelib.h"

#include "dds/ddsi/ddsi_serdata.h"

#if ENABLE_RAW_SAMPLE_BYPASS
#include "dds__serdata_default.h"
#endif

static enum dtl_sample_format output_format = DTL_SAMPLE_FORMAT_JSON;

static void print_generated_descriptor (const char *role, const dds_topic_descriptor_t *topic_desc)
{
  struct dds_cdrstream_desc cdr_desc;
  if (dds_cdrstream_desc_from_topic_desc (&cdr_desc, topic_desc) != DDS_RETCODE_OK)
  {
    fprintf (stderr, "invalid generated descriptor for %s type %s\n", role, topic_desc->m_typename);
    exit (1);
  }
  printf ("%s descriptor typename=%s ", role, topic_desc->m_typename);
  dtl_print_cdrstream_descriptor (&cdr_desc);
  dds_cdrstream_desc_fini (&cdr_desc, &dds_cdrstream_default_allocator);
}

ddsrt_nonnull_all
ddsrt_attribute_noreturn
ddsrt_attribute_format_printf (1, 2)
static void exitfmt (const char *fmt, ...)
{
  va_list ap;
  va_start (ap, fmt);
  vfprintf (stderr, fmt, ap);
  va_end (ap);
  exit (1);
}

static bool parse_sample_format (const char *arg, enum dtl_sample_format *fmt)
{
  if (strcmp (arg, "json") == 0)
  {
    *fmt = DTL_SAMPLE_FORMAT_JSON;
    return true;
  }
  if (strcmp (arg, "xml") == 0)
  {
    *fmt = DTL_SAMPLE_FORMAT_XML;
    return true;
  }
  return false;
}

static void print_sample (struct dyntypelib *dtl, bool valid_data, const void *sample, const DDS_XTypes_CompleteTypeObject *typeobj)
{
  struct dyntypelib_error err = { .errmsg = "" };
  char *str = NULL;
  const struct dtl_sample_print_options opts = {
    .format = output_format,
    .trailing_newline = true
  };
  dds_return_t rc = dtl_print_sample_to_string (dtl, valid_data, sample, typeobj, &opts, &str, NULL, &err);
  if (rc != DDS_RETCODE_OK)
    exitfmt ("can't print sample: %s\n", err.errmsg);
  (void) fputs (str, stdout);
  ddsrt_free (str);
}

static bool lookup_type_pair (struct dyntypelib *dtl, const char *names, struct dyntype **wrtype, struct dyntype **rdtype)
{
  char *wtname = ddsrt_strdup (names);
  if (wtname == NULL)
    return false;
  char *rtname = strchr (wtname, '/');
  bool res = true;
  if (rtname)
    *rtname++ = 0;
  else
    rtname = wtname;
  *wrtype = *rdtype = NULL;
  if (*wtname) {
    printf ("T wr %s = ", wtname); fflush (stdout);
    if ((*wrtype = dtl_lookup_typename (dtl, wtname)) == NULL) {
      printf ("unknown\n");
      res = false;
    } else {
      printf ("%s\n", (*wrtype)->name);
    }
  }
  if (*rtname) {
    printf ("T rd %s = ", rtname); fflush (stdout);
    if ((*rdtype = dtl_lookup_typename (dtl, rtname)) == NULL) {
      printf ("unknown\n");
      res = false;
    } else {
      printf ("%s\n", (*rdtype)->name);
    }
  }
  free (wtname);
  return res;
}

static void hexdump (const unsigned char *msg, const size_t len)
{
  for (size_t off16 = 0; off16 < len; off16 += 16)
  {
    printf ("%04" PRIxSIZE " ", off16);
    size_t off1;
    for (off1 = 0; off1 < 16 && off16 + off1 < len; off1++)
      printf ("%s %02x", (off1 == 8) ? " " : "", msg[off16 + off1]);
    for (; off1 < 16; off1++)
      printf ("%s   ", (off1 == 8) ? " " : "");
    printf ("  |");
    for (off1 = 0; off1 < 16 && off16 + off1 < len; off1++)
    {
      unsigned char c = msg[off16 + off1];
      printf ("%c", (c >= 32 && c < 127) ? c : '.');
    }
    printf ("|\n");
  }
  fflush (stdout);
}

static const char *encodingstr (const struct ddsi_serdata *sd)
{
  uint16_t encoding;
  ddsi_serdata_to_ser (sd, 0, 2, &encoding);
  switch (encoding)
  {
    case DDSI_RTPS_CDR_BE:
    case DDSI_RTPS_CDR_LE:
      return "CDR";
    case DDSI_RTPS_PL_CDR_BE:
    case DDSI_RTPS_PL_CDR_LE:
      return "PL_CDR";
    case DDSI_RTPS_CDR2_BE:
    case DDSI_RTPS_CDR2_LE:
      return "CDR2";
    case DDSI_RTPS_D_CDR2_BE:
    case DDSI_RTPS_D_CDR2_LE:
      return "D_CDR2";
    case DDSI_RTPS_PL_CDR2_BE:
    case DDSI_RTPS_PL_CDR2_LE:
      return "PL_CDR2";
    default:
      return "unknown";
  }
}

static bool print_sample_cdr (dds_entity_t writer, const void *sample)
{
  // Note: doesn't print the exact CDR received, but the "normalised" one where byteswapping
  // has been performed, booleans have been mapped to 0 or 1, and perhaps some other similar
  // changes have been made.
  const struct ddsi_sertype *st;
  dds_get_entity_sertype (writer, &st);
  struct ddsi_serdata *sd = ddsi_serdata_from_sample (st, SDK_DATA, sample);
  if (sd == NULL)
    return false;

  printf ("encoding: %s\n", encodingstr (sd));
  if (ddsi_serdata_size (sd) == 4)
    printf ("(no payload)\n");
  else
  {
    ddsrt_iovec_t iov;
    struct ddsi_serdata *refsd;
    refsd = ddsi_serdata_to_ser_ref (sd, 4, ddsi_serdata_size (sd) - 4, &iov);
    hexdump (iov.iov_base, iov.iov_len);
    ddsi_serdata_to_ser_unref (refsd, &iov);
  }
  ddsi_serdata_unref (sd);

  struct ddsi_serdata *sdk = ddsi_serdata_from_sample (st, SDK_KEY, sample);
  if (sdk == NULL)
    return false;

  printf ("key encoding: %s\n", encodingstr (sdk));
  if (ddsi_serdata_size (sdk) == 4)
    printf ("(no key payload)\n");
  else
  {
    ddsrt_iovec_t iov;
    struct ddsi_serdata *refsd;
    refsd = ddsi_serdata_to_ser_ref (sdk, 4, ddsi_serdata_size (sdk) - 4, &iov);
    hexdump (iov.iov_base, iov.iov_len);
    ddsi_serdata_to_ser_unref (refsd, &iov);
  }
  ddsi_serdata_unref (sdk);
  return true;
}

static bool doread (struct dyntypelib *dtl, const dds_entity_t ws, const dds_entity_t rd, DDS_XTypes_TypeObject const * const typeobj, bool exit_on_timeout)
{
  dds_return_t rc;
  rc = dds_waitset_wait (ws, NULL, 0, DDS_SECS (1));
  if (rc < 0)
    exitfmt ("dds_waitset_wait: %s\n", dds_strretcode (rc));
  if (rc == 0 && exit_on_timeout)
    return false;
  void *ptr = NULL;
  dds_sample_info_t si;
  while ((rc = dds_take (rd, &ptr, &si, 1, 1)) == 1)
  {
    if (!si.valid_data)
      printf (output_format == DTL_SAMPLE_FORMAT_XML ? "<!-- key -->" : "[key] ");
    print_sample (dtl, si.valid_data, ptr, &typeobj->_u.complete);
    dds_return_loan (rd, &ptr, 1);
  }
  if (rc < 0)
    exitfmt ("dds_take: %s\n", dds_strretcode (rc));

  dds_requested_incompatible_qos_status_t riq;
  rc = dds_get_requested_incompatible_qos_status (rd, &riq);
  if (rc < 0)
    exitfmt ("dds_get_requested_incompatible_qos_status: %s\n", dds_strretcode (rc));
  if (riq.total_count_change != 0)
    printf ("riq policy %"PRIu32"\n", riq.last_policy_id);

  dds_subscription_matched_status_t sm;
  rc = dds_get_subscription_matched_status (rd, &sm);
  if (rc < 0)
    exitfmt ("dds_get_subscription_matched_status: %s\n", dds_strretcode (rc));
  return (riq.total_count == 0 && (sm.current_count > 0 || sm.current_count_change >= 0));
}

static void load_print_minimal_type (struct dyntypelib *dtl, dds_entity_t dp, const char *role, const struct dyntype *type)
{
  if (type == NULL)
    return;
  if (load_type_with_deps_min (dtl->typecache, dp, type->typeinfo, &dtl->ppc) == NULL)
    exitfmt ("loading %s minimal type with all dependencies failed\n", role);
}

static bool has_suffix (const char *name, const char *suffix)
{
  const size_t n = strlen (name), m = strlen (suffix);
  return n > m && strcmp (name + n - m, suffix) == 0;
}

static bool parse_policy (const char *arg, uint32_t *policy)
{
  if (strcmp (arg, "type-consistency") == 0)
  {
    *policy = DDS_TYPE_CONSISTENCY_ENFORCEMENT_QOS_POLICY_ID;
    return true;
  }
  if (!*arg || arg[strspn (arg, "0123456789")] != 0)
    return false;
  errno = 0;
  unsigned long n = strtoul (arg, NULL, 10);
  if (errno || n == 0 || n > UINT32_MAX)
    return false;
  *policy = (uint32_t) n;
  return true;
}

/* A local representation restriction prevents endpoint matching altogether.
   Report it separately only if the failed topic's descriptor confirms it:
   topic creation fails with BAD_PARAMETER if only the requested
   representation is not available, and with UNSUPPORTED if none is. */
static dds_entity_t create_pair_topic (dds_entity_t dp, const dds_topic_descriptor_t *desc,
                                       const char *name, const dds_qos_t *qos, int xcdrv, bool checking)
{
  dds_entity_t topic = dds_create_topic (dp, desc, name, qos, NULL);
  if (topic >= 0)
    return topic;
  if (checking && xcdrv && (topic == DDS_RETCODE_BAD_PARAMETER || topic == DDS_RETCODE_UNSUPPORTED))
  {
    uint32_t allowed = dds_stream_supported_data_representations (desc->m_ops);
    if (desc->m_flagset & DDS_TOPIC_RESTRICT_DATA_REPRESENTATION)
      allowed &= desc->restrict_data_representation;
    const uint32_t requested = xcdrv == 1 ? DDS_DATA_REPRESENTATION_FLAG_XCDR1 : DDS_DATA_REPRESENTATION_FLAG_XCDR2;
    if (!(allowed & requested))
    {
      fprintf (stderr, "dds_create_topic: XCDR%d unavailable for %s\n", xcdrv, desc->m_typename);
      return 0;
    }
  }
  exitfmt ("dds_create_topic: %s\n", dds_strretcode (topic));
}

static void *load_sample (struct dyntypelib *dtl, const char *file, const struct dyntype *type,
                          const dds_topic_descriptor_t *desc, bool diagnostic, const char *const *vars)
{
  struct elem *input = domtree_from_file_with_vars (file, vars);
  if (input == NULL)
  {
    fprintf (stderr, "%s: can't read sample\n", file);
    return NULL;
  }
  if (diagnostic)
    domtree_print (input);
  struct dyntypelib_error err = { .errmsg = "" };
  void *sample = dtl_scan_sample_with_desc (dtl, input, &type->typeobj->_u.complete, desc, diagnostic, &err);
  domtree_free (input);
  if (!sample)
    fprintf (stderr, "%s: can't convert to %s: %s\n", file, type->name, err.errmsg);
  return sample;
}

static bool is_assignment (const char *arg)
{
  const size_t n = strspn (arg, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_0123456789");
  return n > 0 && arg[n] == '=' && !(arg[0] >= '0' && arg[0] <= '9');
}

static bool publish_sample (dds_entity_t wr, const void *sample, const char *file,
                            uint32_t print_cdr_level, dds_time_t timestamp)
{
  if (print_cdr_level)
    print_sample_cdr (wr, sample);
  const dds_return_t rc = timestamp == DDS_TIME_INVALID ? dds_write (wr, sample) : dds_write_ts (wr, sample, timestamp);
  if (rc != DDS_RETCODE_OK)
    fprintf (stderr, "%s: can't write: %s\n", file, dds_strretcode (rc));
  return rc == DDS_RETCODE_OK;
}

static bool write_sample (struct dyntypelib *dtl, const char *file, const struct dyntype *type,
                          const dds_topic_descriptor_t *desc, bool diagnostic, const char *const *vars,
                          dds_entity_t wr, uint32_t print_cdr_level, dds_time_t timestamp)
{
  void *sample = load_sample (dtl, file, type, desc, diagnostic, vars);
  if (!sample)
    return false;
  const bool ok = publish_sample (wr, sample, file, print_cdr_level, timestamp);
  dds_sample_free (sample, desc, DDS_FREE_ALL);
  return ok;
}

static bool check_identity_writes (struct dyntypelib *dtl, const struct dyntype *type,
                                   const dds_topic_descriptor_t *desc, const char *const *vars,
                                   dds_entity_t ws, dds_entity_t wr, dds_entity_t rd,
                                   uint32_t print_cdr_level, size_t count, char *const *pairs)
{
  struct xmltype_instance *instances = ddsrt_calloc (count, sizeof (*instances));
  bool ok = true;
  for (size_t i = 0; ok && i < count; i++)
  {
    const char *label = pairs[2 * i], *file = pairs[2 * i + 1];
    void *sample = load_sample (dtl, file, type, desc, false, vars);
    if (!sample)
    {
      ok = false;
      break;
    }
    ok = publish_sample (wr, sample, file, print_cdr_level, DDS_TIME_INVALID) &&
         xmltype_check_identity (dtl, ws, wr, rd, type, sample, instances, i, label);
    dds_sample_free (sample, desc, DDS_FREE_ALL);
  }
  ddsrt_free (instances);
  return ok;
}

static void usage (const char *argv0)
{
  fprintf (stderr, "usage: %s [OPTIONS] TYPELIB... TYPE DATA...\n\
       %s [OPTIONS] [-d DISCARD.xml] -e EXPECTED.xml TYPELIB... WRITER[/READER] INPUT.xml\n\
       %s [OPTIONS] -q POLICY TYPELIB... WRITER[/READER]\n\
       %s [OPTIONS] -I TYPELIB... TYPE LABEL INPUT.xml [LABEL INPUT.xml ...]\n\
\n\
OPTIONS:\n\
-c BINDIGITS   set type consistency enforcement to BINDIGITS, which must\n\
               consist of five 0 or 1 digits:\n\
                - ignore sequence bounds\n\
                - ignore string bounds\n\
                - ignore member names\n\
                - prevent type widening\n\
                - force type validation\n\
-C             print hexdump of CDR of sample/key before writing\n\
-CC            also print generated descriptor opcode disassembly\n\
-d FILE        with -e, first write FILE and require only INPUT.xml to reach the reader\n\
-E [NAME=value ...]  expand variables in XML attributes and text, using\n\
               command-line values before the environment (last assignment wins)\n\
-e FILE        require a match and a valid sample equal to FILE as the reader type\n\
-q POLICY      require both endpoints to report this incompatible QoS policy\n\
               (positive numeric ID or type-consistency)\n\
-f FORMAT      print samples as json or xml\n\
-i ID          use domain ID\n\
-I             check instance identity across writes (same label = same instance)\n\
-L             flatten arrays of typedef'd arrays into one array, as Cyclone DDS 11.1\n\
               and earlier do, changing the XCDR2 representation\n\
-M             also print minimal type object\n\
-P P           use partition instead of default\n\
-r 0|1|2       force default (0) or XCDR version N\n\
-R             use binary data without input validation\n\
-s SEC         sleep SEC seconds after creating the reader/writer\n\
-T NAME        use topic NAME\n\
-x EXT         default extensibility of types without one, as for idlc:\n\
               final (the default), appendable or mutable\n\
",
           argv0, argv0, argv0, argv0);
  exit (2);
}

int main (int argc, char **argv)
{
  dds_return_t rc;
  uint32_t tce = 0x18; // default true,true,false,false,false
  bool skip_normalize_for_bin = false;
  const char **vars = NULL;
  size_t nvars = 0;
  const char *partition = NULL;
  const char *topicname = NULL;
  const char *discard_file = NULL;
  const char *expected_file = NULL;
  bool check_identity = false;
  uint32_t expected_policy = 0;
  uint32_t entity_sleep_seconds = 0;
  int xcdrv = 0;
  enum dds_dynamic_type_extensibility default_extensibility = DDS_DYNAMIC_TYPE_EXT_FINAL;
  dds_domainid_t domainid = DDS_DOMAIN_DEFAULT;
  bool print_min_typeobj = false;
  uint32_t print_cdr_level = 0;
  uint32_t descriptor_flags = 0;
  for (;;)
  {
    /* Stop getopt at operands even on systems that normally reorder argv.
       An assignment can be followed by more options. A consumed -- ends both. */
    const int before = optind;
    const int opt = getopt (argc, argv, "+c:CEd:e:f:i:ILMP:q:r:Rs:T:x:");
    if (opt == EOF)
    {
      if (vars && optind == before && optind < argc && is_assignment (argv[optind]))
      {
        vars[nvars++] = argv[optind++];
        continue;
      }
      break;
    }
    switch (opt)
    {
      case 'c':
        if (strspn (optarg, "01") != 5 || optarg[5] != 0) {
          fprintf (stderr, "%s: %s is not a valid type consistency enforcement setting\n", argv[0], optarg);
          exit (2);
        }
        tce = 0;
        for (const char *p = optarg; *p; p++)
          tce = (tce << 1) | (*p == '1');
        break;
      case 'C':
        print_cdr_level++;
        break;
      case 'E':
        if (!vars)
          vars = ddsrt_calloc ((size_t) argc, sizeof (*vars));
        break;
      case 'd':
        if (discard_file || !has_suffix (optarg, ".xml"))
          usage (argv[0]);
        discard_file = optarg;
        break;
      case 'e':
        if (expected_file || expected_policy || !optarg[0])
          usage (argv[0]);
        expected_file = optarg;
        break;
      case 'q':
        if (expected_file || expected_policy || !parse_policy (optarg, &expected_policy))
          usage (argv[0]);
        break;
      case 'f':
        if (!parse_sample_format (optarg, &output_format))
          exitfmt ("%s: %s is not a valid output format\n", argv[0], optarg);
        break;
      case 'i':
        domainid = (uint32_t) atoi (optarg);
        break;
      case 'I':
        check_identity = true;
        break;
      case 'L':
        descriptor_flags |= DDS_TOPIC_DESCRIPTOR_LEGACY_FLAT_TYPEDEF_ARRAYS;
        break;
      case 'M':
        print_min_typeobj = true;
        break;
      case 'P':
        partition = optarg;
        break;
      case 'R':
        skip_normalize_for_bin = true;
        break;
      case 's': {
        char *endp;
        unsigned long n = strtoul (optarg, &endp, 10);
        if (endp == optarg || *endp != 0 || n > UINT32_MAX) {
          fprintf (stderr, "%s: %s is not a valid sleep duration\n", argv[0], optarg);
          exit (2);
        }
        entity_sleep_seconds = (uint32_t) n;
        break;
      }
      case 'T':
        topicname = optarg;
        break;
      case 'r':
        if (optarg[0] < '0' || optarg[0] > '2' || optarg[1] != '\0') {
          fprintf (stderr, "%s: %s is not a valid setting for XCDR version\n", argv[0], optarg);
          exit (2);
        }
        xcdrv = optarg[0] - '0';
        break;
      case 'x':
        if (strcmp (optarg, "final") == 0)
          default_extensibility = DDS_DYNAMIC_TYPE_EXT_FINAL;
        else if (strcmp (optarg, "appendable") == 0)
          default_extensibility = DDS_DYNAMIC_TYPE_EXT_APPENDABLE;
        else if (strcmp (optarg, "mutable") == 0)
          default_extensibility = DDS_DYNAMIC_TYPE_EXT_MUTABLE;
        else {
          fprintf (stderr, "%s: %s is not a valid extensibility\n", argv[0], optarg);
          exit (2);
        }
        break;
      default:
        usage (argv[0]);
        break;
    }
  }

  if (argc - optind < 2 || (discard_file && !expected_file))
    usage (argv[0]);

  int first_type = optind;
  while (first_type < argc && has_suffix (argv[first_type], ".xml"))
    first_type++;
  const bool checking = expected_file != NULL || expected_policy != 0 || check_identity;
  if (checking)
  {
    if (first_type == optind || first_type == argc || has_suffix (argv[first_type], ".bin"))
      usage (argv[0]);
    const char *pair = argv[first_type];
    const char *slash = strchr (pair, '/');
    if (!pair[0] || (slash && (slash == pair || !slash[1] || strchr (slash + 1, '/'))))
      usage (argv[0]);
    const int remaining = argc - first_type - 1;
    if (check_identity)
    {
      if (expected_file || expected_policy || slash || remaining < 2 || remaining % 2 != 0)
        usage (argv[0]);
      for (int i = first_type + 1; i < argc; i += 2)
        if (!argv[i][0] || !has_suffix (argv[i + 1], ".xml"))
          usage (argv[0]);
    }
    else if (remaining != (expected_file ? 1 : 0) || (expected_file && !has_suffix (argv[first_type + 1], ".xml")))
      usage (argv[0]);
  }

  dds_entity_t dp = dds_create_participant (domainid, NULL, NULL);
  if (dp < 0)
    exitfmt ("%s: create_participant failed: %s\n", argv[0], dds_strretcode (dp));

  struct dyntypelib *dtl = dtl_new (dp);
  if ((rc = dtl_set_default_extensibility (dtl, default_extensibility)) != DDS_RETCODE_OK)
    exitfmt ("%s: dtl_set_default_extensibility: %s\n", argv[0], dds_strretcode (rc));
  struct dyntypelib_error err;

  /* A checked pair should see only its own endpoints, even when other
     xmltype processes run concurrently on a real transport. */
  char check_topic[sizeof ("xmltype_") + 2 * sizeof (dds_guid_t)] = "xmltype_";
  if (checking && !topicname)
  {
    dds_guid_t guid;
    if ((rc = dds_get_guid (dp, &guid)) < 0)
      exitfmt ("dds_get_guid: %s\n", dds_strretcode (rc));
    for (size_t i = 0; i < sizeof (guid.v); i++)
      snprintf (check_topic + strlen ("xmltype_") + 2 * i, 3, "%02x", (unsigned) guid.v[i]);
    topicname = check_topic;
  }
  else if (!topicname)
    topicname = "T";

  int argi;
  for (argi = optind; argi < first_type; argi++)
  {
    if (dtl_add_xml_type_library_with_vars (dtl, argv[argi], vars, &err) != DDS_RETCODE_OK)
      exitfmt ("%s: %s: %s\n", argv[0], argv[argi], err.errmsg);
  }

  bool success = true;
  bool representation_unavailable = false;
  struct dyntype *wrtype = NULL, *rdtype = NULL;
  dds_topic_descriptor_t *wrdescriptor = NULL, *rddescriptor = NULL;
  dds_entity_t wrtp = 0, rdtp = 0, wr = 0, rd = 0, ws = 0;
  for (; argi < argc; argi++)
  {
    if (!has_suffix (argv[argi], ".xml") && !has_suffix (argv[argi], ".bin"))
    {
      if (!lookup_type_pair (dtl, argv[argi], &wrtype, &rdtype))
        exitfmt ("\ncreate topic: type lookup failed\n");

      // Can be freed immediately after creating topic, but we use it for freeing samples
      if (wrdescriptor)
        dds_delete_topic_descriptor (wrdescriptor);
      if (rddescriptor)
        dds_delete_topic_descriptor (rddescriptor);

      dds_delete (ws); ws = 0;
      dds_delete (rd); rd = 0;
      dds_delete (wr); wr = 0;
      dds_delete (wrtp); wrtp = 0;
      dds_delete (rdtp); rdtp = 0;

      dds_qos_t *tpqos = dds_create_qos ();
      dds_qset_reliability (tpqos, DDS_RELIABILITY_RELIABLE, DDS_SECS (1));
      if (xcdrv != 0) {
        const dds_data_representation_id_t datarep =
          (xcdrv == 1) ? DDS_DATA_REPRESENTATION_XCDR1 : DDS_DATA_REPRESENTATION_XCDR2;
        dds_qset_data_representation (tpqos, 1, &datarep);
      }
      dds_qos_t *epqos = dds_create_qos ();
      if (discard_file)
        dds_qset_history (epqos, DDS_HISTORY_KEEP_ALL, 0);
      dds_qset_type_consistency (
              epqos, DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION,
              (tce >> 4) & 1,
              (tce >> 3) & 1,
              (tce >> 2) & 1,
              (tce >> 1) & 1,
              tce & 1);
      if (partition) {
        dds_qset_partition1 (epqos, partition);
      }

      if (wrtype) {
        rc = dds_create_topic_descriptor_with_flags (DDS_FIND_SCOPE_LOCAL_DOMAIN, dp, wrtype->typeinfo, 0, descriptor_flags, &wrdescriptor);
        if (rc != 0)
          exitfmt ("dds_create_topic_descriptor_with_flags: %s\n", dds_strretcode (rc));
        if (!(wrtp = create_pair_topic (dp, wrdescriptor, topicname, tpqos, xcdrv, checking)))
          goto release_pair_qos;
        wr = dds_create_writer (dp, wrtp, epqos, NULL);
        if (wr < 0)
          exitfmt ("dds_create_writer: %s\n", dds_strretcode (wr));
        rc = dds_set_status_mask (wr, DDS_OFFERED_INCOMPATIBLE_QOS_STATUS | (checking ? DDS_PUBLICATION_MATCHED_STATUS : 0));
        if (rc != 0)
          exitfmt ("dds_set_status_mask: %s\n", dds_strretcode (rc));
      }
      if (rdtype) {
        rc = dds_create_topic_descriptor_with_flags (DDS_FIND_SCOPE_LOCAL_DOMAIN, dp, rdtype->typeinfo, 0, descriptor_flags, &rddescriptor);
        if (rc != 0)
          exitfmt ("dds_create_topic_descriptor_with_flags: %s\n", dds_strretcode (rc));
        if (!(rdtp = create_pair_topic (dp, rddescriptor, topicname, tpqos, xcdrv, checking)))
          goto release_pair_qos;
        rd = dds_create_reader (dp, rdtp, epqos, NULL);
        if (rd < 0)
          exitfmt ("dds_create_reader: %s\n", dds_strretcode (rd));
        rc = dds_set_status_mask (rd, DDS_DATA_AVAILABLE_STATUS | DDS_SUBSCRIPTION_MATCHED_STATUS | DDS_REQUESTED_INCOMPATIBLE_QOS_STATUS);
        if (rc != 0)
          exitfmt ("dds_set_status_mask: %s\n", dds_strretcode (rc));
        ws = dds_create_waitset (dp);
        if (ws < 0)
          exitfmt ("dds_create_waitset: %s\n", dds_strretcode (ws));
        rc = dds_waitset_attach (ws, rd, 0);
        if (rc != 0)
          exitfmt ("dds_waitset_attach reader: %s\n", dds_strretcode (rc));
        if (checking && (rc = dds_waitset_attach (ws, wr, 0)) != 0)
          exitfmt ("dds_waitset_attach writer: %s\n", dds_strretcode (rc));
      }

release_pair_qos:
      dds_delete_qos (epqos);
      dds_delete_qos (tpqos);
      if ((wrtype && !wrtp) || (rdtype && !rdtp))
      {
        representation_unavailable = true;
        break;
      }

      if (entity_sleep_seconds != 0)
        dds_sleepfor (DDS_SECS (entity_sleep_seconds));

      size_t align, size;
      if (wrtype)
      {
        build_typecache_to (dtl->typecache, &wrtype->typeobj->_u.complete, &align, &size);
        if (!checking || print_min_typeobj || print_cdr_level >= 2)
          ppc_print_to (dtl->typecache, &dtl->ppc, &wrtype->typeobj->_u.complete);
        if (print_min_typeobj)
          load_print_minimal_type (dtl, dp, "writer", wrtype);
        if (print_cdr_level >= 2)
          print_generated_descriptor ("writer", wrdescriptor);
      }
      if (rdtype)
      {
        build_typecache_to (dtl->typecache, &rdtype->typeobj->_u.complete, &align, &size);
        if (!checking || print_min_typeobj || print_cdr_level >= 2)
          ppc_print_to (dtl->typecache, &dtl->ppc, &rdtype->typeobj->_u.complete);
        if (print_min_typeobj)
          load_print_minimal_type (dtl, dp, "reader", rdtype);
        if (print_cdr_level >= 2)
          print_generated_descriptor ("reader", rddescriptor);
      }

      if (checking)
      {
        success = xmltype_check_match (ws, wr, rd, expected_policy);
        if (!success || expected_policy)
          break;
        if (check_identity)
        {
          success = check_identity_writes (dtl, wrtype, wrdescriptor, vars, ws, wr, rd,
                                           print_cdr_level, (size_t) (argc - argi - 1) / 2, argv + argi + 1);
          break;
        }
      }
      else /* give remote readers a chance to discover the writer */
        dds_sleepfor (DDS_MSECS (100));
    }
    else if (has_suffix (argv[argi], ".xml"))
    {
      // data file
      if (wr == 0)
        exitfmt ("%s: data file given, but no writer type set yet\n", argv[argi]);
      assert (wrtype);

      /* Distinct source timestamps identify the writes even when their
         values are identical. Whole seconds are exact RTPS timestamps. */
      const dds_time_t control_timestamp = discard_file ? DDS_SECS (2) : DDS_TIME_INVALID;
      if ((discard_file && !write_sample (dtl, discard_file, wrtype, wrdescriptor, false, vars, wr, print_cdr_level, DDS_SECS (1))) ||
          !write_sample (dtl, argv[argi], wrtype, wrdescriptor, !checking, vars, wr, print_cdr_level, control_timestamp))
      {
        success = false;
        break;
      }

      if (expected_file)
      {
        void *expected = load_sample (dtl, expected_file, rdtype, rddescriptor, false, vars);
        success = expected != NULL && xmltype_check_sample (dtl, ws, rd, rdtype, expected, control_timestamp);
        dds_sample_free (expected, rddescriptor, DDS_FREE_ALL);
        break;
      }
      if (rd)
        doread (dtl, ws, rd, rdtype->typeobj, true);

      // sleep a bit after writing data
      if (argi < argc)
        dds_sleepfor (DDS_MSECS (500));
    }
    else if (has_suffix (argv[argi], ".bin"))
    {
      // ONE BIG HACK
      if (wr == 0)
        exitfmt ("%s: data file given, but no writer type set yet\n", argv[argi]);
      assert (wrtype);

      FILE *fp = fopen (argv[argi], "rb");
      if (fp == NULL)
        exitfmt ("%s: %s: can't open file\n", argv[0], argv[argi]);
      size_t bufcap = 1000;
      size_t bufsz = 0;
      char *buf = ddsrt_malloc (bufcap);
      while (!feof(fp) && !ferror(fp))
      {
        if (bufsz == bufcap)
          buf = ddsrt_realloc (buf, bufcap *= 2);
        bufsz += fread (buf + bufsz, 1, bufcap - bufsz, fp);
      }
      if (ferror (fp))
        exitfmt ("%s: %s: error reading file\n", argv[0], argv[argi]);
      if (bufsz < 4)
        exitfmt ("%s: %s: not enough space for an encoding header\n", argv[0], argv[argi]);
      fclose (fp);

      struct ddsi_serdata *sd;
      const struct ddsi_sertype *st;
      dds_get_entity_sertype (wr, &st);

      if (skip_normalize_for_bin)
      {
#if ENABLE_RAW_SAMPLE_BYPASS
        void *sample = calloc (1, st->sizeof_type);
        rc = ddsi_serdata_from_sample_err (&sd, st, SDK_DATA, sample);
        ddsrt_free (sample);
        if (rc != DDS_RETCODE_OK)
          exitfmt ("%s: %s: failed to convert all-zero sample to serdata\n", argv[0], argv[argi]);
        struct dds_serdata_default *sdd;
        sdd = ddsrt_realloc (sd, offsetof (struct dds_serdata_default, hdr) + ((bufsz + 3) & ~(size_t)0x3));
        sdd->pos = sdd->size = (uint32_t) bufsz - 4;
        memcpy (&sdd->hdr, buf, bufsz);
        sd = (struct ddsi_serdata *) sdd;
#else
        exitfmt ("%s: injecting raw data while bypassing normalization in this build\n", argv[0]);
#endif
      }
      else
      {
        ddsrt_iovec_t iov = { .iov_len = (ddsrt_iov_len_t) bufsz, .iov_base = buf };
        rc = ddsi_serdata_from_ser_iov_err (&sd, st, SDK_DATA, 1, &iov, bufsz);
        if (rc != DDS_RETCODE_OK)
          exitfmt ("%s: %s: failed to convert CDR to serdata\n", argv[0], argv[argi]);
      }

      sd->timestamp = ddsrt_time_wallclock ();
      sd->statusinfo = 0;

      if ((rc = dds_forwardcdr (wr, sd)) != 0)
        exitfmt ("%s: %s: can't forward: %s\n", argv[0], argv[argi], dds_strretcode (rc));
      ddsrt_free (buf);

      if (rd)
        doread (dtl, ws, rd, rdtype->typeobj, true);

      // sleep a bit after writing data
      if (argi < argc)
        dds_sleepfor (DDS_MSECS (500));
    }
  }

  if (wr && !checking && success)
  {
    dds_offered_incompatible_qos_status_t oiq;
    rc = dds_get_offered_incompatible_qos_status (wr, &oiq);
    if (rc < 0)
      exitfmt ("dds_get_offered_incompatible_matched_status: %s\n", dds_strretcode (rc));
    if (oiq.total_count_change != 0)
      printf ("oiq policy %"PRIu32"\n", oiq.last_policy_id);
  }

  if (wr)
    dds_delete (wr);
  if (rd && !checking && success)
  {
    while (doread (dtl, ws, rd, rdtype->typeobj, false))
      ;
  }

  if (wrdescriptor)
    dds_delete_topic_descriptor (wrdescriptor);
  if (rddescriptor)
    dds_delete_topic_descriptor (rddescriptor);

  dtl_free (dtl);
  dds_delete (dp);
  ddsrt_free (vars);
  return representation_unavailable ? 77 : (success ? 0 : 1);
}
