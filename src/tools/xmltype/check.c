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

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "dyntypelib.h"
#include "dds/ddsrt/time.h"

static bool dds_ok (const char *op, dds_return_t rc)
{
  if (rc >= 0)
    return true;
  fprintf (stderr, "%s failed: %s\n", op, dds_strretcode (rc));
  return false;
}

static bool wait_for_event (dds_entity_t ws, ddsrt_mtime_t deadline, const char *what)
{
  const dds_duration_t remaining = deadline.v - ddsrt_time_monotonic ().v;
  const dds_return_t rc = remaining > 0 ? dds_waitset_wait (ws, NULL, 0, remaining) : 0;
  if (rc == 0)
    fprintf (stderr, "timed out waiting for %s\n", what);
  return dds_ok ("dds_waitset_wait", rc) && rc > 0;
}

bool xmltype_check_match (dds_entity_t ws, dds_entity_t wr, dds_entity_t rd, uint32_t expected_policy)
{
  const ddsrt_mtime_t deadline = ddsrt_mtime_add_duration (ddsrt_time_monotonic (), DDS_SECS (5));
  do
  {
    dds_offered_incompatible_qos_status_t offered;
    dds_requested_incompatible_qos_status_t requested;
    dds_publication_matched_status_t pub;
    dds_subscription_matched_status_t sub;
    if (!dds_ok ("dds_get_offered_incompatible_qos_status", dds_get_offered_incompatible_qos_status (wr, &offered)) ||
        !dds_ok ("dds_get_requested_incompatible_qos_status", dds_get_requested_incompatible_qos_status (rd, &requested)) ||
        !dds_ok ("dds_get_publication_matched_status", dds_get_publication_matched_status (wr, &pub)) ||
        !dds_ok ("dds_get_subscription_matched_status", dds_get_subscription_matched_status (rd, &sub)))
      return false;

    if ((offered.total_count && (expected_policy == 0 || offered.last_policy_id != expected_policy)) ||
        (requested.total_count && (expected_policy == 0 || requested.last_policy_id != expected_policy)))
    {
      fprintf (stderr, "unexpected incompatible QoS: writer policy %"PRIu32", reader policy %"PRIu32"\n",
               offered.last_policy_id, requested.last_policy_id);
      return false;
    }
    if (expected_policy != 0)
    {
      if (pub.total_count || sub.total_count)
      {
        fprintf (stderr, "endpoints matched, expected incompatible QoS policy %"PRIu32"\n", expected_policy);
        return false;
      }
      if (offered.total_count && requested.total_count)
        return true;
    }
    else if (pub.current_count && sub.current_count)
    {
      /* Only reader data should wake the subsequent sample check. */
      return dds_ok ("dds_waitset_detach", dds_waitset_detach (ws, wr)) &&
             dds_ok ("dds_set_status_mask", dds_set_status_mask (rd, DDS_DATA_AVAILABLE_STATUS));
    }
  } while (wait_for_event (ws, deadline, expected_policy ? "incompatible QoS on both endpoints" : "the reader and writer to match"));
  return false;
}

static void show_sample (struct dyntypelib *dtl, const DDS_XTypes_CompleteTypeObject *type, const char *label, const void *sample)
{
  const struct dtl_sample_print_options opts = { .format = DTL_SAMPLE_FORMAT_JSON };
  struct dyntypelib_error err = { .errmsg = "" };
  char *str;
  if (dtl_print_sample_to_string (dtl, true, sample, type, &opts, &str, NULL, &err) == DDS_RETCODE_OK)
  {
    fprintf (stderr, "%s: %s\n", label, str);
    ddsrt_free (str);
  }
  else
    fprintf (stderr, "could not print %s: %s\n", label, err.errmsg);
}

static bool check_sample (struct dyntypelib *dtl, dds_entity_t ws, dds_entity_t rd, const struct dyntype *rdtype, const void *expected, dds_time_t control_timestamp, dds_instance_handle_t *instance)
{
  const ddsrt_mtime_t deadline = ddsrt_mtime_add_duration (ddsrt_time_monotonic (), DDS_SECS (5));
  const DDS_XTypes_CompleteTypeObject *type = &rdtype->typeobj->_u.complete;
  bool got_control = false;
  while (ddsrt_time_monotonic ().v < deadline.v)
  {
    void *actual = NULL;
    dds_sample_info_t si;
    const dds_return_t n = dds_take (rd, &actual, &si, 1, 1);
    if (!dds_ok ("dds_take", n))
      return false;
    if (n == 0)
    {
      /* Both writes have returned. KEEP_ALL retains the first write if it
         was delivered, even if a different instance is taken first. */
      if (got_control)
        return true;
      if (!wait_for_event (ws, deadline, "a valid reader sample"))
        return false;
      continue;
    }

    bool equal = false;
    if (si.valid_data && control_timestamp != DDS_TIME_INVALID && si.source_timestamp != control_timestamp)
    {
      fprintf (stderr, "sample marked for discard was delivered\n");
      show_sample (dtl, type, "received", actual);
    }
    else if (si.valid_data && got_control)
      fprintf (stderr, "received the control sample more than once\n");
    else if (si.valid_data)
    {
      struct dyntypelib_error err = { .errmsg = "" };
      if (dtl_compare_samples_equal (dtl, true, expected, actual, type, &equal, &err) != DDS_RETCODE_OK)
      {
        fprintf (stderr, "could not compare %s samples: %s\n", rdtype->name, err.errmsg);
        equal = false;
      }
      else if (!equal)
      {
        fprintf (stderr, "%s sample differs\n", rdtype->name);
        show_sample (dtl, type, "expected", expected);
        show_sample (dtl, type, "received", actual);
      }
    }
    if (!dds_ok ("dds_return_loan", dds_return_loan (rd, &actual, 1)))
      return false;
    if (si.valid_data)
    {
      if (instance)
        *instance = si.instance_handle;
      if (!equal || control_timestamp == DDS_TIME_INVALID)
        return equal;
      got_control = true;
    }
  }
  fprintf (stderr, "timed out waiting for a valid reader sample\n");
  return false;
}

bool xmltype_check_sample (struct dyntypelib *dtl, dds_entity_t ws, dds_entity_t rd, const struct dyntype *rdtype, const void *expected, dds_time_t control_timestamp)
{
  return check_sample (dtl, ws, rd, rdtype, expected, control_timestamp, NULL);
}

bool xmltype_check_identity (struct dyntypelib *dtl, dds_entity_t ws, dds_entity_t wr, dds_entity_t rd, const struct dyntype *type, const void *sample, struct xmltype_instance *instances, size_t index, const char *label)
{
  struct xmltype_instance *cur = &instances[index];
  cur->label = label;
  if (!check_sample (dtl, ws, rd, type, sample, DDS_TIME_INVALID, &cur->reader))
    return false;
  cur->writer = dds_lookup_instance (wr, sample);
  const dds_instance_handle_t lookup = dds_lookup_instance (rd, sample);
  printf ("write %zu label=%s writer=%"PRIu64" reader=%"PRIu64"\n", index + 1, label, cur->writer, cur->reader);
  if (cur->writer == DDS_HANDLE_NIL || cur->reader == DDS_HANDLE_NIL || lookup != cur->reader)
  {
    fprintf (stderr, "write %zu (%s): writer lookup=%"PRIu64", reader instance=%"PRIu64", reader lookup=%"PRIu64"\n",
             index + 1, label, cur->writer, cur->reader, lookup);
    return false;
  }

  /* Handles are opaque. Compare observations within each endpoint over
     time, using the labels to specify the expected equivalence classes. */
  for (size_t i = 0; i < index; i++)
  {
    const bool same = strcmp (instances[i].label, label) == 0;
    const bool wr_same = instances[i].writer == cur->writer, rd_same = instances[i].reader == cur->reader;
    if (wr_same != same || rd_same != same)
    {
      fprintf (stderr, "writes %zu (%s) and %zu (%s): expected %s, writer %s, reader %s\n",
               i + 1, instances[i].label, index + 1, label, same ? "same instance" : "distinct instances",
               wr_same ? "same" : "distinct", rd_same ? "same" : "distinct");
      return false;
    }
  }
  return true;
}
