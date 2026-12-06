// Copyright(c) 2025 ZettaScale Technology and others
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

#include "dds/ddsrt/io.h"
#include "dds/ddsrt/ifaddrs.h"
#include "dds/ddsi/ddsi_entity_index.h"
#include "dds/ddsi/ddsi_iid.h"
#include "dds/ddsi/ddsi_plist.h"
#include "dds/ddsi/ddsi_proxy_participant.h"
#include "dds/ddsi/ddsi_thread.h"
#include "dds__guid.h"
#include "ddsi__addrset.h"
#include "ddsi__discovery_addrset.h"
#include "ddsi__proxy_participant.h"
#include "ddsi__radmin.h"
#include "ddsi__spdp_schedule.h"
#include "ddsi__tran.h"
#include "test_common.h"
#include "tcp_test.h"

static ddsrt_atomic_uint32_t framing_errors;

static void scan_for_framing_error (void *ptr, const dds_log_data_t *data)
{
  (void) ptr;
  //tprintf ("[%"PRIu32"] %s", data->domid, data->message);
  if (strstr (data->message, "framing error, dropping connection") != NULL)
    ddsrt_atomic_or32 (&framing_errors, 1u << data->domid);
}

void tcp_test_run_config (const char *extra, const dds_topic_descriptor_t *desc, dds_duration_t latency_budget,
                          void (*action) (dds_entity_t rd, dds_entity_t wr, void *arg), void *arg)
{
  const char *config_fmt =
    "<General>"
    "  <Interfaces>"
    "    <NetworkInterface address=\"127.0.0.1\"/>"
    "  </Interfaces>"
    "  <Transport>tcp</Transport>"
    "</General>"
    "<Discovery>"
    "  <ExternalDomainId>0</ExternalDomainId>"
    "  <Tag>${CYCLONEDDS_PID}</Tag>"
    "  <Peers>"
    "    %s"
    "  </Peers>"
    "</Discovery>"
    "<TCP>"
    "  <Port>%d</Port>"
    "</TCP>%s"
    "<Tracing><Category>trace,tcp</Category><OutputFile>stdout</OutputFile></Tracing>";

  ddsrt_atomic_st32 (&framing_errors, 0);
  dds_set_log_sink (scan_for_framing_error, NULL);
  dds_set_trace_sink (scan_for_framing_error, NULL);

  // Start up a new domain listening to an ephemeral TCP port
  char *configs = NULL;
  (void) ddsrt_asprintf (&configs, config_fmt, "", 0, extra);
  const dds_entity_t doms = dds_create_domain (0, configs);
  ddsrt_free (configs);

#ifdef DDS_HAS_TCP
  CU_ASSERT_GT_FATAL (doms, 0);
  struct ddsi_domaingv * const gvs = get_domaingv (doms);
  CU_ASSERT_NEQ_FATAL (gvs, NULL);

  // Create a second domain instance without a server socket and with the
  // first domain's ephemeral port as the peer
  char peerlocbuf[DDSI_LOCSTRLEN];
  char *peerstr = NULL;
  (void) ddsrt_asprintf (&peerstr, "<Peer address=\"%s\"/>", ddsi_locator_to_string (peerlocbuf, sizeof (peerlocbuf), &gvs->loc_meta_uc));
  char *configc = NULL;
  (void) ddsrt_asprintf (&configc, config_fmt, peerstr, -1, extra);
  const dds_entity_t domc = dds_create_domain (1, configc);
  CU_ASSERT_GT_FATAL (domc, 0);
  ddsrt_free (configc);
  ddsrt_free (peerstr);

  const dds_entity_t pp_pub = dds_create_participant (0, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp_pub, 0);
  const dds_entity_t pp_sub = dds_create_participant (1, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp_sub, 0);
  char topicname[100];
  create_unique_topic_name ("tcp_basic", topicname, sizeof (topicname));
  dds_qos_t *qos = dds_create_qos ();
  dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_INFINITY);
  dds_qset_latency_budget (qos, latency_budget);
  const dds_entity_t tp_pub = dds_create_topic (pp_pub, desc, topicname, qos, NULL);
  const dds_entity_t tp_sub = dds_create_topic (pp_sub, desc, topicname, qos, NULL);
  dds_delete_qos (qos);

  const dds_entity_t wr = dds_create_writer (pp_pub, tp_pub, NULL, NULL);
  const dds_entity_t rd = dds_create_reader (pp_sub, tp_sub, NULL, NULL);
  sync_reader_writer (pp_sub, rd, pp_pub, wr);

  action (rd, wr, arg);

  dds_return_t rc;
  rc = dds_delete (domc);
  CU_ASSERT_EQ_FATAL (rc, 0);
  rc = dds_delete (doms);
  CU_ASSERT_EQ_FATAL (rc, 0);
#else // DDS_HAS_TCP
  (void) desc;
  (void) latency_budget;
  (void) action;
  (void) arg;
  CU_ASSERT_LT_FATAL (doms, 0);
#endif // DDS_HAS_TCP

  dds_set_log_sink (scan_for_framing_error, NULL);
  dds_set_trace_sink (scan_for_framing_error, NULL);
}

static void do_tcp (void (*action) (dds_entity_t rd, dds_entity_t wr, void *arg), void *arg)
{
  tcp_test_run_config ("", &Space_Type1_desc, 0, action, arg);
}

void tcp_test_basic_write (dds_entity_t rd, dds_entity_t wr, void *varg)
{
  (void) varg;

  dds_return_t rc;
  rc = dds_write (wr, &(Space_Type1){345,678,101});
  CU_ASSERT_EQ_FATAL (rc, 0);

  const dds_entity_t ws = dds_create_waitset (dds_get_participant (rd));
  CU_ASSERT_GT_FATAL (ws, 0);
  rc = dds_set_status_mask (rd, DDS_DATA_AVAILABLE_STATUS);
  CU_ASSERT_EQ_FATAL (rc, 0);
  rc = dds_waitset_attach (ws, rd, 0);
  CU_ASSERT_EQ_FATAL (rc, 0);
  rc = dds_waitset_wait (ws, NULL, 0, DDS_MSECS (5000));
  CU_ASSERT_EQ (rc, 1);

  Space_Type1 sample;
  void *rawsample = &sample;
  dds_sample_info_t si;
  rc = dds_take (rd, &rawsample, &si, 1, 1);
  CU_ASSERT_EQ_FATAL (rc, 1);
  CU_ASSERT_FATAL(si.valid_data);
  CU_ASSERT_EQ_FATAL (sample.long_1, 345);
  CU_ASSERT_EQ_FATAL (sample.long_2, 678);
  CU_ASSERT_EQ_FATAL (sample.long_3, 101);
}

CU_Test (ddsc_tcp, basic)
{
  do_tcp (tcp_test_basic_write, NULL);
}

static void do_async_reliable_write (dds_entity_t rd, dds_entity_t wr, void *arg)
{
  (void) arg;
  const Space_simpletypes samples[] = {
    { .l = 1, .s = "a" },
    { .l = 2, .s = "a longer string key for the second frame" }
  };
  const dds_entity_t ws = dds_create_waitset (dds_get_participant (rd));
  const dds_entity_t condition = dds_create_readcondition (rd, DDS_ANY_STATE);
  CU_ASSERT_GT_FATAL (ws, 0);
  CU_ASSERT_GT_FATAL (condition, 0);
  CU_ASSERT_EQ_FATAL (dds_waitset_attach (ws, condition, 0), DDS_RETCODE_OK);

  for (size_t i = 0; i < 2; i++)
    CU_ASSERT_EQ_FATAL (dds_write (wr, &samples[i]), DDS_RETCODE_OK);

  bool seen[2] = { false, false };
  const dds_time_t deadline = dds_time () + DDS_SECS (5);
  for (size_t i = 0; i < 2; i++)
  {
    void *loan = NULL;
    dds_sample_info_t si;
    const dds_return_t ready = dds_waitset_wait_until (ws, NULL, 0, deadline);
    CU_ASSERT_EQ (ready, 1);
    if (ready != 1)
      return;
    CU_ASSERT_EQ_FATAL (dds_take (rd, &loan, &si, 1, 1), 1);
    const Space_simpletypes *sample = loan;
    for (size_t j = 0; j < 2; j++)
      if (si.valid_data && sample->l == samples[j].l && sample->s && strcmp (sample->s, samples[j].s) == 0)
        seen[j] = true;
    CU_ASSERT_EQ_FATAL (dds_return_loan (rd, &loan, 1), DDS_RETCODE_OK);
  }
  CU_ASSERT (seen[0] && seen[1]);
  CU_ASSERT_EQ (dds_wait_for_acks (wr, DDS_SECS (5)), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsrt_atomic_ld32 (&framing_errors), 0);
}

CU_Test (ddsc_tcp, async_reliable_write, .timeout = 20)
{
  tcp_test_run_config ("", &Space_simpletypes_desc, DDS_MSECS (10), do_async_reliable_write, NULL);
}

struct inject_arg {
  ddsrt_iovec_t data;
};

static void do_inject (dds_entity_t rd, dds_entity_t wr, void *varg)
{
  const struct inject_arg *arg = varg;
  struct ddsi_domaingv * const gvwr = get_domaingv (wr);

  // Find reader's proxy participant in writer's domain
  dds_guid_t rdguid;
  dds_get_guid (rd, &rdguid);
  ddsi_guid_t rdpp_guid = dds_guid_to_ddsi_guid (rdguid);
  rdpp_guid.entityid.u = DDSI_ENTITYID_PARTICIPANT;
  ddsi_thread_state_awake (ddsi_lookup_thread_state (), gvwr);
  struct ddsi_proxy_participant *rdproxypp = ddsi_entidx_lookup_proxy_participant_guid (gvwr->entity_index, &rdpp_guid);
  CU_ASSERT_NEQ_FATAL (rdproxypp, NULL);
  ddsi_thread_state_asleep (ddsi_lookup_thread_state ());
  // ... because we need the address
  ddsi_xlocator_t xloc;
  ddsi_addrset_any_uc (rdproxypp->as_default, &xloc);

  // Make writer's domain mute so we can inject garbage in the TCP connection without
  // interfering with RTPS messages being sent in the background
  dds_domain_set_deafmute (wr, false, true, DDS_INFINITY);

  DDSI_DECL_TRAN_WRITE_MSGFRAGS_PTR(mf, 1);
  mf->niov = 1;
  mf->iov[0] = arg->data;
  ddsi_conn_write (xloc.conn, &xloc.c, mf, 0, NULL);

  // logger should
  dds_domainid_t rd_domain_id;
  dds_return_t rc;
  rc = dds_get_domainid (rd, &rd_domain_id);
  CU_ASSERT_EQ_FATAL (rc, 0);
  while (ddsrt_atomic_ld32 (&framing_errors) == 0)
    dds_sleepfor (DDS_MSECS (10));
  CU_ASSERT_EQ_FATAL (ddsrt_atomic_ld32 (&framing_errors), (1u << rd_domain_id));
}

CU_Test (ddsc_tcp, inject_wrong_smid)
{
  unsigned char msg[] = {
    'R', 'T', 'P', 'S', /* version (don't care): */ 2,5,
    /* vendor id (don't care, 1.16 = Cyclone */ 1,16,
    /* GUID prefix (don't care) */ 1,16,3,4, 5,6,7,8, 9,10,11,12,
    /* SMID_ADLINK_MSG_LEN, big-endian, 4 octets-to-next-header */ 130,0,0,4,
    /* fake length */ 0x0,0x0,0x0,0x20
  };
  struct inject_arg arg = {
    .data = {
      .iov_len = 28,
      .iov_base = msg
    }
  };
  do_tcp (do_inject, &arg);
}

CU_Test (ddsc_tcp, inject_short_length)
{
  unsigned char msg[] = {
    'R', 'T', 'P', 'S', /* version (don't care): */ 2,5,
    /* vendor id (don't care, 1.16 = Cyclone */ 1,16,
    /* GUID prefix (don't care) */ 1,16,3,4, 5,6,7,8, 9,10,11,12,
    /* SMID_ADLINK_MSG_LEN, big-endian, 4 octets-to-next-header */ 129,0,0,4,
    /* fake length */ 0x0,0x0,0x0,0x3
  };
  struct inject_arg arg = {
    .data = {
      .iov_len = 28,
      .iov_base = msg
    }
  };
  do_tcp (do_inject, &arg);
}

CU_Test (ddsc_tcp, inject_oversize_length)
{
  unsigned char msg[] = {
    'R', 'T', 'P', 'S', /* version (don't care): */ 2,5,
    /* vendor id (don't care, 1.16 = Cyclone */ 1,16,
    /* GUID prefix (don't care) */ 1,16,3,4, 5,6,7,8, 9,10,11,12,
    /* SMID_ADLINK_MSG_LEN, big-endian, 4 octets-to-next-header */ 129,0,0,4,
    /* fake length */ 0x33,0x44,0x55,0x66
  };
  struct inject_arg arg = {
    .data = {
      .iov_len = 28,
      .iov_base = msg
    }
  };
  do_tcp (do_inject, &arg);
}

bool tcp_test_wait_for_proxy (struct ddsi_domaingv *gv, const ddsi_guid_t *guid, bool present)
{
  struct ddsi_thread_state * const thrst = ddsi_lookup_thread_state ();
  const dds_time_t deadline = dds_time () + DDS_SECS (5);
  do {
    ddsi_thread_state_awake (thrst, gv);
    const bool found = ddsi_entidx_lookup_proxy_participant_guid (gv->entity_index, guid) != NULL;
    ddsi_thread_state_asleep (thrst);
    if (found == present)
      return true;
    dds_sleepfor (DDS_MSECS (10));
  } while (dds_time () < deadline);
  return false;
}

struct extra_stream_arg {
  struct ddsi_domaingv *gv;
  ddsi_guid_t guid;
  ddsrt_atomic_uint32_t result;
};

static void check_extra_stream (void *arg)
{
  struct extra_stream_arg * const a = arg;
  struct ddsi_proxy_participant *pp = ddsi_entidx_lookup_proxy_participant_guid (a->gv->entity_index, &a->guid);
  bool retained = false;
  if (pp)
  {
    /* Record duplicate announcements on a second stream, then close that stream.
       The original stream must still own the discovery association. */
    const ddsi_conn_id_t id = { ddsi_iid_gen () };
    const ddsi_locator_t src = ddsi_proxy_participant_as_tcp (pp)->source_route;
    ddsi_proxy_participant_note_connection (pp, id, &src);
    ddsi_proxy_participant_note_connection (pp, id, &src);
    ddsi_purge_proxy_participants (a->gv, id);
    retained = ddsi_entidx_lookup_proxy_participant_guid (a->gv->entity_index, &a->guid) == pp;
  }
  ddsrt_atomic_st32 (&a->result, retained ? 1 : 2);
}

static void check_close_source_route (void *arg)
{
  struct extra_stream_arg * const a = arg;
  struct ddsi_proxy_participant *pp = ddsi_entidx_lookup_proxy_participant_guid (a->gv->entity_index, &a->guid);
  uint32_t result = 2;
  if (pp)
  {
    /* Another stream carrying SPDP for the same peer. Use the existing return
       address so that the real stream remains the transport for the test. */
    struct ddsi_tcp_proxy_participant * const tcp = ddsi_proxy_participant_as_tcp (pp);
    const ddsi_conn_id_t route = tcp->source_route_conn_id;
    const ddsi_locator_t src = tcp->source_route;
    const ddsi_conn_id_t other = { ddsi_iid_gen () };
    if (route.v != 0 && ddsi_proxy_participant_note_connection (pp, other, &src))
    {
      /* Closing the stream providing the return route must move the route,
         not delete a participant that is still reachable over the other. */
      ddsi_purge_proxy_participants (a->gv, route);
      if (ddsi_entidx_lookup_proxy_participant_guid (a->gv->entity_index, &a->guid) != pp)
        result = 3;
      else if (tcp->source_route_conn_id.v != other.v || ddsi_proxy_participant_has_connection (pp, route))
        result = 4;
      else
      {
        /* Restore the real stream for the remainder of the test. */
        (void) ddsi_proxy_participant_note_connection (pp, route, &src);
        ddsi_proxy_participant_move_source_route (tcp, route, &src);
        ddsi_purge_proxy_participants (a->gv, other);
        result = (ddsi_entidx_lookup_proxy_participant_guid (a->gv->entity_index, &a->guid) == pp &&
                  tcp->source_route_conn_id.v == route.v) ? 1 : 5;
      }
    }
  }
  ddsrt_atomic_st32 (&a->result, result);
}

static void check_source_route_failover (dds_entity_t rd, dds_entity_t wr, void *arg)
{
  (void) arg;
  /* The writer's domain accepted the reader's stream, so it uses its source
     address as the return route. */
  struct ddsi_domaingv * const gv = get_domaingv (wr);
  dds_guid_t guid;
  CU_ASSERT_EQ_FATAL (dds_get_guid (dds_get_participant (rd), &guid), DDS_RETCODE_OK);
  struct extra_stream_arg extra = { .gv = gv, .guid = dds_guid_to_ddsi_guid (guid) };
  ddsi_dqueue_enqueue_callback (gv->builtins_dqueue, check_close_source_route, &extra);
  while (ddsrt_atomic_ld32 (&extra.result) == 0)
    dds_sleepfor (DDS_MSECS (1));
  CU_ASSERT_EQ (ddsrt_atomic_ld32 (&extra.result), 1);
  tcp_test_basic_write (rd, wr, NULL);
}

CU_Test (ddsc_tcp, source_route_failover, .timeout = 20)
{
  do_tcp (check_source_route_failover, NULL);
}

static bool route_moved_to (struct ddsi_tcp_proxy_participant *tcp, const ddsi_locator_t *old, const ddsi_locator_t *src)
{
  struct ddsi_proxy_participant * const pp = &tcp->base;
  ddsi_xlocator_t meta;
  ddsi_addrset_any_uc (pp->as_meta, &meta);
  if (ddsi_compare_locators (&tcp->source_route, src) != 0 || ddsi_compare_locators (&meta.c, src) != 0)
    return false;
  ddsrt_mutex_lock (&pp->e.lock);
  ddsrt_mutex_lock (&tcp->source_route_lock);
  uint32_t nold = 0, nnew = 0;
  for (const struct ddsi_proxy_endpoint_common *c = pp->endpoints; c; c = c->next_ep)
  {
    nold += ddsi_compare_locators (&c->loc_uc.c, old) == 0;
    nnew += ddsi_compare_locators (&c->loc_uc.c, src) == 0;
  }
  ddsrt_mutex_unlock (&tcp->source_route_lock);
  ddsrt_mutex_unlock (&pp->e.lock);
  return nold == 0 && nnew > 0;
}

static void check_route_host (void *arg)
{
  struct extra_stream_arg * const a = arg;
  struct ddsi_proxy_participant *pp = ddsi_entidx_lookup_proxy_participant_guid (a->gv->entity_index, &a->guid);
  uint32_t result = 2;
  if (pp)
  {
    struct ddsi_tcp_proxy_participant * const tcp = ddsi_proxy_participant_as_tcp (pp);
    const ddsi_conn_id_t route = tcp->source_route_conn_id;
    const ddsi_locator_t src = tcp->source_route;
    /* Another stream from the same host, and one from another host that has
       replayed the participant's SPDP. Neither address is ever dialed: return
       routes only use existing streams. */
    ddsi_locator_t alias = src, foreign = src;
    alias.port = (src.port == 1) ? 2 : src.port - 1;
    foreign.address[15] ^= 1;
    const ddsi_conn_id_t alias_id = { ddsi_iid_gen () }, foreign_id = { ddsi_iid_gen () };
    if (route.v != 0 &&
        ddsi_proxy_participant_note_connection (pp, alias_id, &alias) &&
        ddsi_proxy_participant_note_connection (pp, foreign_id, &foreign))
    {
      /* The foreign stream was noted last, so it is the first candidate when
         the route closes. The route must nonetheless stay on the same host. */
      ddsi_purge_proxy_participants (a->gv, route);
      if (ddsi_entidx_lookup_proxy_participant_guid (a->gv->entity_index, &a->guid) != pp)
        result = 3;
      else if (tcp->source_route_conn_id.v != alias_id.v)
        result = 4;
      else if (!route_moved_to (tcp, &src, &alias))
        result = 5;
      else
      {
        /* With only the other host left, the participant is gone. */
        ddsi_purge_proxy_participants (a->gv, alias_id);
        result = ddsi_entidx_lookup_proxy_participant_guid (a->gv->entity_index, &a->guid) == NULL ? 1 : 6;
      }
    }
  }
  ddsrt_atomic_st32 (&a->result, result);
}

static void check_source_route_host (dds_entity_t rd, dds_entity_t wr, void *arg)
{
  (void) arg;
  /* Use a separate client: the test deletes its proxy participant. */
  struct ddsi_domaingv * const gv = get_domaingv (wr);
  char peer[DDSI_LOCSTRLEN];
  char *config;
  (void) ddsrt_asprintf (&config,
    "<General><Transport>tcp</Transport><Interfaces><NetworkInterface address=\"127.0.0.1\"/>"
    "</Interfaces></General><Discovery><ExternalDomainId>0</ExternalDomainId><Tag>${CYCLONEDDS_PID}</Tag>"
    "<Peers><Peer address=\"%s\"/></Peers></Discovery><TCP><Port>-1</Port></TCP>",
    ddsi_locator_to_string (peer, sizeof (peer), &gv->loc_meta_uc));
  const dds_entity_t domain = dds_create_domain (2, config);
  ddsrt_free (config);
  CU_ASSERT_GT_FATAL (domain, 0);
  const dds_entity_t pp = dds_create_participant (2, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp, 0);
  dds_guid_t guid;
  CU_ASSERT_EQ_FATAL (dds_get_guid (pp, &guid), DDS_RETCODE_OK);
  const ddsi_guid_t ddsi_guid = dds_guid_to_ddsi_guid (guid);
  CU_ASSERT_FATAL (tcp_test_wait_for_proxy (gv, &ddsi_guid, true));
  struct extra_stream_arg extra = { .gv = gv, .guid = ddsi_guid };
  ddsi_dqueue_enqueue_callback (gv->builtins_dqueue, check_route_host, &extra);
  while (ddsrt_atomic_ld32 (&extra.result) == 0)
    dds_sleepfor (DDS_MSECS (1));
  CU_ASSERT_EQ (ddsrt_atomic_ld32 (&extra.result), 1);
  CU_ASSERT_EQ_FATAL (dds_delete (domain), DDS_RETCODE_OK);
  tcp_test_basic_write (rd, wr, NULL);
}

CU_Test (ddsc_tcp, source_route_stays_on_host, .timeout = 20)
{
  do_tcp (check_source_route_host, NULL);
}

static bool find_non_loopback_ipv4 (uint8_t addr[4])
{
  ddsrt_ifaddrs_t *ifa_root;
  if (ddsrt_getifaddrs (&ifa_root, (const int[]) { AF_INET, DDSRT_AF_TERM }) != DDS_RETCODE_OK)
    return false;
  bool found = false;
  for (const ddsrt_ifaddrs_t *ifa = ifa_root; ifa && !found; ifa = ifa->next)
  {
    if (ifa->addr == NULL || ifa->addr->sa_family != AF_INET || (ifa->flags & IFF_LOOPBACK) || !(ifa->flags & IFF_UP))
      continue;
    memcpy (addr, &((const struct sockaddr_in *) ifa->addr)->sin_addr, 4);
    found = true;
  }
  ddsrt_freeifaddrs (ifa_root);
  return found;
}

/* A firewall or sandbox may drop connections to the host's own non-loopback
   address, and then there is no way of creating a stream from it. */
static bool can_connect_to (const uint8_t addr[4])
{
  struct sockaddr_in sa = { .sin_family = AF_INET, .sin_addr.s_addr = htonl (INADDR_ANY) };
  socklen_t len = sizeof (sa);
  ddsrt_socket_t listener, client;
  CU_ASSERT_EQ_FATAL (ddsrt_socket (&listener, AF_INET, SOCK_STREAM, 0), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsrt_bind (listener, (struct sockaddr *) &sa, len), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsrt_listen (listener, 1), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsrt_getsockname (listener, (struct sockaddr *) &sa, &len), DDS_RETCODE_OK);
  memcpy (&sa.sin_addr, addr, 4);
  CU_ASSERT_EQ_FATAL (ddsrt_socket (&client, AF_INET, SOCK_STREAM, 0), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsrt_setsocknonblocking (client, true), DDS_RETCODE_OK);
  dds_return_t rc = ddsrt_connect (client, (struct sockaddr *) &sa, sizeof (sa));
  if (rc == DDS_RETCODE_IN_PROGRESS || rc == DDS_RETCODE_TRY_AGAIN)
  {
    /* The connection is established once the listener has it queued. */
    fd_set rdset;
    FD_ZERO (&rdset);
    FD_SET (listener, &rdset);
    rc = ddsrt_select ((int32_t) listener + 1, &rdset, NULL, NULL, DDS_SECS (1)) > 0 ? DDS_RETCODE_OK : DDS_RETCODE_TIMEOUT;
  }
  CU_ASSERT_EQ (ddsrt_close (client), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsrt_close (listener), DDS_RETCODE_OK);
  return rc == DDS_RETCODE_OK;
}

struct other_host_arg {
  struct ddsi_domaingv *gv;
  ddsi_guid_t guid;
  uint8_t other[4];
  ddsrt_atomic_uint32_t result;
};

enum other_host_result { OHR_PENDING = 1, OHR_KEPT, OHR_MOVED, OHR_GONE };

static void check_other_host_stream (void *arg)
{
  struct other_host_arg * const a = arg;
  struct ddsi_proxy_participant *pp = ddsi_entidx_lookup_proxy_participant_guid (a->gv->entity_index, &a->guid);
  enum other_host_result result = OHR_GONE;
  if (pp)
  {
    /* SPDP is handled on this queue: once the stream from the other address
       is listed, any move of the return route has happened as well. */
    struct ddsi_tcp_proxy_participant * const tcp = ddsi_proxy_participant_as_tcp (pp);
    bool seen = false;
    ddsrt_mutex_lock (&a->gv->participant_set_lock);
    for (const struct ddsi_spdp_connection *c = tcp->spdp_conns; c; c = c->next)
      seen = seen || memcmp (c->src.address + 12, a->other, 4) == 0;
    ddsrt_mutex_unlock (&a->gv->participant_set_lock);
    if (!seen)
      result = OHR_PENDING;
    else
      result = memcmp (tcp->source_route.address + 12, a->other, 4) == 0 ? OHR_MOVED : OHR_KEPT;
  }
  ddsrt_atomic_st32 (&a->result, result);
}

static void check_source_route_other_host (dds_entity_t rd, dds_entity_t wr, void *arg)
{
  (void) arg;
  /* The writer's domain listens on all addresses and has discovered the
     reader's participant over loopback. */
  struct ddsi_domaingv * const gvs = get_domaingv (wr);
  struct ddsi_domaingv * const gvc = get_domaingv (rd);
  dds_guid_t guid;
  CU_ASSERT_EQ_FATAL (dds_get_guid (dds_get_participant (rd), &guid), DDS_RETCODE_OK);
  struct other_host_arg check = { .gv = gvs, .guid = dds_guid_to_ddsi_guid (guid) };
  if (!find_non_loopback_ipv4 (check.other))
  {
    tprintf ("no non-loopback IPv4 interface, skipping\n");
    return;
  }
  if (!can_connect_to (check.other))
  {
    tprintf ("can't connect to %u.%u.%u.%u, skipping\n", check.other[0], check.other[1], check.other[2], check.other[3]);
    return;
  }

  /* Let the reader's domain also announce itself to the writer's listener at a
     non-loopback address. Its new stream then comes from that address: the
     same participant on a fresh stream from what looks like another host,
     just like SPDP that another host replays. */
  ddsi_xlocator_t other = { .conn = gvc->xmit_conns_meta[0], .c = gvs->loc_meta_uc };
  memcpy (other.c.address + 12, check.other, 4);
  struct ddsi_thread_state * const thrst = ddsi_lookup_thread_state ();
  ddsi_thread_state_awake (thrst, gvc);
  struct ddsi_participant *pp = ddsi_entidx_lookup_participant_guid (gvc->entity_index, &check.guid);
  CU_ASSERT_NEQ_FATAL (pp, NULL);
  CU_ASSERT_EQ_FATAL (ddsi_spdp_ref_locator (gvc->spdp_schedule, &other, false), DDS_RETCODE_OK);
  (void) ddsi_spdp_force_republish (gvc->spdp_schedule, pp, NULL);
  ddsi_thread_state_asleep (thrst);

  const dds_time_t deadline = dds_time () + DDS_SECS (5);
  uint32_t result;
  do {
    ddsrt_atomic_st32 (&check.result, 0);
    ddsi_dqueue_enqueue_callback (gvs->builtins_dqueue, check_other_host_stream, &check);
    while ((result = ddsrt_atomic_ld32 (&check.result)) == 0)
      dds_sleepfor (DDS_MSECS (1));
    if (result == OHR_PENDING)
      dds_sleepfor (DDS_MSECS (10));
  } while (result == OHR_PENDING && dds_time () < deadline);
  CU_ASSERT_EQ (result, OHR_KEPT);
  tcp_test_basic_write (rd, wr, NULL);
}

CU_Test (ddsc_tcp, source_route_ignores_other_host, .timeout = 20)
{
  do_tcp (check_source_route_other_host, NULL);
}

static void check_disconnect (dds_entity_t rd, dds_entity_t wr, void *arg)
{
  (void) arg;
  struct ddsi_domaingv * const gv = get_domaingv (wr);
  char peer[DDSI_LOCSTRLEN];
  char *config;
  (void) ddsrt_asprintf (&config,
    "<General><Transport>tcp</Transport><Interfaces><NetworkInterface address=\"127.0.0.1\"/>"
    "</Interfaces></General><Discovery><ExternalDomainId>0</ExternalDomainId><Tag>${CYCLONEDDS_PID}</Tag>"
    "<LeaseDuration>120 s</LeaseDuration><Peers><Peer address=\"%s\"/></Peers></Discovery><TCP><Port>-1</Port></TCP>",
    ddsi_locator_to_string (peer, sizeof (peer), &gv->loc_meta_uc));
  const dds_entity_t domain = dds_create_domain (2, config);
  ddsrt_free (config);
  CU_ASSERT_GT_FATAL (domain, 0);
  const dds_entity_t pp = dds_create_participant (2, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp, 0);
  dds_guid_t guid;
  CU_ASSERT_EQ_FATAL (dds_get_guid (pp, &guid), DDS_RETCODE_OK);
  const ddsi_guid_t ddsi_guid = dds_guid_to_ddsi_guid (guid);
  CU_ASSERT_FATAL (tcp_test_wait_for_proxy (gv, &ddsi_guid, true));
  struct extra_stream_arg extra = { .gv = gv, .guid = ddsi_guid };
  ddsi_dqueue_enqueue_callback (gv->builtins_dqueue, check_extra_stream, &extra);
  while (ddsrt_atomic_ld32 (&extra.result) == 0)
    dds_sleepfor (DDS_MSECS (1));
  CU_ASSERT_EQ_FATAL (ddsrt_atomic_ld32 (&extra.result), 1);

  /* Suppress the SPDP dispose. Closing the stream must remove this participant
     before its lease expires, while the other client's stream remains usable. */
  CU_ASSERT_EQ_FATAL (dds_domain_set_deafmute (domain, false, true, DDS_INFINITY), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_delete (domain), DDS_RETCODE_OK);
  CU_ASSERT (tcp_test_wait_for_proxy (gv, &ddsi_guid, false));
  tcp_test_basic_write (rd, wr, NULL);
}

CU_Test (ddsc_tcp, prune_disconnected_peer, .timeout = 30)
{
  do_tcp (check_disconnect, NULL);
}

static void check_endpoint_listener (dds_entity_t rd, dds_entity_t wr, void *arg)
{
  (void) arg;
  const dds_entity_t endpoints[] = { wr, rd };
  for (size_t i = 0; i < 2; i++)
  {
    struct ddsi_domaingv *gv = get_domaingv (endpoints[i]);
    dds_guid_t guid;
    CU_ASSERT_EQ_FATAL (dds_get_guid (dds_get_participant (endpoints[1 - i]), &guid), DDS_RETCODE_OK);
    const ddsi_guid_t remote = dds_guid_to_ddsi_guid (guid);
    struct ddsi_thread_state *thrst = ddsi_lookup_thread_state ();
    ddsi_thread_state_awake (thrst, gv);
    struct ddsi_proxy_participant *pp = ddsi_entidx_lookup_proxy_participant_guid (gv->entity_index, &remote);
    CU_ASSERT_NEQ_FATAL (pp, NULL);
    const struct ddsi_tcp_proxy_participant *tcp = ddsi_proxy_participant_as_tcp (pp);
    const ddsi_conn_id_t id = tcp->source_route_conn_id;
    const ddsi_locator_t src = tcp->source_route;
    ddsi_thread_state_asleep (thrst);

    struct ddsi_locators_one meta = { .loc = src }, ep = { .loc = src };
    const ddsi_locators_t listeners = { .n = 1, .first = &meta, .last = &meta };
    const ddsi_locators_t destinations = { .n = 1, .first = &ep, .last = &ep };
    meta.loc.port = src.port == 7400 ? 7401 : 7400;
    ep.loc.port = src.port == 7500 ? 7501 : 7500;
    CU_ASSERT (!ddsi_use_tcp_return_path (gv, id, &src, &destinations, &listeners));
    ep.loc.port = meta.loc.port;
    /* Only the accepting side can have observed an ephemeral client port. */
    CU_ASSERT_EQ (ddsi_use_tcp_return_path (gv, id, &src, &destinations, &listeners), i == 0);
    CU_ASSERT_EQ (ddsi_use_tcp_return_path (gv, id, &src, &listeners, &listeners), i == 0);
    ep.loc.address[15] = 2;
    CU_ASSERT (!ddsi_use_tcp_return_path (gv, id, &src, &destinations, &listeners));
    ep.loc = src;
    CU_ASSERT (ddsi_use_tcp_return_path (gv, id, &src, &destinations, NULL));
  }
}

CU_Test (ddsc_tcp, preserve_endpoint_listener, .timeout = 20)
{
  do_tcp (check_endpoint_listener, NULL);
}
