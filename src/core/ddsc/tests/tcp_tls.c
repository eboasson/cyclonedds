// Copyright(c) 2025 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "dds/ddsrt/heap.h"
#include "dds/ddsrt/io.h"
#include "dds/ddsi/ddsi_entity_index.h"
#include "dds/ddsi/ddsi_protocol.h"
#include "dds/ddsi/ddsi_proxy_participant.h"
#include "dds/ddsi/ddsi_thread.h"
#include "dds__guid.h"
#include "ddsi__addrset.h"
#include "ddsi__tran.h"
#include "test_common.h"
#include "tcp_test.h"

#define TLS_TEST_OPTIONS "<SSL><Enable>true</Enable><KeystoreFile>" TCP_TEST_KEYSTORE "</KeystoreFile></SSL>"

CU_Test (ddsc_tcp, tls_mutual_auth, .timeout = 20)
{
  tcp_test_run_config (TLS_TEST_OPTIONS, &Space_Type1_desc, 0, tcp_test_basic_write, NULL);
}

static dds_entity_t create_tls_domain (dds_domainid_t id, const char *peers, const char *suite)
{
  char *config;
  (void) ddsrt_asprintf (&config,
    "<General><Transport>tcp</Transport><Interfaces><NetworkInterface address=\"127.0.0.1\"/>"
    "</Interfaces></General><Discovery><ExternalDomainId>0</ExternalDomainId>"
    "<Tag>${CYCLONEDDS_PID}</Tag><Peers AddLocalhost=\"false\">%s</Peers></Discovery>"
    "<TCP><Port>%d</Port></TCP><SSL><Enable>true</Enable><KeystoreFile>" TCP_TEST_KEYSTORE
    "</KeystoreFile><MinimumTLSVersion>1.3</MinimumTLSVersion><CipherSuites>%s</CipherSuites></SSL>",
    peers, id == 0 ? 0 : -1, suite);
  const dds_entity_t dom = dds_create_domain (id, config);
  ddsrt_free (config);
  return dom;
}

static void record_tls_rejection (void *arg, const dds_log_data_t *data)
{
  if (data->domid == 0 && strstr (data->message, "no shared cipher") != NULL)
    ddsrt_atomic_st32 (arg, 1);
}

CU_Test (ddsc_tcp, tls_domain_policies, .timeout = 25)
{
  const char * const suite = "TLS_AES_128_GCM_SHA256";
  const dds_entity_t server = create_tls_domain (0, "", suite);
  CU_ASSERT_GT_FATAL (server, 0);
  const dds_entity_t pub = dds_create_participant (0, NULL, NULL);
  CU_ASSERT_GT_FATAL (pub, 0);
  char loc[DDSI_LOCSTRLEN], peer[DDSI_LOCSTRLEN + 20];
  (void) snprintf (peer, sizeof (peer), "<Peer Address=\"%s\"/>",
                   ddsi_locator_to_string (loc, sizeof (loc), &get_domaingv (server)->loc_meta_uc));

  /* Wait for an actual rejection on the server before starting the compatible peer. */
  ddsrt_atomic_uint32_t rejected = DDSRT_ATOMIC_UINT32_INIT (0);
  dds_set_log_sink (record_tls_rejection, &rejected);
  const dds_entity_t incompatible = create_tls_domain (1, peer, "TLS_AES_256_GCM_SHA384");
  const dds_entity_t badpp = incompatible > 0 ? dds_create_participant (1, NULL, NULL) : incompatible;
  const ddsrt_mtime_t deadline = ddsrt_mtime_add_duration (ddsrt_time_monotonic (), DDS_SECS (5));
  while (badpp > 0 && !ddsrt_atomic_ld32 (&rejected) && ddsrt_time_monotonic ().v < deadline.v)
    dds_sleepfor (DDS_MSECS (10));
  dds_set_log_sink (NULL, NULL);
  CU_ASSERT_GT_FATAL (badpp, 0);
  CU_ASSERT_EQ (ddsrt_atomic_ld32 (&rejected), 1);

  const dds_entity_t compatible = create_tls_domain (2, peer, suite);
  CU_ASSERT_GT_FATAL (compatible, 0);
  const dds_entity_t sub = dds_create_participant (2, NULL, NULL);
  CU_ASSERT_GT_FATAL (sub, 0);
  const char * const name = "tcp_tls_domain_policies";
  const dds_entity_t tp_pub = dds_create_topic (pub, &Space_Type1_desc, name, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp_pub, 0);
  const dds_entity_t tp_sub = dds_create_topic (sub, &Space_Type1_desc, name, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp_sub, 0);
  const dds_entity_t wr = dds_create_writer (pub, tp_pub, NULL, NULL);
  CU_ASSERT_GT_FATAL (wr, 0);
  const dds_entity_t rd = dds_create_reader (sub, tp_sub, NULL, NULL);
  CU_ASSERT_GT_FATAL (rd, 0);
  sync_reader_writer (sub, rd, pub, wr);
  tcp_test_basic_write (rd, wr, NULL);

  CU_ASSERT_EQ (dds_delete (compatible), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_delete (incompatible), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_delete (server), DDS_RETCODE_OK);
}

CU_Test (ddsc_tcp, tls_connect_timeout, .timeout = 10)
{
  ddsrt_socket_t listener;
  uint32_t port;
  tcp_test_bind_loopback_socket (&listener, &port);
  CU_ASSERT_EQ_FATAL (ddsrt_listen (listener, 1), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsrt_setsocknonblocking (listener, true), DDS_RETCODE_OK);
  const dds_entity_t domain = tcp_test_create_isolated_domain (0, -1, "500 ms", TLS_TEST_OPTIONS);
  CU_ASSERT_GT_FATAL (domain, 0);
  struct ddsi_domaingv * const gv = get_domaingv (domain);
  ddsi_locator_t peer = gv->interfaces[0].loc;
  peer.port = port;

  /* Withhold the TLS response and observe expiry on the peer socket. Repeat
     on the same locator to check that a timed out attempt can be retried. */
  for (int i = 0; i < 2; i++)
  {
    const ddsrt_mtime_t start = ddsrt_time_monotonic ();
    size_t n = SIZE_MAX;
    ddsrt_socket_t stream;
    for (;;)
    {
      const dds_return_t wr = tcp_test_write_byte (gv, &peer, 'A', 0, &n);
      CU_ASSERT_FATAL (wr == DDS_RETCODE_TRY_AGAIN || wr == DDS_RETCODE_NO_CONNECTION);
      CU_ASSERT_EQ (n, 0);
      const dds_return_t rc = ddsrt_accept (listener, NULL, NULL, &stream);
      if (rc == DDS_RETCODE_OK)
        break;
      CU_ASSERT_EQ_FATAL (rc, DDS_RETCODE_TRY_AGAIN);
      dds_sleepfor (DDS_MSECS (10));
    }
    CU_ASSERT_EQ_FATAL (ddsrt_setsocknonblocking (stream, false), DDS_RETCODE_OK);
    char buf[1024];
    size_t received = 0;
    do {
      CU_ASSERT_EQ_FATAL (ddsrt_recv (stream, buf, sizeof (buf), 0, &n), DDS_RETCODE_OK);
      received += n;
    } while (n != 0);
    CU_ASSERT_GT (received, 0);
    CU_ASSERT_GEQ (ddsrt_time_monotonic ().v - start.v, DDS_MSECS (500));
    CU_ASSERT_EQ (ddsrt_close (stream), DDS_RETCODE_OK);
  }
  CU_ASSERT_EQ (dds_delete (domain), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsrt_close (listener), DDS_RETCODE_OK);
}

struct duplex_writer {
  ddsi_xlocator_t peer;
  ddsrt_atomic_uint32_t *ready;
};

static uint32_t write_tls_frames (void *arg)
{
  struct duplex_writer *wr = arg;
  /* A maximal RTPS frame spanning four TLS records, consisting entirely of
     PAD after the length submessage. The wire length is big endian. */
  unsigned char *frame = ddsrt_calloc (1, 65536);
  const unsigned char hdr[] = {
    'R','T','P','S', 2,3, 1,16, 0,0,0,0, 0,0,0,0, 0,0,0,0,
    DDSI_RTPS_SMID_ADLINK_MSG_LEN, 0,0,4, 0,1,0,0, DDSI_RTPS_SMID_PAD, 0,0,0
  };
  memcpy (frame, hdr, sizeof (hdr));
  DDSI_DECL_CONST_TRAN_WRITE_MSGFRAGS_PTR (msg, ((ddsrt_iovec_t){ .iov_base = frame, .iov_len = 65536 }));
  ddsrt_atomic_inc32 (wr->ready);
  while (ddsrt_atomic_ld32 (wr->ready) != 2)
    dds_sleepfor (DDS_MSECS (1));
  uint32_t sent = 0;
  while (sent < 128)
  {
    size_t n;
    if (ddsi_conn_write (wr->peer.conn, &wr->peer.c, msg, DDSI_TRAN_NO_CONNECT, &n) != DDS_RETCODE_OK || n != 65536)
      break;
    sent++;
  }
  ddsrt_free (frame);
  return sent;
}

static void transfer_both_directions (dds_entity_t rd, dds_entity_t wr, void *arg)
{
  (void) arg;
  struct ddsi_domaingv *server = get_domaingv (wr);
  struct ddsi_domaingv *client = get_domaingv (rd);
  dds_guid_t guid;
  CU_ASSERT_EQ_FATAL (dds_get_guid (dds_get_participant (rd), &guid), DDS_RETCODE_OK);
  const ddsi_guid_t client_guid = dds_guid_to_ddsi_guid (guid);
  ddsrt_atomic_uint32_t ready = DDSRT_ATOMIC_UINT32_INIT (0);
  struct duplex_writer dirs[2] = {
    { .peer = { .conn = client->xmit_conns_meta[0], .c = server->loc_meta_uc }, .ready = &ready },
    { .ready = &ready }
  };
  struct ddsi_thread_state *thrst = ddsi_lookup_thread_state ();
  ddsi_thread_state_awake (thrst, server);
  struct ddsi_proxy_participant *pp = ddsi_entidx_lookup_proxy_participant_guid (server->entity_index, &client_guid);
  if (pp)
    ddsi_addrset_any_uc (pp->as_default, &dirs[1].peer);
  ddsi_thread_state_asleep (thrst);
  CU_ASSERT_NEQ_FATAL (dirs[1].peer.conn, NULL);
  ddsrt_threadattr_t attr;
  ddsrt_threadattr_init (&attr);
  ddsrt_thread_t other;
  CU_ASSERT_EQ_FATAL (ddsrt_thread_create (&other, "tls-writer", &attr, write_tls_frames, &dirs[0]), DDS_RETCODE_OK);
  uint32_t count = write_tls_frames (&dirs[1]);
  CU_ASSERT_EQ (count, 128);
  CU_ASSERT_EQ_FATAL (ddsrt_thread_join (other, &count), DDS_RETCODE_OK);
  CU_ASSERT_EQ (count, 128);
  tcp_test_basic_write (rd, wr, NULL);
}

CU_Test (ddsc_tcp, tls_bidirectional, .timeout = 30)
{
  tcp_test_run_config (TLS_TEST_OPTIONS, &Space_Type1_desc, 0, transfer_both_directions, NULL);
}

struct tls_frame_turns {
  ddsrt_atomic_uintptr_t accepted_socket;
  ddsrt_atomic_uint32_t warmed, a_frames, release_a, b_after;
};

static bool wait_for_frame_count (const ddsrt_atomic_uint32_t *count, uint32_t expected)
{
  const dds_time_t deadline = dds_time () + DDS_SECS (3);
  while (ddsrt_atomic_ld32 (count) < expected && dds_time () < deadline)
    dds_sleepfor (DDS_MSECS (1));
  return ddsrt_atomic_ld32 (count) >= expected;
}

static void trace_tls_frame_turns (void *arg, const dds_log_data_t *data)
{
  struct tls_frame_turns * const turns = arg;
  if (data->domid != 0)
    return;
  const char *accepted = strstr (data->message, "tcp accept new socket ");
  uintptr_t sock;
  if (accepted && sscanf (accepted, "tcp accept new socket %"SCNuPTR, &sock) == 1)
    ddsrt_atomic_stptr (&turns->accepted_socket, sock);
  else if (strstr (data->message, "HDR(cccccccc:cccccccc:cccccccc "))
    ddsrt_atomic_st32 (&turns->warmed, 1);
  else if (strstr (data->message, "HDR(aaaaaaaa:aaaaaaaa:aaaaaaaa "))
  {
    if (ddsrt_atomic_inc32_nv (&turns->a_frames) == 1)
      while (!ddsrt_atomic_ld32 (&turns->release_a))
        dds_sleepfor (DDS_MSECS (1));
  }
  else if (strstr (data->message, "HDR(bbbbbbbb:bbbbbbbb:bbbbbbbb "))
    ddsrt_atomic_st32 (&turns->b_after, ddsrt_atomic_ld32 (&turns->a_frames));
}

static bool write_tls_frames_once_ready (struct ddsi_domaingv *gv, const ddsi_locator_t *dst, unsigned char *frames, ddsrt_iov_len_t size)
{
  DDSI_DECL_CONST_TRAN_WRITE_MSGFRAGS_PTR (msg, ((ddsrt_iovec_t){ .iov_base = frames, .iov_len = size }));
  const dds_time_t deadline = dds_time () + DDS_SECS (3);
  size_t written;
  dds_return_t rc;
  while ((rc = ddsi_conn_write (gv->xmit_conns_meta[0], dst, msg, 0, &written)) == DDS_RETCODE_TRY_AGAIN && dds_time () < deadline)
    dds_sleepfor (DDS_MSECS (1));
  return rc == DDS_RETCODE_OK && written == size;
}

static bool tls_record_ready (ddsrt_socket_t sock)
{
  /* Observe the small application record on the receiver's socket without
     consuming it. A successful send alone cannot establish its arrival. */
  unsigned char record[256];
  const dds_time_t deadline = dds_time () + DDS_SECS (3);
  do {
    size_t n;
    const dds_return_t rc = ddsrt_recv (sock, record, sizeof (record), MSG_PEEK, &n);
    if (rc == DDS_RETCODE_OK && n >= 5 && n >= 5u + ((unsigned) record[3] << 8) + record[4])
      return true;
    if (rc != DDS_RETCODE_OK && rc != DDS_RETCODE_TRY_AGAIN && rc != DDS_RETCODE_INTERRUPTED)
      return false;
    dds_sleepfor (DDS_MSECS (1));
  } while (dds_time () < deadline);
  return false;
}

CU_Test (ddsc_tcp, tls_buffered_frame_turns, .timeout = 30)
{
  const dds_entity_t server = tcp_test_create_isolated_domain (0, 0, "2 s", TLS_TEST_OPTIONS
    "<Tracing><Category>tcp,trace</Category><OutputFile>stdout</OutputFile></Tracing>");
  const dds_entity_t a = tcp_test_create_isolated_domain (1, -1, "2 s", TLS_TEST_OPTIONS);
  const dds_entity_t b = tcp_test_create_isolated_domain (2, -1, "2 s", TLS_TEST_OPTIONS);
  CU_ASSERT_GT_FATAL (server, 0);
  CU_ASSERT_GT_FATAL (a, 0);
  CU_ASSERT_GT_FATAL (b, 0);
  const ddsi_locator_t * const dst = &get_domaingv (server)->loc_meta_uc;
  unsigned char frame[] = {
    'R','T','P','S', 2,3, 1,16, 0,0,0,0, 0,0,0,0, 0,0,0,0,
    DDSI_RTPS_SMID_ADLINK_MSG_LEN, 0,0,4, 0,0,0,32, DDSI_RTPS_SMID_PAD, 0,0,0
  };
  enum { nframes = 8 };
  unsigned char burst[nframes * sizeof (frame)];
  struct tls_frame_turns turns = { .accepted_socket = DDSRT_ATOMIC_UINTPTR_INIT ((uintptr_t) DDSRT_INVALID_SOCKET) };
  dds_set_trace_sink (trace_tls_frame_turns, &turns);

  /* Warm up B so that it is already registered when A's first frame pauses
     the receiver. There are no participants to generate unrelated traffic. */
  memset (frame + 8, 0xcc, 12);
  const bool warmed = write_tls_frames_once_ready (get_domaingv (b), dst, frame, sizeof (frame)) && wait_for_frame_count (&turns.warmed, 1);
  const ddsrt_socket_t b_sock = (ddsrt_socket_t) ddsrt_atomic_ldptr (&turns.accepted_socket);
  memset (frame + 8, 0xaa, 12);
  for (size_t i = 0; i < nframes; i++)
    memcpy (burst + i * sizeof (frame), frame, sizeof (frame));
  /* One TLS write puts all A frames in a single record. No more bytes will
     arrive on A to wake the receiver for its remaining plaintext. */
  const bool paused = warmed && write_tls_frames_once_ready (get_domaingv (a), dst, burst, sizeof (burst)) && wait_for_frame_count (&turns.a_frames, 1);
  memset (frame + 8, 0xbb, 12);
  const bool ready = paused && b_sock != DDSRT_INVALID_SOCKET && write_tls_frames_once_ready (get_domaingv (b), dst, frame, sizeof (frame)) && tls_record_ready (b_sock);
  ddsrt_atomic_st32 (&turns.release_a, 1);
  const bool completed = wait_for_frame_count (&turns.a_frames, nframes) && wait_for_frame_count (&turns.b_after, 1);
  dds_set_trace_sink (NULL, NULL);
  CU_ASSERT (warmed);
  CU_ASSERT (paused);
  CU_ASSERT (ready);
  CU_ASSERT (completed);
  CU_ASSERT_EQ (ddsrt_atomic_ld32 (&turns.a_frames), nframes);
  CU_ASSERT_EQ (ddsrt_atomic_ld32 (&turns.b_after), 1);
  CU_ASSERT_EQ (dds_delete (b), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_delete (a), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_delete (server), DDS_RETCODE_OK);
}

struct tls_abrupt_close {
  ddsrt_atomic_uintptr_t accepted_socket;
  ddsrt_atomic_uint32_t received, eof, ssl_errors, freed;
};

static void trace_tls_abrupt_close (void *arg, const dds_log_data_t *data)
{
  struct tls_abrupt_close * const st = arg;
  if (data->domid != 0)
    return;
  const char *accepted = strstr (data->message, "tcp accept new socket ");
  uintptr_t sock;
  if (accepted && sscanf (accepted, "tcp accept new socket %"SCNuPTR, &sock) == 1)
    ddsrt_atomic_stptr (&st->accepted_socket, sock);
  else if (strstr (data->message, "HDR(dddddddd:dddddddd:dddddddd "))
    ddsrt_atomic_st32 (&st->received, 1);
  else if (strstr (data->message, "peer closed without close_notify"))
    ddsrt_atomic_st32 (&st->eof, 1);
  else if ((data->priority & (DDS_LC_ERROR | DDS_LC_WARNING)) && strstr (data->message, "tcp/ssl "))
    ddsrt_atomic_inc32 (&st->ssl_errors);
  else if (strstr (data->message, "tcp free server connection"))
    ddsrt_atomic_st32 (&st->freed, 1);
}

CU_Test (ddsc_tcp, tls_close_without_notify, .timeout = 20)
{
  /* An endpoint that retires a stream while a writer holds it closes the
     socket without sending close_notify. The other side must treat that as
     the end of the stream rather than as a TLS failure. */
  struct tls_abrupt_close st = { .accepted_socket = DDSRT_ATOMIC_UINTPTR_INIT ((uintptr_t) DDSRT_INVALID_SOCKET) };
  dds_set_trace_sink (trace_tls_abrupt_close, &st);
  dds_set_log_sink (trace_tls_abrupt_close, &st);
  const dds_entity_t server = tcp_test_create_isolated_domain (0, 0, "2 s", TLS_TEST_OPTIONS
    "<Tracing><Category>tcp,trace</Category><OutputFile>stdout</OutputFile></Tracing>");
  const dds_entity_t client = tcp_test_create_isolated_domain (1, -1, "2 s", TLS_TEST_OPTIONS);
  CU_ASSERT_GT_FATAL (server, 0);
  CU_ASSERT_GT_FATAL (client, 0);
  unsigned char frame[] = {
    'R','T','P','S', 2,3, 1,16, 0xdd,0xdd,0xdd,0xdd, 0xdd,0xdd,0xdd,0xdd, 0xdd,0xdd,0xdd,0xdd,
    DDSI_RTPS_SMID_ADLINK_MSG_LEN, 0,0,4, 0,0,0,32, DDSI_RTPS_SMID_PAD, 0,0,0
  };
  const bool received = write_tls_frames_once_ready (get_domaingv (client), &get_domaingv (server)->loc_meta_uc, frame, sizeof (frame)) &&
    wait_for_frame_count (&st.received, 1);
  const ddsrt_socket_t sock = (ddsrt_socket_t) ddsrt_atomic_ldptr (&st.accepted_socket);
  CU_ASSERT_FATAL (received);
  CU_ASSERT_NEQ_FATAL (sock, DDSRT_INVALID_SOCKET);
  /* End the stream underneath the server's TLS session: its next read sees
     EOF without close_notify, as it would after the client's abrupt close. */
  CU_ASSERT_EQ_FATAL (ddsrt_shutdown (sock, DDSRT_SHUTDOWN_READ_WRITE), DDS_RETCODE_OK);
  const bool freed = wait_for_frame_count (&st.freed, 1);
  dds_set_trace_sink (NULL, NULL);
  dds_set_log_sink (NULL, NULL);
  CU_ASSERT (freed);
  CU_ASSERT_EQ (ddsrt_atomic_ld32 (&st.eof), 1);
  CU_ASSERT_EQ (ddsrt_atomic_ld32 (&st.ssl_errors), 0);
  CU_ASSERT_EQ (dds_delete (client), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_delete (server), DDS_RETCODE_OK);
}

struct tls_backpressure {
  ddsrt_atomic_uint32_t accepted_port, warmed, paused, release, client_got, client_freed, progress;
  struct ddsi_domaingv *client;
  ddsi_locator_t server_loc;
};

static void trace_tls_backpressure (void *arg, const dds_log_data_t *data)
{
  struct tls_backpressure * const st = arg;
  if (data->domid == 1)
  {
    if (strstr (data->message, "HDR(ffffffff:ffffffff:ffffffff "))
      ddsrt_atomic_st32 (&st->client_got, 1);
    else if (strstr (data->message, "tcp free client connection"))
      ddsrt_atomic_st32 (&st->client_freed, 1);
    return;
  }
  if (data->domid != 0)
    return;
  const char *accepted = strstr (data->message, "tcp accept new socket ");
  const char *from = accepted ? strstr (accepted, " from tcp/127.0.0.1:") : NULL;
  unsigned port;
  if (from && sscanf (from, " from tcp/127.0.0.1:%u", &port) == 1)
    ddsrt_atomic_st32 (&st->accepted_port, port);
  else if (strstr (data->message, "HDR(cccccccc:cccccccc:cccccccc "))
    ddsrt_atomic_st32 (&st->warmed, 1);
  else if (strstr (data->message, "HDR(eeeeeeee:eeeeeeee:eeeeeeee "))
  {
    /* Stop the server's receive thread, so that the client's writes back up. */
    ddsrt_atomic_st32 (&st->paused, 1);
    while (!ddsrt_atomic_ld32 (&st->release))
      dds_sleepfor (DDS_MSECS (1));
  }
}

#define TLS_BACKPRESSURE_FRAMES 1024

static uint32_t write_until_backpressure (void *arg)
{
  struct tls_backpressure * const st = arg;
  unsigned char *frame = ddsrt_calloc (1, 65536);
  const unsigned char hdr[] = {
    'R','T','P','S', 2,3, 1,16, 0,0,0,0, 0,0,0,0, 0,0,0,0,
    DDSI_RTPS_SMID_ADLINK_MSG_LEN, 0,0,4, 0,1,0,0, DDSI_RTPS_SMID_PAD, 0,0,0
  };
  memcpy (frame, hdr, sizeof (hdr));
  DDSI_DECL_CONST_TRAN_WRITE_MSGFRAGS_PTR (msg, ((ddsrt_iovec_t){ .iov_base = frame, .iov_len = 65536 }));
  uint32_t sent = 0;
  size_t n;
  while (sent < TLS_BACKPRESSURE_FRAMES && ddsi_conn_write (st->client->xmit_conns_meta[0], &st->server_loc, msg, DDSI_TRAN_NO_CONNECT, &n) == DDS_RETCODE_OK && n == 65536)
    ddsrt_atomic_st32 (&st->progress, ++sent);
  ddsrt_free (frame);
  return sent;
}

CU_Test (ddsc_tcp, tls_read_under_write_backpressure, .timeout = 30)
{
  /* A writer waiting for the socket leaves ciphertext buffered in the TLS
     session. The read timeout only bounds incomplete frames, so this must not
     cause the reader to drop a stream on which complete frames arrive. */
  struct tls_backpressure st;
  memset (&st, 0, sizeof (st));
  dds_set_trace_sink (trace_tls_backpressure, &st);
  const dds_entity_t server = tcp_test_create_isolated_domain (0, 0, "2 s", TLS_TEST_OPTIONS
    "<Tracing><Category>tcp,trace</Category><OutputFile>stdout</OutputFile></Tracing>");
  const dds_entity_t client = tcp_test_create_isolated_domain (1, -1, "2 s", TLS_TEST_OPTIONS
    "<TCP><ReadTimeout>300 ms</ReadTimeout><WriteTimeout>10 s</WriteTimeout></TCP>"
    "<Tracing><Category>tcp,trace</Category><OutputFile>stdout</OutputFile></Tracing>");
  CU_ASSERT_GT_FATAL (server, 0);
  CU_ASSERT_GT_FATAL (client, 0);
  struct ddsi_domaingv * const sgv = get_domaingv (server);
  st.client = get_domaingv (client);
  st.server_loc = sgv->loc_meta_uc;
  unsigned char frame[] = {
    'R','T','P','S', 2,3, 1,16, 0,0,0,0, 0,0,0,0, 0,0,0,0,
    DDSI_RTPS_SMID_ADLINK_MSG_LEN, 0,0,4, 0,0,0,32, DDSI_RTPS_SMID_PAD, 0,0,0
  };
  memset (frame + 8, 0xcc, 12);
  const bool warmed = write_tls_frames_once_ready (st.client, &st.server_loc, frame, sizeof (frame)) && wait_for_frame_count (&st.warmed, 1);
  CU_ASSERT_FATAL (warmed);
  CU_ASSERT_NEQ_FATAL (ddsrt_atomic_ld32 (&st.accepted_port), 0);
  memset (frame + 8, 0xee, 12);
  const bool paused = write_tls_frames_once_ready (st.client, &st.server_loc, frame, sizeof (frame)) && wait_for_frame_count (&st.paused, 1);
  CU_ASSERT_FATAL (paused);

  ddsrt_threadattr_t attr;
  ddsrt_threadattr_init (&attr);
  ddsrt_thread_t writer;
  CU_ASSERT_EQ_FATAL (ddsrt_thread_create (&writer, "tls-backpressure", &attr, write_until_backpressure, &st), DDS_RETCODE_OK);
  /* Wait for the writer to stall on the full socket. */
  uint32_t progress = UINT32_MAX;
  for (int i = 0; i < 300 && ddsrt_atomic_ld32 (&st.progress) != progress; i++)
  {
    progress = ddsrt_atomic_ld32 (&st.progress);
    dds_sleepfor (DDS_MSECS (100));
  }

  /* While the client's writer is blocked, send it a complete frame over the
     accepted stream. The server's writer does not need its receive thread. */
  ddsi_locator_t client_loc = st.server_loc;
  client_loc.port = ddsrt_atomic_ld32 (&st.accepted_port);
  memset (frame + 8, 0xff, 12);
  DDSI_DECL_CONST_TRAN_WRITE_MSGFRAGS_PTR (msg, ((ddsrt_iovec_t){ .iov_base = frame, .iov_len = sizeof (frame) }));
  size_t written;
  CU_ASSERT_EQ (ddsi_conn_write (sgv->xmit_conns_meta[0], &client_loc, msg, DDSI_TRAN_NO_CONNECT, &written), DDS_RETCODE_OK);
  const bool client_got = wait_for_frame_count (&st.client_got, 1);
  /* Several read timeouts. */
  dds_sleepfor (DDS_MSECS (1200));
  const uint32_t freed_while_blocked = ddsrt_atomic_ld32 (&st.client_freed);
  ddsrt_atomic_st32 (&st.release, 1);
  uint32_t sent = 0;
  CU_ASSERT_EQ_FATAL (ddsrt_thread_join (writer, &sent), DDS_RETCODE_OK);
  dds_set_trace_sink (NULL, NULL);
  CU_ASSERT (client_got);
  CU_ASSERT_EQ (freed_while_blocked, 0);
  CU_ASSERT_LT (progress, TLS_BACKPRESSURE_FRAMES);
  CU_ASSERT_EQ (sent, TLS_BACKPRESSURE_FRAMES);
  CU_ASSERT_EQ (dds_delete (client), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_delete (server), DDS_RETCODE_OK);
}

struct tls_self_signed {
  ddsrt_atomic_uint32_t a_received, b_received, rejected, deprecated;
};

static void trace_tls_self_signed (void *arg, const dds_log_data_t *data)
{
  struct tls_self_signed * const st = arg;
  if (strstr (data->message, "tcp/ssl failed to verify certificate") && strstr (data->message, "self-signed b"))
    ddsrt_atomic_st32 (&st->rejected, 1);
  else if (strstr (data->message, "SelfSignedCertificates is deprecated and ignored"))
    ddsrt_atomic_st32 (&st->deprecated, 1);
  else if (data->domid != 0)
    return;
  else if (strstr (data->message, "HDR(aaaaaaaa:aaaaaaaa:aaaaaaaa "))
    ddsrt_atomic_st32 (&st->a_received, 1);
  else if (strstr (data->message, "HDR(bbbbbbbb:bbbbbbbb:bbbbbbbb "))
    ddsrt_atomic_st32 (&st->b_received, 1);
}

#define TLS_KEYSTORE_OPTIONS(file, extra) \
  "<SSL><Enable>true</Enable><KeystoreFile>" TCP_TEST_KEYSTORE_DIR "/" file "</KeystoreFile>" extra "</SSL>"

CU_Test (ddsc_tcp, tls_self_signed_trust, .timeout = 20)
{
  /* A self-signed peer certificate is accepted only when it is a trust anchor
     in the keystore, even with the deprecated SelfSignedCertificates set. */
  struct tls_self_signed st;
  memset (&st, 0, sizeof (st));
  dds_set_trace_sink (trace_tls_self_signed, &st);
  dds_set_log_sink (trace_tls_self_signed, &st);
  const dds_entity_t server = tcp_test_create_isolated_domain (0, 0, "2 s",
    TLS_KEYSTORE_OPTIONS ("tcp-test-keystore-trusts-a.pem", "<SelfSignedCertificates>true</SelfSignedCertificates>")
    "<Tracing><Category>tcp,trace</Category><OutputFile>stdout</OutputFile></Tracing>");
  const dds_entity_t trusted = tcp_test_create_isolated_domain (1, -1, "2 s", TLS_KEYSTORE_OPTIONS ("tcp-test-keystore-selfsigned-a.pem", ""));
  const dds_entity_t untrusted = tcp_test_create_isolated_domain (2, -1, "2 s", TLS_KEYSTORE_OPTIONS ("tcp-test-keystore-selfsigned-b.pem", ""));
  CU_ASSERT_GT_FATAL (server, 0);
  CU_ASSERT_GT_FATAL (trusted, 0);
  CU_ASSERT_GT_FATAL (untrusted, 0);
  const ddsi_locator_t * const dst = &get_domaingv (server)->loc_meta_uc;
  unsigned char frame[] = {
    'R','T','P','S', 2,3, 1,16, 0,0,0,0, 0,0,0,0, 0,0,0,0,
    DDSI_RTPS_SMID_ADLINK_MSG_LEN, 0,0,4, 0,0,0,32, DDSI_RTPS_SMID_PAD, 0,0,0
  };
  memset (frame + 8, 0xaa, 12);
  const bool a_received = write_tls_frames_once_ready (get_domaingv (trusted), dst, frame, sizeof (frame)) && wait_for_frame_count (&st.a_received, 1);
  /* The server rejects the handshake, so the client's writes never succeed. */
  memset (frame + 8, 0xbb, 12);
  (void) write_tls_frames_once_ready (get_domaingv (untrusted), dst, frame, sizeof (frame));
  const bool rejected = wait_for_frame_count (&st.rejected, 1);
  dds_set_trace_sink (NULL, NULL);
  dds_set_log_sink (NULL, NULL);
  CU_ASSERT (a_received);
  CU_ASSERT (rejected);
  CU_ASSERT_EQ (ddsrt_atomic_ld32 (&st.b_received), 0);
  CU_ASSERT_EQ (ddsrt_atomic_ld32 (&st.deprecated), 1);
  CU_ASSERT_EQ (dds_delete (untrusted), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_delete (trusted), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_delete (server), DDS_RETCODE_OK);
}

CU_Test (ddsc_tcp, tls_parallel_connect_spdp, .timeout = 20)
{
  ddsrt_socket_t listener, stream;
  uint32_t port;
  tcp_test_bind_loopback_socket (&listener, &port);
  CU_ASSERT_EQ_FATAL (ddsrt_listen (listener, 1), DDS_RETCODE_OK);
  const dds_entity_t server = tcp_test_create_isolated_domain (0, 0, "30 s", TLS_TEST_OPTIONS);
  CU_ASSERT_GT_FATAL (server, 0);
  const dds_entity_t client = tcp_test_create_isolated_domain (1, -1, "30 s", TLS_TEST_OPTIONS);
  CU_ASSERT_GT_FATAL (client, 0);
  CU_ASSERT_GT_FATAL (dds_create_participant (0, NULL, NULL), 0);
  dds_guid_t guid[2];
  for (size_t i = 0; i < 2; i++)
  {
    const dds_entity_t pp = dds_create_participant (1, NULL, NULL);
    CU_ASSERT_GT_FATAL (pp, 0);
    CU_ASSERT_EQ_FATAL (dds_get_guid (pp, &guid[i]), DDS_RETCODE_OK);
  }

  struct ddsi_domaingv * const gvc = get_domaingv (client);
  struct ddsi_domaingv * const gvs = get_domaingv (server);
  /* Both directions have an unrelated handshake outstanding during discovery. */
  ddsrt_socket_t stalled_in;
  tcp_test_connect_to_listener (&stalled_in, &gvs->loc_meta_uc);
  ddsi_locator_t stalled = gvc->interfaces[0].loc;
  stalled.port = port;
  size_t written = SIZE_MAX;
  CU_ASSERT_EQ_FATAL (tcp_test_write_byte (gvc, &stalled, 'A', 0, &written), DDS_RETCODE_TRY_AGAIN);
  CU_ASSERT_EQ (written, 0);
  CU_ASSERT_EQ_FATAL (ddsrt_accept (listener, NULL, NULL, &stream), DDS_RETCODE_OK);
  /* Withhold the TLS response to keep this peer pending throughout the test. */
  CU_ASSERT_EQ_FATAL (tcp_test_write_byte (gvc, &stalled, 'B', 0, &written), DDS_RETCODE_TRY_AGAIN);
  CU_ASSERT_EQ (written, 0);

  /* Neither domain has configured discovery peers. The first write to the
     real server starts setup; readiness must then announce both participants. */
  CU_ASSERT_EQ_FATAL (tcp_test_write_byte (gvc, &gvs->loc_meta_uc, 'C', 0, &written), DDS_RETCODE_TRY_AGAIN);
  CU_ASSERT_EQ (written, 0);
  for (size_t i = 0; i < 2; i++)
  {
    const ddsi_guid_t pp_guid = dds_guid_to_ddsi_guid (guid[i]);
    CU_ASSERT_FATAL (tcp_test_wait_for_proxy (gvs, &pp_guid, true));
  }
  /* Shutdown must interrupt both pending handshakes before their 30 s timeouts. */
  CU_ASSERT_EQ (dds_delete (client), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_delete (server), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsrt_close (stalled_in), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsrt_close (stream), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsrt_close (listener), DDS_RETCODE_OK);
}

CU_Test (ddsc_tcp, tls_simultaneous_connections, .timeout = 20)
{
  tcp_test_two_listeners (true, 1, TLS_TEST_OPTIONS TCP_TEST_TRACE_STREAMS);
}

CU_Test (ddsc_tcp, tls_simultaneous_connections_multiple_participants, .timeout = 30)
{
  tcp_test_two_listeners (true, 3, TLS_TEST_OPTIONS TCP_TEST_TRACE_STREAMS);
}
