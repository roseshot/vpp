/* SPDX-License-Identifier: Apache-2.0 */
/* Independently implemented RFC 1661 negotiation subset, not a pppd port. */
#include <pppoe/pppoe_client_lcp.h>
#include <pppoe/pppoe_client_auth.h>
#include <vppinfra/string.h>
#include <vppinfra/byte_order.h>
#include <vppinfra/vec.h>
#include <vppinfra/random.h>
#include <vppinfra/time.h>

enum
{
  LCP_CONF_REQ = 1,
  LCP_CONF_ACK = 2,
  LCP_CONF_NAK = 3,
  LCP_CONF_REJ = 4,
  LCP_TERM_REQ = 5,
  LCP_TERM_ACK = 6,
  LCP_CODE_REJ = 7,
  LCP_PROTO_REJ = 8,
  LCP_ECHO_REQ = 9,
  LCP_ECHO_REPLY = 10,
  LCP_DISCARD_REQ = 11,
  LCP_OPT_MRU = 1,
  LCP_OPT_AUTH = 3,
  LCP_OPT_MAGIC = 5,
};

static u16
lcp_u16 (const u8 *p)
{
  return ((u16) p[0] << 8) | p[1];
}

/* Magic values are stored in wire order; they are not secrets. */
static u32
lcp_new_magic (pppoe_lcp_t *lcp, u32 avoid)
{
  u32 value;
  do
    value = clib_host_to_net_u32 (random_u32 (&lcp->magic_seed));
  while (!value || value == avoid || value == lcp->local_magic ||
         value == lcp->peer_magic || value == lcp->last_magic_nak);
  return value;
}

static u8
lcp_request_options (const pppoe_lcp_t *lcp, u8 options[10])
{
  u8 n = 0;
  if (lcp->request_mru)
    {
      options[n++] = LCP_OPT_MRU;
      options[n++] = 4;
      options[n++] = lcp->local_mru >> 8;
      options[n++] = lcp->local_mru & 0xff;
    }
  if (lcp->request_magic)
    {
      options[n++] = LCP_OPT_MAGIC;
      options[n++] = 6;
      clib_memcpy_fast (options + n, &lcp->local_magic, 4);
      n += 4;
    }
  return n;
}

/* Validate the entire reply before changing any option. Rejects must
 * be an exact ordered subset; unsupported appended Nak suggestions
 * are ignored (RFC 1661 sections 5.3 and 5.4).
 */
static int
lcp_adjust_options (pppoe_lcp_t *lcp, const u8 *data, u16 len, int reject)
{
  u8 expected[10];
  u8 size = lcp_request_options (lcp, expected);
  u8 offset = 0, mru_enabled = lcp->request_mru;
  u8 magic_enabled = lcp->request_magic, magic_changed = 0;
  u16 mru = lcp->local_mru;
  u32 magic = lcp->local_magic;
  u8 seen_mru = 0, seen_magic = 0, appended = 0;

  if (!len)
    return 0;
  while (len)
    {
      if (len < 2 || data[1] < 2 || data[1] > len)
        return 0;
      u8 n = data[1], i = offset;
      while (i < size && expected[i] != data[0])
        i += expected[i + 1];
      if (i == size)
        {
          for (u8 j = 0; j < size; j += expected[j + 1])
            if (expected[j] == data[0])
              return 0;
          if (reject)
            return 0;
          appended = 1;
        }
      else
        {
          if (appended || n != expected[i + 1] ||
              (reject && clib_memcmp (data, expected + i, n)))
            return 0;
          offset = i + n;
          if (data[0] == LCP_OPT_MRU)
            {
              if (seen_mru++)
                return 0;
              if (reject)
                {
                  mru_enabled = 0;
                  mru = pppoe_lcp_default_mru (lcp);
                }
              else
                {
                  mru = lcp_u16 (data + 2);
                  if (!mru)
                    return 0;
                  mru = clib_min (mru, lcp->max_mru);
                }
            }
          else if (data[0] == LCP_OPT_MAGIC)
            {
              if (seen_magic++)
                return 0;
              if (reject)
                magic_enabled = 0;
              else
                {
                  clib_memcpy_fast (&magic, data + 2, 4);
                  magic_changed = 1;
                }
            }
        }
      data += n;
      len -= n;
    }
  /* An appended-only Nak is valid; unsupported suggestions may be ignored. */
  if (!magic_enabled)
    magic = 0;
  else if (magic_changed &&
           (!magic || magic == lcp->local_magic || magic == lcp->peer_magic ||
            magic == lcp->last_magic_nak))
    magic = lcp_new_magic (lcp, magic);
  lcp->local_mru = mru;
  lcp->local_magic = magic;
  lcp->request_mru = mru_enabled;
  lcp->request_magic = magic_enabled;
  return 1;
}

static int
lcp_send_packet (pppoe_lcp_send_fn send, void *ctx, u8 code, u8 id,
                 const u8 *data, u16 len)
{
  u8 *packet = 0;
  u32 total = (u32) len + 4;
  if (total > PPPOE_LCP_MAX_MRU)
    return 0;
  u8 header[4] = { code, id, total >> 8, total & 0xff };
  vec_add (packet, header, sizeof (header));
  if (len)
    vec_add (packet, data, len);
  int rv = send (ctx, packet, total);
  vec_free (packet);
  return rv;
}

void
pppoe_lcp_start (pppoe_lcp_t *lcp)
{
  u8 id = lcp->id + 1;
  pppoe_fsm_limits_t limits = lcp->limits;
  u8 auth_supported = lcp->auth_supported;
  u16 max_mru = lcp->max_mru;
  u32 magic_seed = lcp->magic_seed;
  u64 cycles = clib_cpu_time_now ();
  u16 tx_mru_cap = lcp->tx_mru_cap;
  u16 rejected_codes = lcp->rejected_codes;
  u32 echo_interval = lcp->echo_interval;
  u32 echo_failures = lcp->echo_failures;
  clib_memset (lcp, 0, sizeof (*lcp));
  lcp->id = id;
  lcp->limits = limits;
  lcp->auth_supported = auth_supported;
  lcp->tx_mru_cap = tx_mru_cap;
  lcp->rejected_codes = rejected_codes;
  lcp->echo_interval = echo_interval;
  lcp->echo_failures = echo_failures;
  lcp->state = PPPOE_LCP_REQ_SENT;
  lcp->max_mru = max_mru ? max_mru : PPPOE_LCP_MRU;
  lcp->local_mru = lcp->max_mru;
  lcp->peer_mru = pppoe_lcp_default_mru (lcp);
  lcp->request_mru = 1;
  lcp->request_magic = 1;
  lcp->magic_seed = magic_seed ^ (u32) cycles ^ (u32) (cycles >> 32) ^
                    (u32) (uword) lcp ^ (u32) random_default_seed ();
  lcp->local_magic = lcp_new_magic (lcp, 0);
}

void
pppoe_lcp_close (pppoe_lcp_t *lcp, f64 now, pppoe_lcp_send_fn send,
                 void *ctx)
{
  if (pppoe_fsm_terminating (lcp->state) ||
      pppoe_fsm_terminated (lcp->state) || lcp->state == PPPOE_LCP_DOWN)
    return;
  lcp->state = pppoe_fsm_event (lcp->state, PPPOE_FSM_CLOSE);
  lcp->attempts = 0;
  lcp->terminate_sent = 0;
  lcp->terminate_id++;
  lcp->deadline = now;
  pppoe_lcp_tick (lcp, now, send, ctx);
}

/* Test negotiated transmit size before publishing network forwarding.
 * A small reply proves only the smaller path; keep that cap for this SID. */
static void
lcp_probe_tick (pppoe_lcp_t *lcp, f64 now, pppoe_lcp_send_fn send, void *ctx)
{
  if (lcp->rejected_codes & (1U << LCP_ECHO_REQ))
    {
      lcp->tx_mru_cap = PPPOE_LCP_MRU;
      lcp->probe_done = 1;
      lcp->probe_pending = 0;
      return;
    }
  if (lcp->probe_deadline > now)
    return;
  if (!lcp->probe_size)
    lcp->probe_size = clib_min (pppoe_lcp_tx_mru (lcp), lcp->local_mru);
  if (lcp->probe_size < PPPOE_LCP_MRU)
    {
      /* The RX MRU is not a proven TX path limit. Without a jumbo
       * round trip, retain a conservative 1492-byte transmit cap. */
      lcp->tx_mru_cap = PPPOE_LCP_MRU;
      lcp->probe_done = 1;
      return;
    }
  if (lcp->probe_attempts >= lcp->echo_failures)
    {
      if (lcp->probe_size > PPPOE_LCP_MRU)
        {
          lcp->probe_size = PPPOE_LCP_MRU;
          lcp->probe_attempts = 0;
        }
      else
        {
          lcp->state = PPPOE_LCP_FAILED;
          return;
        }
    }
  u8 *data = 0;
  vec_validate (data, lcp->probe_size - 5);
  clib_memset (data, 0, vec_len (data));
  clib_memcpy_fast (data, &lcp->local_magic, 4);
  lcp->probe_id = ++lcp->echo_id;
  lcp->probe_pending = lcp_send_packet (
    send, ctx, LCP_ECHO_REQ, lcp->probe_id, data, vec_len (data));
  vec_free (data);
  lcp->probe_attempts++;
  lcp->probe_deadline = now + lcp->limits.restart_time;
}

void
pppoe_lcp_tick (pppoe_lcp_t *lcp, f64 now, pppoe_lcp_send_fn send,
                 void *ctx)
{
  u8 options[10];
  if (pppoe_fsm_terminating (lcp->state))
    {
      if (lcp->deadline > now)
        return;
      if (lcp->state == PPPOE_FSM_STOPPING ||
          lcp->attempts >= lcp->limits.max_terminate)
        {
          lcp->state = pppoe_fsm_event (lcp->state, PPPOE_FSM_TO_EXPIRED);
          return;
        }
      if (lcp_send_packet (send, ctx, LCP_TERM_REQ, lcp->terminate_id, 0, 0))
        lcp->terminate_sent = 1;
      lcp->attempts++;
      lcp->deadline = now + lcp->limits.restart_time;
      return;
    }
  if (pppoe_fsm_terminated (lcp->state))
    return;
  if (lcp->state == PPPOE_LCP_OPENED)
    {
      if (!pppoe_lcp_probe_ready (lcp))
        {
          lcp_probe_tick (lcp, now, send, ctx);
          return;
        }
      if (!lcp->echo_interval || (lcp->rejected_codes & (1U << LCP_ECHO_REQ)) ||
          pppoe_lcp_tx_mru (lcp) < 8 || lcp->local_mru < 8)
        return;
      if (!lcp->echo_deadline)
        {
          lcp->echo_deadline = now + lcp->echo_interval;
          return;
        }
      if (lcp->echo_deadline > now)
        return;
      if (lcp->echo_pending && ++lcp->echo_missed >= lcp->echo_failures)
        {
          lcp->state = PPPOE_LCP_FAILED;
          return;
        }
      u8 magic[4];
      clib_memcpy_fast (magic, &lcp->local_magic, sizeof (magic));
      lcp->echo_id++;
      /* Local allocation failure is not a missed peer reply. */
      lcp->echo_pending = lcp_send_packet (send, ctx, LCP_ECHO_REQ,
                                           lcp->echo_id, magic, sizeof (magic));
      lcp->echo_deadline = now + lcp->echo_interval;
      return;
    }
  if (lcp->state == PPPOE_LCP_DOWN || lcp->state == PPPOE_LCP_FAILED ||
      lcp->deadline > now)
    return;
  if (lcp->attempts >= lcp->limits.max_configure)
    {
      lcp->state = PPPOE_LCP_FAILED;
      return;
    }
  if (pppoe_fsm_local_acked (lcp->state))
    lcp->id++;
  lcp->state = pppoe_fsm_event (lcp->state, PPPOE_FSM_TO_MORE);
  u8 n = lcp_request_options (lcp, options);
  lcp->request_sent = lcp_send_packet (send, ctx, LCP_CONF_REQ, lcp->id,
                                      options, n);
  lcp->attempts++;
  lcp->deadline = now + lcp->limits.restart_time;
}

/* Validate complete option TLVs before sending any response. Reject options
 * we do not support, notably compression and non-PAP/CHAP-MD5 auth.
 */
static void
lcp_peer_request (pppoe_lcp_t *lcp, u8 id, const u8 *data, u16 len,
                  f64 now, pppoe_lcp_send_fn send, void *ctx)
{
  u8 *reject = 0, *nak = 0, *unacceptable = 0;
  u8 magic_collision = 0;
  u32 suggested_magic = 0;
  u8 have_mru = 0, have_magic = 0, have_auth = 0;
  u16 auth = 0;
  u16 peer_mru = pppoe_lcp_default_mru (lcp);
  u32 magic = 0;
  const u8 *p = data;
  u16 remaining = len;

  while (remaining)
    {
      if (remaining < 2 || p[1] < 2 || p[1] > remaining)
        goto done;
      u8 n = p[1];
      if (p[0] == LCP_OPT_MRU && n == 4 && !have_mru)
        {
          have_mru = 1;
          peer_mru = lcp_u16 (p + 2);
          if (!peer_mru || peer_mru > lcp->max_mru)
            {
              u8 opt[4] = { LCP_OPT_MRU, 4, lcp->max_mru >> 8,
                            lcp->max_mru & 0xff };
              vec_add (nak, opt, sizeof (opt));
              vec_add (unacceptable, p, n);
            }
        }
      else if (p[0] == LCP_OPT_AUTH && n >= 4 && !have_auth)
        {
          have_auth = 1;
          auth = lcp_u16 (p + 2);
          if (!lcp->auth_supported)
            vec_add (reject, p, n);
          else if (!((n == 4 && auth == PPPOE_PAP_PROTOCOL &&
                      (lcp->auth_supported & PPPOE_AUTH_ALLOW_PAP)) ||
                     (n == 5 && auth == PPPOE_CHAP_PROTOCOL && p[4] == 5 &&
                      (lcp->auth_supported & PPPOE_AUTH_ALLOW_CHAP))))
            {
              u8 chap[5] = { LCP_OPT_AUTH, 5, 0xc2, 0x23, 5 };
              u8 pap[4] = { LCP_OPT_AUTH, 4, 0xc0, 0x23 };
              if (lcp->auth_supported & PPPOE_AUTH_ALLOW_CHAP)
                vec_add (nak, chap, sizeof (chap));
              else
                vec_add (nak, pap, sizeof (pap));
              vec_add (unacceptable, p, n);
            }
        }
      else if (p[0] == LCP_OPT_MAGIC && n == 6 && !have_magic)
        {
          have_magic = 1;
          clib_memcpy_fast (&magic, p + 2, sizeof (magic));
          if (!magic || (lcp->request_magic && magic == lcp->local_magic))
            {
              u8 opt[6] = { LCP_OPT_MAGIC, 6 };
              magic_collision = 1;
              suggested_magic = lcp_new_magic (lcp, magic);
              clib_memcpy_fast (opt + 2, &suggested_magic, 4);
              vec_add (nak, opt, sizeof (opt));
              vec_add (unacceptable, p, n);
            }
        }
      else
        vec_add (reject, p, n);
      p += n;
      remaining -= n;
    }

  if (lcp->state == PPPOE_LCP_OPENED)
    pppoe_lcp_start (lcp);
  /* A successfully transmitted Ack is the RCR+ event. */
  u8 acked = 0;
  if (vec_len (reject))
    lcp_send_packet (send, ctx, LCP_CONF_REJ, id, reject, vec_len (reject));
  else if (vec_len (nak))
    {
      if (lcp->nak_count >= lcp->limits.max_failure)
        {
          /* Do not reject Magic-Number while requesting it ourselves.
           * Persistent collisions instead fail the link. */
          if (magic_collision && lcp->request_magic)
            {
              lcp->state = PPPOE_LCP_FAILED;
              goto done;
            }
          lcp_send_packet (send, ctx, LCP_CONF_REJ, id, unacceptable,
                           vec_len (unacceptable));
        }
      else if (lcp_send_packet (send, ctx, LCP_CONF_NAK, id, nak, vec_len (nak)))
        {
          lcp->nak_count++;
          if (magic_collision)
            lcp->last_magic_nak = suggested_magic;
        }
    }
  else if (lcp_send_packet (send, ctx, LCP_CONF_ACK, id, data, len))
    {
      lcp->peer_mru = peer_mru;
      lcp->peer_magic = magic;
      lcp->peer_auth = auth;
      lcp->nak_count = 0;
      acked = 1;
    }
  lcp->state = pppoe_fsm_event (lcp->state, acked ? PPPOE_FSM_RCR_GOOD :
                                                  PPPOE_FSM_RCR_BAD);
  if (!pppoe_fsm_local_acked (lcp->state) && !lcp->request_sent)
    lcp->deadline = now;

done:
  vec_free (reject);
  vec_free (nak);
  vec_free (unacceptable);
}

void
pppoe_lcp_input (pppoe_lcp_t *lcp, const u8 *data, u16 len,
                 f64 now, pppoe_lcp_send_fn send, void *ctx)
{
  if (len < 4 || lcp->state == PPPOE_LCP_DOWN ||
      lcp->state == PPPOE_LCP_FAILED)
    return;
  u16 plen = lcp_u16 (data + 2);
  if (plen < 4 || plen > len ||
      plen > pppoe_lcp_packet_limit (lcp, data[0], 0))
    return;
  u8 code = data[0], id = data[1];
  if (pppoe_fsm_terminated (lcp->state))
    return;
  if (pppoe_fsm_terminating (lcp->state))
    {
      if (code == LCP_TERM_REQ)
        lcp_send_packet (send, ctx, LCP_TERM_ACK, id, 0, 0);
      else if (code == LCP_TERM_ACK && lcp->state == PPPOE_FSM_CLOSING &&
               lcp->terminate_sent && id == lcp->terminate_id)
        lcp->state = pppoe_fsm_event (lcp->state, PPPOE_FSM_RTA);
      else if (code == LCP_CODE_REJ && plen > 4 &&
               data[4] >= LCP_CONF_REQ && data[4] <= LCP_CODE_REJ)
        lcp->state = pppoe_fsm_event (lcp->state, PPPOE_FSM_RXJ_BAD);
      else if (code > LCP_DISCARD_REQ || code == 0)
        lcp_send_packet (send, ctx, LCP_CODE_REJ, ++lcp->code_reject_id,
                         data, clib_min (plen, pppoe_lcp_packet_limit (
                           lcp, LCP_CODE_REJ, 1) - 4));
      return;
    }
  const u8 *options = data + 4;
  u16 n = plen - 4;
  u8 expected[10];
  u8 expected_len = lcp_request_options (lcp, expected);

  switch (code)
    {
    case LCP_CONF_REQ:
      lcp_peer_request (lcp, id, options, n, now, send, ctx);
      break;
    case LCP_CONF_ACK:
      if (!lcp->request_sent || pppoe_fsm_local_acked (lcp->state) ||
          id != lcp->id ||
          n != expected_len || clib_memcmp (expected, options, n))
        return;
      lcp->state = pppoe_fsm_configure_event (
        lcp->state, PPPOE_FSM_RCA, &lcp->attempts, lcp->limits.max_configure,
        &lcp->id, &lcp->request_sent, &lcp->deadline, now);
      break;
    case LCP_CONF_NAK:
    case LCP_CONF_REJ:
      if (!lcp->request_sent || pppoe_fsm_local_acked (lcp->state) ||
          id != lcp->id ||
          !lcp_adjust_options (lcp, options, n, code == LCP_CONF_REJ))
        return;
      /* RFC 1661: a valid negative reply initializes the restart
       * counter. Bound option churn separately to avoid endless loops. */
      if (++lcp->configure_changes > 4U * lcp->limits.max_configure)
        {
          lcp->state = PPPOE_LCP_FAILED;
          break;
        }
      lcp->state = pppoe_fsm_configure_event (
        lcp->state, PPPOE_FSM_RCN, &lcp->attempts, lcp->limits.max_configure,
        &lcp->id, &lcp->request_sent, &lcp->deadline, now);
      break;
    case LCP_TERM_REQ:
      lcp_send_packet (send, ctx, LCP_TERM_ACK, id, 0, 0);
      lcp->state = pppoe_fsm_event (lcp->state, PPPOE_FSM_RTR);
      if (lcp->state == PPPOE_FSM_STOPPING)
        {
          lcp->attempts = 0;
          lcp->deadline = now + lcp->limits.restart_time;
        }
      break;
    case LCP_CODE_REJ:
      if (!n)
        break;
      if (options[0] >= LCP_CONF_REQ && options[0] <= LCP_CODE_REJ)
        {
          /* Do not send further essential codes to an incompatible peer. */
          lcp->state = PPPOE_FSM_STOPPED;
          break;
        }
      if (options[0] >= LCP_PROTO_REJ && options[0] <= LCP_DISCARD_REQ)
        {
          lcp->rejected_codes |= 1U << options[0];
          if (options[0] == LCP_ECHO_REQ)
            lcp->echo_pending = lcp->echo_missed = 0;
        }
      lcp->state = pppoe_fsm_event (lcp->state, PPPOE_FSM_RXJ_GOOD);
      break;
    case LCP_ECHO_REQ:
      if (lcp->state == PPPOE_LCP_OPENED && n >= 4 &&
          pppoe_lcp_packet_limit (lcp, LCP_ECHO_REPLY, 1) >= 8 &&
          !(lcp->rejected_codes & (1U << LCP_ECHO_REPLY)))
        {
          u8 *reply = 0;
          vec_add (reply, options, n);
          if (clib_memcmp (options, &lcp->peer_magic, 4))
            {
              vec_free (reply);
              lcp->state = PPPOE_LCP_FAILED;
              break;
            }
          clib_memcpy_fast (reply, &lcp->local_magic, 4);
          lcp_send_packet (send, ctx, LCP_ECHO_REPLY, id, reply,
                           clib_min (n, pppoe_lcp_packet_limit (lcp, LCP_ECHO_REPLY, 1) - 4));
          vec_free (reply);
        }
      break;
    case LCP_PROTO_REJ:
      if (lcp->state == PPPOE_LCP_OPENED && n >= 2)
        lcp->rejected_protocol = lcp_u16 (options);
      break;
    case LCP_ECHO_REPLY:
      if (lcp->state == PPPOE_LCP_OPENED && lcp->probe_pending &&
          id == lcp->probe_id && plen == lcp->probe_size && n >= 4 &&
          !clib_memcmp (options, &lcp->peer_magic, 4))
        {
          if (lcp->probe_size < pppoe_lcp_tx_mru (lcp))
            lcp->tx_mru_cap = lcp->probe_size;
          lcp->probe_pending = 0;
          lcp->probe_done = 1;
          lcp->echo_deadline = 0;
          break;
        }
      if (lcp->state == PPPOE_LCP_OPENED && lcp->echo_pending &&
          id == lcp->echo_id && n >= 4)
        {
          if (clib_memcmp (options, &lcp->peer_magic, 4))
            {
              lcp->state = PPPOE_LCP_FAILED;
              break;
            }
          lcp->echo_pending = 0;
          lcp->echo_missed = 0;
        }
      break;
    case LCP_TERM_ACK:
      if (lcp->state == PPPOE_LCP_OPENED)
        pppoe_lcp_start (lcp);
      else
        lcp->state = pppoe_fsm_event (lcp->state, PPPOE_FSM_RTA);
      break;
    case LCP_DISCARD_REQ:
      break;
    default:
      /* RUC is valid during negotiation as well as in Opened. */
      lcp_send_packet (send, ctx, LCP_CODE_REJ, ++lcp->code_reject_id,
                       data, clib_min (plen, pppoe_lcp_packet_limit (lcp, LCP_CODE_REJ, 1) - 4));
      break;
    }
}

u8 *
format_pppoe_lcp_state (u8 *s, va_list *args)
{
  const pppoe_lcp_t *lcp = va_arg (*args, const pppoe_lcp_t *);
  const char *names[] = { "Down", "Req-Sent", "Ack-Rcvd", "Ack-Sent",
                          "Opened", "Failed", "Closing", "Stopping",
                          "Closed", "Stopped" };
  return format (s,
                 "%s local-mru %u peer-mru %u echo-missed %u "
                 "local-magic 0x%08x peer-magic 0x%08x nak-count %u",
                 names[lcp->state], lcp->local_mru, lcp->peer_mru,
                 lcp->echo_missed, clib_net_to_host_u32 (lcp->local_magic),
                 clib_net_to_host_u32 (lcp->peer_magic), lcp->nak_count);
}
