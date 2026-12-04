/* SPDX-License-Identifier: Apache-2.0 */
/* Independently implemented RFC 1661 negotiation subset, not a pppd port. */
#include <pppoe/pppoe_client_lcp.h>
#include <pppoe/pppoe_client_auth.h>
#include <vppinfra/string.h>
#include <vppinfra/byte_order.h>
#include <vppinfra/vec.h>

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
  LCP_MIN_MRU = 128,
};

static u16
lcp_u16 (const u8 *p)
{
  return ((u16) p[0] << 8) | p[1];
}

static void
lcp_request_options (const pppoe_lcp_t *lcp, u8 options[4])
{
  options[0] = LCP_OPT_MRU;
  options[1] = 4;
  options[2] = lcp->local_mru >> 8;
  options[3] = lcp->local_mru & 0xff;
}

static int
lcp_send_packet (pppoe_lcp_send_fn send, void *ctx, u8 code, u8 id,
                 const u8 *data, u16 len)
{
  u8 *packet = 0;
  u16 total = len + 4;
  u8 header[4] = { code, id, total >> 8, total & 0xff };
  if (total > PPPOE_LCP_MRU)
    return 0;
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
  u8 auth_supported = lcp->auth_supported;
  u32 echo_interval = lcp->echo_interval;
  u32 echo_failures = lcp->echo_failures;
  clib_memset (lcp, 0, sizeof (*lcp));
  lcp->id = id;
  lcp->auth_supported = auth_supported;
  lcp->echo_interval = echo_interval;
  lcp->echo_failures = echo_failures;
  lcp->state = PPPOE_LCP_REQ_SENT;
  lcp->local_mru = PPPOE_LCP_MRU;
  lcp->peer_mru = PPPOE_LCP_MRU;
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

void
pppoe_lcp_tick (pppoe_lcp_t *lcp, f64 now, pppoe_lcp_send_fn send,
                 void *ctx)
{
  u8 options[4];
  if (pppoe_fsm_terminating (lcp->state))
    {
      if (lcp->deadline > now)
        return;
      if (lcp->state == PPPOE_FSM_STOPPING ||
          lcp->attempts >= PPPOE_FSM_MAX_TERMINATE)
        {
          lcp->state = pppoe_fsm_event (lcp->state, PPPOE_FSM_TO_EXPIRED);
          return;
        }
      if (lcp_send_packet (send, ctx, LCP_TERM_REQ, lcp->terminate_id, 0, 0))
        lcp->terminate_sent = 1;
      lcp->attempts++;
      lcp->deadline = now + PPPOE_FSM_RESTART_TIME;
      return;
    }
  if (pppoe_fsm_terminated (lcp->state))
    return;
  if (lcp->state == PPPOE_LCP_OPENED)
    {
      if (!lcp->echo_interval)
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
      /* No local Magic-Number was negotiated, so transmit zero. */
      u8 magic[4] = { 0 };
      lcp->echo_id++;
      lcp->echo_pending = 1;
      lcp_send_packet (send, ctx, LCP_ECHO_REQ, lcp->echo_id,
                       magic, sizeof (magic));
      lcp->echo_deadline = now + lcp->echo_interval;
      return;
    }
  if (lcp->state == PPPOE_LCP_DOWN || lcp->state == PPPOE_LCP_FAILED ||
      lcp->deadline > now)
    return;
  if (lcp->attempts >= PPPOE_FSM_MAX_CONFIGURE)
    {
      lcp->state = pppoe_fsm_event (lcp->state, PPPOE_FSM_TO_EXPIRED);
      return;
    }
  if (pppoe_fsm_local_acked (lcp->state))
    lcp->id++;
  lcp->state = pppoe_fsm_event (lcp->state, PPPOE_FSM_TO_MORE);
  lcp_request_options (lcp, options);
  lcp->request_sent = lcp_send_packet (send, ctx, LCP_CONF_REQ, lcp->id,
                                      options, sizeof (options));
  lcp->attempts++;
  lcp->deadline = now + PPPOE_FSM_RESTART_TIME;
}

/* Validate complete option TLVs before sending any response. Reject options
 * we do not support, notably compression and non-PAP/CHAP-MD5 auth.
 */
static void
lcp_peer_request (pppoe_lcp_t *lcp, u8 id, const u8 *data, u16 len,
                  f64 now, pppoe_lcp_send_fn send, void *ctx)
{
  u8 *reject = 0, *nak = 0;
  u8 have_mru = 0, have_magic = 0, have_auth = 0;
  u16 auth = 0;
  u16 peer_mru = PPPOE_LCP_MRU;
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
          if (peer_mru < LCP_MIN_MRU || peer_mru > PPPOE_LCP_MRU)
            {
              u8 opt[4] = { LCP_OPT_MRU, 4, PPPOE_LCP_MRU >> 8,
                            PPPOE_LCP_MRU & 0xff };
              vec_add (nak, opt, sizeof (opt));
            }
        }
      else if (p[0] == LCP_OPT_AUTH && lcp->auth_supported && !have_auth &&
               ((n == 4 && lcp_u16 (p + 2) == PPPOE_PAP_PROTOCOL) ||
                (n == 5 && lcp_u16 (p + 2) == PPPOE_CHAP_PROTOCOL &&
                 p[4] == 5)))
        {
          have_auth = 1;
          auth = lcp_u16 (p + 2);
        }
      else if (p[0] == LCP_OPT_MAGIC && n == 6 && !have_magic)
        {
          have_magic = 1;
          clib_memcpy_fast (&magic, p + 2, sizeof (magic));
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
    lcp_send_packet (send, ctx, LCP_CONF_NAK, id, nak, vec_len (nak));
  else if (lcp_send_packet (send, ctx, LCP_CONF_ACK, id, data, len))
    {
      lcp->peer_mru = peer_mru;
      lcp->peer_magic = magic;
      lcp->peer_auth = auth;
      acked = 1;
    }
  lcp->state = pppoe_fsm_event (lcp->state, acked ? PPPOE_FSM_RCR_GOOD :
                                                  PPPOE_FSM_RCR_BAD);
  if (!pppoe_fsm_local_acked (lcp->state) && !lcp->request_sent)
    lcp->deadline = now;

done:
  vec_free (reject);
  vec_free (nak);
}

void
pppoe_lcp_input (pppoe_lcp_t *lcp, const u8 *data, u16 len,
                 f64 now, pppoe_lcp_send_fn send, void *ctx)
{
  if (len < 4 || lcp->state == PPPOE_LCP_DOWN ||
      lcp->state == PPPOE_LCP_FAILED)
    return;
  u16 plen = lcp_u16 (data + 2);
  if (plen < 4 || plen > len || plen > lcp->local_mru)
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
      return;
    }
  const u8 *options = data + 4;
  u16 n = plen - 4;
  u8 expected[4];
  lcp_request_options (lcp, expected);

  switch (code)
    {
    case LCP_CONF_REQ:
      lcp_peer_request (lcp, id, options, n, now, send, ctx);
      break;
    case LCP_CONF_ACK:
      if (!lcp->request_sent || pppoe_fsm_local_acked (lcp->state) ||
          id != lcp->id ||
          n != sizeof (expected) || clib_memcmp (expected, options, n))
        return;
      lcp->attempts = 0;
      lcp->state = pppoe_fsm_event (lcp->state, PPPOE_FSM_RCA);
      break;
    case LCP_CONF_NAK:
      if (!lcp->request_sent || pppoe_fsm_local_acked (lcp->state) ||
          id != lcp->id ||
          n != 4 || options[0] != LCP_OPT_MRU || options[1] != 4)
        return;
      {
        u16 mru = lcp_u16 (options + 2);
        if (mru < LCP_MIN_MRU || mru > PPPOE_LCP_MRU)
          return;
        lcp->local_mru = mru;
        lcp->request_sent = 0;
        lcp->state = pppoe_fsm_event (lcp->state, PPPOE_FSM_RCN);
        lcp->id++;
        lcp->deadline = now;
      }
      break;
    case LCP_CONF_REJ:
      if (lcp->request_sent && !pppoe_fsm_local_acked (lcp->state) &&
          id == lcp->id &&
          n == sizeof (expected) && !clib_memcmp (expected, options, n))
        lcp->state = PPPOE_LCP_FAILED;
      break;
    case LCP_TERM_REQ:
      lcp_send_packet (send, ctx, LCP_TERM_ACK, id, 0, 0);
      lcp->state = pppoe_fsm_event (lcp->state, PPPOE_FSM_RTR);
      if (lcp->state == PPPOE_FSM_STOPPING)
        {
          lcp->attempts = 0;
          lcp->deadline = now + PPPOE_FSM_RESTART_TIME;
        }
      break;
    case LCP_CODE_REJ:
      if (n && options[0] >= LCP_CONF_REQ && options[0] <= LCP_CODE_REJ)
        lcp->state = PPPOE_LCP_FAILED;
      break;
    case LCP_ECHO_REQ:
      if (lcp->state == PPPOE_LCP_OPENED && n >= 4)
        {
          u8 *reply = 0;
          vec_add (reply, options, n);
          /* Local Magic-Number option was not negotiated. */
          clib_memset (reply, 0, 4);
          lcp_send_packet (send, ctx, LCP_ECHO_REPLY, id, reply, n);
          vec_free (reply);
        }
      break;
    case LCP_PROTO_REJ:
      if (lcp->state == PPPOE_LCP_OPENED && n >= 2)
        lcp->rejected_protocol = lcp_u16 (options);
      break;
    case LCP_ECHO_REPLY:
      if (lcp->state == PPPOE_LCP_OPENED && lcp->echo_pending &&
          id == lcp->echo_id && n >= 4 &&
          !clib_memcmp (options, &lcp->peer_magic, 4))
        {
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
                       data, clib_min (plen, lcp->peer_mru - 4));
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
  return format (s, "%s local-mru %u peer-mru %u echo-missed %u",
                 names[lcp->state], lcp->local_mru, lcp->peer_mru,
                 lcp->echo_missed);
}
