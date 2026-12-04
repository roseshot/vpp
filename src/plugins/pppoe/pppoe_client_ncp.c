/* SPDX-License-Identifier: Apache-2.0 */
/* IPCP (RFC 1332) and IPv6CP (RFC 5072), address/IID option subset.
 * The caller owns link lifecycle, network-layer interface publication and
 * routes. No NCP packet is sufficient by itself to authorize forwarding.
 */
#include <pppoe/pppoe_client_ncp.h>
#include <vppinfra/vec.h>

enum
{
  NCP_CONF_REQ = 1,
  NCP_CONF_ACK = 2,
  NCP_CONF_NAK = 3,
  NCP_CONF_REJ = 4,
  NCP_TERM_REQ = 5,
  NCP_TERM_ACK = 6,
  NCP_CODE_REJ = 7,
};

static u8
ncp_value_size (const pppoe_ncp_t *ncp)
{
  return ncp->protocol == PPPOE_IPCP_PROTOCOL ? 4 : 8;
}

static u8
ncp_option_type (const pppoe_ncp_t *ncp)
{
  return ncp->protocol == PPPOE_IPCP_PROTOCOL ? 3 : 1;
}

static int
ncp_value_valid (const pppoe_ncp_t *ncp, const u8 *value)
{
  u8 nonzero = 0;
  for (u8 i = 0; i < ncp_value_size (ncp); i++)
    nonzero |= value[i];
  if (!nonzero)
    return 0;
  if (ncp->protocol == PPPOE_IPCP_PROTOCOL &&
      (!value[0] || value[0] == 127 || value[0] >= 224))
    return 0;
  return 1;
}

static u8
ncp_option (pppoe_ncp_t *ncp, u8 out[10])
{
  u8 n = ncp_value_size (ncp);
  out[0] = ncp_option_type (ncp);
  out[1] = n + 2;
  clib_memcpy_fast (out + 2, ncp->local, n);
  return n + 2;
}

static int
ncp_send (pppoe_ncp_t *ncp, pppoe_auth_send_fn send, void *ctx,
          u8 code, u8 id, const u8 *data, u16 len)
{
  u8 *packet = 0;
  u16 total = len + 4;
  u8 header[4] = { code, id, total >> 8, total & 0xff };
  vec_add (packet, header, sizeof (header));
  if (len)
    vec_add (packet, data, len);
  int ok = send (ctx, ncp->protocol, packet, total);
  vec_free (packet);
  return ok;
}

void
pppoe_ncp_reset (pppoe_ncp_t *ncp)
{
  u8 id = ncp->id;
  clib_memset (ncp, 0, sizeof (*ncp));
  ncp->id = id;
}

void
pppoe_ncp_start (pppoe_ncp_t *ncp, u16 protocol, const u8 mac[6])
{
  pppoe_ncp_reset (ncp);
  ncp->protocol = protocol;
  ncp->state = PPPOE_NCP_REQ_SENT;
  ncp->id++;
  if (protocol == PPPOE_IPV6CP_PROTOCOL)
    {
      /* Modified EUI-64 starting proposal. A peer Nak may replace it. */
      ncp->local[0] = mac[0] ^ 2;
      ncp->local[1] = mac[1];
      ncp->local[2] = mac[2];
      ncp->local[3] = 0xff;
      ncp->local[4] = 0xfe;
      clib_memcpy_fast (ncp->local + 5, mac + 3, 3);
    }
}

void
pppoe_ncp_tick (pppoe_ncp_t *ncp, f64 now, pppoe_auth_send_fn send,
                 void *ctx)
{
  if (ncp->state == PPPOE_NCP_DOWN || ncp->state == PPPOE_NCP_OPENED ||
      ncp->state == PPPOE_NCP_FAILED || ncp->deadline > now)
    return;
  if (ncp->attempts >= PPPOE_FSM_MAX_CONFIGURE)
    {
      ncp->state = pppoe_fsm_event (ncp->state, PPPOE_FSM_TO_EXPIRED);
      return;
    }

  if (pppoe_fsm_local_acked (ncp->state))
    ncp->id++;
  ncp->state = pppoe_fsm_event (ncp->state, PPPOE_FSM_TO_MORE);
  u8 option[10];
  u8 len = ncp_option (ncp, option);
  ncp->request_sent = ncp_send (ncp, send, ctx, NCP_CONF_REQ, ncp->id,
                               option, len);
  ncp->attempts++;
  ncp->deadline = now + PPPOE_FSM_RESTART_TIME;
}

static void
ncp_peer_request (pppoe_ncp_t *ncp, u8 id, const u8 *data, u16 len,
                  f64 now, pppoe_auth_send_fn send, void *ctx)
{
  u8 *reject = 0;
  u8 peer[8] = { 0 };
  u8 n = ncp_value_size (ncp), seen = 0, bad_value = 0;
  const u8 *p = data;
  u16 left = len;

  while (left)
    {
      if (left < 2 || p[1] < 2 || p[1] > left)
        goto done;
      u8 size = p[1];
      if (p[0] == ncp_option_type (ncp) && size == n + 2 && !seen)
        {
          seen = 1;
          clib_memcpy_fast (peer, p + 2, n);
          bad_value = !ncp_value_valid (ncp, peer) ||
                      (ncp_value_valid (ncp, ncp->local) &&
                       !clib_memcmp (peer, ncp->local, n));
        }
      else
        vec_add (reject, p, size);
      p += size;
      left -= size;
    }

  if (ncp->state == PPPOE_NCP_OPENED)
    {
      ncp->state = PPPOE_NCP_REQ_SENT;
      ncp->request_sent = 0;
      ncp->attempts = 0;
      ncp->id++;
      ncp->deadline = now;
    }
  /* A successfully transmitted Ack is the RCR+ event. */
  u8 acked = 0;
  if (vec_len (reject))
    ncp_send (ncp, send, ctx, NCP_CONF_REJ, id, reject, vec_len (reject));
  else if (ncp->protocol == PPPOE_IPV6CP_PROTOCOL && (!seen || bad_value))
    {
      u8 suggested[10];
      ncp_option (ncp, suggested);
      /* Suggest a different non-zero IID; no global IPv6 address is assigned. */
      suggested[2] ^= 2;
      suggested[9] ^= 1;
      ncp_send (ncp, send, ctx, NCP_CONF_NAK, id, suggested, 10);
    }
  else if (bad_value)
    {
      /* A client has no authority to allocate an IPv4 address to the AC. */
      ncp_send (ncp, send, ctx, NCP_CONF_REJ, id, data, len);
    }
  else if (ncp_send (ncp, send, ctx, NCP_CONF_ACK, id, data, len))
    {
      clib_memcpy_fast (ncp->peer, peer, n);
      acked = 1;
    }
  ncp->state = pppoe_fsm_event (ncp->state, acked ? PPPOE_FSM_RCR_GOOD :
                                                  PPPOE_FSM_RCR_BAD);

done:
  vec_free (reject);
}

void
pppoe_ncp_input (pppoe_ncp_t *ncp, const u8 *data, u16 len,
                 f64 now, pppoe_auth_send_fn send, void *ctx)
{
  if (len < 4 || ncp->state == PPPOE_NCP_DOWN ||
      ncp->state == PPPOE_NCP_FAILED)
    return;
  u16 plen = ((u16) data[2] << 8) | data[3];
  if (plen < 4 || plen > len)
    return;

  u8 code = data[0], id = data[1];
  const u8 *opt = data + 4;
  u16 n = plen - 4;
  u8 expected[10];
  u8 expected_len = ncp_option (ncp, expected);
  u8 matching = ncp->request_sent && !pppoe_fsm_local_acked (ncp->state) &&
                id == ncp->id;

  switch (code)
    {
    case NCP_CONF_REQ:
      ncp_peer_request (ncp, id, opt, n, now, send, ctx);
      break;
    case NCP_CONF_ACK:
      if (!matching || n != expected_len ||
          clib_memcmp (opt, expected, n) ||
          !ncp_value_valid (ncp, ncp->local) ||
          (pppoe_fsm_peer_acked (ncp->state) &&
           !clib_memcmp (ncp->local, ncp->peer, ncp_value_size (ncp))))
        return;
      ncp->attempts = 0;
      ncp->state = pppoe_fsm_event (ncp->state, PPPOE_FSM_RCA);
      break;
    case NCP_CONF_NAK:
      if (!matching || n != expected_len ||
          opt[0] != ncp_option_type (ncp) || opt[1] != expected_len ||
          !ncp_value_valid (ncp, opt + 2) ||
          (pppoe_fsm_peer_acked (ncp->state) &&
           !clib_memcmp (opt + 2, ncp->peer, ncp_value_size (ncp))))
        return;
      clib_memcpy_fast (ncp->local, opt + 2, ncp_value_size (ncp));
      ncp->request_sent = 0;
      ncp->state = pppoe_fsm_event (ncp->state, PPPOE_FSM_RCN);
      ncp->id++;
      ncp->deadline = now;
      break;
    case NCP_CONF_REJ:
      if (matching && n == expected_len && !clib_memcmp (opt, expected, n))
        ncp->state = PPPOE_NCP_FAILED;
      break;
    case NCP_TERM_REQ:
      ncp_send (ncp, send, ctx, NCP_TERM_ACK, id, 0, 0);
      ncp->state = PPPOE_NCP_FAILED;
      break;
    case NCP_TERM_ACK:
      break;
    case NCP_CODE_REJ:
      if (n && opt[0] >= NCP_CONF_REQ && opt[0] <= NCP_CODE_REJ)
        ncp->state = PPPOE_NCP_FAILED;
      break;
    default:
      if (ncp->peer_mru >= 8)
        ncp_send (ncp, send, ctx, NCP_CODE_REJ, ++ncp->code_reject_id,
                  data, clib_min (plen, ncp->peer_mru - 4));
      break;
    }
}

u8 *
format_pppoe_ncp_state (u8 *s, va_list *args)
{
  const pppoe_ncp_t *ncp = va_arg (*args, const pppoe_ncp_t *);
  const char *names[] = { "Down", "Req-Sent", "Ack-Rcvd", "Ack-Sent",
                          "Opened", "Failed" };
  s = format (s, "%s", names[ncp->state]);
  if (ncp->state != PPPOE_NCP_OPENED)
    return s;

  if (ncp->protocol == PPPOE_IPCP_PROTOCOL)
    return format (s, " local %u.%u.%u.%u peer %u.%u.%u.%u",
                   ncp->local[0], ncp->local[1], ncp->local[2], ncp->local[3],
                   ncp->peer[0], ncp->peer[1], ncp->peer[2], ncp->peer[3]);
  s = format (s, " local-iid ");
  for (u8 i = 0; i < 8; i++)
    s = format (s, "%02x", ncp->local[i]);
  s = format (s, " peer-iid ");
  for (u8 i = 0; i < 8; i++)
    s = format (s, "%02x", ncp->peer[i]);
  return s;
}
