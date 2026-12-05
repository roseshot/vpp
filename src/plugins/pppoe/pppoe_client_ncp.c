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
  IPCP_PRIMARY_DNS = 129,
  IPCP_SECONDARY_DNS = 131,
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
ncp_option (const pppoe_ncp_t *ncp, u8 out[18])
{
  u8 n = ncp_value_size (ncp);
  out[0] = ncp_option_type (ncp);
  out[1] = n + 2;
  clib_memcpy_fast (out + 2, ncp->local, n);
  u8 len = n + 2;
  if (ncp->protocol == PPPOE_IPCP_PROTOCOL)
    for (u8 i = 0; i < 2; i++)
      if (ncp->dns_mask & (1 << i))
        {
          out[len++] = IPCP_PRIMARY_DNS + 2 * i;
          out[len++] = 6;
          clib_memcpy_fast (out + len, ncp->dns[i], 4);
          len += 4;
        }
  return len;
}

/* A DNS Reject disables only that optional address. Validate the entire
 * ordered option subset before applying any changes. */
static int
ncp_adjust_ipcp (pppoe_ncp_t *ncp, const u8 *opt, u16 len, int reject)
{
  u8 expected[18], local[4], dns[2][4], mask = ncp->dns_mask;
  u8 total = ncp_option (ncp, expected), offset = 0;
  u8 address_rejected = 0, appended = 0;
  clib_memcpy_fast (local, ncp->local, 4);
  clib_memcpy_fast (dns, ncp->dns, sizeof (dns));
  if (!len)
    return 0;
  while (len)
    {
      if (len < 2 || opt[1] < 2 || opt[1] > len)
        return 0;
      u8 size = opt[1], i = offset;
      while (i < total && expected[i] != opt[0])
        i += 6;
      if (i == total)
        {
          if (reject)
            return 0;
          for (u8 j = 0; j < total; j += 6)
            if (expected[j] == opt[0])
              return 0;
          /* Ignore unrequested options appended to a valid Nak. */
          appended = 1;
          opt += size;
          len -= size;
          continue;
        }
      if (appended || size != 6 ||
          (reject && clib_memcmp (opt, expected + i, 6)))
        return 0;
      offset = i + 6;
      if (opt[0] == 3)
        {
          if (reject)
            address_rejected = 1;
          else
            {
              if (!ncp_value_valid (ncp, opt + 2) ||
                  (pppoe_fsm_peer_acked (ncp->state) &&
                   !clib_memcmp (opt + 2, ncp->peer, 4)))
                return 0;
              clib_memcpy_fast (local, opt + 2, 4);
            }
        }
      else
        {
          u8 j = (opt[0] - IPCP_PRIMARY_DNS) / 2;
          if (reject)
            {
              mask &= ~(1 << j);
              clib_memset (dns[j], 0, 4);
            }
          else
            {
              if (!ncp_value_valid (ncp, opt + 2))
                return 0;
              clib_memcpy_fast (dns[j], opt + 2, 4);
            }
        }
      opt += 6;
      len -= 6;
    }
  if (address_rejected)
    ncp->state = PPPOE_NCP_FAILED;
  clib_memcpy_fast (ncp->local, local, 4);
  clib_memcpy_fast (ncp->dns, dns, sizeof (dns));
  ncp->dns_mask = mask;
  return 1;
}

/* Generate a link-local IID suggestion, clearing the universal bit.
 * Avoid zero and both current identifiers; no global address is assigned. */
static void
ncp_suggest_iid (const pppoe_ncp_t *ncp, u8 out[8], const u8 avoid[8])
{
  clib_memcpy_fast (out, ncp->local, 8);
  out[0] &= ~2;
  do
    {
      out[7]++;
      if (!out[7])
        out[6]++;
    }
  while (!ncp_value_valid (ncp, out) ||
         !clib_memcmp (out, ncp->local, 8) ||
         !clib_memcmp (out, ncp->peer, 8) ||
         !clib_memcmp (out, avoid, 8));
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
  pppoe_fsm_limits_t limits = ncp->limits;
  clib_memset (ncp, 0, sizeof (*ncp));
  ncp->id = id;
  ncp->limits = limits;
}

void
pppoe_ncp_start (pppoe_ncp_t *ncp, u16 protocol, const u8 mac[6])
{
  pppoe_ncp_reset (ncp);
  ncp->protocol = protocol;
  ncp->state = PPPOE_NCP_REQ_SENT;
  ncp->id++;
  if (protocol == PPPOE_IPCP_PROTOCOL)
    ncp->dns_mask = 3;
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
  if (ncp->deadline > now)
    return;
  if (ncp->state == PPPOE_FSM_STOPPING)
    {
      ncp->state = pppoe_fsm_event (ncp->state, PPPOE_FSM_TO_EXPIRED);
      return;
    }
  if (ncp->state == PPPOE_NCP_DOWN || ncp->state == PPPOE_NCP_OPENED ||
      pppoe_ncp_unavailable (ncp->state))
    return;
  if (ncp->attempts >= ncp->limits.max_configure)
    {
      /* RFC 1661 TO-: remain available for a new peer request. */
      ncp->state = pppoe_fsm_event (ncp->state, PPPOE_FSM_TO_EXPIRED);
      return;
    }

  if (pppoe_fsm_local_acked (ncp->state))
    ncp->id++;
  ncp->state = pppoe_fsm_event (ncp->state, PPPOE_FSM_TO_MORE);
  u8 option[18];
  u8 len = ncp_option (ncp, option);
  ncp->request_sent = ncp_send (ncp, send, ctx, NCP_CONF_REQ, ncp->id,
                               option, len);
  ncp->attempts++;
  ncp->deadline = now + ncp->limits.restart_time;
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

  /* Do not append the IID again after a repeated omission. A later
   * request containing an IID may restart this NCP. */
  if (ncp->state == PPPOE_FSM_STOPPED &&
      ncp->protocol == PPPOE_IPV6CP_PROTOCOL && !seen && ncp->iid_missing_nak)
    goto done;

  if (ncp->state == PPPOE_NCP_OPENED || ncp->state == PPPOE_FSM_STOPPED)
    {
      ncp->state = PPPOE_NCP_REQ_SENT;
      ncp->request_sent = 0;
      ncp->attempts = 0;
      ncp->configure_changes = 0;
      ncp->id++;
      ncp->deadline = now;
      ncp->iid_missing_nak = 0;
      ncp->nak_count = 0;
    }
  /* A successfully transmitted Ack is the RCR+ event. */
  u8 acked = 0;
  if (vec_len (reject))
    ncp_send (ncp, send, ctx, NCP_CONF_REJ, id, reject, vec_len (reject));
  else if (ncp->protocol == PPPOE_IPV6CP_PROTOCOL && (!seen || bad_value))
    {
      if (ncp->nak_count >= ncp->limits.max_failure ||
          (!seen && ncp->iid_missing_nak) ||
          (seen && !ncp_value_valid (ncp, peer) &&
           !ncp_value_valid (ncp, ncp->local)))
        {
          if (seen)
            ncp_send (ncp, send, ctx, NCP_CONF_REJ, id, data, len);
          /* Do not publish IPv6 without an IID. A later valid request
           * can restart this NCP while the other family stays up. */
          ncp->state = PPPOE_FSM_STOPPED;
          goto done;
        }
      u8 suggested[10] = { 1, 10 };
      ncp_suggest_iid (ncp, suggested + 2, peer);
      if (ncp_send (ncp, send, ctx, NCP_CONF_NAK, id, suggested, 10))
        {
          ncp->nak_count++;
          clib_memcpy_fast (ncp->last_iid_nak, suggested + 2, 8);
          if (!seen)
            ncp->iid_missing_nak = 1;
        }
    }
  else if (bad_value)
    {
      /* Suggest a known acceptable address, never invent one for the AC. */
      if (ncp->nak_count < ncp->limits.max_failure &&
          ncp_value_valid (ncp, ncp->peer) &&
          clib_memcmp (ncp->peer, ncp->local, 4) &&
          clib_memcmp (ncp->peer, peer, 4))
        {
          u8 suggested[6] = { 3, 6 };
          clib_memcpy_fast (suggested + 2, ncp->peer, 4);
          if (ncp_send (ncp, send, ctx, NCP_CONF_NAK, id, suggested, 6))
            ncp->nak_count++;
        }
      else
        ncp_send (ncp, send, ctx, NCP_CONF_REJ, id, data, len);
    }
  else if (ncp_send (ncp, send, ctx, NCP_CONF_ACK, id, data, len))
    {
      clib_memcpy_fast (ncp->peer, peer, n);
      ncp->nak_count = 0;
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
  /* RFC 1661 RTR in Stopping/Stopped: acknowledge repeated termination.
   * In Stopped a new peer Configure-Request can reopen the NCP. */
  if (ncp->state == PPPOE_FSM_STOPPING ||
      ncp->state == PPPOE_FSM_STOPPED)
    {
      if (code == NCP_TERM_REQ ||
          (ncp->state == PPPOE_FSM_STOPPED &&
           (code == NCP_CONF_ACK || code == NCP_CONF_NAK || code == NCP_CONF_REJ)))
        ncp_send (ncp, send, ctx, NCP_TERM_ACK, id, 0, 0);
      if (ncp->state == PPPOE_FSM_STOPPING && code == NCP_TERM_ACK)
        ncp->state = pppoe_fsm_event (ncp->state, PPPOE_FSM_RTA);
      if ((code > NCP_CODE_REJ || !code) && ncp->peer_mru >= 8)
        ncp_send (ncp, send, ctx, NCP_CODE_REJ, ++ncp->code_reject_id,
                  data, clib_min (plen, ncp->peer_mru - 4));
      if (ncp->state == PPPOE_FSM_STOPPING || code != NCP_CONF_REQ)
        return;
    }
  const u8 *opt = data + 4;
  u16 n = plen - 4;
  u8 expected[18];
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
      ncp->state = pppoe_fsm_configure_event (
        ncp->state, PPPOE_FSM_RCA, &ncp->attempts, ncp->limits.max_configure,
        &ncp->id, &ncp->request_sent, &ncp->deadline, now);
      break;
    case NCP_CONF_NAK:
    case NCP_CONF_REJ:
      if (!matching)
        return;
      if (ncp->protocol == PPPOE_IPCP_PROTOCOL)
        {
          if (!ncp_adjust_ipcp (ncp, opt, n, code == NCP_CONF_REJ))
            return;
        }
      else
        {
          if (n != expected_len || opt[0] != ncp_option_type (ncp) ||
              opt[1] != expected_len)
            return;
          if (code == NCP_CONF_REJ)
            {
              if (!clib_memcmp (opt, expected, n))
                ncp->state = PPPOE_NCP_FAILED;
              return;
            }
          if (!ncp_value_valid (ncp, opt + 2))
            return;
          if (!clib_memcmp (opt + 2, ncp->last_iid_nak, 8) ||
              (pppoe_fsm_peer_acked (ncp->state) &&
               !clib_memcmp (opt + 2, ncp->peer, 8)))
            {
              u8 next[8];
              ncp_suggest_iid (ncp, next, opt + 2);
              clib_memcpy_fast (ncp->local, next, 8);
            }
          else
            clib_memcpy_fast (ncp->local, opt + 2, 8);
        }
      if (ncp->state == PPPOE_NCP_FAILED)
        break;
      if (++ncp->configure_changes > 4U * ncp->limits.max_configure)
        {
          ncp->state = PPPOE_NCP_FAILED;
          break;
        }
      ncp->state = pppoe_fsm_configure_event (
        ncp->state, PPPOE_FSM_RCN, &ncp->attempts, ncp->limits.max_configure,
        &ncp->id, &ncp->request_sent, &ncp->deadline, now);
      break;
    case NCP_TERM_REQ:
      ncp_send (ncp, send, ctx, NCP_TERM_ACK, id, 0, 0);
      ncp->state = pppoe_fsm_event (ncp->state, PPPOE_FSM_RTR);
      if (ncp->state == PPPOE_FSM_STOPPING)
        {
          ncp->attempts = 0;
          ncp->deadline = now + ncp->limits.restart_time;
        }
      break;
    case NCP_TERM_ACK:
      if (ncp->state == PPPOE_NCP_OPENED)
        {
          /* RTA in Opened: withdraw this family and renegotiate. */
          ncp->attempts = 0;
          ncp->configure_changes = 0;
          ncp->nak_count = 0;
          ncp->iid_missing_nak = 0;
          ncp->state = pppoe_fsm_configure_event (
            ncp->state, PPPOE_FSM_RTA, &ncp->attempts, ncp->limits.max_configure,
            &ncp->id, &ncp->request_sent, &ncp->deadline, now);
        }
      else
        ncp->state = pppoe_fsm_event (ncp->state, PPPOE_FSM_RTA);
      break;
    case NCP_CODE_REJ:
      if (n && opt[0] >= NCP_CONF_REQ && opt[0] <= NCP_CODE_REJ)
        ncp->state = PPPOE_NCP_FAILED;
      else if (n)
        ncp->state = pppoe_fsm_event (ncp->state, PPPOE_FSM_RXJ_GOOD);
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
                          "Opened", "Failed", "Closing", "Stopping",
                          "Closed", "Stopped" };
  s = format (s, "%s", names[ncp->state]);
  if (ncp->state != PPPOE_NCP_OPENED)
    return s;

  if (ncp->protocol == PPPOE_IPCP_PROTOCOL)
    {
      s = format (s, " local %u.%u.%u.%u peer %u.%u.%u.%u",
                  ncp->local[0], ncp->local[1], ncp->local[2], ncp->local[3],
                  ncp->peer[0], ncp->peer[1], ncp->peer[2], ncp->peer[3]);
      for (u8 i = 0; i < 2; i++)
        if ((ncp->dns_mask & (1 << i)) && ncp_value_valid (ncp, ncp->dns[i]))
          s = format (s, " dns%u %u.%u.%u.%u", i + 1, ncp->dns[i][0],
                      ncp->dns[i][1], ncp->dns[i][2], ncp->dns[i][3]);
      return s;
    }
  s = format (s, " local-iid ");
  for (u8 i = 0; i < 8; i++)
    s = format (s, "%02x", ncp->local[i]);
  s = format (s, " peer-iid ");
  for (u8 i = 0; i < 8; i++)
    s = format (s, "%02x", ncp->peer[i]);
  return s;
}
