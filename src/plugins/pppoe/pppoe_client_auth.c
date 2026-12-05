/* SPDX-License-Identifier: Apache-2.0 */
/* PPP peer authentication, RFC 1334 PAP and RFC 1994 CHAP-MD5. */
#include <pppoe/pppoe_client_auth.h>
#include <vnet/crypto/crypto.h>
#include <vppinfra/vec.h>

#define AUTH_TIMEOUT 3
#define AUTH_MAX_REQUESTS 5

/* Prevent optimizing away erasure of temporary secret-bearing vectors. */
static void
auth_wipe (u8 *v)
{
  volatile u8 *p = v;
  for (uword i = 0; i < vec_len (v); i++)
    p[i] = 0;
}

void
pppoe_auth_reset (pppoe_auth_t *auth)
{
  auth->state = PPPOE_AUTH_DOWN;
  auth->protocol = 0;
  auth->attempts = 0;
  auth->sent = 0;
  auth->rechallenge_pending = 0;
  auth->deadline = 0;
}

void
pppoe_auth_free (pppoe_auth_t *auth)
{
  auth_wipe (auth->secret);
  vec_free (auth->secret);
  vec_free (auth->username);
  pppoe_auth_reset (auth);
}

void
pppoe_auth_start (pppoe_auth_t *auth, u16 protocol, f64 now)
{
  pppoe_auth_reset (auth);
  auth->protocol = protocol;
  if (!protocol)
    auth->state = PPPOE_AUTH_COMPLETE;
  else if (protocol == PPPOE_PAP_PROTOCOL &&
           vec_len (auth->username) <= 255 && vec_len (auth->secret) <= 255)
    {
      auth->state = PPPOE_AUTH_PAP_WAIT;
      auth->deadline = now;
    }
  else if (protocol == PPPOE_CHAP_PROTOCOL && vec_len (auth->username) &&
           vec_len (auth->secret))
    {
      auth->state = PPPOE_AUTH_CHAP_CHALLENGE;
      auth->deadline = now + AUTH_TIMEOUT * AUTH_MAX_REQUESTS;
    }
  else
    auth->state = PPPOE_AUTH_FAILED;
}

static int
auth_packet (pppoe_auth_send_fn send, void *ctx, u16 protocol,
             u8 code, u8 id, const u8 *data, u16 len)
{
  u8 *packet = 0;
  u16 total = len + 4;
  u8 header[4] = { code, id, total >> 8, total & 0xff };
  vec_add (packet, header, sizeof (header));
  if (len)
    vec_add (packet, data, len);
  int ok = send (ctx, protocol, packet, total);
  auth_wipe (packet);
  vec_free (packet);
  return ok;
}

void
pppoe_auth_tick (pppoe_auth_t *auth, f64 now,
                  pppoe_auth_send_fn send, void *ctx)
{
  if (auth->state == PPPOE_AUTH_DOWN ||
      auth->state == PPPOE_AUTH_FAILED || auth->deadline > now)
    return;
  if (auth->state == PPPOE_AUTH_COMPLETE)
    {
      if (auth->rechallenge_pending)
        {
          auth->state = PPPOE_AUTH_FAILED;
          auth->rechallenge_pending = 0;
        }
      return;
    }

  if (auth->state != PPPOE_AUTH_PAP_WAIT ||
      auth->attempts >= AUTH_MAX_REQUESTS)
    {
      auth->state = PPPOE_AUTH_FAILED;
      return;
    }
  u8 *payload = 0;
  vec_add1 (payload, (u8) vec_len (auth->username));
  if (vec_len (auth->username))
    vec_add (payload, auth->username, vec_len (auth->username));
  vec_add1 (payload, (u8) vec_len (auth->secret));
  if (vec_len (auth->secret))
    vec_add (payload, auth->secret, vec_len (auth->secret));
  /* RFC 1334 section 2.2.1: every request gets a new identifier. */
  u8 id = auth->id + 1;
  if (auth_packet (send, ctx, PPPOE_PAP_PROTOCOL, 1, id, payload,
                   vec_len (payload)))
    {
      auth->id = id;
      auth->sent = 1;
    }
  auth_wipe (payload);
  vec_free (payload);
  auth->attempts++;
  auth->deadline = now + AUTH_TIMEOUT;
}

/* CHAP uses raw MD5(id || secret || challenge), not HMAC-MD5. Reuse the
 * existing VNET crypto engine abstraction; no direct OpenSSL dependency.
 */
static int
auth_chap_digest (pppoe_auth_t *auth, u8 id, const u8 *challenge,
                  u8 challenge_len, u8 digest[16])
{
  vnet_crypto_hash_ctx_t *hash =
    vnet_crypto_hash_ctx_create (VNET_CRYPTO_HASH_ALG_MD5);
  if (!hash)
    return 0;
  u8 *input = 0;
  vec_add1 (input, id);
  vec_add (input, auth->secret, vec_len (auth->secret));
  vec_add (input, challenge, challenge_len);
  vnet_crypto_hash_op_t op;
  vnet_crypto_hash_op_init (&op);
  op.ctx = hash;
  op.src = input;
  op.len = vec_len (input);
  op.digest = digest;
  int ok = vnet_crypto_process_hash_ops (vlib_get_main (), &op, 0, 1) == 1 &&
           op.status == VNET_CRYPTO_OP_STATUS_COMPLETED;
  auth_wipe (input);
  vec_free (input);
  vnet_crypto_hash_ctx_destroy (hash);
  return ok;
}

void
pppoe_auth_input (pppoe_auth_t *auth, u16 protocol, const u8 *data,
                   u16 len, f64 now, pppoe_auth_send_fn send, void *ctx)
{
  if (len < 4 || protocol != auth->protocol ||
      auth->state == PPPOE_AUTH_DOWN || auth->state == PPPOE_AUTH_FAILED)
    return;

  /* Do not allow a queued late CHAP result or another challenge to
   * revive an expired initial authentication or rechallenge. */
  if (protocol == PPPOE_CHAP_PROTOCOL &&
      (auth->state != PPPOE_AUTH_COMPLETE || auth->rechallenge_pending) &&
      now >= auth->deadline)
    {
      auth->state = PPPOE_AUTH_FAILED;
      auth->rechallenge_pending = 0;
      return;
    }

  u16 plen = ((u16) data[2] << 8) | data[3];
  if (plen < 4 || plen > len)
    return;
  u8 code = data[0], id = data[1];
  const u8 *body = data + 4;
  u16 n = plen - 4;

  if (protocol == PPPOE_PAP_PROTOCOL)
    {
      if (auth->state != PPPOE_AUTH_PAP_WAIT || !auth->sent ||
          id != auth->id || !n || body[0] != n - 1)
        return;
      if (code == 2)
        auth->state = PPPOE_AUTH_COMPLETE;
      else if (code == 3)
        auth->state = PPPOE_AUTH_FAILED;
      return;
    }

  if (protocol != PPPOE_CHAP_PROTOCOL)
    return;
  if (code == 1 &&
      (auth->state == PPPOE_AUTH_CHAP_CHALLENGE ||
       auth->state == PPPOE_AUTH_CHAP_RESULT ||
       auth->state == PPPOE_AUTH_COMPLETE))
    {
      if (n < 2 || !body[0] || body[0] > n - 1)
        return;
      u8 digest[16];
      if (!auth_chap_digest (auth, id, body + 1, body[0], digest))
        {
          auth->state = PPPOE_AUTH_FAILED;
          return;
        }

      u8 *reply = 0;
      vec_add1 (reply, (u8) sizeof (digest));
      vec_add (reply, digest, sizeof (digest));
      vec_add (reply, auth->username, vec_len (auth->username));
      int ok = auth_packet (send, ctx, protocol, 2, id, reply,
                            vec_len (reply));
      auth_wipe (reply);
      vec_free (reply);
      if (!ok)
        {
          auth->state = PPPOE_AUTH_FAILED;
          return;
        }
      auth->id = id;
      /* RFC 1994 permits challenges in the network phase. Keep the
       * initial authentication complete so NCP and forwarding stay up. */
      if (auth->state == PPPOE_AUTH_COMPLETE)
        {
          if (!auth->rechallenge_pending)
            auth->deadline = now + AUTH_TIMEOUT * AUTH_MAX_REQUESTS;
          auth->rechallenge_pending = 1;
        }
      else
        {
          /* Bound initial authentication from auth_start, even if the
           * peer sends repeated Challenge packets without a result. */
          auth->state = PPPOE_AUTH_CHAP_RESULT;
        }
    }
  else if ((auth->state == PPPOE_AUTH_CHAP_RESULT ||
            auth->rechallenge_pending) && id == auth->id)
    {
      if (code == 3 || code == 4)
        {
          auth->rechallenge_pending = 0;
          auth->state = code == 3 ? PPPOE_AUTH_COMPLETE : PPPOE_AUTH_FAILED;
        }
    }
}

u8 *
format_pppoe_auth_state (u8 *s, va_list *args)
{
  const pppoe_auth_t *auth = va_arg (*args, const pppoe_auth_t *);
  const char *states[] = { "Down", "PAP-Wait", "CHAP-Challenge",
                           "CHAP-Result", "Complete", "Failed" };
  return format (s, "%s", states[auth->state]);
}
