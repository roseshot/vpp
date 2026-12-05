/* SPDX-License-Identifier: Apache-2.0 */
/* Native RFC 2516 discovery; PPP negotiation is a separate state machine. */

#include <vlib/vlib.h>
#include <ppp/packet.h>
#include <pppoe/pppoe.h>
#include <pppoe/pppoe_client_control.h>
#include <vnet/api_errno.h>
#include <pppoe/pppoe_client_lcp.h>
#include <pppoe/pppoe_client_auth.h>
#include <pppoe/pppoe_client_ncp.h>
#include <vppinfra/atomics.h>

enum
{
  DISC_PADI = 0x09,
  DISC_PADO = 0x07,
  DISC_PADR = 0x19,
  DISC_PADS = 0x65,
  DISC_PADT = 0xa7,
  TAG_SERVICE = 0x0101,
  TAG_AC_NAME = 0x0102,
  TAG_HOST_UNIQ = 0x0103,
  TAG_AC_COOKIE = 0x0104,
  TAG_RELAY = 0x0110,
  TAG_MAX_PAYLOAD = 0x0120,
};

typedef enum
{
  DISC_WAIT_PADO,
  DISC_WAIT_PADS,
  DISC_ESTABLISHED,
  DISC_OFFER,
  DISC_NO_OFFER,
} discovery_state_t;

typedef struct
{
  u8 ver_type;
  u8 code;
  u16 session_id;
  u16 length;
} discovery_header_t;

STATIC_ASSERT_SIZEOF (discovery_header_t, 6);

typedef struct
{
  u8 mac[6];
  u8 *name;
  u8 *tags;
  u16 max_payload;
} discovery_offer_t;

/* Only changes in observable runtime state produce events. Packet counters
 * and borrowed strings are deliberately excluded from this compact key. */
typedef struct
{
  u32 network_sw_if_index;
  u32 state, last_reason;
  u16 session_id, last_error_tag;
  u8 dial, lcp_opened, auth_complete, ip4_up, ip6_up, closing;
  u8 local_ip4[4], peer_ip4[4], local_ip6[16];
} client_event_key_t;

typedef struct
{
  u32 sw_if_index, instance, generation;
  discovery_state_t state;
  client_event_key_t last_event;
  u8 event_valid;
  pppoe_client_reason_t last_reason;
  u8 dial;
  u8 disconnect_requested;
  u8 local[6];
  u8 peer[6];
  u8 *ac_name;
  u8 *wanted_ac_name;
  u8 *service_name;
  u16 requested_payload, advertised_payload, offered_payload;
  u16 last_error_tag;
  u64 discovery_errors;
  u8 wanted_ac_mac[6];
  u8 wanted_ac_mac_set;
  u64 host_uniq;
  u16 session_id;
  u8 attempts;
  u8 reject_id;
  f64 deadline;
  u8 *padr_tags;
  discovery_offer_t *offers;
  pppoe_lcp_t lcp;
  pppoe_auth_t auth;
  pppoe_ncp_t ipcp;
  pppoe_ncp_t ipv6cp;
  pppoe_client_network_t network;
  u64 padi_tx, pado_rx, padr_tx, pads_rx, padt_tx, padt_rx;
  u64 ppp_tx, ppp_rx;
} discovery_client_t;

typedef struct
{
  u32 sw_if_index, instance;
  pppoe_client_config_t cfg;
} client_config_entry_t;

/* Only thread 0 touches the pool and protocol state. Workers only consult
 * the interface map, published under the worker barrier, and hand off buffers.
 */
static discovery_client_t *clients;
static client_config_entry_t *configs;
static uword *config_by_instance;
static uword *client_by_instance;
static u64 next_host_uniq;
static u32 next_generation;
static u32 pending_packets;
static vlib_node_registration_t pppoe_client_discovery_process;

enum
{
  DISC_EVENT_RX = 1,
  DISC_EVENT_KICK,
  DISC_MAX_PENDING = 128,
  DISC_MAX_PAYLOAD = 1494,
  DISC_MAX_PADI_TAGS = 1478,
  /* Also the fixed capacity of pppoe_client_config/details in the API. */
  DISC_MAX_SERVICE = 1456,
  DISC_OFFER_LIFETIME = 15,
  DISC_MAX_OFFERS = 32,
};

static u64
client_instance_key (u32 sw_if_index, u32 instance)
{
  return ((u64) sw_if_index << 32) | instance;
}

static discovery_client_t *
discovery_find (u32 sw_if_index, u32 instance)
{
  uword *p = hash_get (client_by_instance,
                       client_instance_key (sw_if_index, instance));
  return p ? pool_elt_at_index (clients, p[0]) : 0;
}

static client_config_entry_t *
config_find (u32 sw_if_index, u32 instance)
{
  uword *p = hash_get (config_by_instance,
                       client_instance_key (sw_if_index, instance));
  return p ? pool_elt_at_index (configs, p[0]) : 0;
}

/* This identity must be unique even before NCP publishes the session. */
static discovery_client_t *
discovery_find_session (u32 sw_if_index, const u8 *peer, u16 sid)
{
  discovery_client_t *c;
  pool_foreach (c, clients)
    if (c->sw_if_index == sw_if_index && c->state == DISC_ESTABLISHED &&
        c->session_id == sid && !clib_memcmp (c->peer, peer, 6))
      return c;
  return 0;
}

/* Locate the owner by its opaque Host-Uniq before full tag validation. */
static discovery_client_t *
discovery_find_token (u32 sw_if_index, const u8 *data, u16 len)
{
  while (len >= 4)
    {
      u16 type = ((u16) data[0] << 8) | data[1];
      u16 n = ((u16) data[2] << 8) | data[3];
      data += 4;
      len -= 4;
      if (n > len || !type)
        return 0;
      if (type == TAG_HOST_UNIQ && n == sizeof (u64))
        {
          discovery_client_t *c;
          pool_foreach (c, clients)
            if (c->sw_if_index == sw_if_index &&
                !clib_memcmp (data, &c->host_uniq, n))
              return c;
          return 0;
        }
      data += n;
      len -= n;
    }
  return 0;
}

static void
config_free (pppoe_client_config_t *cfg)
{
  pppoe_auth_t auth = { .username = cfg->username, .secret = cfg->password };
  pppoe_auth_free (&auth);
  vec_free (cfg->ac.name);
  vec_free (cfg->service_name);
  clib_memset (cfg, 0, sizeof (*cfg));
}

static void
config_remove (client_config_entry_t *entry)
{
  hash_unset (config_by_instance,
              client_instance_key (entry->sw_if_index, entry->instance));
  config_free (&entry->cfg);
  pool_put (configs, entry);
}

static void
discovery_append_tag (u8 **tags, u16 type, const void *value, u16 length)
{
  u16 header[2] = { clib_host_to_net_u16 (type),
                    clib_host_to_net_u16 (length) };
  vec_add (*tags, (u8 *) header, sizeof (header));
  if (length)
    vec_add (*tags, (const u8 *) value, length);
}

static void
discovery_session_args (discovery_client_t *c,
                        vnet_pppoe_add_del_session_args_t *a)
{
  *a = (vnet_pppoe_add_del_session_args_t) {
    .is_client = 1,
    .is_managed = 1,
    .session_id = c->session_id,
    .encap_if_index = c->sw_if_index,
    .client_mru = c->lcp.local_mru,
  };
  clib_memcpy_fast (a->client_mac, c->peer, 6);
}

static void
discovery_network_down (discovery_client_t *c)
{
  pppoe_client_network_down (&c->network);
}

static void
discovery_offers_free (discovery_client_t *c)
{
  discovery_offer_t *o;
  vec_foreach (o, c->offers)
    {
      vec_free (o->name);
      vec_free (o->tags);
    }
  vec_free (c->offers);
}

static void
discovery_select_offer (discovery_client_t *c, const discovery_offer_t *o)
{
  vec_free (c->ac_name);
  vec_free (c->padr_tags);
  c->ac_name = vec_dup (o->name);
  c->padr_tags = vec_dup (o->tags);
  c->offered_payload = o->max_payload;
  clib_memcpy_fast (c->peer, o->mac, 6);
}

static void discovery_remove (discovery_client_t *c);
static void discovery_notify (vlib_main_t *vm, discovery_client_t *c);
static void discovery_notify_removed (vlib_main_t *vm, u32 sw_if_index, u32 instance,
                                      pppoe_client_reason_t reason);

/* Conservatively include VLAN bytes in the access hardware budget.
 * Do not assume a software MTU change increases physical frame capacity. */
static u16
discovery_access_payload (discovery_client_t *c)
{
  vnet_main_t *vnm = vnet_get_main ();
  if (c->requested_payload <= PPPOE_LCP_MRU ||
      !vnet_sw_interface_is_api_valid (vnm, c->sw_if_index))
    return PPPOE_LCP_MRU;
  vnet_hw_interface_t *hw = vnet_get_sup_hw_interface (vnm, c->sw_if_index);
  u8 *rewrite = pppoe_client_eth_rewrite (vnm, c->sw_if_index, c->peer,
                                          ETHERNET_TYPE_PPPOE_DISCOVERY);
  u32 l2 = vec_len (rewrite);
  vec_free (rewrite);
  if (l2 < sizeof (ethernet_header_t))
    return PPPOE_LCP_MRU;
  u32 overhead = 8 + l2 - sizeof (ethernet_header_t);
  u32 hw_mtu = vnet_hw_interface_get_mtu (vnm, hw->hw_if_index);
  u32 sw_mtu = vnet_sw_interface_get_mtu (vnm, c->sw_if_index, VNET_MTU_L3);
  if (hw_mtu <= overhead || sw_mtu <= 8)
    return PPPOE_LCP_MRU;
  u32 payload = clib_min (hw_mtu - overhead, sw_mtu - 8);
  payload = clib_min (payload, PPPOE_LCP_MAX_MRU);
  return clib_max (PPPOE_LCP_MRU, clib_min (payload, c->requested_payload));
}

static void
discovery_restart (discovery_client_t *c)
{
  discovery_network_down (c);
  /* Invalidate queued control packets from the previous PPP session. */
  if (pppoe_client_discovery_enabled (c->sw_if_index))
    {
      vlib_main_t *vm = vlib_get_main ();
      vlib_worker_thread_barrier_sync (vm);
      c->generation =
        pppoe_main.discovery_generation_by_sw_if_index[c->sw_if_index] =
          ++next_generation;
      vlib_worker_thread_barrier_release (vm);
    }
  vec_free (c->padr_tags);
  vec_free (c->ac_name);
  discovery_offers_free (c);
  c->state = DISC_WAIT_PADO;
  c->lcp.state = PPPOE_LCP_DOWN;
  c->lcp.max_mru = PPPOE_LCP_MRU;
  c->lcp.local_mru = c->lcp.peer_mru = 0;
  c->lcp.tx_mru_cap = 0;
  c->lcp.rejected_codes = 0;
  c->lcp.local_magic = c->lcp.peer_magic = 0;
  c->advertised_payload = discovery_access_payload (c);
  c->offered_payload = PPPOE_LCP_MRU;
  pppoe_auth_reset (&c->auth);
  pppoe_ncp_reset (&c->ipcp);
  pppoe_ncp_reset (&c->ipv6cp);
  c->session_id = 0;
  c->attempts = 0;
  c->deadline = 0;
  c->host_uniq = clib_host_to_net_u64 (++next_host_uniq);
  clib_memset (c->peer, 0xff, sizeof (c->peer));
}

static void
discovery_send (vlib_main_t *vm, discovery_client_t *c, u8 code)
{
  vnet_main_t *vnm = vnet_get_main ();
  u8 *tags = 0;
  u32 bi, length;
  u16 sid = code == DISC_PADT ? c->session_id : 0;
  u8 *rewrite = 0;
  discovery_header_t *ph;
  vlib_buffer_t *b;
  vlib_frame_t *f;

  if (!vnet_sw_interface_is_api_valid (vnm, c->sw_if_index) ||
      !vnet_sw_interface_is_admin_up (vnm, c->sw_if_index))
    return;
  if (code == DISC_PADI)
    {
      discovery_append_tag (&tags, TAG_SERVICE, c->service_name,
                            vec_len (c->service_name));
      if (c->advertised_payload > PPPOE_LCP_MRU)
        {
          u16 value = clib_host_to_net_u16 (c->advertised_payload);
          discovery_append_tag (&tags, TAG_MAX_PAYLOAD, &value, 2);
        }
    }
  else if (code == DISC_PADR)
    tags = vec_dup (c->padr_tags);
  if (code != DISC_PADT)
    discovery_append_tag (&tags, TAG_HOST_UNIQ, &c->host_uniq,
                          sizeof (c->host_uniq));

  rewrite = pppoe_client_eth_rewrite (vnm, c->sw_if_index, c->peer,
                                      ETHERNET_TYPE_PPPOE_DISCOVERY);
  if (!rewrite)
    goto done;
  u32 l2_len = vec_len (rewrite);
  length = l2_len + sizeof (*ph) + vec_len (tags);
  if (vec_len (tags) > DISC_MAX_PAYLOAD ||
      (code == DISC_PADI && vec_len (tags) > DISC_MAX_PADI_TAGS) ||
      length > vlib_buffer_get_default_data_size (vm) ||
      vlib_buffer_alloc (vm, &bi, 1) != 1)
    goto done;

  b = vlib_get_buffer (vm, bi);
  b->current_data = 0;
  b->current_length = length;
  vnet_buffer (b)->sw_if_index[VLIB_RX] = 0;
  vnet_buffer (b)->sw_if_index[VLIB_TX] = c->sw_if_index;
  u8 *data = vlib_buffer_get_current (b);
  clib_memcpy_fast (data, rewrite, l2_len);
  ph = (void *) (data + l2_len);
  ph->ver_type = PPPOE_VER_TYPE;
  ph->code = code;
  ph->session_id = clib_host_to_net_u16 (sid);
  ph->length = clib_host_to_net_u16 (vec_len (tags));
  if (vec_len (tags))
    clib_memcpy_fast (ph + 1, tags, vec_len (tags));

  f = vnet_get_frame_to_sw_interface (vnm, c->sw_if_index);
  ((u32 *) vlib_frame_vector_args (f))[0] = bi;
  f->n_vectors = 1;
  vnet_put_frame_to_sw_interface (vnm, c->sw_if_index, f);
  if (code == DISC_PADI)
    c->padi_tx++;
  else if (code == DISC_PADR)
    c->padr_tx++;
  else if (code == DISC_PADT)
    c->padt_tx++;

done:
  vec_free (rewrite);
  vec_free (tags);
}

/* Session control uses the same Ethernet access interface, but not the IP
 * forwarding adjacency. No session is published during LCP negotiation.
 */
static int
discovery_ppp_send (void *ctx, u16 protocol, const u8 *data, u16 len)
{
  discovery_client_t *c = ctx;
  vlib_main_t *vm = vlib_get_main ();
  vnet_main_t *vnm = vnet_get_main ();
  u32 bi;
  if (!c->session_id || c->state != DISC_ESTABLISHED ||
      !vnet_sw_interface_is_api_valid (vnm, c->sw_if_index) ||
      !vnet_sw_interface_is_admin_up (vnm, c->sw_if_index) ||
      len > (protocol == PPPOE_LCP_PROTOCOL && len ?
               pppoe_lcp_packet_limit (&c->lcp, data[0], 1) :
               pppoe_lcp_tx_mru (&c->lcp)))
    return 0;
  u8 *rewrite = pppoe_client_eth_rewrite (vnm, c->sw_if_index, c->peer,
                                          ETHERNET_TYPE_PPPOE_SESSION);
  if (!rewrite)
    return 0;
  u32 l2_len = vec_len (rewrite);
  u32 header_len = l2_len + sizeof (pppoe_header_t);
  if (len > PPPOE_LCP_MAX_MRU ||
      header_len > vlib_buffer_get_default_data_size (vm) ||
      vlib_buffer_alloc (vm, &bi, 1) != 1)
    {
      vec_free (rewrite);
      return 0;
    }

  vlib_buffer_t *b = vlib_get_buffer (vm, bi);
  b->current_data = 0;
  vlib_buffer_chain_init (b);
  b->current_length = header_len;
  vnet_buffer (b)->sw_if_index[VLIB_RX] = 0;
  vnet_buffer (b)->sw_if_index[VLIB_TX] = c->sw_if_index;
  u8 *packet = vlib_buffer_get_current (b);
  clib_memcpy_fast (packet, rewrite, l2_len);
  vec_free (rewrite);
  pppoe_header_t *ph = (void *) (packet + l2_len);
  ph->ver_type = PPPOE_VER_TYPE;
  ph->code = 0;
  ph->session_id = clib_host_to_net_u16 (c->session_id);
  ph->length = clib_host_to_net_u16 (len + 2);
  ph->ppp_proto = clib_host_to_net_u16 (protocol);
  /* Free the partial chain on allocation failure; the PPP timer retries. */
  vlib_buffer_t *last = b;
  if (len && vlib_buffer_chain_append_data_with_alloc (
               vm, b, &last, (void *) data, len) != len)
    {
      vlib_buffer_free (vm, &bi, 1);
      return 0;
    }
  vlib_frame_t *f = vnet_get_frame_to_sw_interface (vnm, c->sw_if_index);
  ((u32 *) vlib_frame_vector_args (f))[0] = bi;
  f->n_vectors = 1;
  vnet_put_frame_to_sw_interface (vnm, c->sw_if_index, f);
  c->ppp_tx++;
  return 1;
}

static int
discovery_lcp_send (void *ctx, const u8 *data, u16 len)
{
  return discovery_ppp_send (ctx, PPPOE_LCP_PROTOCOL, data, len);
}

/* RFC 1661 section 5.7: reject unknown PPP protocols only after LCP opens.
 * The rejected payload includes the two-byte protocol field and is bounded
 * by the peer MRU, including the four-byte LCP header. */
static void
discovery_protocol_reject (discovery_client_t *c, const u8 *payload,
                           u16 len)
{
  if ((c->lcp.rejected_codes & (1U << 8)) ||
      pppoe_lcp_tx_mru (&c->lcp) < 6)
    return;
  u8 *packet = 0;
  u16 n = clib_min (len, pppoe_lcp_tx_mru (&c->lcp) - 4);
  u16 total = n + 4;
  u8 header[4] = { 8, ++c->reject_id, total >> 8, total & 0xff };
  vec_add (packet, header, sizeof (header));
  vec_add (packet, payload, n);
  discovery_lcp_send (c, packet, total);
  vec_free (packet);
}

/* Withdraw forwarding while retaining the session for LCP termination. */
static void
discovery_begin_close (discovery_client_t *c, f64 now)
{
  if (c->disconnect_requested)
    c->last_reason = PPPOE_REASON_OPERATOR;
  else if (c->lcp.state == PPPOE_LCP_FAILED)
    c->last_reason = PPPOE_REASON_LCP_FAILURE;
  else if (c->auth.state == PPPOE_AUTH_FAILED)
    c->last_reason = PPPOE_REASON_AUTH_FAILURE;
  else if (pppoe_ncp_unavailable (c->ipcp.state) &&
                   pppoe_ncp_unavailable (c->ipv6cp.state))
    c->last_reason = PPPOE_REASON_NCP_FAILURE;
  else if (c->last_reason != PPPOE_REASON_MTU_CHANGED &&
           !pppoe_fsm_terminating (c->lcp.state))
    c->last_reason = PPPOE_REASON_NETWORK_FAILURE;
  discovery_network_down (c);
  pppoe_auth_reset (&c->auth);
  pppoe_ncp_reset (&c->ipcp);
  pppoe_ncp_reset (&c->ipv6cp);
  pppoe_lcp_close (&c->lcp, now, discovery_lcp_send, c);
}

static int
discovery_lcp_closing (const discovery_client_t *c)
{
  return pppoe_fsm_terminating (c->lcp.state) ||
         pppoe_fsm_terminated (c->lcp.state);
}

static void
discovery_auth_sync (discovery_client_t *c, f64 now)
{
  if (c->lcp.state != PPPOE_LCP_OPENED)
    {
      if (c->auth.state != PPPOE_AUTH_DOWN)
        pppoe_auth_reset (&c->auth);
    }
  else if (c->auth.state == PPPOE_AUTH_DOWN)
    pppoe_auth_start (&c->auth, c->lcp.peer_auth, now);
}

static void
discovery_ncp_sync (discovery_client_t *c)
{
  if (c->lcp.state != PPPOE_LCP_OPENED ||
      c->auth.state != PPPOE_AUTH_COMPLETE)
    {
      if (c->ipcp.state != PPPOE_NCP_DOWN)
        pppoe_ncp_reset (&c->ipcp);
      if (c->ipv6cp.state != PPPOE_NCP_DOWN)
        pppoe_ncp_reset (&c->ipv6cp);
      return;
    }

  /* Delay NCP transmission until the transmit path has been tested. */
  if (!pppoe_lcp_probe_ready (&c->lcp))
    return;
  if (c->ipcp.state == PPPOE_NCP_DOWN)
    {
      pppoe_ncp_start (&c->ipcp, PPPOE_IPCP_PROTOCOL, c->local);
      /* RFC 791: IPv4 must support a 68-octet datagram. */
      if (c->lcp.local_mru < 68 || pppoe_lcp_tx_mru (&c->lcp) < 68)
        c->ipcp.state = PPPOE_NCP_FAILED;
    }
  if (c->ipv6cp.state == PPPOE_NCP_DOWN)
    {
      pppoe_ncp_start (&c->ipv6cp, PPPOE_IPV6CP_PROTOCOL, c->local);
      if (c->lcp.local_mru < 1280 || pppoe_lcp_tx_mru (&c->lcp) < 1280)
        c->ipv6cp.state = PPPOE_NCP_FAILED;
    }
  c->ipcp.peer_mru = c->ipv6cp.peer_mru = pppoe_lcp_tx_mru (&c->lcp);
}

/* Synchronize each NCP independently, retaining the managed interface
 * and any other opened family across network-layer renegotiation. */
static int
discovery_network_sync (discovery_client_t *c)
{
  u8 protocols = 0;
  if (c->lcp.state == PPPOE_LCP_OPENED &&
      c->auth.state == PPPOE_AUTH_COMPLETE &&
      pppoe_lcp_probe_ready (&c->lcp))
    {
      if (c->ipcp.state == PPPOE_NCP_OPENED)
        protocols |= PPPOE_CLIENT_IP4;
      if (c->ipv6cp.state == PPPOE_NCP_OPENED)
        protocols |= PPPOE_CLIENT_IP6;
    }
  if (c->network.sw_if_index != ~0 &&
      !vnet_sw_interface_is_admin_up (vnet_get_main (),
                                      c->network.sw_if_index))
    return -1;
  if (c->lcp.state != PPPOE_LCP_OPENED ||
      c->auth.state != PPPOE_AUTH_COMPLETE)
    {
      discovery_network_down (c);
      return 0;
    }
  if (protocols == c->network.protocols)
    return 0;

  ip4_address_t local4, peer4;
  ip6_address_t local6 = { 0 };
  clib_memcpy_fast (&local4, c->ipcp.local, 4);
  clib_memcpy_fast (&peer4, c->ipcp.peer, 4);
  local6.as_u8[0] = 0xfe;
  local6.as_u8[1] = 0x80;
  clib_memcpy_fast (local6.as_u8 + 8, c->ipv6cp.local, 8);
  vnet_pppoe_add_del_session_args_t a;
  discovery_session_args (c, &a);
  return pppoe_client_network_up (&c->network, &a, protocols,
                                  &local4, &peer4, &local6,
                                  clib_min (c->lcp.local_mru, pppoe_lcp_tx_mru (&c->lcp)));
}

/* Validate every tag before changing state. Retain only tags that RFC 2516
 * requires the client to echo in PADR.
 */
static int
discovery_ac_matches (const u8 *wanted_name, const u8 *wanted_mac,
                      u8 mac_set, const u8 *name, const u8 *mac)
{
  return (!vec_len (wanted_name) ||
          (vec_len (wanted_name) == vec_len (name) &&
           !clib_memcmp (wanted_name, name, vec_len (wanted_name)))) &&
         (!mac_set || !clib_memcmp (wanted_mac, mac, 6));
}

/* AC names originate on the wire; escape control bytes in CLI output. */
static u8 *
format_discovery_ac_name (u8 *s, va_list *args)
{
  const u8 *name = va_arg (*args, const u8 *);
  if (!vec_len (name))
    return format (s, "-");
  s = format (s, "'");
  for (uword i = 0; i < vec_len (name); i++)
    {
      u8 ch = name[i];
      if (ch >= 0x20 && ch <= 0x7e && ch != 0x27 && ch != 0x5c)
        s = format (s, "%c", ch);
      else
        s = format (s, "\\x%02x", ch);
    }
  return format (s, "'");
}

/* Return 1 for a valid offer/confirmation, 2 for a correlated PADS error,
 * and 0 for malformed or unrelated packets. Only selected tags enter PADR. */
static int
discovery_parse_tags (discovery_client_t *c, const u8 *data, u16 len,
                      u8 require_ac, u8 **padr_tags, u8 **ac_name,
                      u16 *max_payload, u16 *error_tag)
{
  u8 have_host = 0, have_service = 0, have_ac = 0;
  u8 have_cookie = 0, have_relay = 0, have_max = 0;
  u16 service_count = 0;
  *max_payload = PPPOE_LCP_MRU;
  *error_tag = 0;

  while (len)
    {
      u16 h[2], type, n;
      if (len < sizeof (h))
        return 0;
      clib_memcpy_fast (h, data, sizeof (h));
      type = clib_net_to_host_u16 (h[0]);
      n = clib_net_to_host_u16 (h[1]);
      data += sizeof (h);
      len -= sizeof (h);
      if (n > len)
        return 0;

      switch (type)
        {
        case 0:
          if (n || len)
            return 0;
          break;
        case TAG_HOST_UNIQ:
          if (have_host || n != sizeof (c->host_uniq) ||
              clib_memcmp (data, &c->host_uniq, n))
            return 0;
          have_host = 1;
          break;
        case TAG_SERVICE:
          service_count++;
          if ((!require_ac && !vec_len (c->service_name)) ||
              (n == vec_len (c->service_name) &&
               (!n || !clib_memcmp (data, c->service_name, n))))
            have_service = 1;
          break;
        case TAG_AC_NAME:
          if (have_ac)
            return 0;
          have_ac = 1;
          if (n)
            vec_add (*ac_name, data, n);
          break;
        case TAG_AC_COOKIE:
          if (have_cookie)
            return 0;
          if (require_ac)
            discovery_append_tag (padr_tags, type, data, n);
          have_cookie = 1;
          break;
        case TAG_RELAY:
          if (have_relay)
            return 0;
          if (require_ac)
            discovery_append_tag (padr_tags, type, data, n);
          have_relay = 1;
          break;
        case TAG_MAX_PAYLOAD:
          {
            if (have_max || n != 2)
              return 0;
            have_max = 1;
            /* Accept an exact RFC 4638 echo; smaller MRUs are negotiated
             * by LCP, not by rewriting the Discovery tag. */
            u16 requested = require_ac ? c->advertised_payload :
                                         c->offered_payload;
            if (requested > PPPOE_LCP_MRU &&
                (((u16) data[0] << 8) | data[1]) == requested)
              *max_payload = requested;
            break;
          }
        case 0x0201: /* Service-Name-Error */
        case 0x0202: /* AC-System-Error */
        case 0x0203: /* Generic-Error */
          if (*error_tag)
            return 0;
          *error_tag = type;
          break;
        default:
          break;
        }
      data += n;
      len -= n;
    }

  if (!have_host)
    return 0;
  if (*error_tag)
    return require_ac ? 0 : 2;
  if (!have_service || (require_ac ? !have_ac : service_count != 1))
    return 0;
  if (require_ac)
    {
      discovery_append_tag (padr_tags, TAG_SERVICE, c->service_name,
                            vec_len (c->service_name));
      if (*max_payload > PPPOE_LCP_MRU)
        {
          u16 value = clib_host_to_net_u16 (*max_payload);
          discovery_append_tag (padr_tags, TAG_MAX_PAYLOAD, &value, 2);
        }
    }
  return vec_len (*padr_tags) + 4 + sizeof (c->host_uniq) <= DISC_MAX_PAYLOAD;
}

static void
discovery_rx (vlib_main_t *vm, uword event)
{
  u32 bi = (u32) event;
  u32 generation = (u64) event >> 32;
  vlib_buffer_t *b = vlib_get_buffer (vm, bi);
  u32 sw_if_index = vnet_buffer (b)->sw_if_index[VLIB_RX];
  discovery_client_t *c = 0;
  ethernet_header_t *eth = vlib_buffer_get_current (b);
  discovery_header_t *ph;
  u16 len, sid, type;
  u32 l2_len;
  u8 *tags = 0, *ac_name = 0, *linear_payload = 0;
  const u8 *payload;
  u16 max_payload = PPPOE_LCP_MRU, error_tag = 0;

  if (!pppoe_client_discovery_enabled (sw_if_index) ||
      b->current_length < sizeof (*eth) + sizeof (*ph) ||
      (eth->src_address[0] & 1))
    goto done;

  if (!pppoe_client_parse_l2 (eth, b->current_length, &type, &l2_len) ||
      b->current_length < l2_len + sizeof (*ph))
    goto done;
  ph = (void *) ((u8 *) eth + l2_len);
  len = clib_net_to_host_u16 (ph->length);
  sid = clib_net_to_host_u16 (ph->session_id);
  u32 header_len = l2_len + sizeof (*ph);
  if (ph->ver_type != PPPOE_VER_TYPE ||
      len > vlib_buffer_length_in_chain (vm, b) - header_len)
    goto done;
  if (type == ETHERNET_TYPE_PPPOE_SESSION)
    {
      c = discovery_find_session (sw_if_index, eth->src_address, sid);
      /* Bound scratch allocation by the selected session. */
      if (!c || len > (u32) c->lcp.max_mru + 2)
        goto done;
    }
  else if (type != ETHERNET_TYPE_PPPOE_DISCOVERY || len > DISC_MAX_PAYLOAD)
    goto done;

  payload = (const u8 *) (ph + 1);
  if (len > b->current_length - header_len)
    {
      /* Copy only the declared payload; headers are already contiguous. */
      vec_validate (linear_payload, len - 1);
      u32 copied = b->current_length - header_len;
      if (copied)
        clib_memcpy_fast (linear_payload, payload, copied);
      vlib_buffer_t *segment = b;
      while (copied < len)
        {
          if (!(segment->flags & VLIB_BUFFER_NEXT_PRESENT))
            goto done;
          segment = vlib_get_buffer (vm, segment->next_buffer);
          u32 n = clib_min (len - copied, segment->current_length);
          if (n)
            clib_memcpy_fast (linear_payload + copied,
                              vlib_buffer_get_current (segment), n);
          copied += n;
        }
      payload = linear_payload;
    }
  if (type == ETHERNET_TYPE_PPPOE_DISCOVERY)
    {
      if (ph->code == DISC_PADT)
        c = discovery_find_session (sw_if_index, eth->src_address, sid);
      else if (ph->code == DISC_PADO || ph->code == DISC_PADS)
        c = discovery_find_token (sw_if_index, payload, len);
    }
  /* Only the selected instance's generation matters. Other instances
   * retain valid queued packets when a sibling restarts. */
  if (!c || (i32) (generation - c->generation) < 0 ||
      clib_memcmp (eth->dst_address, c->local, 6) ||
      (type == ETHERNET_TYPE_PPPOE_SESSION && len > c->lcp.max_mru + 2))
    goto done;

  if (type == ETHERNET_TYPE_PPPOE_SESSION)
    {
      if (c->state == DISC_ESTABLISHED && !ph->code &&
          sid == c->session_id && len >= 2 &&
          !clib_memcmp (eth->src_address, c->peer, 6))
        {
          c->ppp_rx++;
          u16 protocol = ((u16) payload[0] << 8) | payload[1];
          u16 limit = protocol == PPPOE_LCP_PROTOCOL && len >= 3 ?
                        pppoe_lcp_packet_limit (&c->lcp, payload[2], 0) :
                        c->lcp.local_mru;
          if (len - 2 > limit)
            goto done;
          f64 now = vlib_time_now (vm);
          if (protocol == PPPOE_LCP_PROTOCOL)
            {
              pppoe_lcp_input (&c->lcp, payload + 2, len - 2, now,
                               discovery_lcp_send, c);
              discovery_auth_sync (c, now);
              discovery_ncp_sync (c);
              switch (c->lcp.rejected_protocol)
                {
                case PPPOE_LCP_PROTOCOL:
                  /* The peer cannot receive any more LCP packets. PADT
                   * ends the session without another LCP transmission. */
                  c->lcp.state = PPPOE_FSM_STOPPED;
                  c->last_reason = PPPOE_REASON_LCP_FAILURE;
                  break;
                case PPP_PROTOCOL_ip4:
                case PPPOE_IPCP_PROTOCOL:
                  c->ipcp.state = PPPOE_NCP_FAILED;
                  break;
                case PPP_PROTOCOL_ip6:
                case PPPOE_IPV6CP_PROTOCOL:
                  c->ipv6cp.state = PPPOE_NCP_FAILED;
                  break;
                case PPPOE_PAP_PROTOCOL:
                case PPPOE_CHAP_PROTOCOL:
                  if (c->lcp.rejected_protocol == c->lcp.peer_auth)
                    c->auth.state = PPPOE_AUTH_FAILED;
                  break;
                default:
                  break;
                }
              c->lcp.rejected_protocol = 0;
            }
          else if (c->lcp.state == PPPOE_LCP_OPENED &&
                   (protocol == PPPOE_PAP_PROTOCOL ||
                    protocol == PPPOE_CHAP_PROTOCOL))
            pppoe_auth_input (&c->auth, protocol, payload + 2, len - 2,
                               now, discovery_ppp_send, c);
          else if (c->lcp.state == PPPOE_LCP_OPENED &&
                   c->auth.state == PPPOE_AUTH_COMPLETE)
            {
              if (protocol == PPPOE_IPCP_PROTOCOL)
                pppoe_ncp_input (&c->ipcp, payload + 2, len - 2, now,
                                 discovery_ppp_send, c);
              else if (protocol == PPPOE_IPV6CP_PROTOCOL)
                pppoe_ncp_input (&c->ipv6cp, payload + 2, len - 2, now,
                                 discovery_ppp_send, c);
              else if (protocol != PPP_PROTOCOL_ip4 &&
                       protocol != PPP_PROTOCOL_ip6 &&
                       !(payload[0] & 1) && (payload[1] & 1) &&
                       len - 2 <= c->lcp.local_mru)
                discovery_protocol_reject (c, payload, len);
            }
          discovery_ncp_sync (c);
          if (discovery_lcp_closing (c))
            {
              if (c->lcp.state == PPPOE_FSM_STOPPING && !c->disconnect_requested)
                c->last_reason = PPPOE_REASON_PEER_TERMINATE;
              discovery_network_down (c);
            }
          else if (c->lcp.state == PPPOE_LCP_FAILED ||
                   c->auth.state == PPPOE_AUTH_FAILED ||
                   discovery_network_sync (c))
            discovery_begin_close (c, now);
        }
      goto done;
    }
  if (type != ETHERNET_TYPE_PPPOE_DISCOVERY)
    goto done;

  if ((c->state == DISC_WAIT_PADO ||
       (!c->dial && c->state == DISC_OFFER &&
        c->deadline > vlib_time_now (vm))) &&
      ph->code == DISC_PADO && !sid &&
      discovery_parse_tags (c, payload, len, 1, &tags, &ac_name,
                            &max_payload, &error_tag) == 1 &&
      discovery_ac_matches (c->wanted_ac_name, c->wanted_ac_mac,
                            c->wanted_ac_mac_set, ac_name, eth->src_address))
    {
      c->pado_rx++;
      if (!c->dial)
        {
          discovery_offer_t *o;
          vec_foreach (o, c->offers)
            if (!clib_memcmp (o->mac, eth->src_address, 6) &&
                vec_len (o->name) == vec_len (ac_name) &&
                (!vec_len (ac_name) ||
                 !clib_memcmp (o->name, ac_name, vec_len (ac_name))))
              goto done;
          if (vec_len (c->offers) >= DISC_MAX_OFFERS)
            goto done;
          vec_add2 (c->offers, o, 1);
          clib_memcpy_fast (o->mac, eth->src_address, 6);
          o->name = ac_name;
          o->tags = tags;
          o->max_payload = max_payload;
          ac_name = tags = 0;
          if (c->state == DISC_WAIT_PADO)
            {
              discovery_select_offer (c, o);
              c->state = DISC_OFFER;
              c->attempts = 0;
              c->deadline = vlib_time_now (vm) + DISC_OFFER_LIFETIME;
            }
        }
      else
        {
          clib_memcpy_fast (c->peer, eth->src_address, 6);
          vec_free (c->padr_tags);
          c->padr_tags = tags;
          c->offered_payload = max_payload;
          tags = 0;
          vec_free (c->ac_name);
          c->ac_name = ac_name;
          ac_name = 0;
          c->state = DISC_WAIT_PADS;
          c->attempts = 0;
          c->deadline = 0;
        }
    }
  else if (c->state == DISC_WAIT_PADS && ph->code == DISC_PADS &&
           !clib_memcmp (eth->src_address, c->peer, 6))
    {
      int result = discovery_parse_tags (c, payload, len, 0, &tags,
                                         &ac_name, &max_payload, &error_tag);
      if (result == 2 && !sid)
        {
          c->discovery_errors++;
          c->last_error_tag = error_tag;
          c->last_reason = PPPOE_REASON_DISCOVERY_ERROR;
          discovery_restart (c);
          c->deadline = vlib_time_now (vm) + PPPOE_FSM_RESTART_TIME;
        }
      else if (result == 1 && sid && sid != 0xffff &&
               !discovery_find_session (sw_if_index, eth->src_address, sid) &&
               (!ac_name ||
                discovery_ac_matches (c->ac_name, c->peer, 1, ac_name,
                                      eth->src_address)))
        {
          c->pads_rx++;
          c->last_reason = PPPOE_REASON_NONE;
          c->session_id = sid;
          c->state = DISC_ESTABLISHED;
          vec_free (c->padr_tags);
          c->lcp.max_mru = clib_min (max_payload, discovery_access_payload (c));
          pppoe_lcp_start (&c->lcp);
          /* IP forwarding remains disabled until NCP succeeds. */
        }
    }
  else if (c->state == DISC_ESTABLISHED && ph->code == DISC_PADT &&
           sid == c->session_id &&
           !clib_memcmp (eth->src_address, c->peer, 6))
    {
      c->padt_rx++;
      c->last_reason = PPPOE_REASON_PADT;
      /* No further PPP packets may use this session after PADT. */
      if (c->disconnect_requested)
        discovery_remove (c);
      else
        discovery_restart (c);
    }

done:
  vec_free (tags);
  vec_free (ac_name);
  vec_free (linear_payload);
  vlib_buffer_free (vm, &bi, 1);
  clib_atomic_fetch_sub (&pending_packets, 1);
}

VLIB_NODE_FN (pppoe_client_discovery_input_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 *from = vlib_frame_vector_args (frame);
  for (u32 i = 0; i < frame->n_vectors; i++)
    {
      if (clib_atomic_fetch_add (&pending_packets, 1) >= DISC_MAX_PENDING)
        {
          clib_atomic_fetch_sub (&pending_packets, 1);
          vlib_buffer_free (vm, &from[i], 1);
          continue;
        }
      vlib_buffer_t *b = vlib_get_buffer (vm, from[i]);
      u32 sw_if_index = vnet_buffer (b)->sw_if_index[VLIB_RX];
      if (!pppoe_client_discovery_enabled (sw_if_index))
        {
          clib_atomic_fetch_sub (&pending_packets, 1);
          vlib_buffer_free (vm, &from[i], 1);
          continue;
        }
      u64 generation =
        pppoe_main.discovery_generation_by_sw_if_index[sw_if_index];
      uword event = (generation << 32) | from[i];
      vlib_process_signal_event_mt (vm, pppoe_client_discovery_process.index,
                                    DISC_EVENT_RX, event);
    }
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (pppoe_client_discovery_input_node) = {
  .name = "pppoe-client-discovery-input",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
};

static uword
discovery_process (vlib_main_t *vm, vlib_node_runtime_t *rt,
                   vlib_frame_t *frame)
{
  uword *events = 0;
  while (1)
    {
      discovery_client_t *c;
      if (pool_elts (clients))
        vlib_process_wait_for_event_or_clock (vm, 0.25);
      else
        vlib_process_wait_for_event (vm);
      uword type = vlib_process_get_events (vm, &events);
      if (type == DISC_EVENT_RX)
        for (uword i = 0; i < vec_len (events); i++)
          discovery_rx (vm, events[i]);
      vec_reset_length (events);

      f64 now = vlib_time_now (vm);
      u32 *remove_indices = 0;
      pool_foreach (c, clients)
        {
          if (!vnet_sw_interface_is_api_valid (vnet_get_main (), c->sw_if_index) ||
              !vnet_sw_interface_is_up (vnet_get_main (), c->sw_if_index))
            {
              if (c->disconnect_requested)
                vec_add1 (remove_indices, c - clients);
              else if (c->state != DISC_WAIT_PADO || c->attempts)
                {
                  c->last_reason = PPPOE_REASON_ACCESS_DOWN;
                  discovery_restart (c);
                }
              continue;
            }
          const u8 *mac = vnet_sw_interface_get_hw_address (
            vnet_get_main (), c->sw_if_index);
          if (clib_memcmp (mac, c->local, 6))
            {
              if (c->disconnect_requested)
                {
                  vec_add1 (remove_indices, c - clients);
                  continue;
                }
              clib_memcpy_fast (c->local, mac, 6);
              c->last_reason = PPPOE_REASON_ACCESS_CHANGED;
              discovery_restart (c);
            }
          if (c->state == DISC_ESTABLISHED)
            {
              if (c->lcp.max_mru > discovery_access_payload (c) &&
                  !discovery_lcp_closing (c))
                {
                  c->last_reason = PPPOE_REASON_MTU_CHANGED;
                  discovery_begin_close (c, now);
                }
              pppoe_lcp_tick (&c->lcp, now, discovery_lcp_send, c);
              if (discovery_lcp_closing (c))
                {
                  discovery_network_down (c);
                  if (pppoe_fsm_terminated (c->lcp.state))
                    {
                      discovery_send (vm, c, DISC_PADT);
                      if (c->disconnect_requested)
                        vec_add1 (remove_indices, c - clients);
                      else
                        {
                          discovery_restart (c);
                          c->deadline = now + PPPOE_FSM_RESTART_TIME;
                        }
                    }
                  continue;
                }
              discovery_auth_sync (c, now);
              pppoe_auth_tick (&c->auth, now, discovery_ppp_send, c);
              discovery_ncp_sync (c);
              pppoe_ncp_tick (&c->ipcp, now, discovery_ppp_send, c);
              pppoe_ncp_tick (&c->ipv6cp, now, discovery_ppp_send, c);
              if (c->lcp.state == PPPOE_LCP_FAILED ||
                  c->auth.state == PPPOE_AUTH_FAILED ||
                  discovery_network_sync (c) ||
                  (pppoe_ncp_unavailable (c->ipcp.state) &&
                   pppoe_ncp_unavailable (c->ipv6cp.state)))
                {
                  discovery_begin_close (c, now);
                }
              continue;
            }
          /* An operator can hold the retained interface down while
           * preserving its configuration; resume discovery on admin-up. */
          if (c->network.sw_if_index != ~0 &&
              !vnet_sw_interface_is_admin_up (vnet_get_main (),
                                              c->network.sw_if_index))
            continue;
          if (c->state == DISC_OFFER || c->state == DISC_NO_OFFER)
            continue;
          if (c->deadline > now)
            continue;
          if (c->attempts >= 4)
            {
              c->last_reason = PPPOE_REASON_DISCOVERY_TIMEOUT;
              if (!c->dial)
                {
                  c->state = DISC_NO_OFFER;
                  continue;
                }
              discovery_restart (c);
            }
          discovery_send (vm, c, c->state == DISC_WAIT_PADO ?
                                 DISC_PADI : DISC_PADR);
          /* RFC 2516 section 8: double the PADI/PADR wait on retries.
           * attempts is bounded to four before restarting discovery. */
          c->deadline = now + (3U << c->attempts);
          c->attempts++;
        }
      /* Do not mutate the client pool while walking it. */
      u32 *index;
      vec_foreach (index, remove_indices)
        discovery_remove (pool_elt_at_index (clients, *index));
      vec_free (remove_indices);
      pool_foreach (c, clients)
        discovery_notify (vm, c);
    }
  return 0;
}

VLIB_REGISTER_NODE (pppoe_client_discovery_process, static) = {
  .name = "pppoe-client-discovery-process",
  .function = discovery_process,
  .type = VLIB_NODE_TYPE_PROCESS,
};

static void
discovery_remove (discovery_client_t *c)
{
  vlib_main_t *vm = vlib_get_main ();
  pppoe_client_network_destroy (&c->network);
  vlib_worker_thread_barrier_sync (vm);
  pppoe_main.discovery_by_sw_if_index[c->sw_if_index] = ~0;
  discovery_client_t *other;
  pool_foreach (other, clients)
    if (other != c && other->sw_if_index == c->sw_if_index)
      {
        pppoe_main.discovery_by_sw_if_index[c->sw_if_index] = other - clients;
        break;
      }
  vlib_worker_thread_barrier_release (vm);
  hash_unset (client_by_instance,
              client_instance_key (c->sw_if_index, c->instance));
  vec_free (c->padr_tags);
  vec_free (c->ac_name);
  vec_free (c->wanted_ac_name);
  vec_free (c->service_name);
  discovery_offers_free (c);
  pppoe_auth_free (&c->auth);
  u32 sw = c->sw_if_index, instance = c->instance;
  pppoe_client_reason_t reason = c->last_reason;
  pool_put (clients, c);
  discovery_notify_removed (vm, sw, instance, reason);
}

static clib_error_t *
discovery_interface_add_del (vnet_main_t *vnm, u32 sw_if_index, u32 is_add)
{
  if (!is_add)
    {
      u32 *indices = 0, *i;
      client_config_entry_t *entry;
      pool_foreach (entry, configs)
        if (entry->sw_if_index == sw_if_index)
          vec_add1 (indices, entry - configs);
      vec_foreach (i, indices)
        config_remove (pool_elt_at_index (configs, *i));
      vec_reset_length (indices);
      discovery_client_t *c;
      pool_foreach (c, clients)
        if (c->sw_if_index == sw_if_index)
          vec_add1 (indices, c - clients);
      vec_foreach (i, indices)
        {
          c = pool_elt_at_index (clients, *i);
          c->last_reason = PPPOE_REASON_ACCESS_DOWN;
          discovery_remove (c);
        }
      vec_free (indices);
    }
  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (discovery_interface_add_del);

/* The following control functions run on thread 0, independent of CLI. */
static clib_error_t *
client_check_access (u32 sw_if_index)
{
  vnet_main_t *vnm = vnet_get_main ();
  if (!vnet_sw_interface_is_api_valid (vnm, sw_if_index))
    return clib_error_return_code (0, VNET_API_ERROR_INVALID_SW_IF_INDEX, 0,
                                   "invalid interface");
  if (sw_if_index == pppoe_main.cp_if_index)
    return clib_error_return_code (0, VNET_API_ERROR_INSTANCE_IN_USE, 0,
                                   "interface is the PPPoE control-plane port");
  vnet_hw_interface_t *hw = vnet_get_sup_hw_interface (vnm, sw_if_index);
  if (!pppoe_client_access_supported (vnet_get_sw_interface (vnm, sw_if_index)) ||
      hw->hw_class_index != ethernet_hw_interface_class.index ||
      vec_len (hw->hw_address) != 6)
    return clib_error_return_code (0, VNET_API_ERROR_NON_ETHERNET, 0,
                                   "Ethernet or exact VLAN subinterface required");
  return 0;
}

static clib_error_t *
client_check_ac (const pppoe_client_ac_t *ac)
{
  if (vec_len (ac->name) > DISC_MAX_PAYLOAD - 4 ||
      (ac->mac_set &&
       ((ac->mac[0] & 1) ||
        !(ac->mac[0] | ac->mac[1] | ac->mac[2] |
          ac->mac[3] | ac->mac[4] | ac->mac[5]))))
    return clib_error_return_code (0, VNET_API_ERROR_INVALID_VALUE, 0,
                                   "invalid AC selector");
  return 0;
}

clib_error_t *
pppoe_client_configure (vlib_main_t *vm, u32 sw_if_index, u32 instance,
                        const pppoe_client_config_t *cfg, u8 is_del)
{
  ASSERT (vlib_get_thread_index () == 0);
  if (instance == ~0U)
    return clib_error_return_code (0, VNET_API_ERROR_INVALID_VALUE, 0,
                                   "reserved client instance");
  discovery_client_t *c = discovery_find (sw_if_index, instance);
  client_config_entry_t *entry = config_find (sw_if_index, instance);
  if (c && c->dial)
    return clib_error_return_code (0, VNET_API_ERROR_INSTANCE_IN_USE, 0,
                                   "disconnect before changing configuration");
  if (is_del)
    {
      if (!entry)
        return clib_error_return_code (0, VNET_API_ERROR_NO_SUCH_ENTRY, 0,
                                   "client is not configured");
      config_remove (entry);
      return 0;
    }
  if (!cfg)
    return clib_error_return_code (0, VNET_API_ERROR_INVALID_VALUE, 0,
                                   "missing client configuration");
  clib_error_t *error = client_check_access (sw_if_index);
  if (error)
    return error;
  error = client_check_ac (&cfg->ac);
  if (error)
    return error;
  /* Existing API credential capacity; either PAP field may be empty. */
  if (vec_len (cfg->username) > 255 || vec_len (cfg->password) > 255)
    return clib_error_return_code (0, VNET_API_ERROR_INVALID_VALUE, 0,
                                   "credentials exceed API capacity (255 bytes each)");
  if (!cfg->echo_failures || cfg->echo_failures > 255)
    return clib_error_return_code (0, VNET_API_ERROR_INVALID_VALUE, 0,
                                   "invalid echo interval or failure count");

  if (!cfg->limits.restart_time ||
      !cfg->limits.max_configure || !cfg->limits.max_terminate ||
      !cfg->limits.max_failure)
    return clib_error_return_code (0, VNET_API_ERROR_INVALID_VALUE, 0,
                                   "invalid PPP negotiation limits");

  if (vec_len (cfg->service_name) > DISC_MAX_SERVICE ||
      (cfg->max_payload && (cfg->max_payload < PPPOE_LCP_MRU ||
                            cfg->max_payload > PPPOE_LCP_MAX_MRU)))
    return clib_error_return_code (0, VNET_API_ERROR_INVALID_VALUE, 0,
                                   "invalid service name or max payload");

  pppoe_client_config_t copy = *cfg;
  copy.username = vec_dup (cfg->username);
  copy.password = vec_dup (cfg->password);
  copy.ac.name = vec_dup (cfg->ac.name);
  copy.service_name = vec_dup (cfg->service_name);
  if (!entry)
    {
      pool_get_zero (configs, entry);
      entry->sw_if_index = sw_if_index;
      entry->instance = instance;
      hash_set (config_by_instance, client_instance_key (sw_if_index, instance),
                entry - configs);
    }
  else
    config_free (&entry->cfg);
  entry->cfg = copy;
  return 0;
}

static clib_error_t *
client_start (vlib_main_t *vm, u32 sw_if_index, u32 instance, u8 dial,
              const pppoe_client_config_t *cfg,
              const pppoe_client_ac_t *ac)
{
  clib_error_t *error = client_check_access (sw_if_index);
  if (error)
    return error;

  discovery_client_t *c = discovery_find (sw_if_index, instance);
  if (c && c->dial)
    return clib_error_return_code (0, VNET_API_ERROR_ENTRY_ALREADY_EXISTS, 0,
                                   "dial already active");
  pppoe_session_t *session;
  pool_foreach (session, pppoe_main.sessions)
    {
      if (session->encap_if_index == sw_if_index && !session->is_managed)
        return clib_error_return_code (0, VNET_API_ERROR_INSTANCE_IN_USE, 0,
                                   "interface has a provisioned PPPoE session");
    }

  vnet_main_t *vnm = vnet_get_main ();
  vnet_hw_interface_t *hw = vnet_get_sup_hw_interface (vnm, sw_if_index);
  u8 reuse_offer = 0;
  if (dial && c && c->state == DISC_OFFER &&
      vec_len (c->service_name) == vec_len (cfg->service_name) &&
      (!vec_len (cfg->service_name) ||
       !clib_memcmp (c->service_name, cfg->service_name, vec_len (cfg->service_name))) &&
      c->requested_payload == cfg->max_payload &&
      c->deadline > vlib_time_now (vm) &&
      vnet_sw_interface_is_up (vnm, sw_if_index) &&
      !clib_memcmp (c->local, hw->hw_address, 6))
    {
      discovery_offer_t *o;
      vec_foreach (o, c->offers)
        if (discovery_ac_matches (ac->name, ac->mac, ac->mac_set,
                                  o->name, o->mac))
          {
            discovery_select_offer (c, o);
            reuse_offer = 1;
            break;
          }
    }
  if (c)
    discovery_offers_free (c);
  if (!c)
    {
      pool_get_zero (clients, c);
      c->network.sw_if_index = ~0;
      c->network.mcast4 = c->network.mcast6 = ADJ_INDEX_INVALID;
    }
  c->dial = dial;
  vec_free (c->wanted_ac_name);
  c->wanted_ac_name = vec_dup (ac->name);
  vec_free (c->service_name);
  c->service_name = vec_dup (cfg->service_name);
  c->requested_payload = cfg->max_payload;
  c->wanted_ac_mac_set = ac->mac_set;
  clib_memcpy_fast (c->wanted_ac_mac, ac->mac, 6);
  c->network.default_route = cfg->default_route;
  pppoe_auth_free (&c->auth);
  c->auth.username = vec_dup (cfg->username);
  c->auth.secret = vec_dup (cfg->password);
  c->lcp.auth_supported = 0;
  if (vec_len (cfg->username) || vec_len (cfg->password))
    c->lcp.auth_supported |= PPPOE_AUTH_ALLOW_PAP;
  if (vec_len (cfg->username) && vec_len (cfg->password))
    c->lcp.auth_supported |= PPPOE_AUTH_ALLOW_CHAP;
  c->lcp.echo_interval = cfg->echo_interval;
  c->lcp.echo_failures = cfg->echo_failures;
  c->lcp.limits = c->ipcp.limits = c->ipv6cp.limits = cfg->limits;
  c->last_reason = PPPOE_REASON_NONE;
  c->sw_if_index = sw_if_index;
  c->instance = instance;
  hash_set (client_by_instance, client_instance_key (sw_if_index, instance),
            c - clients);
  clib_memcpy_fast (c->local, hw->hw_address, 6);
  if (reuse_offer)
    {
      c->state = DISC_WAIT_PADS;
      c->attempts = 0;
      c->deadline = 0;
    }
  else
    discovery_restart (c);

  vlib_worker_thread_barrier_sync (vm);
  vec_validate_init_empty (pppoe_main.discovery_by_sw_if_index, sw_if_index,
                           ~0);
  vec_validate (pppoe_main.discovery_generation_by_sw_if_index, sw_if_index);
  c->generation = pppoe_main.discovery_generation_by_sw_if_index[sw_if_index] =
    ++next_generation;
  pppoe_main.discovery_by_sw_if_index[sw_if_index] = c - clients;
  vlib_worker_thread_barrier_release (vm);
  vlib_process_signal_event (vm, pppoe_client_discovery_process.index,
                             DISC_EVENT_KICK, 0);
  return 0;
}

clib_error_t *
pppoe_client_discover (vlib_main_t *vm, u32 sw_if_index, u32 instance, u8 stop)
{
  ASSERT (vlib_get_thread_index () == 0);
  if (instance == ~0U)
    return clib_error_return_code (0, VNET_API_ERROR_INVALID_VALUE, 0,
                                   "reserved client instance");
  discovery_client_t *c = discovery_find (sw_if_index, instance);
  if (stop)
    {
      if (!c || c->dial)
        return clib_error_return_code (0, VNET_API_ERROR_NO_SUCH_ENTRY, 0,
                                   "no active discovery probe");
      c->last_reason = PPPOE_REASON_OPERATOR;
      discovery_remove (c);
      return 0;
    }

  pppoe_client_config_t defaults = PPPOE_CLIENT_CONFIG_DEFAULTS;
  client_config_entry_t *entry = config_find (sw_if_index, instance);
  if (entry)
    {
      defaults.service_name = entry->cfg.service_name;
      defaults.max_payload = entry->cfg.max_payload;
    }
  return client_start (vm, sw_if_index, instance, 0, &defaults, &defaults.ac);
}

clib_error_t *
pppoe_client_dial (vlib_main_t *vm, u32 sw_if_index, u32 instance,
                   const pppoe_client_ac_t *ac)
{
  ASSERT (vlib_get_thread_index () == 0);
  if (instance == ~0U)
    return clib_error_return_code (0, VNET_API_ERROR_INVALID_VALUE, 0,
                                   "reserved client instance");
  pppoe_client_config_t defaults = PPPOE_CLIENT_CONFIG_DEFAULTS;
  client_config_entry_t *entry = config_find (sw_if_index, instance);
  const pppoe_client_config_t *cfg = entry ? &entry->cfg : &defaults;
  if (!ac)
    ac = &cfg->ac;
  clib_error_t *error = client_check_ac (ac);
  if (error)
    return error;
  return client_start (vm, sw_if_index, instance, 1, cfg, ac);
}

clib_error_t *
pppoe_client_disconnect (vlib_main_t *vm, u32 sw_if_index, u32 instance)
{
  ASSERT (vlib_get_thread_index () == 0);
  if (instance == ~0U)
    return clib_error_return_code (0, VNET_API_ERROR_INVALID_VALUE, 0,
                                   "reserved client instance");
  discovery_client_t *c = discovery_find (sw_if_index, instance);
  if (!c || !c->dial)
    return clib_error_return_code (0, VNET_API_ERROR_NO_SUCH_ENTRY, 0,
                                   "no active dial");
  if (c->state == DISC_ESTABLISHED &&
      vnet_sw_interface_is_up (vnet_get_main (), c->sw_if_index))
    {
      c->disconnect_requested = 1;
      c->last_reason = PPPOE_REASON_OPERATOR;
      discovery_begin_close (c, vlib_time_now (vm));
      vlib_process_signal_event (vm, pppoe_client_discovery_process.index,
                                 DISC_EVENT_KICK, 0);
    }
  else
    {
      c->last_reason = PPPOE_REASON_OPERATOR;
      discovery_remove (c);
    }
  return 0;
}

static int
client_show_matches (u32 wanted, u32 actual)
{
  return wanted == ~0 || wanted == actual;
}

static void
client_show_config (vlib_main_t *vm, const pppoe_client_config_t *cfg)
{
  vlib_cli_output (vm, "  config authentication %s default-route %s echo-interval %u echo-failures %u",
                   (vec_len (cfg->username) || vec_len (cfg->password)) ? "configured" : "none",
                   cfg->default_route ? "yes" : "no",
                   cfg->echo_interval, cfg->echo_failures);
  vlib_cli_output (vm, "  restart-time %u max-configure %u max-terminate %u max-failure %u",
                   cfg->limits.restart_time, cfg->limits.max_configure,
                   cfg->limits.max_terminate, cfg->limits.max_failure);
  vlib_cli_output (vm, "  configured-ac-name %U",
                   format_discovery_ac_name, cfg->ac.name);
  vlib_cli_output (vm, "  configured-service-name %U max-payload %u",
                   format_discovery_ac_name, cfg->service_name,
                   cfg->max_payload ? cfg->max_payload : PPPOE_LCP_MRU);
  if (cfg->ac.mac_set)
    vlib_cli_output (vm, "  configured-ac-mac %U",
                     format_ethernet_address, cfg->ac.mac);
}

void
pppoe_client_show_discovery (vlib_main_t *vm, u32 sw_if_index, u32 instance)
{
  discovery_client_t *c;
  const char *states[] = { "PADI", "PADR", "PADS", "Offer", "No-offer" };
  pool_foreach (c, clients)
    {
      if (c->dial || !client_show_matches (sw_if_index, c->sw_if_index) ||
          !client_show_matches (instance, c->instance))
        continue;
      if (c->state == DISC_OFFER)
        {
          discovery_offer_t *o;
          vec_foreach (o, c->offers)
            vlib_cli_output (vm, "%U state %s peer %U ac-name %U instance %u",
                             format_vnet_sw_if_index_name, vnet_get_main (),
                             c->sw_if_index,
                             c->deadline > vlib_time_now (vm) ?
                               "Offer" : "Offer-expired",
                             format_ethernet_address, o->mac,
                             format_discovery_ac_name, o->name, c->instance);
        }
      else
        vlib_cli_output (vm, "%U state %s instance %u",
                         format_vnet_sw_if_index_name, vnet_get_main (),
                         c->sw_if_index, states[c->state], c->instance);
    }
}

void
pppoe_client_show (vlib_main_t *vm, u32 sw_if_index, u32 instance, u8 verbose)
{
  discovery_client_t *c;
  client_config_entry_t *entry;
  const char *states[] = { "PADI", "PADR", "PADS", "Offer", "No-offer" };
  pool_foreach (c, clients)
    {
      if (!c->dial || !client_show_matches (sw_if_index, c->sw_if_index) ||
          !client_show_matches (instance, c->instance))
        continue;
      vlib_cli_output (vm, "%U state %s peer %U session-id %u lcp %U auth %U ipcp %U ipv6cp %U instance %u",
                       format_vnet_sw_if_index_name, vnet_get_main (),
                       c->sw_if_index, states[c->state],
                       format_ethernet_address, c->peer, c->session_id,
                       format_pppoe_lcp_state, &c->lcp,
                       format_pppoe_auth_state, &c->auth,
                       format_pppoe_ncp_state, &c->ipcp,
                       format_pppoe_ncp_state, &c->ipv6cp, c->instance);
      vlib_cli_output (vm, "  ac-name %U selection %s",
                       format_discovery_ac_name, c->ac_name,
                       c->wanted_ac_name || c->wanted_ac_mac_set ?
                         "explicit" : "auto");
      vlib_cli_output (vm, "  service-name %U advertised-payload %u max-mru %u",
                       format_discovery_ac_name, c->service_name,
                       c->advertised_payload, c->lcp.max_mru);
      if (c->wanted_ac_name)
        vlib_cli_output (vm, "  requested-ac-name %U",
                         format_discovery_ac_name, c->wanted_ac_name);
      if (c->wanted_ac_mac_set)
        vlib_cli_output (vm, "  requested-ac-mac %U",
                         format_ethernet_address, c->wanted_ac_mac);
      if (c->network.sw_if_index != ~0)
        vlib_cli_output (vm, "  network-interface %U ip4 %s ip6 %s default-route %s",
                         format_vnet_sw_if_index_name, vnet_get_main (),
                         c->network.sw_if_index,
                         c->network.protocols & PPPOE_CLIENT_IP4 ? "up" : "down",
                         c->network.protocols & PPPOE_CLIENT_IP6 ? "up" : "down",
                         c->network.default_route ? "yes" : "no");
      if (verbose && (entry = config_find (c->sw_if_index, c->instance)))
        client_show_config (vm, &entry->cfg);
    }
  pool_foreach (entry, configs)
    {
      if (!client_show_matches (sw_if_index, entry->sw_if_index) ||
          !client_show_matches (instance, entry->instance))
        continue;
      c = discovery_find (entry->sw_if_index, entry->instance);
      if (c && c->dial)
        continue;
      vlib_cli_output (vm, "%U state Configured instance %u",
                       format_vnet_sw_if_index_name, vnet_get_main (),
                       entry->sw_if_index, entry->instance);
      if (verbose)
        client_show_config (vm, &entry->cfg);
    }
}

void
pppoe_client_show_statistics (vlib_main_t *vm, u32 sw_if_index, u32 instance)
{
  discovery_client_t *c;
  pool_foreach (c, clients)
    {
      if (!client_show_matches (sw_if_index, c->sw_if_index) ||
          !client_show_matches (instance, c->instance))
        continue;
      vlib_cli_output (vm, "%U %s padi-tx %llu pado-rx %llu padr-tx %llu pads-rx %llu padt-tx %llu padt-rx %llu ppp-tx %llu ppp-rx %llu instance %u",
                       format_vnet_sw_if_index_name, vnet_get_main (),
                       c->sw_if_index, c->dial ? "dial" : "discovery",
                       c->padi_tx, c->pado_rx, c->padr_tx, c->pads_rx,
                       c->padt_tx, c->padt_rx, c->ppp_tx, c->ppp_rx, c->instance);
      vlib_cli_output (vm, "  discovery-errors %llu last-error-tag 0x%04x",
                       c->discovery_errors, c->last_error_tag);
    }
}

static void
client_status_emit (vlib_main_t *vm, const client_config_entry_t *entry,
                    const discovery_client_t *c, pppoe_client_status_cb_t cb,
                    void *ctx)
{
  pppoe_client_status_t status = {
    .sw_if_index = c ? c->sw_if_index : entry->sw_if_index,
    .instance = c ? c->instance : entry->instance,
    .network_sw_if_index = ~0,
    .state = PPPOE_STATUS_CONFIGURED,
  };
  if (entry)
    {
      status.configured = 1;
      status.configured_ac = entry->cfg.ac;
      status.authentication_configured = !!(vec_len (entry->cfg.username) ||
                                           vec_len (entry->cfg.password));
      status.default_route = entry->cfg.default_route;
      status.echo_interval = entry->cfg.echo_interval;
      status.echo_failures = entry->cfg.echo_failures;
      status.service_name = entry->cfg.service_name;
      status.requested_payload = entry->cfg.max_payload ? entry->cfg.max_payload : PPPOE_LCP_MRU;
      status.limits = entry->cfg.limits;
    }
  if (c)
    {
      status.runtime = 1;
      status.dial = c->dial;
      switch (c->state)
        {
        case DISC_WAIT_PADO: status.state = PPPOE_STATUS_WAIT_PADO; break;
        case DISC_WAIT_PADS: status.state = PPPOE_STATUS_WAIT_PADS; break;
        case DISC_ESTABLISHED: status.state = PPPOE_STATUS_SESSION; break;
        case DISC_OFFER:
          status.state = c->deadline > vlib_time_now (vm) ?
            PPPOE_STATUS_OFFER : PPPOE_STATUS_OFFER_EXPIRED;
          break;
        case DISC_NO_OFFER: status.state = PPPOE_STATUS_NO_OFFER; break;
        }
      if (c->dial)
        {
          status.authentication_configured = !!c->lcp.auth_supported;
          status.default_route = c->network.default_route;
          status.echo_interval = c->lcp.echo_interval;
          status.echo_failures = c->lcp.echo_failures;
        }
      status.requested_ac.name = c->wanted_ac_name;
      status.requested_ac.mac_set = c->wanted_ac_mac_set;
      clib_memcpy_fast (status.requested_ac.mac, c->wanted_ac_mac, 6);
      status.selected_ac.name = c->ac_name;
      if (c->state == DISC_WAIT_PADS || c->state == DISC_ESTABLISHED ||
          c->state == DISC_OFFER)
        clib_memcpy_fast (status.selected_ac.mac, c->peer, 6);
      status.session_id = c->session_id;
      status.service_name = c->service_name;
      status.requested_payload = c->requested_payload ? c->requested_payload : PPPOE_LCP_MRU;
      status.advertised_payload = c->advertised_payload;
      status.max_mru = c->lcp.max_mru;
      status.last_error_tag = c->last_error_tag;
      status.discovery_errors = c->discovery_errors;
      status.limits = c->lcp.limits;
      status.last_reason = c->last_reason;
      status.closing = discovery_lcp_closing (c);
      if (c->session_id)
        {
          status.local_magic = clib_net_to_host_u32 (c->lcp.local_magic);
          status.peer_magic = clib_net_to_host_u32 (c->lcp.peer_magic);
        }
      if (c->session_id)
        {
          status.local_mru = c->lcp.local_mru;
          status.peer_mru = c->lcp.peer_mru;
        }
      status.lcp_opened = c->lcp.state == PPPOE_LCP_OPENED;
      status.auth_complete = c->auth.state == PPPOE_AUTH_COMPLETE;
      status.network_sw_if_index = c->network.sw_if_index;
      status.ip4_up = !!(c->network.protocols & PPPOE_CLIENT_IP4);
      status.ip6_up = !!(c->network.protocols & PPPOE_CLIENT_IP6);
      if (status.ip4_up)
        {
          clib_memcpy_fast (status.local_ip4, &c->network.local4, 4);
          clib_memcpy_fast (status.peer_ip4, &c->network.peer4, 4);
          clib_memcpy_fast (status.dns, c->ipcp.dns, sizeof (status.dns));
        }
      if (status.ip6_up)
        clib_memcpy_fast (status.local_ip6, &c->network.local6, 16);
#define _(field) status.field = c->field
      _ (padi_tx); _ (pado_rx); _ (padr_tx); _ (pads_rx);
      _ (padt_tx); _ (padt_rx); _ (ppp_tx); _ (ppp_rx);
#undef _
    }
  cb (&status, ctx);
}

static void
discovery_notify_status (const pppoe_client_status_t *s, void *ctx)
{
  discovery_client_t *c = ctx;
  client_event_key_t key;
  clib_memset (&key, 0, sizeof (key));
#define _(f) key.f = s->f
  _ (network_sw_if_index); _ (state); _ (last_reason); _ (last_error_tag);
  _ (session_id); _ (dial); _ (lcp_opened); _ (auth_complete);
  _ (ip4_up); _ (ip6_up); _ (closing);
#undef _
  clib_memcpy_fast (key.local_ip4, s->local_ip4, 4);
  clib_memcpy_fast (key.peer_ip4, s->peer_ip4, 4);
  clib_memcpy_fast (key.local_ip6, s->local_ip6, 16);
  if (!c->event_valid || clib_memcmp (&key, &c->last_event, sizeof (key)))
    {
      clib_memcpy_fast (&c->last_event, &key, sizeof (key));
      c->event_valid = 1;
      pppoe_client_api_event (s);
    }
}

static void
discovery_notify (vlib_main_t *vm, discovery_client_t *c)
{
  client_status_emit (vm, config_find (c->sw_if_index, c->instance), c,
                      discovery_notify_status, c);
}

static void
discovery_notify_removed (vlib_main_t *vm, u32 sw_if_index, u32 instance,
                          pppoe_client_reason_t reason)
{
  pppoe_client_status_t status = {
    .sw_if_index = sw_if_index,
    .instance = instance,
    .network_sw_if_index = ~0,
    .state = PPPOE_STATUS_CONFIGURED,
    .configured = !!config_find (sw_if_index, instance),
    .last_reason = reason,
  };
  pppoe_client_api_event (&status);
}

void
pppoe_client_walk (vlib_main_t *vm, u32 sw_if_index, u32 instance,
                   pppoe_client_status_cb_t cb, void *ctx)
{
  ASSERT (vlib_get_thread_index () == 0);
  client_config_entry_t *entry;
  discovery_client_t *c;
  pool_foreach (c, clients)
    if (client_show_matches (sw_if_index, c->sw_if_index) &&
        client_show_matches (instance, c->instance))
      client_status_emit (vm, config_find (c->sw_if_index, c->instance), c, cb, ctx);
  pool_foreach (entry, configs)
    if (client_show_matches (sw_if_index, entry->sw_if_index) &&
        client_show_matches (instance, entry->instance) &&
        !discovery_find (entry->sw_if_index, entry->instance))
      client_status_emit (vm, entry, 0, cb, ctx);
}

/* The cache is owned by the main thread. The callback borrows its values
 * synchronously and may not mutate the probe or its offer vector.
 */
void
pppoe_client_offer_walk (vlib_main_t *vm, u32 sw_if_index, u32 instance,
                         pppoe_client_offer_cb_t cb, void *ctx)
{
  ASSERT (vlib_get_thread_index () == 0);
  discovery_client_t *c;
  f64 now = vlib_time_now (vm);
  pool_foreach (c, clients)
    {
      if (c->dial || c->state != DISC_OFFER ||
          !client_show_matches (sw_if_index, c->sw_if_index) ||
          !client_show_matches (instance, c->instance))
        continue;
      discovery_offer_t *o;
      vec_foreach (o, c->offers)
        cb (c->sw_if_index, c->instance, o->mac, o->name, c->deadline <= now, ctx);
    }
}
