/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2017 Intel and/or its affiliates.
 */

/*
 * pppoe_api.c - pppoe api
 */

#include <vnet/interface.h>
#include <vnet/api_errno.h>
#include <vnet/feature/feature.h>
#include <vnet/fib/fib_table.h>
#include <vnet/ip/ip_types_api.h>
#include <vppinfra/byte_order.h>
#include <vlib/api/api.h>

#include <pppoe/pppoe.h>
#include <pppoe/pppoe_client_control.h>

#include <pppoe/pppoe.api_enum.h>
#include <pppoe/pppoe.api_types.h>

#define REPLY_MSG_ID_BASE pem->msg_id_base
#include <vlibapi/api_helper_macros.h>

static void vl_api_pppoe_add_del_session_t_handler
  (vl_api_pppoe_add_del_session_t * mp)
{
  vl_api_pppoe_add_del_session_reply_t *rmp;
  int rv = 0;
  u32 decap_fib_index;
  u32 sw_if_index = ~0;
  ip4_main_t *im = &ip4_main;
  pppoe_main_t *pem = &pppoe_main;

  uword *p = hash_get (im->fib_index_by_table_id, mp->decap_vrf_id);
  if (!p)
    {
      rv = VNET_API_ERROR_NO_SUCH_INNER_FIB;
      goto out;
    }
  decap_fib_index = p[0];

  vnet_pppoe_add_del_session_args_t a = {
    .is_add = mp->is_add,
    .decap_fib_index = decap_fib_index,
    .session_id = mp->session_id,
  };
  ip_address_decode (&mp->client_ip, &a.client_ip);
  clib_memcpy (a.client_mac, mp->client_mac, 6);

  rv = vnet_pppoe_add_del_session (&a, &sw_if_index);

out:
  REPLY_MACRO2_END (VL_API_PPPOE_ADD_DEL_SESSION_REPLY, ({ rmp->sw_if_index = sw_if_index; }));
}

static void send_pppoe_session_details
  (pppoe_session_t * t, vl_api_registration_t * reg, u32 context)
{
  vl_api_pppoe_session_details_t *rmp;
  ip4_main_t *im4 = &ip4_main;
  ip6_main_t *im6 = &ip6_main;
  u8 is_ipv6 = !ip46_address_is_ip4 (&t->client_ip);

  rmp = vl_msg_api_alloc (sizeof (*rmp));
  clib_memset (rmp, 0, sizeof (*rmp));
  rmp->_vl_msg_id = VL_API_PPPOE_SESSION_DETAILS;
  ip_address_encode (&t->client_ip, is_ipv6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4,
		     &rmp->client_ip);

  if (is_ipv6)
    {
      rmp->decap_vrf_id = im6->fibs[t->decap_fib_index].ft_table_id;
    }
  else
    {
      rmp->decap_vrf_id = im4->fibs[t->decap_fib_index].ft_table_id;
    }
  rmp->session_id = t->session_id;
  rmp->encap_if_index = t->encap_if_index;
  clib_memcpy (rmp->local_mac, t->local_mac, 6);
  clib_memcpy (rmp->client_mac, t->client_mac, 6);
  rmp->sw_if_index = t->sw_if_index;
  rmp->context = context;

  vl_api_send_msg_end (reg, rmp);
}

static void
vl_api_pppoe_session_dump_t_handler (vl_api_pppoe_session_dump_t * mp)
{
  vl_api_registration_t *reg;
  pppoe_main_t *pem = &pppoe_main;
  pppoe_session_t *t;
  u32 sw_if_index;

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;

  sw_if_index = mp->sw_if_index;

  if (~0 == sw_if_index)
    {
      pool_foreach (t, pem->sessions)
       {
        if (!t->is_client)
          send_pppoe_session_details(t, reg, mp->context);
      }
    }
  else
    {
      if ((sw_if_index >= vec_len (pem->session_index_by_sw_if_index)) ||
	  (~0 == pem->session_index_by_sw_if_index[sw_if_index]))
	{
	  return;
	}
      t = &pem->sessions[pem->session_index_by_sw_if_index[sw_if_index]];
      if (!t->is_client)
        send_pppoe_session_details (t, reg, mp->context);
    }
}

static void
vl_api_pppoe_add_del_cp_t_handler (vl_api_pppoe_add_del_cp_t * mp)
{
  vl_api_pppoe_add_del_cp_reply_t *rmp;
  i32 rv = 0;
  pppoe_main_t *pem = &pppoe_main;

  rv = pppoe_add_del_cp (mp->sw_if_index, mp->is_add);

  REPLY_MACRO_END (VL_API_PPPOE_ADD_DEL_CP_REPLY);
}

/* The API uses host-order generated handlers, as do the existing server
 * messages. Fixed-size byte arrays are length checked before copying.
 */
static int
client_api_decode_ac (pppoe_client_ac_t *ac, u8 mac_set, const u8 *mac,
                      u16 len, const u8 *name)
{
  if (len > 1490)
    return VNET_API_ERROR_INVALID_VALUE;
  ac->mac_set = mac_set;
  clib_memcpy_fast (ac->mac, mac, 6);
  if (len)
    vec_add (ac->name, name, len);
  return 0;
}

static void
client_api_wipe (u8 *bytes, uword len)
{
  volatile u8 *p = bytes;
  while (len--)
    *p++ = 0;
}

static void
vl_api_pppoe_client_config_t_handler (vl_api_pppoe_client_config_t *mp)
{
  pppoe_main_t *pem = &pppoe_main;
  vl_api_pppoe_client_config_reply_t *rmp;
  pppoe_client_config_t cfg = {
    .default_route = mp->default_route,
    .echo_interval = mp->echo_interval,
    .echo_failures = mp->echo_failures,
    .max_payload = mp->max_payload,
    .limits = {
      .restart_time = mp->restart_time ? mp->restart_time : PPPOE_FSM_RESTART_TIME,
      .max_configure = mp->max_configure ? mp->max_configure : PPPOE_FSM_MAX_CONFIGURE,
      .max_terminate = mp->max_terminate ? mp->max_terminate : PPPOE_FSM_MAX_TERMINATE,
      .max_failure = mp->max_failure ? mp->max_failure : PPPOE_FSM_MAX_FAILURE,
    },
  };
  int rv = 0;
  if (!vnet_sw_interface_is_api_valid (vnet_get_main (), mp->sw_if_index))
    rv = VNET_API_ERROR_INVALID_SW_IF_INDEX;
  else if (!mp->is_add)
    rv = vnet_get_api_error_and_free (pppoe_client_configure (
      vlib_get_main (), mp->sw_if_index, mp->instance, 0, 1));
  else
    {
      if (mp->service_name_len > sizeof (mp->service_name))
        rv = VNET_API_ERROR_INVALID_VALUE;
      else
        rv = client_api_decode_ac (&cfg.ac, mp->ac_mac_set, mp->ac_mac,
                                   mp->ac_name_len, mp->ac_name);
      if (!rv)
        {
          if (mp->service_name_len)
            vec_add (cfg.service_name, mp->service_name, mp->service_name_len);
          if (mp->username_len)
            vec_add (cfg.username, mp->username, mp->username_len);
          if (mp->password_len)
            vec_add (cfg.password, mp->password, mp->password_len);
          rv = vnet_get_api_error_and_free (pppoe_client_configure (
            vlib_get_main (), mp->sw_if_index, mp->instance, &cfg, 0));
        }
    }
  client_api_wipe (cfg.password, vec_len (cfg.password));
  vec_free (cfg.password);
  vec_free (cfg.username);
  vec_free (cfg.ac.name);
  vec_free (cfg.service_name);
  client_api_wipe (mp->password, sizeof (mp->password));
  REPLY_MACRO_END (VL_API_PPPOE_CLIENT_CONFIG_REPLY);
}

static void
vl_api_pppoe_client_discover_t_handler (vl_api_pppoe_client_discover_t *mp)
{
  pppoe_main_t *pem = &pppoe_main;
  vl_api_pppoe_client_discover_reply_t *rmp;
  int rv = VNET_API_ERROR_INVALID_SW_IF_INDEX;
  if (vnet_sw_interface_is_api_valid (vnet_get_main (), mp->sw_if_index))
    rv = vnet_get_api_error_and_free (pppoe_client_discover (
      vlib_get_main (), mp->sw_if_index, mp->instance, mp->stop));
  REPLY_MACRO_END (VL_API_PPPOE_CLIENT_DISCOVER_REPLY);
}

static void
vl_api_pppoe_client_dial_t_handler (vl_api_pppoe_client_dial_t *mp)
{
  pppoe_main_t *pem = &pppoe_main;
  vl_api_pppoe_client_dial_reply_t *rmp;
  pppoe_client_ac_t ac = { 0 };
  int rv = VNET_API_ERROR_INVALID_SW_IF_INDEX;
  if (vnet_sw_interface_is_api_valid (vnet_get_main (), mp->sw_if_index))
    {
      rv = client_api_decode_ac (&ac, mp->ac_mac_set, mp->ac_mac,
                                 mp->ac_name_len, mp->ac_name);
      if (!rv)
        rv = vnet_get_api_error_and_free (pppoe_client_dial (
          vlib_get_main (), mp->sw_if_index, mp->instance,
          ac.name || ac.mac_set ? &ac : 0));
    }
  vec_free (ac.name);
  REPLY_MACRO_END (VL_API_PPPOE_CLIENT_DIAL_REPLY);
}

static void
vl_api_pppoe_client_disconnect_t_handler (vl_api_pppoe_client_disconnect_t *mp)
{
  pppoe_main_t *pem = &pppoe_main;
  vl_api_pppoe_client_disconnect_reply_t *rmp;
  int rv = VNET_API_ERROR_INVALID_SW_IF_INDEX;
  if (vnet_sw_interface_is_api_valid (vnet_get_main (), mp->sw_if_index))
    rv = vnet_get_api_error_and_free (pppoe_client_disconnect (
      vlib_get_main (), mp->sw_if_index, mp->instance));
  REPLY_MACRO_END (VL_API_PPPOE_CLIENT_DISCONNECT_REPLY);
}

typedef struct
{
  vl_api_registration_t *reg;
  u32 context;
} client_api_walk_ctx_t;

/* Keep generated wire enum names separate from internal control state. */
static vl_api_pppoe_client_reason_t
client_api_reason (pppoe_client_reason_t reason)
{
  switch (reason)
    {
#define _(n) case PPPOE_REASON_##n: return PPPOE_CLIENT_REASON_##n
      _ (NONE); _ (OPERATOR); _ (PADT); _ (PEER_TERMINATE);
      _ (ACCESS_DOWN); _ (ACCESS_CHANGED); _ (DISCOVERY_ERROR);
      _ (DISCOVERY_TIMEOUT); _ (LCP_FAILURE); _ (AUTH_FAILURE);
      _ (NCP_FAILURE); _ (NETWORK_FAILURE); _ (MTU_CHANGED);
#undef _
    }
  return PPPOE_CLIENT_REASON_NONE;
}

static void
client_api_details (const pppoe_client_status_t *s, void *arg)
{
  client_api_walk_ctx_t *ctx = arg;
  vl_api_pppoe_client_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
  if (!rmp)
    return;
  clib_memset (rmp, 0, sizeof (*rmp));
  rmp->_vl_msg_id = VL_API_PPPOE_CLIENT_DETAILS + pppoe_main.msg_id_base;
  rmp->context = ctx->context;
  switch (s->state)
    {
#define _(n) case PPPOE_STATUS_##n: rmp->state = PPPOE_CLIENT_STATE_##n; break
      _ (CONFIGURED); _ (WAIT_PADO); _ (WAIT_PADS); _ (SESSION);
      _ (OFFER); _ (NO_OFFER); _ (OFFER_EXPIRED);
#undef _
    }
#define _(field) rmp->field = s->field
  _ (sw_if_index); _ (instance); _ (network_sw_if_index); _ (configured);
  _ (runtime); _ (dial); _ (authentication_configured); _ (default_route);
  _ (echo_interval); _ (echo_failures); _ (session_id);
  _ (local_mru); _ (peer_mru); _ (lcp_opened); _ (auth_complete);
  _ (ip4_up); _ (ip6_up); _ (padi_tx); _ (pado_rx); _ (padr_tx);
  _ (pads_rx); _ (padt_tx); _ (padt_rx); _ (ppp_tx); _ (ppp_rx);
  _ (requested_payload); _ (advertised_payload); _ (max_mru);
  _ (local_magic); _ (peer_magic); _ (last_error_tag); _ (discovery_errors);
  _ (closing);
#undef _
  rmp->last_reason = client_api_reason (s->last_reason);
  rmp->restart_time = s->limits.restart_time;
  rmp->max_configure = s->limits.max_configure;
  rmp->max_terminate = s->limits.max_terminate;
  rmp->max_failure = s->limits.max_failure;
  clib_memcpy_fast (rmp->primary_dns, s->dns[0], 4);
  clib_memcpy_fast (rmp->secondary_dns, s->dns[1], 4);
  rmp->configured_ac_mac_set = s->configured_ac.mac_set;
  rmp->requested_ac_mac_set = s->requested_ac.mac_set;
  clib_memcpy_fast (rmp->configured_ac_mac, s->configured_ac.mac, 6);
  clib_memcpy_fast (rmp->requested_ac_mac, s->requested_ac.mac, 6);
  clib_memcpy_fast (rmp->peer_mac, s->selected_ac.mac, 6);
#define _(field, source)                                                          \
  do                                                                             \
    {                                                                            \
      rmp->field##_len = clib_min (vec_len (source), sizeof (rmp->field));        \
      if (rmp->field##_len)                                                       \
        clib_memcpy_fast (rmp->field, source, rmp->field##_len);                   \
    }                                                                            \
  while (0)
  _ (configured_ac_name, s->configured_ac.name);
  _ (requested_ac_name, s->requested_ac.name);
  _ (ac_name, s->selected_ac.name);
  _ (service_name, s->service_name);
#undef _
  clib_memcpy_fast (rmp->local_ip4, s->local_ip4, 4);
  clib_memcpy_fast (rmp->peer_ip4, s->peer_ip4, 4);
  clib_memcpy_fast (rmp->local_ip6, s->local_ip6, 16);
  vl_api_send_msg_end (ctx->reg, rmp);
}

static void
vl_api_pppoe_client_dump_t_handler (vl_api_pppoe_client_dump_t *mp)
{
  client_api_walk_ctx_t ctx = {
    .reg = vl_api_client_index_to_registration (mp->client_index),
    .context = mp->context,
  };
  if (ctx.reg)
    pppoe_client_walk (vlib_get_main (), mp->sw_if_index, mp->instance,
                       client_api_details, &ctx);
}

static void
client_api_offer_details (u32 sw_if_index, u32 instance, const u8 *mac, const u8 *name,
                          u8 expired, void *arg)
{
  client_api_walk_ctx_t *ctx = arg;
  vl_api_pppoe_client_offer_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
  if (!rmp)
    return;
  clib_memset (rmp, 0, sizeof (*rmp));
  rmp->_vl_msg_id = VL_API_PPPOE_CLIENT_OFFER_DETAILS + pppoe_main.msg_id_base;
  rmp->context = ctx->context;
  rmp->sw_if_index = sw_if_index;
  rmp->instance = instance;
  rmp->expired = expired;
  clib_memcpy_fast (rmp->ac_mac, mac, 6);
  rmp->ac_name_len = clib_min (vec_len (name), sizeof (rmp->ac_name));
  if (rmp->ac_name_len)
    clib_memcpy_fast (rmp->ac_name, name, rmp->ac_name_len);
  vl_api_send_msg_end (ctx->reg, rmp);
}

static void
vl_api_pppoe_client_offer_dump_t_handler (vl_api_pppoe_client_offer_dump_t *mp)
{
  client_api_walk_ctx_t ctx = {
    .reg = vl_api_client_index_to_registration (mp->client_index),
    .context = mp->context,
  };
  if (ctx.reg)
    pppoe_client_offer_walk (vlib_get_main (), mp->sw_if_index, mp->instance,
                             client_api_offer_details, &ctx);
}

/* Subscriptions are main-thread owned and scoped to the API connection.
 * Never wait for an event consumer to make room in its queue. */
static uword *client_event_subscriptions;
static u64 client_event_sequence;

static clib_error_t *
client_event_reap (u32 client_index)
{
  hash_unset (client_event_subscriptions, client_index);
  return 0;
}

VL_MSG_API_REAPER_FUNCTION (client_event_reap);

static void
vl_api_want_pppoe_client_events_t_handler (vl_api_want_pppoe_client_events_t *mp)
{
  pppoe_main_t *pem = &pppoe_main;
  vl_api_want_pppoe_client_events_reply_t *rmp;
  int rv = 0;
  if (mp->enable_disable)
    {
      if (mp->sw_if_index != ~0 &&
          !vnet_sw_interface_is_api_valid (vnet_get_main (), mp->sw_if_index))
        rv = VNET_API_ERROR_INVALID_SW_IF_INDEX;
      else if (vl_api_client_index_to_registration (mp->client_index))
        hash_set (client_event_subscriptions, mp->client_index,
                  ((u64) mp->sw_if_index << 32) | mp->instance);
    }
  else
    hash_unset (client_event_subscriptions, mp->client_index);
  REPLY_MACRO_END (VL_API_WANT_PPPOE_CLIENT_EVENTS_REPLY);
}

void
pppoe_client_api_event (const pppoe_client_status_t *s)
{
  ASSERT (vlib_get_thread_index () == 0);
  uword client_index, filter;
  u64 sequence = ++client_event_sequence;
  hash_foreach (client_index, filter, client_event_subscriptions,
  ({
    u32 access = (u64) filter >> 32, instance = (u32) filter;
    if ((access != ~0U && access != s->sw_if_index) ||
        (instance != ~0U && instance != s->instance))
      continue;
    vl_api_registration_t *reg =
      vl_api_client_index_to_registration (client_index);
    if (!reg || !vl_api_can_send_msg (reg))
      continue;
    vl_api_pppoe_client_event_t *rmp =
      vl_msg_api_alloc_or_null (sizeof (*rmp));
    if (!rmp)
      continue;
    clib_memset (rmp, 0, sizeof (*rmp));
    rmp->_vl_msg_id = VL_API_PPPOE_CLIENT_EVENT + pppoe_main.msg_id_base;
    rmp->client_index = client_index;
    rmp->sequence = sequence;
    rmp->state = (vl_api_pppoe_client_state_t) s->state;
    rmp->last_reason = client_api_reason (s->last_reason);
    rmp->sw_if_index = s->sw_if_index;
    rmp->instance = s->instance;
    rmp->network_sw_if_index = s->network_sw_if_index;
    rmp->configured = s->configured;
    rmp->runtime = s->runtime;
    rmp->dial = s->dial;
    rmp->closing = s->closing;
    rmp->session_id = s->session_id;
    rmp->last_error_tag = s->last_error_tag;
    rmp->lcp_opened = s->lcp_opened;
    rmp->auth_complete = s->auth_complete;
    rmp->ip4_up = s->ip4_up;
    rmp->ip6_up = s->ip6_up;
    clib_memcpy_fast (rmp->local_ip4, s->local_ip4, 4);
    clib_memcpy_fast (rmp->peer_ip4, s->peer_ip4, 4);
    clib_memcpy_fast (rmp->local_ip6, s->local_ip6, 16);
    vl_api_send_msg_end (reg, rmp);
  }));
}

#include <pppoe/pppoe.api.c>
static clib_error_t *
pppoe_api_hookup (vlib_main_t * vm)
{
  pppoe_main_t *pem = &pppoe_main;

  pem->msg_id_base = setup_message_id_table ();
  /* The current generator's registration still sets traced/replay on
   * requests by default. Explicitly protect this credential-bearing
   * message in addition to its dont_trace schema annotation.
   */
  vl_api_msg_data_t *m = vl_api_get_msg_data (
    vlibapi_get_main (), pem->msg_id_base + VL_API_PPPOE_CLIENT_CONFIG);
  if (m)
    {
      m->trace_enable = 0;
      m->replay_allowed = 0;
    }
  return 0;
}

VLIB_API_INIT_FUNCTION (pppoe_api_hookup);
