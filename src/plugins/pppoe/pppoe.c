/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2017 Intel and/or its affiliates.
 */

#include <stdint.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <inttypes.h>

#include <vlib/vlib.h>
#include <vlib/unix/unix.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/fib/fib_entry.h>
#include <vnet/fib/fib_table.h>
#include <vnet/dpo/interface_tx_dpo.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <ppp/packet.h>
#include <pppoe/pppoe.h>
#include <vnet/adj/adj_midchain.h>
#include <vnet/adj/adj_mcast.h>
#include <vnet/ip/ip6_link.h>

#include <vppinfra/hash.h>
#include <vppinfra/bihash_template.c>

pppoe_main_t pppoe_main;

static fib_source_t pppoe_fib_src;
static fib_source_t pppoe_client_fib_src;

u8 *
format_pppoe_session (u8 * s, va_list * args)
{
  pppoe_session_t *t = va_arg (*args, pppoe_session_t *);
  pppoe_main_t *pem = &pppoe_main;

  if (t->is_client)
    s = format (s, "[%d] sw-if-index %d client-mode session-id %d ",
                t - pem->sessions, t->sw_if_index, t->session_id);
  else
    s = format (s, "[%d] sw-if-index %d client-ip %U session-id %d ",
                t - pem->sessions, t->sw_if_index,
                format_ip46_address, &t->client_ip, IP46_TYPE_ANY,
                t->session_id);

  s = format (s, "encap-if-index %d decap-fib-index %d\n",
	      t->encap_if_index, t->decap_fib_index);

  s = format (s, "    local-mac %U  client-mac %U",
	      format_ethernet_address, t->local_mac,
	      format_ethernet_address, t->client_mac);

  return s;
}

static u8 *
format_pppoe_name (u8 * s, va_list * args)
{
  u32 dev_instance = va_arg (*args, u32);
  return format (s, "pppoe_session%d", dev_instance);
}

static u8 *
format_pppoe_client_name (u8 *s, va_list *args)
{
  u32 dev_instance = va_arg (*args, u32);
  return format (s, "pppoe_client%d", dev_instance);
}

static clib_error_t *
pppoe_interface_admin_up_down (vnet_main_t * vnm, u32 hw_if_index, u32 flags)
{
  u32 hw_flags = (flags & VNET_SW_INTERFACE_FLAG_ADMIN_UP) ?
    VNET_HW_INTERFACE_FLAG_LINK_UP : 0;
  vnet_hw_interface_set_flags (vnm, hw_if_index, hw_flags);

  return /* no error */ 0;
}

VNET_DEVICE_CLASS (pppoe_device_class,static) = {
  .name = "PPPoE",
  .format_device_name = format_pppoe_name,
  .admin_up_down_function = pppoe_interface_admin_up_down,
};

/* A separate naming class avoids inspecting recycled legacy session slots.
 * Both device classes use the same hardware class and adjacency callbacks.
 */
/* Keep administrative state independent of the negotiated link. The
 * session slot and its interface mapping survive automatic redial. */
static clib_error_t *
pppoe_client_admin_up_down (vnet_main_t *vnm, u32 hw_if_index, u32 flags)
{
  vnet_hw_interface_t *hw = vnet_get_hw_interface (vnm, hw_if_index);
  u32 sw = hw->sw_if_index;
  u32 *map = pppoe_main.session_index_by_sw_if_index;
  u32 hw_flags = 0;
  if ((flags & VNET_SW_INTERFACE_FLAG_ADMIN_UP) &&
      sw < vec_len (map) && map[sw] != ~0)
    {
      pppoe_session_t *t = pool_elt_at_index (pppoe_main.sessions, map[sw]);
      if (t->session_id && t->client_protocols)
        hw_flags = VNET_HW_INTERFACE_FLAG_LINK_UP;
    }
  return vnet_hw_interface_set_flags (vnm, hw_if_index, hw_flags);
}

VNET_DEVICE_CLASS (pppoe_client_device_class, static) = {
  .name = "PPPoE client",
  .format_device_name = format_pppoe_client_name,
  .admin_up_down_function = pppoe_client_admin_up_down,
};

static u8 *
format_pppoe_header_with_length (u8 * s, va_list * args)
{
  u32 dev_instance = va_arg (*args, u32);
  s = format (s, "unimplemented dev %u", dev_instance);
  return s;
}

static u8 *
pppoe_build_rewrite (vnet_main_t * vnm,
		     u32 sw_if_index,
		     vnet_link_t link_type, const void *dst_address)
{
  pppoe_main_t *pem = &pppoe_main;
  pppoe_session_t *t;
  vnet_hw_interface_t *hi;
  vnet_sw_interface_t *si;
  pppoe_header_t *pppoe;
  u32 session_id;
  u8 *rw = 0;

  session_id = pem->session_index_by_sw_if_index[sw_if_index];
  t = pool_elt_at_index (pem->sessions, session_id);

  if (t->is_managed)
    {
      rw = pppoe_client_eth_rewrite (vnm, t->encap_if_index, t->client_mac,
                                    ETHERNET_TYPE_PPPOE_SESSION);
      ASSERT (rw);
      uword l2_len = vec_len (rw);
      vec_validate (rw, l2_len + sizeof (*pppoe) - 1);
      pppoe = (void *) (rw + l2_len);
      pppoe->ver_type = PPPOE_VER_TYPE;
      pppoe->code = 0;
      pppoe->session_id = clib_host_to_net_u16 (t->session_id);
      pppoe->length = 0;
      pppoe->ppp_proto = clib_host_to_net_u16 (
        link_type == VNET_LINK_IP4 ? PPP_PROTOCOL_ip4 : PPP_PROTOCOL_ip6);
      return rw;
    }

  int len = sizeof (pppoe_header_t) + sizeof (ethernet_header_t);
  si = vnet_get_sw_interface (vnm, t->encap_if_index);
  if (si->type == VNET_SW_INTERFACE_TYPE_SUB)
    {
      if (si->sub.eth.flags.one_tag == 1)
	{
	  len += sizeof (ethernet_vlan_header_t);
	}
    }

  vec_validate_aligned (rw, len - 1, CLIB_CACHE_LINE_BYTES);

  ethernet_header_t *eth_hdr = (ethernet_header_t *) rw;
  eth_hdr->type = clib_host_to_net_u16 (ETHERNET_TYPE_PPPOE_SESSION);
  pppoe = (pppoe_header_t *) (eth_hdr + 1);

  if (si->type == VNET_SW_INTERFACE_TYPE_SUB)
    {
      if (si->sub.eth.flags.one_tag == 1)
	{
	  eth_hdr->type = clib_host_to_net_u16 (ETHERNET_TYPE_VLAN);
	  ethernet_vlan_header_t *vlan =
	    (ethernet_vlan_header_t *) (eth_hdr + 1);
	  vlan->type = clib_host_to_net_u16 (ETHERNET_TYPE_PPPOE_SESSION);
	  vlan->priority_cfi_and_id =
	    clib_host_to_net_u16 (si->sub.eth.outer_vlan_id);
	  pppoe = (pppoe_header_t *) (vlan + 1);
	}
      si = vnet_get_sw_interface (vnm, si->sup_sw_if_index);
    }

  // set the right mac addresses
  hi = vnet_get_hw_interface (vnm, si->hw_if_index);
  clib_memcpy (eth_hdr->src_address, hi->hw_address, 6);
  clib_memcpy (eth_hdr->dst_address, t->client_mac, 6);

  pppoe->ver_type = PPPOE_VER_TYPE;
  pppoe->code = 0;
  pppoe->session_id = clib_host_to_net_u16 (t->session_id);
  pppoe->length = 0;		/* To be filled in at run-time */

  switch (link_type)
    {
    case VNET_LINK_IP4:
      pppoe->ppp_proto = clib_host_to_net_u16 (PPP_PROTOCOL_ip4);
      break;
    case VNET_LINK_IP6:
      pppoe->ppp_proto = clib_host_to_net_u16 (PPP_PROTOCOL_ip6);
      break;
    default:
      break;
    }

  return rw;
}

/**
 * @brief Fixup the adj rewrite post encap. Insert the packet's length
 */
static void
pppoe_fixup (vlib_main_t * vm,
	     const ip_adjacency_t * adj, vlib_buffer_t * b0, const void *data)
{
  //const pppoe_session_t *t;
  pppoe_header_t *pppoe0;
  uword len = (uword) data;

  /* update the rewrite string */
  pppoe0 = vlib_buffer_get_current (b0) + len;

  pppoe0->length = clib_host_to_net_u16 (vlib_buffer_length_in_chain (vm, b0)
					 - sizeof (pppoe_header_t)
					 + sizeof (pppoe0->ppp_proto) - len);
}

static void
pppoe_update_adj (vnet_main_t * vnm, u32 sw_if_index, adj_index_t ai)
{
  pppoe_main_t *pem = &pppoe_main;
  dpo_id_t dpo = DPO_INVALID;
  ip_adjacency_t *adj;
  pppoe_session_t *t;
  vnet_sw_interface_t *si;
  u32 session_id;

  ASSERT (ADJ_INDEX_INVALID != ai);

  adj = adj_get (ai);
  session_id = pem->session_index_by_sw_if_index[sw_if_index];
  t = pool_elt_at_index (pem->sessions, session_id);

  uword len = sizeof (ethernet_header_t);

  si = vnet_get_sw_interface (vnm, t->encap_if_index);
  if (t->is_managed)
    len = pppoe_client_l2_len (si);
  else if (si->type == VNET_SW_INTERFACE_TYPE_SUB &&
           si->sub.eth.flags.one_tag)
    len += sizeof (ethernet_vlan_header_t);

  switch (adj->lookup_next_index)
    {
    case IP_LOOKUP_NEXT_ARP:
    case IP_LOOKUP_NEXT_GLEAN:
    case IP_LOOKUP_NEXT_BCAST:
      adj_nbr_midchain_update_rewrite (ai, pppoe_fixup, (void *) len,
				       ADJ_FLAG_NONE,
				       pppoe_build_rewrite (vnm,
							    sw_if_index,
							    adj->ia_link,
							    NULL));
      break;
    case IP_LOOKUP_NEXT_MCAST:
      /*
       * Construct a partial rewrite from the known ethernet mcast dest MAC
       * There's no MAC fixup, so the last 2 parameters are 0
       */
      adj_mcast_midchain_update_rewrite (ai, pppoe_fixup, (void *) len,
					 ADJ_FLAG_NONE,
					 pppoe_build_rewrite (vnm,
							      sw_if_index,
							      adj->ia_link,
							      NULL), 0, 0);
      break;

    case IP_LOOKUP_NEXT_DROP:
    case IP_LOOKUP_NEXT_PUNT:
    case IP_LOOKUP_NEXT_LOCAL:
    case IP_LOOKUP_NEXT_REWRITE:
    case IP_LOOKUP_NEXT_MIDCHAIN:
    case IP_LOOKUP_NEXT_MCAST_MIDCHAIN:
    case IP_LOOKUP_NEXT_ICMP_ERROR:
    case IP_LOOKUP_N_NEXT:
      ASSERT (0);
      break;
    }

  if (t->is_managed &&
      !((adj->ia_link == VNET_LINK_IP4 &&
         (t->client_protocols & PPPOE_CLIENT_IP4)) ||
        (adj->ia_link == VNET_LINK_IP6 &&
         (t->client_protocols & PPPOE_CLIENT_IP6))))
    {
      adj_nbr_midchain_unstack (ai);
      return;
    }

  interface_tx_dpo_add_or_lock (vnet_link_to_dpo_proto (adj->ia_link),
				t->encap_if_index, &dpo);

  adj_nbr_midchain_stack (ai, &dpo);

  dpo_reset (&dpo);
}

VNET_HW_INTERFACE_CLASS (pppoe_hw_class) =
{
  .name = "PPPoE",
  .format_header = format_pppoe_header_with_length,
  .build_rewrite = pppoe_build_rewrite,
  .update_adjacency = pppoe_update_adj,
  .flags = VNET_HW_INTERFACE_CLASS_FLAG_P2P,
};

#define foreach_copy_field                      \
_(session_id)                                   \
_(encap_if_index)                               \
_(decap_fib_index)                              \
_(client_ip)

static bool
pppoe_decap_next_is_valid (pppoe_main_t * pem, u32 is_ip6,
			   u32 decap_fib_index)
{
  vlib_main_t *vm = pem->vlib_main;
  u32 input_idx = (!is_ip6) ? ip4_input_node.index : ip6_input_node.index;
  vlib_node_runtime_t *r = vlib_node_get_runtime (vm, input_idx);

  return decap_fib_index < r->n_next_nodes;
}

static int
pppoe_add_del_session_locked (vnet_pppoe_add_del_session_args_t *a,
                              u32 *sw_if_indexp)
{
  pppoe_main_t *pem = &pppoe_main;
  pppoe_session_t *t = 0;
  vnet_main_t *vnm = pem->vnet_main;
  u32 hw_if_index = ~0;
  u32 sw_if_index = ~0;
  u32 is_ip6 = a->is_ip6;
  pppoe_entry_key_t cached_key;
  pppoe_entry_result_t cached_result;
  u32 bucket;
  pppoe_entry_key_t key;
  pppoe_entry_result_t result;
  vnet_hw_interface_t *hi;
  vnet_sw_interface_t *si = 0;
  fib_prefix_t pfx;

  cached_key.raw = ~0;
  cached_result.raw = ~0;	/* warning be gone */
  clib_memset (&pfx, 0, sizeof (pfx));

  if (!is_ip6)
    {
      pfx.fp_addr.ip4.as_u32 = a->client_ip.ip4.as_u32;
      pfx.fp_len = 32;
      pfx.fp_proto = FIB_PROTOCOL_IP4;
    }
  else
    {
      pfx.fp_addr.ip6.as_u64[0] = a->client_ip.ip6.as_u64[0];
      pfx.fp_addr.ip6.as_u64[1] = a->client_ip.ip6.as_u64[1];
      pfx.fp_len = 128;
      pfx.fp_proto = FIB_PROTOCOL_IP6;
    }

  /* Server sessions retain learned access interfaces; clients do not learn. */
  if (!a->is_client)
    {
      pppoe_lookup_1 (&pem->link_table, &cached_key, &cached_result,
                      a->client_mac, 0, &key, &bucket, &result);
      a->encap_if_index = result.fields.sw_if_index;
    }

  /* Managed deletion must also work from the access-interface delete callback. */
  hi = 0;
  if (a->is_add || !a->is_managed)
    {
      if (!vnet_sw_interface_is_api_valid (vnm, a->encap_if_index))
        return VNET_API_ERROR_INVALID_SW_IF_INDEX;
      si = vnet_get_sw_interface (vnm, a->encap_if_index);
      hi = vnet_get_sup_hw_interface (vnm, a->encap_if_index);
      if (a->is_add &&
          pppoe_client_discovery_enabled (a->encap_if_index) !=
            !!a->is_managed)
        return VNET_API_ERROR_INVALID_VALUE;
    }

  if (a->is_client && hi &&
      ((!a->is_managed && si->type != VNET_SW_INTERFACE_TYPE_HARDWARE) ||
       (a->is_managed && !pppoe_client_access_supported (si)) ||
       hi->hw_class_index != ethernet_hw_interface_class.index ||
       vec_len (hi->hw_address) != 6 || !a->session_id ||
       a->session_id == 0xffff || (a->client_mac[0] & 1) ||
       !(a->client_mac[0] | a->client_mac[1] | a->client_mac[2] |
         a->client_mac[3] | a->client_mac[4] | a->client_mac[5])))
    return VNET_API_ERROR_INVALID_VALUE;

  /* The one-entry cache belongs to a single table. */
  cached_key.raw = cached_result.raw = ~0;

  pppoe_client_key_t client_key =
    pppoe_client_key (a->encap_if_index, a->client_mac,
                      clib_host_to_net_u16 (a->session_id));
  if (a->is_client)
    {
      result.fields.sw_if_index = a->encap_if_index;
      result.fields.session_index = pppoe_client_session_lookup (
        a->encap_if_index, a->client_mac,
        clib_host_to_net_u16 (a->session_id));
    }
  else
    {
      pppoe_lookup_1 (&pem->session_table, &cached_key, &cached_result,
                      a->client_mac, clib_host_to_net_u16 (a->session_id),
                      &key, &bucket, &result);
      pppoe_learn_process (&pem->session_table, a->encap_if_index,
                           &key, &cached_key, &bucket, &result);
    }

  if (a->is_add)
    {
      /* adding a session: session must not already exist */
      if (result.fields.session_index != ~0)
	return VNET_API_ERROR_TUNNEL_EXIST;

      /*if not set explicitly, default to ip4 */
      if (!a->is_client &&
          !pppoe_decap_next_is_valid (pem, is_ip6, a->decap_fib_index))
	return VNET_API_ERROR_INVALID_DECAP_NEXT;

      pool_get_aligned (pem->sessions, t, CLIB_CACHE_LINE_BYTES);
      clib_memset (t, 0, sizeof (*t));

      clib_memcpy (t->local_mac, hi->hw_address, 6);
      t->is_client = a->is_client;
      t->is_managed = a->is_managed;
      t->client_mru = a->client_mru;

      /* copy from arg structure */
#define _(x) t->x = a->x;
      foreach_copy_field;
#undef _

      clib_memcpy (t->client_mac, a->client_mac, 6);

      vnet_hw_interface_t *hi;
      if (!a->is_managed && vec_len (pem->free_pppoe_session_hw_if_indices) > 0)
	{
	  vnet_interface_main_t *im = &vnm->interface_main;
	  hw_if_index = pem->free_pppoe_session_hw_if_indices
	    [vec_len (pem->free_pppoe_session_hw_if_indices) - 1];
	  vec_dec_len (pem->free_pppoe_session_hw_if_indices, 1);

	  hi = vnet_get_hw_interface (vnm, hw_if_index);
	  hi->dev_instance = t - pem->sessions;
	  hi->hw_instance = hi->dev_instance;

	  /* clear old stats of freed session before reuse */
	  sw_if_index = hi->sw_if_index;
	  vnet_interface_counter_lock (im);
	  vlib_zero_combined_counter
	    (&im->combined_sw_if_counters[VNET_INTERFACE_COUNTER_TX],
	     sw_if_index);
	  vlib_zero_combined_counter (&im->combined_sw_if_counters
				      [VNET_INTERFACE_COUNTER_RX],
				      sw_if_index);
	  vlib_zero_simple_counter (&im->sw_if_counters
				    [VNET_INTERFACE_COUNTER_DROP],
				    sw_if_index);
	  vnet_interface_counter_unlock (im);
	}
      else
	{
	  hw_if_index = vnet_register_interface
	    (vnm, a->is_managed ? pppoe_client_device_class.index :
                                  pppoe_device_class.index, t - pem->sessions,
	     pppoe_hw_class.index, t - pem->sessions);
	  hi = vnet_get_hw_interface (vnm, hw_if_index);
	}

      t->hw_if_index = hw_if_index;
      t->sw_if_index = sw_if_index = hi->sw_if_index;

      vec_validate_init_empty (pem->session_index_by_sw_if_index, sw_if_index,
			       ~0);
      pem->session_index_by_sw_if_index[sw_if_index] = t - pem->sessions;

      vnet_sw_interface_t *si = vnet_get_sw_interface (vnm, sw_if_index);
      si->flags &= ~VNET_SW_INTERFACE_FLAG_HIDDEN;
      vnet_sw_interface_set_flags (vnm, sw_if_index,
				   VNET_SW_INTERFACE_FLAG_ADMIN_UP);
      vnet_set_interface_l3_output_node (vnm->vlib_main, sw_if_index,
					 (u8 *) "tunnel-output");

      /* Publish only after interface initialization. */
      result.fields.session_index = t - pem->sessions;
      if (a->is_client)
        hash_set_mem_alloc (&pem->client_session_by_key, &client_key,
                            result.fields.session_index);
      else
        pppoe_update_1 (&pem->session_table, a->client_mac,
                        clib_host_to_net_u16 (a->session_id), &key,
                        &bucket, &result);

      /* A client owns its local address and routes; no BNG host route. */
      if (!a->is_client)
        fib_table_entry_path_add (a->decap_fib_index, &pfx,
				pppoe_fib_src, FIB_ENTRY_FLAG_NONE,
				fib_proto_to_dpo (pfx.fp_proto),
				&pfx.fp_addr, sw_if_index, ~0,
				1, NULL, FIB_ROUTE_PATH_FLAG_NONE);

    }
  else
    {
      /* deleting a session: session must exist */
      if (result.fields.session_index == ~0)
	return VNET_API_ERROR_NO_SUCH_ENTRY;

      t = pool_elt_at_index (pem->sessions, result.fields.session_index);
      sw_if_index = t->sw_if_index;
      if (t->is_managed != a->is_managed)
        return VNET_API_ERROR_INVALID_VALUE;

      vnet_reset_interface_l3_output_node (vnm->vlib_main, sw_if_index);
      vnet_sw_interface_set_flags (vnm, t->sw_if_index, 0 /* down */ );
      if (!t->is_managed)
        {
          vnet_sw_interface_t *si = vnet_get_sw_interface (vnm, sw_if_index);
          si->flags |= VNET_SW_INTERFACE_FLAG_HIDDEN;
          vec_add1 (pem->free_pppoe_session_hw_if_indices, t->hw_if_index);
        }

      if (a->is_client)
        {
          hash_unset_mem_free (&pem->client_session_by_key, &client_key);
        }
      else
        {
          result.fields.session_index = ~0;
          pppoe_update_1 (&pem->session_table, a->client_mac,
                          clib_host_to_net_u16 (a->session_id), &key,
                          &bucket, &result);
        }


      /* delete reverse route for server-side client ip */
      if (!a->is_client)
        fib_table_entry_path_remove (a->decap_fib_index, &pfx,
				   pppoe_fib_src,
				   fib_proto_to_dpo (pfx.fp_proto),
				   &pfx.fp_addr,
				   sw_if_index, ~0, 1,
				   FIB_ROUTE_PATH_FLAG_NONE);

      /* Managed interfaces are removed rather than recycled with stale FIB
       * or feature configuration. Keep the mapping valid during callbacks.
       */
      if (t->is_managed)
        vnet_delete_hw_interface (vnm, t->hw_if_index);
      pem->session_index_by_sw_if_index[sw_if_index] = ~0;
      pool_put (pem->sessions, t);
    }

  if (sw_if_indexp)
    *sw_if_indexp = sw_if_index;

  return 0;
}

int
vnet_pppoe_add_del_session (vnet_pppoe_add_del_session_args_t *a,
                           u32 *sw_if_indexp)
{
  vlib_main_t *vm = vlib_get_main ();
  int rv;

  ASSERT (vlib_get_thread_index () == 0);
  vlib_worker_thread_barrier_sync (vm);
  rv = pppoe_add_del_session_locked (a, sw_if_indexp);
  vlib_worker_thread_barrier_release (vm);
  return rv;
}

/* Refresh retained adjacencies before restacking on a negotiated link. */
static adj_walk_rc_t
pppoe_client_restack (adj_index_t ai, void *ctx)
{
  pppoe_session_t *t = ctx;
  ip_adjacency_t *adj = adj_get (ai);
  if (adj->lookup_next_index == IP_LOOKUP_NEXT_MIDCHAIN ||
      adj->lookup_next_index == IP_LOOKUP_NEXT_MCAST_MIDCHAIN)
    {
      dpo_id_t dpo = DPO_INVALID;
      if ((adj->ia_link == VNET_LINK_IP4 &&
           (t->client_protocols & PPPOE_CLIENT_IP4)) ||
          (adj->ia_link == VNET_LINK_IP6 &&
           (t->client_protocols & PPPOE_CLIENT_IP6)))
        {
          vnet_main_t *vnm = vnet_get_main ();
          uword len = pppoe_client_l2_len (
            vnet_get_sw_interface (vnm, t->encap_if_index));
          u8 *rewrite = pppoe_build_rewrite (vnm, t->sw_if_index,
                                             adj->ia_link, 0);
          if (adj->lookup_next_index == IP_LOOKUP_NEXT_MCAST_MIDCHAIN)
            adj_mcast_midchain_update_rewrite (ai, pppoe_fixup, (void *) len,
                                               ADJ_FLAG_NONE, rewrite, 0, 0);
          else
            adj_nbr_midchain_update_rewrite (ai, pppoe_fixup, (void *) len,
                                             ADJ_FLAG_NONE, rewrite);
          interface_tx_dpo_add_or_lock (
            vnet_link_to_dpo_proto (adj->ia_link), t->encap_if_index, &dpo);
          adj_nbr_midchain_stack (ai, &dpo);
          dpo_reset (&dpo);
        }
      else
        adj_nbr_midchain_unstack (ai);
    }
  return ADJ_WALK_RC_CONTINUE;
}

/* Hold one reference to each multicast adjacency for the interface
 * lifetime so it can be safely refreshed without a non-exported walk API. */
static void
pppoe_client_refresh_family (pppoe_client_network_t *net,
                             pppoe_session_t *t, fib_protocol_t proto)
{
  adj_nbr_walk (net->sw_if_index, proto, pppoe_client_restack, t);
  adj_index_t ai = proto == FIB_PROTOCOL_IP4 ? net->mcast4 : net->mcast6;
  if (ai != ADJ_INDEX_INVALID)
    pppoe_client_restack (ai, t);
}

static void
pppoe_client_link_state (pppoe_session_t *t)
{
  vnet_main_t *vnm = vnet_get_main ();
  u32 flags = t->session_id && t->client_protocols &&
                vnet_sw_interface_is_admin_up (vnm, t->sw_if_index) ?
                VNET_HW_INTERFACE_FLAG_LINK_UP : 0;
  vnet_hw_interface_t *hw = vnet_get_hw_interface (vnm, t->hw_if_index);
  if ((hw->flags & VNET_HW_INTERFACE_FLAG_LINK_UP) != flags)
    vnet_error_report (vnet_hw_interface_set_flags (vnm, t->hw_if_index, flags));
}

/* A distinct, low-priority source owns only routes created by this client. */
static void
pppoe_client_route (u32 fib_index, u32 sw_if_index, fib_protocol_t proto,
                    const ip4_address_t *peer, int add)
{
  fib_prefix_t pfx = { .fp_proto = proto };
  ip46_address_t nh = { 0 };
  if (peer)
    {
      pfx.fp_len = 32;
      pfx.fp_addr.ip4 = *peer;
    }
  if (add)
    fib_table_entry_path_add (fib_index, &pfx, pppoe_client_fib_src,
                              FIB_ENTRY_FLAG_NONE, fib_proto_to_dpo (proto),
                              &nh, sw_if_index, ~0, 1, 0,
                              FIB_ROUTE_PATH_FLAG_NONE);
  else
    fib_table_entry_path_remove (fib_index, &pfx, pppoe_client_fib_src,
                                 fib_proto_to_dpo (proto), &nh, sw_if_index,
                                 ~0, 1, FIB_ROUTE_PATH_FLAG_NONE);
}

/* Caller holds the worker barrier. Gate forwarding before withdrawing
 * each family's managed routes and addresses. */
static void
pppoe_client_network_withdraw_locked (pppoe_client_network_t *net, u8 removed)
{
  vlib_main_t *vm = vlib_get_main ();
  u32 sw = net->sw_if_index;
  pppoe_session_t *t = pool_elt_at_index (
    pppoe_main.sessions, pppoe_main.session_index_by_sw_if_index[sw]);
  net->protocols &= ~removed;
  t->client_protocols = net->protocols;
  if (removed & PPPOE_CLIENT_IP4)
    {
      if (net->default_route)
        pppoe_client_route (net->fib4, sw, FIB_PROTOCOL_IP4, 0, 0);
      if (net->peer4.as_u32)
        pppoe_client_route (net->fib4, sw, FIB_PROTOCOL_IP4, &net->peer4, 0);
      vnet_error_report (ip4_add_del_interface_address (vm, sw, &net->local4, 32, 1));
      fib_table_unlock (net->fib4, FIB_PROTOCOL_IP4, pppoe_client_fib_src);
      pppoe_client_refresh_family (net, t, FIB_PROTOCOL_IP4);
    }
  if (removed & PPPOE_CLIENT_IP6)
    {
      if (net->default_route)
        pppoe_client_route (net->fib6, sw, FIB_PROTOCOL_IP6, 0, 0);
      ip6_link_disable (sw);
      fib_table_unlock (net->fib6, FIB_PROTOCOL_IP6, pppoe_client_fib_src);
      pppoe_client_refresh_family (net, t, FIB_PROTOCOL_IP6);
    }
}

/* Detach the session key and managed L3 state, but retain the interface,
 * counters, user features, FIB bindings and device instance. */
static void
pppoe_client_network_down_locked (pppoe_client_network_t *net)
{
  if (net->sw_if_index == ~0)
    return;
  pppoe_main_t *pem = &pppoe_main;
  pppoe_session_t *t = pool_elt_at_index (
    pem->sessions, pem->session_index_by_sw_if_index[net->sw_if_index]);
  if (t->session_id)
    {
      pppoe_client_key_t key = pppoe_client_key (
        t->encap_if_index, t->client_mac, clib_host_to_net_u16 (t->session_id));
      hash_unset_mem_free (&pem->client_session_by_key, &key);
    }
  t->session_id = 0;
  pppoe_client_network_withdraw_locked (net, net->protocols);
  pppoe_client_link_state (t);
}

void
pppoe_client_network_down (pppoe_client_network_t *net)
{
  if (net->sw_if_index == ~0)
    return;
  vlib_main_t *vm = vlib_get_main ();
  vlib_worker_thread_barrier_sync (vm);
  pppoe_client_network_down_locked (net);
  vlib_worker_thread_barrier_release (vm);
}

void
pppoe_client_network_destroy (pppoe_client_network_t *net)
{
  if (net->sw_if_index == ~0)
    return;
  vlib_main_t *vm = vlib_get_main ();
  vnet_main_t *vnm = vnet_get_main ();
  pppoe_main_t *pem = &pppoe_main;
  u32 sw = net->sw_if_index;
  vlib_worker_thread_barrier_sync (vm);
  pppoe_client_network_down_locked (net);
  pppoe_session_t *t = pool_elt_at_index (
    pem->sessions, pem->session_index_by_sw_if_index[sw]);
  if (net->mcast4 != ADJ_INDEX_INVALID)
    adj_unlock (net->mcast4);
  if (net->mcast6 != ADJ_INDEX_INVALID)
    adj_unlock (net->mcast6);
  vnet_reset_interface_l3_output_node (vm, sw);
  vnet_error_report (vnet_sw_interface_set_flags (vnm, sw, 0));
  /* Keep the mapping and pool element valid through interface callbacks. */
  vnet_delete_hw_interface (vnm, t->hw_if_index);
  pem->session_index_by_sw_if_index[sw] = ~0;
  pool_put (pem->sessions, t);
  net->sw_if_index = ~0;
  net->mcast4 = net->mcast6 = ADJ_INDEX_INVALID;
  vlib_worker_thread_barrier_release (vm);
}

int
pppoe_client_network_up (pppoe_client_network_t *net,
                         vnet_pppoe_add_del_session_args_t *a,
                         u8 protocols, const ip4_address_t *local4,
                         const ip4_address_t *peer4,
                         const ip6_address_t *local6, u16 mtu)
{
  vlib_main_t *vm = vlib_get_main ();
  vnet_main_t *vnm = vnet_get_main ();
  int rv = 0;
  u8 added = protocols & ~net->protocols;
  u8 removed = net->protocols & ~protocols;
  if (!added && !removed)
    return 0;

  vlib_worker_thread_barrier_sync (vm);
  if (net->sw_if_index == ~0)
    {
      a->is_add = 1;
      rv = pppoe_add_del_session_locked (a, &net->sw_if_index);
      if (rv)
        goto done;
      net->mcast4 = adj_mcast_add_or_lock (FIB_PROTOCOL_IP4, VNET_LINK_IP4,
                                           net->sw_if_index);
      net->mcast6 = adj_mcast_add_or_lock (FIB_PROTOCOL_IP6, VNET_LINK_IP6,
                                           net->sw_if_index);
    }

  u32 sw = net->sw_if_index;
  pppoe_session_t *t = pool_elt_at_index (
    pppoe_main.sessions, pppoe_main.session_index_by_sw_if_index[sw]);

  if (!t->session_id)
    {
      /* A new AC/SID must never reuse the previous receive key or rewrite. */
      pppoe_client_key_t key = pppoe_client_key (
        a->encap_if_index, a->client_mac, clib_host_to_net_u16 (a->session_id));
      if (!a->session_id || a->session_id == 0xffff ||
          t->encap_if_index != a->encap_if_index ||
          pppoe_client_session_lookup (a->encap_if_index, a->client_mac,
                                        clib_host_to_net_u16 (a->session_id)) != ~0)
        {
          rv = VNET_API_ERROR_INVALID_VALUE;
          goto done;
        }
      vnet_hw_interface_t *hw = vnet_get_sup_hw_interface (vnm, a->encap_if_index);
      t->session_id = a->session_id;
      clib_memcpy_fast (t->local_mac, hw->hw_address, 6);
      clib_memcpy_fast (t->client_mac, a->client_mac, 6);
      hash_set_mem_alloc (&pppoe_main.client_session_by_key, &key,
                          t - pppoe_main.sessions);
    }
  t->client_mru = a->client_mru;
  vnet_sw_interface_set_mtu (vnm, sw, mtu);

  if (removed)
    pppoe_client_network_withdraw_locked (net, removed);

  if (added & PPPOE_CLIENT_IP4)
    {
      net->local4 = *local4;
      net->peer4 = *peer4;
      net->fib4 = fib_table_get_index_for_sw_if_index (FIB_PROTOCOL_IP4, sw);
      clib_error_t *error = ip4_add_del_interface_address (vm, sw, &net->local4, 32, 0);
      if (error)
        {
          clib_error_report (error);
          rv = VNET_API_ERROR_INVALID_VALUE;
          goto done;
        }
      fib_table_lock (net->fib4, FIB_PROTOCOL_IP4, pppoe_client_fib_src);
      net->protocols |= PPPOE_CLIENT_IP4;
      t->client_protocols = net->protocols;
      if (net->peer4.as_u32)
        pppoe_client_route (net->fib4, sw, FIB_PROTOCOL_IP4, &net->peer4, 1);
      if (net->default_route)
        pppoe_client_route (net->fib4, sw, FIB_PROTOCOL_IP4, 0, 1);
      pppoe_client_refresh_family (net, t, FIB_PROTOCOL_IP4);
    }

  if (added & PPPOE_CLIENT_IP6)
    {
      net->local6 = *local6;
      net->fib6 = fib_table_get_index_for_sw_if_index (FIB_PROTOCOL_IP6, sw);
      if (ip6_link_is_enabled (sw))
        {
          rv = VNET_API_ERROR_VALUE_EXIST;
          goto done;
        }
      rv = ip6_link_enable (sw, &net->local6);
      if (rv)
        goto done;
      fib_table_lock (net->fib6, FIB_PROTOCOL_IP6, pppoe_client_fib_src);
      net->protocols |= PPPOE_CLIENT_IP6;
      t->client_protocols = net->protocols;
      if (net->default_route)
        pppoe_client_route (net->fib6, sw, FIB_PROTOCOL_IP6, 0, 1);
      pppoe_client_refresh_family (net, t, FIB_PROTOCOL_IP6);
    }

done:
  if (rv)
    pppoe_client_network_down_locked (net);
  else
    pppoe_client_link_state (t);
  vlib_worker_thread_barrier_release (vm);
  return rv;
}

static clib_error_t *
pppoe_add_del_session_command_fn (vlib_main_t * vm,
				  unformat_input_t * input,
				  vlib_cli_command_t * cmd)
{
  unformat_input_t _line_input, *line_input = &_line_input;
  u16 session_id = 0;
  ip46_address_t client_ip;
  u8 is_add = 1;
  u8 client_ip_set = 0;
  u8 ipv4_set = 0;
  u8 ipv6_set = 0;
  u32 encap_if_index = 0;
  u32 decap_fib_index = 0;
  u8 client_mac[6] = { 0 };
  u8 client_mac_set = 0;
  int rv;
  u32 tmp;
  vnet_pppoe_add_del_session_args_t _a, *a = &_a;
  u32 session_sw_if_index;
  clib_error_t *error = NULL;

  /* Cant "universally zero init" (={0}) due to GCC bug 53119 */
  clib_memset (&client_ip, 0, sizeof client_ip);

  /* Get a line of input. */
  if (!unformat_user (input, unformat_line_input, line_input))
    return 0;

  while (unformat_check_input (line_input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (line_input, "del"))
	{
	  is_add = 0;
	}
      else if (unformat (line_input, "session-id %d", &session_id))
	;
      else if (unformat (line_input, "client-ip %U",
			 unformat_ip4_address, &client_ip.ip4))
	{
	  client_ip_set = 1;
	  ipv4_set = 1;
	}
      else if (unformat (line_input, "client-ip %U",
			 unformat_ip6_address, &client_ip.ip6))
	{
	  client_ip_set = 1;
	  ipv6_set = 1;
	}
      else if (unformat (line_input, "decap-vrf-id %d", &tmp))
	{
	  if (ipv6_set)
	    decap_fib_index = fib_table_find (FIB_PROTOCOL_IP6, tmp);
	  else
	    decap_fib_index = fib_table_find (FIB_PROTOCOL_IP4, tmp);

	  if (decap_fib_index == ~0)
	    {
	      error =
		clib_error_return (0, "nonexistent decap fib id %d", tmp);
	      goto done;
	    }
	}
      else
	if (unformat
	    (line_input, "client-mac %U", unformat_ethernet_address,
	     client_mac))
	client_mac_set = 1;
      else
	{
	  error = clib_error_return (0, "parse error: '%U'",
				     format_unformat_error, line_input);
	  goto done;
	}
    }

  if (client_ip_set == 0)
    {
      error =
	clib_error_return (0, "session client ip address not specified");
      goto done;
    }

  if (ipv4_set && ipv6_set)
    {
      error = clib_error_return (0, "both IPv4 and IPv6 addresses specified");
      goto done;
    }

  if (client_mac_set == 0)
    {
      error = clib_error_return (0, "session client mac not specified");
      goto done;
    }

  clib_memset (a, 0, sizeof (*a));

  a->is_add = is_add;
  a->is_ip6 = ipv6_set;

#define _(x) a->x = x;
  foreach_copy_field;
#undef _

  clib_memcpy (a->client_mac, client_mac, 6);

  rv = vnet_pppoe_add_del_session (a, &session_sw_if_index);

  switch (rv)
    {
    case 0:
      if (is_add)
	vlib_cli_output (vm, "%U\n", format_vnet_sw_if_index_name,
			 vnet_get_main (), session_sw_if_index);
      break;

    case VNET_API_ERROR_TUNNEL_EXIST:
      error = clib_error_return (0, "session already exists...");
      goto done;

    case VNET_API_ERROR_NO_SUCH_ENTRY:
      error = clib_error_return (0, "session does not exist...");
      goto done;

    default:
      error = clib_error_return
	(0, "vnet_pppoe_add_del_session returned %d", rv);
      goto done;
    }

done:
  unformat_free (line_input);

  return error;
}

/*?
 * Add or delete a PPPoE Session.
 *
 * @cliexpar
 * Example of how to create a PPPoE Session:
 * @cliexcmd{create pppoe session client-ip 10.0.3.1 session-id 13
 *             client-mac 00:01:02:03:04:05 }
 * Example of how to delete a PPPoE Session:
 * @cliexcmd{create pppoe session client-ip 10.0.3.1 session-id 13
 *             client-mac 00:01:02:03:04:05 del }
 ?*/
VLIB_CLI_COMMAND (create_pppoe_session_command, static) = {
  .path = "create pppoe session",
  .short_help =
  "create pppoe session client-ip <client-ip> session-id <nn>"
  " client-mac <client-mac> [decap-vrf-id <nn>] [del]",
  .function = pppoe_add_del_session_command_fn,
};


/* Attach an already negotiated session, without importing a PPP stack. */
static clib_error_t *
pppoe_client_session_command_fn (vlib_main_t *vm, unformat_input_t *input,
                                 vlib_cli_command_t *cmd)
{
  vnet_main_t *vnm = vnet_get_main ();
  unformat_input_t line;
  vnet_pppoe_add_del_session_args_t a = {
    .is_add = 1,
    .is_client = 1,
    .encap_if_index = ~0,
  };
  u32 sid = 0, sw_if_index;
  u8 peer_set = 0;
  clib_error_t *error = 0;
  int rv;

  if (!unformat_user (input, unformat_line_input, &line))
    return clib_error_return (0, "expected access interface, peer MAC and session ID");
  while (unformat_check_input (&line) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (&line, "interface %U", unformat_vnet_sw_interface,
                    vnm, &a.encap_if_index))
        ;
      else if (unformat (&line, "peer-mac %U", unformat_ethernet_address,
                         a.client_mac))
        peer_set = 1;
      else if (unformat (&line, "session-id %u", &sid))
        ;
      else if (unformat (&line, "del"))
        a.is_add = 0;
      else
        {
          error = clib_error_return (0, "unknown input: %U",
                                     format_unformat_error, &line);
          goto done;
        }
    }
  if (a.encap_if_index == ~0 || !peer_set || !sid || sid >= 0xffff)
    {
      error = clib_error_return (0, "interface, peer-mac and session-id 1..65534 required");
      goto done;
    }

  a.session_id = sid;
  rv = vnet_pppoe_add_del_session (&a, &sw_if_index);
  if (rv)
    error = clib_error_return (0, "client session operation failed: %d", rv);
  else if (a.is_add)
    vlib_cli_output (vm, "%U", format_vnet_sw_if_index_name, vnm, sw_if_index);

done:
  unformat_free (&line);
  return error;
}

VLIB_CLI_COMMAND (create_pppoe_client_session_command, static) = {
  .path = "create pppoe client session",
  .short_help = "create pppoe client session interface <if> peer-mac <mac> session-id <id> [del]",
  .function = pppoe_client_session_command_fn,
};

static clib_error_t *
show_pppoe_session_command_fn (vlib_main_t * vm,
			       unformat_input_t * input,
			       vlib_cli_command_t * cmd)
{
  pppoe_main_t *pem = &pppoe_main;
  pppoe_session_t *t;

  if (pool_elts (pem->sessions) == 0)
    vlib_cli_output (vm, "No pppoe sessions configured...");

  pool_foreach (t, pem->sessions)
		 {
		    if (!t->is_managed || t->session_id)
                      vlib_cli_output (vm, "%U",format_pppoe_session, t);
		}

  return 0;
}

/*?
 * Display all the PPPoE Session entries.
 *
 * @cliexpar
 * Example of how to display the PPPoE Session entries:
 * @cliexstart{show pppoe session}
 * [0] client-ip 10.0.3.1 session_id 13 encap-if-index 0 decap-vrf-id 13 sw_if_index 5
 *     local-mac a0:b0:c0:d0:e0:f0 client-mac 00:01:02:03:04:05
 * @cliexend
 ?*/
VLIB_CLI_COMMAND (show_pppoe_session_command, static) = {
    .path = "show pppoe session",
    .short_help = "show pppoe session",
    .function = show_pppoe_session_command_fn,
};

typedef struct pppoe_show_walk_ctx_t_
{
  vlib_main_t *vm;
  u8 first_entry;
  u32 total_entries;
} pppoe_show_walk_ctx_t;

static int
pppoe_show_walk_cb (BVT (clib_bihash_kv) * kvp, void *arg)
{
  pppoe_show_walk_ctx_t *ctx = arg;
  pppoe_entry_result_t result;
  pppoe_entry_key_t key;

  if (ctx->first_entry)
    {
      ctx->first_entry = 0;
      vlib_cli_output (ctx->vm,
		       "%=19s%=12s%=13s%=14s",
		       "Mac-Address", "session_id", "sw_if_index",
		       "session_index");
    }

  key.raw = kvp->key;
  result.raw = kvp->value;

  vlib_cli_output (ctx->vm,
		   "%=19U%=12d%=13d%=14d",
		   format_ethernet_address, key.fields.mac,
		   clib_net_to_host_u16 (key.fields.session_id),
		   result.fields.sw_if_index == ~0
		   ? -1 : result.fields.sw_if_index,
		   result.fields.session_index == ~0
		   ? -1 : result.fields.session_index);
  ctx->total_entries++;

  return (BIHASH_WALK_CONTINUE);
}

/** Display the contents of the PPPoE Fib. */
static clib_error_t *
show_pppoe_fib_command_fn (vlib_main_t * vm,
			   unformat_input_t * input, vlib_cli_command_t * cmd)
{
  pppoe_main_t *pem = &pppoe_main;
  pppoe_show_walk_ctx_t ctx = {
    .first_entry = 1,
    .vm = vm,
  };

  BV (clib_bihash_foreach_key_value_pair)
    (&pem->session_table, pppoe_show_walk_cb, &ctx);

  if (ctx.total_entries == 0)
    vlib_cli_output (vm, "no pppoe fib entries");
  else
    vlib_cli_output (vm, "%lld pppoe fib entries", ctx.total_entries);

  return 0;
}

/*?
 * This command displays the MAC Address entries of the PPPoE FIB table.
 * Output can be filtered to just get the number of MAC Addresses or display
 * each MAC Address.
 *
 * @cliexpar
 * Example of how to display the number of MAC Address entries in the PPPoE
 * FIB table:
 * @cliexstart{show pppoe fib}
 *    Mac Address    session_id    Interface         sw_if_index session_index
 * 52:54:00:53:18:33   1        GigabitEthernet0/8/0      2          0
 * 52:54:00:53:18:55   2        GigabitEthernet0/8/1      3          1
 * @cliexend
?*/
VLIB_CLI_COMMAND (show_pppoe_fib_command, static) = {
    .path = "show pppoe fib",
    .short_help = "show pppoe fib",
    .function = show_pppoe_fib_command_fn,
};

clib_error_t *
pppoe_init (vlib_main_t * vm)
{
  pppoe_main_t *pem = &pppoe_main;

  pem->vnet_main = vnet_get_main ();
  pem->vlib_main = vm;
  pem->cp_if_index = ~0;
  pem->client_session_by_key = hash_create_mem (0, sizeof (pppoe_client_key_t),
                                                sizeof (uword));

  /* Create the hash table  */
  BV (clib_bihash_init) (&pem->link_table, "pppoe link table",
			 PPPOE_NUM_BUCKETS, PPPOE_MEMORY_SIZE);

  BV (clib_bihash_init) (&pem->session_table, "pppoe session table",
			 PPPOE_NUM_BUCKETS, PPPOE_MEMORY_SIZE);

  ethernet_register_input_type (vm, ETHERNET_TYPE_PPPOE_SESSION,
				pppoe_input_node.index);

  ethernet_register_input_type (vm, ETHERNET_TYPE_PPPOE_DISCOVERY,
				pppoe_cp_dispatch_node.index);

  pppoe_fib_src = fib_source_allocate ("pppoe",
				       FIB_SOURCE_PRIORITY_HI,
				       FIB_SOURCE_BH_API);

  pppoe_client_fib_src = fib_source_allocate ("pppoe-client",
                                              FIB_SOURCE_PRIORITY_LOW,
                                              FIB_SOURCE_BH_API);
  return 0;
}

VLIB_INIT_FUNCTION (pppoe_init);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "PPP over Ethernet (PPPoE)",
};
