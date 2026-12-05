/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2017 Intel and/or its affiliates.
 */

/* decap.c: pppoe session decap packet processing */

#include <vlib/vlib.h>
#include <ppp/packet.h>
#include <pppoe/pppoe.h>

typedef struct {
  u32 next_index;
  u32 session_index;
  u32 session_id;
  u32 error;
} pppoe_rx_trace_t;

static u8 * format_pppoe_rx_trace (u8 * s, va_list * args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  pppoe_rx_trace_t * t = va_arg (*args, pppoe_rx_trace_t *);

  if (t->session_index != ~0)
    {
      s = format (s, "PPPoE decap from pppoe_session%d session_id %d next %d error %d",
                  t->session_index, t->session_id, t->next_index, t->error);
    }
  else
    {
      s = format (s, "PPPoE decap error - session for session_id %d does not exist",
		  t->session_id);
    }
  return s;
}

static_always_inline int
pppoe_parse_input (vlib_main_t *vm, vlib_buffer_t *b,
                   ethernet_header_t **eth, pppoe_header_t **ph,
                   u16 *type, u16 *sid, u16 *proto, u32 *l2_len)
{
  vlib_buffer_reset (b);
  *l2_len = sizeof (ethernet_header_t);
  if (b->current_length < *l2_len)
    return 0;
  *eth = vlib_buffer_get_current (b);
  *type = clib_net_to_host_u16 ((*eth)->type);
  if (pppoe_client_discovery_enabled (vnet_buffer (b)->sw_if_index[VLIB_RX]))
    {
      if (!pppoe_client_parse_l2 (*eth, b->current_length, type, l2_len))
        return 0;
    }
  else if (*type == ETHERNET_TYPE_VLAN)
    {
      ethernet_vlan_header_t *vlan = (void *) (*eth + 1);
      *l2_len += sizeof (*vlan);
      if (b->current_length < *l2_len)
        return 0;
      *type = clib_net_to_host_u16 (vlan->type);
    }
  if (*type != ETHERNET_TYPE_PPPOE_SESSION &&
      *type != ETHERNET_TYPE_PPPOE_DISCOVERY)
    return 0;
  if (b->current_length < *l2_len + 6)
    return 0;
  *ph = (void *) ((u8 *) *eth + *l2_len);
  u16 payload = clib_net_to_host_u16 ((*ph)->length);
  *sid = clib_net_to_host_u16 ((*ph)->session_id);
  if ((*ph)->ver_type != PPPOE_VER_TYPE ||
      payload > vlib_buffer_length_in_chain (vm, b) - *l2_len - 6)
    return 0;
  if (*type == ETHERNET_TYPE_PPPOE_DISCOVERY)
    return 1;
  if ((*ph)->code || !*sid || *sid == 0xffff || payload < 2 ||
      b->current_length < *l2_len + sizeof (**ph))
    return 0;
  *proto = clib_net_to_host_u16 ((*ph)->ppp_proto);
  return 1;
}

/* PPPoE Length excludes Ethernet padding. Trim the entire chain before
 * advancing past the PPP header, including the cached chain length. */
static_always_inline void
pppoe_trim_packet (vlib_main_t *vm, vlib_buffer_t *first, u32 length)
{
  vlib_buffer_t *b = first;
  u32 remaining = length;
  if (PREDICT_TRUE (!(b->flags & VLIB_BUFFER_NEXT_PRESENT)))
    {
      b->current_length = length;
      return;
    }
  while (remaining > b->current_length)
    {
      remaining -= b->current_length;
      b = vlib_get_buffer (vm, b->next_buffer);
    }
  b->current_length = remaining;
  if (b->flags & VLIB_BUFFER_NEXT_PRESENT)
    {
      u32 tail = b->next_buffer;
      b->flags &= ~VLIB_BUFFER_NEXT_PRESENT;
      vlib_buffer_free (vm, &tail, 1);
    }
  first->total_length_not_including_first_buffer =
    length - first->current_length;
  first->flags |= VLIB_BUFFER_TOTAL_LENGTH_VALID;
}

VLIB_NODE_FN (pppoe_input_node) (vlib_main_t * vm,
             vlib_node_runtime_t * node,
             vlib_frame_t * from_frame)
{
  u32 n_left_from, next_index, * from, * to_next;
  pppoe_main_t * pem = &pppoe_main;
  vnet_main_t * vnm = pem->vnet_main;
  vnet_interface_main_t * im = &vnm->interface_main;
  u32 pkts_decapsulated = 0;
  clib_thread_index_t thread_index = vlib_get_thread_index ();
  u32 stats_sw_if_index, stats_n_packets, stats_n_bytes;
  pppoe_entry_key_t cached_key;
  pppoe_entry_result_t cached_result;

  from = vlib_frame_vector_args (from_frame);
  n_left_from = from_frame->n_vectors;

  /* Clear the one-entry cache in case session table was updated */
  cached_key.raw = ~0;
  cached_result.raw = ~0;	/* warning be gone */

  next_index = node->cached_next_index;
  stats_sw_if_index = node->runtime_data[0];
  stats_n_packets = stats_n_bytes = 0;

  while (n_left_from > 0)
    {
      u32 n_left_to_next;

      vlib_get_next_frame (vm, node, next_index,
			   to_next, n_left_to_next);
      while (n_left_from >= 4 && n_left_to_next >= 2)
	{
          u32 bi0, bi1;
	  vlib_buffer_t * b0, * b1;
	  u32 next0, next1;
	  ethernet_header_t *h0, *h1;
          pppoe_header_t * pppoe0, * pppoe1;
          u16 ppp_proto0 = 0, ppp_proto1 = 0;
          u16 sid0 = 0, sid1 = 0;
          u32 l2_len0, l2_len1;
          pppoe_session_t * t0, * t1;
          u32 error0 = 0, error1 = 0;
	  u32 sw_if_index0, sw_if_index1, len0, len1;
	  pppoe_entry_key_t key0, key1;
	  pppoe_entry_result_t result0, result1;
	  u32 bucket0, bucket1;
	  u16 type0, type1;

	  /* Prefetch next iteration. */
	  {
	    vlib_buffer_t * p2, * p3;

	    p2 = vlib_get_buffer (vm, from[2]);
	    p3 = vlib_get_buffer (vm, from[3]);

	    vlib_prefetch_buffer_header (p2, LOAD);
	    vlib_prefetch_buffer_header (p3, LOAD);

	    CLIB_PREFETCH (p2->data, 2*CLIB_CACHE_LINE_BYTES, LOAD);
	    CLIB_PREFETCH (p3->data, 2*CLIB_CACHE_LINE_BYTES, LOAD);
	  }

	  bi0 = from[0];
	  bi1 = from[1];
	  to_next[0] = bi0;
	  to_next[1] = bi1;
	  from += 2;
	  to_next += 2;
	  n_left_to_next -= 2;
	  n_left_from -= 2;

	  b0 = vlib_get_buffer (vm, bi0);
	  b1 = vlib_get_buffer (vm, bi1);
          error0 = 0;
          error1 = 0;

		  result0.raw = ~0;
          if (!pppoe_parse_input (vm, b0, &h0, &pppoe0, &type0,
                                  &sid0, &ppp_proto0, &l2_len0))
            {
              error0 = PPPOE_ERROR_BAD_VER_TYPE;
              next0 = PPPOE_INPUT_NEXT_DROP;
              goto trace0;
            }
          if (type0 == ETHERNET_TYPE_PPPOE_DISCOVERY ||
              (ppp_proto0 != PPP_PROTOCOL_ip4 &&
               ppp_proto0 != PPP_PROTOCOL_ip6))
            {
              vlib_buffer_advance (b0, l2_len0);
              error0 = PPPOE_ERROR_CONTROL_PLANE;
              next0 = PPPOE_INPUT_NEXT_CP_INPUT;
              goto trace0;
            }

          result0.fields.session_index = pppoe_client_session_lookup (
            vnet_buffer (b0)->sw_if_index[VLIB_RX], h0->src_address,
            pppoe0->session_id);
          if (result0.fields.session_index == ~0 &&
              !pppoe_client_discovery_enabled (
                vnet_buffer (b0)->sw_if_index[VLIB_RX]))
            pppoe_lookup_1 (&pem->session_table, &cached_key, &cached_result,
                            h0->src_address, pppoe0->session_id,
                            &key0, &bucket0, &result0);
          if (PREDICT_FALSE (result0.fields.session_index == ~0))
            {
              error0 = PPPOE_ERROR_NO_SUCH_SESSION;
              next0 = PPPOE_INPUT_NEXT_DROP;
              goto trace0;
            }
          t0 = pool_elt_at_index (pem->sessions,
                                    result0.fields.session_index);
          if (PREDICT_FALSE (t0->is_client &&
              (clib_memcmp (h0->dst_address, t0->local_mac, 6) ||
               (t0->is_managed &&
                (!vnet_sw_interface_is_admin_up (vnm, t0->sw_if_index) ||
                 !(t0->client_protocols &
                   (ppp_proto0 == PPP_PROTOCOL_ip4 ?
                      PPPOE_CLIENT_IP4 : PPPOE_CLIENT_IP6)) ||
                 clib_net_to_host_u16 (pppoe0->length) - 2 >
                   t0->client_mru)))))
            {
              error0 = PPPOE_ERROR_NO_SUCH_SESSION;
              next0 = PPPOE_INPUT_NEXT_DROP;
              goto trace0;
            }
          pppoe_trim_packet (vm, b0,
                             l2_len0 + 6 + clib_net_to_host_u16 (pppoe0->length));
          vlib_buffer_advance (b0, l2_len0 + sizeof (*pppoe0));

          next0 = (ppp_proto0==PPP_PROTOCOL_ip4)?
		  PPPOE_INPUT_NEXT_IP4_INPUT
		  : PPPOE_INPUT_NEXT_IP6_INPUT;

          sw_if_index0 = t0->sw_if_index;
          len0 = vlib_buffer_length_in_chain (vm, b0);
		  vnet_buffer(b0)->sw_if_index[VLIB_RX] = sw_if_index0;

          pkts_decapsulated ++;
          stats_n_packets += 1;
          stats_n_bytes += len0;

	  /* Batch stats increment on the same pppoe session so counter
	     is not incremented per packet */
	  if (PREDICT_FALSE (sw_if_index0 != stats_sw_if_index))
	    {
	      stats_n_packets -= 1;
	      stats_n_bytes -= len0;
	      if (stats_n_packets)
		vlib_increment_combined_counter
		  (im->combined_sw_if_counters + VNET_INTERFACE_COUNTER_RX,
		   thread_index, stats_sw_if_index,
		   stats_n_packets, stats_n_bytes);
	      stats_n_packets = 1;
	      stats_n_bytes = len0;
	      stats_sw_if_index = sw_if_index0;
	    }

        trace0:
          b0->error = error0 ? node->errors[error0] : 0;

          if (PREDICT_FALSE(b0->flags & VLIB_BUFFER_IS_TRACED))
            {
              pppoe_rx_trace_t *tr
                = vlib_add_trace (vm, node, b0, sizeof (*tr));
              tr->next_index = next0;
              tr->error = error0;
              tr->session_index = result0.fields.session_index;
              tr->session_id = sid0;
            }

          result1.raw = ~0;
          if (!pppoe_parse_input (vm, b1, &h1, &pppoe1, &type1,
                                  &sid1, &ppp_proto1, &l2_len1))
            {
              error1 = PPPOE_ERROR_BAD_VER_TYPE;
              next1 = PPPOE_INPUT_NEXT_DROP;
              goto trace1;
            }
          if (type1 == ETHERNET_TYPE_PPPOE_DISCOVERY ||
              (ppp_proto1 != PPP_PROTOCOL_ip4 &&
               ppp_proto1 != PPP_PROTOCOL_ip6))
            {
              vlib_buffer_advance (b1, l2_len1);
              error1 = PPPOE_ERROR_CONTROL_PLANE;
              next1 = PPPOE_INPUT_NEXT_CP_INPUT;
              goto trace1;
            }

          result1.fields.session_index = pppoe_client_session_lookup (
            vnet_buffer (b1)->sw_if_index[VLIB_RX], h1->src_address,
            pppoe1->session_id);
          if (result1.fields.session_index == ~0 &&
              !pppoe_client_discovery_enabled (
                vnet_buffer (b1)->sw_if_index[VLIB_RX]))
            pppoe_lookup_1 (&pem->session_table, &cached_key, &cached_result,
                            h1->src_address, pppoe1->session_id,
                            &key1, &bucket1, &result1);
          if (PREDICT_FALSE (result1.fields.session_index == ~0))
            {
              error1 = PPPOE_ERROR_NO_SUCH_SESSION;
              next1 = PPPOE_INPUT_NEXT_DROP;
              goto trace1;
            }
          t1 = pool_elt_at_index (pem->sessions,
                                    result1.fields.session_index);
          if (PREDICT_FALSE (t1->is_client &&
              (clib_memcmp (h1->dst_address, t1->local_mac, 6) ||
               (t1->is_managed &&
                (!vnet_sw_interface_is_admin_up (vnm, t1->sw_if_index) ||
                 !(t1->client_protocols &
                   (ppp_proto1 == PPP_PROTOCOL_ip4 ?
                      PPPOE_CLIENT_IP4 : PPPOE_CLIENT_IP6)) ||
                 clib_net_to_host_u16 (pppoe1->length) - 2 >
                   t1->client_mru)))))
            {
              error1 = PPPOE_ERROR_NO_SUCH_SESSION;
              next1 = PPPOE_INPUT_NEXT_DROP;
              goto trace1;
            }
          pppoe_trim_packet (vm, b1,
                             l2_len1 + 6 + clib_net_to_host_u16 (pppoe1->length));
          vlib_buffer_advance (b1, l2_len1 + sizeof (*pppoe1));

          next1 = (ppp_proto1==PPP_PROTOCOL_ip4)?
		  PPPOE_INPUT_NEXT_IP4_INPUT
		  : PPPOE_INPUT_NEXT_IP6_INPUT;

          sw_if_index1 = t1->sw_if_index;
          len1 = vlib_buffer_length_in_chain (vm, b1);
		  vnet_buffer(b1)->sw_if_index[VLIB_RX] = sw_if_index1;

          pkts_decapsulated ++;
          stats_n_packets += 1;
          stats_n_bytes += len1;

	  /* Batch stats increment on the same pppoe session so counter
	     is not incremented per packet */
	  if (PREDICT_FALSE (sw_if_index1 != stats_sw_if_index))
	    {
	      stats_n_packets -= 1;
	      stats_n_bytes -= len1;
	      if (stats_n_packets)
		vlib_increment_combined_counter
		  (im->combined_sw_if_counters + VNET_INTERFACE_COUNTER_RX,
		   thread_index, stats_sw_if_index,
		   stats_n_packets, stats_n_bytes);
	      stats_n_packets = 1;
	      stats_n_bytes = len1;
	      stats_sw_if_index = sw_if_index1;
	    }

        trace1:
          b1->error = error1 ? node->errors[error1] : 0;

          if (PREDICT_FALSE(b1->flags & VLIB_BUFFER_IS_TRACED))
            {
              pppoe_rx_trace_t *tr
                = vlib_add_trace (vm, node, b1, sizeof (*tr));
              tr->next_index = next1;
              tr->error = error1;
              tr->session_index = result1.fields.session_index;
              tr->session_id = sid1;
            }

	  vlib_validate_buffer_enqueue_x2 (vm, node, next_index,
					   to_next, n_left_to_next,
					   bi0, bi1, next0, next1);
	}

      while (n_left_from > 0 && n_left_to_next > 0)
	{
	  u32 bi0;
	  vlib_buffer_t * b0;
	  u32 next0;
	  ethernet_header_t *h0;
          pppoe_header_t * pppoe0;
          u16 ppp_proto0 = 0, sid0 = 0;
          u32 l2_len0;
          pppoe_session_t * t0;
          u32 error0;
	  u32 sw_if_index0, len0;
	  pppoe_entry_key_t key0;
	  pppoe_entry_result_t result0;
	  u32 bucket0;
	  u16 type0;

	  bi0 = from[0];
	  to_next[0] = bi0;
	  from += 1;
	  to_next += 1;
	  n_left_from -= 1;
	  n_left_to_next -= 1;

	  b0 = vlib_get_buffer (vm, bi0);
	  error0 = 0;

          result0.raw = ~0;
          if (!pppoe_parse_input (vm, b0, &h0, &pppoe0, &type0,
                                  &sid0, &ppp_proto0, &l2_len0))
            {
              error0 = PPPOE_ERROR_BAD_VER_TYPE;
              next0 = PPPOE_INPUT_NEXT_DROP;
              goto trace00;
            }
          if (type0 == ETHERNET_TYPE_PPPOE_DISCOVERY ||
              (ppp_proto0 != PPP_PROTOCOL_ip4 &&
               ppp_proto0 != PPP_PROTOCOL_ip6))
            {
              vlib_buffer_advance (b0, l2_len0);
              error0 = PPPOE_ERROR_CONTROL_PLANE;
              next0 = PPPOE_INPUT_NEXT_CP_INPUT;
              goto trace00;
            }

          result0.fields.session_index = pppoe_client_session_lookup (
            vnet_buffer (b0)->sw_if_index[VLIB_RX], h0->src_address,
            pppoe0->session_id);
          if (result0.fields.session_index == ~0 &&
              !pppoe_client_discovery_enabled (
                vnet_buffer (b0)->sw_if_index[VLIB_RX]))
            pppoe_lookup_1 (&pem->session_table, &cached_key, &cached_result,
                            h0->src_address, pppoe0->session_id,
                            &key0, &bucket0, &result0);
          if (PREDICT_FALSE (result0.fields.session_index == ~0))
            {
              error0 = PPPOE_ERROR_NO_SUCH_SESSION;
              next0 = PPPOE_INPUT_NEXT_DROP;
              goto trace00;
            }
          t0 = pool_elt_at_index (pem->sessions,
                                    result0.fields.session_index);
          if (PREDICT_FALSE (t0->is_client &&
              (clib_memcmp (h0->dst_address, t0->local_mac, 6) ||
               (t0->is_managed &&
                (!vnet_sw_interface_is_admin_up (vnm, t0->sw_if_index) ||
                 !(t0->client_protocols &
                   (ppp_proto0 == PPP_PROTOCOL_ip4 ?
                      PPPOE_CLIENT_IP4 : PPPOE_CLIENT_IP6)) ||
                 clib_net_to_host_u16 (pppoe0->length) - 2 >
                   t0->client_mru)))))
            {
              error0 = PPPOE_ERROR_NO_SUCH_SESSION;
              next0 = PPPOE_INPUT_NEXT_DROP;
              goto trace00;
            }
          pppoe_trim_packet (vm, b0,
                             l2_len0 + 6 + clib_net_to_host_u16 (pppoe0->length));
          vlib_buffer_advance (b0, l2_len0 + sizeof (*pppoe0));

          next0 = (ppp_proto0==PPP_PROTOCOL_ip4)?
		  PPPOE_INPUT_NEXT_IP4_INPUT
		  : PPPOE_INPUT_NEXT_IP6_INPUT;

	  sw_if_index0 = t0->sw_if_index;
	  len0 = vlib_buffer_length_in_chain (vm, b0);
	  vnet_buffer(b0)->sw_if_index[VLIB_RX] = sw_if_index0;

          pkts_decapsulated ++;
          stats_n_packets += 1;
          stats_n_bytes += len0;

	  /* Batch stats increment on the same pppoe session so counter
	     is not incremented per packet */
	  if (PREDICT_FALSE (sw_if_index0 != stats_sw_if_index))
	    {
	      stats_n_packets -= 1;
	      stats_n_bytes -= len0;
	      if (stats_n_packets)
		vlib_increment_combined_counter
		  (im->combined_sw_if_counters + VNET_INTERFACE_COUNTER_RX,
		   thread_index, stats_sw_if_index,
		   stats_n_packets, stats_n_bytes);
	      stats_n_packets = 1;
	      stats_n_bytes = len0;
	      stats_sw_if_index = sw_if_index0;
	    }

        trace00:
          b0->error = error0 ? node->errors[error0] : 0;

          if (PREDICT_FALSE(b0->flags & VLIB_BUFFER_IS_TRACED))
            {
              pppoe_rx_trace_t *tr
                = vlib_add_trace (vm, node, b0, sizeof (*tr));
              tr->next_index = next0;
              tr->error = error0;
              tr->session_index = result0.fields.session_index;
              tr->session_id = sid0;
            }
	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index,
					   to_next, n_left_to_next,
					   bi0, next0);
	}

      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }
  /* Do we still need this now that session tx stats is kept? */
  vlib_node_increment_counter (vm, pppoe_input_node.index,
                               PPPOE_ERROR_DECAPSULATED,
                               pkts_decapsulated);

  /* Increment any remaining batch stats */
  if (stats_n_packets)
    {
      vlib_increment_combined_counter
	(im->combined_sw_if_counters + VNET_INTERFACE_COUNTER_RX,
	 thread_index, stats_sw_if_index, stats_n_packets, stats_n_bytes);
      node->runtime_data[0] = stats_sw_if_index;
    }

  return from_frame->n_vectors;
}

#ifndef CLIB_MARCH_VARIANT
char * pppoe_error_strings[] = {
#define pppoe_error(n,s) s,
#include <pppoe/pppoe_error.def>
#undef pppoe_error
#undef _
};
#endif /* CLIB_MARCH_VARIANT */

VLIB_REGISTER_NODE (pppoe_input_node) = {
  .name = "pppoe-input",
  /* Takes a vector of packets. */
  .vector_size = sizeof (u32),

  .n_errors = PPPOE_N_ERROR,
  .error_strings = pppoe_error_strings,

  .n_next_nodes = PPPOE_INPUT_N_NEXT,
  .next_nodes = {
#define _(s,n) [PPPOE_INPUT_NEXT_##s] = n,
    foreach_pppoe_input_next
#undef _
  },

  .format_trace = format_pppoe_rx_trace,
};

VNET_FEATURE_INIT (pppoe_input_node, static) =
{
  .arc_name = "device-input",
  .node_name = "pppoe-input",
  .runs_before = VNET_FEATURES ("ethernet-input"),
};
