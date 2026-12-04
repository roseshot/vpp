/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2017 Intel and/or its affiliates.
 */

#ifndef _PPPOE_H
#define _PPPOE_H

#include <vnet/plugin/plugin.h>
#include <vppinfra/lock.h>
#include <vppinfra/error.h>
#include <vppinfra/hash.h>
#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/ip6_packet.h>
#include <vnet/dpo/dpo.h>
#include <vnet/adj/adj_types.h>
#include <vnet/fib/fib_table.h>
#include <vlib/vlib.h>
#include <vppinfra/bihash_8_8.h>


typedef struct
{
  u8 ver_type;
  u8 code;
  u16 session_id;
  u16 length;
  u16 ppp_proto;
} pppoe_header_t;

#define PPPOE_VER_TYPE 0x11
#define PPPOE_PADS 0x65
#define PPPOE_CLIENT_IP4 1
#define PPPOE_CLIENT_IP6 2

/* Use VNET's existing exact Ethernet subinterface classification. A
 * wildcard/default subinterface cannot supply an unambiguous TX rewrite.
 */
static_always_inline u8
pppoe_client_access_supported (const vnet_sw_interface_t *si)
{
  if (si->type == VNET_SW_INTERFACE_TYPE_HARDWARE)
    return 1;
  return si->type == VNET_SW_INTERFACE_TYPE_SUB &&
         si->sub.eth.flags.exact_match &&
         !si->sub.eth.flags.default_sub &&
         !si->sub.eth.flags.outer_vlan_id_any &&
         !si->sub.eth.flags.inner_vlan_id_any &&
         (si->sub.eth.flags.one_tag || si->sub.eth.flags.two_tags);
}

static_always_inline u32
pppoe_client_l2_len (const vnet_sw_interface_t *si)
{
  u32 len = sizeof (ethernet_header_t);
  if (si->type == VNET_SW_INTERFACE_TYPE_SUB)
    len += sizeof (ethernet_vlan_header_t) *
           (si->sub.eth.flags.two_tags ? 2 : 1);
  return len;
}

/* ethernet_build_rewrite supplies MAC addresses and native VLAN headers.
 * Replace only the innermost EtherType with the PPPoE protocol type.
 */
static_always_inline u8 *
pppoe_client_eth_rewrite (vnet_main_t *vnm, u32 sw_if_index,
                          const u8 *peer, u16 type)
{
  u8 *rw = ethernet_build_rewrite (vnm, sw_if_index, VNET_LINK_IP4, peer);
  if (rw)
    {
      u16 et = clib_host_to_net_u16 (type);
      clib_memcpy_fast (rw + vec_len (rw) - sizeof (et), &et, sizeof (et));
    }
  return rw;
}

/* At most two tags, after Ethernet input selected the RX subinterface. */
static_always_inline int
pppoe_client_parse_l2 (const ethernet_header_t *eth, u32 length,
                       u16 *type, u32 *l2_len)
{
  *l2_len = sizeof (*eth);
  if (length < *l2_len)
    return 0;
  *type = clib_net_to_host_u16 (eth->type);
  for (u32 i = 0; i < 2 &&
       (*type == ETHERNET_TYPE_VLAN || *type == ETHERNET_TYPE_DOT1AD); i++)
    {
      const ethernet_vlan_header_t *vlan =
        (const void *) ((const u8 *) eth + *l2_len);
      *l2_len += sizeof (*vlan);
      if (length < *l2_len)
        return 0;
      *type = clib_net_to_host_u16 (vlan->type);
    }
  return *type == ETHERNET_TYPE_PPPOE_DISCOVERY ||
         *type == ETHERNET_TYPE_PPPOE_SESSION;
}

typedef struct
{
  /* Required for pool_get_aligned  */
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);

  /* pppoe session_id in HOST byte order */
  u16 session_id;
  /* Client sessions use an explicitly configured peer and access interface. */
  u8 is_client;
  u8 is_managed;
  u8 client_protocols;
  u16 client_mru;

  /* session client addresses */
  ip46_address_t client_ip;

  /* the index of tx interface for pppoe encaped packet */
  u32 encap_if_index;

  /** FIB indices - inner IP packet lookup here */
  u32 decap_fib_index;

  u8 local_mac[6];
  u8 client_mac[6];

  /* vnet intfc index */
  u32 sw_if_index;
  u32 hw_if_index;

} pppoe_session_t;

#define foreach_pppoe_input_next        \
_(DROP, "error-drop")                  \
_(IP4_INPUT, "ip4-input")              \
_(IP6_INPUT, "ip6-input" )             \
_(CP_INPUT, "pppoe-cp-dispatch" )      \

typedef enum
{
#define _(s,n) PPPOE_INPUT_NEXT_##s,
  foreach_pppoe_input_next
#undef _
    PPPOE_INPUT_N_NEXT,
} pppoe_input_next_t;

typedef enum
{
#define pppoe_error(n,s) PPPOE_ERROR_##n,
#include <pppoe/pppoe_error.def>
#undef pppoe_error
  PPPOE_N_ERROR,
} pppoe_input_error_t;

extern char *pppoe_error_strings[];

#define MTU 1500
#define MTU_BUFFERS ((MTU + vlib_buffer_get_default_data_size(vm) - 1) / vlib_buffer_get_default_data_size(vm))
#define NUM_BUFFERS_TO_ALLOC 32

/*
 * The size of pppoe session table
 */
#define PPPOE_NUM_BUCKETS (64 * 1024)
#define PPPOE_MEMORY_SIZE (8<<20)

/*
 * The PPPoE key is the mac address and session ID
 */
typedef struct
{
  union
  {
    struct
    {
      u16 session_id;
      u8 mac[6];
    } fields;
    struct
    {
      u32 w0;
      u32 w1;
    } words;
    u64 raw;
  };
} pppoe_entry_key_t;

/*
 * The PPPoE entry results
 */
typedef struct
{
  union
  {
    struct
    {
      u32 sw_if_index;

      u32 session_index;

    } fields;
    u64 raw;
  };
}  pppoe_entry_result_t;

typedef struct
{
  /* Vector of encap session instances, */
  pppoe_session_t *sessions;

  /* For CP:  vector of CP path */
    BVT (clib_bihash) link_table;

  /* For DP:  vector of DP path */
    BVT (clib_bihash) session_table;

  /* Client keys include the access interface. Writers hold worker barrier. */
  uword *client_session_by_key;

  /* Free vlib hw_if_indices */
  u32 *free_pppoe_session_hw_if_indices;

  /* Mapping from sw_if_index to session index */
  u32 *session_index_by_sw_if_index;

  /* used for pppoe cp path */
  u32 cp_if_index;

  /* Native discovery: worker-visible access-interface ownership map. */
  u32 *discovery_by_sw_if_index;
  u32 *discovery_generation_by_sw_if_index;

  /* API message ID base */
  u16 msg_id_base;

  /* convenience */
  vlib_main_t *vlib_main;
  vnet_main_t *vnet_main;

} pppoe_main_t;

extern pppoe_main_t pppoe_main;

static_always_inline int
pppoe_client_discovery_enabled (u32 sw_if_index)
{
  u32 *map = pppoe_main.discovery_by_sw_if_index;
  return sw_if_index < vec_len (map) && map[sw_if_index] != ~0;
}

extern vlib_node_registration_t pppoe_input_node;
extern vlib_node_registration_t pppoe_cp_dispatch_node;

typedef struct
{
  u8 is_add;
  u8 is_ip6;
  u8 is_client;
  u8 is_managed;
  u16 client_mru;
  u16 session_id;
  ip46_address_t client_ip;
  u32 encap_if_index;
  u32 decap_fib_index;
  u8 local_mac[6];
  u8 client_mac[6];
} vnet_pppoe_add_del_session_args_t;

int vnet_pppoe_add_del_session
  (vnet_pppoe_add_del_session_args_t * a, u32 * sw_if_indexp);

/* Managed session configuration is owned by the discovery process. */
typedef struct
{
  u32 sw_if_index;
  u8 protocols;
  u8 default_route;
  ip4_address_t local4;
  ip4_address_t peer4;
  ip6_address_t local6;
  u32 fib4;
  u32 fib6;
  adj_index_t mcast4;
  adj_index_t mcast6;
} pppoe_client_network_t;

void pppoe_client_network_down (pppoe_client_network_t *net);
void pppoe_client_network_destroy (pppoe_client_network_t *net);
int pppoe_client_network_up (pppoe_client_network_t *net,
                             vnet_pppoe_add_del_session_args_t *a,
                             u8 protocols, const ip4_address_t *local4,
                             const ip4_address_t *peer4,
                             const ip6_address_t *local6, u16 mtu);

typedef struct
{
  u8 is_add;
  u32 client_if_index;
  u32 cp_if_index;
} vnet_pppoe_add_del_tap_args_t;

int pppoe_add_del_cp (u32 cp_if_index, u8 is_add);

always_inline u64
pppoe_make_key (u8 * mac_address, u16 session_id)
{
  pppoe_entry_key_t key;

  key.fields.session_id = session_id;
  clib_memcpy_fast (key.fields.mac, mac_address, sizeof (key.fields.mac));
  return key.raw;
}

typedef struct
{
  u64 peer_session;
  u32 sw_if_index;
  u32 pad;
} pppoe_client_key_t;

static_always_inline pppoe_client_key_t
pppoe_client_key (u32 sw_if_index, u8 *peer, u16 sid)
{
  return (pppoe_client_key_t) {
    .peer_session = pppoe_make_key (peer, sid),
    .sw_if_index = sw_if_index,
  };
}

static_always_inline u32
pppoe_client_session_lookup (u32 sw_if_index, u8 *peer, u16 sid)
{
  pppoe_client_key_t key = pppoe_client_key (sw_if_index, peer, sid);
  uword *p = hash_get_mem (pppoe_main.client_session_by_key, &key);
  return p ? p[0] : ~0;
}

/**
 * Perform learning on one packet based on the mac table lookup result.
 * */
static_always_inline void
pppoe_learn_process (BVT (clib_bihash) * table,
		     u32 sw_if_index0,
		     pppoe_entry_key_t * key0,
		     pppoe_entry_key_t * cached_key,
		     u32 * bucket0, pppoe_entry_result_t * result0)
{
  /* Check mac table lookup result */
  if (PREDICT_TRUE (result0->fields.sw_if_index == sw_if_index0))
    {
      /*
       * The entry was in the table, and the sw_if_index matched, the normal case
       */
      return;
    }
  else if (result0->fields.sw_if_index == ~0)
    {
      /* The entry was not in table, so add it  */
      result0->fields.sw_if_index = sw_if_index0;
      result0->fields.session_index = ~0;
      cached_key->raw = ~0;	/* invalidate the cache */
    }
  else
    {
      /* The entry was in the table, but with the wrong sw_if_index mapping (mac move) */
      result0->fields.sw_if_index = sw_if_index0;
    }

  /* Update the entry */
  BVT (clib_bihash_kv) kv;
  kv.key = key0->raw;
  kv.value = result0->raw;
  BV (clib_bihash_add_del) (table, &kv, 1 /* is_add */ );
}

static_always_inline void
pppoe_lookup_1 (BVT (clib_bihash) * table,
		pppoe_entry_key_t * cached_key,
		pppoe_entry_result_t * cached_result,
		u8 * mac0,
		u16 session_id0,
		pppoe_entry_key_t * key0,
		u32 * bucket0, pppoe_entry_result_t * result0)
{
  /* set up key */
  key0->raw = pppoe_make_key (mac0, session_id0);
  *bucket0 = ~0;

  if (key0->raw == cached_key->raw)
    {
      /* Hit in the one-entry cache */
      result0->raw = cached_result->raw;
    }
  else
    {
      /* Do a regular session table lookup */
      BVT (clib_bihash_kv) kv;

      kv.key = key0->raw;
      kv.value = ~0ULL;
      BV (clib_bihash_search_inline) (table, &kv);
      result0->raw = kv.value;

      /* Update one-entry cache */
      cached_key->raw = key0->raw;
      cached_result->raw = result0->raw;
    }
}

static_always_inline void
pppoe_update_1 (BVT (clib_bihash) * table,
		u8 * mac0,
		u16 session_id0,
		pppoe_entry_key_t * key0,
		u32 * bucket0, pppoe_entry_result_t * result0)
{
  /* set up key */
  key0->raw = pppoe_make_key (mac0, session_id0);
  *bucket0 = ~0;

  /* Update the entry */
  BVT (clib_bihash_kv) kv;
  kv.key = key0->raw;
  kv.value = result0->raw;
  BV (clib_bihash_add_del) (table, &kv, 1 /* is_add */ );

}
#endif /* _PPPOE_H */
