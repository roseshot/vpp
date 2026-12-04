# Native PPPoE client development

This first increment adds a manually provisioned **established** client session
to the existing PPPoE plugin. It is not a PPPoE dialer.

```
create pppoe client session interface <ethernet-if> peer-mac <ac-mac> session-id <id>
show pppoe session
create pppoe client session interface <ethernet-if> peer-mac <ac-mac> session-id <id> del
```

Configure the returned PPPoE interface with the negotiated local addresses,
IP MTU (normally 1492), and desired routes using the standard VPP interface and
FIB commands. Remove addresses and routes before deleting the session. Do not
use this CLI until an external controller has completed discovery and PPP
negotiation. No default route or BNG reverse host route is installed by this CLI.

This increment supports untagged Ethernet only. The existing shared MAC/session
ID lookup prohibits duplicates even on different access interfaces. Client
ingress verifies the access interface and destination MAC. Legacy server
session dumps deliberately exclude client sessions; use the CLI for now.
Existing BNG control-plane dispatch remains unchanged.

Next increments: interface-scoped lookup and native discovery with main-thread
ownership; PPP FSM/LCP and PAP/CHAP; IPCP/IPv6CP, address/route lifecycle and
negotiated MRU; reconnect, keepalive, API and integration tests. New protocol
code should be written from RFCs using VPP pools, vectors and timers, without
vendoring pppd or adding a new OpenSSL dependency.
