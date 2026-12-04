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

This increment supports untagged Ethernet only. Client lookup is keyed by access interface, peer MAC and session ID;
legacy BNG lookup is unchanged. Client
ingress verifies the access interface and destination MAC. Legacy server
session dumps deliberately exclude client sessions; use the CLI for now.
Existing BNG control-plane dispatch remains unchanged.

Native discovery and dialing have distinct control entry points on a dedicated
Ethernet access interface (physical or exact VLAN subinterface):

```
pppoe client discover interface <ethernet-if>
show pppoe client discovery [interface <ethernet-if>]
pppoe client discover interface <ethernet-if> stop
```

Discovery is a bounded PADI/PADO probe. It records distinct valid offers and peer MACs, does not send PADR, and never starts PPP or installs routes.
The displayed offer is reusable for 15 seconds; after that it is marked
expired. Up to 32 distinct AC MAC/name pairs are retained for the offer window.

```
set pppoe client interface <ethernet-if> [username <user> password <secret>]
pppoe client dial interface <ethernet-if>
show pppoe client [interface <ethernet-if>] [verbose]
pppoe client disconnect interface <ethernet-if>
set pppoe client interface <ethernet-if> del
```

Dial promotes a fresh probe offer on the same interface, or sends a fresh
PADI if none is available. It sends PADR, matches Host-Uniq, echoes
AC-Cookie and Relay-Session-ID, records a successful PADS, handles PADT,
and retries using a VLIB process. Probe and dial cannot concurrently own
the same interface; discovery stop cannot stop an active dial.

AC selection is optional:

```
pppoe client dial interface <ethernet-if> ac-name <name>
pppoe client dial interface <ethernet-if> ac-mac <mac>
pppoe client dial interface <ethernet-if> ac-name <name> ac-mac <mac>
```

With no selector, the first valid PADO is selected automatically. AC-Name
is matched exactly (case-sensitive) and AC-MAC is matched against the
Ethernet source. If both are supplied, both must match. A cached probe
offer is reused only when it satisfies the requested selectors. Otherwise
a new PADI is sent. Selectors persist across automatic redial; there is
no fallback to a different AC. Show output includes the offered AC name,
peer MAC and dial selection mode.

Configure `service-name <name>` for exact byte matching; the default is an
empty Service-Name. PADO must include the requested service and PADS must
contain exactly one matching service. A correlated zero-session PADS error
is counted and retried; `show pppoe client statistics` shows its last tag.
PADI is bounded to 1484 bytes including the PPPoE header (RFC 2516).

Configure `max-payload 1500` to opt into RFC 4638 discovery. The access
hardware and software MTU must accommodate 1508 bytes (plus VLAN overhead
in the hardware budget). The tag must be echoed in both PADO and PADS;
otherwise LCP stays at 1492. LCP MRU negotiation is bounded by that result.
No access MTU is changed automatically. If access capacity falls during an
extended session, the link closes and redials. Full-size echo path testing
and real AC interoperability remain pending. Both options are available in CLI and the existing binary config message.
Discovery input is handed to the main thread with a bounded pending-buffer
count. PADS starts the native LCP negotiation subset (RFC 1661). LCP requires
an exact Configure-Ack of our request and acknowledgement of the peer's
request; it supports MRU, bidirectional Magic-Number, Nak/Reject, bounded retries,
Terminate-Request and Echo-Request/Reply with configurable failure detection. PAP and CHAP-MD5 can be negotiated when credentials are configured. Neither PADS nor LCP Opened authorizes IP
forwarding. IPCP and IPv6CP negotiate independently after authentication,
and publish the negotiated network-layer configuration on a managed PPPoE
interface when each NCP opens. Do not combine probe or dial with a
manually provisioned session on the same access interface.

LCP, IPCP and IPv6CP share the active negotiation state transitions in
`pppoe_client_fsm.h` (RFC 1661 section 4.1). The state, not separate local
and peer Ack flags, determines the negotiation progress. Configure restart
timing and retry limits are shared. Unknown codes are rejected by the
corresponding control protocol while negotiation is active, with the
rejected packet bounded by the negotiated peer MRU and a separate
Code-Reject identifier. Initial authentication and an in-service CHAP
rechallenge are distinct: a pending rechallenge does not withdraw NCP
state or forwarding; a failed or timed-out rechallenge tears down the link.

LCP requests a nonzero Magic-Number (RFC 2516 section 7 and RFC 1661
section 6.4), using VPP's random helper with a per-client seed mixed from
CPU time, process identity and client identity. It Naks zero or colliding
peer Magic-Numbers and uses the negotiated values in Echo packets.
Configure-Nak and Configure-Reject are validated before applying changes;
rejects must match the ordered subset of the last request. Rejecting MRU
or Magic-Number disables that option, retaining the discovery MRU cap and
zero local magic when not negotiated. Unsupported peer authentication
protocols receive a CHAP-MD5 suggestion when credentials are configured.
After five consecutive Configure-Naks, unacceptable peer options are
rejected; persistent Magic-Number collisions fail the link rather than
rejecting an option we also request. Max-Failure currently uses the RFC
default, configurable with the other negotiation limits.

LCP termination uses Closing/Stopping and Closed/Stopped transitions.
The client withdraws network forwarding before local Terminate-Request,
waits for the matching Terminate-Ack, and falls back after two requests
at three-second intervals. Peer Terminate-Request is acknowledged; an
opened session waits one Restart interval before completing termination.
PADT ends the session immediately, without sending further PPP packets.
Operator disconnect disables redial; failure or peer termination redials.

Remaining work: complete RFC 1661 administrative/lower-layer event
coverage,
remaining NCP option coverage, lifecycle failure testing and interoperability
tests. The shared FSM covers active negotiation and LCP termination;
final session teardown remains owned by the discovery process. New protocol
code should be written from RFCs using VPP pools, vectors and timers, without
vendoring pppd or adding a new OpenSSL dependency.

Session publication/removal uses a worker barrier. Discovery handoff carries
an interface generation so queued events cannot target a replacement client.
The receive parser validates contiguous headers and advertised payload lengths.
Chained-buffer padding handling and performance still require testing.

For lab authentication only:

```
set pppoe client interface <ethernet-if> username <user> password <secret>
pppoe client dial interface <ethernet-if>
```

The username/password are not included in show output. CLI input may be
recorded by the CLI transport/history or trace; PAP also sends a cleartext
password on the PPP link. Do not use production credentials through this
experimental CLI; a secure configuration interface is required.
CHAP-MD5 uses VNET's existing raw hash API and fails closed if no MD5 engine
is registered. The plugin adds no OpenSSL link dependency. Initial CHAP and network-phase rechallenge each have a bounded response
window; repeated challenges cannot indefinitely extend it. Authentication
completion alone still does not install addresses, routes
or IP forwarding.

IPCP requests an IPv4 address and accepts a nonzero unicast address from
Configure-Nak; IPv6CP negotiates a local/peer 64-bit IID. The state and
negotiated values are visible in show output. IPv6CP is not DHCPv6-PD and
no global IPv6 prefix is assigned. IPCP requests primary and secondary DNS
(RFC 1877); either can be rejected independently. Negotiated DNS addresses
are reported in CLI output; no global resolver settings are modified.
Compression is not negotiated. A family leaving Opened withdraws its own addresses, routes and forwarding
under the worker barrier, retaining the managed interface and the other
family. Automatic LCP/session teardown retains the interface. IPCP Opened
installs a local /32 and a peer host route when the peer address
is known. IPv6CP Opened enables the negotiated IPv6 link-local address.

Managed interfaces use the existing PPPoE encapsulation/decapsulation and
are named pppoe_client<N>. The MTU is the smaller of the negotiated MRUs.
IPv4 and IPv6 ingress are enabled independently. Optional `default-route`
installs a low-priority interface route for each opened family. PADT,
access-link loss or LCP/auth failure withdraws managed L3 state, unpublishes
the old session key and sets link-down, but retains the interface and its
sw_if_index for the duration of the dial. A replacement session updates
the receive key, MRU, MTU and existing unicast/multicast adjacency rewrites
before forwarding resumes. Admin-down on the managed interface pauses
automatic discovery; admin-up permits redial. Explicit disconnect or
access-interface deletion destroys the managed interface. A single NCP
loss withdraws only that family. Peer NCP termination enters Stopping,
acknowledges repeated Terminate-Requests, then enters Stopped after the
Restart interval. A fresh peer Configure-Request may reopen that family
without changing the PPPoE session or interrupting the other family.
A fatally rejected NCP remains failed until link renegotiation.

Set VRF bindings while the retained interface is detached; live VRF changes
during negotiated forwarding and manual changes to negotiated addresses
are unsupported. Interface-scoped user features are not deliberately
removed during redial; NAT/ACL behavior and dynamic address changes need
integration testing. Global IPv6
address/prefix provisioning is outside IPv6CP. No default route is added
unless explicitly requested.

LCP keepalive defaults to a 10-second Echo-Request interval and three missed
replies. Configure `echo-interval <seconds>` and `echo-failures <count>`
in client configuration; interval 0 disables active probing. Only matching Echo-Replies
with the negotiated peer Magic-Number clear the failure count. A rejected
IPCP or IPv6CP protocol is marked failed independently. An opened link
restarts on keepalive failure.

Configuration is independent of the runtime PPP session. `set pppoe client`
replaces the complete configuration for that access interface; omitted
options return to defaults. It does not transmit packets. Disconnect stops
redial and immediately withdraws forwarding, while retaining configuration.
The retained interface is destroyed on completion of explicit disconnect.
An established session closes asynchronously (normally on Terminate-Ack,
otherwise after the bounded retry interval). Poll the client dump until
runtime is false, or CLI shows Configured, before deleting configuration
with `set pppoe client interface <if> del` or dialing again.
An unconfigured dial uses defaults (no credentials). AC selectors on
`dial` replace the configured selector for that runtime only and persist
across automatic redial. `show pppoe client statistics` reports accepted
discovery packets and submitted control packets for the current runtime,
including automatic retries; disconnect releases these counters. Use
standard VPP interface counters for data traffic. CLI uses declarative
argument types and calls the main-thread control interface declared in
pppoe_client_control.h.

## Binary API

The existing server messages are unchanged. The client uses separate
`pppoe_client_config`, `pppoe_client_discover`, `pppoe_client_dial`,
`pppoe_client_disconnect` and `pppoe_client_dump` messages. Mutation
replies indicate whether the operation was accepted, not that asynchronous
negotiation succeeded. Poll the dump for session and per-family forwarding
state. The dump filter is the access interface, or all-ones for all
interfaces. The dump includes runtime/configured AC selection, current
session ID, MRUs, negotiated network addresses and control counters.
The existing client config message accepts service_name, max_payload,
restart_time (1..60 seconds), max_configure, max_terminate and max_failure
(1..255). Zero negotiation limits in the API select RFC defaults 3/10/2/5.
CLI accepts restart-time, max-configure, max-terminate and max-failure.
The shared LCP/NCP restart and configure limits persist across resets;
Max-Terminate applies to LCP and Max-Failure to LCP Naks and IPv6CP IID
negotiation. Discovery and authentication retain their own retry policy.
The client details message also reports the requested service, payload
limits, local/peer Magic-Numbers, negotiated DNS, last discovery error,
closing flag and last observed retry/termination cause. MRUs and magic
numbers are zero in dump output while no PPP session exists. DNS addresses are
zero unless IPCP forwarding is enabled.

Subscribe using want_pppoe_client_events with the access interface or ~0.
pppoe_client_event reports changes in runtime state, session identity,
closing/authentication/forwarding and negotiated IP addresses; removal
produces a final runtime=false snapshot. A subscription is scoped to an
API connection and cleaned up when it disconnects. The main-thread
process coalesces changes within an iteration and never blocks on a full
API queue. Events are best effort, not a reliable transition log; take a
dump after subscribing and resynchronize as necessary. The sequence is
global, so gaps may also be due to interface filtering. No credentials
are returned in any event or dump. Client API CRCs may change while this
implementation is under development; no parallel v2 messages are used.

No username or password is included in details. Config requests use
length-delimited credential bytes and have API trace/replay disabled;
this does not protect client-side logging, external transport, CLI
history or PAP on the link. Use trusted local management transports.
Configuration remains in-process and is not durable across VPP restarts.

## Tagged access and multiple offers

Managed clients may use an existing exact-match dot1q or dot1ad
subinterface with one or two VLAN tags. VPP performs RX classification
and provides the TX Ethernet rewrite; the plugin changes the inner
EtherType and appends PPPoE. Wildcard/default subinterfaces are not
supported because a deterministic outgoing tag stack is required.
The parent and subinterface must be administratively up. Existing
server and manually provisioned client behavior is unchanged.

Discover retains up to 32 distinct AC MAC/name pairs in arrival order
until the 15-second offer window expires. Duplicate offers do not extend
the window. The CLI lists all offers; dial reuses the first matching
cached offer, or starts a new PADI when none match. Automatic selection
uses the first valid offer. The existing client dump continues to show
the first probe offer. Use `pppoe_client_offer_dump` for all cached offers,
including their expiry status, filtered by access interface. Idle clients do not wake the process
when no runtime exists; active runtimes still poll link state.
