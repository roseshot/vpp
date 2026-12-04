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
untagged Ethernet access interface:

```
pppoe client discovery start interface <ethernet-if>
show pppoe client discovery
pppoe client discovery stop interface <ethernet-if>
```

Discovery is a bounded PADI/PADO probe. It records the first valid offer
and peer MAC, does not send PADR, and never starts PPP or installs routes.
The displayed offer is reusable for 15 seconds; after that it is marked
expired. Multiple-AC selection is not implemented yet.

```
pppoe client dial start interface <ethernet-if>
show pppoe client dial
pppoe client dial stop interface <ethernet-if>
```

Dial promotes a fresh probe offer on the same interface, or sends a fresh
PADI if none is available. It sends PADR, matches Host-Uniq, echoes
AC-Cookie and Relay-Session-ID, records a successful PADS, handles PADT,
and retries using a VLIB process. Probe and dial cannot concurrently own
the same interface; discovery stop cannot stop an active dial.

AC selection is optional:

```
pppoe client dial start interface <ethernet-if> ac-name <name>
pppoe client dial start interface <ethernet-if> ac-mac <mac>
pppoe client dial start interface <ethernet-if> ac-name <name> ac-mac <mac>
```

With no selector, the first valid PADO is selected automatically. AC-Name
is matched exactly (case-sensitive) and AC-MAC is matched against the
Ethernet source. If both are supplied, both must match. A cached probe
offer is reused only when it satisfies the requested selectors. Otherwise
a new PADI is sent. Selectors persist across automatic redial; there is
no fallback to a different AC. Show output includes the offered AC name,
peer MAC and dial selection mode.
Discovery input is handed to the main thread with a bounded pending-buffer
count. PADS starts the native LCP negotiation subset (RFC 1661). LCP requires
an exact Configure-Ack of our request and acknowledgement of the peer's
request; it supports MRU, peer Magic-Number, Nak/Reject, bounded retries,
Terminate-Request and Echo-Request/Reply with configurable failure detection. PAP and CHAP-MD5 can be negotiated when credentials are configured. Neither PADS nor LCP Opened authorizes IP
forwarding. IPCP and IPv6CP negotiate independently after authentication,
and publish the negotiated network-layer configuration on a managed PPPoE
interface when each NCP opens. Do not combine probe or dial with a
manually provisioned session on the same access interface.

Next increments: complete LCP/auth/NCP event coverage, lifecycle failure
testing, API and integration tests. New protocol
code should be written from RFCs using VPP pools, vectors and timers, without
vendoring pppd or adding a new OpenSSL dependency.

Session publication/removal uses a worker barrier. Discovery handoff carries
an interface generation so queued events cannot target a replacement client.
The receive parser validates contiguous headers and advertised payload lengths.
Chained-buffer padding handling and performance still require testing.

For lab authentication only:

```
pppoe client dial start interface <ethernet-if> username <user> password <secret>
```

The username/password are not included in show output. CLI input may be
recorded by the CLI transport/history or trace; PAP also sends a cleartext
password on the PPP link. Do not use production credentials through this
experimental CLI; a secure configuration interface is required.
CHAP-MD5 uses VNET's existing raw hash API and fails closed if no MD5 engine
is registered. The plugin adds no OpenSSL link dependency. Authentication completion alone still does not install addresses, routes
or IP forwarding.

IPCP requests an IPv4 address and accepts a nonzero unicast address from
Configure-Nak; IPv6CP negotiates a local/peer 64-bit IID. The state and
negotiated values are visible in show output. IPv6CP is not DHCPv6-PD and
no global IPv6 prefix is assigned. Compression and DNS options are not yet
negotiated. IPCP Opened installs a local /32 and a peer host route when the peer address
is known. IPv6CP Opened enables the negotiated IPv6 link-local address.

Managed interfaces use the existing PPPoE encapsulation/decapsulation and
are named pppoe_client<N>. The MTU is the smaller of the negotiated MRUs.
IPv4 and IPv6 ingress are enabled independently. Optional `default-route`
installs a low-priority interface route for each opened family. Stop,
PADT, access-link loss, LCP/auth failure or loss of an already opened NCP
removes the owned routes and addresses and deletes the managed interface.
NCP loss currently restarts the entire link. Do not change a managed
interface's VRF or manually provision its negotiated addresses. Global IPv6
address/prefix provisioning is outside IPv6CP. No default route is added
unless explicitly requested.

LCP keepalive defaults to a 10-second Echo-Request interval and three missed
replies. Configure `echo-interval <seconds>` and `echo-failures <count>`
on start; interval 0 disables active probing. Only matching Echo-Replies
with the negotiated peer Magic-Number clear the failure count. A rejected
IPCP or IPv6CP protocol is marked failed independently. An opened link
restarts on keepalive failure.
