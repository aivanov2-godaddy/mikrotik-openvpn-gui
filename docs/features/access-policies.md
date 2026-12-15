# Reusable access policies

The owner **Policies** menu creates named upload/download and maximum-session
limits. Guest, Standard and Unlimited are editable form templates; opening the
menu or choosing a template never writes to the router. No policies are installed
automatically during an upgrade.

1. Choose a template or enter a name and limits.
2. Explicitly select an existing working PPP profile as the network base.
3. Review and save the policy.
4. In **VPN users → Edit**, select its displayed `vp-policy-…` router profile.
   Bulk profile assignment can use the same profile name.

Upload/download limits are positive whole Mbps values (decimal megabits per
second), up to 100,000 Mbps. Empty means no additional speed limit. Maximum
session duration is a positive whole number of minutes, up to 10,080; empty means
no additional duration limit. Router capacity, network conditions and other
network rules can still constrain actual throughput. Existing connected sessions
are not disconnected automatically; assigned limits apply to their next connection.

## Base settings and ownership

The portal creates a separate PPP profile, with a UUID ownership marker and a
remembered RouterOS object ID. Existing operator profiles are never overwritten.
It copies supported network/PPP settings from the selected base: local/remote
addresses, DNS, IPv6 pools/prefixes, encryption/compression/MSS settings,
single-session behavior, bridge settings, filters, address/interface lists, queue
settings, idle timeout and DHCPv6 pool/radius selection. It then sets the requested
speed and session limits. Scripts are deliberately not copied; a base containing
`on-up` or `on-down` scripts is rejected. Other advanced profile properties are
not cloned. Use a simple, working base profile and review specialized deployments.

RouterOS measures PPP `rate-limit` from the router's perspective: its receive rate
is client upload and its transmit rate is client download. The portal uses that
ordering. See [MikroTik PPP AAA documentation](https://help.mikrotik.com/docs/spaces/ROS/pages/132350049/PPP%2BAAA).

Saved limits are shared: changing a policy affects all users assigned to that
profile on subsequent connections. Base idle-timeout and single-session settings
are retained and may impose additional constraints.

## Failure handling

The database records a pending operation before a router write. Success requires
readback of ownership, copied network settings and normalized rate/session limits.
An ambiguous write is reconciled by reading; it is not blindly repeated. Pending
policies remain visible and can be retried using Edit. Drifted/absent profiles are
identified when the list refreshes. An unavailable router makes the UI read-only.

Deleting checks profile use by PPP secrets and all supported PPP server defaults.
If references cannot be verified, deletion fails closed. A mismatched object ID,
name or ownership marker blocks both editing and deletion. Deletion never removes
a base profile. Router changes performed outside the portal can race with reads;
avoid concurrently editing these owned profiles directly on RouterOS.

Reading policies is available to the owner, Operator and Viewer. Creating,
updating or deleting a policy requires the owner; mutations also require CSRF and
use the account lifecycle lock. History records policy IDs and outcomes, not passwords or
base configuration values. RouterOS configuration readback verifies the requested
settings, not physical throughput; real traffic enforcement still depends on the
operator's RouterOS networking/queue configuration.
