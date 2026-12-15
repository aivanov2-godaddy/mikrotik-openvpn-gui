# Connection history

Open **Connections** in the administrator portal to inspect observed VPN sessions.
Owners, Operators and Viewers may read this page; VPN client accounts cannot.
Filter by portal username, observation state and the last 1, 7, 30, 90 or 180 days.
Each page contains up to 50 records; a browser shows at most 500 before requiring
narrower filters. The API accepts a maximum page size of 100.

The collector reuses the existing 30-second usage snapshot. It adds no RouterOS
requests and makes no router configuration changes. Only accounts whose current
RouterOS secret ID, username, OpenVPN service and portal ownership marker match
are included. Disabled or reconciling accounts can still have an existing VPN
tunnel, so their verified session observations remain visible.

Each observation records first/last seen, the reported source IP when valid,
assigned IP, router-reported uptime, an estimated start, and conservative measured
upload/download. Router counters are reversed into the client's direction:
router RX is client upload, router TX is client download. The underlying RouterOS
PPP active list reports current users, uptime and assigned addresses; it is not
an archived event log. See [MikroTik PPP AAA documentation](https://help.mikrotik.com/docs/spaces/ROS/pages/132350049/PPP%2BAAA).

## Interpret the observations

- **Recently observed** means present in the last successful fresh sample. It is
  not a guarantee the connection remains active at the instant the page is read.
- **No longer observed** means absent from a subsequent complete observation.
  The last-seen and end-observation timestamps bound the observation; neither is
  an exact disconnect event.
- **End unknown** means collection failed, the process restarted, router uptime
  changed, the session identity/uptime changed, or account binding could no
  longer be verified. New observations start a separate segment.
- Traffic is added only between continuous samples with a uniquely attributed
  interface and stable interface identity. First samples, gaps, ambiguous or
  missing counters, interface changes and counter resets add no traffic.
  Excluded and measured intervals are displayed. These values are not full
  session totals or billing-grade accounting.
- Multiple simultaneous sessions are tracked separately, but their traffic is
  excluded when interface counters cannot be assigned uniquely.
- Short sessions entirely between polls are invisible. History starts when this
  version begins collecting; existing data is not backfilled.

Observations are retained for up to 180 days or the latest 20,000 records,
whichever is reached first. Closed observations are pruned before open ones.
History belongs to the immutable portal account ID. Deleting that account deletes
its connection observations; a replacement with the same username does not
inherit them. The portal stores valid IP addresses only, never raw caller strings
or credentials. Source IP history is private operational data available only to
authorized administrator roles.
