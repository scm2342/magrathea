//go:build !magrathea_agent

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/hookevent"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/labels"
	"github.com/scm2342/magrathea/internal/netdoc"
	"github.com/scm2342/magrathea/internal/privfile"
	"github.com/scm2342/magrathea/internal/rootsign"
	"github.com/scm2342/magrathea/internal/settings"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
	"github.com/scm2342/magrathea/internal/textsafe"
	"golang.org/x/term"
)

const adminUsage = `usage: magrathea admin [-socket <agent socket>] [-yes] <command>

The text output can change between releases; for scripts, use -json (one JSON object of version 1).

The nouns (magrathea admin <noun> -h shows only the commands of one noun): token, invite, node, root, auth,
feature, profile, group, user, idp, k8s, workload, edge, access, device, webhook, proposer, gatekeeper, document,
review, consent, policy, rollout, audit, backup, approval, dns, topology, path, paths, report, route, exit,
wireguard, service, unmanaged, setting, debug.

Commands (each change is a change set, signed with the key of this device; the approval requirements decide if it
applies at once or waits for approvals: magrathea admin approval show):
  token create (-profile <name> | -user <login>) [-mode auto|auto-restricted|holding|approval] [-uses N]
               [-valid 24h] [-out <file>] [-ip4 <address>]
                                      -ip4: a fixed overlay address for the device (single-use token)
  token create -replace <device> [-mode …] [-valid 24h] [-out <file>]
                                      a device that replaces <device> (name or ID): its name, owner, groups and
                                      address; an active <device> is revoked in the same change set (high)
                                      -qr: also the invitation as a QR code: the join link when
                                      the network has an edge, else the MGJ1 text (a secret)
  token show [-qr] <token ID>         the join text of a token that an MCP session of this user proposed
  invite [-qr] [-idp <name> [-valid 8760h]]
                                      the invitation without a token: the invitation link of the
                                      edge, or the join descriptor of the IdP; not a secret
  node list                           the server nodes, their role, Raft membership and groups
  node groups <node> [<group> …]      the groups of a server node (the complete list)
  node strict-outbound <node> on|off  outbound rules of the node only to the hosts that accept it
  node relay <node> on|off            the node is a Nebula relay for the devices (on: high)
  node endpoints -endpoint <host>[,<host>…] [-nebula-port N] [-api-port N] [-overlap 168h]
               [-root-key <file> | -root-detached] <node>
                                      new endpoints of the node (critical); the old ones stay for the overlap
  node routing on|off                 server nodes can be gateways and exit nodes (on: critical)
  node config-agreement [-root-key <file> | -root-detached] on|off
                                      off: the devices apply a new configuration without a second node (critical)
  node entitlements [-root-key <file> | -root-detached] on|off
                                      on: the signers issue only with an entitlement that a majority of the voters
                                      signed (critical; on for new networks)
  node add [-voter | -nonvoter] [-root-key <file> | -root-detached] <request file>
                                      add a server node (critical; the request comes from magrathea server prepare-join)
  node promote|demote|remove [-root-key <file> | -root-detached] <name>
                                      make a node a voter or a non-voter, or remove it (critical)
  node rotate-ca [-root-key <file> | -root-detached] <name>
                                      sign the new CA of a node with the offline root (high)
  node rotate-keys [-root-key <file> | -root-detached] <name>
                                      new keys of a node (high); with an offline root, again with the
                                      root to sign the proposed keys
  node credentials [-root-key <file> | -root-detached] <name> on|off
                                      a credential node checks logins (critical; off: a new credential key)
  node credential-roles [-root-key <file> | -root-detached]
                                      write the credential nodes into the manifest: the edge then accepts only
                                      them (critical; one time after the update)
  node setting [-management manual|automatic] [-target 3|5] [-max-staleness budget|off|<duration>] [-otlp <url>|off]
                                      the voter management, max_replica_staleness, the OTLP export (high)
  node recommendation [-root-key <file> | -root-detached] apply
                                      promote the non-voter of the recommendation (critical)
  root set -new-root-pub <MGK1:…> [-new-root-key <file>] [-root-key <file> | -root-detached]
                                      a new offline root (critical; magrathea root init makes it): the old root
                                      and the new root sign (without -new-root-key: a request for the new one too)
  auth show                           the authentication methods and the step-up for critical changes
  auth methods <method> …             the methods: password totp [recovery] [webauthn] (critical; a method that is
                                      turned off loses the credentials of all users)
  auth step-up-critical any|webauthn|webauthn-high
                                      webauthn: a passkey in the approval of each critical change (webauthn-high:
                                      also high; the web GUI makes it) (critical)
  auth step-up-each-change on|off     on: each change set needs a step-up for it (the password and TOTP code, or a
                                      passkey); for hosts with untrusted programs (critical)
  feature list                        the node gate and the device features: phase, share, deadline, lacking devices
  feature setting [-quota 90] [-grace 240h]
                                      the quota of the active devices for the notice, the grace period (high)
  feature hold <feature> on|off       hold a device feature in its phase (high)
  feature enable <feature>            enable a device feature at once: the devices without it drop out (critical)
  profile list                        the profiles: the mode, the groups, the lifetimes, the limits, the devices
  profile put -name <name> [-outage-budget 24h] [-bootstrap-lifetime 2160h] [-mode auto] [-groups a,b]
              [-strict-outbound] [-key-rotation 8760h] [-debug-permitted]
                                      -debug-permitted: an admin can turn on the debug session of its devices
  profile idle <name> [-idle 60d|off|inherit] [-confirm 365d|off|inherit]
                                      the limits of the devices of a profile (as device idle)
  group create <name>
  group list                          the groups with their users, devices and limits
  group idle <group> [-idle 60d|off|inherit] [-confirm 8h|off|inherit]
                                      the limits of the user devices of the users of the group (-confirm 8h: the
                                      users log in again after 8 hours); the shortest value of the groups of a
                                      user wins; a value of the user or the device wins over the groups
  group members <group> [<login> …]   the users of the group (the complete list); their devices get the group
  group idp [-approve] <group> [<idp> <value>]
                                      an IdP-managed group: its users are the users of the IdP with the value
                                      (give groups from, or a SCIM group); without <idp>: local again (high);
                                      -approve: each membership is a proposal (a group with critical access)
  user create -login <login> [-name <display name>] [-roles owner,admin,approver,viewer,monitor,debugger]
  user list [-removed]                -removed: also the removed users
  user roles <login> [<role> …]       set the roles (no role: only the own devices)
  user disable|enable <login>
  user remove <login>                 remove the user (high): its devices and open tokens are revoked,
                                      its credentials deleted; the login is free again. Refused while the policy
                                      names user:<login>
  user idp <login> [<idp> <key>]      the account of the user at the IdP: the value of its key claim (for example
                                      sub); without <idp>: no account (critical)
  user remove-credentials <login>     remove the password, the TOTP secret and the recovery codes of a user of an
                                      IdP (medium); the passkeys stay; also the user itself
  user idle <login> [-idle 60d|off|inherit] [-confirm 8h|off|inherit]
                                      the limits of the devices of a user (as device idle; -confirm 8h: the user
                                      logs in again after 8 hours); without flags: also the effective limits
  user device-limit <login> [<number>|off|inherit]
                                      how many devices the user can have (more than the network default, or off:
                                      high); without a value: show it with the number of the devices
  idp list                            the OIDC identity providers
  idp show <name>                     its settings and clients, and the redirect URI to register at the IdP
  idp put -name <name> [-issuer <https URL>] [-key-claim sub] [-login-claim preferred_username]
          [-coupling account|session|login-only] [-browser-client <ID>] [-device-client <ID>] [-web-client <ID>]
          [-browser-secret-file <file>] [-device-secret-file <file>] [-web-secret-file <file>] [-insecure-http]
          [-refresh-interval 1h] [-browser-max-age 720h|off] [-auth-max-age off] [-unreachable-grace 24h|unlimited]
          [-unreachable-resume auto|login] [-mass-refusal-percent 20] [-mass-refusal-min 5]
          [-logout-effect sessions|devices] [-max-idp-groups 16] [-scim-mass-percent 10] [-scim-mass-min 20]
          [-scim-mass-window 1h]
                                      add or change an IdP (critical); the secrets are sealed to the credential
                                      key; the client flags give all clients (without them, the clients stay);
                                      -refresh-interval and the flags after it: the liveness and SCIM
                                      settings (without them, they stay)
  idp remove <name>                   only without users (critical)
  idp descriptor [-valid 8760h] [-out <file>] <name>
                                      a join descriptor without a token: magrathea join with it enrolls with the
                                      IdP (not a secret; each user of the IdP can use it)
  idp scim-token [-remove] <name>     a new SCIM token of the IdP (critical; shown one time), or -remove; the
                                      SCIM URL is <edge>/scim/v2
  idp scim-held <name>                the SCIM state: the token, the users and groups, the held deactivations
  idp scim-hold approve|reject <name> apply the deactivations that the mass brake held, or keep the users (high)
  idp role-device [role-waits|device-waits|none]
                                      a new OIDC device of a user with a role (critical): the
                                      roles wait for an approver (default), the device waits, or no limit
  idp local-credentials [refused|permitted]
                                      a password, TOTP and recovery codes of Magrathea for the users of an IdP
                                      refused (a new network; they log in with the IdP, passkeys
                                      only for the step-up) or permitted; to permitted: high, else medium
  idp candidates <idp>                the values of give groups from without a group, the most users first
  idp memberships                     the proposals of the grant rules with approve, and the rejected ones
  idp membership approve|reject <login> <group>
                                      decide a proposal of approve (high)
  idp rules show                      the identity rules
  idp rules set <file>                the identity rules in CEL (critical; the node type-checks them first)
  idp rules test -idp <name> -claims <json file> [-login <login>] <file>
                                      evaluate the rules of a file for the claims of an ID token, on this device
  k8s cluster list|show <name>        the Kubernetes clusters; show: the key report and the values of the Helm
                                      chart magrathea-k8s
  k8s cluster put -name <label> [-issuer <URL>] [-jwks-file <file>] [-profile <profile>] [-namespace
      <ns>[:<group>,…[:<short name>,…]][:kind=…][:zone-names=…]]… [-zone-name <name>]… [-audience …]
      [-operator <ns>/<sa>] [-proxy-namespace <ns>] [-name-template …] [-publish auto|approval]
      [-proxy-keys memory|secret] [-max-services <n>] [-free-label <label>]… [-gateway-api on|off]
      [-max-names <n>]                make or change a cluster (critical)
  k8s cluster remove <name>           revoke its devices and remove its names (high)
  k8s service list [<cluster>]        the published Services, stale ones, and the requests that wait
  k8s service show|remove <cluster> <namespace>/<service>
                                      remove: unpublish (high, as the revocation of a device)
  k8s service approve -request <hash> <cluster> <namespace>/<service>
                                      approve the waiting request that show printed (medium)
  workload class list|show <name>     the workload classes of dark services, their instances and open tokens
  workload class put -name <label> [-profile <profile>] [-max-instances N] [-token-lifetime 24h]
               [-identity on|off] [-k8s-cluster <name> -k8s-namespace <ns> -k8s-service-account <name>
               -k8s-service-account-uid <UID> | -no-k8s]
                                      a class of instances of the library libmagrathea-embed (critical)
  workload class remove <name>        revoke its instances and its tokens (critical)
  workload class suspend|resume <name>
                                      suspend: no new instance and no renewal (low); resume (high)
  workload class join [-valid 365d] [-out <file>] <name>
                                      the join text of a class with a Kubernetes ServiceAccount (no token)
  workload token create [-uses N] [-instance <name>] [-valid 24h] <class>
                                      a token of the class (one use: medium, more or the name of an instance
                                      that exists: high); the join text
  workload token revoke <class> <token ID>
  edge list                           the edges of the network
  edge attach [-relay <URL>] [-spki <hex>] https://<host>/n/<network>
                                      attach the network to an edge: the credential nodes publish and poll (high)
  edge detach <public URL>            (high)
  access list                         the access requests without a credential
  access on|off                       the network accepts access requests or not (on: high; off deletes the open
                                      requests)
  access approve (-user <login> | -new-user <login> [-display-name <text>] [-roles <list>] | -profile <name>)
         [-mode auto] <ID or device name>
                                      make the device of the request (high; a new user with roles: critical);
                                      compare the verification code with the device first
  access deny <ID or device name>
  device list [-state <state>]        pending and quarantined devices first; the server nodes last; "online via
                                      <node>" or "seen 3h ago" (a user without a role: the own devices); without
                                      the revoked devices (-state all, revoked, waiting, active, …)
  device presence on|off              the view of the connected devices (high; on by default)
  device approve [-code <code>] <name>
                                      -code: the verification code that the person reads (the network can require
                                      it: the attestation device-approval)
  device confirm-oidc <name>          an OIDC device: the roles of its user count on it (high)
  device groups <name> [<group> …]
  device rename <name> <new name>
  device idle-defaults [-user-devices 30d|off] [-service-devices off] [-confirm-user-devices 180d|off]
                      [-confirm-service-devices off]
                                      the network defaults of the idle limit and the confirmation limit (longer
                                      or off: critical; without flags: show them; -confirm-user-devices 8h: the
                                      users log in again after 8 hours)
  device idle <name> [-idle 60d|off|inherit] [-confirm 365d|off|inherit]
                                      the idle limit and the confirmation limit of a device (longer than the
                                      layer above: high; without flags: show them; -confirm 8h: the user logs in
                                      again after 8 hours)
  device limit [<number>|off]         how many devices each user can have (default 20; more or off: high); without
                                      a value: show it
  device confirm-idle <name>          an admin confirms an idle service device, or one with a confirmation due
  device setting [-restricted 7d] [-pending-expiry 30d] [-restricted-for-users on|off]
                                      auto-restricted and the expiry of pending devices (high; without flags:
                                      the current values)
  device suspend|activate|revoke <name>
  device reject <name>                a waiting device (pending or quarantined): revoke it (an approved device:
                                      device revoke)
  device revoke -local <name>         revoke on the node that answers, also without quorum (step-up)
  device left <MGL1 text | ->         send the self-revocation of a device that forgot its network without a node
                                      (the text of magrathea forget; no session necessary)
  device exempt [-for 24h] -reason <text> <name>
                                      hold the causes of the gatekeepers of the device (medium; at most 7d; not
                                      the consent cause); the own device needs an approver who is not the author
  device unexempt <name>              end the exemption at once (low)
  webhook put -url <https://…> -secret-file <file> [-events <kind,…>]
                                      the webhook of the network (an owner; high): the events
                                      as JSON with an HMAC of the secret; -events: the kinds (default: all)
  webhook show | webhook remove
  proposer create -name <n> -types <type,…> [-expires <d>] [-out <file>]
                                      a proposer: a CI job that proposes network documents of these object
                                      types (critical); prints its token MGP1:… one time
  proposer list | proposer revoke <name or ID>
                                      revoke: low; its open proposals end
  gatekeeper create -name <n> (-group <g> | -profile <p>) [-mode verdict|required] [-fresh 24h] [-grace 7d]
               [-join-grace <d>] [-brake-count 10] [-brake-percent 2] [-window-count 30] [-window-percent 5]
               [-help-text <text>] [-presence] [-destination <target>:<tcp|udp>/<ports>]… [-expires 90d]
               [-out <file>]
                                      a gatekeeper: a device management system that restricts the devices of
                                      its scope with signed verdicts (critical, with an owner); prints its token
                                      MGK1:… one time
  gatekeeper list | gatekeeper show <name or ID>
                                      the gatekeepers: the state, the scope, the brake, the held causes; list:
                                      also the exemptions of the devices
  gatekeeper set [-group <g> | -profile <p>] [-mode verdict|required] [-fresh <d>] [-grace <d>] [-join-grace <d>]
               [-brake-count N] [-brake-percent N] [-window-count N] [-window-percent N] [-help-text <text>]
               [-presence[=false]] [-destination <target>:<tcp|udp>/<ports> | -destination none]… [-expires <d>]
               <name or ID>
                                      change only the given settings (more power: critical, with an owner; else
                                      medium)
  gatekeeper rotate [-out <file>] <name or ID>
                                      a new key (critical, with an owner): the old token is refused at once, the
                                      causes stay; prints the new token one time
  gatekeeper pause|resume|revoke <name or ID>
                                      pause: no new causes; revoke: its causes end (with a cause or the mode
                                      required: high, else low); resume: high
  gatekeeper held [<name or ID>]      the new causes that the brake holds
  gatekeeper decide -apply|-drop <name or ID>
                                      apply the held causes (high) or drop them (low); both end the brake
  document put -title <t> -text-file <file> [-id <doc>]
               [-type terms|announcement|guest|privacy|exit-notice|debug-grant|reporting|carrier|locked-settings|role|
                      access-review|break-glass|device-approval|backup-key]
               [-target network|group:<g>|role:<role>] [-required] [-grace <d>] [-valid <d>] [-display-for <d>]
               [-max-session <d>] [-scope <s,…>] [-mcp] [-pause <d>]
               [-class <c,…>] [-report-interval <d>] [-report-size <KiB>] [-min-group <n>] [-viewers]
                                      publish a document, or with -id its next version (the flags that you do
                                      not give keep their values) (medium, required: high).
                                      -type guest (required, with -valid: the access ends with it);
                                      privacy and exit-notice: Magrathea writes the text from the settings
                                      (the text file is optional, at most 8 KiB, before it); -display-for: an
                                      announcement is not shown after this time.
                                      -type debug-grant (high, only owners): the limits of the
                                      debug sessions of an admin on the devices that accept it: -max-session
                                      (default 2h, at most 24h), -scope (default state,network), -mcp, -pause
                                      after the end by the user (default 24h, 1h to 30 days), -valid (the end
                                      of an acceptance, at most 365 days); the text file is optional (Magrathea
                                      adds the text of the limits)
                                      -type role -target role:<role>: the duties of a role (a holder attests them;
                                      required: a new role is pending until then, a role lapses without it);
                                      -type access-review -valid <period> (30 to 365 days, default 90 days):
                                      Magrathea writes the list of the users with a role (no text file);
                                      -type break-glass|device-approval: the attestation of a break-glass
                                      reason or of the code of a device approval; -type backup-key -valid
                                      <period> (30 to 365 days, default 180 days): the proof of the backup keys;
                                      -type reporting (high, a wider version critical, only owners; one in a
                                      network): the devices that accept it send reports: -class name[:identified|
                                      anonymous][:retention],… (health 90 days, services and peer-kinds 30 days,
                                      peers 7 days and only with the path reports), -report-interval (default
                                      15m), -report-size (default 16 KiB), -min-group (default 5 users), -viewers,
                                      -mcp, -end; the text file is optional (Magrathea adds the text of the limits)
  document require [-grace <d>] <doc> on|off
  document retire <doc>
  document enforce <doc>              end the grace period at once: the devices that wait are restricted (critical)
  review show | review confirm <login>
                                      the access review: the list; an owner confirms the entry of a user for the
                                      current period (high, only owners); an entry without it lapses after the
                                      period (not the owners)
  consent list [-retired]             the documents: the version, accepted, waiting, restricted
  consent show [-version <n>] [-missing] <doc>
                                      who accepted, withdrew and waits
  consent export -format csv|json <doc>
                                      the signed records for an auditor
  policy set [-now] <file>            -now: without the canary phase (a change of more than 20 hosts)
  policy show
  rollout status|continue             the staged rollout; continue a halted one
  audit list [-since 24h]  the replicated audit events (the newest some seconds later)
  audit retention <days>   keep the audit events for this time (at least 30, default 365; less than 365: high)
  backup -out <file>       an encrypted backup of the state (an owner with a step-up)
  backup key-holder <age1pq1...> <login|->
                                      the holder of a backup recipient: proves the key with a code that a node
                                      encrypts to it (with a required attestation backup-key; high, only owners)
  backup recipients <age1pq1...> [...]
                           the age recipients of the backups (1 to 8; critical; two owners: a second owner)
  backup show              the automatic backups: the policy, the targets, the newest backups, the notices
  backup policy [-enabled on|off] [-interval 24h] [-max-age 48h] [-waiting 72h]
                           the policy of the automatic backups (high; a shorter waiting time: a second owner)
  backup target put <name> -kind spool|s3|webdav [-endpoint <https://…>] [-region <r>] [-bucket <b>]
               [-prefix <p>] [-access-key <id> | -user <name>] [-secret-file <file>|-] [-ca-file <file>]
               [-object-lock] [-no-check]
                           a target of the automatic backups (an owner; a remote target: critical, it waits
                           for the waiting time; the spool: high)
  backup target remove <name>
  backup target cancel <name>|recipients
                           cancel a change that waits (each owner alone; medium)
  backup run               a backup to each target now (an owner with a step-up)
  approval show            the approval requirements of each risk class, a lowering that waits
  approval set <class> [-step-up none|login|each-change|passkey] [-approvers 0|1|2]
               [-role admin-or-owner|owner] [-approver-step-up …] [-waiting 72h]
                           the requirement of a class: low, medium, high or critical (an owner; critical); the
                           classes above it become at least as strong; a weaker table waits
  approval cancel          cancel the lowering that waits (each owner or admin alone; medium)
  dns record list                     the admin records of the overlay zone
  dns record add -name <name> -type A|AAAA|CNAME -value <value> [-ttl 300]
                                      <name> is relative to the zone (gitlab → gitlab.<zone>)
  dns record remove <name> [-type T] [-value V]
  topology                            the server nodes, the groups with their hosts, the gateways and the exit
                                      nodes
  path <from> <to> [tcp|udp/<port>|icmp]
                                      can the host from reach to, and by which lines of the policy
  paths [-host <host>] [-group <group>] [-dot]
                                      the live paths between the hosts: direct or through a relay
  paths reports [-history 24h] on|off the devices report their paths (high when on; off deletes the reports); the
                                      history: 0 (only the current paths) to 168h
  report show [-days 7]               the statistics of the reports of the devices (one UTC day each; not
                                      verified): the groups of users under the minimum size are hidden
  report device [-class c,…] [-since 24h] <device>… | -all
                                      the identified values of the devices (each read is an audit event, and the
                                      users of the devices see it); the classes that the roles permit
  report service <device> on|off      request the reports of a service device (high, only owners): it sends them
                                      after the local consent of its root (magrathea reports service on)
  route list                          the routes to site networks and their gateways
  route put -name <name> -cidr <cidr>[,…] [-gateway <device or node>[:<weight>],…] [-routed] [-site-connections]
                                      add or change a route (high; critical with a server node);
                                      without -routed: NAT on the gateways; a change without -gateway keeps them
  route remove <name>                 (high)
  exit list                           the exit nodes and the offers of the profiles and groups
  exit put -name <name> -device <device or node>
                                      add or change an exit node (high; critical on a server node);
                                      exit:<name> in the policy gives access
  exit remove <name>                  (high)
  exit offer (-profile <name> | -group <name>) -mode off|optional|default-on|required [-exits a,b]
             [-kill-switch default|on|off] [-block-local-network] [-priority N]
                                      the exit nodes that the devices can select (high)
  exit offer -clear (-profile <name> | -group <name>)
  wireguard list                      the WireGuard ranges, the gate, the bridges, the offers and all peers
  wireguard range <IPv4> <IPv6> | none
                                      the WireGuard ranges, outside the overlay and the routes (critical; only while
                                      the gate is off and no bridge has a pool)
  wireguard gate [-peers-per-user <n>] <days>d|off
                                      on: the maximum lifetime of a peer after its last renewal, 1 to 90 days
                                      (critical); off: all peers stop until the gate is on again; without
                                      -peers-per-user: the current quota (3 in a new network)
  wireguard bridge put -name <name> -device <device or node> -endpoint <host:port> [-dns-forward]
                                      add or change a bridge (critical); wireguard:<name> in the policy names its peers
  wireguard bridge remove <name>      (critical) its peers end (a rollback does not bring them back)
  wireguard bridge rekey <name>       the host makes new keys (high); the peers need a new configuration
  wireguard offer (-profile <name> | -group <name>) -bridges a,b [-groups none|inherit] [-approval admin|none]
                                      the bridges on which the users add own peers (high; critical with inherit or
                                      without an approval)
  wireguard offer -clear (-profile <name> | -group <name>)
  wireguard approve <peer>            make a peer that waits active (high)
  service list [-removed]             the gate of the services of devices, the offers and the services
  service show <service>              a service, its identities and its ID
  service gate off|profiles|all       the services of devices: off, only devices of profiles, or all (critical to
                                      turn on)
  service put -name <name> -hosts a,b -port 443,22 [-to g1,g2] [-zone n1,n2]
                                      add or change a service of an admin on devices of profiles (high)
  service remove <service>            remove a service (low); <service>: the name, <service>.<host> or the ID
  service offer (-profile <name> | -group <name>) -to g1,g2 [-max <n>] [-lifetime <duration>]
                [-approval admin|none] [-zone n1,web*] [-own]
                                      the services that the devices publish themselves (critical); a new offer:
                                      -max 5 (a group: 3, -lifetime 8h); a change keeps the flags not given
  service offer -clear (-profile <name> | -group <name>)
                                      (medium) the services of the offer stop
  service approve <service>           make a service that waits active (high)
  unmanaged gate <days>d|off          devices with a plain Nebula: the maximum lifetime (critical)
  unmanaged create -name <device> (-user <login> | -profile <name>) (-pubkey <file> | -make-key)
              [-lifetime 30d] [-out <dir>]
                                      add the device and issue its certificate (high); -make-key needs -out
  unmanaged renew [-lifetime 30d] [-key <file>] [-out <dir>] <device>
                                      a new certificate for the same key (high)
  unmanaged issue [-key <file>] [-out <dir>] <device>
                                      the certificate after a four-eyes approval (in the hour after it)
  setting list [-device <name>]       the client settings of all layers; with -device: its effective settings
  setting set (-network | -profile <name> | -group <name> [-priority N] | -device <name>)
              [-rule simple|advanced|locked] <key> [<value>]
                                      a value and/or the override rule of a client setting in one layer
                                      (locked, dns.mode full, dns.servers: high; else medium)
  setting clear (-network | -profile <name> | -group <name> | -device <name>) <key>
  debug list                          the devices with an open debug session
  debug state|network|logs|metrics [-level info] [-wait 60s] <device>
                                      a query of the open debug session of the device (the role debugger); the
                                      data comes from the device: untrusted, for diagnosis only
  debug session [-for 4h|-no-end] [-scope state,network,logs,metrics] [-mcp] <device> on|off
                                      the debug session of a device of a profile with -debug-permitted, or of a
                                      device of a user in the limits of the debug grant that it accepted
                                      (medium); off: each device
  debug allowed on|off                debug sessions in the network (default on; on: high; off ends all sessions)

Change sets (magrathea change …):
  list [-n 20]          the newest revisions (hash chain checked)
  list -proposed        the change sets that wait for an approval
  show <revision>       the operations of a revision and its undo operations
  show <change set ID>  a proposed change set: operations, review, approvals
  approve|reject <ID>   approve (review, step-up) or reject a proposed change set
  rebase <ID>           propose a change set in conflict again, at the current revision (then approve it)
  rollback <revision>   revert a revision with a new change set
`

// adminCommand is `magrathea admin` and its commands (noun verb).
func adminCommand() *command {
	st := &clientCtx{}
	leafYes := new(bool)  // -yes after the subcommand (question 578)
	object := new(string) // the object of the change of the leaf (question 581)
	cmd := &command{name: "admin", usage: adminUsage, after: st.done,
		setup: func(fs *flag.FlagSet, x cmdIO) func() int {
			dir := fs.String("dir", clientDefaultDir(), dirHelp)
			socket := fs.String("socket", "", socketHelpClient)
			yes := fs.Bool("yes", false, "apply change sets without a question (the review is still shown)")
			return func() int {
				if fs.NArg() < 1 { // a command of one word (admin topology, release 0.25) or more
					fmt.Fprint(x.stderr, adminUsage)
					return 2
				}
				c, err := openClientIn(x.ctx, *dir, *socket)
				if err != nil {
					fmt.Fprintf(x.stderr, "magrathea admin: %v\n", err)
					return exitCode(err)
				}
				c.Confirm = reviewerOf(x.stdout, x.stderr, *yes || *leafYes, true, func() string { return *object })
				c.ChangeStepUp = changeStepUp(x.stdout)
				st.c = c
				st.ctx, st.cancel = x.deadline(2 * time.Minute)
				return next
			}
		}}
	add := func(path string, setup func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error) *command {
		words := strings.Fields(path)
		parent := cmd
		for _, w := range words[:len(words)-1] {
			n := parent.sub(w)
			if n == nil {
				n = &command{name: w, usage: adminUsage}
				parent.subs = append(parent.subs, n)
			}
			parent = n
		}
		var l *command
		l = clientLeaf(words[len(words)-1], "magrathea admin", adminUsage, st,
			func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
				run := setup(fs, st, x)
				return func() error {
					var fixed []string
					for _, w := range l.subs {
						fixed = append(fixed, w.name)
					}
					*object = changeObject(fs.Args(), fixed)
					return run()
				}
			})
		parent.subs = append(parent.subs, l)
		return l
	}
	for _, e := range adminLeaves() {
		w := strings.Fields(e.path)
		l := add(e.path, e.setup(w[0], w[len(w)-1]))
		l.args, l.values = e.args, e.values
		for _, word := range e.words {
			l.subs = append(l.subs, group(word))
		}
		if e.path == "setting set" || e.path == "setting clear" { // the keys (plan 67 B22)
			l.words = settingKeys()
		}
	}
	yesBelow(cmd, leafYes, "apply change sets without a question (the review is still shown)")
	addRenamed(cmd, "admin")
	return cmd
}

// adminLeaf is one command of magrathea admin.
type adminLeaf struct {
	path   string
	setup  func(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error
	args   argKind
	values map[string][]string
	words  []string // fixed words after the flags (for the completion; the function checks them)
}

// adminLeaves are the commands of magrathea admin (keep adminUsage equal: TestAdminUsage).
func adminLeaves() []adminLeaf {
	onOff := []string{"on", "off"}
	idleValues := map[string][]string{"idle": {"off", "inherit"}, "confirm": {"off", "inherit"}}
	stepUps := []string{"none", "login", "each-change", "passkey"}
	return []adminLeaf{
		{path: "token create", setup: noVerb(tokenCreate), values: map[string][]string{"mode": {"auto", "auto-restricted", "holding", "approval"}}},
		{path: "token show", setup: adminTokenShow},
		{path: "invite", setup: adminInvite},
		{path: "profile list", setup: noVerb(profileList)}, // plan 67 B22, CLI-04
		{path: "profile put", setup: noVerb(profilePut), values: map[string][]string{"mode": {"auto", "auto-restricted", "holding", "approval"}}},
		{path: "group create", setup: adminGroupCreate},
		{path: "group list", setup: adminGroupList},
		{path: "group idle", setup: adminIdleLimit, values: idleValues}, // plan 68 §4.1
		{path: "group members", setup: adminGroupMembers},
		{path: "user create", setup: adminUserCreate, values: map[string][]string{"roles": labels.RoleNames()}},
		{path: "user list", setup: adminUserList},
		{path: "user roles", setup: adminUserRoles},
		{path: "user disable", setup: adminUserRoles},
		{path: "user enable", setup: adminUserRoles},
		{path: "user remove", setup: adminUserRoles},
		{path: "user idp", setup: adminUserIdp},
		{path: "user remove-credentials", setup: adminUserRemoveCredentials},
		{path: "idp list", setup: idpAdmin},
		{path: "idp show", setup: idpAdmin},
		{path: "idp put", setup: idpAdmin, values: map[string][]string{"coupling": {"account", "session", "login-only"},
			"logout-effect": {"sessions", "devices"}, "unreachable-resume": {"auto", "login"}, "unreachable-grace": {"unlimited"}}},
		{path: "idp remove", setup: idpAdmin},
		{path: "idp descriptor", setup: idpDescriptor},
		{path: "idp scim-token", setup: idpScimToken},
		{path: "idp scim-held", setup: idpScimHeld},
		{path: "idp scim-hold approve", setup: idpScimHeld},
		{path: "idp scim-hold reject", setup: idpScimHeld},
		{path: "idp role-device", setup: idpRoleDevice},
		{path: "idp local-credentials", setup: idpLocalCredentials},
		{path: "idp candidates", setup: idpGroups},
		{path: "idp memberships", setup: idpGroups},
		{path: "idp membership approve", setup: idpGroups},
		{path: "idp membership reject", setup: idpGroups},
		{path: "group idp", setup: idpGroups},
		{path: "k8s cluster list", setup: k8sClusterAdmin},
		{path: "k8s cluster show", setup: k8sClusterAdmin},
		{path: "k8s cluster put", setup: k8sClusterAdmin, values: map[string][]string{"name-template": {"{svc}.{ns}", "{ns}-{svc}", "{svc}"},
			"publish": {"auto", "approval"}, "proxy-keys": {"memory", "secret"}}},
		{path: "k8s cluster remove", setup: k8sClusterAdmin},
		{path: "k8s service list", setup: k8sServiceAdmin},
		{path: "k8s service show", setup: k8sServiceAdmin},
		{path: "k8s service remove", setup: k8sServiceAdmin},
		{path: "k8s service approve", setup: k8sServiceAdmin},
		{path: "workload class list", setup: workloadClassAdmin},
		{path: "workload class show", setup: workloadClassAdmin},
		{path: "workload class put", setup: workloadClassAdmin, values: map[string][]string{"identity": {"on", "off"}}},
		{path: "workload class remove", setup: workloadClassAdmin},
		{path: "workload class suspend", setup: workloadClassAdmin},
		{path: "workload class resume", setup: workloadClassAdmin},
		{path: "workload class join", setup: workloadClassJoin},
		{path: "workload token create", setup: workloadTokenAdmin},
		{path: "workload token revoke", setup: workloadTokenAdmin},
		{path: "edge list", setup: edgeAdmin},
		{path: "edge attach", setup: edgeAdmin},
		{path: "edge detach", setup: edgeAdmin},
		{path: "access list", setup: accessAdmin},
		{path: "access on", setup: accessAdmin},
		{path: "access off", setup: accessAdmin},
		{path: "access approve", setup: accessAdmin, values: map[string][]string{"mode": {"auto", "auto-restricted", "holding", "approval"},
			"roles": labels.RoleNames()}},
		{path: "access deny", setup: accessAdmin},
		{path: "idp rules show", setup: idpRules},
		{path: "idp rules set", setup: idpRules, args: argFile},
		{path: "idp rules test", setup: idpRules, args: argFile},
		{path: "device list", setup: adminDeviceList, values: map[string][]string{"state": admin.DeviceStateFilters}},
		{path: "device approve", setup: adminDeviceApprove},
		{path: "device confirm-oidc", setup: adminDeviceApprove},
		{path: "device suspend", setup: adminDeviceApprove},
		{path: "device activate", setup: adminDeviceApprove},
		{path: "device reject", setup: adminDeviceApprove}, // plan 67 B10, question 579
		{path: "device groups", setup: adminDeviceApprove},
		{path: "device revoke", setup: adminDeviceRevoke},
		{path: "device left", setup: adminDeviceLeft},
		{path: "webhook put", setup: adminWebhookSet},
		{path: "webhook show", setup: adminWebhookShow},
		{path: "webhook remove", setup: adminWebhookRemove},
		{path: "document put", setup: adminDocumentPut, values: map[string][]string{"type": documentTypes}},       // release 0.35 (plan 47)
		{path: "proposer create", setup: adminProposerCreate, values: map[string][]string{"types": netdoc.Types}}, // release 0.40 (plan 43 §6)
		{path: "proposer list", setup: adminProposerList},
		{path: "proposer revoke", setup: adminProposerRevoke},
		{path: "gatekeeper create", setup: gatekeeperAdmin, values: map[string][]string{"mode": {"verdict", "required"}}}, // release 0.60 (plan 79)
		{path: "gatekeeper list", setup: gatekeeperAdmin},
		{path: "gatekeeper show", setup: gatekeeperAdmin},
		{path: "gatekeeper set", setup: gatekeeperAdmin, values: map[string][]string{"mode": {"verdict", "required"}}},
		{path: "gatekeeper rotate", setup: gatekeeperAdmin},
		{path: "gatekeeper pause", setup: gatekeeperAdmin},
		{path: "gatekeeper resume", setup: gatekeeperAdmin},
		{path: "gatekeeper revoke", setup: gatekeeperAdmin},
		{path: "gatekeeper held", setup: gatekeeperAdmin},
		{path: "gatekeeper decide", setup: gatekeeperAdmin},
		{path: "device exempt", setup: deviceExempt},
		{path: "device unexempt", setup: deviceExempt},
		{path: "document require", setup: adminDocumentRequire},
		{path: "review show", setup: adminReviewShow}, // release 0.40 (plan 47 §7.2)
		{path: "review confirm", setup: adminReviewConfirm},
		{path: "document retire", setup: adminDocumentRetire},
		{path: "document enforce", setup: adminDocumentEnforce},
		{path: "consent list", setup: adminConsentList},
		{path: "consent show", setup: adminConsentShow},
		{path: "consent export", setup: adminConsentExport, values: map[string][]string{"format": {"csv", "json"}}},
		{path: "device rename", setup: adminDeviceRename},
		{path: "device setting", setup: adminDeviceSettings},
		{path: "device idle-defaults", setup: adminIdleDefaults},
		{path: "device idle", setup: adminIdleLimit, values: idleValues},
		{path: "device confirm-idle", setup: adminConfirmIdle},
		{path: "user idle", setup: adminIdleLimit, values: idleValues},
		{path: "device limit", setup: adminDeviceLimit}, // release 0.57 (plan 70 §10a)
		{path: "user device-limit", setup: adminUserDeviceLimit},
		{path: "profile idle", setup: adminIdleLimit, values: idleValues},
		{path: "policy set", setup: adminPolicySet, args: argFile},
		{path: "policy show", setup: adminPolicyShow},
		{path: "rollout status", setup: adminRolloutStatus},
		{path: "rollout continue", setup: adminRolloutContinue},
		{path: "audit list", setup: adminAuditList},
		{path: "audit retention", setup: adminAuditRetention},
		{path: "backup", setup: adminBackup},
		{path: "backup recipients", setup: adminBackupRecipients},
		{path: "backup key-holder", setup: adminBackupKeyHolder}, // release 0.40 (plan 47 §7.4)
		{path: "backup show", setup: adminBackupShow},
		{path: "backup policy", setup: adminBackupPolicy, values: map[string][]string{"enabled": onOff}},
		{path: "backup target put", setup: adminBackupTargetSet, values: map[string][]string{"kind": {"spool", "s3", "webdav"}}},
		{path: "backup target remove", setup: adminBackupTargetRemove},
		{path: "backup target cancel", setup: adminBackupTargetCancel},
		{path: "backup run", setup: adminBackupRun},
		{path: "approval show", setup: adminApprovalsShow}, // release 0.38 (plan 50)
		{path: "approval set", setup: adminApprovalsSet, words: []string{"low", "medium", "high", "critical"},
			values: map[string][]string{"step-up": stepUps, "approver-step-up": stepUps, "approvers": {"0", "1", "2"},
				"role": {"admin-or-owner", "owner"}}},
		{path: "approval cancel", setup: adminApprovalsCancel},
		{path: "auth show", setup: adminAuthShow},
		{path: "auth methods", setup: adminAuthMethods, words: []string{"password", "totp", "recovery", "webauthn"}},
		{path: "auth step-up-critical", setup: adminAuthStepUpCritical, words: []string{"any", "webauthn", "webauthn-high"}},
		{path: "auth step-up-each-change", setup: adminAuthStepUpEachChange, words: onOff},
		{path: "feature list", setup: adminFeatures},
		{path: "feature setting", setup: adminFeaturesSettings},
		{path: "feature hold", setup: adminFeaturesHold},
		{path: "feature enable", setup: adminFeaturesEnable},
		{path: "node list", setup: adminNodeList},
		{path: "node add", setup: adminNodeAdd, args: argFile},
		{path: "node promote", setup: adminNodePromote},
		{path: "node demote", setup: adminNodePromote},
		{path: "node remove", setup: adminNodePromote},
		{path: "node rotate-ca", setup: adminNodePromote},
		{path: "node rotate-keys", setup: adminNodePromote},
		{path: "node groups", setup: adminNodeGroups},
		{path: "node strict-outbound", setup: adminNodeStrictOutbound},
		{path: "node relay", setup: adminNodeRelay},
		{path: "node endpoints", setup: adminNodeEndpoints},
		{path: "node routing", setup: adminNodeRouting, words: onOff},
		{path: "node config-agreement", setup: adminNodeConfigAgreement, words: onOff},
		{path: "node entitlements", setup: adminNodeEntitlements, words: onOff},
		{path: "root set", setup: adminRootSet},
		{path: "node credentials", setup: adminNodeCredentials},
		{path: "node credential-roles", setup: adminNodeCredentialRoles},
		{path: "node setting", setup: adminNodeSettings,
			values: map[string][]string{"management": {"manual", "automatic"}, "target": {"3", "5"},
				"max-staleness": {"budget", "off"}, "otlp": {"off"}}},
		{path: "node recommendation", setup: adminNodeRecommendation, words: []string{"apply"}},
		{path: "dns record list", setup: dnsRecord},
		{path: "dns record add", setup: dnsRecord, values: map[string][]string{"type": {"A", "AAAA", "CNAME"}}},
		{path: "dns record remove", setup: dnsRecord, values: map[string][]string{"type": {"A", "AAAA", "CNAME"}}},
		{path: "topology", setup: adminTopology},
		{path: "path", setup: adminPath},
		{path: "paths", setup: adminPaths},
		{path: "paths reports", setup: adminPathReports, words: []string{"on", "off"}},
		{path: "route list", setup: route},
		{path: "route put", setup: route},
		{path: "route remove", setup: route},
		{path: "exit list", setup: exitAdmin},
		{path: "exit put", setup: exitAdmin},
		{path: "exit remove", setup: exitAdmin},
		{path: "exit offer", setup: exitAdmin, values: map[string][]string{
			"mode": {"off", "optional", "default-on", "required"}, "kill-switch": {"default", "on", "off"}}},
		{path: "wireguard list", setup: wireguardAdmin},
		{path: "wireguard range", setup: wireguardAdmin},
		{path: "wireguard gate", setup: wireguardAdmin},
		{path: "wireguard bridge put", setup: wireguardAdmin},
		{path: "wireguard bridge remove", setup: wireguardAdmin},
		{path: "wireguard bridge rekey", setup: wireguardAdmin},
		{path: "wireguard offer", setup: wireguardAdmin, values: map[string][]string{"groups": {"none", "inherit"},
			"approval": {"admin", "none"}}},
		{path: "wireguard approve", setup: wireguardAdmin},
		{path: "service list", setup: serviceAdmin},
		{path: "service show", setup: serviceAdmin},
		{path: "service gate", setup: serviceAdmin, words: []string{"off", "profiles", "all"}},
		{path: "service put", setup: serviceAdmin},
		{path: "service remove", setup: serviceAdmin},
		{path: "service offer", setup: serviceAdmin, values: map[string][]string{"approval": {"admin", "none"}}},
		{path: "service approve", setup: serviceAdmin},
		{path: "unmanaged gate", setup: unmanagedAdmin},
		{path: "unmanaged create", setup: unmanagedAdmin},
		{path: "unmanaged renew", setup: unmanagedAdmin},
		{path: "unmanaged issue", setup: unmanagedAdmin},
		{path: "setting list", setup: settingAdmin},
		{path: "setting set", setup: settingAdmin, values: map[string][]string{"rule": {"simple", "advanced", "locked"}}},
		{path: "setting clear", setup: settingAdmin},
		{path: "report show", setup: noVerb(adminReportsShow)}, // release 0.53 (plan 65 §4)
		{path: "report device", setup: noVerb(adminReportsDevice)},
		{path: "report service", setup: noVerb(adminReportsService)}, // <device> on|off
		{path: "debug list", setup: noVerb(debugList)},
		{path: "debug state", setup: debugQuery},
		{path: "debug network", setup: debugQuery},
		{path: "debug logs", setup: debugQuery, values: map[string][]string{"level": {"debug", "info", "warn", "error"}}},
		{path: "debug metrics", setup: debugQuery},
		{path: "debug session", setup: noVerb(debugSession)}, // <device> on|off: no fixed words (the device is first)
		{path: "debug allowed", setup: noVerb(debugAllowed), words: onOff},
		{path: "device presence", setup: noVerb(devicePresence), words: onOff},
	}
}

// noVerb adapts the setup of a command that does not need its noun and verb.
func noVerb(f func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error) func(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(string, string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error { return f }
}

// proposedOut are the stdout writers of the commands that proposed a change set, with the exit code (appliedTo marks
// them; clientLeaf takes the mark for the exit code): codeWaits for a proposal that waits for approvals (question
// 431), codeRefused for a proposal that only break-glass applies (a guard). The command goes on after the proposal: a
// secret that it shows only once still comes.
var proposedOut sync.Map

// takeResult is the exit code of the mark of the command with this stdout (codeOK without a mark), and removes the
// mark.
func takeResult(stdout io.Writer) int {
	v, ok := proposedOut.LoadAndDelete(stdout)
	if !ok {
		return codeOK
	}
	return v.(int)
}

// appliedTo reports the result of a change set: applied, proposed (four-eyes) or waiting for the signatures.
func appliedTo(stdout io.Writer) func(rev uint64, err error) error {
	return func(rev uint64, err error) error {
		var pe *admin.ProposedError
		if errors.As(err, &pe) {
			proposedOut.Store(stdout, codeWaits)
			if pe.Guard != "" { // S-228: more approvals do not apply it; plan 67 B24: refused (the exit code 4)
				proposedOut.Store(stdout, codeRefused)
				jsonChange(stdout, map[string]any{"state": "refused", "change_set": pe.ID, "guard": pe.Guard})
				fmt.Fprintf(stdout, "Proposed: change set %s. It does not apply: %s. Only break-glass applies it: "+
					"magrathea change approve -root-key <file> %s\n", pe.ID, textsafe.Clean(pe.Guard), pe.ID)
				return nil
			}
			jsonChange(stdout, map[string]any{"state": "proposed", "change_set": pe.ID, "needs": pe.Needs()})
			fmt.Fprintf(stdout, "Proposed: change set %s. It needs the approval of %s:\n"+
				"  magrathea change show %s; magrathea change approve %s\n", pe.ID, pe.Needs(), pe.ID, pe.ID)
			return nil
		}
		var pk *admin.PasskeyProposedError
		if errors.As(err, &pk) { // S-252: it waits as a proposal for the approval of the author in the web GUI
			proposedOut.Store(stdout, codeWaits)
			jsonChange(stdout, map[string]any{"state": "proposed"})
			fmt.Fprintf(stdout, "Proposed: %s\n", textsafe.Clean(pk.Error()))
			return nil
		}
		var se *admin.SigningError
		if errors.As(err, &se) {
			jsonChange(stdout, map[string]any{"state": "signing", "change_set": se.ID})
			fmt.Fprintf(stdout, "Approved: change set %s. Its cluster manifest waits for the signatures of the voter "+
				"nodes; they sign it automatically when they are reachable (magrathea change show %s).\n", se.ID, se.ID)
			return nil
		}
		if err == nil {
			jsonChange(stdout, map[string]any{"state": "applied", "revision": rev})
			fmt.Fprintf(stdout, "Applied: revision %d\n", rev)
		}
		return err
	}
}

// adminWebhookSet is admin webhook put (release 0.33, plan 41 §2.3): the secret is sealed to the credential key.
func adminWebhookSet(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		url := fs.String("url", "", "the HTTPS URL of the receiver")
		events := fs.String("events", "", "the kinds of the events, separated by commas (default: all): "+strings.Join(hookevent.Kinds, ", "))
		secretFile := fs.String("secret-file", "", "a `file` with the secret of the HMAC (at least 16 bytes; - for stdin)")
		return func() error {
			if fs.NArg() != 0 || *url == "" || *secretFile == "" {
				return errUsage
			}
			var secret []byte
			var err error
			if *secretFile == "-" {
				secret, err = io.ReadAll(io.LimitReader(x.stdin, 4096))
			} else {
				secret, err = os.ReadFile(*secretFile)
			}
			if err != nil {
				return err
			}
			secret = bytes.TrimRight(secret, "\r\n")
			var kinds []string
			if *events != "" {
				kinds = strings.Split(*events, ",")
			}
			op, err := st.c.WebhookOp(st.ctx, *url, kinds, secret)
			if err != nil {
				return err
			}
			return appliedTo(x.stdout)(st.c.Submit(st.ctx, op))
		}
	}
}

// adminWebhookShow is admin webhook show: the URL, the events and the deliveries (never the secret).
func adminWebhookShow(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			w, err := st.c.Webhook(st.ctx)
			if err != nil {
				return err
			}
			if w.GetUrl() == "" {
				fmt.Fprintln(x.stdout, "No webhook (magrathea admin webhook put).")
				return nil
			}
			events := strings.Join(w.GetEvents(), ", ")
			if events == "" {
				events = "all"
			}
			fmt.Fprintf(x.stdout, "URL:       %s\nEvents:    %s\nSet:       %s\n", w.GetUrl(), events,
				localTime(time.UnixMilli(w.GetSetMs())))
			last := "none yet"
			if w.GetLastDeliveredMs() > 0 {
				last = localTime(time.UnixMilli(w.GetLastDeliveredMs()))
			}
			fmt.Fprintf(x.stdout, "Waiting:   %d\nFailed:    %d (no delivery in 1 hour; the last day)\nDelivered: %s\n",
				w.GetWaiting(), w.GetFailed(), last)
			if w.GetSender() != "" {
				fmt.Fprintf(x.stdout, "Sender:    %s\n", w.GetSender())
			}
			return nil
		}
	}
}

// adminWebhookRemove is admin webhook remove (high: no events after it).
func adminWebhookRemove(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			if fs.NArg() != 0 {
				return errUsage
			}
			return appliedTo(x.stdout)(st.c.Submit(st.ctx, admin.Op(&raftv1.SetWebhook{Remove: true})))
		}
	}
}

// adminDeviceLeft is admin device left <text | ->: the self-revocation of a device that forgot its network when no
// node answered (release 0.33, plan 41 §2.2, P-12). The signature of the device is the proof.
func adminDeviceLeft(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			if fs.NArg() != 1 {
				return errUsage
			}
			text := fs.Arg(0)
			if text == "-" {
				b, err := io.ReadAll(io.LimitReader(x.stdin, 64<<10))
				if err != nil {
					return err
				}
				text = string(b)
			}
			already, err := st.c.SendLeave(st.ctx, text)
			if err != nil {
				return err
			}
			if already {
				fmt.Fprintln(x.stdout, "The device was revoked before: nothing changed.")
			} else {
				fmt.Fprintln(x.stdout, "Revoked: the device left the network (the audit log has \"device.left\").")
			}
			return nil
		}
	}
}

// adminDeviceRevoke is admin device revoke [-local] <name>; -local: on the node that answers, also without quorum
// (plans/07).
func adminDeviceRevoke(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		local := fs.Bool("local", false, "revoke on the node that answers, also without quorum (step-up)")
		return func() error {
			ctx, c, stdout := st.ctx, st.c, x.stdout
			if fs.NArg() != 1 {
				return errUsage
			}
			if *local {
				committed, err := c.RevokeDeviceLocal(ctx, fs.Arg(0))
				if err != nil {
					return err
				}
				if committed {
					fmt.Fprintln(stdout, "Revoked in the cluster.")
				} else {
					fmt.Fprintln(stdout, "Revoked on this node. The cluster gets the revocation when it has quorum again.")
				}
				return nil
			}
			d, err := c.Device(ctx, fs.Arg(0))
			if err != nil {
				return err
			}
			return appliedTo(stdout)(c.Submit(ctx, admin.Op(&raftv1.SetDeviceState{DeviceId: d.GetId(), State: "revoked"})))
		}
	}
}

// adminPolicySet is admin policy set [-now] <file>.
func adminPolicySet(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		now := fs.Bool("now", false, "without the canary phase of the staged rollout")
		return func() error {
			ctx, c := st.ctx, st.c
			if fs.NArg() != 1 {
				return errUsage
			}
			text, err := os.ReadFile(fs.Arg(0))
			if err != nil {
				return err
			}
			ops := []*raftv1.Operation{admin.Op(&raftv1.SetPolicy{Text: string(text)})}
			if *now {
				ops = append(ops, admin.Op(&raftv1.RolloutNow{}))
			}
			return appliedTo(x.stdout)(c.Submit(ctx, ops...))
		}
	}
}

// adminRootSet is admin root set (ADR-0044): the rotation of the offline root, or the first root of a network.
func adminRootSet(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		rf := addRootFlags(fs)
		newPub := fs.String("new-root-pub", "", "the public key of the new root (MGK1:…, from magrathea root init)")
		newFile := fs.String("new-root-key", "", "the key `file` of the new root on this machine (default: a request "+
			"for the new root too)")
		newPass := fs.String("new-root-passphrase-file", "", "`file` with the passphrase of the new root key (default: ask)")
		return func() error {
			if fs.NArg() != 0 || *newPub == "" {
				return errUsage
			}
			pub, err := rootsign.ParsePublicKey(*newPub)
			if err != nil {
				return err
			}
			old, err := rf.signer(st.ctx, st.c, x)
			if err != nil {
				return err
			}
			var nw sign.Signer = &rootsign.Detached{Pub: pub, Dir: *rf.dir, In: askingReader{x.stdin}, Out: x.stdout}
			if *newFile != "" {
				key, err := loadRootKey(*newFile, *newPass, x.stderr)
				if err != nil {
					return err
				}
				nw = sign.NewEd25519Signer(key)
			}
			return appliedTo(x.stdout)(st.c.SetRoot(st.ctx, pub, old, nw))
		}
	}
}

// adminNodeConfigAgreement is admin node config-agreement [-root-key <file>] on|off (ADR-0043).
func adminNodeConfigAgreement(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		rf := addRootFlags(fs)
		return func() error {
			if fs.NArg() != 1 || (fs.Arg(0) != "on" && fs.Arg(0) != "off") {
				return errUsage
			}
			root, rerr := rf.signer(st.ctx, st.c, x)
			if rerr != nil {
				return rerr
			}
			return appliedTo(x.stdout)(st.c.SetConfigAgreement(st.ctx, fs.Arg(0) == "on", root))
		}
	}
}

// adminNodeEntitlements is admin node entitlements [-root-key <file>] on|off (ADR-0052, question 179).
func adminNodeEntitlements(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		rf := addRootFlags(fs)
		return func() error {
			if fs.NArg() != 1 || (fs.Arg(0) != "on" && fs.Arg(0) != "off") {
				return errUsage
			}
			root, rerr := rf.signer(st.ctx, st.c, x)
			if rerr != nil {
				return rerr
			}
			return appliedTo(x.stdout)(st.c.SetEntitlements(st.ctx, fs.Arg(0) == "on", root))
		}
	}
}

// adminNodeRecommendation is admin node recommendation [-root-key <file>] apply.
func adminNodeRecommendation(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		rf := addRootFlags(fs)
		return func() error {
			if fs.NArg() != 1 || fs.Arg(0) != "apply" {
				return errUsage
			}
			root, rerr := rf.signer(st.ctx, st.c, x)
			if rerr != nil {
				return rerr
			}
			return appliedTo(x.stdout)(st.c.ApplyRecommendation(st.ctx, root))
		}
	}
}

// adminGroupCreate is admin group create.
func adminGroupCreate(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			ctx := st.ctx
			c := st.c
			stdout := x.stdout
			applied := appliedTo(stdout)
			args := fs.Args()
			if len(args) != 1 {
				return errUsage
			}
			id, err := c.NewID(ids.Group)
			if err != nil {
				return err
			}
			return applied(c.Submit(ctx, admin.Op(&raftv1.CreateGroup{Id: id, Name: args[0]})))
		}
	}
}

// adminGroupList is admin group list.
func adminGroupList(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			ctx := st.ctx
			c := st.c
			stdout := x.stdout
			args := fs.Args()
			if len(args) != 0 {
				return errUsage
			}
			gs, err := c.Groups(ctx)
			if err != nil {
				return err
			}
			if j := jsonResult(stdout); j != nil {
				j.set("groups", protoJSON(gs))
				return nil
			}
			t := newTable(stdout, "GROUP", "USERS", "DEVICES", "SERVER-NODES", "LIMITS")
			for _, g := range gs {
				limits := admin.GroupLimitsText(g) // plan 68 §4.1
				if limits == "" {
					limits = "-"
				}
				t.row(g.GetName(), dashList(g.GetUsers()), dashList(g.GetDevices()), dashList(g.GetNodes()), limits)
			}
			t.flush()
			return nil
		}
	}
}

// adminGroupMembers is admin group members.
func adminGroupMembers(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			ctx := st.ctx
			c := st.c
			stdout := x.stdout
			applied := appliedTo(stdout)
			args := fs.Args()
			// The users of the group (the complete list; none: no users). Each device of a user gets the group.
			if len(args) < 1 {
				return errUsage
			}
			op, err := c.GroupUsersOp(ctx, args[0], args[1:])
			if err != nil {
				return err
			}
			return applied(c.Submit(ctx, admin.Op(op)))
		}
	}
}

// adminUserCreate is admin user create.
func adminUserCreate(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		login := fs.String("login", "", "login of the new user (DNS label)")
		name := fs.String("name", "", "display name (default: the login)")
		roles := fs.String("roles", "", "roles, separated by commas ("+strings.Join(labels.RoleNames(), ", ")+")")
		return func() error {
			ctx := st.ctx
			c := st.c
			stdout := x.stdout
			if *login == "" || fs.NArg() != 0 {
				return errUsage
			}
			id, err := c.NewID(ids.User)
			if err != nil {
				return err
			}
			rev, err := c.Submit(ctx, admin.Op(admin.NewUser(id, *login, *name, splitList(*roles))))
			if err == nil {
				jsonChange(stdout, map[string]any{"state": "applied", "revision": rev})
				fmt.Fprintf(stdout, "Applied: revision %d. Invite the user with: magrathea admin token create -user %s\n", rev, *login)
			}
			return err
		}
	}
}

// adminUserList is admin user list.
func adminUserList(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		removed := fs.Bool("removed", false, "also the removed users")
		return func() error {
			ctx := st.ctx
			c := st.c
			stdout := x.stdout
			list := c.Users
			if *removed {
				list = c.AllUsers
			}
			users, err := list(ctx)
			if err != nil {
				return err
			}
			if j := jsonResult(stdout); j != nil {
				j.set("users", protoJSON(users))
				return nil
			}
			t := newTable(stdout, "LOGIN", "STATE", "ROLES", "DEVICES", "CONFIRMATION", "NAME")
			defer t.flush()
			for _, u := range users {
				roles := strings.ReplaceAll(admin.RolesText(u, ","), " ", "") // plan 47 §7: admin(lapsed)
				if roles == "" {
					roles = "-"
				}
				state := u.GetState()
				if u.GetRemovedMs() > 0 {
					state = "removed " + time.UnixMilli(u.GetRemovedMs()).Local().Format(time.DateOnly) + " (" + u.GetId() + ")"
				}
				idp := ""
				if u.GetIdp() != "" {
					idp = fmt.Sprintf(" (IdP %s: %s", u.GetIdp(), textsafe.Clean(u.GetIdpKey()))
					if ms := u.GetIdpSeenAtMs(); ms > 0 {
						idp += ", last login at the IdP " + localTime(time.UnixMilli(ms))
					}
					if l := u.GetIdpLapse(); l != "" {
						idp += ", lapsed: " + l
					}
					idp += ")"
				}
				confirm := "-" // plan 68 §5 (USE-14): the effective confirmation limit of the user devices and its layer
				if l := u.GetEffectiveConfirmLayer(); l != "" {
					confirm = admin.LimitText(u.GetEffectiveConfirmMs()) + " (" + l + ")"
				}
				devices := admin.UserDevicesText(u) // release 0.57 (plan 70 §10a)
				if devices == "" {
					devices = "-"
				}
				t.row(u.GetLogin(), state, roles, devices, confirm, strings.TrimSpace(textsafe.Clean(u.GetDisplayName())+idp))
			}
			return nil
		}
	}
}

// adminUserRoles is admin user roles, user disable, user enable, user remove.
func adminUserRoles(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			ctx := st.ctx
			c := st.c
			stdout := x.stdout
			applied := appliedTo(stdout)
			args := fs.Args()
			if len(args) < 1 || (verb != "roles" && len(args) != 1) {
				return errUsage
			}
			uid, err := c.UserID(ctx, args[0])
			if err != nil {
				return err
			}
			switch verb {
			case "roles":
				return applied(c.Submit(ctx, admin.Op(&raftv1.SetUserRoles{UserId: uid, Roles: args[1:]})))
			case "disable":
				return applied(c.Submit(ctx, admin.Op(&raftv1.SetUserState{UserId: uid, State: "disabled"})))
			case "remove": // question 176: a tombstone; the login is free again
				return applied(c.Submit(ctx, admin.Op(&raftv1.RemoveUser{UserId: uid})))
			}
			return applied(c.Submit(ctx, admin.Op(&raftv1.SetUserState{UserId: uid, State: "active"})))
		}
	}
}

// adminDeviceList is admin device list.
func adminDeviceList(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		stateFlag := fs.String("state", "current", "only the devices in this state: "+
			strings.Join(admin.DeviceStateFilters, ", ")+" (current: all but the revoked devices)")
		owner := fs.String("owner", "", "only the devices of this owner: a login, or profile:<name>")
		group := fs.String("group", "", "only the devices in this group (a group of the owner or of the device)")
		name := fs.String("name", "", "only the devices whose name starts with this text")
		return func() error {
			state, err := admin.ParseDeviceStateFilter(*stateFlag)
			if err != nil {
				return err
			}
			if fs.NArg() != 0 {
				return errUsage
			}
			ctx := st.ctx
			c := st.c
			devices, err := c.Hosts(ctx)
			if err != nil {
				return err
			}
			f := admin.DeviceFilter{State: state, Owner: *owner, Group: *group, Name: *name}
			if strings.HasPrefix(*owner, "profile:") {
				ps, err := c.Profiles(ctx)
				if err != nil {
					return err
				}
				f.ResolveProfile(ps)
			}
			all := f
			all.State = "all"
			hidden := 0
			var shown []*apiv1.Device
			for _, d := range devices {
				if !f.Match(d) {
					if state == "current" && all.Match(d) {
						hidden++ // a revoked device
					}
					continue
				}
				shown = append(shown, d)
			}
			// Plan 61 §10: the identities of the services of devices, after the devices (the kind service). They
			// have no owner: -owner hides them.
			v, err := c.DeviceServices(ctx, false)
			ids, err := admin.ServiceIdentitiesOf(v, err, state)
			if err != nil {
				return err
			}
			ids = slices.DeleteFunc(ids, func(i admin.ServiceIdentity) bool {
				return *owner != "" || !strings.HasPrefix(i.Name, *name) || *group != "" && !slices.Contains(i.Groups, *group)
			})
			if j := jsonResult(x.stdout); j != nil {
				j.set("devices", protoJSON(shown))
				j.set("service_identities", append([]admin.ServiceIdentity{}, ids...))
				return nil
			}
			t := newTable(x.stdout, "NAME", "STATE", "ADDRESS", "CODE", "OWNER", "GROUPS", "NOTES")
			for _, d := range shown {
				t.row(d.GetName(), admin.DeviceStateName(d.GetState()), d.GetIp4(), d.GetVerificationCode(), d.GetOwner(),
					strings.Join(d.GetGroups(), ","), strings.TrimSpace(deviceNotes(d, time.Now())))
			}
			for _, i := range ids {
				t.row(i.Name, i.State, i.IP4, "-", i.Host, strings.Join(i.Groups, ","), "("+i.StateText()+")")
			}
			t.flush()
			if hidden > 0 {
				fmt.Fprintf(x.stderr, "(%d revoked devices not shown: -state all)\n", hidden)
			}
			return nil
		}
	}
}

// deviceNotes are the notes of a line of admin device list: the kind, the settings, the state and the presence.
func deviceNotes(d *apiv1.Device, now time.Time) string {
	custom := ""
	if d.GetServerNode() { // plan 26: a host of the kind node
		custom = "  (server node"
		if ms := d.GetOperationalNotAfterMs(); ms > 0 {
			custom += ", certificate until " + time.UnixMilli(ms).Local().Format(time.DateOnly)
		}
		custom += ")"
	}
	if d.GetCustomSettings() {
		custom += "  (custom settings)" // the posture report (plans/24)
	}
	if t := admin.K8sServiceText(d); t != "" { // release 0.47 (plan 56): the kind service
		custom += "  (" + t + ")"
	}
	if t := admin.WorkloadInstanceText(d); t != "" { // plan 73
		custom += "  (" + t + ")"
	}
	if d.GetUnmanagedLifetimeMs() > 0 { // plans/25
		custom += "  (unmanaged"
		if ms := d.GetOperationalNotAfterMs(); ms > 0 {
			custom += ", valid until " + time.UnixMilli(ms).Local().Format(time.DateOnly)
		}
		custom += ")"
	}
	if ms := d.GetRestrictedUntilMs(); ms > 0 { // auto-restricted (release 0.17): approve promotes it
		custom += "  (restricted until " + localTime(time.UnixMilli(ms)) + "; approve: promote)"
	}
	if t := admin.RestrictionText(d); t != "" { // plan 79 §4.10: the causes of a restriction
		custom += "  (" + t + ")"
	}
	if p := admin.PresenceText(d, now); p != "" { // release 0.19 (plan 33)
		custom += "  (" + p + ")"
	}
	if v := d.GetAgentVersion(); v != "" {
		custom += "  (agent " + v + ")"
	}
	if k := admin.WeakKeyText(d); k != "" { // ADR-0062, S-66: only the weaker protections
		custom += "  (keys: " + k + ")"
	}
	if k := admin.KillSwitchText(d); k != "" { // release 0.35 (plan 28): Android, not complete
		custom += "  (kill switch: " + k + ")"
	}
	if f := admin.HostFirewallText(d); f != "" { // release 0.41 (plan 54): a gateway or an exit node
		custom += "  (firewall: " + f + ")"
	}
	if o := admin.RouteOverlapText(d.GetRouteOverlaps()); o != "" { // questions 534, 535
		custom += "  (" + o + ")"
	}
	if d.GetOidcUnconfirmed() { // S-16 (release 0.24)
		custom += "  (OIDC device: the roles wait for device confirm-oidc)"
	}
	custom += idleText(d, now) // release 0.28 (plan 35)
	return custom
}

// adminDeviceApprove is admin device approve, device suspend, device activate, device reject, device groups.
func adminDeviceApprove(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		code := fs.String("code", "", "approve: the verification code that you compared with the person (the network can require it)")
		if verb != "approve" {
			showOnly(fs)
		}
		return func() error {
			ctx := st.ctx
			c := st.c
			stdout := x.stdout
			applied := appliedTo(stdout)
			args := fs.Args()
			if len(args) < 1 || (verb != "groups" && len(args) != 1) {
				return errUsage
			}
			d, err := c.Device(ctx, args[0])
			if err != nil {
				return err
			}
			switch verb {
			case "approve":
				op := &raftv1.ApproveDevice{DeviceId: d.GetId()}
				// Plan 47 §7.5: the attestation of the approval, when the network requires it. S-220: only for a
				// device that waits (pending or quarantined); the promotion of an auto-restricted device has no code.
				st := d.GetState()
				if d.GetRestrictedUntilMs() > 0 || (st != apiv1.DeviceState_DEVICE_STATE_PENDING &&
					st != apiv1.DeviceState_DEVICE_STATE_QUARANTINED) {
					return applied(c.Submit(ctx, admin.Op(op)))
				}
				if att, err := c.ApprovalAttestation(ctx); err != nil {
					return err
				} else if att != nil {
					fmt.Fprintf(stdout, "%s\n%s\n", cleanLines(att.GetTitle()), cleanLines(att.GetText()))
					if *code == "" {
						return errors.New("the network requires the verification code: compare it with the person, then " +
							"magrathea admin device approve -code <code> " + args[0])
					}
					op.AttestationHash, op.VerificationCode = att.GetHash(), statemodel.NormalCode(*code)
				}
				return applied(c.Submit(ctx, admin.Op(op)))
			case "reject": // plan 67 B10 (question 579): the word of the TUI and the web GUI for a waiting device
				if !labels.Waiting(d.GetState()) {
					return fmt.Errorf("%s is %s: reject only a waiting device (pending or quarantined); an approved "+
						"device: device revoke", d.GetName(), labels.State(d.GetState()))
				}
				return applied(c.Submit(ctx, admin.Op(&raftv1.SetDeviceState{DeviceId: d.GetId(), State: "revoked"})))
			case "confirm-oidc": // S-16
				return applied(c.Submit(ctx, admin.Op(&raftv1.ConfirmOidcDevice{DeviceId: d.GetId()})))
			case "groups":
				var gids []string
				for _, g := range args[1:] {
					id, err := c.GroupID(ctx, g)
					if err != nil {
						return err
					}
					gids = append(gids, id)
				}
				return applied(c.Submit(ctx, admin.Op(&raftv1.SetDeviceGroups{DeviceId: d.GetId(), GroupIds: gids})))
			}
			state := map[string]string{"suspend": "suspended", "activate": "active", "revoke": "revoked"}[verb]
			return applied(c.Submit(ctx, admin.Op(&raftv1.SetDeviceState{DeviceId: d.GetId(), State: state})))
		}
	}
}

// adminDeviceSettings is admin device setting: auto-restricted and the expiry of pending devices (release 0.17,
// plans/29); a flag that is not given keeps its value.
func adminDeviceSettings(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		restricted := fs.String("restricted", "", "the period of auto-restricted (for example 7d; 1h to 90d)")
		expiry := fs.String("pending-expiry", "", "a pending or quarantined device is revoked after this time (for example 30d)")
		forUsers := fs.String("restricted-for-users", "", "on: add device of a user without a role makes an auto-restricted device")
		return func() error {
			if fs.NArg() != 0 {
				return errUsage
			}
			cur, err := st.c.Nodes(st.ctx)
			if err != nil {
				return err
			}
			op := &raftv1.SetDeviceLifecycle{RestrictedMs: cur.GetRestrictedMs(), PendingExpiryMs: cur.GetPendingExpiryMs(),
				RestrictedForUsers: cur.GetRestrictedForUsers()}
			if *restricted == "" && *expiry == "" && *forUsers == "" {
				fmt.Fprintf(x.stdout, "auto-restricted: %s; pending expiry: %s; restricted for users: %s\n",
					time.Duration(op.RestrictedMs)*time.Millisecond, time.Duration(op.PendingExpiryMs)*time.Millisecond,
					map[bool]string{true: "on", false: "off"}[op.RestrictedForUsers])
				return nil
			}
			if *restricted != "" {
				d, err := parseDays(*restricted)
				if err != nil {
					return err
				}
				op.RestrictedMs = d.Milliseconds()
			}
			if *expiry != "" {
				d, err := parseDays(*expiry)
				if err != nil {
					return err
				}
				op.PendingExpiryMs = d.Milliseconds()
			}
			switch *forUsers {
			case "":
			case "on", "off":
				op.RestrictedForUsers = *forUsers == "on"
			default:
				return errUsage
			}
			return appliedTo(x.stdout)(st.c.Submit(st.ctx, admin.Op(op)))
		}
	}
}

// adminDeviceRename is admin device rename.
func adminDeviceRename(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			ctx := st.ctx
			c := st.c
			stdout := x.stdout
			applied := appliedTo(stdout)
			args := fs.Args()
			if len(args) != 2 {
				return errUsage
			}
			d, err := c.Device(ctx, args[0])
			if err != nil {
				return err
			}
			return applied(c.Submit(ctx, admin.Op(&raftv1.RenameDevice{DeviceId: d.GetId(), Name: args[1]})))
		}
	}
}

// adminRolloutStatus is admin rollout status.
func adminRolloutStatus(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			ctx := st.ctx
			c := st.c
			stdout := x.stdout
			r, err := c.Rollout(ctx)
			if err != nil {
				return err
			}
			if r.GetStartIndex() == 0 {
				fmt.Fprintln(stdout, "No staged rollout.")
				return nil
			}
			fmt.Fprintf(stdout, "Revision %d: %s, started %s ago; %d hosts wait. %s\n", r.GetRevision(), r.GetState(),
				time.Since(time.UnixMilli(r.GetStartedMs())).Round(time.Second), r.GetHeld(), r.GetReason())
			for _, cn := range r.GetCanaries() {
				fmt.Fprintf(stdout, "  canary %-20s %s\n", cn.GetName(), cn.GetState())
			}
			return nil
		}
	}
}

// adminRolloutContinue is admin rollout continue.
func adminRolloutContinue(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			ctx := st.ctx
			c := st.c
			stdout := x.stdout
			applied := appliedTo(stdout)
			return applied(c.ContinueRollout(ctx))
		}
	}
}

// adminAuditList is admin audit list.
func adminAuditList(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		since := durationFlag(fs, "since", 24*time.Hour, "events of this time span")
		return func() error {
			ctx := st.ctx
			c := st.c
			stdout := x.stdout
			if fs.NArg() != 0 {
				return errUsage
			}
			events, err := c.AuditEvents(ctx, c.Now().Add(-*since))
			if err != nil {
				return err
			}
			for _, e := range events {
				// Text of other parties: no control characters for the terminal (F32 of the security review).
				fmt.Fprintf(stdout, "%s %-22s %-30s %-30s %s\n", localTime(time.UnixMilli(e.GetTimeMs())),
					textsafe.Clean(e.GetAction()), textsafe.Clean(e.GetActor()), textsafe.Clean(e.GetTarget()),
					textsafe.Clean(e.GetDetailsJson()))
			}
			// The hash chain (F22): a changed, removed or inserted event breaks it.
			chained, links, err := admin.CheckAuditChain(events)
			if err != nil {
				return fmt.Errorf("WARNING: the hash chain of the audit log is broken: %w", err)
			}
			if chained > 0 {
				fmt.Fprintf(stdout, "Hash chain: %d events, %d links checked\n", chained, links)
			}
			return nil
		}
	}
}

// adminAuditRetention is admin audit retention (F22, F36 of the security review).
func adminAuditRetention(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			days, err := strconv.Atoi(fs.Arg(0))
			if fs.NArg() != 1 || err != nil {
				return errUsage
			}
			if days < 30 {
				return errors.New("the retention of the audit log is at least 30 days")
			}
			return appliedTo(x.stdout)(st.c.Submit(st.ctx, admin.Op(&raftv1.SetAuditRetention{
				RetentionMs: int64(days) * 24 * time.Hour.Milliseconds()})))
		}
	}
}

// adminBackup is admin backup (ADR-0046).
func adminBackup(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		out := fs.String("out", "", "the `file` of the encrypted backup (it must not exist)")
		return func() error {
			if fs.NArg() != 0 || *out == "" {
				return errUsage
			}
			r, err := st.c.Backup(st.ctx)
			if err != nil {
				return err
			}
			f, err := os.OpenFile(*out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err != nil {
				return err
			}
			if err := privfile.Restrict(*out); err != nil { // S-386: the mode is no protection on Windows
				f.Close()
				return err
			}
			if _, err := f.Write(r.GetBackup()); err != nil {
				f.Close()
				return err
			}
			if err := f.Close(); err != nil {
				return err
			}
			fmt.Fprintf(x.stdout, "Wrote %s: the state up to entry %d (checkpoint %d) of node %s, encrypted to the backup "+
				"recipients.\nA restore: magrathea server recover -from-backup %s on a new host.\n", *out, r.GetLastIndex(),
				r.GetCheckpointIndex(), r.GetNodeId(), filepath.Base(*out))
			return nil
		}
	}
}

// adminBackupRecipients is admin backup recipients (operation 47).
func adminBackupRecipients(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			if fs.NArg() == 0 {
				return errUsage
			}
			return appliedTo(x.stdout)(st.c.SetBackupRecipients(st.ctx, fs.Args()))
		}
	}
}

// adminTokenShow is admin token show.
func adminTokenShow(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		qr := fs.Bool("qr", false, "also show the invitation as a QR code")
		return func() error {
			ctx := st.ctx
			c := st.c
			stdout := x.stdout
			args := fs.Args()
			// The join text of a token whose value is on this device (an MCP proposal, plans/22).
			if len(args) != 1 {
				return errUsage
			}
			text, err := c.JoinTextFor(ctx, args[0])
			if err != nil {
				return err
			}
			fmt.Fprintln(secretWriter(stdout), text)
			if *qr {
				content, err := joindesc.Invitation(text, edgeURL(ctx, c))
				if err != nil {
					return err
				}
				if content != text {
					fmt.Fprintln(secretWriter(stdout), content)
				}
				return showInvitation(secretWriter(stdout), content, true, true)
			}
			return nil
		}
	}
}

// adminAuthShow is admin auth show.
func adminAuthShow(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			ctx := st.ctx
			c := st.c
			stdout := x.stdout
			who, err := c.WhoAmI(ctx)
			if err != nil {
				return err
			}
			each := "off"
			if who.GetStepUpEachChange() {
				each = "on"
			}
			fmt.Fprintf(stdout, "Methods: %s\nStep-up for critical changes: %s\nStep-up for each change set: %s\n",
				strings.Join(who.GetAuthMethods(), " "), who.GetStepUpCritical(), each)
			if who.GetRecommendPasskeyStepUp() {
				fmt.Fprintln(stdout, "Each owner and admin has a passkey: magrathea admin auth step-up-critical webauthn")
			}
			if who.GetRecommendEachChange() {
				fmt.Fprintln(stdout, "Two or more owners and admins: the recommended setup is a step-up for each change set: "+
					"magrathea admin auth step-up-each-change on (doc/admin/users.md)")
			}
			return nil
		}
	}
}

// adminAuthMethods is admin auth methods.
func adminAuthMethods(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			ctx := st.ctx
			c := st.c
			stdout := x.stdout
			applied := appliedTo(stdout)
			args := fs.Args()
			// plans/13: password and totp stay on (question 140); critical.
			if len(args) == 0 {
				return errUsage
			}
			return applied(c.Submit(ctx, admin.Op(&raftv1.SetAuthMethods{Methods: args})))
		}
	}
}

// adminAuthStepUpCritical is admin auth step-up-critical.
func adminAuthStepUpCritical(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			ctx := st.ctx
			c := st.c
			stdout := x.stdout
			applied := appliedTo(stdout)
			args := fs.Args()
			// question 133; critical.
			if len(args) != 1 || (args[0] != "any" && args[0] != "webauthn" && args[0] != "webauthn-high") {
				return errUsage
			}
			return applied(c.Submit(ctx, admin.Op(&raftv1.SetStepUpCritical{Policy: args[0]})))
		}
	}
}

// adminAuthStepUpEachChange is admin auth step-up-each-change.
func adminAuthStepUpEachChange(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			ctx := st.ctx
			c := st.c
			stdout := x.stdout
			applied := appliedTo(stdout)
			args := fs.Args()
			// question 141; critical.
			if len(args) != 1 || (args[0] != "on" && args[0] != "off") {
				return errUsage
			}
			return applied(c.Submit(ctx, admin.Op(&raftv1.SetStepUpEachChange{Enabled: args[0] == "on"})))
		}
	}
}

// adminNodeRouting is admin node routing.
func adminNodeRouting(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			ctx := st.ctx
			c := st.c
			stdout := x.stdout
			applied := appliedTo(stdout)
			args := fs.Args()
			// The gate: server nodes can be gateways and exit nodes (plan 27, ADR-0038); on is critical.
			if len(args) != 1 || (args[0] != "on" && args[0] != "off") {
				return errUsage
			}
			return applied(c.Submit(ctx, admin.Op(&raftv1.SetNodeRouting{Enabled: args[0] == "on"})))
		}
	}
}

// adminNodeEndpoints is admin node endpoints (plan 31, question 172).
func adminNodeEndpoints(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		hosts := fs.String("endpoint", "", "the new public `hosts` of the node (names or addresses, separated by commas)")
		nebulaPort := fs.Int("nebula-port", 0, "the UDP `port` of Nebula (default: the port of the current endpoints)")
		apiPort := fs.Int("api-port", 0, "the TCP `port` of the API (default: the port of the current endpoints)")
		overlap := durationFlag(fs, "overlap", 7*24*time.Hour, "the time in which the hosts keep the old endpoints too")
		rf := addRootFlags(fs)
		return func() error {
			if fs.NArg() != 1 || *hosts == "" {
				return errUsage
			}
			id, err := nodeID(st.ctx, st.c, fs.Arg(0))
			if err != nil {
				return err
			}
			var list []string
			for _, h := range strings.Split(*hosts, ",") {
				if h = strings.TrimSpace(h); h != "" {
					list = append(list, h)
				}
			}
			if err := checkEndpointHosts(list); err != nil { // S-154 (SR-2026-12-05b)
				return err
			}
			eps, api, err := st.c.EndpointsOfHosts(st.ctx, id, list, *nebulaPort, *apiPort)
			if err != nil {
				return err
			}
			root, err := rf.signer(st.ctx, st.c, x)
			if err != nil {
				return err
			}
			fmt.Fprintf(x.stdout, "New endpoints of %s: %s (API %s); the old ones stay for %s.\n", fs.Arg(0),
				strings.Join(eps, " "), strings.Join(api, " "), *overlap)
			return appliedTo(x.stdout)(st.c.SetNodeEndpoints(st.ctx, id, eps, api, *overlap, root))
		}
	}
}

// adminNodeRelay is admin node relay (ADR-0051).
func adminNodeRelay(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			args := fs.Args()
			if len(args) != 2 || (args[1] != "on" && args[1] != "off") {
				return errUsage
			}
			id, err := nodeID(st.ctx, st.c, args[0])
			if err != nil {
				return err
			}
			return appliedTo(x.stdout)(st.c.Submit(st.ctx, admin.Op(&raftv1.SetNodeRelay{NodeId: id, Relay: args[1] == "on"})))
		}
	}
}

// adminNodeStrictOutbound is admin node strict-outbound.
func adminNodeStrictOutbound(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			ctx := st.ctx
			c := st.c
			stdout := x.stdout
			applied := appliedTo(stdout)
			args := fs.Args()
			// Outbound rules only from the inbound rules of the peers (plan 26, question 119; as the profile flag, 02).
			if len(args) != 2 || (args[1] != "on" && args[1] != "off") {
				return errUsage
			}
			id, err := nodeID(ctx, c, args[0])
			if err != nil {
				return err
			}
			return applied(c.Submit(ctx, admin.Op(&raftv1.SetNodeStrictOutbound{NodeId: id, Strict: args[1] == "on"})))
		}
	}
}

// adminNodeGroups is admin node groups.
func adminNodeGroups(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			ctx := st.ctx
			c := st.c
			stdout := x.stdout
			applied := appliedTo(stdout)
			args := fs.Args()
			// The groups of a server node (plan 26, ADR-0037): the complete list. A grant on a node is high.
			if len(args) < 1 {
				return errUsage
			}
			id, err := nodeID(ctx, c, args[0])
			if err != nil {
				return err
			}
			op := &raftv1.SetNodeGroups{NodeId: id}
			for _, g := range args[1:] {
				id, err := c.GroupID(ctx, g)
				if err != nil {
					return err
				}
				op.GroupIds = append(op.GroupIds, id)
			}
			return applied(c.Submit(ctx, admin.Op(op)))
		}
	}
}

// adminNodeList is admin node list.
func adminNodeList(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			ctx := st.ctx
			c := st.c
			stdout := x.stdout
			nodes, err := c.Nodes(ctx)
			if err != nil {
				return err
			}
			fmt.Fprintf(stdout, "Network fingerprint %s\nManifest version %d, offline root: %v (answered by %s)\n",
				nodes.GetFingerprint(), nodes.GetManifestVersion(), nodes.GetOfflineRoot(), nodes.GetAnsweredBy())
			fmt.Fprintf(stdout, "Voter management %s, target %d\n", nodes.GetVoterManagement(), nodes.GetVoterTarget())
			fmt.Fprintf(stdout, "Gateways and exit nodes on server nodes: %s\n", map[bool]string{true: "on", false: "off"}[nodes.GetNodeRouting()])
			limit := "the outage budget of the profile"
			switch ms := nodes.GetMaxReplicaStalenessMs(); {
			case ms < 0:
				limit = "off"
			case ms > 0:
				limit = (time.Duration(ms) * time.Millisecond).String()
			}
			fmt.Fprintf(stdout, "Max replica staleness: %s (this node: %s)\n", limit,
				(time.Duration(nodes.GetStalenessMs()) * time.Millisecond).Round(time.Second))
			for _, w := range nodes.GetWarnings() {
				fmt.Fprintf(stdout, "Warning: %s\n", w)
			}
			for _, a := range nodes.GetIssueAnomalies() {
				fmt.Fprintf(stdout, "Certificate anomaly: %s\n", a)
			}
			if r := nodes.GetRecommendation(); r != nil {
				fmt.Fprintf(stdout, "Recommendation: promote %s (%s): magrathea admin node recommendation apply\n",
					r.GetPromote(), r.GetReason())
			}
			for _, n := range nodes.GetNodes() {
				leader := ""
				if n.GetLeader() {
					leader = "leader"
				}
				version := n.GetVersion()
				if version == "" {
					version = "-"
				}
				creds := ""
				if n.GetCredentials() {
					creds = "credentials"
				}
				strict := ""
				if n.GetStrictOutbound() {
					strict = "  strict outbound"
				}
				if n.GetRelay() {
					strict += "  relay"
				}
				// The CAs (ADR-0047): the current one, the next one during a rotation, a new one that waits.
				ca := "CA until " + msDate(n.GetCaNotAfterMs())
				if n.GetNextCaNotAfterMs() > 0 {
					ca += ", next CA until " + msDate(n.GetNextCaNotAfterMs())
				}
				if len(n.GetProposedCa()) > 0 {
					ca += ", a new CA waits for signatures"
				}
				// The node keys (F11c).
				ca += ", keys from " + msDate(n.GetKeysSinceMs())
				switch {
				case n.GetProposedKeys() != nil:
					ca += ", new keys wait for signatures"
				case n.GetKeysRequested():
					ca += ", new keys requested"
				}
				fmt.Fprintf(stdout, "%-12s %-9s raft %-9s %-15s %-10s %-11s %-7s %s  groups %s%s  %s\n", n.GetName(), n.GetRole(),
					n.GetRaft(), n.GetIp4(), version, creds, leader, strings.Join(n.GetApiEndpoints(), " "), dashList(n.GetGroups()),
					strict, ca)
			}
			return nil
		}
	}
}

// msDate is the UTC date of a time in Unix ms ("-" for 0).
func msDate(ms int64) string {
	if ms == 0 {
		return "-"
	}
	return time.UnixMilli(ms).UTC().Format(time.DateOnly)
}

// adminNodeAdd is admin node add.
func adminNodeAdd(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		voter := fs.Bool("voter", false, "add the node as a voter")
		nonvoter := fs.Bool("nonvoter", false, "add the node as a non-voter (default: a voter until the voter target, then a non-voter)")
		rf := addRootFlags(fs)
		return func() error {
			ctx := st.ctx
			c := st.c
			stdout := x.stdout
			applied := appliedTo(stdout)
			if fs.NArg() != 1 {
				return errUsage
			}
			text, err := os.ReadFile(fs.Arg(0))
			if err != nil {
				return err
			}
			root, rerr := rf.signer(st.ctx, st.c, x)
			if rerr != nil {
				return rerr
			}
			role := "" // the voter target decides (question 96)
			switch {
			case *voter && *nonvoter:
				return errUsage
			case *voter:
				role = "voter"
			case *nonvoter:
				role = "nonvoter"
			}
			err = applied(c.AddNode(ctx, string(text), role, root))
			if err == nil {
				fmt.Fprintln(stdout, "On the new host, complete the join: magrathea-server-join complete -fingerprint "+
					"<network fingerprint> https://<this node>:<api port> (magrathea admin node list shows the fingerprint)")
			}
			return err
		}
	}
}

// adminNodeSettings is admin node setting.
func adminNodeSettings(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		management := fs.String("management", "", "manual or automatic")
		target := fs.Uint("target", 0, "the voter target: 3 or 5")
		staleness := fs.String("max-staleness", "", "max_replica_staleness: budget (the outage budget of the profile), off, or a duration (at least 1h)")
		otlp := fs.String("otlp", "", "the OTLP/HTTP endpoint of the server nodes (https://…; off: none) for their logs and traces")
		return func() error {
			ctx := st.ctx
			c := st.c
			stdout := x.stdout
			applied := appliedTo(stdout)
			if fs.NArg() != 0 {
				return errUsage
			}
			if *staleness != "" {
				if err := applied(c.SetReplicaStaleness(ctx, *staleness)); err != nil || (*management == "" && *target == 0 && *otlp == "") {
					return err
				}
			}
			if *otlp != "" {
				endpoint := *otlp
				if endpoint == "off" {
					endpoint = ""
				}
				if err := applied(c.SetTelemetryExport(ctx, endpoint)); err != nil || (*management == "" && *target == 0) {
					return err
				}
			}
			return applied(c.SetVoterSettings(ctx, *management, uint32(*target)))
		}
	}
}

// adminNodeCredentials is admin node credentials [-root-key <file>] <name> on|off.
func adminNodeCredentials(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		rf := addRootFlags(fs)
		return func() error {
			args := fs.Args()
			if len(args) != 2 || (args[1] != "on" && args[1] != "off") {
				return errUsage
			}
			root, rerr := rf.signer(st.ctx, st.c, x)
			if rerr != nil {
				return rerr
			}
			return appliedTo(x.stdout)(st.c.SetNodeCredentials(st.ctx, args[0], args[1] == "on", root))
		}
	}
}

// adminNodeCredentialRoles is admin node credential-roles [-root-key <file>] (S-10, release 0.26, ADR-0058).
func adminNodeCredentialRoles(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		rf := addRootFlags(fs)
		return func() error {
			if fs.NArg() != 0 {
				return errUsage
			}
			root, rerr := rf.signer(st.ctx, st.c, x)
			if rerr != nil {
				return rerr
			}
			op, names, err := st.c.CredentialRolesOp(st.ctx, root)
			if err != nil {
				return err
			}
			fmt.Fprintf(x.stdout, "The credential nodes in the manifest: %s\n", strings.Join(names, " "))
			return appliedTo(x.stdout)(st.c.SubmitNodeOp(st.ctx, op))
		}
	}
}

// adminNodePromote is admin node promote, node demote, node remove, node rotate-ca.
func adminNodePromote(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		rf := addRootFlags(fs)
		return func() error {
			ctx := st.ctx
			c := st.c
			stdout := x.stdout
			applied := appliedTo(stdout)
			if fs.NArg() != 1 {
				return errUsage
			}
			root, rerr := rf.signer(st.ctx, st.c, x)
			if rerr != nil {
				return rerr
			}
			switch verb {
			case "promote":
				return applied(c.SetNodeRole(ctx, fs.Arg(0), "voter", root))
			case "demote":
				return applied(c.SetNodeRole(ctx, fs.Arg(0), "nonvoter", root))
			case "rotate-ca":
				return applied(c.RotateCA(ctx, fs.Arg(0), root))
			case "rotate-keys":
				rev, signed, err := c.RotateKeys(ctx, fs.Arg(0), root)
				if err == nil && !signed {
					fmt.Fprintln(stdout, "The node makes new keys and proposes them. With an offline root, run the command "+
						"again with the root key when node list shows that they wait.")
				}
				return applied(rev, err)
			}
			err := applied(c.RemoveNode(ctx, fs.Arg(0), root))

			if err == nil {
				fmt.Fprintln(stdout, "Stop the removed node and remove its data directory. Devices with a certificate of its CA "+
					"renew at another node.")
			}
			return err
		}
	}
}

// adminPolicyShow is admin policy show.
func adminPolicyShow(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			ctx := st.ctx
			c := st.c
			stdout := x.stdout
			p, err := c.Policy(ctx)
			if err == nil {
				fmt.Fprintf(stdout, "# revision %d\n%s", p.GetRevision(), p.GetText())
			}
			return err
		}
	}
}

func tokenCreate(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	profile := fs.String("profile", "", "profile of the new devices")
	user := fs.String("user", "", "login of the owner of the new device")
	mode := fs.String("mode", "auto", "approval mode: auto, auto-restricted, holding or approval")
	uses := fs.Uint("uses", 1, "number of devices (0: no limit)")
	valid := durationFlag(fs, "valid", 24*time.Hour, "validity of the token")
	out := fs.String("out", "", "write the join file (MGJ1 text) to this `file`")
	ip4 := fs.String("ip4", "", "a fixed overlay `address` for the device (the token must be single-use)")
	replace := fs.String("replace", "", "the `device` (name or ID) that the new device replaces")
	qr := fs.Bool("qr", false, "also show the invitation as a QR code (the join link with an edge, else MGJ1)")
	return func() error {
		ctx := st.ctx
		c := st.c
		stdout := x.stdout
		if *replace != "" {
			if *profile != "" || *user != "" || *ip4 != "" || *uses != 1 {
				return errUsage
			}
		} else if (*profile == "") == (*user == "") {
			return errUsage
		}
		if *uses > math.MaxUint32 { // S-21: uint32(*uses) would wrap, for example to 0 (no limit)
			return fmt.Errorf("-uses %d: at most %d", *uses, uint32(math.MaxUint32))
		}
		value, err := joindesc.NewToken(rand.Reader)
		if err != nil {
			return err
		}
		id, err := c.NewID(ids.Token)
		if err != nil {
			return err
		}
		h := sha256.Sum256([]byte(value))
		t := &raftv1.CreateToken{Id: id, Hash: h[:], ApprovalMode: *mode, MaxUses: uint32(*uses),
			ExpiresMs: time.Now().Add(*valid).UnixMilli(), ProofPubkey: joindesc.TokenProofKey(value).Public().Key, Ip4: *ip4}
		var revoke *raftv1.SetDeviceState
		switch {
		case *replace != "":
			old, err := c.ReplacedDevice(ctx, *replace)
			if err != nil {
				return err
			}
			t.ReplacesDeviceId = old.GetId()
			if old.GetState() != apiv1.DeviceState_DEVICE_STATE_REVOKED {
				revoke = &raftv1.SetDeviceState{DeviceId: old.GetId(), State: "revoked"}
				fmt.Fprintf(stdout, "Device %s is revoked in the same change set.\n", old.GetName())
			}
		case *profile != "":
			p, err := c.Profile(ctx, *profile)
			if err != nil {
				return err
			}
			if p == nil {
				return fmt.Errorf("no profile %q (make it with: magrathea admin profile put -name %s)", *profile, *profile)
			}
			t.Kind, t.ProfileId = "profile", p.GetId()
		default:
			if t.UserId, err = c.UserID(ctx, *user); err != nil {
				return err
			}
			t.Kind = "user"
		}
		ops := []*raftv1.Operation{admin.Op(t)}
		if revoke != nil {
			ops = []*raftv1.Operation{admin.Op(revoke), admin.Op(t)}
		}
		if _, err := c.Submit(ctx, ops...); err != nil {
			return err
		}
		text, waits, err := c.JoinDescriptorWait(ctx, value)
		if err != nil {
			return err
		}
		if waits != "" {
			fmt.Fprintf(stdout, "The address %s is in the IP pool lease of the server node %s: the node gives it back "+
				"some seconds after it reads the token, when it is reachable. A join before that is refused; try again.\n",
				*ip4, waits)
		}
		if *out != "" {
			if err := generation.WriteFileAtomic(*out, []byte(text+"\n"), 0o600); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "Join file: %s\n", *out)
		}
		fmt.Fprintln(secretWriter(stdout), text)
		if *qr {
			content, err := joindesc.Invitation(text, edgeURL(ctx, c))
			if err != nil {
				return err
			}
			if content != text {
				fmt.Fprintln(secretWriter(stdout), content)
			}
			return showInvitation(secretWriter(stdout), content, true, true)
		}
		return nil
	}
}

// profileList is admin profile list (plan 67 B22, CLI-04): the values that profile put changes, and the number of the
// devices of each profile that are not revoked.
func profileList(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func() error {
		if fs.NArg() != 0 {
			return errUsage
		}
		ps, err := st.c.Profiles(st.ctx)
		if err != nil {
			return err
		}
		ds, err := st.c.Hosts(st.ctx)
		if err != nil {
			return err
		}
		devices := map[string]int{} // by the ID of the profile: the owner of its devices is profile:<ID>
		for _, d := range ds {
			if id, ok := strings.CutPrefix(d.GetOwner(), "profile:"); ok && admin.MatchDeviceState(d, "current") {
				devices[id]++
			}
		}
		if j := jsonResult(x.stdout); j != nil {
			counts := map[string]int{}
			for _, p := range ps {
				counts[p.GetName()] = devices[p.GetId()]
			}
			j.set("profiles", protoJSON(ps))
			j.set("devices", counts) // the number of the devices of each profile (by its name) that are not revoked
			return nil
		}
		if len(ps) == 0 {
			fmt.Fprintln(x.stdout, "No profiles (make one: magrathea admin profile put -name <name>).")
			return nil
		}
		t := newTable(x.stdout, "PROFILE", "MODE", "GROUPS", "OUTAGE-BUDGET", "BOOTSTRAP", "KEY-ROTATION", "IDLE",
			"CONFIRM", "DEVICES", "OPTIONS")
		for _, p := range ps {
			rotation := "365d" // the default of the server (0: 12 months)
			if ms := p.GetKeyRotationMs(); ms > 0 {
				rotation = shortDuration(time.Duration(ms) * time.Millisecond)
			}
			var opts []string
			if p.GetStrictOutbound() {
				opts = append(opts, "strict-outbound")
			}
			if p.GetDebugPermitted() {
				opts = append(opts, "debug-permitted")
			}
			t.row(textsafe.Clean(p.GetName()), p.GetApprovalMode(), strings.Join(p.GetGroups(), ","),
				shortDuration(time.Duration(p.GetOutageBudgetMs())*time.Millisecond),
				shortDuration(time.Duration(p.GetBootstrapLifetimeMs())*time.Millisecond), rotation,
				limitText(p.GetIdleMs()), limitText(p.GetConfirmMs()), fmt.Sprint(devices[p.GetId()]),
				strings.Join(opts, ", "))
		}
		t.flush()
		return nil
	}
}

func profilePut(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	name := fs.String("name", "", "name of the profile")
	budget := durationFlag(fs, "outage-budget", 24*time.Hour, "outage budget B: certificate lifetime 4/3 (B + 2 min)")
	boot := durationFlag(fs, "bootstrap-lifetime", 90*24*time.Hour, "lifetime of the bootstrap certificate")
	mode := fs.String("mode", "auto", "approval mode of the profile")
	groups := fs.String("groups", "", "groups of the profile, separated by commas")
	strict := fs.Bool("strict-outbound", false, "outbound rules only from the inbound rules of the peers")
	rotation := durationFlag(fs, "key-rotation", 0, "the devices rotate their keys after this time (0: 12 months)")
	debug := fs.Bool("debug-permitted", false, "an admin can turn on the debug session of the devices")
	return func() error {
		ctx := st.ctx
		c := st.c
		stdout := x.stdout
		if *name == "" {
			return errUsage
		}
		p := &raftv1.PutProfile{Name: *name, OutageBudgetMs: budget.Milliseconds(), BootstrapLifetimeMs: boot.Milliseconds(),
			ApprovalMode: *mode, StrictOutbound: *strict, KeyRotationMs: rotation.Milliseconds(), DebugPermitted: *debug}
		old, err := c.Profile(ctx, *name)
		if err != nil {
			return err
		}
		if old != nil {
			p.Id = old.GetId()
		} else if p.Id, err = c.NewID(ids.Profile); err != nil {
			return err
		}
		for _, g := range strings.Split(*groups, ",") {
			if g = strings.TrimSpace(g); g != "" {
				id, err := c.GroupID(ctx, g)
				if err != nil {
					return err
				}
				p.GroupIds = append(p.GroupIds, id)
			}
		}
		return appliedTo(stdout)(c.Submit(ctx, admin.Op(p)))
	}
}

// reviewer returns the Confirm hook of the admin client (plans/19): it shows the review of each change set (risk
// class, effects) and, in an interactive terminal (stdin and stdout), asks for a confirmation on stderr unless yes.
// Without a terminal and without yes, it refuses (release 0.41, question 431): a script gives -yes; yesFlag: the
// command has -yes (the error names it).
func reviewer(stdout, stderr io.Writer, yes, yesFlag bool) func(*apiv1.Effects) error {
	return reviewerOf(stdout, stderr, yes, yesFlag, nil)
}

// reviewerOf is reviewer for an own change: object (if set) gives the name of the object of the change, which a
// critical change without a second approver and without a step-up question needs typed (confirmChange).
func reviewerOf(stdout, stderr io.Writer, yes, yesFlag bool, object func() string) func(*apiv1.Effects) error {
	return func(e *apiv1.Effects) error {
		for _, l := range admin.ReviewLines(e) {
			fmt.Fprintln(stdout, l)
		}
		// Ask only in an interactive terminal: stdin and stdout. A script, or a test that reads the output, gets the
		// review without a question (a console of a VM is a terminal for stdin).
		f, ok := stdin.(*os.File)
		o := terminalOf(stdout) // with -json: the standard error, where the review goes too
		ok2 := o != nil
		if yes {
			return nil
		}
		if !ok || !ok2 || !term.IsTerminal(int(f.Fd())) || !term.IsTerminal(int(o.Fd())) {
			if yesFlag {
				return errors.New("no terminal: nothing changed; -yes applies without a question")
			}
			return errors.New("no terminal: nothing changed; run it in a terminal to confirm the change")
		}
		name := ""
		if object != nil {
			name = object()
		}
		return confirmChange(e, f, stderr, name)
	}
}

// confirmChange asks for the confirmation of a change by its risk (question 581, checklist rule 6 of plan 53): y,
// and for a critical change that no second approver and no step-up question at this change confirm, also the name of
// its object (typedName). object "": only y (the approval of a change set of another person).
func confirmChange(e *apiv1.Effects, in io.Reader, stderr io.Writer, object string) error {
	r := bufio.NewReader(in)
	fmt.Fprint(stderr, "Apply this change? [y/N] ")
	line, _ := askString(r)
	if !isYes(line) {
		return errors.New("not confirmed; nothing changed (-yes applies without a question)")
	}
	if object == "" || !typedName(e) {
		return nil
	}
	fmt.Fprintf(stderr, "Type the name %s to apply this critical change (no second approver and no step-up confirm it): ",
		object)
	line, _ = askString(r)
	if strings.TrimSpace(line) != object {
		return fmt.Errorf("the name does not match %s; nothing changed", object)
	}
	return nil
}

// typedName reports whether a change needs the name of its object typed: critical, without a second approver
// (four-eyes) and without a step-up question at this change (each change, a passkey).
func typedName(e *apiv1.Effects) bool {
	if e.GetRiskClass() < apiv1.RiskClass_RISK_CLASS_CRITICAL || e.GetSecondOwner() ||
		e.GetRequirement().GetApprovers() > 0 {
		return false
	}
	return !admin.NeedsStepUpForChange(e, true, false) && !admin.NeedsPasskey(e, true, "")
}

// changeObject is the object of an admin command for typedName: its last argument that is not a fixed word of the
// command (on, off); without one, "yes".
func changeObject(args, fixed []string) string {
	for i := len(args) - 1; i >= 0; i-- {
		if !slices.Contains(fixed, args[i]) && args[i] != "" {
			return args[i]
		}
	}
	return "yes"
}

// route runs `admin route list|put|remove` (plans/24).
// route is admin route list|put|remove.
func route(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		var name, cidrs, gateways *string
		var routed, site *bool
		if verb == "put" {
			name = fs.String("name", "", "name of the route (route:<name> in the policy)")
			cidrs = fs.String("cidr", "", "the site networks, separated by commas")
			gateways = fs.String("gateway", "", "the gateways (devices or server nodes), separated by commas; <name>:<weight> sets the weight (default 1)")
			routed = fs.Bool("routed", false, "real routing in the site network (the site needs routes to the overlay); default: NAT")
			site = fs.Bool("site-connections", false, "new connections from the site into the overlay pass the gateways: the "+
				"hosts of the site act with the groups of the gateway")
		}
		return func() error {
			ctx, c, stdout := st.ctx, st.c, x.stdout
			applied := appliedTo(stdout)
			args := fs.Args()
			routes, err := c.Routes(ctx)
			if err != nil {
				return err
			}
			byName := func(name string) *apiv1.Route {
				for _, r := range routes {
					if r.GetName() == name {
						return r
					}
				}
				return nil
			}
			switch verb {
			case "list":
				if len(args) != 0 {
					return errUsage
				}
				if len(routes) == 0 {
					fmt.Fprintln(stdout, "No routes.")
				}
				for _, r := range routes {
					mode := "nat"
					if r.GetRouted() {
						mode = "routed"
					}
					if r.GetSiteConnections() {
						mode += ", new connections from the site pass"
					}
					fmt.Fprintf(stdout, "%-20s %s (%s)\n", r.GetName(), strings.Join(r.GetCidrs(), ","), mode)
					if len(r.GetGateways()) == 0 {
						fmt.Fprintln(stdout, "  no gateway")
					}
					for _, g := range r.GetGateways() {
						owner := "service device"
						switch {
						case g.GetServerNode():
							owner = "server node"
						case g.GetOwner() != "":
							owner = "device of the user " + g.GetOwner()
						}
						fmt.Fprintf(stdout, "  gateway %-20s weight %-3d %-10s %s\n", g.GetDeviceName(), g.GetWeight(), g.GetState(), owner)
					}
				}
				return nil
			case "remove":
				if len(args) != 1 {
					return errUsage
				}
				r := byName(args[0])
				if r == nil {
					return fmt.Errorf("no route %s", args[0])
				}
				return applied(c.Submit(ctx, admin.Op(&raftv1.DeleteRoute{Id: r.GetId()})))
			}
			if len(args) != 0 || *name == "" || *cidrs == "" {
				return errUsage
			}
			op := &raftv1.PutRoute{Name: *name, Cidrs: strings.Split(*cidrs, ","), Routed: *routed, SiteConnections: *site}
			gatewaySet := false
			fs.Visit(func(f *flag.Flag) { gatewaySet = gatewaySet || f.Name == "gateway" })
			if r := byName(*name); r != nil {
				op.Id = r.GetId()
				if !gatewaySet { // a change without -gateway keeps the gateways
					for _, g := range r.GetGateways() {
						op.Gateways = append(op.Gateways, &raftv1.RouteGateway{DeviceId: g.GetDeviceId(), NodeId: g.GetNodeId(),
							Weight: g.GetWeight()})
					}
				}
			} else if op.Id, err = c.NewID(ids.Route); err != nil {
				return err
			}
			if *gateways != "" {
				for _, g := range strings.Split(*gateways, ",") {
					dev, w, hasWeight := strings.Cut(g, ":")
					weight := 1
					if hasWeight {
						if weight, err = strconv.Atoi(w); err != nil {
							return fmt.Errorf("gateway %s: weight %q", dev, w)
						}
					}
					device, node, err := hostID(ctx, c, dev)
					if err != nil {
						return err
					}
					op.Gateways = append(op.Gateways, &raftv1.RouteGateway{DeviceId: device, NodeId: node, Weight: uint32(weight)})
				}
			}
			return applied(c.Submit(ctx, admin.Op(op)))
		}
	}
}

// exitAdmin runs `admin exit list|put|remove|offer` (plans/24).
// exitAdmin is admin exit list|put|remove|offer.
func exitAdmin(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		var name *string
		var device *string
		var profile *string
		var group *string
		var mode *string
		var exits *string
		var kill *string
		var block *bool
		var clear *bool
		var priority *int
		switch verb {
		case "put":
			name = fs.String("name", "", "name of the exit node (exit:<name> in the policy)")
			device = fs.String("device", "", "the device or server node that sends the internet traffic")
		case "offer":
			profile = fs.String("profile", "", "the offer of the devices of this profile")
			group = fs.String("group", "", "the offer of the devices with this group")
			mode = fs.String("mode", "", "off, optional, default-on or required")
			exits = fs.String("exits", "", "the offered exit nodes, separated by commas")
			kill = fs.String("kill-switch", "default", "default (on for required, off for default-on), on or off")
			block = fs.Bool("block-local-network", false, "the local network of the device goes through the exit node too")
			clear = fs.Bool("clear", false, "remove the offer")
			priority = fs.Int("priority", 0, "the order of the offers of a device: the highest wins")
		}
		return func() error {
			ctx, c, stdout := st.ctx, st.c, x.stdout
			applied := appliedTo(stdout)
			args := fs.Args()
			list, err := c.ExitNodes(ctx)
			if err != nil {
				return err
			}
			byName := func(name string) *apiv1.ExitNode {
				for _, e := range list.GetExitNodes() {
					if e.GetName() == name {
						return e
					}
				}
				return nil
			}
			switch verb {
			case "list":
				if len(args) != 0 {
					return errUsage
				}
				if len(list.GetExitNodes()) == 0 {
					fmt.Fprintln(stdout, "No exit nodes.")
				}
				for _, e := range list.GetExitNodes() {
					owner, kind := "service device", "device"
					switch {
					case e.GetServerNode():
						owner, kind = "server node", "node  "
					case e.GetOwner() != "":
						owner = "device of the user " + e.GetOwner()
					}
					fmt.Fprintf(stdout, "%-20s %s %-20s %-10s %s\n", e.GetName(), kind, e.GetDeviceName(), e.GetState(), owner)
				}
				for _, o := range list.GetOffers() {
					line := fmt.Sprintf("offer %s %s: %s", o.GetTargetKind(), o.GetTargetName(), o.GetMode())
					if len(o.GetExitNodes()) > 0 {
						line += ", exit nodes " + strings.Join(o.GetExitNodes(), ",")
					}
					line += ", kill switch " + o.GetKillSwitch()
					if o.GetBlockLocalNetwork() {
						line += ", local network blocked"
					}
					if o.GetPriority() != 0 {
						line += fmt.Sprintf(", priority %d", o.GetPriority())
					}
					fmt.Fprintln(stdout, line)
				}
				return nil
			case "remove":
				if len(args) != 1 {
					return errUsage
				}
				e := byName(args[0])
				if e == nil {
					return fmt.Errorf("no exit node %s", args[0])
				}
				return applied(c.Submit(ctx, admin.Op(&raftv1.DeleteExitNode{Id: e.GetId()})))
			case "put":
				if len(args) != 0 || *name == "" || *device == "" {
					return errUsage
				}
				dev, node, err := hostID(ctx, c, *device)
				if err != nil {
					return err
				}
				op := &raftv1.PutExitNode{Name: *name, DeviceId: dev, NodeId: node}
				if e := byName(*name); e != nil {
					op.Id = e.GetId()
				} else if op.Id, err = c.NewID(ids.ExitNode); err != nil {
					return err
				}
				return applied(c.Submit(ctx, admin.Op(op)))
			}
			if len(args) != 0 || (*profile == "") == (*group == "") || (*mode == "") != *clear {
				return errUsage
			}
			op := &raftv1.SetExitOffer{Mode: *mode, KillSwitch: *kill, BlockLocalNetwork: *block, Clear: *clear,
				Priority: int32(*priority)}
			if *profile != "" {
				p, err := c.Profile(ctx, *profile)
				if err != nil {
					return err
				}
				if p == nil {
					return fmt.Errorf("no profile %s", *profile)
				}
				op.TargetKind, op.TargetId = "profile", p.GetId()
			} else {
				if op.TargetId, err = c.GroupID(ctx, *group); err != nil {
					return err
				}
				op.TargetKind = "group"
			}
			if *exits != "" {
				for _, n := range strings.Split(*exits, ",") {
					e := byName(n)
					if e == nil {
						return fmt.Errorf("no exit node %s", n)
					}
					op.ExitNodeIds = append(op.ExitNodeIds, e.GetId())
				}
			}
			return applied(c.Submit(ctx, admin.Op(op)))
		}
	}
}

// settingAdmin runs `admin setting list|set|clear` (plans/24).
// settingAdmin is admin setting list|set|clear (one flag set for the three).
func settingAdmin(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		network := fs.Bool("network", false, "the network defaults")
		profile := fs.String("profile", "", "the layer of a profile")
		group := fs.String("group", "", "the layer of a group")
		device := fs.String("device", "", "the layer of a device (list: its effective settings)")
		priority := fs.Int("priority", 0, "the priority of a group setting: the highest wins")
		rule := fs.String("rule", "", "the override rule: simple, advanced or locked")
		switch verb { // one flag set for list, set and clear: the help shows the flags of this one
		case "list":
			showOnly(fs, "device")
		case "clear":
			showOnly(fs, "network", "profile", "group", "device", "priority")
		}
		return func() error {
			ctx := st.ctx
			c := st.c
			stdout := x.stdout
			applied := appliedTo(stdout)
			if verb == "list" {
				if fs.NArg() != 0 {
					return errUsage
				}
				l, err := c.Settings(ctx, *device)
				if err != nil {
					return err
				}
				if len(l.GetEntries()) == 0 {
					fmt.Fprintln(stdout, "No settings in the layers (the exit offers: magrathea admin exit list).")
				}
				t := newTable(stdout, "LAYER", "KEY", "VALUE", "RULE")
				if len(l.GetEntries()) == 0 {
					t = newTable(io.Discard)
				}
				for _, e := range l.GetEntries() {
					layer := e.GetLayer()
					if e.GetTargetName() != "" {
						layer += ":" + e.GetTargetName()
					}
					if e.GetPriority() != 0 {
						layer += fmt.Sprintf(" (priority %d)", e.GetPriority())
					}
					t.row(layer, e.GetKey(), e.GetValue(), e.GetRule())
				}
				t.flush()
				if *device != "" {
					fmt.Fprintf(stdout, "\nEffective settings of %s:\n", *device)
					et := newIndentedTable(stdout, "  ", "KEY", "VALUE", "RULE", "FROM")
					for _, e := range l.GetEffective() {
						et.row(e.GetKey(), e.GetValue(), e.GetRule(), e.GetSource())
					}
					et.flush()
					for _, x := range l.GetConflicts() {
						fmt.Fprintln(stdout, "  Conflict: "+x)
					}
				}
				return nil
			}
			op := &raftv1.SetSetting{Priority: int32(*priority), Rule: *rule}
			layers := 0
			for _, set := range []bool{*network, *profile != "", *group != "", *device != ""} {
				if set {
					layers++
				}
			}
			if layers != 1 || fs.NArg() < 1 || (verb == "clear" && (fs.NArg() != 1 || *rule != "")) || fs.NArg() > 2 {
				return errUsage
			}
			op.Key = fs.Arg(0)
			def := settings.Lookup(op.Key)
			if def == nil {
				var keys []string
				for _, d := range settings.Catalogue {
					keys = append(keys, d.Key)
				}
				return fmt.Errorf("unknown setting %s (the settings: %s)", op.Key, strings.Join(keys, ", "))
			}
			if verb == "set" {
				if fs.NArg() == 2 {
					op.Value = def.Parse(fs.Arg(1))
				}
				if op.Value == "" && op.Rule == "" {
					return errUsage
				}
			}
			switch {
			case *network:
				op.Layer = settings.LayerNetwork
			case *profile != "":
				p, err := c.Profile(ctx, *profile)
				if err != nil {
					return err
				}
				if p == nil {
					return fmt.Errorf("no profile %s", *profile)
				}
				op.Layer, op.TargetId = settings.LayerProfile, p.GetId()
			case *group != "":
				id, err := c.GroupID(ctx, *group)
				if err != nil {
					return err
				}
				op.Layer, op.TargetId = settings.LayerGroup, id
			default:
				d, err := c.Device(ctx, *device)
				if err != nil {
					return err
				}
				op.Layer, op.TargetId = settings.LayerDevice, d.GetId()
			}
			return applied(c.Submit(ctx, admin.Op(op)))
		}
	}
}

// dnsRecord runs `admin dns record add|remove|list` (plans/21).
// dnsRecord is admin dns record list|add|remove; remove takes its flags also after the name.
func dnsRecord(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		var name, typ, value *string
		var ttl *uint
		switch verb {
		case "add":
			name = fs.String("name", "", "name relative to the zone")
			ttl = fs.Uint("ttl", 300, "TTL in seconds")
			fallthrough
		case "remove":
			typ = fs.String("type", "", "A, AAAA or CNAME")
			value = fs.String("value", "", "address, or the target name of a CNAME")
		}
		return func() error {
			ctx, c, stdout := st.ctx, st.c, x.stdout
			applied := appliedTo(stdout)
			switch verb {
			case "list":
				if fs.NArg() != 0 {
					return errUsage
				}
				zone, records, err := c.DNSRecords(ctx)
				if err != nil {
					return err
				}
				fmt.Fprintf(stdout, "Zone %s\n", zone)
				t := newTable(stdout, "NAME", "TYPE", "VALUE", "TTL", "NOTES")
				for _, r := range records {
					var notes []string
					if r.GetHides() != "" {
						notes = append(notes, "(hides the automatic name "+r.GetHides()+")")
					}
					if p, ok := strings.CutPrefix(r.GetName(), "*."); ok {
						note := "(a wildcard: each name below " + p + " without an own record"
						if n := r.GetWithoutWildcard(); n > 0 {
							note += fmt.Sprintf("; %d devices with an older agent do not get it", n)
						}
						notes = append(notes, note+")")
					}
					t.row(r.GetName(), r.GetType(), r.GetValue(), fmt.Sprint(r.GetTtlS()), strings.Join(notes, "  "))
				}
				t.flush()
				return nil
			case "add":
				if fs.NArg() != 0 || *name == "" || *typ == "" || *value == "" {
					return errUsage
				}
				id, err := c.NewID(ids.DNSRecord)
				if err != nil {
					return err
				}
				return applied(c.Submit(ctx, admin.Op(&raftv1.PutDNSRecord{Id: id, Name: *name, Type: strings.ToUpper(*typ),
					Value: *value, TtlS: uint32(*ttl)})))
			}
			// remove <name> [-type T] [-value V]
			if fs.NArg() < 1 {
				return errUsage
			}
			args := append([]string{"remove"}, fs.Args()...)
			if err := fs.Parse(args[2:]); err != nil || fs.NArg() != 0 {
				return errUsage
			}
			_, records, err := c.DNSRecords(ctx)
			if err != nil {
				return err
			}
			var ops []*raftv1.Operation
			for _, r := range records {
				if r.GetName() == args[1] && (*typ == "" || strings.EqualFold(r.GetType(), *typ)) && (*value == "" || r.GetValue() == *value) {
					ops = append(ops, admin.Op(&raftv1.DeleteDNSRecord{Id: r.GetId()}))
				}
			}
			if len(ops) == 0 {
				return fmt.Errorf("no DNS record %s", args[1])
			}
			return applied(c.Submit(ctx, ops...))
		}
	}
}

// dashList is the comma list, or "-" for none.
func dashList(l []string) string {
	if len(l) == 0 {
		return "-"
	}
	return strings.Join(l, ",")
}

// nodeID returns the ID of the active server node with the name.
func nodeID(ctx context.Context, c *admin.Client, name string) (string, error) {
	nodes, err := c.Nodes(ctx)
	if err != nil {
		return "", err
	}
	for _, n := range nodes.GetNodes() {
		if n.GetName() == name {
			return n.GetId(), nil
		}
	}
	return "", fmt.Errorf("no server node %q", name)
}

// hostID returns the ID of the device, or else of the active server node, with the name (one namespace, plan 26): a
// gateway or an exit node (plan 27).
func hostID(ctx context.Context, c *admin.Client, name string) (device, node string, err error) {
	d, derr := c.Device(ctx, name)
	if derr == nil {
		return d.GetId(), "", nil
	}
	if id, err := nodeID(ctx, c, name); err == nil {
		return "", id, nil
	}
	return "", "", derr
}

// adminBackupShow is admin backup show (plan 44 §3.10).
func adminBackupShow(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			if fs.NArg() != 0 {
				return errUsage
			}
			r, err := st.c.BackupStatus(st.ctx)
			if err != nil {
				return err
			}
			for _, l := range admin.BackupLines(r, time.Now()) {
				fmt.Fprintln(x.stdout, l)
			}
			return nil
		}
	}
}

// adminBackupPolicy is admin backup policy (plan 44 §3.4): the flags that are not given keep their values.
func adminBackupPolicy(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		enabled := fs.String("enabled", "", "on or off")
		interval := durationFlag(fs, "interval", 0, "the time between two backups (1h to 168h)")
		maxAge := durationFlag(fs, "max-age", 0, "the alert when the newest good backup is older (the interval plus 1h, to 720h)")
		waiting := durationFlag(fs, "waiting", 0, "the waiting time of a new or changed remote target (24h to 720h)")
		return func() error {
			if fs.NArg() != 0 || (*enabled != "" && *enabled != "on" && *enabled != "off") {
				return errUsage
			}
			cur, err := st.c.BackupStatus(st.ctx)
			if err != nil {
				return err
			}
			p := &raftv1.SetBackupPolicy{Enabled: cur.GetEnabled(), IntervalMs: cur.GetIntervalMs(), MaxAgeMs: cur.GetMaxAgeMs(),
				WaitingMs: cur.GetWaitingMs()}
			if *enabled != "" {
				p.Enabled = *enabled == "on"
			}
			if *interval > 0 {
				p.IntervalMs = interval.Milliseconds()
			}
			if *maxAge > 0 {
				p.MaxAgeMs = maxAge.Milliseconds()
			}
			if *waiting > 0 {
				p.WaitingMs = waiting.Milliseconds()
			}
			return appliedTo(x.stdout)(st.c.Submit(st.ctx, admin.Op(p)))
		}
	}
}

// adminBackupTargetSet is admin backup target put (plan 44 §3.1): the secret is sealed to the credential key.
func adminBackupTargetSet(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		kind := fs.String("kind", "", "spool, s3 or webdav")
		endpoint := fs.String("endpoint", "", "s3: https://host[:port]; webdav: the URL of the collection (it ends with /)")
		region := fs.String("region", "", "s3: the region")
		bucket := fs.String("bucket", "", "s3: the bucket")
		prefix := fs.String("prefix", "", "s3: the prefix of the object names (for example magrathea/)")
		accessKey := fs.String("access-key", "", "s3: the access key ID")
		user := fs.String("user", "", "webdav: the user name")
		secretFile := fs.String("secret-file", "", "a `file` with the S3 secret access key or the WebDAV password (- for stdin)")
		caFile := fs.String("ca-file", "", "optional: the CA certificate of the target (PEM; replaces the web PKI)")
		lock := fs.Bool("object-lock", false, "s3: the bucket has versioning and object lock (the secure default)")
		noCheck := fs.Bool("no-check", false, "no check of a second node (the credentials can not read the objects)")
		return func() error {
			name, err := nameThenFlags(fs)
			if err != nil || *kind == "" {
				return errUsage
			}
			t := &raftv1.BackupTarget{Name: name, Kind: *kind, Endpoint: *endpoint, Region: *region, Bucket: *bucket,
				Prefix: *prefix, AccessKey: *accessKey + *user, ObjectLock: *lock, NoCheck: *noCheck}
			if *caFile != "" {
				pem, err := os.ReadFile(*caFile)
				if err != nil {
					return err
				}
				t.CaPem = string(pem)
			}
			var secret []byte
			if *secretFile != "" {
				var err error
				if *secretFile == "-" {
					secret, err = io.ReadAll(io.LimitReader(x.stdin, 4096))
				} else {
					secret, err = os.ReadFile(*secretFile)
				}
				if err != nil {
					return err
				}
				secret = bytes.TrimRight(secret, "\r\n")
			}
			op, err := st.c.BackupTargetOp(st.ctx, t, secret)
			if err != nil {
				return err
			}
			if *kind == "webdav" {
				fmt.Fprintln(x.stdout, "Warning: the credentials of the nodes can delete and change the backups on a WebDAV target.")
			}
			if *kind == "s3" && !*lock {
				fmt.Fprintln(x.stdout, "Warning: without versioning and object lock, a compromised node can delete the backups.")
			}
			return appliedTo(x.stdout)(st.c.Submit(st.ctx, op))
		}
	}
}

// backupTargetByName returns the ID of the target with the name.
func backupTargetByName(st *clientCtx, name string) (string, error) {
	r, err := st.c.BackupStatus(st.ctx)
	if err != nil {
		return "", err
	}
	id, ok, err := admin.BackupTargetID(r, name)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("no backup target %q (magrathea admin backup show)", name)
	}
	return id, nil
}

// adminBackupTargetRemove is admin backup target remove.
func adminBackupTargetRemove(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			if fs.NArg() != 1 {
				return errUsage
			}
			id, err := backupTargetByName(st, fs.Arg(0))
			if err != nil {
				return err
			}
			return appliedTo(x.stdout)(st.c.Submit(st.ctx, admin.Op(&raftv1.RemoveBackupTarget{Id: id})))
		}
	}
}

// adminBackupTargetCancel is admin backup target cancel: each owner alone cancels a change that waits.
func adminBackupTargetCancel(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			if fs.NArg() != 1 {
				return errUsage
			}
			id := fs.Arg(0)
			if id != "recipients" {
				var err error
				if id, err = backupTargetByName(st, id); err != nil {
					return err
				}
			}
			return appliedTo(x.stdout)(st.c.Submit(st.ctx, admin.Op(&raftv1.CancelBackupTarget{Id: id})))
		}
	}
}

// adminApprovalsShow is admin approval show (plan 50).
func adminApprovalsShow(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			if fs.NArg() != 0 {
				return errUsage
			}
			r, err := st.c.Approvals(st.ctx)
			if err != nil {
				return err
			}
			for _, l := range admin.ApprovalLines(r, time.Now()) {
				fmt.Fprintln(x.stdout, l)
			}
			return nil
		}
	}
}

// adminApprovalsSet is admin approval set <class> (plan 50, operation 88): the flags that are not given keep their
// values; the classes above it become at least as strong. A weaker table waits (the review says until when).
func adminApprovalsSet(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		stepUp := fs.String("step-up", "", "the step-up of the author: none, login, each-change or passkey")
		approvers := fs.Int("approvers", -1, "the approvals of other persons: 0, 1 or 2")
		role := fs.String("role", "", "the role of the approvers: admin-or-owner or owner")
		approverStepUp := fs.String("approver-step-up", "", "the step-up of the approvers: none, login, each-change or passkey")
		waiting := durationFlag(fs, "waiting", 0, "the waiting time of a lowering (24h to 720h)")
		return func() error {
			class, err := nameThenFlags(fs) // as the usage shows it: the class, then the flags
			if err != nil || *approvers > 2 {
				return errUsage
			}
			cur, err := st.c.Approvals(st.ctx)
			if err != nil {
				return err
			}
			t, err := admin.EditApprovals(cur.GetActive(), class, func(q *raftv1.ApprovalRequirement) {
				if *stepUp != "" {
					q.StepUp = *stepUp
				}
				if *approvers >= 0 {
					q.Approvers = uint32(*approvers)
				}
				if *role != "" {
					q.ApproverRole = *role
				}
				if *approverStepUp != "" {
					q.ApproverStepUp = *approverStepUp
				}
			})
			if err != nil {
				return err
			}
			if *waiting > 0 {
				t.WaitingMs = waiting.Milliseconds()
			}
			rev, err := st.c.Submit(st.ctx, admin.Op(&raftv1.SetApprovalRequirements{Requirements: t}))
			if err := appliedTo(x.stdout)(rev, err); err != nil || rev == 0 {
				return err
			}
			loweringNote(st.ctx, st.c, "", x.stdout)
			return nil
		}
	}
}

// loweringNote says that a weaker table waits (S-170): the change set applied, but the requirements did not change.
// id: the change set of the lowering ("" any).
func loweringNote(ctx context.Context, c *admin.Client, id string, w io.Writer) {
	cur, err := c.Approvals(ctx)
	if err != nil || cur.GetPending() == nil || cur.GetPendingUntilMs() == 0 ||
		(id != "" && cur.GetPendingChangeSetId() != id) {
		return
	}
	fmt.Fprintf(w, "The new requirements are weaker: they wait until %s; until then the requirements of before "+
		"apply, and each owner or admin can cancel them (magrathea admin approval cancel).\n",
		localTime(time.UnixMilli(cur.GetPendingUntilMs())))
}

// adminApprovalsCancel is admin approval cancel (operation 89): each owner or admin alone.
func adminApprovalsCancel(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			if fs.NArg() != 0 {
				return errUsage
			}
			return appliedTo(x.stdout)(st.c.Submit(st.ctx, admin.Op(&raftv1.CancelApprovalLowering{})))
		}
	}
}

// adminBackupRun is admin backup run: the leader makes a backup to each target now.
func adminBackupRun(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			if fs.NArg() != 0 {
				return errUsage
			}
			if err := st.c.RunBackup(st.ctx); err != nil {
				return err
			}
			fmt.Fprintln(x.stdout, "The leader makes a backup to each target in the next minute: magrathea admin backup show.")
			return nil
		}
	}
}

// nameThenFlags returns the only argument of fs, and parses the flags after it (as the usage shows them: the flag
// parser stops at the first argument).
func nameThenFlags(fs *flag.FlagSet) (string, error) {
	if fs.NArg() < 1 {
		return "", errUsage
	}
	name := fs.Arg(0)
	if fs.NArg() > 1 {
		if err := fs.Parse(fs.Args()[1:]); err != nil || fs.NArg() != 0 {
			return "", errUsage
		}
	}
	return name, nil
}

// checkEndpointHosts is admin.CheckEndpointHosts (also server init and join).
var checkEndpointHosts = admin.CheckEndpointHosts
