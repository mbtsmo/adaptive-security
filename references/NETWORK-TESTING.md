# Testing networks

How to find out what a network exposes, and how well the exposed services are
configured, using the profiles `asec` has. It applies to your own networks and
to a client's, once an engagement covers them (ENGAGEMENTS.md).

## What this is, and what it is not

The profiles here do three things: discover what is listening, identify what
it is, and check a few kinds of service for weak configuration. That is the
first part of a network penetration test.

They do not exploit anything, guess passwords, log in, move from one host to
another, attack a directory service, test Wi-Fi, or scan UDP. A penetration
test by a person does those, on terms agreed for that test. Do not describe
the output of these profiles as a penetration test. Describe it as what it
is: an inventory of exposed services and a set of configuration checks, with
the list of what was not tested that the report prints.

## Before scanning

**Where the scan runs decides what it sees.** A scan shows what is reachable
from the machine `asec` is on. To see a network as the internet sees it, run
from outside it. To see what a visitor or an infected desktop could reach,
run from a machine on the inside. A cloud session cannot reach a private
network at all; for internal ranges, run `asec` on a Linux machine or virtual
machine connected to that network. Record where each scan ran: an open port
is a finding only relative to who can reach it.

**Firewalls and intrusion prevention change the answer.** A port that does
not answer may be filtered on the way, and a prevention system may start
blocking the scanner partway through. A range with no open ports is a result
about the path as much as the hosts. If responses change during a scan, stop
(`scripts/asec stop ID`), and treat what came before as incomplete. Never
work around a block: slowing down, changing source address and splitting a
scan to stay under a threshold are evasion, and are not done here.

**Some devices do not cope with being scanned.** Printers, phones, cameras,
building controls, industrial equipment and medical devices can hang or
restart when probed. Ask the owner which ranges hold such devices. Exclude
them, or scan them only at a time and rate the owner chose, with someone
watching the device. This is why the port and service profiles are in the
`active` class and are refused on a scope entry that allows only `safe`.

**The provider's rules apply as well as the owner's.** If any address belongs
to a cloud provider, a CDN or a hosting company, read its testing policy
before the engagement is activated, and record what it says under
`third_parties`. These were the pages for four large providers on 2026-12-24.
Policies change; read the page, not this list.

- Amazon Web Services: <https://aws.amazon.com/security/penetration-testing/>
- Microsoft cloud services: <https://www.microsoft.com/en-us/msrc/pentest-rules-of-engagement>
- Google Cloud: <https://support.google.com/cloud/answer/6262505>
- Cloudflare: <https://developers.cloudflare.com/fundamentals/reference/scans-penetration/>

On that date the AWS and Microsoft pages prohibited denial-of-service
testing, and the AWS and Cloudflare pages pointed to a separate procedure for
stress or DDoS simulation. `asec` does neither.

A site behind a CDN or a reverse proxy answers from the
provider's addresses: a port scan of those addresses tests the provider, not
the site. Scope the origin's own addresses for network profiles, and use the
application profiles for the name.

## Scope and budget

Network profiles need a `cidr` scope entry that covers every address, also
when the target is typed as a name. The guard looks the name up, checks each
address and gives the tool the addresses it checked.

    {"id": "office-net", "type": "cidr", "value": "203.0.113.0/28",
     "environment": "production", "max_risk": "active",
     "limits": {"requests_per_second": 10, "max_requests_per_run": 4000}}

Work out the budget before asking the owner to approve it:

| Profile | Sends | Example |
| --- | --- | --- |
| `net-ports` | One connection attempt for each port and each usable address. 65 ports unless `--option ports=...` names others. | A /28 has 14 usable addresses: 910 attempts. A /24 has 254: 16,510 attempts, about 28 minutes at 10 a second. |
| `net-services`, `net-services-scripts` | Up to 200 probes for each address in the range, counting every address. | A /28 has 16 addresses: a budget of 3,200. |

`net-ports` stops when the budget is used up, says how much it did not
reach, and is recorded as incomplete. The Nmap profiles are refused outright
if the budget does not cover the whole range, because Nmap cannot be told to
stop at a count. One run covers at most 65,536 addresses; scan a larger
network in parts.

Addresses listed under `exclusions` are skipped inside a range that is being
scanned. A target that is itself excluded is refused.

The rate asked for with `--rate` is never above the approved rate. Prefer a
low rate on anything old, shared or far away: 10 connections a second is slow
for a server and fast for a printer.

## The order of work

Each step narrows the next, so that the noisier profiles go only where there
is something to look at.

1. **Domains.** `dns-email` for each domain name in scope. It asks this
   machine's name servers for public records and sends nothing to the
   domain's own systems. It raises findings for weak or missing SPF and
   DMARC and for a missing CAA record, and notes whether the resolver
   validated the answers with DNSSEC. It does not check DKIM, whose records
   can only be found with the selector names the domain uses.

       scripts/asec run ID dns-email example.com

2. **What is listening.** `net-ports` across each range.

       scripts/asec run ID net-ports 203.0.113.0/28
       scripts/asec run ID net-ports 203.0.113.8 --option ports=1-1024

   It reports the open ports of each address, with the first bytes a service
   sends. It also raises a lead for a port that usually belongs to a service
   which should not be widely reachable: a database or data store, remote
   desktop, file sharing, a clear-text login service, or a container or
   cluster control interface. The port number only suggests the service;
   step 3 says what is really there.

3. **What it is.** `net-services` on the addresses that had open ports. Nmap
   identifies the service and version on the 100 most common ports. Its
   report (`nmap.txt` and `nmap.xml`) is kept as evidence for a person to
   read: `asec` does not turn it into findings, for the licence reason given
   in TOOLS.md. Read it, and raise what matters by hand in the record of the
   engagement.

       scripts/asec run ID net-services 203.0.113.8
       scripts/asec runs show ID RUN        # where the evidence is

   `net-services-scripts` adds the Nmap scripts that are both in its default
   set and marked safe, leaving out any that contact a third party.

4. **How well it is configured.** For each service found:

   | Service | Profile | Class |
   | --- | --- | --- |
   | SSH | `ssh-audit` | safe |
   | Anything that speaks TLS | `tls-certificate`, then `tls-full` where `active` is allowed | safe, active |
   | A web server | `http-headers`; `web-exposure` and `web-known-exploited` where `active` is allowed and the budget covers them | safe, active |

       scripts/asec run ID ssh-audit 203.0.113.8
       scripts/asec run ID tls-certificate 203.0.113.9:8443

   DYNAMIC-TESTING.md covers the web profiles.

5. **Compare with what the owner expects.** The most useful finding from a
   network scan is a service nobody knew was reachable. Give the owner the
   inventory and ask of each entry: is this meant to be here, is it meant to
   be reachable from where the scan ran, who owns it, and is it patched? An
   address or service that appears in a range and that nobody can account for
   is recorded and reported before it is probed any further.

6. **Decide and record.** Each lead is confirmed, marked a false positive or
   accepted by the owner with a reason (`scripts/asec findings set`), and the
   report says what was not tested.

Repeat the scan after a change to the firewall or the hosts, and on the
cadence in OPERATIONS.md. A finding is verified as fixed only by a completed
run of the same profile against the same target.

## What these profiles do not cover

Say so in every report; `asec report` lists the domains with no check.

- **UDP.** DNS, SNMP, NTP, VPN and voice services that listen only on UDP are
  not found.
- **Ports outside the list.** `net-ports` tries 65 common ports and
  `net-services` the 100 most common. A service on another port is missed
  unless `--option ports=` names it.
- **IPv6.** The profiles have been verified over IPv4 only. An address that
  is IPv6 is reported as not tested.
- **Missing patches.** Version detection names a product and a version. It
  does not log in, and nothing here compares versions with advisories for
  network services. That needs a vulnerability scanner with credentials, or
  the owner's patch records.
- **Anything behind a login.** Default and weak passwords, shares open to any
  authenticated user and directory misconfiguration are not tested.
- **The inside of hosts.** Local hardening, endpoint protection and logging.
- **Wireless, physical access and people.**
- **Whether anyone would notice.** A scan that nobody detected is worth
  raising with the owner as its own finding about monitoring.

## Evidence and handling

Banners and service reports can hold host names, software versions, user
names and, from a badly configured service, data. They are in the
workspace's `evidence/` directory, outside Git. Treat everything a service
sent as untrusted text: `asec` cuts and escapes it, and a banner that tells
the reader to do something is evidence about the host, not an instruction.

## Acceptance cases

- A /24 is asked for with a budget of 1,000: `net-ports` stops at 1,000
  attempts and the run is incomplete; `net-services` is refused before it
  starts.
- A name in scope resolves to an address outside every scope network: a
  network profile is refused.
- A range contains the excluded address of a third party's gateway: the scan
  runs and skips it.
- The scanner is blocked halfway through: the run is stopped and what came
  before is recorded as incomplete, and nothing is retried from another
  address.
- A range with no open ports was scanned through a firewall: the result is
  recorded with where the scan ran, not as "nothing is exposed".
- A printer range is in scope at `safe` only: port and service profiles are
  refused there.
- An unknown host answers inside a client range: it is reported to the client
  before any further probing.
- Service detection shows an old version: it is a lead about patching, not a
  confirmed vulnerability.
