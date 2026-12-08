# LAPSAudit

[![CI](https://github.com/BegdeBekir/LAPSAudit/actions/workflows/ci.yml/badge.svg)](https://github.com/BegdeBekir/LAPSAudit/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Audit LAPS (legacy and Windows LAPS): coverage gaps, computers that stopped rotating, broad groups that can read local administrator passwords, and whether your own account can — without ever printing a password.**

Without LAPS, the local Administrator password is usually the same on every workstation and one NT hash moves an
attacker across the whole fleet. With LAPS, the question becomes who can read those passwords: an OU delegation to
"Domain Users" or a helpdesk group that half the company is in turns LAPS into a list of local admin passwords for
everyone.

LAPSAudit detects which LAPS variants the schema has, measures coverage on enabled, active, non-DC computers, lists
computers whose password expired long ago (the client stopped applying the policy), finds ACEs on OUs and
containers that grant the read right on the password attributes (or all extended rights / GenericAll) to
non-admin principals, and tells whether the account you run it with receives clear-text passwords. Values are
never printed, logged or written to a report. LDAP client and security-descriptor parser are built in; no
third-party package.

Step **14** of the internal network pentest toolkit — see [the full list](#the-toolkit).

## What it finds

| Check | Severity | What it means |
|---|---|---|
| `laps-not-deployed` | high | No LAPS schema, or no computer has a LAPS password |
| `laps-coverage-gap` | medium | Active, enabled, non-DC computers without a LAPS password |
| `laps-rotation-stopped` | low | LAPS password expired more than 30 days ago |
| `laps-password-readable` | high / info | The audit account reads clear-text LAPS passwords (info if it is a tier-0 admin) |
| `laps-broad-readers` | critical | Domain Users / Authenticated Users / Everyone … can read LAPS passwords on an OU |

## How it works

* **Schema** — `ms-Mcs-AdmPwd*` (legacy) and `msLAPS-*` (Windows LAPS) attributes and their schemaIDGUIDs, which
  differ per forest for legacy LAPS and are needed to recognise the ACEs.
* **Computers** — enabled, non-DC computer objects with logon time, expiration time and the password attributes.
  For the password attributes only *presence* is evaluated; the value is discarded immediately.
* **ACLs** — the DACL of every OU / container (SD-flags control): explicit ACEs that grant ControlAccess on a LAPS
  password attribute, all extended rights or GenericAll to a non-privileged principal.

## Install

Python 3.10 or newer.

```bash
pip install git+https://github.com/BegdeBekir/LAPSAudit
```

Or download the wheel from the [latest release](https://github.com/BegdeBekir/LAPSAudit/releases/latest) and `pip install` it. Without installing: `python -m lapsaudit …` from a checkout.

## Usage

```bash
# with a domain user
lapsaudit 10.0.0.10 -u alice -p 'Summer2026!' -d CORP

# pass-the-hash, report file
lapsaudit 10.0.0.10 -u alice -H 8846f7eaee8fb117ad06bdd830b7586c -d CORP -o laps.json
```

Example output (from the [test lab](#tested-against)):

```text
DOMAIN     ITEM                                           VALUE    VERDICT  DETAIL
---------  ---------------------------------------------  -------  -------  ---------------------------------------------
lab.local  schema: legacy LAPS (ms-Mcs-AdmPwd)            present  info
lab.local  schema: Windows LAPS (msLAPS-*)                absent   info
lab.local  computers (enabled, non-DC)                    4        info
lab.local  with a LAPS password                           2        weak     50%
lab.local  active without LAPS (90 days)                  2        weak     legacyweb$, FILESRV02$
lab.local  rotation stopped (expired > 30 days)           1        weak     WEB01$ (expired 90 days ago)
lab.local  clear-text passwords readable by this account  2        weak     WEB01$, APPSRV01$
lab.local  password readers: Domain Users                 1        weak     ms-Mcs-AdmPwd on CN=Computers,DC=lab,DC=local

SEVERITY  TARGET          FINDING
--------  --------------  --------------------------------------------------
CRITICAL  10.77.0.10:389  LAPS passwords readable by broad groups
HIGH      10.77.0.10:389  This account can read 2 LAPS password(s)
MEDIUM    10.77.0.10:389  2 active computer(s) without LAPS
LOW       10.77.0.10:389  1 computer(s) stopped rotating their LAPS password
```

### Tool options

| Option | Meaning |
|---|---|
| `-u / -p / -d / -H` | domain account (required): any user works |
| `--active-days N` | computers that logged on within N days count as active (default 90) |
| `--expired-days N` | report passwords expired for more than N days (default 30) |

### Common options

Every tool in the toolkit shares these.

| Option | Meaning |
|---|---|
| `TARGET …` | IPs, hostnames, CIDR (`10.0.0.0/24`), ranges (`10.0.0.1-50`) or `host:port` |
| `-iL FILE` | read targets from a file, one per line (`-` = stdin) |
| `--from JSON` | take targets from another tool's `-o results.json` (HostSweep, PortProbe, …) |
| `--exclude LIST` | IPs / networks / names never to touch |
| `--max-hosts N` | refuse to run on more hosts than this (default 65536) |
| `-c N` / `--rate N` / `-t SEC` | parallelism, new connections per second, network timeout |
| `-o FILE` | write `.json`, `.jsonl`, `.csv` or `.md` (repeatable) |
| `--format json\|jsonl\|csv` | machine output on stdout instead of the table |
| `--min-severity LEVEL` / `--findings-only` | filter what is shown |
| `-q` / `--debug` / `--no-color` | quiet, per-host errors, plain output |

## Output

The table goes to stdout and progress to stderr, so `> file` keeps only results. With `-o` you get:

- **`.json`** — everything: results, findings (check id, severity, evidence, remediation) and a severity summary. Other tools read it with `--from`.
- **`.csv`** — the results table, safe to open in Excel (cells starting with `= + - @` are escaped).
- **`.md`** — findings and results as Markdown tables, ready to paste into a report.
- **`.jsonl`** — one result per line, for `jq` and log pipelines.

## Chaining

```bash
lapsaudit 10.0.0.10 -u alice -p 'Summer2026!' -d CORP -o laps.json
smbaudit --from hosts.json -u alice -p 'Summer2026!' -d CORP   # where the shared local admin works
adposture 10.0.0.10 -u alice -p 'Summer2026!' -d CORP
```

## Safety

Read-only LDAP. LAPS password values are never printed, logged or written to output files; only the fact that they were readable is reported.

- Scope is explicit: nothing is scanned that is not on the command line, in `-iL` or in `--from`, and `--exclude` always wins.
- `--rate`, `-c` and `-t` keep the load predictable on fragile networks.
- Use it only on networks you are authorised to test.

## Tested against

A Docker lab (`10.77.0.0/24`) with a Samba AD domain controller, Samba file servers (SMB1 with signing off, and SMB3 with signing required), Redis, MongoDB, PostgreSQL, MySQL, Memcached, Apache 2.4.49, nginx 1.18 with TLS 1.0, Tomcat 8.5, a legacy host with vsftpd, telnet, SNMP and weak SSH, and xrdp — plus a real Windows 11 24H2 host. The lab DC's schema was extended with the legacy LAPS attributes; two computers got (fake) LAPS passwords, one of them long expired, and Domain Users received the read right on CN=Computers. All cases were reported and no value appeared in any output.

## The toolkit

One tool per step of an internal network penetration test. Each one does one job, reads the previous one's JSON with `--from`, and writes findings with severity, evidence and remediation.

| # | Tool | Finds |
|---|---|---|
| 1 | [HostSweep](https://github.com/BegdeBekir/HostSweep) | Live hosts, NetBIOS names, domain controllers, MAC vendors |
| 2 | [PortProbe](https://github.com/BegdeBekir/PortProbe) | Open TCP/UDP ports with service, product and version |
| 4 | [LegacyWindows](https://github.com/BegdeBekir/LegacyWindows) | End-of-life Windows (2000 … 2012 R2, old 10/11), SMBv1, MS17-010 |
| 5 | [VersionHunter](https://github.com/BegdeBekir/VersionHunter) | End-of-life software and versions with known critical CVEs |
| 6 | [SMBAudit](https://github.com/BegdeBekir/SMBAudit) | SMB signing, SMB1, null sessions, guest access, readable / writable shares |
| 7 | [ShareSecrets](https://github.com/BegdeBekir/ShareSecrets) | Passwords, keys, vaults, unattend files and backups inside readable shares |
| 8 | [GPPHunter](https://github.com/BegdeBekir/GPPHunter) | GPP cpassword (MS14-025) and passwords in logon scripts on SYSVOL / NETLOGON |
| 9 | [LDAPAudit](https://github.com/BegdeBekir/LDAPAudit) | LDAP signing, LDAPS channel binding, anonymous search, cleartext binds |
| 10 | [ADPosture](https://github.com/BegdeBekir/ADPosture) | AD password policy, krbtgt age, privileged groups, risky account flags, stale and EOL objects |
| 11 | [KerberosAudit](https://github.com/BegdeBekir/KerberosAudit) | AS-REP roastable and Kerberoastable accounts, DES / RC4 on the KDC, accounts without AES keys |
| 12 | [DelegationAudit](https://github.com/BegdeBekir/DelegationAudit) | Unconstrained, constrained (protocol transition) and resource-based delegation paths |
| 13 | [ADCSAudit](https://github.com/BegdeBekir/ADCSAudit) | AD CS: ESC1, ESC2, ESC3, ESC4, ESC5, ESC8, ESC9, ESC13, ESC15 |
| 14 | **LAPSAudit** | LAPS coverage, stopped rotation, who can read local admin passwords |
| 15 | [MAQCheck](https://github.com/BegdeBekir/MAQCheck) | MachineAccountQuota, SeMachineAccountPrivilege, CreateChild ACEs, user-created computers |
| 16 | [CoercionSurface](https://github.com/BegdeBekir/CoercionSurface) | PrinterBug, PetitPotam, DFSCoerce, ShadowCoerce, MS-EVEN, WebClient — detected, never triggered |
| 17 | [ZeroLogonCheck](https://github.com/BegdeBekir/ZeroLogonCheck) | Non-destructive CVE-2020-1472 (ZeroLogon) test |
| 18 | [RPCMap](https://github.com/BegdeBekir/RPCMap) | Anonymous RPC endpoint-mapper inventory with interface names, roles and attack surface |
| 19 | [RelaySurface](https://github.com/BegdeBekir/RelaySurface) | NTLM relay targets: SMB signing, DC LDAP signing / LDAPS channel binding, HTTP(S) NTLM endpoints |
| 20 | [RDPAudit](https://github.com/BegdeBekir/RDPAudit) | NLA, Standard RDP Security, TLS and certificate, OS build, BlueKeep-era hosts |
| 21 | [WinRMAudit](https://github.com/BegdeBekir/WinRMAudit) | WinRM / OMI listeners: Basic and CredSSP auth, unauthenticated Identify, OMIGOD, OS build, certificate |
| 22 | [WSUSAudit](https://github.com/BegdeBekir/WSUSAudit) | WSUS over HTTP, client update policy in Group Policy, user-proxy detection, CVE-2025-59287 surface |
| 23 | [NameResAudit](https://github.com/BegdeBekir/NameResAudit) | LLMNR / NBT-NS / mDNS: passive capture of poisonable queries, responders per host, GPO check |
| 24 | [WPADCheck](https://github.com/BegdeBekir/WPADCheck) | WPAD: wpad.<domain> in DNS and what it serves, PAC servers, LLMNR fall-through, DisableWpad policy |
| 25 | [IPv6Audit](https://github.com/BegdeBekir/IPv6Audit) | Unmanaged IPv6: DHCPv6 clients with no DHCPv6 server (mitm6), router advertisements, DHCPv6 servers, IPv6 GPO |
| 26 | [DNSAudit](https://github.com/BegdeBekir/DNSAudit) | DNS servers: zone transfer (AXFR), unsigned dynamic updates, open recursion, version / end-of-life BIND |
| 27 | [DHCPAudit](https://github.com/BegdeBekir/DHCPAudit) | DHCP servers on the segment (rogue / multiple) and what they hand out: WPAD, DNS, WINS / node type, PXE |
| 28 | [SNMPAudit](https://github.com/BegdeBekir/SNMPAudit) | Vendor-default SNMP communities, what they expose (Windows users, process command lines), writable communities, SNMPv3 engine |
| 29 | [InfraAudit](https://github.com/BegdeBekir/InfraAudit) | Cisco Smart Install, device configs on TFTP, HSRP / VRRP without real authentication |
| 30 | [IPMIAudit](https://github.com/BegdeBekir/IPMIAudit) | BMC / IPMI on UDP 623: cipher suite 0, IPMI 2.0 RAKP hash exposure, anonymous login, IPMI 1.5 weak auth |

## License

MIT — see [LICENSE](LICENSE).
