# LAPSAudit

[![CI](https://github.com/BegdeBekir/LAPSAudit/actions/workflows/ci.yml/badge.svg)](https://github.com/BegdeBekir/LAPSAudit/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Audit LAPS (legacy and Windows LAPS): coverage gaps, computers that stopped rotating, broad groups that can read local administrator passwords, and whether your own account can — without ever printing a password.**

![LAPSAudit — a real run](docs/demo.svg)

<sub>A real run, recorded for this README — where it ran is in the window title and under [Tested against](#tested-against).</sub>

Windows LAPS: for every msLAPS-EncryptedPassword the account can read, the authorized decryptor SID is taken from
the DPAPI-NG protection descriptor (nothing is decrypted) and listed per group; domain controllers that back up the
DSRM password are counted.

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

Step **14** of the pentest toolkit — see [the full list](#the-toolkit). How the tools fit together, and which steps of a pentest they deliberately leave to other tools: [Internal pentest usage](https://github.com/BegdeBekir/PentestToolkit/blob/main/INTERNAL_PENTEST_USAGE.md) · [Wi-Fi usage](https://github.com/BegdeBekir/PentestToolkit/blob/main/WIFI_USAGE.md) · [Recon & web usage](https://github.com/BegdeBekir/PentestToolkit/blob/main/WEB_USAGE.md).

## What it finds

| Check | Severity | What it means |
|---|---|---|
| `laps-broad-decryptor` | critical | encrypted Windows LAPS passwords whose authorized decryptor (ADPasswordEncryptionPrincipal) is a group every user is in |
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

One tool per step of a penetration test — internal network and Active Directory, Wi-Fi and BLE, external recon and web applications. Each one does one job, reads the previous one's JSON with `--from`, and writes findings with severity, evidence and remediation. Workflow guides and the hub: [BegdeBekir/PentestToolkit](https://github.com/BegdeBekir/PentestToolkit).

| # | Tool | Finds |
|---|---|---|
| 1 | [HostSweep](https://github.com/BegdeBekir/HostSweep) | Live hosts, NetBIOS names, domain controllers, MAC vendors |
| 2 | [PortProbe](https://github.com/BegdeBekir/PortProbe) | Open TCP/UDP ports with service, product and version |
| 3 | [SegmentCheck](https://github.com/BegdeBekir/SegmentCheck) | Does the network segmentation hold from where you stand? Zone-by-zone reachability evidence — open, reset, dropped or router-rejected per port, with sampling for large ranges, allowed flows and opt-in egress checks |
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
| 19 | [RelaySurface](https://github.com/BegdeBekir/RelaySurface) | NTLM relay targets: SMB signing, DC LDAP signing / LDAPS channel binding, HTTP(S) NTLM endpoints with Extended Protection verified, SQL Server |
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
| 31 | [TLSAudit](https://github.com/BegdeBekir/TLSAudit) | TLS / SSL audit: SSLv2/v3, TLS 1.0/1.1, weak suites, weak DH, CRIME, renegotiation, fallback SCSV, certificates — direct and STARTTLS |
| 32 | [SSHAudit](https://github.com/BegdeBekir/SSHAudit) | SSH server audit: weak algorithms, Terrapin, weak / DSA / cloned host keys, password and 'none' auth, CVEs |
| 33 | [CleartextAudit](https://github.com/BegdeBekir/CleartextAudit) | Services that take passwords in clear text: Telnet, r-services, FTP, mail before STARTTLS, HTTP Basic / forms, LDAP simple bind |
| 34 | [FTPAudit](https://github.com/BegdeBekir/FTPAudit) | FTP audit: anonymous access and what it exposes, writable folders, FTP bounce, mod_copy, backdoored / vulnerable versions |
| 35 | [NFSAudit](https://github.com/BegdeBekir/NFSAudit) | NFS / ONC RPC audit: exports and who may mount them, root_squash, world-writable exports, exposed files, NIS, legacy RPC daemons |
| 36 | [RemoteAccessAudit](https://github.com/BegdeBekir/RemoteAccessAudit) | Remote-control exposure: VNC without / with weak auth, open X11 displays, Radmin, Citrix, TeamViewer, AnyDesk, pcAnywhere, DameWare |
| 37 | [SMTPAudit](https://github.com/BegdeBekir/SMTPAudit) | Mail server audit: open relay (no DATA ever sent), VRFY / EXPN / RCPT user enumeration, internal spoofing, STARTTLS, NTLM leak, CVEs |
| 38 | [NTPAudit](https://github.com/BegdeBekir/NTPAudit) | NTP server audit: time source and clock offset, mode 6 READVAR, MONLIST amplification (CVE-2013-5211), ntpd CVEs |
| 39 | [PrinterAudit](https://github.com/BegdeBekir/PrinterAudit) | Printer and print server audit: raw / PJL port and file system, IPP job and owner disclosure, CUPS admin and CVEs, LPD |
| 40 | [DBExposure](https://github.com/BegdeBekir/DBExposure) | Database exposure: unauthenticated Redis (incl. TLS and Sentinel) / MongoDB / Neo4j / Elasticsearch / CouchDB / Cassandra / ClickHouse / InfluxDB / Memcached, PostgreSQL trust, missing TLS, SQL Server / Oracle versions |
| 41 | [DevOpsExposure](https://github.com/BegdeBekir/DevOpsExposure) | DevOps exposure: open Docker API and registries, anonymous Kubernetes API / kubelet / etcd, Consul, Nomad, Vault, Jenkins, Jupyter, Portainer and more |
| 42 | [MiddlewareExposure](https://github.com/BegdeBekir/MiddlewareExposure) | Middleware exposure: Tomcat manager and AJP (Ghostcat), JBoss invokers, WebLogic T3, Actuator / Jolokia, RMI, ActiveMQ, Kafka, MQTT, ZooKeeper, Solr, YARN, Spark, Flink |
| 43 | [WebInventory](https://github.com/BegdeBekir/WebInventory) | Web inventory: status, title, server, technology, auth and favicon hash for every web port, plus versions / CVEs, NTLM name leak, WebDAV, TRACE, listings and .git / .env / server-status leaks |
| 44 | [PanelHunter](https://github.com/BegdeBekir/PanelHunter) | Find management and admin web interfaces — BMCs, hypervisors, firewalls, network and storage devices, database admin tools, app-server managers, monitoring and remote-admin consoles — with version, login type, open and clear-text logins and known critical versions |
| 45 | [DefaultLogin](https://github.com/BegdeBekir/DefaultLogin) | Opt-in check of documented vendor default credentials — Tomcat Manager, Jenkins, Grafana, Zabbix, SonarQube, Nexus, RabbitMQ, ActiveMQ, Elasticsearch, BMCs over Redfish, MySQL, PostgreSQL, SQL Server, Redis, FTP and Telnet devices — with hard caps on attempts |
| 46 | [ACLAudit](https://github.com/BegdeBekir/ACLAudit) | Active Directory ACL attack paths — DCSync rights, control of the domain, AdminSDHolder, tier-0 groups / users / DCs, writable GPOs and gPLink, broad groups with control, non-admin owners and gMSA readers — marking the ones the audit account can use now |
| 47 | [TrustAudit](https://github.com/BegdeBekir/TrustAudit) | Active Directory trusts and what crosses them — SID filtering, SID history over forest trusts, TGT delegation, selective authentication, RC4 trust keys, stale trusts, foreign principals in admin groups and SID-history backdoors |
| 48 | [Pre2kAudit](https://github.com/BegdeBekir/Pre2kAudit) | Pre-Windows 2000 computer accounts whose password is their own name, computers still flagged PASSWD_NOTREQD, and the Pre-Windows 2000 Compatible Access group — with optional one-shot Kerberos verification |
| 49 | [DCVulnCheck](https://github.com/BegdeBekir/DCVulnCheck) | Domain controller weaknesses in one pass — noPac, BadSuccessor, end-of-life DCs, RODC credential caching, fake or leftover DCs, and the security policy that really applies to the DCs (ZeroLogon exemptions, NTLMv1, LM hashes, anonymous access, dangerous user rights) |
| 50 | [ADIDNSAudit](https://github.com/BegdeBekir/ADIDNSAudit) | Active Directory-integrated DNS as an attack surface — non-secure dynamic updates, who may add records (wildcard / WPAD spoofing over LDAP), existing wildcard and WPAD records and their owners, records ordinary accounts can repoint, DnsUpdateProxy and zone permissions |
| 51 | [SCCMAudit](https://github.com/BegdeBekir/SCCMAudit) | Configuration Manager (SCCM / MECM) attack surface — AD publication and who can write it, management point version and CVE-2024-43468, anonymous distribution points, the AdminService relay target, PXE, SMB signing on site systems and SCCM accounts that are domain admins |
| 52 | [UserEnum](https://github.com/BegdeBekir/UserEnum) | What a domain controller reveals about its accounts to someone without credentials — SAMR null sessions, LSA RID cycling, anonymous LDAP, the password / lockout policy, quiet name checks with CLDAP pings, and AS-REP roastable accounts — plus a clean user list for the next tool |
| 53 | [SMBVulnCheck](https://github.com/BegdeBekir/SMBVulnCheck) | The well-known unauthenticated SMB server bugs — MS17-010, a DoublePulsar implant already in place, SMBGhost / SMBleed exposure and vulnerable or unsupported Samba releases — tested the read-only way |
| 54 | [ExchangeAudit](https://github.com/BegdeBekir/ExchangeAudit) | On-premises Exchange from the inside, without credentials — the exact build, end of support, the ProxyLogon / ProxyShell / ProxyNotShell fix level, Extended Protection, Basic authentication left on and what Exchange leaks |
| 55 | [L2Audit](https://github.com/BegdeBekir/L2Audit) | What the switch port gives away, by listening only — DTP trunk negotiation (VLAN hopping), voice VLANs, VTP, spanning-tree root priority, HSRP / VRRP / GLBP without real authentication, OSPF / EIGRP / RIP open to route injection, and CDP / LLDP device disclosure |
| 56 | [VirtAudit](https://github.com/BegdeBekir/VirtAudit) | The hypervisor layer without credentials — exact ESXi / vCenter builds from the vSphere API, end of support, OpenSLP (ESXiArgs), the vCenter DCERPC overflow, the 'ESX Admins' bypass, ESXi services that should be off, and Proxmox VE, Hyper-V, XenServer and Nutanix |
| 57 | [BackupExposure](https://github.com/BegdeBekir/BackupExposure) | The backup infrastructure as the user network sees it, without credentials — rsync modules anyone can download, Veeam service ports, NDMP agents, backup consoles with known pre-auth bugs and agent / media-server ports |
| 58 | [StorageAudit](https://github.com/BegdeBekir/StorageAudit) | Storage reachable from a normal host, without credentials — iSCSI targets that accept logins without CHAP (whole disks, often VM datastores), targets protected only by an initiator name, AFP servers with guest or clear-text logins, and NAS management interfaces with what they leak |
| 59 | [CameraAudit](https://github.com/BegdeBekir/CameraAudit) | IP cameras, NVRs and DVRs on the internal network, without credentials — RTSP streams and snapshots anyone can view, ONVIF with authentication off (user list readable), Basic auth on RTSP, XiongMai DVRIP, old Hikvision firmware |
| 60 | [ICSAudit](https://github.com/BegdeBekir/ICSAudit) | PLCs, RTUs and building-automation controllers reachable from the IT network, identified read-only — Modbus, Siemens S7, EtherNet/IP, BACnet, Omron FINS, IEC 104, DNP3, Niagara Fox |
| 61 | [HostConfigAudit](https://github.com/BegdeBekir/HostConfigAudit) | Credentialed Windows host review over SMB — LSA protection, WDigest, NTLMv1, LLMNR, SMB1 / signing, UAC, RDP NLA, auto-logon password, unquoted service paths, local admins |
| 62 | [LinuxAudit](https://github.com/BegdeBekir/LinuxAudit) | Credentialed, read-only Linux review over SSH — sudo rules, SUID / capabilities, root-equivalent groups, shadow / passwd permissions, cron, NFS, sshd, EOL distribution, pending updates |
| 63 | [HybridIdentityAudit](https://github.com/BegdeBekir/HybridIdentityAudit) | On-premises side of hybrid AD / Microsoft Entra ID — Entra Connect sync accounts and DCSync, Seamless SSO key age, cloud Kerberos trust, AD FS, hybrid-join tenant |
| 64 | [ConfigAudit](https://github.com/BegdeBekir/ConfigAudit) | Offline review of switch, router and firewall configurations — Cisco IOS / NX-OS / ASA, Junos, FortiGate, PAN-OS, MikroTik, ProCurve |
| 65 | [CleartextSniff](https://github.com/BegdeBekir/CleartextSniff) | Credentials and sessions that cross the network in clear text — FTP, Telnet, HTTP Basic and login forms, POP3, IMAP, SMTP AUTH, LDAP simple binds, SNMP communities, TFTP — from a live capture or a pcap, passively |
| 66 | [WiFiSurvey](https://github.com/BegdeBekir/WiFiSurvey) | Every wireless network in range — band, channel, width, 802.11a/b/g/n/ac/ax/be generation, security, PMF, WPS, roaming, vendor, clients |
| 67 | [WiFiCrypto](https://github.com/BegdeBekir/WiFiCrypto) | Wireless encryption judged from beacons — WEP, open, WPA1 / TKIP, WPA2-PSK, PMF off / optional, WPA3 transition mode, SAE without H2E, OWE |
| 68 | [WPSAudit](https://github.com/BegdeBekir/WPSAudit) | Wi-Fi Protected Setup as announced — PIN methods open to brute force / Pixie-Dust, WPS 1.0, unconfigured devices, open push-button windows, device disclosure |
| 69 | [EnterpriseWiFiAudit](https://github.com/BegdeBekir/EnterpriseWiFiAudit) | WPA2/WPA3-Enterprise (802.1X) — cleartext outer identities, EAP-MD5 / LEAP, the RADIUS certificate (self-signed, default, expired, weak, public CA), legacy TLS; optional RADIUS probe |
| 70 | [RogueAPDetect](https://github.com/BegdeBekir/RogueAPDetect) | Rogue access points — evil twins of corporate SSIDs, unknown BSSIDs / vendors against an allowlist, look-alike names, karma / MANA devices, hotspots, ad-hoc networks |
| 71 | [ClientProbeAudit](https://github.com/BegdeBekir/ClientProbeAudit) | What wireless clients give away — remembered networks, probes for open networks (karma / evil-twin bait), hidden SSIDs revealed, real MAC addresses, clients on open / WEP networks |
| 72 | [WiFiAttackDetect](https://github.com/BegdeBekir/WiFiAttackDetect) | Passive wireless intrusion detection — deauthentication floods, spoofed deauth on PMF networks, auth / association floods, beacon floods, cloned BSSIDs, karma, channel-switch abuse |
| 73 | [WLANProfileAudit](https://github.com/BegdeBekir/WLANProfileAudit) | Client Wi-Fi profile review — Windows netsh XML, NetworkManager, wpa_supplicant, Apple mobileconfig: 802.1X server validation, weak EAP, open auto-join, WEP / TKIP, hidden networks, keys in clear text |
| 74 | [WiFiPolicy](https://github.com/BegdeBekir/WiFiPolicy) | Checks the wireless networks in the air against your Wi-Fi policy — allowed security per SSID, PMF, bands, hidden, WPS, allowed access points, forbidden names |
| 75 | [WiFiBaseline](https://github.com/BegdeBekir/WiFiBaseline) | Saves a baseline of the access points in range and reports what changed since — new APs announcing your SSIDs, new / vanished networks, weaker security, WPS switched on, renamed BSSIDs |
| 76 | [WiFiMap](https://github.com/BegdeBekir/WiFiMap) | Joins captures from several locations into one map — where each access point is heard and how strongly: leakage outside the premises, coverage gaps, APs heard only outside |
| 77 | [WiFiTimeline](https://github.com/BegdeBekir/WiFiTimeline) | Time-ordered events from a wireless capture — APs appearing / going silent, SSID / security / channel changes, client auth, association, roaming, deauthentication reasons, handshake starts |
| 78 | [NACAudit](https://github.com/BegdeBekir/NACAudit) | Wired port access control — no 802.1X, network access before authentication (fail-open), weak EAP methods, no MACsec |
| 79 | [VoIPAudit](https://github.com/BegdeBekir/VoIPAudit) | VoIP / SIP — clear-text SIP, registration without authentication, readable IP-phone provisioning files with passwords, unencrypted RTP |
| 80 | [GuestNetAudit](https://github.com/BegdeBekir/GuestNetAudit) | Guest / visitor network separation — client isolation, internal hosts reachable, gateway management, internal DNS, captive portal bypass |
| 81 | [BLEAudit](https://github.com/BegdeBekir/BLEAudit) | Passive Bluetooth Low Energy inventory — factory-named modules, DFU mode, locks / medical / building devices, trackable fixed addresses, trackers, Eddystone URLs, HID devices |
| 82 | [SubdomainHunt](https://github.com/BegdeBekir/SubdomainHunt) | Subdomain discovery without API keys — certificate transparency, web archives, passive DNS, zone transfer, NSEC walking, brute force and permutations, wildcard-aware, with a web probe |
| 83 | [TakeoverCheck](https://github.com/BegdeBekir/TakeoverCheck) | Subdomain takeover — dangling CNAMEs to 50+ cloud / SaaS services, CNAMEs and name servers on unregistered domains, NS delegations nobody serves, dangling MX, SPF includes of unregistered domains |
| 84 | [AssetDiscovery](https://github.com/BegdeBekir/AssetDiscovery) | Organisation footprint — ASNs and announced prefixes, who hosts every address (own range, AWS, Azure, Google, Cloudflare…), related domains from certificates, reverse DNS of own ranges |
| 85 | [URLHarvest](https://github.com/BegdeBekir/URLHarvest) | Every URL the internet remembers for a domain (Wayback, Common Crawl, OTX, urlscan) — secrets in URLs, archived backups and dumps, API versions, admin paths, parameters by vulnerability class |
| 86 | [CloudBucketHunt](https://github.com/BegdeBekir/CloudBucketHunt) | Storage buckets of an organisation on AWS S3, Google Cloud Storage and Azure Blob — which exist, which list publicly, what sensitive objects they expose; opt-in write test |
| 87 | [CodeLeakHunt](https://github.com/BegdeBekir/CodeLeakHunt) | An organisation's secrets in public GitHub code — code search for its domains and internal host names with credential keywords, secret patterns in the matches (masked), its public repositories |
| 88 | [WebPosture](https://github.com/BegdeBekir/WebPosture) | Security posture of many web sites at once — HTTPS / HSTS, certificate and legacy TLS, security headers, cookie flags, CORS, HTTP methods, Host-header injection, verbose errors, version disclosure — one graded row per site |
| 89 | [ContentHunter](https://github.com/BegdeBekir/ContentHunter) | Web content discovery and client-side analysis — crawl, JavaScript endpoints / secrets / internal hosts / source maps, 90 high-value files with soft-404 calibration (.git, .env, dumps, backups, actuator, debug pages, listings) |
| 90 | [APIAuthz](https://github.com/BegdeBekir/APIAuthz) | REST API authorisation tests — unauthenticated access, BOLA / IDOR across users, admin functions for ordinary users, JWT alg none / unverified signatures, sensitive response fields, SQL errors; read-only unless asked |
| 91 | [FindingsCorrelate](https://github.com/BegdeBekir/FindingsCorrelate) | Joins the toolkit's JSON reports — deduplicates, scores every host and finds attack chains that need several findings together (NTLM relay, ESC8, unconstrained delegation + coercion, credential reuse …) |
| 92 | [PentestRunner](https://github.com/BegdeBekir/PentestRunner) | Runs the whole toolkit in pentest order with one command — discovery, every network / AD tool, credentialed host reviews, listeners, Wi-Fi, BLE, offline files, guest, external recon and web — then correlates the results |

## License

MIT — see [LICENSE](LICENSE).
