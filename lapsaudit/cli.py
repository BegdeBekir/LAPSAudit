"""LAPSAudit — local administrator password management in Active Directory: is LAPS (legacy or Windows LAPS)
deployed, which computers are not covered or have stopped rotating, who can read the passwords, and can the
current account read them. Password values are never printed or stored."""
from __future__ import annotations

import functools
import re
import struct
from datetime import datetime, timezone

from . import __version__
from . import _ad as ad
from . import _core as core
from . import _ldap as L
from . import _sd as SD

LEGACY_PWD, LEGACY_EXP = "ms-Mcs-AdmPwd", "ms-Mcs-AdmPwdExpirationTime"
WIN_PWD, WIN_ENC, WIN_EXP, WIN_DSRM = "msLAPS-Password", "msLAPS-EncryptedPassword", "msLAPS-PasswordExpirationTime", "msLAPS-EncryptedDSRMPassword"
SECRET_ATTRS = (LEGACY_PWD, WIN_PWD)
UAC_DISABLED, UAC_SERVER_TRUST, UAC_RODC = 0x2, 0x2000, 0x4000000


SID_RE = re.compile(rb"S-1-5-[0-9]+(?:-[0-9]+)*")


def decryptor_sids(blob: bytes) -> list:
    """Authorized decryptor SIDs of a Windows LAPS encrypted password (msLAPS-EncryptedPassword /
    msLAPS-EncryptedDSRMPassword): the DPAPI-NG protection descriptor ("SID=S-1-5-...") inside the CMS envelope after
    the 16-byte header. Nothing is decrypted."""
    out = []
    for m in SID_RE.findall(blob[16:]) + SID_RE.findall(blob[16:].replace(bytes(1), b"")):
        sid = m.decode()
        if sid not in out:
            out.append(sid)
    return out


class Audit:
    def __init__(self, host, c, d: ad.Domain, args) -> None:
        self.host, self.c, self.d, self.args = host, c, d, args
        self.rows: list[dict] = []
        self.findings: list[core.Finding] = []
        self.names: dict = {}
        self.now = datetime.now(timezone.utc)

    def row(self, item, value, verdict, detail="") -> None:
        self.rows.append({"host": self.host, "domain": self.d.dns, "item": item, "value": value, "verdict": verdict, "detail": detail})

    def find(self, check, title, sev, detail, remediation, evidence) -> None:
        self.findings.append(core.Finding(self.host, 389, check, title, sev, detail, evidence, remediation))

    def resolve(self, sid: str) -> str:
        n = SD.sid_name(sid, self.d.sid, self.names)
        if n != sid or not sid.startswith("S-1-5-21-"):
            return n
        try:
            r = self.c.search(self.d.base, "(objectSid=%s)" % sid, ["sAMAccountName"], page_size=0)
            n = r[0].get("sAMAccountName") if r else sid
        except L.LDAPError:
            n = sid
        self.names[sid] = n
        return n

    def schema(self) -> dict:
        """{lDAPDisplayName: schemaIDGUID} for the LAPS attributes present in the schema."""
        out = {}
        try:
            filt = "(|%s)" % "".join("(lDAPDisplayName=%s)" % a for a in (LEGACY_PWD, LEGACY_EXP, WIN_PWD, WIN_ENC, WIN_EXP, WIN_DSRM))
            for e in self.c.search(self.d.schema or "CN=Schema," + self.d.config, filt, ["lDAPDisplayName", "schemaIDGUID"], L.ONELEVEL, 0):
                out[e.get("lDAPDisplayName")] = SD.guid_str(e.bytes("schemaIDGUID")) if len(e.bytes("schemaIDGUID")) == 16 else ""
        except L.LDAPError as e:
            core.debug("schema: %s" % e)
        return out

    def run(self) -> None:
        sch = self.schema()
        legacy, windows = LEGACY_PWD in sch, WIN_EXP in sch
        self.row("schema: legacy LAPS (ms-Mcs-AdmPwd)", "present" if legacy else "absent", "info")
        self.row("schema: Windows LAPS (msLAPS-*)", "present" if windows else "absent", "info")
        attrs = ["sAMAccountName", "userAccountControl", "operatingSystem", "lastLogonTimestamp", "primaryGroupID"]
        attrs += [a for a in (LEGACY_PWD, LEGACY_EXP, WIN_PWD, WIN_ENC, WIN_EXP) if a in sch]
        comps = [e for e in self.c.search(self.d.base, "(objectCategory=computer)", attrs)
                 if not e.int("userAccountControl") & (UAC_DISABLED | UAC_SERVER_TRUST | UAC_RODC) and e.int("primaryGroupID") not in (516, 521)]
        active = [e for e in comps if (ad.age_days(e.get("lastLogonTimestamp"), self.now) or 0) <= self.args.active_days
                  or not e.get("lastLogonTimestamp")]
        covered, missing, expired, readable = [], [], [], []
        decryptors: dict = {}
        for e in comps:
            exp = L.filetime(e.get(LEGACY_EXP)) or L.filetime(e.get(WIN_EXP))
            name = e.get("sAMAccountName")
            if exp:
                covered.append(name)
                if (self.now - exp).days > self.args.expired_days:
                    expired.append("%s (expired %d days ago)" % (name, (self.now - exp).days))
            elif e in active:
                missing.append(name)
            if any(e.raw(a) and e.raw(a)[0] for a in SECRET_ATTRS):
                readable.append(name)
            enc = e.raw(WIN_ENC) if WIN_ENC in sch else None
            if enc and enc[0]:
                for sid in decryptor_sids(enc[0]):
                    decryptors.setdefault(sid, []).append(name)
        n = len(comps)
        self.row("computers (enabled, non-DC)", n, "info")
        self.row("with a LAPS password", len(covered), "ok" if n and len(covered) == n else "weak",
                 "%d%%" % (100 * len(covered) // n) if n else "")
        self.row("active without LAPS (%d days)" % self.args.active_days, len(missing), "weak" if missing else "ok", ", ".join(missing[:8]))
        self.row("rotation stopped (expired > %d days)" % self.args.expired_days, len(expired), "weak" if expired else "ok", ", ".join(expired[:5]))
        self.row("clear-text passwords readable by this account", len(readable), "weak" if readable else "ok", ", ".join(readable[:8]))

        if not (legacy or windows) or not covered:
            self.find("laps-not-deployed", "LAPS is not deployed", "high",
                      "%s No computer has a managed local administrator password, so local admin passwords are probably shared "
                      "(image or GPO): one hash opens every workstation (pass-the-hash / lateral movement)." %
                      ("Neither legacy LAPS nor Windows LAPS attributes exist in the schema." if not (legacy or windows) else
                       "The LAPS schema exists but no computer has a password expiration time."),
                      "Deploy Windows LAPS (built into Windows since April 2023) with Update-LapsADSchema and a GPO / Intune policy.",
                      {"schema_legacy": legacy, "schema_windows": windows, "computers": n})
        elif missing:
            self.find("laps-coverage-gap", "%d active computer(s) without LAPS" % len(missing), "medium",
                      "%d of %d enabled computers have a LAPS password; these active ones do not: %s." % (
                          len(covered), n, ", ".join(missing[:40]) + (" …" if len(missing) > 40 else "")),
                      "Link the LAPS policy to every OU that holds workstations and servers and check the client-side event log.",
                      {"computers": missing})
        if expired:
            self.find("laps-rotation-stopped", "%d computer(s) stopped rotating their LAPS password" % len(expired), "low",
                      "Password expiration is far in the past: the client no longer applies the policy, so the old password stays "
                      "valid: %s." % ", ".join(expired[:30]), "Check the LAPS client / policy on these hosts.", {"computers": expired})
        if readable:
            admin = self.bound_is_admin()
            self.find("laps-password-readable", "This account can read %d LAPS password(s)" % len(readable), "info" if admin else "high",
                      "The account used for the audit (%s) received clear-text %s values for: %s. Values are not shown.%s" % (
                          L.creds_from_args(self.args).user, "/".join(a for a in SECRET_ATTRS if a in sch), ", ".join(readable[:30]),
                          " It is a tier-0 admin, so this is expected." if admin else " It is not a tier-0 admin: every computer it can "
                          "read is one local-admin logon away."),
                      "Grant read access to LAPS passwords only to the groups that administer those computers "
                      "(Set-AdmPwdReadPasswordPermission / Set-LapsADReadPasswordPermission).", {"computers": readable, "admin": admin})
        self.decryptors(decryptors)
        if windows:
            self.dsrm()
        self.readers(sch)

    def decryptors(self, decryptors: dict) -> None:
        """Who can decrypt the encrypted Windows LAPS passwords this account could read (ADPasswordEncryptionPrincipal)."""
        broad = []
        for sid, comps in sorted(decryptors.items(), key=lambda kv: -len(kv[1])):
            who = self.resolve(sid)
            wide = SD.is_broad(sid)
            privileged = SD.is_privileged(sid, self.d.sid)
            self.row("authorized decryptor: %s" % who, len(comps), "weak" if wide else ("ok" if privileged else "info"),
                     ", ".join(comps[:5]))
            if wide:
                broad.append("%s (%d computers)" % (who, len(comps)))
        if broad:
            self.find("laps-broad-decryptor", "Encrypted LAPS passwords can be decrypted by broad groups", "critical",
                      "Windows LAPS encrypts the password to an authorized decryptor (ADPasswordEncryptionPrincipal). For these "
                      "computers it is a group every domain user belongs to: %s. Anyone who can read the encrypted attribute "
                      "decrypts it with their own logon (DPAPI-NG)." % "; ".join(broad),
                      "Set ADPasswordEncryptionPrincipal to the admin group of those computers (default Domain Admins) and "
                      "rotate the passwords (Reset-LapsPassword).", {"decryptors": broad})

    def dsrm(self) -> None:
        """Domain controllers that back up their DSRM password with Windows LAPS (msLAPS-PasswordExpirationTime on the DC)."""
        try:
            dcs = self.c.search(self.d.base, "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))",
                                ["sAMAccountName", WIN_EXP])
        except L.LDAPError as e:
            core.debug("DCs: %s" % e)
            return
        backed = [e.get("sAMAccountName") for e in dcs if e.get(WIN_EXP)]
        self.row("DCs backing up the DSRM password (Windows LAPS)", "%d / %d" % (len(backed), len(dcs)),
                 "ok" if dcs and len(backed) == len(dcs) else "info",
                 ", ".join(sorted(set(e.get("sAMAccountName") for e in dcs) - set(backed))[:8]) and
                 "not: " + ", ".join(sorted(set(e.get("sAMAccountName") for e in dcs) - set(backed))[:8]))

    def bound_is_admin(self) -> bool:
        user = L.creds_from_args(self.args).user.lower()
        priv = ad.privileged_members(self.c, self.d, ["Domain Admins", "Enterprise Admins", "Administrators"])
        return any(e.get("sAMAccountName").lower() == user for g in priv.values() for e in g)

    def readers(self, sch) -> None:
        guids = {g: n for n, g in sch.items() if n in (LEGACY_PWD, WIN_PWD, WIN_ENC, WIN_DSRM) and g}
        if not guids:
            return
        try:
            objs = self.c.search(self.d.base, "(|(objectClass=organizationalUnit)(objectClass=container)(objectClass=domainDNS))",
                                 ["nTSecurityDescriptor"], L.SUBTREE, 500, sd_flags=0x4)
        except L.LDAPError as e:
            core.debug("ACLs: %s" % e)
            return
        readers, broad = {}, []
        for o in objs:
            try:
                sd = SD.parse(o.bytes("nTSecurityDescriptor"))
            except (ValueError, IndexError, struct.error):
                continue
            for a in sd.dacl or []:
                if not a.allow or SD.is_privileged(a.sid, self.d.sid):
                    continue
                full = a.mask & SD.GENERIC_ALL or a.mask & SD.FULL_CONTROL == SD.FULL_CONTROL
                cr = a.mask & SD.CONTROL_ACCESS and (a.object_type in guids or (not a.object_type and a.inherited_object_type in ("", "bf967a86-0de6-11d0-a285-00aa003049e2")))
                if not (full or cr) or a.inherited:
                    continue
                what = guids.get(a.object_type, "all extended rights" if not full else "GenericAll")
                who = self.resolve(a.sid)
                ou = o.dn
                readers.setdefault(who, set()).add("%s on %s" % (what, ou))
                if SD.is_broad(a.sid):
                    broad.append("%s: %s on %s" % (who, what, ou))
        for who, where in sorted(readers.items()):
            self.row("password readers: %s" % who, len(where), "weak" if any(who in b for b in broad) else "info", "; ".join(sorted(where)[:3]))
        if broad:
            self.find("laps-broad-readers", "LAPS passwords readable by broad groups", "critical",
                      "These ACEs let everyone in a broad group read local administrator passwords: %s. Any domain user becomes "
                      "local admin on the affected computers." % "; ".join(sorted(set(broad))[:20]),
                      "Remove the ACEs; grant read only to the admin group of each OU.", {"aces": sorted(set(broad))})


def audit(host: str, args):
    try:
        c, d = ad.open_domain(host, args)
    except (OSError, L.LDAPError, ValueError, IndexError, ConnectionError) as e:
        core.debug("%s: %s" % (host, e))
        return None
    a = Audit(host, c, d, args)
    try:
        a.run()
    except L.LDAPError as e:
        core.debug("%s: %s" % (host, e))
    finally:
        c.close()
    return a.rows, a.findings


async def run(args) -> int:
    if not args.user:
        core.info("lapsaudit: an account is needed (-u / -p or -H)", False)
        return 2
    targets = core.build_targets(args, services=("ldap", "kerberos"), ports=(389, 88))
    hosts = list(dict.fromkeys(t.host for t in targets))[:1]
    report = core.Report("lapsaudit", __version__, targets=len(hosts))
    res = await core.run_all(hosts, functools.partial(audit, args=args), 2, args.rate, False, "dcs")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    if not any(res):
        core.info("lapsaudit: could not bind to LDAP on %s — use --debug" % ", ".join(hosts), False)
        return 1
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("domain", "DOMAIN"), ("item", "ITEM"), ("value", "VALUE"), ("verdict", "VERDICT"), ("detail", "DETAIL")]


def parser():
    p = core.base_parser("lapsaudit", "LAPS deployment and exposure: coverage, stopped rotation, who can read local admin passwords. "
                         "Password values are never shown.", __version__,
                         epilog="examples:\n  lapsaudit 10.0.0.10 -u alice -p 'Summer2026!' -d CORP\n"
                                "  lapsaudit 10.0.0.10 -u alice -H <NT hash> -d CORP -o laps.json")
    ad.add_auth_args(p)
    g = p.add_argument_group("options")
    g.add_argument("--active-days", type=int, default=90, help="a computer counts as active if it logged on within N days (default %(default)s)")
    g.add_argument("--expired-days", type=int, default=30, help="report passwords expired for more than N days (default %(default)s)")
    p.set_defaults(timeout=15.0)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
