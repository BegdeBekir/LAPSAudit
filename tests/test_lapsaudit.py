import argparse
import json
import uuid
from datetime import datetime, timedelta, timezone

from fake_ldap import FakeDirectory, FakeEntry, sid_bytes

from lapsaudit import _sd as SD
from lapsaudit import cli

BASE = "DC=corp,DC=local"
SCHEMA = "CN=Schema,CN=Configuration," + BASE
DOM = "S-1-5-21-1-2-3"
PWD_GUID = "b85945f3-935d-43ce-876d-d5dd938407ee"
SECRET = "S3cretLapsValue!"


def ft(days):
    t = datetime.now(timezone.utc) + timedelta(days=days)
    return str(int((t - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 10_000_000))


def comp(name, rid, pwd=None, exp=None, uac=0x1000, last=-2, pg=515):
    kw = {"lastLogonTimestamp": ft(last)}
    if pwd:
        kw["ms-Mcs-AdmPwd"] = pwd
    if exp is not None:
        kw["ms-Mcs-AdmPwdExpirationTime"] = ft(exp)
    return FakeEntry("CN=%s,OU=Workstations,%s" % (name, BASE), objectClass=["computer"], sAMAccountName=name + "$",
                     userAccountControl=uac, primaryGroupID=pg, objectSid=sid_bytes("%s-%d" % (DOM, rid)), **kw)


def directory(schema=True, comps=None, ou_aces=()):
    entries = [FakeEntry(BASE, objectClass=["domain", "domainDNS"], objectSid=sid_bytes(DOM)),
               FakeEntry("CN=Domain Admins,CN=Users," + BASE, objectClass=["group"], sAMAccountName="Domain Admins",
                         objectSid=sid_bytes(DOM + "-512")),
               FakeEntry("CN=alice,CN=Users," + BASE, objectClass=["user"], sAMAccountName="alice", objectSid=sid_bytes(DOM + "-1105")),
               FakeEntry("CN=WksAdmins,CN=Users," + BASE, objectClass=["group"], sAMAccountName="WksAdmins", objectSid=sid_bytes(DOM + "-1300")),
               FakeEntry("OU=Workstations," + BASE, objectClass=["organizationalUnit"],
                         nTSecurityDescriptor=SD.build(DOM + "-512", list(ou_aces)))]
    if schema:
        entries += [FakeEntry("CN=ms-Mcs-AdmPwd," + SCHEMA, objectClass=["attributeSchema"], lDAPDisplayName="ms-Mcs-AdmPwd",
                              schemaIDGUID=uuid.UUID(PWD_GUID).bytes_le),
                    FakeEntry("CN=ms-Mcs-AdmPwdExpirationTime," + SCHEMA, objectClass=["attributeSchema"],
                              lDAPDisplayName="ms-Mcs-AdmPwdExpirationTime", schemaIDGUID=uuid.uuid4().bytes_le)]
    entries += comps if comps is not None else [
        comp("WS01", 2001, SECRET, exp=10), comp("WS02", 2002, exp=-200), comp("WS03", 2003), comp("OLD", 2004, last=-400),
        comp("OFF", 2005, uac=0x1002), comp("DC01", 1000, uac=0x82000, pg=516)]
    return FakeDirectory(entries)


def run(monkeypatch, d, user="alice"):
    monkeypatch.setattr(cli.L, "connect", lambda *a, **k: d)
    a = argparse.Namespace(user=user, password="x", domain="CORP", hashes=None, ldaps=False, ldap_port=0, timeout=2,
                           active_days=90, expired_days=30)
    rows, findings = cli.audit("10.0.0.10", a)
    return rows, {f.check: f for f in findings}, findings


def test_partial_deployment(monkeypatch):
    rows, by, findings = run(monkeypatch, directory())
    assert by["laps-coverage-gap"].evidence["computers"] == ["WS03$"]          # OLD inactive, OFF disabled, DC excluded
    assert by["laps-rotation-stopped"].evidence["computers"][0].startswith("WS02$")
    assert by["laps-password-readable"].severity == "high"
    assert by["laps-password-readable"].evidence["computers"] == ["WS01$"]
    dump = json.dumps([r for r in rows]) + json.dumps([f.__dict__ for f in findings], default=str)
    assert SECRET not in dump


def test_not_deployed(monkeypatch):
    _, by, _ = run(monkeypatch, directory(schema=False, comps=[comp("WS01", 2001)]))
    assert by["laps-not-deployed"].severity == "high"
    _, by, _ = run(monkeypatch, directory(comps=[comp("WS01", 2001)]))
    assert "no computer has a password expiration" in by["laps-not-deployed"].detail.lower() or "but no computer" in by["laps-not-deployed"].detail


def test_broad_and_delegated_readers(monkeypatch):
    aces = [SD.Ace(SD.ACCESS_ALLOWED_OBJECT, 0, SD.CONTROL_ACCESS | SD.READ_PROP, DOM + "-513", PWD_GUID),
            SD.Ace(SD.ACCESS_ALLOWED_OBJECT, 0, SD.CONTROL_ACCESS | SD.READ_PROP, DOM + "-1300", PWD_GUID),
            SD.Ace(SD.ACCESS_ALLOWED, 0, SD.FULL_CONTROL, DOM + "-512")]
    rows, by, _ = run(monkeypatch, directory(ou_aces=aces))
    assert by["laps-broad-readers"].severity == "critical"
    assert by["laps-broad-readers"].evidence["aces"] == ["Domain Users: ms-Mcs-AdmPwd on OU=Workstations,DC=corp,DC=local"]
    readers = {r["item"]: r["verdict"] for r in rows if r["item"].startswith("password readers")}
    assert readers == {"password readers: Domain Users": "weak", "password readers: WksAdmins": "info"}


def test_admin_reading_is_info(monkeypatch):
    d = directory()
    d.entries[2].attrs["memberof"] = [b"CN=Domain Admins,CN=Users," + BASE.encode()]
    _, by, _ = run(monkeypatch, d)
    assert by["laps-password-readable"].severity == "info"


def test_requires_account():
    assert cli.main(["10.0.0.10"]) == 2
