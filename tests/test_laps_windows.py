"""Windows LAPS: authorized decryptors of msLAPS-EncryptedPassword and DSRM backup on DCs."""
import struct
import uuid

from fake_ldap import FakeEntry
from test_lapsaudit import BASE, DOM, SCHEMA, comp, directory, ft, run

from lapsaudit import cli


def descriptor(sid: str, utf16: bool = False) -> bytes:
    """A stand-in for the CMS envelope: 16-byte header, then the protection descriptor as Windows writes it."""
    text = ("SID=" + sid)
    body = b"\x30\x82\x01\x00" + b"\x06\x09\x2b\x06\x01\x04\x01\x82\x37\x4a\x01" + (text.encode("utf-16-le") if utf16 else
                                                                               b"\x0c\x03SID\x0c" + bytes([len(sid)]) + sid.encode())
    return struct.pack("<QII", 0x01DA000000000000, len(body), 0) + body + bytes(64)


def windows_schema():
    return [FakeEntry("CN=ms-LAPS-EncryptedPassword," + SCHEMA, objectClass=["attributeSchema"], lDAPDisplayName="msLAPS-EncryptedPassword",
                      schemaIDGUID=uuid.uuid4().bytes_le),
            FakeEntry("CN=ms-LAPS-PasswordExpirationTime," + SCHEMA, objectClass=["attributeSchema"],
                      lDAPDisplayName="msLAPS-PasswordExpirationTime", schemaIDGUID=uuid.uuid4().bytes_le)]


def wcomp(name, rid, blob=None, uac=0x1000, pg=515):
    e = comp(name, rid, uac=uac, pg=pg)
    e.attrs["mslaps-passwordexpirationtime"] = [ft(20).encode()]
    if blob is not None:
        e.attrs["mslaps-encryptedpassword"] = [blob]
    return e


def test_decryptor_sids_parsing():
    assert cli.decryptor_sids(descriptor(DOM + "-512")) == [DOM + "-512"]
    assert cli.decryptor_sids(descriptor(DOM + "-513", utf16=True)) == [DOM + "-513"]
    assert cli.decryptor_sids(b"\x00" * 16 + b"no descriptor") == []


def test_broad_decryptor(monkeypatch):
    comps = [wcomp("WS01", 2001, descriptor(DOM + "-512")), wcomp("WS02", 2002, descriptor(DOM + "-513")),
             wcomp("DC01", 1000, uac=0x82000, pg=516)]
    d = directory(schema=False, comps=comps)
    d.entries += windows_schema()
    rows, checks, _ = run(monkeypatch, d)
    items = {r["item"]: r for r in rows}
    assert items["authorized decryptor: Domain Admins"]["verdict"] == "ok"
    broad = [r for k, r in items.items() if k.startswith("authorized decryptor:") and r["verdict"] == "weak"]
    assert len(broad) == 1 and broad[0]["value"] == 1 and "WS02$" in broad[0]["detail"]
    assert checks["laps-broad-decryptor"].severity == "critical"
    dsrm = items["DCs backing up the DSRM password (Windows LAPS)"]
    assert dsrm["value"] == "1 / 1" and dsrm["verdict"] == "ok"
