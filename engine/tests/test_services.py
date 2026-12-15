"""Parser tests for the stage-2 service, mail and infrastructure probes (no network)."""

import struct

from networktools import mail, netsvc, services


# ---- services ----------------------------------------------------------------------
def test_mysql_greeting():
    pkt = b"\x0a\x00\x00\x00" + b"\x0a" + b"8.0.34" + b"\x00" + b"\x00" * 20
    out = services.parse_mysql_greeting(pkt)
    assert out["service"] == "MySQL/MariaDB" and out["version"] == "8.0.34"


def test_mysql_err_packet():
    pkt = b"\x20\x00\x00\x00" + b"\xff" + b"\x6a\x04" + b"Host not allowed"
    out = services.parse_mysql_greeting(pkt)
    assert out["service"] == "MySQL" and "Host not allowed" in out["error"]
    assert services.parse_mysql_greeting(b"abc") is None


def test_redis_info():
    assert services.parse_redis_info("-NOAUTH Authentication required.\r\n")["auth_required"] is True
    info = services.parse_redis_info("redis_version:7.2.1\r\nredis_mode:standalone\r\nrole:master\r\n")
    assert info["auth_required"] is False and info["redis_version"] == "7.2.1" and info["role"] == "master"


def test_mongo_reply():
    data = b"\x05\x00\x00\x00version\x00\x07\x00\x00\x006.0.1\x00more\x00setName\x00\x04\x00\x00\x00rs0\x00"
    out = services.parse_mongo_reply(data)
    assert out["service"] == "MongoDB" and out["version"].startswith("6.0")
    assert out.get("replica_set") == "rs0"
    assert services.parse_mongo_reply(b"errmsg\x00command requires authentication")["auth_required"] is True
    assert services.parse_mongo_reply(b"databases\x00...")["auth_required"] is False


def test_mqtt_connect_packet_and_table():
    pkt = services._mqtt_connect_packet()
    assert pkt[0] == 0x10  # CONNECT
    assert services.MQTT_CONNACK[0].startswith("accepted")
    assert services.MQTT_CONNACK[5] == "not authorized"


# ---- mail --------------------------------------------------------------------------
def test_parse_ehlo():
    text = "250-mail.example.com\n250-STARTTLS\n250-SIZE 10240000\n250 AUTH PLAIN LOGIN"
    caps = mail.parse_ehlo(text)
    assert "STARTTLS" in caps and "AUTH PLAIN LOGIN" in caps


def test_classify_spf():
    assert mail.classify_spf(["v=spf1 include:_spf.google.com -all"])["policy"] == "strict (-all)"
    assert mail.classify_spf(["v=spf1 ~all"])["policy"] == "soft (~all)"
    assert mail.classify_spf(["something else"]) is None


def test_classify_dmarc():
    out = mail.classify_dmarc(["v=DMARC1; p=reject; pct=100; sp=quarantine"])
    assert out["policy"] == "reject" and out["pct"] == "100" and out["subdomain_policy"] == "quarantine"
    assert mail.classify_dmarc(["v=spf1 -all"]) is None


# ---- netsvc ------------------------------------------------------------------------
def test_parse_ntp():
    pkt = bytes([0x1c, 2]) + b"\x00" * 10 + b"GPS\x00" + b"\x00" * 32
    out = netsvc.parse_ntp(pkt)
    assert out["version"] == 3 and out["stratum"] == 2
    assert netsvc.parse_ntp(b"short") is None


def test_classify_tftp():
    assert netsvc.classify_tftp(b"\x00\x05\x00\x01File not found\x00") is True
    assert netsvc.classify_tftp(b"\x00\x03\x00\x01data") is True
    assert netsvc.classify_tftp(b"\x00\x01rrq") is False


def test_parse_ldap_contexts():
    data = b"\x04\x1cDC=example,DC=com\x00padding CN=Users,DC=example,DC=com more"
    ctx = netsvc.parse_ldap_contexts(data)
    assert "DC=example,DC=com" in ctx


def test_ldap_packet_builds():
    pkt = netsvc._ldap_anon_search()
    assert pkt[0] == 0x30  # a sequence (first LDAP message envelope)
