import csv
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

dns = pytest.importorskip("dns")
import dns.message  # noqa: E402
import dns.rrset  # noqa: E402

from nexoris_cc import osint  # noqa: E402
from nexoris_cc.osint import OsintError  # noqa: E402

ZONE = {
    ("acme.test.", "A"): ["203.0.113.10"],
    ("acme.test.", "AAAA"): ["2001:db8::10"],
    ("acme.test.", "MX"): ["10 mail.acme.test.", "20 mx.mailhost.example."],
    ("acme.test.", "NS"): ["ns1.dnsprovider.example."],
    ("acme.test.", "TXT"): ['"v=spf1 include:_spf.mailhost.example -all"'],
    ("acme.test.", "SOA"): ["ns1.dnsprovider.example. hostmaster.acme.test. 2026061001 7200 3600 1209600 300"],
    ("acme.test.", "CAA"): ['0 issue "letsencrypt.org"'],
}


def _serve_dns(sock):
    while True:
        try:
            data, addr = sock.recvfrom(4096)
        except OSError:
            return
        q = dns.message.from_wire(data)
        resp = dns.message.make_response(q)
        qname, qtype = q.question[0].name.to_text(), dns.rdatatype.to_text(q.question[0].rdtype)
        if qname.lower() not in {k[0] for k in ZONE}:
            resp.set_rcode(dns.rcode.NXDOMAIN)
        elif (qname.lower(), qtype) in ZONE:
            resp.answer.append(dns.rrset.from_text_list(qname, 300, "IN", qtype, ZONE[(qname.lower(), qtype)]))
        sock.sendto(resp.to_wire(), addr)


@pytest.fixture
def nameserver():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    threading.Thread(target=_serve_dns, args=(sock,), daemon=True).start()
    yield sock.getsockname()[1]
    sock.close()


@pytest.fixture
def investigation(db):
    pid = db.create_project("ACME exposure review", "osint", authorization_ref="OSINT-3", authorized_by="Legal")
    db.add_scope(pid, "acme.test")
    db.add_scope(pid, "*.acme.test")
    db.add_scope(pid, "vpn.acme.test", in_scope=False)
    return pid


def test_dns_collection(db, investigation, nameserver):
    added = osint.collect_dns(db, investigation, "acme.test", nameserver="127.0.0.1", port=nameserver)
    rows = {(r["result_type"], r["value"]): r for r in db.osint_results(investigation)}
    assert added == len(rows) == 8
    assert ("dns-A", "203.0.113.10") in rows and ("dns-AAAA", "2001:db8::10") in rows
    assert rows[("dns-MX", "mail.acme.test")]["in_scope"] == 1
    assert rows[("dns-MX", "mx.mailhost.example")]["in_scope"] == 0          # third party: recorded, flagged
    assert ("dns-TXT", "v=spf1 include:_spf.mailhost.example -all") in rows
    assert json.loads(rows[("dns-MX", "mail.acme.test")]["raw_json"])["preference"] == 10
    # Collecting again adds nothing new.
    assert osint.collect_dns(db, investigation, "acme.test", nameserver="127.0.0.1", port=nameserver) == 0


def test_collection_refused_outside_scope(db, investigation, nameserver):
    with pytest.raises(OsintError, match="not in the authorised scope"):
        osint.collect_dns(db, investigation, "example.org", nameserver="127.0.0.1", port=nameserver)
    with pytest.raises(OsintError, match="explicitly excluded"):
        osint.collect_dns(db, investigation, "vpn.acme.test", nameserver="127.0.0.1", port=nameserver)
    with pytest.raises(OsintError, match="not a domain"):
        osint.collect_dns(db, investigation, "203.0.113.10", nameserver="127.0.0.1", port=nameserver)
    with pytest.raises(OsintError, match="NXDOMAIN"):
        osint.collect_dns(db, investigation, "gone.acme.test", nameserver="127.0.0.1", port=nameserver)


# crt.sh answers a JSON array of certificate log entries in this shape (?q=%.domain&output=json).
CRTSH = [
    {"issuer_ca_id": 295815, "issuer_name": "C=US, O=Let's Encrypt, CN=R11", "common_name": "acme.test",
     "name_value": "acme.test\nwww.acme.test", "id": 15000000001, "entry_timestamp": "2026-05-01T10:00:00.123",
     "not_before": "2026-05-01T09:00:00", "not_after": "2026-07-30T09:00:00", "serial_number": "04aa", "result_count": 2},
    {"issuer_ca_id": 295815, "issuer_name": "C=US, O=Let's Encrypt, CN=R11", "common_name": "*.acme.test",
     "name_value": "*.acme.test\nvpn.acme.test\nshop.otherbrand.example", "id": 15000000002,
     "entry_timestamp": "2026-05-02T10:00:00.123", "not_before": "2026-05-02T09:00:00",
     "not_after": "2026-07-31T09:00:00", "serial_number": "04ab", "result_count": 3},
]


class FakeCrtSh(BaseHTTPRequestHandler):
    def do_GET(self):
        q = parse_qs(urlsplit(self.path).query)
        assert q == {"q": ["%.acme.test"], "output": ["json"]}
        body = json.dumps(CRTSH).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture
def crtsh():
    srv = HTTPServer(("127.0.0.1", 0), FakeCrtSh)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/"
    srv.shutdown()


def test_certificate_transparency(db, investigation, crtsh):
    osint.collect_ct(db, investigation, "acme.test", base_url=crtsh)
    rows = db.osint_results(investigation)
    hosts = {r["value"]: r["in_scope"] for r in rows if r["result_type"] == "hostname"}
    assert hosts == {"acme.test": 1, "www.acme.test": 1, "*.acme.test": 1, "vpn.acme.test": 0}
    assert "shop.otherbrand.example" not in hosts                       # SAN of another domain: ignored
    certs = [r for r in rows if r["result_type"] == "certificate"]
    assert len(certs) == 2 and "Let's Encrypt" in certs[0]["value"]
    assert osint.promote_hostnames(db, investigation) == 2               # acme.test, www (not *, not excluded vpn)
    assert {a["value"] for a in db.assets(investigation)} == {"acme.test", "www.acme.test"}


def test_subfinder_import_and_export(db, investigation, tmp_path):
    out = tmp_path / "sf.jsonl"
    out.write_text("\n".join(json.dumps(x) for x in [
        {"host": "api.acme.test", "input": "acme.test", "source": "crtsh"},
        {"host": "vpn.acme.test", "input": "acme.test", "source": "dnsdumpster"},
        {"host": "evil.example", "input": "acme.test", "source": "x"}]) + "\nnot json\n")
    assert osint.import_subfinder(db, investigation, "acme.test", out) == 2
    js, cs = osint.export_results(db, investigation)
    data = json.loads(js.read_text())
    assert {r["value"] for r in data["results"]} == {"api.acme.test", "vpn.acme.test"}
    rows = list(csv.reader(cs.open()))
    assert rows[0][0] == "result_type" and len(rows) == 3
    kinds = [e["kind"] for e in db.evidence_items(investigation)]
    assert kinds.count("export") == 3                                     # subfinder output + JSON + CSV
    with pytest.raises(OsintError, match="is not installed"):
        osint.subfinder_command(db, investigation, "acme.test", which=lambda n: None)
