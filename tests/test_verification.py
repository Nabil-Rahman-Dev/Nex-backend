import os
import struct

import pytest

from nexbackend.managers.verification import (
    VALUE_PREFIX,
    DnsError,
    DomainVerifier,
    build_txt_query,
    challenge_token,
    is_truncated,
    load_or_create_key,
    parse_txt_response,
    system_resolvers,
)


def make_response(txid, qname_labels, answers, rcode=0, flags_extra=0):
    """Build a DNS response; answers are TXT string lists, using a compression pointer for the name."""
    qname = b"".join(bytes([len(label)]) + label.encode() for label in qname_labels) + b"\x00"
    header = struct.pack("!HHHHHH", txid, 0x8180 | rcode | flags_extra, 1, len(answers), 0, 0)
    body = header + qname + struct.pack("!HH", 16, 1)
    for strings in answers:
        rdata = b"".join(bytes([len(s)]) + s.encode() for s in strings)
        body += b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 60, len(rdata)) + rdata
    return body


def test_query_packet_layout():
    packet = build_txt_query("_nexbackend-challenge.api.example.com", 0x1234)
    assert packet[:2] == b"\x12\x34"
    assert struct.unpack("!HHHHHH", packet[:12]) == (0x1234, 0x0100, 1, 0, 0, 0)
    assert packet.endswith(struct.pack("!HH", 16, 1))
    label = b"_nexbackend-challenge"
    assert bytes([len(label)]) + label + b"\x03api\x07example\x03com\x00" in packet


@pytest.mark.parametrize("bad", ["", "a..b.com", "x" * 64 + ".com", "bücher.example"])
def test_invalid_names_are_rejected(bad):
    with pytest.raises(DnsError):
        build_txt_query(bad, 1)


def test_parse_single_and_multi_string_txt_records():
    data = make_response(7, ["_x", "example", "com"], [["nexbackend-verify=abc"], ["part-one-", "part-two"]])
    assert parse_txt_response(data, 7) == ["nexbackend-verify=abc", "part-one-part-two"]


def test_nxdomain_and_empty_answers_mean_no_records():
    assert parse_txt_response(make_response(9, ["a", "com"], [], rcode=3), 9) == []
    assert parse_txt_response(make_response(9, ["a", "com"], []), 9) == []


@pytest.mark.parametrize("rcode", [2, 5])
def test_server_errors_raise(rcode):
    with pytest.raises(DnsError):
        parse_txt_response(make_response(1, ["a", "com"], [], rcode=rcode), 1)


def test_responses_with_wrong_transaction_id_are_rejected():
    with pytest.raises(DnsError, match="mismatch"):
        parse_txt_response(make_response(5, ["a", "com"], [["x"]]), 6)


def test_non_responses_and_garbage_are_rejected():
    query = build_txt_query("a.example.com", 3)
    with pytest.raises(DnsError):
        parse_txt_response(query, 3)  # QR bit not set
    for junk in (b"", b"\x00" * 5, os.urandom(40)):
        with pytest.raises(DnsError):
            parse_txt_response(junk, 3)


def test_compression_loops_are_detected():
    loop = struct.pack("!HHHHHH", 1, 0x8180, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack("!HH", 16, 1)
    with pytest.raises(DnsError, match="loop"):
        parse_txt_response(loop, 1)


def test_truncated_answer_is_rejected():
    data = make_response(2, ["a", "com"], [["hello"]])
    with pytest.raises(DnsError):
        parse_txt_response(data[:-3], 2)


def test_truncation_flag():
    assert is_truncated(make_response(1, ["a", "com"], [], flags_extra=0x0200))
    assert not is_truncated(make_response(1, ["a", "com"], []))


def test_system_resolvers_parsing(tmp_path):
    f = tmp_path / "resolv.conf"
    f.write_text("# comment\nnameserver 127.0.0.53\nsearch lan\nnameserver 1.1.1.1\noptions edns0\n")
    assert system_resolvers(str(f)) == ["127.0.0.53", "1.1.1.1"]
    assert system_resolvers(str(tmp_path / "missing")) == []


# -- key + tokens ----------------------------------------------------------------------------------
def test_key_is_created_once_private_and_stable(tmp_path):
    assert load_or_create_key(tmp_path / "state", create=False) is None
    key = load_or_create_key(tmp_path / "state")
    assert len(key) == 32
    assert load_or_create_key(tmp_path / "state") == key
    assert oct((tmp_path / "state" / "verification.key").stat().st_mode & 0o777) == "0o600"


def test_tokens_are_deterministic_per_domain_and_key(tmp_path):
    key = b"k" * 32
    assert challenge_token(key, "api.example.com") == challenge_token(key, "API.example.com")
    assert challenge_token(key, "api.example.com") != challenge_token(key, "ws.example.com")
    assert challenge_token(key, "api.example.com") != challenge_token(b"z" * 32, "api.example.com")
    assert len(challenge_token(key, "api.example.com")) == 40


# -- verifier -----------------------------------------------------------------------------------------
def verifier(tmp_path, published=None, **kw):
    published = published if published is not None else {}
    v = DomainVerifier(tmp_path / "state", lookup=lambda name: published.get(name, []), **kw)
    return v, published


def test_unverified_until_the_exact_record_is_published(tmp_path):
    v, published = verifier(tmp_path)
    first = v.verify("api.example.com")
    assert not first.verified and "not found" in first.message
    challenge = first.challenge
    assert challenge.record_name == "_nexbackend-challenge.api.example.com"
    assert challenge.record_value.startswith(VALUE_PREFIX)
    assert challenge.record_value in first.instruction()

    published[challenge.record_name] = ["something-else"]
    assert "does not match" in v.verify("api.example.com").message
    published[challenge.record_name] = ['"' + challenge.record_value + '"']  # providers often add quotes
    assert v.verify("api.example.com").verified


def test_a_token_for_one_domain_does_not_verify_another(tmp_path):
    v, published = verifier(tmp_path)
    mine = v.challenge("mine.example.com")
    published["_nexbackend-challenge.other.example.com"] = [mine.record_value]
    assert not v.verify("other.example.com").verified


def test_other_servers_cannot_reuse_a_token(tmp_path):
    v1, published = verifier(tmp_path / "server1")
    v2, _ = verifier(tmp_path / "server2", published)
    published["_nexbackend-challenge.api.example.com"] = [v1.challenge("api.example.com").record_value]
    assert v1.verify("api.example.com").verified
    assert not v2.verify("api.example.com").verified


def test_dns_failure_is_reported_not_raised(tmp_path):
    def broken(name):
        raise DnsError("timeout")

    v = DomainVerifier(tmp_path / "state", lookup=broken)
    result = v.verify("api.example.com")
    assert not result.verified and "DNS lookup failed" in result.message


def test_no_key_and_no_creation_gives_guidance(tmp_path):
    v = DomainVerifier(tmp_path / "state", lookup=lambda n: [], create_key=False)
    result = v.verify("api.example.com")
    assert not result.verified and "domains verify" in result.message
    assert not (tmp_path / "state").exists()


def test_public_ip_must_match_when_configured(tmp_path):
    v, published = verifier(tmp_path, public_ip="203.0.113.10", resolve=lambda d: ["198.51.100.7"])
    published["_nexbackend-challenge.api.example.com"] = [v.challenge("api.example.com").record_value]
    result = v.verify("api.example.com")
    assert not result.verified and "203.0.113.10" in result.message
    v2, published2 = verifier(tmp_path / "b", public_ip="203.0.113.10", resolve=lambda d: ["203.0.113.10"])
    published2["_nexbackend-challenge.api.example.com"] = [v2.challenge("api.example.com").record_value]
    assert v2.verify("api.example.com").verified


def test_custom_record_prefix(tmp_path):
    v = DomainVerifier(tmp_path / "state", prefix="_mycheck", lookup=lambda n: [])
    assert v.challenge("a.example.com").record_name == "_mycheck.a.example.com"


# -- real sockets against a local fake DNS server ---------------------------------------------------------
import socket
import threading


class FakeDns:
    """UDP (+ TCP for truncated answers) DNS server on 127.0.0.1 answering every TXT query."""

    def __init__(self, strings, truncate_udp=False):
        self.strings, self.truncate_udp = strings, truncate_udp
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", 0))
        self.port = self.udp.getsockname()[1]
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp.bind(("127.0.0.1", self.port))
        self.tcp.listen(1)
        self.queries = []
        self._stop = False
        for target in (self._serve_udp, self._serve_tcp):
            threading.Thread(target=target, daemon=True).start()

    def _answer(self, query, flags_extra=0):
        txid = struct.unpack("!H", query[:2])[0]
        labels, i = [], 12
        while query[i]:
            labels.append(query[i + 1:i + 1 + query[i]].decode())
            i += 1 + query[i]
        self.queries.append(".".join(labels))
        return make_response(txid, labels, [self.strings], flags_extra=flags_extra)

    def _serve_udp(self):
        self.udp.settimeout(0.2)
        while not self._stop:
            try:
                query, addr = self.udp.recvfrom(512)
            except OSError:
                continue
            reply = self._answer(query, 0x0200 if self.truncate_udp else 0)
            self.udp.sendto(reply[:30] if self.truncate_udp else reply, addr)

    def _serve_tcp(self):
        self.tcp.settimeout(0.2)
        while not self._stop:
            try:
                conn, _ = self.tcp.accept()
            except OSError:
                continue
            with conn:
                size = struct.unpack("!H", conn.recv(2))[0]
                reply = self._answer(conn.recv(size))
                conn.sendall(struct.pack("!H", len(reply)) + reply)

    def close(self):
        self._stop = True
        self.udp.close()
        self.tcp.close()


def test_query_txt_over_udp_against_a_local_server():
    from nexbackend.managers.verification import query_txt

    server = FakeDns(["nexbackend-verify=abc123"])
    try:
        assert query_txt("_nexbackend-challenge.api.example.com", "127.0.0.1", 2.0, port=server.port) == ["nexbackend-verify=abc123"]
        assert server.queries == ["_nexbackend-challenge.api.example.com"]
    finally:
        server.close()


def test_query_txt_falls_back_to_tcp_when_the_answer_is_truncated():
    from nexbackend.managers.verification import query_txt

    server = FakeDns(["big-record"], truncate_udp=True)
    try:
        assert query_txt("a.example.com", "127.0.0.1", 2.0, port=server.port) == ["big-record"]
    finally:
        server.close()


def test_query_txt_reports_unreachable_resolvers_as_dns_errors():
    from nexbackend.managers.verification import lookup_txt, query_txt

    dead = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dead.bind(("127.0.0.1", 0))
    port = dead.getsockname()[1]
    try:
        with pytest.raises(DnsError):
            query_txt("a.example.com", "127.0.0.1", 0.3, port=port)  # nobody answers
        with pytest.raises(DnsError):
            lookup_txt("a.example.com", [], 0.3)
    finally:
        dead.close()
