import struct
import unittest

def build_dns_query(host: str, tx_id: int = 0x1234) -> bytes:
    """Генерация RFC 1035 A-Query"""
    # Header: ID, Flags (0x0100: Std query, RD=1), QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    header = struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 0)
    # Question: QNAME
    qname = bytearray()
    for part in host.strip(".").split("."):
        b = part.encode("ascii")
        qname.append(len(b))
        qname.extend(b)
    qname.append(0)
    # QTYPE=1 (A), QCLASS=1 (IN)
    qtail = struct.pack("!HH", 1, 1)
    return bytes(header + qname + qtail)

def skip_dns_name(packet: bytes, idx: int):
    """Пропуск доменного имени RFC 1035 (поддержка полных 0xC0 и частичных label+0xC0 указателей)"""
    steps = 0
    cur = idx
    while cur < len(packet):
        l = packet[cur]
        if l == 0:
            return cur + 1
        if (l & 0xC0) == 0xC0:
            if cur + 1 >= len(packet):
                return None
            return cur + 2
        if l > 63 or steps >= 64:
            return None
        steps += 1
        cur += 1 + l
    return None

def parse_dns_response(packet: bytes, expected_tx_id: int):
    """Парсинг RFC 1035 A-Response c поддержкой CNAME и частичной компрессии"""
    if len(packet) < 12:
        return None, 0
    tx_id, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if tx_id != expected_tx_id:
        return None, 0
    rcode = flags & 0x000F
    if rcode != 0 or ancount == 0:
        return None, 0

    idx = 12
    for _ in range(qdcount):
        idx = skip_dns_name(packet, idx)
        if idx is None:
            return None, 0
        idx += 4  # QTYPE + QCLASS
        if idx > len(packet):
            return None, 0

    for _ in range(ancount):
        idx = skip_dns_name(packet, idx)
        if idx is None or idx + 10 > len(packet):
            break
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", packet[idx:idx+10])
        idx += 10
        if idx + rdlen > len(packet):
            break

        if rtype == 1 and rclass == 1 and rdlen == 4:  # Type A, Class IN, IPv4
            ip_bytes = packet[idx:idx+4]
            ip_str = f"{ip_bytes[0]}.{ip_bytes[1]}.{ip_bytes[2]}.{ip_bytes[3]}"
            out_ttl = ttl if (0 < ttl <= 86400) else 300
            return ip_str, out_ttl
        idx += rdlen

    return None, 0


class TestDnsCodec(unittest.TestCase):
    def test_query_builder(self):
        q = build_dns_query("i.ytimg.com", 0xABCD)
        self.assertEqual(q[:2], b"\xab\xcd")
        self.assertEqual(q[2:4], b"\x01\x00")
        self.assertIn(b"\x07youtube", build_dns_query("youtube.com"))

    def test_response_parser_simple(self):
        # Синтетический DNS ответ на i.ytimg.com -> 142.251.148.6, TTL=300
        # Header (12B) + QNAME (13B) + QTYPE/QCLASS (4B) + Answer (16B)
        query = build_dns_query("i.ytimg.com", 0x1234)
        # Формируем ответ:
        header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        qsection = query[12:]
        # Answer: Pointer to name 0xC00C, Type A(1), Class IN(1), TTL(300), RDLen(4), IP (142,251,148,6)
        answer = struct.pack("!HHHIHBBBB", 0xC00C, 1, 1, 300, 4, 142, 251, 148, 6)
        packet = header + qsection + answer

        ip, ttl = parse_dns_response(packet, 0x1234)
        self.assertEqual(ip, "142.251.148.6")
        self.assertEqual(ttl, 300)

    def test_tx_mismatch(self):
        query = build_dns_query("i.ytimg.com", 0x1234)
        header = struct.pack("!HHHHHH", 0x9999, 0x8180, 1, 1, 0, 0)
        answer = struct.pack("!HHHIHBBBB", 0xC00C, 1, 1, 300, 4, 142, 251, 148, 6)
        packet = header + query[12:] + answer
        ip, ttl = parse_dns_response(packet, 0x1234)
        self.assertIsNone(ip)

    def test_cname_before_a_record(self):
        # Ответ содержит CNAME (Type 5) перед записью A (Type 1)
        query = build_dns_query("www.youtube.com", 0x2222)
        header = struct.pack("!HHHHHH", 0x2222, 0x8180, 1, 2, 0, 0)
        # QNAME offset 12: 3www7youtube3com0 (17B), cname rdata: 9youtube-ui1l6google3com0
        cname_rdata = b"\x0ayoutube-ui\x01l\x06google\x03com\x00"
        cname_rr = struct.pack("!HHHIH", 0xC00C, 5, 1, 180, len(cname_rdata)) + cname_rdata
        a_rr = struct.pack("!HHHIHBBBB", 0xC00C + len(query[12:]) + 10, 1, 1, 120, 4, 142, 250, 74, 14)
        packet = header + query[12:] + cname_rr + a_rr
        ip, ttl = parse_dns_response(packet, 0x2222)
        self.assertEqual(ip, "142.250.74.14")
        self.assertEqual(ttl, 120)

    def test_partial_label_pointer_compression(self):
        # Имя ответа в формате "<len>sub<0xC0><offset>" (частичная компрессия метки)
        query = build_dns_query("googlevideo.com", 0x3333)
        header = struct.pack("!HHHHHH", 0x3333, 0x8180, 1, 1, 0, 0)
        partial_name = b"\x03rr1\xc0\x0c"  # rr1. + ptr to offset 12 (googlevideo.com)
        a_tail = struct.pack("!HHIHBBBB", 1, 1, 90, 4, 173, 194, 185, 12)
        packet = header + query[12:] + partial_name + a_tail
        ip, ttl = parse_dns_response(packet, 0x3333)
        self.assertEqual(ip, "173.194.185.12")
        self.assertEqual(ttl, 90)

    def test_truncated_pointer_fails_safely(self):
        query = build_dns_query("i.ytimg.com", 0x4444)
        header = struct.pack("!HHHHHH", 0x4444, 0x8180, 1, 1, 0, 0)
        packet = header + query[12:] + b"\xc0"
        ip, ttl = parse_dns_response(packet, 0x4444)
        self.assertIsNone(ip)
        self.assertEqual(ttl, 0)


if __name__ == "__main__":
    unittest.main()
