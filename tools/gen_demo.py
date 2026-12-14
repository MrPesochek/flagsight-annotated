import gzip
import random
import sys

from scapy.all import DNS, DNSQR, DNSRR, ICMP, IP, TCP, UDP, Ether, wrpcap

random.seed(1337)


class Conn:
    def __init__(self, packets, client, cport, server, sport, t, ttl=64, win=64240,
                 opts=None, server_ttl=64):
        self.p = packets
        self.c, self.cp, self.s, self.sp = client, cport, server, sport
        self.t = t
        self.ttl, self.sttl, self.win = ttl, server_ttl, win
        self.opts = opts or [("MSS", 1460), ("SAckOK", b""), ("Timestamp", (1, 0)), ("NOP", None), ("WScale", 7)]
        self.cseq = random.randint(0, 2**32 - 1)
        self.sseq = random.randint(0, 2**32 - 1)

    def _pkt(self, to_server, flags, seq, ack, payload=b"", opts=None):
        if to_server:
            ip = IP(src=self.c, dst=self.s, ttl=self.ttl, flags="DF")
            tcp = TCP(sport=self.cp, dport=self.sp, flags=flags, seq=seq, ack=ack, window=self.win, options=opts or [])
        else:
            ip = IP(src=self.s, dst=self.c, ttl=self.sttl, flags="DF")
            tcp = TCP(sport=self.sp, dport=self.cp, flags=flags, seq=seq, ack=ack, window=65160, options=opts or [])
        pkt = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / ip / tcp / payload
        pkt.time = self.t
        self.t += 0.0005
        return pkt

    def handshake(self):
        self.p.append(self._pkt(True, "S", self.cseq, 0, opts=self.opts))
        self.cseq = (self.cseq + 1) % 2**32
        self.p.append(self._pkt(False, "SA", self.sseq, self.cseq, opts=[("MSS", 1460), ("SAckOK", b""), ("WScale", 7)]))
        self.sseq = (self.sseq + 1) % 2**32
        self.p.append(self._pkt(True, "A", self.cseq, self.sseq))
        return self

    def send(self, to_server, data, mss=1400, reorder=False, retransmit=False):
        seq = self.cseq if to_server else self.sseq
        ack = self.sseq if to_server else self.cseq
        segs = []
        for i in range(0, len(data), mss):
            part = data[i:i + mss]
            segs.append(self._pkt(to_server, "PA", (seq + i) % 2**32, ack, part))
        if reorder and len(segs) > 1:
            segs[0], segs[1] = segs[1], segs[0]
        if retransmit and segs:
            segs.append(segs[0].copy())
        self.p.extend(segs)
        if to_server:
            self.cseq = (self.cseq + len(data)) % 2**32
        else:
            self.sseq = (self.sseq + len(data)) % 2**32
        self.p.append(self._pkt(not to_server, "A", ack, (seq + len(data)) % 2**32))
        self.t += 0.01
        return self

    def close(self):
        self.p.append(self._pkt(True, "FA", self.cseq, self.sseq))
        self.p.append(self._pkt(False, "FA", self.sseq, (self.cseq + 1) % 2**32))
        self.p.append(self._pkt(True, "A", (self.cseq + 1) % 2**32, (self.sseq + 1) % 2**32))
        return self


def http_response(body, status="200 OK", gzip_it=False, chunked=False, extra=""):
    headers = f"HTTP/1.1 {status}\r\nServer: nginx\r\nContent-Type: text/html\r\n{extra}"
    if gzip_it:
        body = gzip.compress(body)
        headers += "Content-Encoding: gzip\r\n"
    if chunked:
        mid = len(body) // 2
        chunks = b"".join(f"{len(c):x}\r\n".encode() + c + b"\r\n" for c in (body[:mid], body[mid:]) if c)
        return (headers + "Transfer-Encoding: chunked\r\n\r\n").encode() + chunks + b"0\r\n\r\n"
    return (headers + f"Content-Length: {len(body)}\r\n\r\n").encode() + body


def http_request(method, path, body=b"", host="10.60.1.2:8080", headers=None):
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host}"]
    lines += headers or []
    if body:
        lines += ["Content-Type: application/x-www-form-urlencoded", f"Content-Length: {len(body)}"]
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


def stage1(path):
    p = []
    t = 1_765_000_000.0
    c = Conn(p, "10.10.10.5", 41000, "10.60.1.2", 8080, t).handshake()
    c.send(True, b"GET /notes HTTP/1.1\r\nHost: 10.60.1.2:8080\r\nUser-Agent: python-requests/2.31.0\r\nAccept: */*\r\n\r\n")
    c.send(False, http_response(b"<ul><li>note 1</li></ul>"))
    c.send(True, http_request("POST", "/notes", b"text=TEAM001_AAAAAAAAAAAAAAAAAAAAA="))
    noise = bytes(random.choice(b"abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(4000))
    c.send(False, http_response(noise + b" saved", gzip_it=True), reorder=True, retransmit=True)
    c.send(True, b"GET /notes/7 HTTP/1.1\r\nHost: 10.60.1.2:8080\r\n\r\n")
    c.send(False, http_response(b"secret: TEAM001_AAAAAAAAAAAAAAAAAAAAA=", chunked=True))
    c.close()

    c = Conn(p, "10.60.5.2", 52000, "10.60.1.2", 31337, c.t + 1, ttl=61).handshake()
    c.send(False, b"Welcome to vault\n> ")
    c.send(True, b"get 1\n")
    c.send(False, b"\x00\x01binary\xffTEAM001_BBBBBBBBBBBBBBBBBBBBB=\n> ")
    c.close()

    dns_q = Ether() / IP(src="10.60.1.2", dst="10.60.0.1", ttl=64) / UDP(sport=53000, dport=53) / DNS(id=7, rd=1, qd=DNSQR(qname="jury.ctf"))
    dns_q.time = c.t + 0.5
    dns_r = Ether() / IP(src="10.60.0.1", dst="10.60.1.2", ttl=64) / UDP(sport=53, dport=53000) / DNS(id=7, qr=1, qd=DNSQR(qname="jury.ctf"), an=DNSRR(rrname="jury.ctf", rdata="10.10.10.1"))
    dns_r.time = c.t + 0.51
    ping = Ether() / IP(src="10.60.5.2", dst="10.60.1.2", ttl=61) / ICMP() / b"ping"
    ping.time = c.t + 0.6
    p += [dns_q, dns_r, ping]
    wrpcap(path, p)


if __name__ == "__main__":
    stage1(sys.argv[1] if len(sys.argv) > 1 else "tests/data/stage1.pcap")
