"""Generate small, labelled packet captures.

Nothing here touches a network. Each function returns a list of packets that
the tests save to a .pcap file and hand to Snort. Seeded random numbers make
the traffic identical on every run.
"""
import random

from scapy.all import IP, TCP, Raw

SERVER = "10.0.0.10"
START = 1_700_000_000.0  # a fixed clock, so time-based rules behave the same


def _at(packet, seconds):
    packet.time = START + seconds
    return packet


def _web_visit(client, port, begin):
    """One complete, polite HTTP connection: handshake, request, reply, close."""
    request = b"GET / HTTP/1.1\r\nHost: shop.lab\r\n\r\n"
    reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    out = lambda **kw: IP(src=client, dst=SERVER) / TCP(sport=port, dport=80, **kw)
    back = lambda **kw: IP(src=SERVER, dst=client) / TCP(sport=80, dport=port, **kw)
    c, s = 1000, 5000
    c_end, s_end = c + 1 + len(request), s + 1 + len(reply)
    packets = [
        out(flags="S", seq=c),
        back(flags="SA", seq=s, ack=c + 1),
        out(flags="A", seq=c + 1, ack=s + 1),
        out(flags="PA", seq=c + 1, ack=s + 1) / Raw(request),
        back(flags="PA", seq=s + 1, ack=c_end) / Raw(reply),
        out(flags="FA", seq=c_end, ack=s_end),
        back(flags="FA", seq=s_end, ack=c_end + 1),
        out(flags="A", seq=c_end + 1, ack=s_end + 1),
    ]
    return [_at(p, begin + i * 0.005) for i, p in enumerate(packets)]


def _in_order(packets):
    return sorted(packets, key=lambda p: float(p.time))


def normal_web():
    """One visitor opening five pages, a second apart."""
    return _in_order(
        p for i in range(5) for p in _web_visit("203.0.113.5", 40000 + i, i)
    )


def busy_web_server():
    """A sale just started: 150 real customers arrive over three seconds."""
    return _in_order(
        p
        for i in range(150)
        for p in _web_visit(f"198.51.100.{i + 1}", 41000 + i, i * 0.02)
    )


def null_scan():
    """One attacker probing 50 ports with flagless packets."""
    return [
        _at(IP(src="203.0.113.66", dst=SERVER) / TCP(sport=55555, dport=port, flags=0),
            port * 0.02)
        for port in range(1, 51)
    ]


def syn_flood():
    """2,000 SYNs in two seconds from spoofed addresses; none finish connecting."""
    rng = random.Random(7)
    return [
        _at(
            IP(src=f"192.0.2.{rng.randint(1, 254)}", dst=SERVER)
            / TCP(sport=rng.randint(1024, 65535), dport=80, flags="S",
                  seq=rng.randint(0, 2**32 - 1)),
            i * 0.001,
        )
        for i in range(2000)
    ]
