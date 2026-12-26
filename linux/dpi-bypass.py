#!/usr/bin/env python3
"""Transparent proxy for outgoing HTTPS, meant to run as a systemd service.

nftables redirects this machine's TCP port 443 traffic here. Where a site is blocked, the
TLS ClientHello is split into several TLS records, so the DPI box does not find the hostname
in it. Traffic stays encrypted end to end and goes straight to the real server.

Needs Python 3.9+, nft and CAP_NET_ADMIN. No other dependencies.
"""
import asyncio
import json
import os
import re
import signal
import socket
import struct
import subprocess
import urllib.request

PORT = 8881
MARK = 0x8881  # on our own connections, so that they are not redirected again
NFT_OFF = "table inet dpi_bypass\ndelete table inet dpi_bypass\n"
NFT_ON = NFT_OFF + f"""
table inet dpi_bypass {{
    chain output {{
        type nat hook output priority -100; policy accept;
        meta mark {MARK} return
        ip daddr {{ 0.0.0.0/8, 127.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 }} return
        ip6 daddr {{ ::1, fc00::/7, fe80::/10 }} return
        tcp dport 443 redirect to :{PORT}
    }}
}}
"""

# Many banks and government sites reject a split ClientHello, so it is only used where the
# normal one gets no answer. These are known to be blocked; others are learned while running.
BLOCKED = ("discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media", "roblox.com")
learned = {}      # hostname -> split first?
fake_ips = set()  # addresses the ISP's DNS returns for blocked names


# ------------------------------------------------------------------- ClientHello

def find_sni(rec):
    """(start, end) of the hostname in a ClientHello record, or None."""
    try:
        p = 43                                          # record 5, handshake 4, version 2, random 32
        p += 1 + rec[p]                                 # session id
        p += 2 + int.from_bytes(rec[p:p + 2], "big")    # cipher suites
        p += 1 + rec[p] + 2                             # compression methods, extensions length
        while p + 9 < len(rec):
            kind, size = struct.unpack_from("!HH", rec, p)
            if kind == 0:
                return p + 9, p + 9 + int.from_bytes(rec[p + 7:p + 9], "big")
            p += 4 + size
    except IndexError:
        pass
    return None


def split_hello(rec, sni):
    """One TLS record in, three out: cut after the first byte and in the middle of the hostname."""
    end = 5 + int.from_bytes(rec[3:5], "big")
    cuts = [5, 6, sum(sni) // 2, end]
    parts = (rec[a:b] for a, b in zip(cuts, cuts[1:]))
    return b"".join(rec[:3] + len(p).to_bytes(2, "big") + p for p in parts) + rec[end:]


def split_first(host):
    return learned.get(host, any(host == b or host.endswith("." + b) for b in BLOCKED))


# --------------------------------------------------------------------------- DNS

def doh(host):
    """IPv4 addresses from DNS over HTTPS."""
    for url in ("https://1.1.1.1/dns-query?type=A&name=", "https://8.8.8.8/resolve?type=A&name="):
        try:
            req = urllib.request.Request(url + host, headers={"Accept": "application/dns-json"})
            with urllib.request.urlopen(req, timeout=4) as r:
                return [a["data"] for a in json.load(r).get("Answer", []) if a["type"] == 1]
        except (OSError, ValueError):
            pass
    return []


async def watch_dns():
    """Learn the ISP's block page address: what its DNS says for a blocked name, minus the truth."""
    loop = asyncio.get_running_loop()
    while True:
        real = await asyncio.to_thread(doh, "discord.com")
        try:
            infos = await loop.getaddrinfo("discord.com", 443, family=socket.AF_INET, type=socket.SOCK_STREAM)
        except OSError:
            infos = []
        if real:
            found = {i[4][0] for i in infos} - set(real)
            if found - fake_ips:
                print("ISP DNS returns fake addresses:", *found, flush=True)
            fake_ips.update(found)
        await asyncio.sleep(600 if real else 10)


# ------------------------------------------------------------------------- proxy

class Attempt:
    """One connection to the server, with the first read already waiting."""

    @classmethod
    async def open(cls, addr):
        self = cls()
        self.addr = addr
        sock = socket.socket(socket.AF_INET6 if ":" in addr[0] else socket.AF_INET)
        try:
            sock.setblocking(False)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, MARK)
            await asyncio.wait_for(asyncio.get_running_loop().sock_connect(sock, addr), 5)
        except BaseException:
            sock.close()
            raise
        tune(sock)
        self.reader, self.writer = await asyncio.open_connection(sock=sock)
        self.first = asyncio.ensure_future(self._read())
        return self

    async def _read(self):
        try:
            return await self.reader.read(16384)
        except OSError:
            return b""

    @property
    def replied(self):
        return self.first.done() and self.first.result() != b""

    @property
    def accepted(self):  # a handshake record, not a TLS alert
        return self.replied and self.first.result()[0] == 0x16

    def close(self):
        self.first.cancel()
        self.writer.close()


async def try_open(ips, port):
    for ip in ips:
        try:
            return await Attempt.open((ip, port))
        except (OSError, asyncio.TimeoutError):
            pass
    return None


async def wait_any(timeout, *tasks):
    await asyncio.wait(tasks, timeout=timeout, return_when=asyncio.FIRST_COMPLETED)


async def handshake(a, host, hello, sni):
    """Send the ClientHello one way. If that is refused or stays unanswered for a second, a
    second connection tries the other way, and the first real answer wins."""
    split = split_first(host)
    ways = [hello, split_hello(hello, sni)]
    a.writer.write(ways[split])
    await wait_any(1, a.first)
    if a.accepted:
        return a

    b = await try_open([a.addr[0]], a.addr[1])
    if b is None:
        return a
    b.writer.write(ways[not split])
    await wait_any(15, a.first, b.first)
    if not a.accepted and not b.accepted:
        await wait_any(15, b.first if a.first.done() else a.first)

    use_b = b.accepted and not a.accepted or b.replied and not a.replied
    if use_b and b.accepted:
        learned[host] = not split
    (a if use_b else b).close()
    return b if use_b else a


def original_dst(sock):
    """Where the connection was going before nftables redirected it."""
    if sock.family == socket.AF_INET6:
        raw = sock.getsockopt(socket.IPPROTO_IPV6, 80, 28)  # IP6T_SO_ORIGINAL_DST
        return socket.inet_ntop(socket.AF_INET6, raw[8:24]), int.from_bytes(raw[2:4], "big")
    raw = sock.getsockopt(socket.IPPROTO_IP, 80, 16)        # SO_ORIGINAL_DST
    return socket.inet_ntoa(raw[4:8]), int.from_bytes(raw[2:4], "big")


def tune(sock):
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)


async def read_first(reader):
    """First bytes from the client. A TLS handshake record is collected whole."""
    data = await reader.read(16384)
    while data[:1] == b"\x16" and (len(data) < 5 or len(data) < 5 + int.from_bytes(data[3:5], "big")):
        more = await reader.read(16384)
        if not more:
            break
        data += more
    return data


async def pump(first, reader, writer):
    data = await first if first else await reader.read(65536)
    while data:
        writer.write(data)
        await writer.drain()
        data = await reader.read(65536)
    if writer.can_write_eof():
        writer.write_eof()


async def serve(reader, writer):
    server = None
    tasks = []
    try:
        sock = writer.get_extra_info("socket")
        tune(sock)
        addr = original_dst(sock)
        if addr[1] == PORT:
            return  # connected to us directly, there is nowhere to forward to

        from_client = asyncio.ensure_future(read_first(reader))
        tasks.append(from_client)
        if addr[0] not in fake_ips:
            server = await try_open([addr[0]], addr[1])

        # In some protocols the server speaks first. Those are relayed untouched.
        await wait_any(None, from_client, *([server.first] if server else []))
        if from_client.done():
            hello = from_client.result()
            sni = find_sni(hello) if hello[:1] == b"\x16" else None
            if sni:
                host = hello[slice(*sni)].decode("ascii", "replace").lower()
                if server is None and re.fullmatch(r"[a-z0-9._-]+", host):
                    # Fake or dead address: ask a DNS server that does not lie.
                    server = await try_open(await asyncio.to_thread(doh, host), addr[1])
                if server:
                    server = await handshake(server, host, hello, sni)
                    from_client = None
        if server is None:
            return

        up = asyncio.ensure_future(pump(from_client, reader, server.writer))
        down = asyncio.ensure_future(pump(server.first, server.reader, writer))
        tasks += [up, down]
        await wait_any(None, up, down)
        # The client may stop sending first and still wait for the rest of the answer.
        if up.done() and not up.exception():
            await down
    except (OSError, asyncio.TimeoutError):
        pass  # a broken connection only concerns its two ends
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        if server:
            server.close()
        writer.close()


# ----------------------------------------------------------------------- service

def nft(rules):
    subprocess.run(["nft", "-f", "-"], input=rules, text=True, check=True)


def notify(state):
    """Tell systemd that we are ready or still alive."""
    path = os.environ.get("NOTIFY_SOCKET")
    if path:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.sendto(state.encode(), "\0" + path[1:] if path[0] == "@" else path)


async def stay_alive():
    """Feed the systemd watchdog, and put the redirect back if a firewall reload removed it."""
    while True:
        await asyncio.sleep(15)
        check = await asyncio.create_subprocess_exec(
            "nft", "list", "table", "inet", "dpi_bypass", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if await check.wait() != 0:
            print("redirect was removed, adding it again", flush=True)
            nft(NFT_ON)
        notify("WATCHDOG=1")


async def main():
    stop = asyncio.Event()
    for s in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(s, stop.set)

    servers = [await asyncio.start_server(serve, "127.0.0.1", PORT, backlog=1024)]
    try:
        servers.append(await asyncio.start_server(serve, "::1", PORT, backlog=1024))
    except OSError:
        print("IPv6 is off, handling IPv4 only", flush=True)

    nft(NFT_ON)
    try:
        notify("READY=1")
        print("running", flush=True)
        jobs = [asyncio.ensure_future(j) for j in (stop.wait(), watch_dns(), stay_alive())]
        done, _ = await asyncio.wait(jobs, return_when=asyncio.FIRST_COMPLETED)
        done.pop().result()  # raises if a job failed, and systemd restarts us
    finally:
        nft(NFT_OFF)


if __name__ == "__main__":
    asyncio.run(main())
