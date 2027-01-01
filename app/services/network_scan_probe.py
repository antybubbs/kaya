"""Reachability probes for Native Network Scan.

These functions only learn whether an address answers. They send an ICMP echo request, or open and at once
close a TCP connection on four common ports. They send no application data, try no sign-in and read no banner.
They never touch the database: ``checkpoint`` is how the caller saves progress and stops a scan.
"""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import errno
from ipaddress import ip_address
import re
import select
import socket
import struct
from time import monotonic
from typing import Callable

PING_RATE = 100  # echo requests each second
PING_WAIT_SECONDS = 1.0
TCP_PORTS = (22, 80, 443, 445)
TCP_TIMEOUT_SECONDS = 1.0
TCP_ADDRESSES_AT_ONCE = 16  # four ports each, so at most 64 connections
CHECKPOINT_SECONDS = 2.0
LOOKUP_TIMEOUT_SECONDS = 2.0
LOOKUPS_AT_ONCE = 8
_HOSTNAME = re.compile(r"(?=.{1,253}$)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62})(?:\.[A-Za-z0-9_][A-Za-z0-9_-]{0,62})*")

Checkpoint = Callable[[str, int, int], None]


@dataclass
class ScanResults:
    """What is known so far. It stays useful when a checkpoint stops the scan part way."""

    replies: dict[str, tuple[str, float | None]] = field(default_factory=dict)  # address: method, milliseconds
    silent: dict[str, str] = field(default_factory=dict)  # fully checked: no_reply or unreachable
    errors: dict[str, str] = field(default_factory=dict)  # could not be checked
    hostnames: dict[str, str] = field(default_factory=dict)
    ping_available: bool = True
    lookup_stopped: bool = False

    @property
    def checked(self) -> int:
        return len(self.replies) + len(self.silent)


def _checksum(data: bytes) -> int:
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    return ~(total + (total >> 16)) & 0xFFFF


def _echo_request(sequence: int) -> bytes:
    body = struct.pack("!HH", 0, sequence) + b"kaya-network-scan"[:16]
    return struct.pack("!BBH", 8, 0, _checksum(struct.pack("!BBH", 8, 0, 0) + body)) + body


def ping_sweep(addresses: list[str], results: ScanResults, checkpoint: Checkpoint) -> None:
    """Ask each address for an echo reply, twice at most, through one unprivileged ICMP socket."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
    except OSError:
        results.ping_available = False
        return
    total = len(addresses)
    with sock:
        sock.setblocking(False)
        sent: dict[int, tuple[str, float]] = {}
        started = last_checkpoint = monotonic()
        position, finish_at = 0, None
        while finish_at is None or monotonic() < finish_at:
            now = monotonic()
            while position < total * 2 and now - started >= position / PING_RATE:
                address = addresses[position % total]
                if address not in results.replies:
                    sent[position] = (address, monotonic())
                    try:
                        sock.sendto(_echo_request(position), (address, 0))
                    except OSError:
                        pass  # the TCP check decides whether this address can be checked at all
                position += 1
            if position >= total * 2 and finish_at is None:
                finish_at = monotonic() + PING_WAIT_SECONDS
            if select.select([sock], [], [], 0.005)[0]:
                try:
                    data, source = sock.recvfrom(1500)
                except OSError:
                    continue
                if len(data) >= 8 and data[0] == 0:
                    address, sent_at = sent.get(struct.unpack("!H", data[6:8])[0], ("", 0.0))
                    # Only the address that was asked can answer.
                    if address and address == source[0] and address not in results.replies:
                        results.replies[address] = ("icmp", round((monotonic() - sent_at) * 1000, 2))
            if now - last_checkpoint >= CHECKPOINT_SECONDS:
                checkpoint("ping", min(position, total * 2) // 2, total)
                last_checkpoint = monotonic()


async def _try_port(address: str, port: int) -> tuple[str, int, float]:
    started = monotonic()
    try:
        _reader, writer = await asyncio.wait_for(asyncio.open_connection(address, port), TCP_TIMEOUT_SECONDS)
        elapsed = monotonic() - started
        writer.close()
        return "open", port, elapsed
    except ConnectionRefusedError:
        return "refused", port, monotonic() - started
    except (asyncio.TimeoutError, TimeoutError):
        return "no_reply", port, 0.0
    except OSError as exc:
        return "unreachable" if exc.errno == errno.EHOSTUNREACH else "error", port, 0.0


async def _check_ports(address: str, results: ScanResults) -> None:
    outcomes = await asyncio.gather(*(_try_port(address, port) for port in TCP_PORTS))
    for wanted in ("open", "refused"):
        for outcome, port, elapsed in outcomes:
            if outcome == wanted:
                results.replies[address] = (f"tcp-{outcome}-{port}", round(elapsed * 1000, 2))
                return
    found = {outcome for outcome, _port, _elapsed in outcomes}
    if found == {"error"}:
        results.errors[address] = "error"
    else:
        results.silent[address] = "unreachable" if "unreachable" in found else "no_reply"


def tcp_sweep(addresses: list[str], results: ScanResults, checkpoint: Checkpoint) -> None:
    """Try the common ports of every address that has not answered yet."""
    waiting = [address for address in addresses if address not in results.replies]

    async def run() -> None:
        last_checkpoint = 0.0
        for index in range(0, len(waiting), TCP_ADDRESSES_AT_ONCE):
            if monotonic() - last_checkpoint >= CHECKPOINT_SECONDS:
                # No connection is open here, so a slow database cannot look like a silent device.
                checkpoint("tcp", index, len(waiting))
                last_checkpoint = monotonic()
            await asyncio.gather(*(_check_ports(address, results) for address in waiting[index:index + TCP_ADDRESSES_AT_ONCE]))

    if waiting:
        asyncio.run(run())


def clean_hostname(value: object) -> str | None:
    """Names come from the network, so keep only ordinary host name characters."""
    name = str(value or "").strip().rstrip(".")
    return name.lower() if _HOSTNAME.fullmatch(name) else None


def _reverse_name(address: str) -> tuple[str | None, bool]:
    """Return the name, and whether a DNS server answered at all."""
    import dns.exception
    import dns.resolver

    try:
        answer = dns.resolver.Resolver().resolve(ip_address(address).reverse_pointer, "PTR", lifetime=LOOKUP_TIMEOUT_SECONDS)
        return clean_hostname(answer[0].target.to_text()), True
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return None, True
    except (dns.exception.DNSException, OSError):
        return None, False


def lookup_hostnames(results: ScanResults, checkpoint: Checkpoint) -> None:
    """Look up names for addresses that replied. It gives up early if no DNS server answers."""
    addresses, last_checkpoint = list(results.replies), 0.0
    with ThreadPoolExecutor(LOOKUPS_AT_ONCE, thread_name_prefix="network-scan-names") as pool:
        for index in range(0, len(addresses), LOOKUPS_AT_ONCE):
            if monotonic() - last_checkpoint >= CHECKPOINT_SECONDS:
                checkpoint("names", index, len(addresses))
                last_checkpoint = monotonic()
            batch = addresses[index:index + LOOKUPS_AT_ONCE]
            answers = list(pool.map(_reverse_name, batch))
            results.hostnames.update({address: name for address, (name, _answered) in zip(batch, answers) if name})
            if not any(answered for _name, answered in answers):
                results.lookup_stopped = True
                return


def probe(addresses: list[str], results: ScanResults, checkpoint: Checkpoint, *, hostnames: bool) -> None:
    checkpoint("ping", 0, len(addresses))
    ping_sweep(addresses, results, checkpoint)
    tcp_sweep(addresses, results, checkpoint)
    if hostnames and results.replies:
        lookup_hostnames(results, checkpoint)
