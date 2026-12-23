#!/usr/bin/env python3
"""Measure IKE_AUTH (latency, bytes and fragments) for each algorithm.

    sudo ./scripts/measure_ike_auth.py --rounds 10 --repetitions 100

Each round restarts strongSwan once per algorithm and establishes the tunnel
`repetitions` times. The order of the algorithms rotates between rounds, so a
slow drift of the machine does not always favour the same one.

The packets are captured in the client, on its veth interface, with the
timestamps of the kernel. All times are in milliseconds:

  ike_auth_ms        IKE_SA_INIT response received -> IKE_SA established in the
                     client. It is the whole authentication phase.
  client_prepare_ms  ... -> first packet of the IKE_AUTH request (key derivation
                     and signature of the client)
  request_ms         first -> last packet of the request
  server_ms          last packet of the request -> first packet of the response
                     (the server verifies the client, signs and installs the SA)
  response_ms        first -> last packet of the response
  client_verify_ms   last packet of the response -> IKE_SA established (the
                     client verifies the server)

The five partial times add up to ike_auth_ms. handshake_ms also includes
IKE_SA_INIT. The *_ike_bytes columns add up the IKE messages, and the *_ip_bytes
columns also count the IP and UDP headers and the non-ESP marker.
"""
import argparse
import csv
import json
import os
import platform
import re
import socket
import statistics
import struct
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import testbed

IKE_SA_INIT, IKE_AUTH = 34, 35
FLAG_RESPONSE = 0x20
ENCRYPTED_FRAGMENT = 53  # RFC 7383
ETH_P_ALL = 0x0003
SO_TIMESTAMPNS = 35

TIMES = [
    "ike_auth_ms", "client_prepare_ms", "request_ms", "server_ms",
    "response_ms", "client_verify_ms", "handshake_ms",
]
SIZES = [
    "request_ike_bytes", "response_ike_bytes", "request_ip_bytes", "response_ip_bytes",
    "request_fragments", "response_fragments", "ip_fragments", "retransmissions",
]
FIELDS = ["algorithm", "round", "repetition", *TIMES, *SIZES]
ESTABLISHED = re.compile(r"^(\d+)\.(\d{6}) .*IKE_SA \S+ established between", re.MULTILINE)


class IncompleteCapture(Exception):
    """The capture does not hold exactly one complete exchange."""


@dataclass
class IkePacket:
    time_ns: int
    exchange: int
    is_response: bool
    ip_bytes: int
    ike_bytes: int
    fragment: int  # 0 when the message is not fragmented
    fragments: int


def parse_ike(packet, time_ns):
    """Parse an IPv4 packet; return None if it does not carry an IKE message."""
    if len(packet) < 28 or packet[0] >> 4 != 4 or packet[9] != socket.IPPROTO_UDP:
        return None
    ip_bytes = struct.unpack_from("!H", packet, 2)[0]
    udp = packet[(packet[0] & 0x0F) * 4:ip_bytes]
    ports = struct.unpack_from("!HH", udp)
    data = udp[8:]
    if 4500 in ports:
        if data[:4] != bytes(4):  # ESP in UDP, not IKE
            return None
        data = data[4:]
    elif 500 not in ports:
        return None
    if len(data) < 28:
        return None
    next_payload, _, exchange, flags = struct.unpack_from("!BBBB", data, 16)
    fragment, fragments = 0, 1
    if next_payload == ENCRYPTED_FRAGMENT:
        fragment, fragments = struct.unpack_from("!HH", data, 32)
    return IkePacket(
        time_ns, exchange, bool(flags & FLAG_RESPONSE), ip_bytes, len(data),
        fragment, fragments,
    )


def is_ip_fragment(packet):
    """True if IP itself has split the packet (MF flag or offset)."""
    return packet[0] >> 4 == 4 and bool(struct.unpack_from("!H", packet, 6)[0] & 0x3FFF)


class Capture:
    """Raw capture of the client's veth interface."""

    def __init__(self):
        # A socket belongs to the namespace where it is created, so enter the
        # client's namespace only for that moment.
        with open("/proc/self/ns/net") as own, open("/var/run/netns/client") as client:
            os.setns(client.fileno(), os.CLONE_NEWNET)
            try:
                self.sock = socket.socket(
                    socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(ETH_P_ALL)
                )
                self.sock.bind(("veth-client", ETH_P_ALL))
            finally:
                os.setns(own.fileno(), os.CLONE_NEWNET)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        self.sock.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
        self.sock.setblocking(False)

    def read(self):
        """Return the packets captured since the last call: (time_ns, bytes)."""
        packets = []
        while True:
            try:
                data, ancillary, _, _ = self.sock.recvmsg(65535, 256)
            except BlockingIOError:
                return packets
            for level, kind, value in ancillary:
                if level == socket.SOL_SOCKET and kind == SO_TIMESTAMPNS:
                    seconds, nanoseconds = struct.unpack("@ll", value[:16])
                    packets.append((seconds * 10**9 + nanoseconds, data))


def message_packets(packets, exchange, is_response):
    """Return the packets of one message without its retransmissions."""
    found = [p for p in packets if p.exchange == exchange and p.is_response == is_response]
    unique = {}
    for packet in found:
        unique.setdefault(packet.fragment, packet)
    if not found or len(unique) != found[0].fragments:
        raise IncompleteCapture(f"exchange {exchange}, response={is_response}")
    return list(unique.values()), len(found) - len(unique)


def analyse(raw_packets, established_ns):
    """Turn one captured handshake into a row of results."""
    packets = [p for p in (parse_ike(data, t) for t, data in raw_packets) if p]
    init_request, retr_1 = message_packets(packets, IKE_SA_INIT, False)
    init_response, retr_2 = message_packets(packets, IKE_SA_INIT, True)
    request, retr_3 = message_packets(packets, IKE_AUTH, False)
    response, retr_4 = message_packets(packets, IKE_AUTH, True)

    def ms(start, end):
        return round((end - start) / 1e6, 4)

    init_end = init_response[-1].time_ns
    return {
        "ike_auth_ms": ms(init_end, established_ns),
        "client_prepare_ms": ms(init_end, request[0].time_ns),
        "request_ms": ms(request[0].time_ns, request[-1].time_ns),
        "server_ms": ms(request[-1].time_ns, response[0].time_ns),
        "response_ms": ms(response[0].time_ns, response[-1].time_ns),
        "client_verify_ms": ms(response[-1].time_ns, established_ns),
        "handshake_ms": ms(init_request[0].time_ns, established_ns),
        "request_ike_bytes": sum(p.ike_bytes for p in request),
        "response_ike_bytes": sum(p.ike_bytes for p in response),
        "request_ip_bytes": sum(p.ip_bytes for p in request),
        "response_ip_bytes": sum(p.ip_bytes for p in response),
        "request_fragments": len(request),
        "response_fragments": len(response),
        "ip_fragments": sum(is_ip_fragment(data) for _, data in raw_packets),
        "retransmissions": retr_1 + retr_2 + retr_3 + retr_4,
    }


def measure_once(capture, log):
    """Establish and close the tunnel once, and return its measurements."""
    capture.read()
    log.read()
    testbed.initiate()
    raw_packets = capture.read()
    match = ESTABLISHED.search(log.read())
    if not match:
        raise testbed.TestbedError("the client log does not show the IKE_SA as established")
    established_ns = int(match[1]) * 10**9 + int(match[2]) * 1000
    testbed.terminate()
    return analyse(raw_packets, established_ns)


def measure_block(algorithm, args, round_number, writer):
    """Measure one algorithm in one round, with freshly started daemons."""
    testbed.start(algorithm, log_level=0, cert_cache=args.cert_cache)
    capture = Capture()
    rows, incomplete = [], 0
    with open(testbed.log_path("client", algorithm)) as log:
        for _ in range(args.warmup):
            testbed.initiate()
            testbed.terminate()
        for repetition in range(1, args.repetitions + 1):
            try:
                row = measure_once(capture, log)
            except IncompleteCapture:
                incomplete += 1
                continue
            row = {"algorithm": algorithm, "round": round_number,
                   "repetition": repetition, **row}
            writer.writerow(row)
            rows.append(row)
    capture.sock.close()
    return rows, incomplete


def summarise(rows):
    """Median, mean, deviation and percentiles of each column per algorithm."""
    summary = []
    for algorithm in testbed.PKI_DIRS:
        own = [row for row in rows if row["algorithm"] == algorithm]
        for metric in TIMES + SIZES:
            values = [row[metric] for row in own]
            if len(values) < 2:
                continue
            cuts = statistics.quantiles(values, n=100, method="inclusive")
            summary.append({
                "algorithm": algorithm, "metric": metric, "n": len(values),
                "median": round(statistics.median(values), 4),
                "mean": round(statistics.fmean(values), 4),
                "stdev": round(statistics.stdev(values), 4),
                "p5": round(cuts[4], 4), "p95": round(cuts[94], 4),
                "min": min(values), "max": max(values),
            })
    return summary


def command_output(*command):
    result = subprocess.run(command, stdout=subprocess.PIPE, text=True, check=True)
    return result.stdout.strip()


def cpu_model():
    match = re.search(r"model name\s*: (.*)", Path("/proc/cpuinfo").read_text())
    return match[1] if match else platform.machine()


def write_csv(path, rows, fields):
    with open(path, "w", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    testbed.give_to_user(path)


def parse_args():
    parser = argparse.ArgumentParser(description="Measure IKE_AUTH for each algorithm.")
    parser.add_argument("--algorithms", nargs="+", choices=testbed.PKI_DIRS,
                        default=list(testbed.PKI_DIRS), metavar="ALGORITHM")
    parser.add_argument("--rounds", type=int, default=10)
    parser.add_argument("--repetitions", type=int, default=100,
                        help="tunnels per algorithm and round (default: 100)")
    parser.add_argument("--warmup", type=int, default=5,
                        help="discarded tunnels after each start (default: 5)")
    parser.add_argument("--cert-cache", action="store_true",
                        help="let charon remember certificates it has already verified; "
                             "by default every tunnel verifies them again, as with a new peer")
    parser.add_argument("--output", type=Path, help="results directory (must not exist)")
    return parser.parse_args()


def main():
    args = parse_args()
    testbed.require_root()
    started = datetime.now().astimezone()
    out_dir = args.output or testbed.REPO / f"results/ike_auth/{started:%Y%m%d-%H%M%S}"
    if out_dir.exists():
        raise testbed.TestbedError(f"{out_dir} already exists")
    testbed.ensure_network()
    testbed.make_dir(out_dir)

    rows, incomplete = [], 0
    raw_path = out_dir / "raw.csv"
    begin = time.monotonic()
    try:
        with open(raw_path, "w", newline="") as file:
            testbed.give_to_user(raw_path)
            writer = csv.DictWriter(file, fieldnames=FIELDS)
            writer.writeheader()
            for index in range(args.rounds):
                shift = index % len(args.algorithms)
                for algorithm in args.algorithms[shift:] + args.algorithms[:shift]:
                    block, lost = measure_block(algorithm, args, index + 1, writer)
                    file.flush()
                    rows += block
                    incomplete += lost
                    median = statistics.median(r["ike_auth_ms"] for r in block) if block else 0
                    print(f"[{index + 1}/{args.rounds}] {algorithm:8} n={len(block):4} "
                          f"IKE_AUTH median {median:.2f} ms", flush=True)
    finally:
        testbed.stop()

    summary = summarise(rows)
    write_csv(out_dir / "summary.csv", summary, list(summary[0]) if summary else ["algorithm"])
    metadata = {
        "started": started.isoformat(timespec="seconds"),
        "duration_s": round(time.monotonic() - begin),
        "algorithms": args.algorithms, "rounds": args.rounds,
        "repetitions": args.repetitions, "warmup": args.warmup,
        "cert_cache": args.cert_cache, "incomplete_captures": incomplete,
        "cpu": cpu_model(), "kernel": platform.release(),
        "strongswan": command_output("swanctl", "--version").split(" swanctl")[0],
        "openssl": command_output("openssl", "version"),
    }
    metadata_path = out_dir / "metadata.json"
    metadata_path.write_text(json.dumps(metadata, indent=2) + "\n")
    testbed.give_to_user(metadata_path)

    table = {(s["algorithm"], s["metric"]): s for s in summary}
    print(f"\n{'':8} {'IKE_AUTH (ms)':>20} {'IKE bytes':>13} {'fragments':>10}")
    print(f"{'':8} {'median':>10} {'p95':>9} {'req / resp':>13} {'req / resp':>10}")
    for algorithm in args.algorithms:
        if (algorithm, "ike_auth_ms") not in table:
            continue
        latency = table[algorithm, "ike_auth_ms"]
        sizes = [f"{table[algorithm, f'request_{m}']['median']:.0f} / "
                 f"{table[algorithm, f'response_{m}']['median']:.0f}"
                 for m in ("ike_bytes", "fragments")]
        print(f"{algorithm:8} {latency['median']:10.2f} {latency['p95']:9.2f} "
              f"{sizes[0]:>13} {sizes[1]:>10}")
    print(f"\nIncomplete captures: {incomplete}. Results in {out_dir}")


if __name__ == "__main__":
    testbed.run(main)
