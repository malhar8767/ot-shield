"""Local scrubber test without Mininet: pymodbus PLC + scrubber proxy + raw client."""

from __future__ import annotations

import socket
import struct
import subprocess
import sys
import time

import pytest

from otshield.scrubber.proxy import exception_frame, split_frames

PLC_PORT = 15502
PROXY_PORT = 15503


def mbap(tx, pdu, unit=1):
    return struct.pack(">HHHB", tx, 0, len(pdu) + 1, unit) + pdu


def test_split_frames_partial_and_multiple():
    a = mbap(1, struct.pack(">BHH", 3, 0, 2))
    b = mbap(2, struct.pack(">BHH", 6, 1, 99))
    buf = bytearray(a + b[:5])
    assert split_frames(buf) == [a]
    buf.extend(b[5:])
    assert split_frames(buf) == [b]
    assert buf == bytearray()


def test_exception_frame_keeps_tx_id():
    f = exception_frame(mbap(0xBEEF, b"\x06\x00\x01\x00\x64")[:7], 6)
    assert f == struct.pack(">HHHBBB", 0xBEEF, 0, 3, 1, 0x86, 0x01)


def _wait_port(port, timeout=8.0):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return
        except OSError:
            time.sleep(0.2)
    raise TimeoutError(port)


def _recv_frame(sock):
    hdr = b""
    while len(hdr) < 7:
        hdr += sock.recv(7 - len(hdr))
    n = struct.unpack(">H", hdr[4:6])[0] - 1
    body = b""
    while len(body) < n:
        body += sock.recv(n - len(body))
    return hdr + body


@pytest.fixture()
def plant(tmp_path, monkeypatch):
    env = {"OTSHIELD_RUNTIME_DIR": str(tmp_path), "PYTHONPATH": "."}
    import os

    full_env = {**os.environ, **env}
    plc = subprocess.Popen(
        [sys.executable, "-m", "otshield.testbed.plc_tank", "--host", "127.0.0.1", "--port", str(PLC_PORT)],
        env=full_env,
    )
    proxy = subprocess.Popen(
        [sys.executable, "-m", "otshield.scrubber.proxy", "--host", "127.0.0.1", "--port", str(PROXY_PORT),
         "--plc", "127.0.0.1", "--upstream-port", str(PLC_PORT)],
        env=full_env,
    )
    try:
        _wait_port(PLC_PORT)
        _wait_port(PROXY_PORT)
        yield tmp_path
    finally:
        for p in (plc, proxy):
            p.terminate()
            p.wait(5)


def test_proxy_forwards_reads_blocks_writes(plant):
    s = socket.create_connection(("127.0.0.1", PROXY_PORT), 3)
    s.settimeout(3)
    # Read holding registers 0..1 -> low_sp=30, high_sp=70
    s.sendall(mbap(7, struct.pack(">BHH", 3, 0, 2)))
    r = _recv_frame(s)
    assert r[7] == 3 and struct.unpack(">HH", r[9:13]) == (30, 70)
    # Write high_sp=100 + force coil, sent in ONE segment -> both get exception 0x01
    s.sendall(mbap(8, struct.pack(">BHH", 6, 1, 100)) + mbap(9, struct.pack(">BHH", 5, 0, 0xFF00)))
    r1, r2 = _recv_frame(s), _recv_frame(s)
    assert r1 == struct.pack(">HHHBBB", 8, 0, 3, 1, 0x86, 0x01)
    assert r2 == struct.pack(">HHHBBB", 9, 0, 3, 1, 0x85, 0x01)
    # Register unchanged at the real PLC
    d = socket.create_connection(("127.0.0.1", PLC_PORT), 3)
    d.settimeout(3)
    d.sendall(mbap(10, struct.pack(">BHH", 3, 0, 2)))
    r = _recv_frame(d)
    assert struct.unpack(">HH", r[9:13]) == (30, 70)
    log = (plant / "scrubber_log.jsonl").read_text().splitlines()
    assert sum('"blocked"' in line for line in log) == 2
    s.close()
    d.close()
