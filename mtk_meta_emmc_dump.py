#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import os
import random
import struct
import sys
import tempfile
import time
from typing import Optional, Sequence

VID = 0x0E8D
PRELOADER_PID = 0x2000
META_PID = 0x2007
PRELOADER_BAUD = 115200
META_BAUD = 921600
READY = b"READY"
META_REQUEST = b"METAMETA"
META_ACK_1 = b"ATEM0001"
META_ACK_2 = b"ATEM0002"
META_READY = b"ATEMATEX"
META_FORBIDDEN = b"METAFORB"
META_SLA = b"METASLA"
AT_UNKNOWN = b"AT+UNKONWN"
META_PARAMETER_V1 = bytes.fromhex("040000000100000003000000")
META_PARAMETER_V2 = bytes.fromhex("06000000010000000300000001000000")
DISCONNECT = b"DISCONNECT"
FT_TESTALIVE = 8
FT_FILEOP = 163
FILE_RECEIVE = 3
BLK_BEGIN = 0x01
BLK_WRITE = 0x02
BLK_EOF = 0x04
PATH_FIELD = 0x100
STX = 0x55
ESC = 0x5A
ESC_STX = 0x01
FRAME_PC_TO_TARGET = 0x66
FRAME_TARGET_TO_PC = 0x60
PEER_GAP = 8
MAX_FRAME_TOTAL = 0x10000
MAX_LEN_FIELD = MAX_FRAME_TOTAL - 5
META_READ_SIZE = 131072
OUTPUT_BUFFER_SIZE = 1024 * 1024
KNOWN_TARGET_TYPES = frozenset(
    [0x60, 0x63, 0x64]
    + list(range(0xA0, 0xA8))
    + list(range(0xC0, 0xC8))
    + list(range(0xD0, 0xD8))
    + list(range(0xF0, 0xF8))
)


class ToolError(RuntimeError):
    pass


class ProtocolError(ToolError):
    pass


class DeviceRejected(ToolError):
    pass


class AuthenticationRequired(ToolError):
    pass


class TransportError(ToolError):
    pass


class MetaTimeout(ToolError):
    pass


class _More:
    pass


class _Bad:
    pass


_MORE = _More()
_BAD = _Bad()


def xor_checksum(data: bytes, seed: int = 0) -> int:
    value = seed
    for item in data:
        value ^= item
    return value


def encode_request(local: bytes, peer: bytes = b"") -> bytes:
    local = bytes(local)
    peer = bytes(peer)
    peer_field = PEER_GAP + len(peer) if peer else 0
    if len(local) > 0xFFFF or peer_field > 0xFFFF:
        raise ProtocolError("METAフレームの長さが16ビット範囲を超えています")
    length = len(local) + peer_field + 5
    if length > MAX_LEN_FIELD:
        raise ProtocolError("METAフレームが大きすぎます")
    peer_blob = bytes(PEER_GAP) + peer if peer else b""
    raw = (
        bytes([STX])
        + struct.pack(">H", length)
        + bytes([FRAME_PC_TO_TARGET])
        + struct.pack("<HH", len(local), peer_field)
        + local
        + peer_blob
    )
    checksum = xor_checksum(raw)
    escaped = bytearray([STX])
    for value in raw[1:] + bytes([checksum]):
        if value == ESC:
            escaped.extend((ESC, ESC))
        elif value == STX:
            escaped.extend((ESC, ESC_STX))
        else:
            escaped.append(value)
    return bytes(escaped)


def encode_target_frame(local: bytes, peer: bytes = b"") -> bytes:
    local = bytes(local)
    peer = bytes(peer)
    peer_field = PEER_GAP + len(peer) if peer else 0
    peer_blob = bytes(PEER_GAP) + peer if peer else b""
    length = len(local) + peer_field + 5
    if length > MAX_LEN_FIELD:
        raise ProtocolError("META応答フレームが大きすぎます")
    raw = (
        bytes([STX])
        + struct.pack(">H", length)
        + bytes([FRAME_TARGET_TO_PC])
        + struct.pack("<HH", len(local), peer_field)
        + local
        + peer_blob
    )
    checksum = xor_checksum(raw)
    out = bytearray([STX])
    for value in raw[1:] + bytes([checksum]):
        if value == 0xA5:
            out.extend((ESC, ESC_STX))
        elif value == ESC:
            out.extend((ESC, ESC))
        else:
            out.append(value)
    return bytes(out)


def _take_unescaped(data: bytearray, pos: int, count: int, alternate: bool):
    out = bytearray()
    while len(out) < count:
        if pos >= len(data):
            return _MORE, pos
        value = data[pos]
        if value == ESC:
            if pos + 1 >= len(data):
                return _MORE, pos
            following = data[pos + 1]
            if following == ESC_STX:
                out.append(STX if alternate else 0xA5)
            elif following == ESC:
                out.append(ESC)
            else:
                return _BAD, pos
            pos += 2
        else:
            out.append(value)
            pos += 1
    return bytes(out), pos


def _decode_target_one(data: bytearray, alternate: bool):
    head, pos = _take_unescaped(data, 1, 3, alternate)
    if head is _MORE or head is _BAD:
        return head, 0
    length = (head[0] << 8) | head[1]
    frame_type = head[2]
    if frame_type not in KNOWN_TARGET_TYPES or length < 1 or length > MAX_LEN_FIELD:
        return _BAD, 0
    if frame_type == FRAME_TARGET_TO_PC and length < 5:
        return _BAD, 0
    rest, pos = _take_unescaped(data, pos, length, alternate)
    if rest is _MORE or rest is _BAD:
        return rest, 0
    body = rest[:-1]
    if xor_checksum(bytes([STX]) + head + body) != rest[-1]:
        return _BAD, 0
    if frame_type != FRAME_TARGET_TO_PC:
        return (frame_type, b"", b"", body), pos
    if len(body) < 4:
        return _BAD, 0
    local_len, peer_len = struct.unpack_from("<HH", body, 0)
    payload = body[4:]
    if local_len + peer_len != len(payload):
        return _BAD, 0
    local = payload[:local_len]
    peer_field = payload[local_len:]
    peer = peer_field[PEER_GAP:] if len(peer_field) >= PEER_GAP else b""
    return (frame_type, local, peer, body), pos


class FrameParser:
    def __init__(self):
        self.buffer = bytearray()
        self.discarded = 0

    def reset(self):
        self.buffer.clear()
        self.discarded = 0

    def feed(self, data: bytes):
        self.buffer.extend(data)
        frames = []
        while True:
            start = self.buffer.find(bytes([STX]))
            if start < 0:
                self.discarded += len(self.buffer)
                self.buffer.clear()
                break
            if start:
                self.discarded += start
                del self.buffer[:start]
            result, used = _decode_target_one(self.buffer, False)
            if result is _BAD:
                result, used = _decode_target_one(self.buffer, True)
            if result is _MORE:
                break
            if result is _BAD:
                self.discarded += 1
                del self.buffer[:1]
                continue
            frames.append(result)
            del self.buffer[:used]
        return frames


class SerialPort:
    def __init__(self, port_name: str, baudrate: int, dtr: Optional[bool], rts: Optional[bool], timeout: float):
        try:
            import serial
        except ImportError as exc:
            raise ToolError("pyserialが必要です。python -m pip install -r requirements.txt を実行してください") from exc
        self.serial_module = serial
        self.port_name = port_name
        port = None
        try:
            port = serial.Serial()
            port.port = port_name
            port.baudrate = baudrate
            port.bytesize = serial.EIGHTBITS
            port.parity = serial.PARITY_NONE
            port.stopbits = serial.STOPBITS_ONE
            port.timeout = timeout
            port.write_timeout = 5.0
            port.xonxoff = False
            port.rtscts = False
            port.dsrdtr = False
            if dtr is not None:
                port.dtr = dtr
            if rts is not None:
                port.rts = rts
            port.open()
            self.port = port
        except Exception as exc:
            if port is not None:
                try:
                    port.close()
                except Exception:
                    pass
            raise TransportError("シリアルポートを開けません %s: %s" % (port_name, exc)) from exc

    def read(self, size: int, timeout: float) -> bytes:
        try:
            self.port.timeout = max(0.0, timeout)
            size = max(1, int(size))
            waiting = self.port.in_waiting
            if waiting:
                return bytes(self.port.read(min(size, waiting)))
            first = self.port.read(1)
            if not first:
                return b""
            waiting = self.port.in_waiting
            if waiting and size > 1:
                return bytes(first) + bytes(self.port.read(min(size - 1, waiting)))
            return bytes(first)
        except Exception as exc:
            raise TransportError("%s の読み出しに失敗しました: %s" % (self.port_name, exc)) from exc

    def write(self, data: bytes):
        try:
            view = memoryview(data)
            offset = 0
            while offset < len(view):
                written = self.port.write(view[offset:offset + 4096])
                if not written:
                    raise TransportError("%s への書き込みが0バイトです" % self.port_name)
                offset += written
            self.port.flush()
        except Exception as exc:
            if isinstance(exc, TransportError):
                raise
            raise TransportError("%s への書き込みに失敗しました: %s" % (self.port_name, exc)) from exc

    def purge(self):
        try:
            self.port.reset_input_buffer()
            self.port.reset_output_buffer()
        except Exception:
            pass
        deadline = time.monotonic() + 0.1
        while time.monotonic() < deadline:
            try:
                waiting = self.port.in_waiting
                if waiting:
                    self.port.read(waiting)
                else:
                    time.sleep(0.005)
            except Exception:
                break

    def close(self):
        try:
            if self.port.is_open:
                self.port.close()
        except Exception:
            pass


class PreloaderChannel:
    def __init__(self, link: SerialPort):
        self.link = link
        self.pending = bytearray()

    def send(self, data: bytes, label: str):
        self.link.write(data)
        print("[TX] %s: %r (%d bytes)" % (label, data, len(data)))

    def wait_any(self, tokens: Sequence[bytes], timeout: float, label: str) -> bytes:
        if timeout <= 0:
            raise ValueError("応答タイムアウトは0より大きい値が必要です")
        deadline = time.monotonic() + timeout
        while True:
            matches = []
            for token in tokens:
                position = self.pending.find(token)
                if position >= 0:
                    matches.append((position, -len(token), token))
            if matches:
                position, _, token = min(matches)
                if position:
                    noise = bytes(self.pending[:position])
                    print("[RX] ignored preceding bytes: %s" % noise.hex(" "))
                del self.pending[:position + len(token)]
                print("[RX] %s: %r" % (label, token))
                return token
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise MetaTimeout("%s の応答がタイムアウトしました。期待値: %s" % (label, ", ".join(repr(x) for x in tokens)))
            chunk = self.link.read(256, min(remaining, 0.2))
            if chunk:
                self.pending.extend(chunk)
                if len(self.pending) > 65536:
                    raise ProtocolError("Preloader受信バッファが上限を超えました")

    def wait_preloader_reply(self, accepted: Sequence[bytes], timeout: float, label: str) -> bytes:
        tokens = tuple(accepted) + (META_FORBIDDEN, META_SLA, AT_UNKNOWN)
        response = self.wait_any(tokens, timeout, label)
        if response == META_FORBIDDEN:
            raise DeviceRejected("PreloaderがMETAFORBを返しました。META移行は拒否されています")
        if response == META_SLA:
            raise AuthenticationRequired("PreloaderがMETASLAを返しました。認証処理は実装していないため停止します")
        if response == AT_UNKNOWN:
            raise DeviceRejected("PreloaderがAT+UNKONWNを返しました。META要求が認識されていません")
        return response


def request_meta(link: SerialPort, response_timeout: float):
    channel = PreloaderChannel(link)
    channel.wait_any((READY,), 30.0, "Preloader READY")
    print("[INFO] Preloader READYを確認しました")
    channel.send(META_REQUEST, "META request")
    response = channel.wait_preloader_reply((META_ACK_1,), response_timeout, "META parameter request")
    if response != META_ACK_1:
        raise ProtocolError("META初期応答が不正です: %r" % (response,))
    channel.send(META_PARAMETER_V1, "META parameter block v1")
    response = channel.wait_preloader_reply((META_ACK_2, META_READY), response_timeout, "META transition response")
    if response == META_ACK_2:
        channel.send(META_PARAMETER_V2, "META parameter block v2")
        response = channel.wait_preloader_reply((META_READY,), response_timeout, "META ready response")
    if response != META_READY:
        raise ProtocolError("META Ready応答が不正です: %r" % (response,))
    print("[META READY] ATEMATEXを確認しました")
    try:
        channel.send(DISCONNECT, "META disconnect handshake")
    except TransportError as exc:
        print("[HANDOFF] DISCONNECT送信中にPreloader接続が切り替わりました: %s" % exc)
    print("[HANDOFF] OK\\n応答は必須条件にせず、USB PID 2007の再列挙で移行を判定します")


def serial_ports(vid: int, pid: int):
    try:
        from serial.tools import list_ports
    except ImportError as exc:
        raise ToolError("pyserialが必要です。python -m pip install -r requirements.txt を実行してください") from exc
    found = []
    for port in list_ports.comports():
        if getattr(port, "vid", None) == vid and getattr(port, "pid", None) == pid:
            found.append(port)
    return found


def describe_port(port):
    return "%s VID:PID=%04X:%04X location=%s" % (
        getattr(port, "device", "?"),
        getattr(port, "vid", 0) or 0,
        getattr(port, "pid", 0) or 0,
        getattr(port, "location", None) or "?",
    )


def wait_for_usb_serial(pid: int, timeout: float, poll: float, expected_location: Optional[str] = None):
    started = time.monotonic()
    last_seen = []
    label = "Preloader" if pid == PRELOADER_PID else "META"
    print("[WAIT] MediaTek %s USB %04X:%04X" % (label, VID, pid))
    while True:
        found = serial_ports(VID, pid)
        if found:
            last_seen = found
            if expected_location:
                same = [p for p in found if getattr(p, "location", None) == expected_location]
                if len(same) == 1:
                    return same[0]
                if len(same) > 1:
                    raise ToolError("同じUSB物理ポートに複数のMETAシリアルポートが見つかりました")
                if len(found) == 1 and time.monotonic() - started >= min(3.0, timeout):
                    print("[WARN] USB locationが一致しないため、唯一の0E8D:%04Xを採用します" % pid)
                    return found[0]
            elif len(found) == 1:
                return found[0]
            else:
                names = ", ".join(describe_port(p) for p in found)
                raise ToolError("0E8D:%04Xが複数見つかりました。対象を一意に特定できません: %s" % (pid, names))
        if timeout > 0 and time.monotonic() - started >= timeout:
            detail = "" if not last_seen else " 最後に検出した候補: " + ", ".join(describe_port(p) for p in last_seen)
            raise MetaTimeout("0E8D:%04X のシリアルポートが%s秒以内に現れませんでした。%s" % (pid, timeout, detail))
        time.sleep(poll)


def open_preloader():
    port_info = wait_for_usb_serial(PRELOADER_PID, 120.0, 0.25)
    device = getattr(port_info, "device", None)
    if not device:
        raise ToolError("Preloaderポートのデバイス名を取得できません")
    print("[OPEN] %s" % describe_port(port_info))
    return SerialPort(device, PRELOADER_BAUD, None, None, 0.1), port_info


def open_meta(port_info, timeout: float = 20.0):
    device = getattr(port_info, "device", None)
    if not device:
        raise ToolError("METAポートのデバイス名を取得できません")
    print("[META USB] %s" % describe_port(port_info))
    print("[OPEN] META serial %s @ %d, 8N1, DTR=1 RTS=1" % (device, META_BAUD))
    deadline = time.monotonic() + timeout
    last_error = None
    while True:
        try:
            link = SerialPort(device, META_BAUD, True, True, 0.0)
            link.purge()
            return link
        except TransportError as exc:
            last_error = exc
            if time.monotonic() >= deadline:
                raise TransportError("METAポートを開けませんでした (%s秒): %s" % (timeout, last_error)) from exc
            time.sleep(0.5)


class MetaFrame:
    __slots__ = ("token", "module_id", "raw", "peer")

    def __init__(self, token: int, module_id: int, raw: bytes, peer: bytes):
        self.token = token
        self.module_id = module_id
        self.raw = raw
        self.peer = peer

    def u8(self, offset: int):
        if offset < 0 or offset >= len(self.raw):
            raise ProtocolError("META応答フィールドが短すぎます")
        return self.raw[offset]

    def u32(self, offset: int):
        if offset < 0 or offset + 4 > len(self.raw):
            raise ProtocolError("META応答フィールドが短すぎます")
        return struct.unpack_from("<I", self.raw, offset)[0]


class MetaClient:
    def __init__(self, transport: SerialPort, timeout: float = 30.0):
        self.transport = transport
        self.timeout = timeout
        self.parser = FrameParser()
        self.token = random.randint(1, 0x6FFF)
        self.queue = []

    def next_token(self):
        self.token = (self.token % 0xFFFE) + 1
        return self.token

    def send(self, module_id: int, body: bytes = b"") -> int:
        token = self.next_token()
        local = struct.pack("<HH", token, module_id) + bytes(body)
        wire = encode_request(local)
        self.transport.write(wire)
        return token

    def recv(self, module_id: int, token: int, timeout: Optional[float] = None) -> MetaFrame:
        limit = self.timeout if timeout is None else timeout
        deadline = time.monotonic() + limit
        while True:
            for index, frame in enumerate(self.queue):
                frame_type, local, peer, _ = frame
                if frame_type != FRAME_TARGET_TO_PC or len(local) < 4:
                    continue
                response_token, response_id = struct.unpack_from("<HH", local, 0)
                if response_token == token and response_id == ((module_id + 1) & 0xFFFF):
                    del self.queue[index]
                    return MetaFrame(response_token, module_id, local, peer)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise MetaTimeout("META応答タイムアウト id=%d token=%d (%.1f秒)" % (module_id, token, limit))
            try:
                data = self.transport.read(META_READ_SIZE, min(remaining, 0.25))
            except TransportError:
                raise
            if not data:
                continue
            frames = self.parser.feed(data)
            for frame in frames:
                if frame[0] == FRAME_TARGET_TO_PC:
                    self.queue.append(frame)
            if len(self.queue) > 256:
                raise ProtocolError("META未照合応答が256フレームを超えました")

    def call(self, module_id: int, body: bytes = b"", timeout: Optional[float] = None) -> MetaFrame:
        token = self.send(module_id, body)
        return self.recv(module_id, token, timeout)

    def alive(self, timeout: float):
        started = time.monotonic()
        response = self.call(FT_TESTALIVE, b"\x00" * 4, timeout)
        if len(response.raw) < 8:
            raise ProtocolError("TestAlive応答が短すぎます: %d bytes" % len(response.raw))
        return (time.monotonic() - started) * 1000.0


def wait_meta_alive(client: MetaClient, attempts: int, timeout: float, interval: float):
    last_error = None
    for attempt in range(1, attempts + 1):
        print("[META ALIVE] attempt %d/%d" % (attempt, attempts))
        try:
            rtt = client.alive(timeout)
            print("[META ALIVE] success, RTT=%.1f ms" % rtt)
            return
        except MetaTimeout as exc:
            last_error = exc
            print("[META ALIVE] no response yet: %s" % exc)
            if attempt < attempts:
                time.sleep(interval)
    raise MetaTimeout("META TestAliveが%d回失敗しました。最後のエラー: %s" % (attempts, last_error))


def ascii_field(value: str, size: int) -> bytes:
    try:
        raw = value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("リモートパスはASCIIで指定してください") from exc
    if not raw or len(raw) >= size:
        raise ValueError("リモートパスが空、または長すぎます")
    return raw.ljust(size, b"\x00")


class FileOperationRejected(ToolError):
    pass


def receive_remote_file(client: MetaClient, remote_path: str, timeout: float, sink, progress=None):
    payload = struct.pack("<I", FILE_RECEIVE) + ascii_field(remote_path, PATH_FIELD)
    token = client.send(FT_FILEOP, payload)
    total = 0
    first = True
    eof = False
    while not eof:
        response = client.recv(FT_FILEOP, token, timeout)
        if len(response.raw) < 0x111:
            raise ProtocolError("FileOperation応答が短すぎます: %d < 273" % len(response.raw))
        status = response.u8(0x110)
        if status != 0:
            raise FileOperationRejected("端末がFileOperation receiveを拒否しました。path=%s status=%d" % (remote_path, status))
        offset = response.u32(8)
        stage = response.u8(0x0C)
        if stage & ~(BLK_BEGIN | BLK_WRITE | BLK_EOF):
            raise ProtocolError("FileOperation stageに未知のフラグがあります: 0x%02X" % stage)
        if first:
            if not (stage & BLK_BEGIN):
                raise ProtocolError("最初のFileOperation応答にBEGINフラグがありません")
            first = False
        elif stage & BLK_BEGIN:
            raise ProtocolError("2回目以降のFileOperation応答にBEGINフラグが再出現しました")
        expected_offset = total & 0xFFFFFFFF
        if offset != expected_offset:
            raise ProtocolError("FileOperation offset不一致: expected=0x%08X received=0x%08X total=%d" % (expected_offset, offset, total))
        chunk = response.peer
        if chunk:
            sink(chunk)
            total += len(chunk)
            if progress is not None:
                progress(total)
        if stage & BLK_EOF:
            eof = True
        elif not chunk:
            raise ProtocolError("EOFのない空データ応答を受信しました")
    if first:
        raise ProtocolError("FileOperationから応答がありません")
    return total


def read_remote_file(client: MetaClient, remote_path: str, timeout: float) -> bytes:
    chunks = []
    total = receive_remote_file(client, remote_path, timeout, chunks.append)
    data = b"".join(chunks)
    if len(data) != total:
        raise ProtocolError("リモートファイル読み出しサイズが一致しません")
    return data


def get_emmc_size(client: MetaClient, timeout: float) -> Optional[int]:
    candidates = (
        "/sys/block/mmcblk0/size",
        "/sys/class/block/mmcblk0/size",
    )
    failures = []
    for remote_path in candidates:
        try:
            raw = read_remote_file(client, remote_path, timeout)
        except FileOperationRejected as exc:
            failures.append("%s: %s" % (remote_path, exc))
            continue
        try:
            value = raw.decode("ascii").strip()
            if not value or not value.isdecimal():
                raise ValueError("セクタ数が10進数ではありません")
            sectors = int(value, 10)
            if sectors <= 0 or sectors > ((1 << 64) - 1) // 512:
                raise ValueError("セクタ数が有効範囲外です")
            size = sectors * 512
            print("[INFO] eMMC size from %s: %d sectors x 512 = %d bytes" % (remote_path, sectors, size))
            return size
        except (UnicodeDecodeError, ValueError) as exc:
            failures.append("%s: %s" % (remote_path, exc))
    if failures:
        print("[WARN] eMMC容量をsysfsから取得できません。%s" % " | ".join(failures), file=sys.stderr)
    else:
        print("[WARN] eMMC容量をsysfsから取得できません。受信量ベースの表示に切り替えます", file=sys.stderr)
    return None


def format_size(value: float) -> str:
    units = ("B", "KiB", "MiB", "GiB", "TiB")
    amount = float(value)
    for unit in units:
        if amount < 1024.0 or unit == units[-1]:
            return "%.2f %s" % (amount, unit)
        amount /= 1024.0
    return "%.2f TiB" % amount


class DumpProgress:
    def __init__(self, total_bytes: Optional[int], stream=None):
        self.total_bytes = total_bytes if total_bytes and total_bytes > 0 else None
        self.stream = stream if stream is not None else sys.stdout
        try:
            self.interactive = bool(self.stream.isatty())
        except Exception:
            self.interactive = False
        self.started = time.monotonic()
        self.last_update = 0.0
        self.last_length = 0
        self.frames = "|/-\\"
        self.frame_index = 0

    def update(self, done: int, force: bool = False):
        now = time.monotonic()
        interval = 0.15 if self.interactive else 5.0
        if not force and now - self.last_update < interval:
            return
        elapsed = max(now - self.started, 0.001)
        speed = done / elapsed
        spinner = self.frames[self.frame_index % len(self.frames)]
        self.frame_index += 1
        if self.total_bytes:
            ratio = done / float(self.total_bytes)
            percent = ratio * 100.0
            shown_ratio = min(max(ratio, 0.0), 1.0)
            width = 26
            filled = min(width, int(shown_ratio * width))
            bar = "#" * filled + "-" * (width - filled)
            if speed > 0 and done < self.total_bytes:
                remaining = max(0.0, (self.total_bytes - done) / speed)
                eta = time.strftime("%H:%M:%S", time.gmtime(remaining)) if remaining < 86400 else ">24h"
            else:
                eta = "--:--:--"
            status = "[%s] %6.2f%% %s / %s  %s/s  ETA %s" % (bar, percent, format_size(done), format_size(self.total_bytes), format_size(speed), eta)
        else:
            status = "%s received  %s/s  elapsed %s" % (format_size(done), format_size(speed), time.strftime("%H:%M:%S", time.gmtime(elapsed)))
        message = "[DUMP] %s %s" % (spinner, status)
        if self.interactive:
            padding = " " * max(0, self.last_length - len(message))
            self.stream.write("\r" + message + padding)
            self.stream.flush()
            self.last_length = len(message)
        else:
            print(message, file=self.stream, flush=True)
        self.last_update = now

    def finish(self, done: int):
        self.update(done, force=True)
        if self.interactive:
            self.stream.write("\n")
            self.stream.flush()
        if self.total_bytes and done != self.total_bytes:
            print("[WARN] 受信サイズとsysfs申告サイズが一致しません: received=%d expected=%d" % (done, self.total_bytes), file=self.stream)


def pull_emmc(client: MetaClient, output_path: str, timeout: float, total_size: Optional[int] = None):
    remote_path = "/dev/block/mmcblk0"
    local_path = os.path.abspath(output_path)
    partial_path = local_path + ".part"
    parent = os.path.dirname(local_path) or os.getcwd()
    os.makedirs(parent, exist_ok=True)
    if os.path.exists(local_path):
        raise ToolError("出力ファイルが既に存在します: %s (上書きする場合は --overwrite を指定してください)" % local_path)
    if os.path.exists(partial_path):
        raise ToolError("未完了ファイルが既に存在します: %s (上書きする場合は --overwrite を指定してください)" % partial_path)
    print("[DUMP] fs pull %s" % remote_path)
    print("[DUMP] destination: %s" % local_path)
    digest = hashlib.sha256()
    progress = DumpProgress(total_size)
    try:
        with open(partial_path, "xb", buffering=OUTPUT_BUFFER_SIZE) as handle:
            def write_chunk(chunk):
                handle.write(chunk)
                digest.update(chunk)
            total = receive_remote_file(client, remote_path, timeout, write_chunk, progress.update)
            if total <= 0:
                raise ProtocolError("eMMCダンプが0バイトです")
            handle.flush()
            os.fsync(handle.fileno())
        progress.finish(total)
        os.replace(partial_path, local_path)
        try:
            directory_fd = os.open(parent, getattr(os, "O_DIRECTORY", 0) | os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except Exception:
            pass
    except BaseException:
        print("[PARTIAL] 中断データを保持しました: %s (%d bytes)" % (partial_path, os.path.getsize(partial_path) if os.path.exists(partial_path) else 0), file=sys.stderr)
        raise
    return {
        "path": local_path,
        "bytes": total,
        "sha256": digest.hexdigest(),
        "sectors_512": total // 512,
        "eof": True,
        "expected_bytes": total_size,
    }


def prepare_output(path: str, overwrite: bool):
    full = os.path.abspath(path)
    part = full + ".part"
    if not overwrite and (os.path.exists(full) or os.path.exists(part)):
        raise ToolError("出力先または未完了ファイルが既に存在します。別の--outputを指定するか、明示的に--overwriteを指定してください")
    if overwrite:
        for candidate in (full, part):
            if os.path.exists(candidate):
                if os.path.isdir(candidate):
                    raise ToolError("出力先がディレクトリです: %s" % candidate)
                os.remove(candidate)
    os.makedirs(os.path.dirname(full) or os.getcwd(), exist_ok=True)


def run_dump(args):
    prepare_output(args.output, args.overwrite)
    preloader = None
    meta = None
    try:
        preloader, preloader_info = open_preloader()
        location = getattr(preloader_info, "location", None)
        print("[WAIT] Preloader READY and META protocol")
        request_meta(preloader, args.preloader_response_timeout)
        preloader.close()
        preloader = None
        print("[WAIT] META USB re-enumeration: 0E8D:2007")
        meta_info = wait_for_usb_serial(META_PID, args.meta_detect_timeout, 0.25, location)
        meta = open_meta(meta_info)
        client = MetaClient(meta, timeout=args.transfer_timeout)
        wait_meta_alive(client, args.alive_attempts, args.alive_timeout, args.alive_interval)
        print("[READY] META communication established")
        total_size = get_emmc_size(client, args.transfer_timeout)
        result = pull_emmc(client, args.output, args.transfer_timeout, total_size)
        print("[COMPLETE] eMMC dump finished")
        print("[FILE] %s" % result["path"])
        print("[SIZE] %d bytes (%.3f GiB)" % (result["bytes"], result["bytes"] / (1024 ** 3)))
        print("[SECTORS] %d x 512-byte sectors (+ %d remainder bytes)" % divmod(result["bytes"], 512))
        print("[SHA256] %s" % result["sha256"])
        return 0
    finally:
        if meta is not None:
            meta.close()
        if preloader is not None:
            preloader.close()


class FakePreloader:
    def __init__(self, responses):
        self.name = "fake-preloader"
        self.responses = list(responses)
        self.sent = []
        self.closed = False
        self.mode = "v1"
        self.fail_disconnect = False

    def read(self, size, timeout):
        if self.responses:
            part = self.responses.pop(0)
            if len(part) > size:
                self.responses.insert(0, part[size:])
                return part[:size]
            return part
        time.sleep(min(timeout, 0.001))
        return b""

    def write(self, data):
        self.sent.append(bytes(data))
        if data == META_REQUEST:
            if self.mode == "reject":
                self.responses.append(META_FORBIDDEN)
            else:
                self.responses.extend((b"READYREADY", META_ACK_1))
        elif data == META_PARAMETER_V1:
            if self.mode == "v2":
                self.responses.append(META_ACK_2)
            else:
                self.responses.append(META_READY)
        elif data == META_PARAMETER_V2:
            self.responses.append(META_READY)
        elif data == DISCONNECT and self.fail_disconnect:
            raise TransportError("simulated USB re-enumeration during disconnect")

    def close(self):
        self.closed = True


class FakeMetaTransport:
    def __init__(self, blob: bytes):
        self.blob = blob
        self.incoming = bytearray()
        self.closed = False

    def read(self, size, timeout):
        if self.incoming:
            out = bytes(self.incoming[:size])
            del self.incoming[:size]
            return out
        time.sleep(min(timeout, 0.001))
        return b""

    def write(self, wire):
        raw = decode_pc_request(wire)
        local_len, peer_len = struct.unpack_from("<HH", raw, 4)
        local = raw[8:8 + local_len]
        token, module_id = struct.unpack_from("<HH", local, 0)
        if module_id == FT_TESTALIVE:
            reply_local = struct.pack("<HH", token, FT_TESTALIVE + 1) + b"\x00" * 4
            self.incoming.extend(encode_target_frame(reply_local))
            return
        if module_id != FT_FILEOP:
            raise AssertionError("unexpected module %d" % module_id)
        op = struct.unpack_from("<I", local, 4)[0]
        if op != FILE_RECEIVE:
            raise AssertionError("unexpected FileOperation type %d" % op)
        remote_path = local[8:].split(b"\x00", 1)[0].decode("ascii")
        if remote_path in ("/sys/block/mmcblk0/size", "/sys/class/block/mmcblk0/size"):
            source = (str(len(self.blob) // 512) + "\n").encode("ascii")
        elif remote_path == "/dev/block/mmcblk0":
            source = self.blob
        else:
            raise AssertionError("unexpected remote path %r" % remote_path)
        chunks = [source[i:i + 4096] for i in range(0, len(source), 4096)] or [b""]
        offset = 0
        for index, chunk in enumerate(chunks):
            stage = BLK_BEGIN if index == 0 else BLK_WRITE
            if index == len(chunks) - 1:
                stage |= BLK_EOF
            response = bytearray(0x114)
            struct.pack_into("<HH", response, 0, token, FT_FILEOP + 1)
            struct.pack_into("<I", response, 4, FILE_RECEIVE)
            struct.pack_into("<I", response, 8, offset & 0xFFFFFFFF)
            response[0x0C] = stage
            response[0x110] = 0
            self.incoming.extend(encode_target_frame(bytes(response), chunk))
            offset += len(chunk)

    def close(self):
        self.closed = True


def decode_pc_request(wire: bytes):
    if not wire or wire[0] != STX:
        raise AssertionError("invalid request start")
    decoded = bytearray([STX])
    index = 1
    while index < len(wire):
        value = wire[index]
        if value == ESC:
            if index + 1 >= len(wire):
                raise AssertionError("truncated escape")
            next_value = wire[index + 1]
            if next_value == ESC_STX:
                decoded.append(STX)
            elif next_value == ESC:
                decoded.append(ESC)
            else:
                raise AssertionError("invalid escape")
            index += 2
        else:
            decoded.append(value)
            index += 1
    raw = bytes(decoded)
    length = struct.unpack_from(">H", raw, 1)[0]
    if len(raw) != length + 4 or xor_checksum(raw[:-1]) != raw[-1]:
        raise AssertionError("invalid request length or checksum")
    if raw[3] != FRAME_PC_TO_TARGET:
        raise AssertionError("invalid request type")
    return raw


def run_self_tests():
    for mode in ("v1", "v2"):
        fake = FakePreloader([READY])
        fake.mode = mode
        request_meta(fake, 1.0)
        expected = [META_REQUEST, META_PARAMETER_V1]
        if mode == "v2":
            expected.append(META_PARAMETER_V2)
        expected.append(DISCONNECT)
        if fake.sent != expected:
            raise AssertionError("META %s request sequence mismatch: %r" % (mode, fake.sent))
        print("[TEST PASS] META %s transition; no OK\\n required after disconnect" % mode)
    failed_disconnect = FakePreloader([READY])
    failed_disconnect.fail_disconnect = True
    request_meta(failed_disconnect, 1.0)
    if failed_disconnect.sent[-1] != DISCONNECT:
        raise AssertionError("disconnect transport loss was not tolerated")
    rejected = FakePreloader([READY])
    rejected.mode = "reject"
    try:
        request_meta(rejected, 1.0)
    except DeviceRejected:
        if rejected.sent != [META_REQUEST]:
            raise AssertionError("rejected META request sent extra data")
    else:
        raise AssertionError("METAFORB response was not rejected")
    print("[TEST PASS] disconnect-time transport loss and METAFORB rejection")
    class FakePortInfo:
        def __init__(self, device, vid, pid, location):
            self.device = device
            self.vid = vid
            self.pid = pid
            self.location = location
            self.description = "fake CDC ACM"

    saved_serial_ports = globals()["serial_ports"]
    selected_port = FakePortInfo("COM7", VID, META_PID, "1-2.3")
    try:
        globals()["serial_ports"] = lambda vid, pid: [selected_port] if (vid, pid) == (VID, META_PID) else []
        detected = wait_for_usb_serial(META_PID, 1.0, 0.01, "1-2.3")
        if detected is not selected_port:
            raise AssertionError("META PID/location detection selected the wrong port")
    finally:
        globals()["serial_ports"] = saved_serial_ports
    print("[TEST PASS] exact VID/PID 0E8D:2007 and physical-port matching")
    class FakeReadPort:
        def __init__(self, payload):
            self.payload = bytearray(payload)
            self.timeout = 0.0
        @property
        def in_waiting(self):
            return len(self.payload)
        def read(self, size):
            result = bytes(self.payload[:size])
            del self.payload[:size]
            return result
    serial_reader = SerialPort.__new__(SerialPort)
    serial_reader.port_name = "fake"
    serial_reader.port = FakeReadPort(bytes(range(128)))
    if serial_reader.read(128, 0.1) != bytes(range(128)):
        raise AssertionError("serial buffered read test failed")
    print("[TEST PASS] serial input batching")
    expected = bytes(range(256)) * 74
    fake_meta = FakeMetaTransport(expected)
    client = MetaClient(fake_meta, timeout=2.0)
    client.alive(1.0)
    total_size = get_emmc_size(client, 2.0)
    if total_size != len(expected):
        raise AssertionError("sysfs eMMC size detection failed: %r != %r" % (total_size, len(expected)))
    with tempfile.TemporaryDirectory() as temp:
        output = os.path.join(temp, "mmcblk0.img")
        result = pull_emmc(client, output, 2.0, total_size)
        with open(output, "rb") as handle:
            actual = handle.read()
        if actual != expected or result["bytes"] != len(expected) or not result["eof"]:
            raise AssertionError("META FileOperation receive test failed")
        if hashlib.sha256(actual).hexdigest() != result["sha256"]:
            raise AssertionError("SHA-256 self-test failed")
    print("[TEST PASS] TestAlive ID 8")
    print("[TEST PASS] sysfs size lookup and exact percentage basis")
    print("[TEST PASS] FileOperation ID 163 receive type 3, buffered disk writes, offset, EOF, SHA-256")
    class FakeTTY:
        def __init__(self):
            self.output = []
        def isatty(self):
            return True
        def write(self, value):
            self.output.append(value)
        def flush(self):
            pass
    fake_tty = FakeTTY()
    animation = DumpProgress(1024, fake_tty)
    animation.update(512, True)
    animation.finish(1024)
    rendered = "".join(fake_tty.output)
    if "50.00%" not in rendered or "100.00%" not in rendered or "#" not in rendered:
        raise AssertionError("progress percentage animation test failed")
    print("[TEST PASS] animated progress bar and percentage output")
    print("[TEST PASS] All self-tests passed")
    return 0


def parse_args():
    parser = argparse.ArgumentParser(
        description="MediaTek Preloader 0E8D:2000 -> META 0E8D:2007 -> /dev/block/mmcblk0 dump"
    )
    parser.add_argument("--output", default="mmcblk0.img", help="保存先 (default: mmcblk0.img)")
    parser.add_argument("--overwrite", action="store_true", help="既存の出力ファイル/partを削除して再実行")
    parser.add_argument("--preloader-response-timeout", type=float, default=20.0)
    parser.add_argument("--meta-detect-timeout", type=float, default=180.0)
    parser.add_argument("--alive-attempts", type=int, default=12)
    parser.add_argument("--alive-timeout", type=float, default=5.0)
    parser.add_argument("--alive-interval", type=float, default=1.5)
    parser.add_argument("--transfer-timeout", type=float, default=30.0)
    parser.add_argument("--self-test", action="store_true")
    return parser.parse_args()


def main():
    args = parse_args()
    if args.self_test:
        return run_self_tests()
    if args.preloader_response_timeout <= 0 or args.meta_detect_timeout <= 0:
        print("[ERROR] timeout must be > 0", file=sys.stderr)
        return 2
    if args.alive_attempts < 1 or args.alive_timeout <= 0 or args.alive_interval < 0 or args.transfer_timeout <= 0:
        print("[ERROR] alive/transfer settings are invalid", file=sys.stderr)
        return 2
    try:
        return run_dump(args)
    except KeyboardInterrupt:
        print("\n[STOP] 中断しました。受信済みデータがあれば .part に保持しています", file=sys.stderr)
        return 130
    except (ToolError, OSError, ValueError) as exc:
        print("[ERROR] %s" % exc, file=sys.stderr)
        return 1
    except Exception as exc:
        print("[UNEXPECTED] %s: %s" % (type(exc).__name__, exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
