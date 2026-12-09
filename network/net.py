import struct

MAX_FRAME = 64 * 1024   # 64 KB limit on a single message


def send(sock, data):
    """Send one message: 4-byte length, then the data."""
    if len(data) > MAX_FRAME:               # the receiver would reject it anyway
        raise ValueError("message too large")
    sock.sendall(struct.pack(">I", len(data)) + data)


def _recv_exact(sock, n):
    """Read exactly n bytes, looping until we have them all."""
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:                       # empty = other side closed the connection
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


def recv(sock):
    """Receive one message: read the 4-byte length, then that many bytes."""
    (n,) = struct.unpack(">I", _recv_exact(sock, 4))
    if n > MAX_FRAME:
        raise ValueError("message too large")
    return _recv_exact(sock, n)