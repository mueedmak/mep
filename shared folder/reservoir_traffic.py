"""Legacy VM reservoir traffic helper retained for reference.

The supported Docker pipeline uses repository-root entry points. Run legacy
traffic generators only inside the isolated simulation testbed."""

import socket

S7 = bytes(
    [
        0x03,
        0x00,
        0x00,
        0x16,
        0x11,
        0xE0,
        0x00,
        0x00,
        0x00,
        0x01,
        0x00,
        0xC0,
        0x01,
        0x0A,
        0xC1,
        0x02,
        0x01,
        0x00,
        0xC2,
        0x02,
        0x01,
        0x02,
    ]
)
for i in range(5):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2)
        sock.connect(("127.0.0.1", 10203))
        sock.send(S7)
        try:
            sock.recv(256)
        except Exception:
            pass
        sock.close()
        print(f"Reservoir {i + 1}: OK")
    except Exception as e:
        print(f"Reservoir {i + 1}: {e}")
