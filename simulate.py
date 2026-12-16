"""Generate test DNS traffic toward YOUR OWN resolver. Uses the reserved .test TLD.
usage: python3 simulate.py SERVER_IP {new|tunnel|beacon}"""
import random, socket, struct, sys, time


def query(server, name):
    packet = struct.pack(">HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0)
    packet += b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    packet += b"\0" + struct.pack(">HH", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        try:
            s.sendto(packet, (server, 53))
            reply, addr = s.recvfrom(512)
            print(f"{name}  -> reply from {addr[0]}, code {reply[3] & 15}")
        except OSError as err:
            print(f"{name}  -> FAILED: {err}")


def rand(n):
    return "".join(random.choices("abcdefghijklmnopqrstuvwxyz234567", k=n))


if __name__ == "__main__":
    server, mode = sys.argv[1], sys.argv[2]
    run = rand(6)
    if mode == "new":

        query(server, f"www.{rand(8)}.test")
    elif mode == "tunnel":
        for _ in range(15):
            query(server, f"{rand(40)}.tunnel-{run}.test")
            time.sleep(1)
    elif mode == "beacon":
        for _ in range(10):
            query(server, f"c2.beacon-{run}.test")
            time.sleep(60)
    else:
        sys.exit(__doc__)
