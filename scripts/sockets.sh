#!/bin/bash
# Builds and runs the socket test: $1 is the wkernel binary, $2 a new directory for what is
# built, $3 the root directory with Windows (x64), $4 terminal.exe. Needs user namespaces, as
# sockets do.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd); exe=$(realpath "$1"); mkdir -p "$2"; out=$(realpath "$2"); win=$(realpath "$3")/Windows; terminal=$(realpath "$4")
cd "$out"
for l in ws2_32 KernelBase ntdll; do
  { echo "LIBRARY $l.dll"; echo EXPORTS; llvm-readobj --coff-exports "$win/System32/$l.dll" | sed -n 's/^ *Name: \([A-Za-z_].*\)/\1/p'; } > $l.def
  llvm-lib /def:$l.def /machine:x64 /out:$l.lib > /dev/null
done
clang --target=x86_64-pc-windows-msvc -O1 -ffreestanding -fno-stack-protector -fno-builtin -mno-stack-arg-probe -c "$here/tests/guest/sockets.c" -o sockets.obj
lld-link /nologo /nodefaultlib /entry:start /subsystem:console /out:sockets.exe sockets.obj ws2_32.lib KernelBase.lib ntdll.lib
chmod -R u+rwX up work 2> /dev/null || :; rm -rf up work root; mkdir -p up work root
# The system libraries need a session, so the system starts and runs it on its terminal.
run() {
  sleep 90 | timeout -k 5 80 "$exe" ${OPTS:-} "$@" --root root 'C:\Windows\System32\smss.exe' 2>&1 | cat
}
export -f run; export exe out win terminal
start='mount -t overlay overlay -o lowerdir="$win/..",upperdir=up,workdir=work,userxattr root &&
  cp sockets.exe root/ && cp "$terminal" root/Windows/System32/'
unshare -Urm bash -c "$start && run --run 'C:\\sockets.exe'" || true
# The other machine is a namespace, connected to one that stands for this machine.
cat > machines.py <<'E'
import ctypes, fcntl, os, socket, struct, sys, threading, time
def attribute(kind, data): return struct.pack("HH", 4 + len(data), kind) + data + b"\0" * (-len(data) % 4)
def pair(pid):
    """An Ethernet cable from here to the namespace of a process."""
    peer = bytes(16) + attribute(3, b"e1\0") + attribute(19, struct.pack("I", pid))
    body = bytes(16) + attribute(3, b"e0\0") + attribute(18, attribute(1, b"veth") + attribute(2, attribute(1, peer)))
    n = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
    n.sendall(struct.pack("IHHII", 16 + len(body), 16, 0x605, 1, 0) + body)
    error = struct.unpack_from("i", n.recv(4096), 16)[0]
    if error: sys.exit(f"no veth: {error}")
def address(card, *a):
    i = socket.socket()
    fcntl.ioctl(i, 0x8916, struct.pack("16sHH4s16x", card, 2, 0, bytes(a)))
    fcntl.ioctl(i, 0x8914, struct.pack("16sh14x", card, 0x43))  # up
def serve(ip="0.0.0.0", port=80):
    """Listens in a namespace that only the other one reaches."""
    t = socket.create_server((ip, port)); u = socket.socket(type=socket.SOCK_DGRAM); u.bind((ip, port))
    liar = socket.socket(type=socket.SOCK_DGRAM)
    def udp():
        while True:
            d, a = u.recvfrom(64); liar.sendto(b"liar", a); u.sendto(d, a)
    threading.Thread(target=udp, daemon=True).start()
    while True:
        c = t.accept()[0]
        while d := c.recv(64): c.sendall(d)
up, ready = os.pipe(), os.pipe()
if (child := os.fork()) == 0:
    ctypes.CDLL(None).prctl(1, 9)  # ends with its parent
    if ctypes.CDLL(None).unshare(0x40000000): sys.exit("no namespace")
    os.write(ready[1], b"1"); os.read(up[0], 1)
    address(b"e1", 10, 0, 0, 1); address(b"e1:1", 169, 254, 169, 254)
    os.write(ready[1], b"1"); serve()
os.read(ready[0], 1); pair(child)
address(b"lo", 127, 0, 0, 1); address(b"e0", 10, 0, 0, 2); address(b"e0:1", 169, 254, 0, 1)
os.write(up[1], b"1"); os.read(ready[0], 1)
# The way to all others, and who knows their names.
at = lambda *a: struct.pack("HH4s8x", 2, 0, bytes(a))
fcntl.ioctl(socket.socket(), 0x890B, struct.pack("8x16s16s16sH62x", at(0, 0, 0, 0), at(10, 0, 0, 1), at(0, 0, 0, 0), 3))
threading.Thread(target=serve, daemon=True).start()
threading.Thread(target=serve, args=("127.0.0.11", 53), daemon=True).start()
# What guests are to be refused is there.
for a in "10.0.0.1", "10.0.0.2", "169.254.169.254":
    for i in range(50):
        try: socket.create_connection((a, 80), 1).close(); break
        except OSError: time.sleep(0.1)
    else: print(a, "does not answer")
print("machines are up", flush=True)
time.sleep(100)
E
echo nameserver 127.0.0.11 > resolv.conf
unshare -Urmn --kill-child bash -c "$start"' && mount --bind resolv.conf /etc/resolv.conf && { python3 -I machines.py & sleep 4; run --net --run "C:\\sockets.exe net"; kill %1; }' || true
