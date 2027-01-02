#!/bin/bash
# Builds and runs the socket test: $1 is the wkernel binary, $2 a new directory for what is
# built, $3 the root directory with Windows for this processor, $4 terminal.exe. Needs user namespaces, as
# sockets do.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd); exe=$(realpath "$1"); mkdir -p "$2"; out=$(realpath "$2"); win=$(realpath "$3")/Windows; terminal=$(realpath "$4")
case ${ARCH:-$(uname -m)} in aarch64) t=aarch64 m=arm64;; *) t=x86_64 m=i386:x86-64;; esac
cd "$out"
for l in ws2_32 KernelBase ntdll; do
  { echo "LIBRARY $l.dll"; echo EXPORTS; llvm-readobj --coff-exports "$win/System32/$l.dll" | sed -n 's/^ *Name: \([A-Za-z_].*\)/\1/p'; } > $l.def
  llvm-dlltool -m $m -d $l.def -l $l.lib
done
clang --target=$t-pc-windows-msvc -O1 -ffreestanding -fno-stack-protector -fno-builtin -mno-stack-arg-probe -c "$here/tests/guest/sockets.c" -o sockets.obj
lld-link /nologo /nodefaultlib /entry:start /subsystem:console /out:sockets.exe sockets.obj ws2_32.lib KernelBase.lib ntdll.lib
rm -rf up; mkdir -p up/Windows/System32; cp "$terminal" up/Windows/System32/
cp sockets.exe up/
# The system libraries need a session, so the system starts and runs it on its terminal.
run() {
  sleep 90 | timeout -k 5 80 "$exe" ${OPTS:-} "$@" --root "$win/.." --changes . 'C:\Windows\System32\smss.exe' 2>&1 | cat
}
export -f run; export exe win
run --run 'C:\sockets.exe' || true
# The other machine is a namespace, connected to one that stands for this machine.
cat > machines.py <<'E'
import ctypes, fcntl, os, socket, ssl, struct, sys, threading, time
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
def secure(port, name):
    """Answers over TLS, with a certificate that nobody knows."""
    how = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); how.load_cert_chain(f"{name}.pem", f"{name}.key")
    t = socket.create_server(("10.0.0.1", port))
    while True:
        c = t.accept()[0]
        try:
            with how.wrap_socket(c, server_side=True) as c: c.recv(4096); c.sendall(b"HTTP/1.0 200 OK\r\n\r\nan answer\n"); c.unwrap()
        except OSError: pass  # the guest hangs up when it does not like the certificate
up, ready = os.pipe(), os.pipe()
if (child := os.fork()) == 0:
    ctypes.CDLL(None).prctl(1, 9)  # ends with its parent
    if ctypes.CDLL(None).unshare(0x40000000): sys.exit("no namespace")
    os.write(ready[1], b"1"); os.read(up[0], 1)
    address(b"e1", 10, 0, 0, 1); address(b"e1:1", 169, 254, 169, 254)
    for a in (443, "good"), (444, "old"): threading.Thread(target=secure, args=a, daemon=True).start()
    os.write(ready[1], b"1"); serve()
os.read(ready[0], 1); pair(child)
address(b"lo", 127, 0, 0, 1); address(b"e0", 10, 0, 0, 2); address(b"e0:1", 169, 254, 0, 1)
os.write(up[1], b"1"); os.read(ready[0], 1)
# The way to all others, and who knows their names.
at = lambda *a: struct.pack("HH4s8x", 2, 0, bytes(a))
def way(code=0x890B):
    try: fcntl.ioctl(socket.socket(), code, struct.pack("8x16s16s16sH62x", at(0, 0, 0, 0), at(10, 0, 0, 1), at(0, 0, 0, 0), 3))
    except FileExistsError: pass  # it has outlived another address
# In the last run there is none at first, and things change when the guest says so.
steps = sys.argv[1:] and [way, lambda: (address(b"e0", 10, 0, 0, 3), way()), lambda: way(0x890C), way]
if not steps: way()
threading.Thread(target=serve, daemon=True).start()
threading.Thread(target=serve, args=("127.0.0.11", 53), daemon=True).start()
# What guests are to be refused is there.
for a in "10.0.0.1", "10.0.0.2", "169.254.169.254":
    for i in range(50):
        try: socket.create_connection((a, 80), 1).close(); break
        except OSError: time.sleep(0.1)
    else: print(a, "does not answer")
print("machines are up", flush=True)
for n, do in enumerate(steps, 1):
    while not os.path.exists(f"up/step{n}"): time.sleep(0.1)
    do()
time.sleep(100)
E
echo nameserver 127.0.0.11 > resolv.conf
# Certificates that vouch for themselves, one of them long past. They and their keys are for this run.
certificate() {
  openssl req -x509 -newkey rsa:2048 -nodes -keyout $1.key -out $1.pem -subj "/CN=$1 of the test" -addext subjectAltName=DNS:test.example "${@:2}" 2> /dev/null
}
certificate good -days 2; certificate old -not_before 20200101000000Z -not_after 20210101000000Z
# A wrong one must be refused for its own reason.
cat > tls.cmd <<'E'
@echo off
rem Small images have no tool to trust a certificate with.
if not exist %windir%\System32\certutil.exe exit
set bad=0
call :ask 60 0x80090325 "nobody knows it" test.example 443
certutil -f -addstore Root C:\good.pem >nul || set bad=1
certutil -f -addstore Root C:\old.pem >nul || set bad=1
call :ask 0 "an answer" "it is known" test.example 443
call :ask 60 0x80090322 "another name" other.example 443
call :ask 35 0x80090328 "out of date" test.example 444
certutil -delstore Root "good of the test" >nul || set bad=1
call :ask 60 0x80090325 "no longer known" test.example 443
if %bad%==0 (echo certificates: all passed) else echo certificates: FAILED
exit
:ask
curl -sS -m 10 --resolve %4:%5:10.0.0.1 https://%4:%5/ >C:\tls.txt 2>&1
set got=%errorlevel%
type C:\tls.txt
if %got%==%1 (find "%~2" C:\tls.txt >nul && echo   %~3: right && goto :eof)
echo   %~3: %got% instead of %1
set bad=1
E
sed -i 's/$/\r/' tls.cmd
cp tls.cmd good.pem old.pem up/
unshare -Urmn --kill-child bash -c 'mount --bind resolv.conf /etc/resolv.conf && echo 0 0 > /proc/sys/net/ipv4/ping_group_range && { python3 -I machines.py & sleep 4; run --net --run "C:\\Windows\\System32\\cmd.exe /c C:\\sockets.exe net& C:\\tls.cmd"; kill %1; }' || true
unshare -Urmn --kill-child bash -c '{ python3 -I machines.py later & sleep 4; run --net --run "C:\\sockets.exe later"; kill %1; }' || true
