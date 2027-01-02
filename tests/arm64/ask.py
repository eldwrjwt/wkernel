#!/usr/bin/env python3
"""ask.py OUT/control COMMAND [SECONDS]: runs a line in the machine of disk.sh and prints what it says."""
import re
import socket
import sys

END = re.compile(rb"\n=END= (\d+)\n$")
s = socket.socket(socket.AF_UNIX)
s.settimeout(float(sys.argv[3]) if len(sys.argv) > 3 else 60)
s.connect(sys.argv[1])
s.sendall(sys.argv[2].encode() + b"\n")
said = b""
while not (end := END.search(said[-20:])):
    more = s.recv(1 << 20)
    if not more:
        sys.exit("the machine has ended")
    said += more
sys.stdout.buffer.write(END.sub(b"", said))
sys.exit(int(end[1]))
