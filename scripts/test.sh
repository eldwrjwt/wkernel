#!/bin/bash
# Builds everything and runs the tests: $1 is a directory with Nano Server for this processor as drive C:, $2 a new
# directory for what is built, and $3, if given, one with Server Core, for devices, sessions, states, keys,
# windows and 32-bit programs.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd); nano=$(realpath "$1"); mkdir -p "$2"; out=$(realpath "$2"); core=${3:+$(realpath "$3")}
cd "$here"; exe=target/debug/wkernel; arch=x64; [ "$(uname -m)" != aarch64 ] || arch=arm64
cargo build; cargo test --workspace
scripts/guests.sh "$out/guests" $arch "$nano/Windows/System32/ntdll.dll"
scripts/bare.sh "$out/guests" $arch $exe
# The same with an ntdll, which says the numbers of the system calls.
mkdir -p "$out/guests/nano/up"; cp "$out/guests/bare.exe" "$out/guests/nano/up/"
$exe --bare --root "$nano" --changes "$out/guests/nano" 'C:\bare.exe' || [ $? = 42 ]
scripts/terminal.sh "$out/terminal" $arch "$nano/Windows/System32"
scripts/pipes.sh $exe "$out/guests" "$nano"
for t in tokens unwind access names sandbox files ends; do scripts/pipes.sh $exe "$out/guests" "$nano" $t; done
scripts/output.sh $exe "$out/guests/hello.exe" "$out/output" "$nano" "$out/terminal/terminal.exe"
scripts/killed.sh $exe "$out/killed" "$nano" "$out/guests"
all() {
  for t in jobs queries calls devmake transact writes conopen counters ports disconnect stubs places deletes layers mapped attributes descriptors handles locks rest alerts ending hives firmware disk sums sockets; do echo "$t $nano"; done
  [ -z "$core" ] || for t in devices sessions states keys windows policies; do echo "$t $core"; done
  # Nano Server has no 32-bit part, and Server Core may be without.
  if [ -e "$core/Windows/SysWOW64/ntdll.dll" ]; then echo "narrow $core"
  else echo "narrow: skipped, no Server Core with SysWOW64 was given" >&2; fi
}
all | while read -r t root; do
  # They start a whole system and tell on its console how it went.
  case $t in queries|calls|devmake|transact|writes|conopen|counters|ports|disconnect|stubs|places|deletes|layers|mapped|attributes|descriptors|handles|locks|rest|alerts|ending|hives|firmware|disk|sums) script=jobs;; sessions|states|windows|policies) script=devices;; *) script=$t;; esac
  # That one moves a system call to another place, where the jump that we make of it on ARM64 misses.
  opts=; [ $t$arch != restarm64 ] || opts=--slow
  OPTS="${OPTS:-} $opts" TEST=$t scripts/$script.sh $exe "$out/$t" "$root" "$out/terminal/terminal.exe" < /dev/null > "$out/$t.txt" 2>&1 || :
  # Each part says how it went; one that hangs says nothing.
  case $t in sockets) parts=3;; narrow) parts=7;; *) parts=1;; esac
  if grep -a 'FAILED' "$out/$t.txt" || [ "$(grep -ao 'all passed' "$out/$t.txt" | wc -l)" -lt $parts ]; then echo "$t: failed, see $out/$t.txt"; exit 1; fi
  echo "$t: passed"
done
