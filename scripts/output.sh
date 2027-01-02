#!/bin/bash
# What guests write goes to the end of a file that has something in it already and that wkernel
# writes its messages to: $1 is the wkernel binary, $2 hello.exe, $3 a new directory, $4 the root
# directory with Windows, $5 terminal.exe.
set -eu
exe=$(realpath "$1"); hello=$(realpath "$2"); mkdir -p "$3"; out=$(realpath "$3"); win=$(realpath "$4")/Windows; terminal=$(realpath "$5")
cd "$out"
check() {
  # The console may put its title and a text on one line.
  sed 's/\x1b\]0;[^\x07]*\x07//g' $1.txt > $1.plain
  for l in "the first line" "$2" "the last line"; do grep -aq "$l" $1.plain || { echo "output: \"$l\" is missing in $out/$1.txt"; exit 1; }; done
  [ "$(head -n 1 $1.txt)" = "the first line" ] && [ "$(tail -n 1 $1.txt)" = "the last line" ] || { echo "output: $out/$1.txt is out of order"; exit 1; }
}
# One program, which ends with 7, and a whole system. A file that is not opened for appending has one
# position for all who have it from here.
{ echo "the first line"; "$exe" --root "$win/.." "$hello" 2>&1 || [ $? = 7 ]; echo "the last line"; } < /dev/null > one.txt
check one "hello through ntdll"
mkdir -p up/Windows/System32; cp "$terminal" up/Windows/System32/
echo "the first line" > system.txt
timeout -k 5 60 "$exe" --run 'C:\Windows\System32\cmd.exe /c echo last words' --root "$win/.." --changes . 'C:\Windows\System32\smss.exe' < /dev/null >> system.txt 2>&1
printf '\nthe last line\n' >> system.txt
check system "last words"
echo "output: all passed"
