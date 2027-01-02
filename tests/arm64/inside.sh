# Runs in the machine: the tests that /files/tests names. One line says how each went, and what a
# test that failed wrote follows.
cd /tmp
bad=0
cp /files/*.exe /win/ 2> /dev/null; cp /files/terminal.exe /win/Windows/System32/ 2> /dev/null
# Windows gets an input that stays open and empty.
mkfifo input; exec 7<> input
title=$(printf '\033]0;[^\007]*\007')
verdict() {
  if [ "$2" = 0 ]; then echo "ok $1"; else echo "FAILED $1"; bad=$((bad+1)); grep -v 'gap:' log | tail -60 | sed 's/^/  | /'; fi
}
# wkernel with a log that has a line already, which has to stay.
run() {
  echo "the first line" > log; timeout -k 5 300 /wkernel $OPTS --root /win "$@" < input >> log 2>&1; code=$?
}
system() { run --run "$1" 'C:\Windows\System32\smss.exe'; }
# Whether the last test ended with $2 (0 if not given) and wrote a line with $1 but none that says FAILED. The
# console may put its title and a text on one line.
wrote() {
  sed "s/$title//g" log > text
  [ "$code" = "$(echo $2 0 | cut -d' ' -f1)" ] && [ "$(head -n 1 log)" = "the first line" ] && grep -aq "$1" text && ! grep -aq FAILED text
}
for t in $(cat /files/tests); do
  case $t in
    unit) for u in $(cat /files/units); do timeout 400 /files/$u > log 2>&1; code=$?; verdict "$u: $(grep 'test result' log)" $code; done;;
    hello) run 'C:\hello.exe'; wrote 'hello through ntdll, peb ok' 7; verdict $t $?;;
    # They only say what went wrong.
    system|faults|entry) run "C:\\$t.exe"; wrote .; verdict $t $?;;
    # Not among those that run if none is named: it measures, for some minutes.
    contend) run 'C:\contend.exe'; wrote 'all of these'; verdict $t $?; grep -a ' ns with others' text | sed 's/^/  | /';;
    pipes|tokens|unwind|access) run "C:\\$t.exe"; wrote 'all passed'; verdict $t $?;;
    names) run --refuse processes,rights,tokens,objects,keys 'C:\names.exe'; wrote 'all passed'; verdict $t $?;;
    driver) LIMIT=100 sh /files/driver.sh /wkernel /files /win > log 2>&1; verdict driver $?;;
    # What a program writes right before it ends has to be seen.
    last) system 'C:\Windows\System32\cmd.exe /c echo last words'; wrote 'last words'; verdict $t $?;;
    *) system "C:\\$t.exe"; wrote 'all passed'; verdict $t $?;;
  esac
done
echo "all done, $bad failed"
