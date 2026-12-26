# Helpers: show a command, its output (cut), time limit and exit code; never stop.
lim() { perl -e 'alarm shift; exec @ARGV or die "exec: $!\n"' "$@"; }
r() { echo "\$ $*"; "$@" 2>&1 | head -c 3000; echo "[rc=${PIPESTATUS[0]}]"; }
h() { echo; echo "######## $*"; }
case $(uname -s) in Darwin) LO=lo0; NIC=$(route -n get default | awk '/interface:/{print $2}');; *) LO=lo; NIC=$(ip route show default | awk '{print $5; exit}');; esac
