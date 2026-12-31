#!/bin/bash
# Multi-host live test on one Linux machine: a server and two agents, each in its own
# network namespace, joined by a virtual switch. Real packets, ARP scan and firewall.
#     sudo tests/live_netns.sh
set -u
cd "$(dirname "$0")/.."
export DOOMSDAY_TOKEN=live-test-secret-0123456789-abcdefgh BASELINE_SAMPLES=30 SCAN_SECONDS=20

cleanup() {
  kill $(jobs -p) 2>/dev/null; wait 2>/dev/null
  for n in srv a b; do ip netns del dd-$n 2>/dev/null; done
  ip link del dd-br 2>/dev/null
  rm -f cert.pem key.pem history.db baselines.json processes.json
}
for f in baselines.json processes.json history.db cert.pem; do
  [ -e $f ] && { echo "Run this on a fresh copy: $f exists."; exit 1; }
done
trap cleanup EXIT

ip link add dd-br type bridge && ip link set dd-br up
i=1
for n in srv a b; do
  ip netns add dd-$n
  ip link add v-$n type veth peer name eth0 netns dd-$n
  ip link set v-$n master dd-br up
  ip -n dd-$n addr add 10.77.0.$i/24 dev eth0
  ip -n dd-$n link set eth0 up
  ip -n dd-$n link set lo up
  i=$((i + 1))
done
for n in a b; do ip -n dd-$n route add default via 10.77.0.1; done
ip -n dd-srv route add default dev eth0

python3 security.py cert 10.77.0.1 >/dev/null
ip netns exec dd-srv python3 -m uvicorn server:app --host 0.0.0.0 --port 8000 \
  --ssl-certfile cert.pem --ssl-keyfile key.pem --log-level warning &
sleep 5
for n in a b; do
  token=$(python3 security.py token dd-$n)
  # each "device" gets its own hostname
  DOOMSDAY_AGENT_TOKEN=$token unshare --uts sh -c "hostname dd-$n; exec ip netns exec dd-$n \
    python3 agent.py --server 10.77.0.1:8000 --cafile cert.pem --interval 1 --allow-isolation" &
done
ip netns exec dd-srv python3 tests/live_check.py
