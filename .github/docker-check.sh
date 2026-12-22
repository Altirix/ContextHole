#!/bin/sh
# Starts the Compose file as shipped and checks what gets in and what gets out.
# Needs root, Docker and an image that is already built. With systemd it also
# checks that the firewall is back after Docker restarts with the rules gone.
set -eu
cd "$(dirname "$0")/.."
export COMPOSE_FILE=docker-compose.yml:.github/docker-check.yml
failed=0
result() { if [ "$2" = "$3" ]; then echo "ok    $1: $2"; else echo "FAIL  $1: $2, want $3"; failed=1; fi; }
answers() { curl --noproxy '*' -s -m 5 -o /dev/null -w '%{http_code}' "$1" || true; }
# reach asks from inside a network whether an address accepts a connection.
reach() { if docker run --rm --network "$1" busybox nc -w 4 -z "$2" "$3" >/dev/null 2>&1; then echo open; else echo blocked; fi; }

up() {
  docker compose up -d --no-build --wait
  trap_net=container:$(docker compose ps -q contexthole)
}
inbound() {
  result "$1, trap" "$(answers http://127.0.0.1:8080/)" 200
  result "$1, trap from outside" "$(answers "http://$host:8080/")" 200
  result "$1, dashboard" "$(answers http://127.0.0.1:9090/)" 200
}
outbound() {
  result "$1, to this host" "$(reach "$trap_net" "$host" 18999)" blocked
  result "$1, to the internet on 443" "$(reach "$trap_net" 1.1.1.1 443)" "$2"
  result "$1, to the internet on 80" "$(reach "$trap_net" 1.1.1.1 80)" blocked
}
cleanup() {
  docker compose down -v >/dev/null 2>&1 || true
  sh docker-firewall.sh remove >/dev/null 2>&1 || true
  kill "$listener" 2>/dev/null || true
}

host=$(hostname -I | cut -d' ' -f1)
python3 -m http.server 18999 --bind 0.0.0.0 --directory docs >/dev/null 2>&1 &
listener=$!
trap cleanup EXIT
docker pull -q busybox >/dev/null

# An ordinary container must get through, or "blocked" below would mean nothing.
sleep 1
result "ordinary container, to this host" "$(reach bridge "$host" 18999)" open
result "ordinary container, to the internet" "$(reach bridge 1.1.1.1 443)" open

up
inbound "as shipped"
result "as shipped, to the internet on 443" "$(reach "$trap_net" 1.1.1.1 443)" blocked
result "token" "$(docker compose exec -T contexthole /contexthole token | tr -d '\n' | wc -c | tr -d ' ')" 48

if [ -d /run/systemd/system ]; then sh docker-firewall.sh install; else sh docker-firewall.sh; fi
inbound "firewall"
outbound "firewall" blocked

if [ -d /run/systemd/system ]; then
  # What a reboot does: the rules are gone, and Docker brings the trap back by itself.
  systemctl stop docker.socket docker
  iptables -F INPUT
  iptables -F DOCKER-USER
  iptables -F CONTEXTHOLE
  systemctl start docker
  sleep 5
  trap_net=container:$(docker compose ps -q contexthole)
  inbound "after a restart"
  outbound "after a restart" blocked
fi

docker compose down >/dev/null 2>&1
export CH_ALLOW_OUT=true
up
outbound "masquerading on, no webhook" blocked
sh docker-firewall.sh webhook
inbound "webhook"
outbound "webhook" open
exit $failed
