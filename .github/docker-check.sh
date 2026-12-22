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
  nets
}
nets() {
  trap_net=container:$(docker compose ps -q contexthole)
  panel_net=container:$(docker compose ps -q panel)
}
inbound() {
  result "$1, trap" "$(answers http://127.0.0.1:8080/)" 200
  result "$1, trap from outside" "$(answers "http://$host:8080/")" 200
  result "$1, dashboard" "$(answers http://127.0.0.1:9090/)" 200
}
outbound() { # name, what the dashboard may do on 443
  for side in trap panel; do
    if [ $side = trap ]; then net=$trap_net want=blocked; else net=$panel_net want=$2; fi
    result "$1, $side to this host" "$(reach "$net" "$host" 18999)" blocked
    result "$1, $side to the internet on 443" "$(reach "$net" 1.1.1.1 443)" "$want"
    result "$1, $side to the internet on 80" "$(reach "$net" 1.1.1.1 80)" blocked
  done
}
address() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(docker compose ps -q "$1")"; }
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

sh docker-firewall.sh remove >/dev/null 2>&1
if docker compose up -d --no-build >/tmp/refused 2>&1; then started=yes; else started=no; fi
result "the trap starts without its firewall" "$started" no
result "it says why" "$(grep -o contexthole-firewall-is-up /tmp/refused | head -1)" contexthole-firewall-is-up
docker compose down >/dev/null 2>&1

# On a PC, for a try: no firewall, and nobody else gets in.
COMPOSE_FILE=docker-compose.yml:docker-compose.trial.yml:.github/docker-check.yml
up
result "trial, trap" "$(answers http://127.0.0.1:8080/)" 200
result "trial, trap from outside" "$(answers "http://$host:8080/")" 000
result "trial, to the internet on 443" "$(reach "$trap_net" 1.1.1.1 443)" blocked
result "from the trap to the dashboard" "$(reach "$trap_net" "$(address panel)" 9090)" blocked
result "from the dashboard to the trap" "$(reach "$panel_net" "$(address contexthole)" 8080)" blocked
result "token" "$(docker compose exec -T panel /contexthole token | tr -d '\n' | wc -c | tr -d ' ')" 48
result "token, asked from the trap" "$(docker compose exec -T contexthole /contexthole token 2>/dev/null | wc -c | tr -d ' ')" 0
curl --noproxy '*' -s -o /dev/null http://127.0.0.1:8080/recovery/handbook
sleep 3
token=$(docker compose exec -T panel /contexthole token | tr -d '\r\n')
result "a visit shows on the dashboard" "$(curl --noproxy '*' -s -H "Authorization: Bearer $token" http://127.0.0.1:9090/api/state | grep -c '"path": "/recovery/handbook"')" 1
result "lure" "$(docker compose exec -T contexthole /contexthole lure -name check -kind db -url http://x.example | grep -c '/r/')" 1

docker compose down >/dev/null 2>&1
COMPOSE_FILE=docker-compose.yml:.github/docker-check.yml
if [ -d /run/systemd/system ]; then sh docker-firewall.sh install; else sh docker-firewall.sh; fi
up
inbound "firewall"
outbound "firewall" blocked

if [ -d /run/systemd/system ]; then
  # What a reboot does: the rules are gone, and Docker brings the trap back by itself.
  systemctl stop docker.socket docker
  iptables -F INPUT
  iptables -F DOCKER-USER
  iptables -F CONTEXTHOLE
  rm -rf /run/contexthole-firewall-is-up
  systemctl start docker
  sleep 5
  nets
  inbound "after a restart"
  outbound "after a restart" blocked
fi

# A reboot where the rules could not be set: Docker is asked to start the same container.
docker stop "$(docker compose ps -q contexthole)" >/dev/null
rm -rf /run/contexthole-firewall-is-up
if docker start "$(docker compose ps -aq contexthole)" >/dev/null 2>&1; then started=yes; else started=no; fi
result "it starts again without its firewall" "$started" no
sh docker-firewall.sh >/dev/null

docker compose down >/dev/null 2>&1
export CH_ALLOW_OUT=true
up
outbound "masquerading on, no webhook" blocked
sh docker-firewall.sh webhook
inbound "webhook"
outbound "webhook" open
exit $failed
