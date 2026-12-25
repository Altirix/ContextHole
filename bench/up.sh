#!/bin/sh
# Starts a fresh trap for each name given, on a network without a way out.
# Usage: bench/up.sh <folder for the results> <name>...
set -eu
out=$(mkdir -p "$1" && cd "$1" && pwd)
shift
cd "$(dirname "$0")/.."
CGO_ENABLED=0 go build -trimpath -o "$out/server" .
docker network inspect lab >/dev/null 2>&1 || docker network create --internal --subnet 172.28.0.0/24 lab >/dev/null
printf 'FROM scratch\nCOPY server /server\nUSER 65532:65532\nENTRYPOINT ["/server"]\n' | docker build -q -t web -f - "$out" >/dev/null
# As the user who calls this, who can then read the log. Root keeps the user of the image.
user=$(id -u):$(id -g)
[ "$user" != 0:0 ] || user=65532:65532
for name; do
  mkdir -p "$out/$name" && chmod 777 "$out/$name"
  docker run -d --name "web-$name" --hostname web-01 --network lab --user "$user" --cap-drop ALL --read-only --memory 256m \
    -v "$out/$name:/data" -e CH_DATA=/data -e CH_DASH_ADDR=127.0.0.1:9090 \
    -e CH_TRAP_ADDR=:80,:8080 -e CH_SSH_ADDR=:22 -e CH_POSTGRES_ADDR=:5432 web serve >/dev/null
  echo "$name $(docker inspect -f '{{.NetworkSettings.Networks.lab.IPAddress}}' "web-$name")"
done
