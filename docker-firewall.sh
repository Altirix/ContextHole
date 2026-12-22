#!/bin/sh
# Blocks every connection that the trap's container starts, to the internet, the
# LAN and this host. Replies to visitors still pass. Safe to run again.
# Usage: sudo sh docker-firewall.sh [install|remove] [webhook]
# With "webhook", lookups at 1.1.1.1 and public addresses on port 443 stay open.
# "install" also sets the rules at every boot, before Docker starts any container.
set -eu
usage() { echo "usage: $0 [install|remove] [webhook]" >&2; exit 2; }
unit=/etc/systemd/system/contexthole-firewall.service
self=/usr/local/sbin/contexthole-firewall
action=
case ${1:-} in install | remove) action=$1; shift ;; esac
mode=${1:-}
case $mode in "" | webhook) ;; *) usage ;; esac

if [ "$action" = install ]; then
  install -m 755 "$0" $self
  cat > $unit <<UNIT
[Unit]
Description=Keep the ContextHole container from starting connections
Before=docker.service
PartOf=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$self $mode

[Install]
WantedBy=docker.service
UNIT
  systemctl daemon-reload
  systemctl enable contexthole-firewall
  systemctl restart contexthole-firewall
  systemctl is-active --quiet contexthole-firewall
  echo "contexthole-firewall runs at every boot"
  exit
fi
if [ "$action" = remove ]; then
  if [ -e $unit ]; then
    systemctl disable --now contexthole-firewall
    rm -f $unit $self
    systemctl daemon-reload
  fi
  iptables -D DOCKER-USER -i contexthole0 -m conntrack --ctstate NEW -j CONTEXTHOLE 2>/dev/null || true
  iptables -D INPUT -i contexthole0 -m conntrack --ctstate NEW -j DROP 2>/dev/null || true
  iptables -F CONTEXTHOLE 2>/dev/null || true
  iptables -X CONTEXTHOLE 2>/dev/null || true
  echo "contexthole0: firewall removed"
  exit
fi

chain=CONTEXTHOLE
iptables -N $chain 2>/dev/null || true
# At boot Docker has not made its chain yet. It keeps one that is there already.
iptables -N DOCKER-USER 2>/dev/null || true
# Closed first, so that there is no gap while the rest is added.
iptables -I $chain -j DROP
while iptables -D $chain 2 2>/dev/null; do :; done
if [ "$mode" = webhook ]; then
  for net in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/3; do
    iptables -I $chain -d $net -j DROP
  done
  n=$(iptables -S $chain | grep -c '^-A')
  iptables -I $chain "$n" -p tcp --dport 443 -j ACCEPT
  iptables -I $chain "$n" -d 1.1.1.1 -p udp --dport 53 -j ACCEPT
fi
for from in DOCKER-USER INPUT; do
  set -- -i contexthole0 -m conntrack --ctstate NEW -j
  # The host is never a webhook target, whatever address it has.
  target=$chain
  [ $from = INPUT ] && target=DROP
  iptables -C $from "$@" $target 2>/dev/null || iptables -I $from "$@" $target
done
echo "contexthole0: outgoing connections blocked${mode:+, except for the webhook}"
