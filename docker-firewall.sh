#!/bin/sh
# Blocks every connection that the containers of the trap and the dashboard start, to the
# internet, the LAN and this host. Replies to visitors still pass. Safe to run again.
# Usage: sudo sh docker-firewall.sh [install|remove] [webhook]
# With "webhook", the dashboard may do lookups at 1.1.1.1 and reach public addresses on
# port 443, which is where its alerts go. The trap itself never gets out.
# "install" also sets the rules at every boot, before Docker starts any container. If that
# fails, Docker does not start the trap, and everything else on the host goes on.
set -eu
usage() { echo "usage: $0 [install|remove] [webhook]" >&2; exit 2; }
unit=/etc/systemd/system/contexthole-firewall.service
self=/usr/local/sbin/contexthole-firewall
# The trap only starts if this folder exists. Nothing in /run outlives a reboot.
mark=/run/contexthole-firewall-is-up
action=
case ${1:-} in install | remove) action=$1; shift ;; esac
mode=${1:-}
case $mode in "" | webhook) ;; *) usage ;; esac

# Docker's nftables backend does not look at the chain that these rules go in. At boot
# Docker waits for this script, so it cannot be asked.
if [ "$action" != remove ] && [ -z "${CONTEXTHOLE_BOOT:-}" ] && [ "$(docker info -f '{{.FirewallBackend.Driver}}' 2>/dev/null || true)" = nftables ]; then
  echo "contexthole: Docker uses its nftables backend, where these rules would do nothing. Set \"firewall-backend\": \"iptables\" in /etc/docker/daemon.json" >&2
  exit 1
fi

if [ "$action" = install ]; then
  install -m 755 "$0" $self
  cat > $unit <<UNIT
[Unit]
Description=Keep the ContextHole containers from starting connections
Before=docker.service
PartOf=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
Environment=CONTEXTHOLE_BOOT=1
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
  rm -rf $mark
  if [ -e $unit ]; then
    systemctl disable --now contexthole-firewall
    rm -f $unit $self
    systemctl daemon-reload
  fi
  for net in contexthole0 contexthole1; do
    for target in CONTEXTHOLE DROP; do
      iptables -D DOCKER-USER -i $net -m conntrack --ctstate NEW -j $target 2>/dev/null || true
    done
    iptables -D INPUT -i $net -m conntrack --ctstate NEW -j DROP 2>/dev/null || true
  done
  iptables -F CONTEXTHOLE 2>/dev/null || true
  iptables -X CONTEXTHOLE 2>/dev/null || true
  echo "contexthole: firewall removed"
  exit
fi

rm -rf $mark # until the rules are there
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
block() { # chain, network, target
  set -- "$1" -i "$2" -m conntrack --ctstate NEW -j "$3"
  iptables -C "$@" 2>/dev/null || iptables -I "$@"
}
# The host is never a webhook target, whatever address it has.
block INPUT contexthole0 DROP
block INPUT contexthole1 DROP
block DOCKER-USER contexthole0 DROP
block DOCKER-USER contexthole1 $chain
mkdir -m 755 $mark
echo "contexthole: outgoing connections blocked${mode:+, except for the webhook of the dashboard}"
