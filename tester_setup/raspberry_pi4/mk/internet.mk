.PHONY: internet internet-off internet-pi-router internet-pi-router-off

PI_ROUTER_IFACE  ?= eth0
PI_ROUTER_SUBNET ?= 192.168.1.0/24
PI_ROUTER_HOST   ?= 192.168.1.1
PI_ROUTER_GATEWAY ?= 192.168.1.100
PI_ROUTER_LAN_IFACE ?= br-lan
PI_ROUTER_DNS    ?= 8.8.8.8

internet:
	@test -n "$(HOST_IFACE)" || { echo "Error: cannot detect host internet interface"; exit 1; }
	@test -n "$(PI_IFACE)"   || { echo "Error: cannot detect Pi interface (is PI_IP reachable?)"; exit 1; }
	@echo "==> Sharing internet: $(HOST_IFACE) -> $(PI_IFACE) (Pi=$(PI_IP))"
	sudo sysctl -w net.ipv4.ip_forward=1
	sudo iptables -t nat -C POSTROUTING -o $(HOST_IFACE) -j MASQUERADE 2>/dev/null || \
	    sudo iptables -t nat -A POSTROUTING -o $(HOST_IFACE) -j MASQUERADE
	sudo iptables -C FORWARD -i $(PI_IFACE) -o $(HOST_IFACE) -j ACCEPT 2>/dev/null || \
	    sudo iptables -A FORWARD -i $(PI_IFACE) -o $(HOST_IFACE) -j ACCEPT
	@echo "==> Done."

internet-off:
	sudo iptables -t nat -D POSTROUTING -o $(HOST_IFACE) -j MASQUERADE 2>/dev/null || true
	sudo iptables -D FORWARD -i $(PI_IFACE) -o $(HOST_IFACE) -j ACCEPT 2>/dev/null || true
	sudo sysctl -w net.ipv4.ip_forward=0
	@echo "==> NAT removed."

# Run on the Pi when its router-facing and upstream connections share an interface.
internet-pi-router:
	@echo "==> Sharing Pi internet with router subnet $(PI_ROUTER_SUBNET) via $(PI_ROUTER_IFACE)"
	sudo sysctl -w net.ipv4.ip_forward=1
	sudo iptables -t nat -C POSTROUTING -s $(PI_ROUTER_SUBNET) -o $(PI_ROUTER_IFACE) -j MASQUERADE 2>/dev/null || \
	    sudo iptables -t nat -A POSTROUTING -s $(PI_ROUTER_SUBNET) -o $(PI_ROUTER_IFACE) -j MASQUERADE
	sudo iptables -C FORWARD -i $(PI_ROUTER_IFACE) -o $(PI_ROUTER_IFACE) -s $(PI_ROUTER_SUBNET) -j ACCEPT 2>/dev/null || \
	    sudo iptables -A FORWARD -i $(PI_ROUTER_IFACE) -o $(PI_ROUTER_IFACE) -s $(PI_ROUTER_SUBNET) -j ACCEPT
	sudo iptables -C FORWARD -i $(PI_ROUTER_IFACE) -o $(PI_ROUTER_IFACE) -d $(PI_ROUTER_SUBNET) -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || \
	    sudo iptables -A FORWARD -i $(PI_ROUTER_IFACE) -o $(PI_ROUTER_IFACE) -d $(PI_ROUTER_SUBNET) -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
	ssh root@$(PI_ROUTER_HOST) \
	    "set -ex; \
	     echo 'Configuring router DNS'; \
	     uci set network.lan.dns='$(PI_ROUTER_DNS)'; \
	     echo 'Configuring persistent default route'; \
	     uci -q delete network.wpa3_tester_default_route || true; \
	     uci set network.wpa3_tester_default_route='route'; \
	     uci set network.wpa3_tester_default_route.interface='lan'; \
	     uci set network.wpa3_tester_default_route.target='0.0.0.0/0'; \
	     uci set network.wpa3_tester_default_route.gateway='$(PI_ROUTER_GATEWAY)'; \
	     uci commit network; \
	     echo 'Applying default route immediately'; \
	     ip route del default || true; \
	     ip route add default via '$(PI_ROUTER_GATEWAY)' dev '$(PI_ROUTER_LAN_IFACE)'"
	@echo "==> Pi NAT enabled and router $(PI_ROUTER_HOST) configured."

internet-pi-router-off:
	sudo iptables -t nat -D POSTROUTING -s $(PI_ROUTER_SUBNET) -o $(PI_ROUTER_IFACE) -j MASQUERADE 2>/dev/null || true
	sudo iptables -D FORWARD -i $(PI_ROUTER_IFACE) -o $(PI_ROUTER_IFACE) -s $(PI_ROUTER_SUBNET) -j ACCEPT 2>/dev/null || true
	sudo iptables -D FORWARD -i $(PI_ROUTER_IFACE) -o $(PI_ROUTER_IFACE) -d $(PI_ROUTER_SUBNET) -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true
	@echo "==> Pi-to-router NAT rules removed."
