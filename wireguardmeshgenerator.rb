#!/usr/bin/env ruby
# This script is a Wireguard mesh configuration generator and manager.
# It provides options to generate, install, and clean Wireguard configurations
# for a set of hosts specified in a YAML configuration file, and generates (but
# never installs) the hub-and-spoke access networks such as wg2.

require 'English'
require 'fileutils'
require 'net/scp'
require 'net/ssh'
require 'yaml'

require 'optparse'

# Interface name wireguard-go requires on NetBSD ("Interface name must be
# tun[0-9]*" -- arbitrary names like wg0 are rejected).
NETBSD_WG_INTERFACE = 'tun0'

# KeyTool is a utility class for managing WireGuard keys.
# It ensures the presence of required directories and files for public/private keys
# and preshared keys (PSKs). If keys are missing, it generates them using the `wg` tool,
# unless the caller disables generation (access networks only use imported keys).
class KeyTool
  # Initializes the KeyTool instance.
  # Ensures the `wg` tool is available; with generation enabled it also
  # creates the key and PSK directories. keys_dir is 'keys' for the wg0 mesh and 'keys/<network>' for an access
  # network. With generate: false a missing key pair is an error instead of a
  # silent new key: a fresh key would no longer match the live peers.
  def initialize(myself, keys_dir: 'keys', generate: true)
    raise 'Wireguard tool not found' unless system('which wg > /dev/null 2>&1')

    @myself = myself
    @psk_dir = "#{keys_dir}/psk"
    mykeys_dir = "#{keys_dir}/#{myself}"

    if generate
      [mykeys_dir, @psk_dir].each do |dir|
        FileUtils.mkdir_p(dir) unless Dir.exist?(dir)
      end
    end

    @pubkey_path = "#{mykeys_dir}/pub.key"
    @privkey_path = "#{mykeys_dir}/priv.key"
    return if File.exist?(@pubkey_path) && File.exist?(@privkey_path)
    raise "#{mykeys_dir}: key pair missing; import the live keys, they are never generated here" unless generate

    gen_privpub!
  end

  # Raises unless pub.key is the public half of priv.key (catches a botched
  # import before it renders a config that can never handshake).
  def verify_pair!
    derived = IO.popen(%w[wg pubkey], 'r+') do |io|
      io.puts(priv)
      io.close_write
      io.read.strip
    end
    raise "#{@pubkey_path} does not match its priv.key" unless derived == pub
  end

  def pub = File.read(@pubkey_path).strip
  def priv = File.read(@privkey_path).strip

  # Retrieves or generates a preshared key (PSK) for communication with a peer.
  def psk(peer)
    psk_path = "#{@psk_dir}/#{[@myself, peer].sort.join('_')}.key"
    gen_psk!(psk_path) unless File.exist?(psk_path)
    File.read(psk_path).strip
  end

  private

  # Generates a preshared key (PSK) and writes it to the specified path.
  def gen_psk!(psk_path) = File.write(psk_path, `wg genpsk`)

  # Generates a private key and its corresponding public key.
  def gen_privpub!
    privkey = IO.popen('wg genkey', 'r+', &:read)
    IO.popen('wg pubkey', 'r+') do |io|
      io.puts(privkey)
      io.close_write
      File.write(@privkey_path, privkey)
      File.write(@pubkey_path, io.read)
    end
  end
end

# PeerSnippet is a Struct that represents the configuration for a WireGuard peer.
PeerSnippet = Struct.new(:myself, :peer, :domain, :wgdomain,
                         :allowed_ips, :endpoint, :keepalive) do
  # Converts the PeerSnippet instance into a WireGuard peer configuration string.
  # This includes the public key, preshared key, allowed IPs, endpoint, and
  # keepalive settings.
  def to_s
    keytool = KeyTool.new(myself)
    <<~PEER_CONF
      [Peer]
      # #{myself}.#{domain} as #{myself}.#{wgdomain}
      PublicKey = #{keytool.pub}
      PresharedKey = #{keytool.psk(peer)}
      AllowedIPs = #{allowed_ips_str}
      #{endpoint_str}
      #{keepalive_str}
    PEER_CONF
  end

  # Normalizes allowed_ips into the final CIDR string used in the rendered
  # config (appends /32 if the field is a bare IP without a mask).
  def allowed_ips_str
    allowed_ips.include?('/') ? allowed_ips : "#{allowed_ips}/32"
  end

  # Splits allowed_ips_str into individual CIDR entries, e.g. for generating
  # one route per prefix on platforms with no wg-quick-style auto-routing.
  def allowed_ips_list = allowed_ips_str.split(',').map(&:strip)

  # Generates the endpoint configuration string for the peer.
  # If the peer is behind NAT, a comment is returned instead.
  def endpoint_str
    return '# Due to NAT no Endpoint configured' if endpoint == :behind_nat

    "Endpoint = #{endpoint}:56709"
  end

  # Generates the PersistentKeepalive configuration string for the peer.
  # If keepalive is not enabled, a comment is returned instead.
  def keepalive_str
    return '# No KeepAlive configured' unless keepalive

    'PersistentKeepalive = 25'
  end
end

# WireguardConfig is a configuration generator for WireGuard mesh networks.
# It generates configuration files for WireGuard interfaces and peers.
WireguardConfig = Struct.new(:myself, :hosts) do
  def to_s(android_gateway = nil)
    keytool = KeyTool.new(myself)
    # NetBSD has no wg-quick: `wg setconf` only understands the real WireGuard
    # protocol directives (PrivateKey, ListenPort, [Peer] blocks) and rejects
    # wg-quick extensions like Address/DNS with "Line unrecognized" -- those
    # get applied separately via ifconfig in the rc.d script instead.
    if netbsd?
      <<~CONF
        [Interface]
        # #{myself}.#{hosts[myself]['wg0']['domain']}
        PrivateKey = #{keytool.priv}
        ListenPort = 56709

        #{peers(android_gateway).map(&:to_s).join("\n")}
      CONF
    else
      <<~CONF
        [Interface]
        # #{myself}.#{hosts[myself]['wg0']['domain']}
        #{address}
        PrivateKey = #{keytool.priv}
        ListenPort = 56709
        #{dns}

        #{peers(android_gateway).map(&:to_s).join("\n")}
      CONF
    end
  end

  # Cleans up generated directories and files.
  # Removes the `dist` and `keys` directories if they exist.
  def clean!
    %w[dist keys].select { |dir| Dir.exist?(dir) }.each do |dir|
      FileUtils.rm_r(dir)
    end
  end

  # Generates the WireGuard configuration file(s) for the current host.
  # NetBSD needs both the stripped wg-setconf file and a custom rc.d script
  # (no native wg-quick/ifconfig.wg0 integration to hook into); every other
  # OS just gets the one wg-quick-style wg0.conf.
  def generate!
    return generate_netbsd! if netbsd?

    dist_dir = "dist/#{myself}/etc/wireguard"
    FileUtils.mkdir_p(dist_dir) unless Dir.exist?(dist_dir)
    if android?
      gateways = android_gateways
      FileUtils.rm_f(Dir["#{dist_dir}/*.conf"])
      gateways.each do |gateway, tunnel_name|
        path = "#{dist_dir}/#{tunnel_name}.conf"
        puts "Generating #{path}"
        File.write(path, to_s(gateway))
      end
    else
      puts "Generating #{dist_dir}/wg0.conf"
      File.write("#{dist_dir}/wg0.conf", to_s)
    end
  end

  private

  def netbsd? = hosts[myself]['os'] == 'NetBSD'
  def android? = hosts[myself]['os'] == 'Android'

  def android_gateways
    configured = hosts[myself].fetch('android_gateways')
    unless configured.is_a?(Hash) && !configured.empty?
      raise "#{myself}: android_gateways must be a non-empty mapping"
    end

    excluded = hosts[myself].fetch('exclude_peers', [])
    configured.each do |gateway, tunnel_name|
      gateway_data = hosts[gateway]
      unless gateway_data&.key?('internet') && !excluded.include?(gateway)
        raise "#{myself}: android gateway #{gateway.inspect} must name a non-excluded internet host"
      end
      unless tunnel_name.is_a?(String) && tunnel_name.match?(/\A[A-Za-z0-9_=+.-]{1,15}\z/)
        raise "#{myself}: Android tunnel name #{tunnel_name.inspect} must use safe characters and be at most 15 characters"
      end
    end
    unless configured.values.uniq.size == configured.size
      raise "#{myself}: Android tunnel names must be unique"
    end

    configured
  end

  # Generates tun0.conf (fed to `wg setconf`) at the host's real conf_dir path,
  # plus a custom /etc/rc.d/wireguard script that creates+addresses tun0,
  # starts wireguard-go, applies the config, and adds the host routes wg-quick
  # would normally manage automatically (wg only does the crypto/routing
  # decision inside the tunnel, not the OS route table).
  def generate_netbsd!
    conf_dist_dir = "dist/#{myself}#{hosts[myself]['ssh']['conf_dir']}"
    rcd_dist_dir = "dist/#{myself}/etc/rc.d"
    puts "Generating #{conf_dist_dir}/#{NETBSD_WG_INTERFACE}.conf"
    FileUtils.mkdir_p(conf_dist_dir) unless Dir.exist?(conf_dist_dir)
    File.write("#{conf_dist_dir}/#{NETBSD_WG_INTERFACE}.conf", to_s)
    puts "Generating #{rcd_dist_dir}/wireguard"
    FileUtils.mkdir_p(rcd_dist_dir) unless Dir.exist?(rcd_dist_dir)
    File.write("#{rcd_dist_dir}/wireguard", netbsd_rc_script)
  end

  # Renders the /etc/rc.d/wireguard script for a NetBSD host, with one
  # route add/delete pair per unique AllowedIPs prefix across all peers.
  def netbsd_rc_script
    wg_ip4 = hosts[myself]['wg0']['ip']
    wg_ip6 = hosts[myself]['wg0']['ipv6']
    conf_path = "#{hosts[myself]['ssh']['conf_dir']}/#{NETBSD_WG_INTERFACE}.conf"
    routes = peer_routes
    add_lines = routes.map { |fam, cidr| route_cmd('add', fam, cidr, wg_ip4, wg_ip6) }
    del_lines = routes.map { |fam, cidr| route_cmd('delete', fam, cidr, wg_ip4, wg_ip6) }
    <<~SCRIPT
      #!/bin/sh
      #
      # PROVIDE: wireguard
      # REQUIRE: NETWORKING
      # KEYWORD: shutdown

      . /etc/rc.subr

      name="wireguard"
      rcvar=$name
      start_cmd="wireguard_start"
      stop_cmd="wireguard_stop"
      status_cmd="wireguard_status"
      extra_commands="status"

      # Generated by wireguardmeshgenerator for #{myself} -- re-run
      # --generate --install rather than editing this by hand.
      IF=#{NETBSD_WG_INTERFACE}
      WG_IP4=#{wg_ip4}
      WG_IP6=#{wg_ip6}
      WG_CONF=#{conf_path}

      wireguard_start()
      {
      	/sbin/ifconfig ${IF} create
      	/sbin/ifconfig ${IF} inet ${WG_IP4} ${WG_IP4} netmask 255.255.255.255
      	/sbin/ifconfig ${IF} inet6 ${WG_IP6}
      	/sbin/ifconfig ${IF} up
      	/usr/pkg/bin/wireguard-go ${IF}
      	# wireguard-go daemonizes; give it a moment to open the UAPI socket
      	# before handing it the crypto config.
      	i=0
      	while [ ! -S /var/run/wireguard/${IF}.sock ] && [ $i -lt 20 ]; do
      		sleep 1
      		i=$((i + 1))
      	done
      	/usr/pkg/bin/wg setconf ${IF} ${WG_CONF}

      	# WireGuard itself only does crypto routing; on NetBSD the AllowedIPs
      	# need explicit host routes via the tun0 point-to-point address, unlike
      	# Linux's wg-quick which adds these automatically.
      #{add_lines.join("\n")}
      }

      wireguard_stop()
      {
      #{del_lines.join("\n")}
      	pkill -f "/usr/pkg/bin/wireguard-go ${IF}"
      	/sbin/ifconfig ${IF} destroy
      }

      wireguard_status()
      {
      	if pgrep -f "/usr/pkg/bin/wireguard-go ${IF}" >/dev/null; then
      		echo "${name} is running."
      		/usr/pkg/bin/wg show ${IF}
      	else
      		echo "${name} is not running."
      	fi
      }

      load_rc_config $name
      run_rc_command "$1"
    SCRIPT
  end

  # One route add/delete line per unique (family, CIDR) pair across every
  # peer's AllowedIPs. Skips full default-route entries (0.0.0.0/0, ::/0) --
  # not applicable to mesh members, only to full-tunnel roaming clients,
  # which NetBSD hosts in this mesh never are.
  def route_cmd(verb, family, cidr, wg_ip4, wg_ip6)
    flag = family == :inet6 ? '-inet6' : '-inet'
    gw = family == :inet6 ? wg_ip6 : wg_ip4
    "\t/sbin/route #{verb} #{flag} #{cidr} #{gw} -iface"
  end

  def peer_routes
    peers.flat_map(&:allowed_ips_list).uniq.filter_map do |cidr|
      next if cidr.start_with?('0.0.0.0/0', '::/0')

      [cidr.include?(':') ? :inet6 : :inet, cidr]
    end
  end

  # Generates the address configuration for the current host.
  # For OpenBSD, it returns a placeholder comment. Otherwise, it returns the
  # IP address (and optionally IPv6) as that option isn't supported on OpenBSD.
  # Supports dual-stack: if ipv6 field is present, outputs both IPv4 and IPv6 addresses.
  # FreeBSD requires subnet mask on IPv4 address for wg-quick.
  def address
    return '# No Address = ... for OpenBSD here' if hosts[myself]['os'] == 'OpenBSD'

    ipv4 = hosts[myself]['wg0']['ip']
    ipv6 = hosts[myself]['wg0']['ipv6']
    # FreeBSD 15.0+ requires /32 host mask on IPv4 Address lines (not /24);
    # without a prefix, service wireguard start fails with "setting interface
    # address without mask is no longer supported"
    ipv4_with_mask = hosts[myself]['os'] == 'FreeBSD' ? "#{ipv4}/32" : ipv4

    # WireGuard supports multiple Address directives for dual-stack
    if ipv6
      "Address = #{ipv4_with_mask}\nAddress = #{ipv6}/64"
    else
      "Address = #{ipv4_with_mask}"
    end
  end

  # Generates DNS configuration for roaming clients.
  # Roaming clients (no 'lan' or 'internet' sections) get DNS servers configured,
  # unless gateway: false (no default route through VPN).
  # Uses Cloudflare (1.1.1.1) and Google (8.8.8.8) public DNS for reliability.
  def dns
    is_roaming = !hosts[myself].key?('lan') && !hosts[myself].key?('internet')
    use_gateway = hosts[myself].fetch('gateway', true)
    return '# No DNS configured' unless is_roaming && use_gateway

    'DNS = 1.1.1.1, 8.8.8.8'
  end

  # Builds peer entries for the WireGuard mesh. Excludes hosts in exclude_peers and self.
  # Determines endpoint, keepalive, and AllowedIPs per peer based on network topology.
  def peers(android_gateway = nil)
    exclude = hosts[myself].fetch('exclude_peers', []).append(myself)
    # Check if the current host is in the local area network (LAN).
    in_lan = hosts[myself].key?('lan')
    # Detect if current host is a roaming client (no lan or internet section).
    # Roaming clients need PersistentKeepalive to all peers to maintain NAT traversal.
    is_roaming = !hosts[myself].key?('lan') && !hosts[myself].key?('internet')
    # Check if this host should use gateways for default route (gateway: false disables this).
    use_gateway = hosts[myself].fetch('gateway', true)
    # Track if we've assigned the primary gateway (for mesh subnet routing via gateway:false).
    primary_gateway_assigned = false

    hosts.reject do |peer, _data|
      exclude.include?(peer) || (android_gateway && peer != android_gateway)
    end.map do |peer, data|
      # Check if peer is roaming (no lan or internet section).
      # Roaming peers are always behind NAT and cannot be reached directly.
      peer_is_roaming = !data.key?('lan') && !data.key?('internet')

      if peer_is_roaming
        # Roaming peer is always behind NAT, use wg0 domain for identification
        reach = data['wg0']
        endpoint = :behind_nat
      else
        # Regular peer with lan or internet section
        peer_in_lan = data.key?('lan')
        reach = data[peer_in_lan ? 'lan' : 'internet']
        endpoint = peer_in_lan == in_lan || !peer_in_lan ? reach['ip'] : :behind_nat
      end

      # Set keepalive: LAN hosts connecting to internet hosts, OR roaming clients connecting to anyone.
      keepalive = is_roaming || (in_lan && !peer_in_lan)
      allowed_ips, primary_gateway_assigned = if android_gateway
                                                ['0.0.0.0/0, ::/0', primary_gateway_assigned]
                                              else
                                                compute_allowed_ips(
                                                  peer, data, is_roaming, use_gateway,
                                                  primary_gateway_assigned
                                                )
                                              end

      PeerSnippet.new(peer, myself, reach['domain'], data['wg0']['domain'],
                      allowed_ips, endpoint, keepalive)
    end
  end

  # Returns additional AllowedIPs to append to a gateway peer's entry on infra hosts.
  # Hosts that declare `reachable_via: <gateway>` are NAT-roaming clients whose
  # return traffic must flow via that gateway back to them. This ensures the gateway
  # peer's AllowedIPs covers the roaming client's wg0 IPs, so infra hosts route
  # traffic destined for those clients through the gateway.
  # Note: WireGuard requires each AllowedIPs prefix to belong to exactly one peer,
  # so reachable_via must name only one gateway — duplicating IPs across two peers
  # causes WireGuard to silently assign the prefix to only one of them.
  def extra_ips_via_gateway(gateway_name)
    hosts.filter_map do |_name, data|
      next unless data['reachable_via'] == gateway_name

      ipv4 = data['wg0']['ip']
      ipv6 = data['wg0']['ipv6']
      ipv6 ? "#{ipv4}/32, #{ipv6}/128" : "#{ipv4}/32"
    end
  end

  # Computes AllowedIPs for a peer entry on the current (myself) host.
  # Returns [allowed_ips_string, updated_primary_gateway_assigned].
  #
  # - Roaming clients with gateway:true: the peer flagged primary_gateway:true gets
  #   0.0.0.0/0, ::/0 (full default route); all other peers get their specific IPs.
  #   wg-quick can only install one default route — giving 0.0.0.0/0 to multiple peers
  #   causes all but the first to silently receive allowed_ips:(none) in the running config.
  # - Roaming clients with gateway:false: mesh subnet for primary gateway, specific IPs for others.
  # - Regular mesh peers: their specific IPs; gateway peers also get extra IPs for
  #   roaming clients declared via reachable_via, so infra hosts can route to them via the gateway.
  def compute_allowed_ips(peer, data, is_roaming, use_gateway, primary_gateway_assigned)
    peer_is_gateway = data.key?('internet')
    ipv4 = data['wg0']['ip']
    ipv6 = data['wg0']['ipv6']
    specific_ips = ipv6 ? "#{ipv4}/32, #{ipv6}/128" : "#{ipv4}/32"

    if is_roaming && use_gateway
      # Only the primary gateway (primary_gateway: true) gets the full default route.
      # Secondary gateways and all other peers get only their specific wg0 IPs so
      # WireGuard doesn't hit conflicting default route assignments.
      return '0.0.0.0/0, ::/0', primary_gateway_assigned if peer_is_gateway && data['primary_gateway']

      return specific_ips, primary_gateway_assigned
    elsif is_roaming && !use_gateway
      return roaming_no_gateway_ips(peer_is_gateway, ipv4, ipv6, primary_gateway_assigned)
    end

    # Regular (non-roaming) host: route specific IPs only.
    # For gateway peers, also append IPs of roaming clients reachable via this gateway,
    # so infra hosts can reach them (e.g. earth via fishfinger or blowfish) without a
    # direct peer block.
    ips = specific_ips
    if peer_is_gateway
      extra = extra_ips_via_gateway(peer)
      ips = ([ips] + extra).join(', ') unless extra.empty?
    end
    [ips, primary_gateway_assigned]
  end

  # Computes AllowedIPs for a roaming client that has gateway: false.
  # Primary internet gateway gets the full mesh subnet for routing all mesh traffic;
  # subsequent gateways and regular peers get only their specific IPs.
  def roaming_no_gateway_ips(peer_is_gateway, ipv4, ipv6, primary_gateway_assigned)
    if peer_is_gateway && !primary_gateway_assigned
      return '192.168.2.0/24, fd42:beef:cafe:2::/64', true
    end

    ips = ipv6 ? "#{ipv4}/32, #{ipv6}/128" : "#{ipv4}/32"
    [ips, primary_gateway_assigned]
  end
end

# AccessNetworkConfig renders a hub-and-spoke access VPN such as wg2, the
# admin VPN terminated on the triggerfish router. It is independent of the
# wg0 mesh: its own `access_networks:` YAML section, its own imported keys
# under keys/<network>/<host>/ (never generated, see KeyTool) and no PSKs.
# The hub must be OpenBSD (hostname.<network>); clients with keys must be
# Linux (wg-quick <network>.conf). A client with only `public_key:` is a peer
# on the hub whose private key lives on the device, so it gets no config.
# Nothing here is installed by --install.
AccessNetworkConfig = Struct.new(:name, :network) do
  # Writes the hub and client configs, limited to only_hosts when non-empty.
  def generate!(only_hosts = [])
    validate!
    wanted = ->(host) { only_hosts.empty? || only_hosts.include?(host) }
    write(hub['host'], "/etc/hostname.#{name}", hub_conf) if wanted.call(hub['host'])
    clients.each do |client, data|
      next if data.key?('public_key') || !wanted.call(client)

      write(client, "/etc/wireguard/#{name}.conf", client_conf(client, data))
    end
  end

  private

  def hub = network.fetch('hub')
  def clients = network.fetch('clients')
  def keytool(host)
    KeyTool.new(host, keys_dir: "keys/#{name}", generate: false).tap(&:verify_pair!)
  end

  # Fails before writing anything if the section is not something we render.
  def validate!
    raise "#{name}: hub must be OpenBSD" unless hub['os'] == 'OpenBSD'
    raise "#{name}: clients must be a non-empty mapping" unless clients.is_a?(Hash) && !clients.empty?

    clients.each { |client, data| validate_client!(client, data) }
    ips = [hub['ip']] + clients.values.map { _1['ip'] }
    raise "#{name}: every peer needs a unique ip" if ips.any?(&:nil?) || ips.uniq.size != ips.size
  end

  def validate_client!(client, data)
    raise "#{name}: #{client} needs a mapping (ip, os/public_key, ...)" unless data.is_a?(Hash)

    if data.key?('public_key')
      return if data['public_key'].to_s.match?(%r{\A[A-Za-z0-9+/]{43}=\z})

      raise "#{name}: #{client} public_key is not a WireGuard key"
    end
    raise "#{name}: #{client} must be Linux or carry public_key" unless data['os'] == 'Linux'
    raise "#{name}: #{client} needs a non-empty routes list" unless data['routes'].is_a?(Array) && !data['routes'].empty?

    validate_policy_routes!(client, data['policy_routes']) if data.key?('policy_routes')
  end

  # policy_routes: IPv4 /32 destinations that only some TCP ports reach
  # through the tunnel (see policy_route_hooks).
  def validate_policy_routes!(client, policy)
    where = "#{name}: #{client} policy_routes"
    raise "#{where} needs a mapping" unless policy.is_a?(Hash)
    raise "#{where} needs integer table and priority" unless policy['table'].is_a?(Integer) && policy['priority'].is_a?(Integer)
    raise "#{where} supports only proto tcp" unless policy['proto'] == 'tcp'

    ports, to = policy['ports'], policy['to']
    raise "#{where} needs ports 1-65535" unless ports.is_a?(Array) && !ports.empty? && ports.all? { (1..65_535).cover?(_1) }
    raise "#{where} needs IPv4 /32 destinations" unless to.is_a?(Array) && !to.empty? && to.all? { _1.to_s.match?(%r{\A\d+\.\d+\.\d+\.\d+/32\z}) }
  end

  def client_pub(client, data) = data['public_key'] || keytool(client).pub

  # OpenBSD hostname.if(5): the interface carries the private key and one
  # wgpeer line per client, each allowed only its own /32.
  def hub_conf
    peers = clients.map do |client, data|
      "wgpeer #{client_pub(client, data)} wgaip #{data['ip']}/32"
    end
    <<~CONF
      inet #{hub['ip']} #{hub['netmask']}
      wgport #{hub['port']}
      wgkey #{keytool(hub['host']).priv}
      #{peers.join("\n")}
      up
    CONF
  end

  # wg-quick config: the hub is the only peer and carries the client's routes
  # and policy_routes destinations.
  def client_conf(client, data)
    policy = data['policy_routes']
    allowed = data['routes'] + (policy ? policy['to'] : [])
    lines = ['[Interface]', "Address = #{data['ip']}/32",
             "PrivateKey = #{keytool(client).priv}"]
    lines += policy_route_hooks(policy) if policy
    lines += ['', '[Peer]', "PublicKey = #{keytool(hub['host']).pub}",
              "Endpoint = #{hub['endpoint']}:#{hub['port']}",
              "AllowedIPs = #{allowed.join(', ')}"]
    lines << "PersistentKeepalive = #{data['keepalive']}" if data['keepalive']
    "#{lines.join("\n")}\n"
  end

  # policy_routes destinations are in AllowedIPs (WireGuard's cryptokey
  # routing needs them both ways), so wg-quick first routes them in the main
  # table. PostUp moves each route into its own table, which only the
  # proto/port rules select: every other flow to those addresses keeps the
  # normal uplink. Each rule add is preceded by a tolerant delete, so a rule
  # left behind by an unclean stop cannot fail PostUp (wg-quick would then
  # tear the whole interface down); PostDown removes the rules, the table's
  # routes go with the interface.
  def policy_route_hooks(policy)
    table, pref = policy['table'], policy['priority']
    rules = policy['to'].product(policy['ports']).map do |cidr, port|
      "pref #{pref} to #{cidr} ipproto #{policy['proto']} dport #{port} table #{table}"
    end
    policy['to'].map { "PostUp = ip -4 route del #{_1} dev %i table main; ip -4 route add #{_1} dev %i table #{table}" } +
      rules.map { "PostUp = ip -4 rule del #{_1} 2>/dev/null || true; ip -4 rule add #{_1}" } +
      rules.map { "PostDown = ip -4 rule del #{_1} || true" }
  end

  # Configs hold private keys, so they are written owner-only.
  def write(host, path, content)
    dist_path = "dist/#{host}#{path}"
    puts "Generating #{dist_path}"
    FileUtils.mkdir_p(File.dirname(dist_path))
    File.write(dist_path, content, perm: 0o600)
    File.chmod(0o600, dist_path)
  end
end

# InstallConfig is a utility class for managing the installation,
# configuration, and restarting of Wireguard on a remote host. It uses SSH and
# SCP for remote operations.
InstallConfig = Struct.new(:myself, :hosts) do
  def initialize(myself, hosts)
    @myself = myself

    data = hosts[myself]
    @os = data['os']
    domain = data.dig('lan', 'domain') || data.dig('internet', 'domain')
    @fqdn = "#{myself}.#{domain}"
    @ssh_user = data['ssh']['user']
    @ssh_port = data.dig('ssh', 'port') || 22
    @sudo_cmd = data['ssh']['sudo_cmd']
    @reload_cmd = data['ssh']['reload_cmd']
    @conf_dir = data['ssh']['conf_dir']
    # doas/sudo on NetBSD resets PATH to exclude /usr/pkg/bin, so `wg` alone
    # won't resolve there -- allow an explicit full path per host.
    @wg_bin = data['ssh']['wg_bin'] || 'wg'
  end

  # Uploads the Wireguard configuration file(s) to the remote host.
  # NetBSD also needs the generated rc.d script (no wg-quick/ifconfig.wg0 to
  # hook into there).
  def upload!
    if netbsd?
      scp("dist/#{@myself}#{@conf_dir}/#{NETBSD_WG_INTERFACE}.conf")
      scp("dist/#{@myself}/etc/rc.d/wireguard")
    else
      scp("dist/#{@myself}/etc/wireguard/wg0.conf")
    end
    self
  end

  # Installs the Wireguard configuration file(s) on the remote host.
  # Ensures the configuration directory exists and has the correct permissions.
  def install!
    puts "Installing Wireguard config on #{@myself}"
    return install_netbsd! if netbsd?

    owner_group = @os == 'Linux' ? 'root:root' : 'root:wheel'
    ssh <<~SH
      if [ ! -d #{@conf_dir} ]; then
        #{@sudo_cmd} mkdir -p #{@conf_dir}
      fi
      #{@sudo_cmd} chmod 700 #{@conf_dir}
      #{@sudo_cmd} mv -v wg0.conf #{@conf_dir}
      #{@sudo_cmd} chown #{owner_group} #{@conf_dir}/wg0.conf
      #{@sudo_cmd} chmod 600 #{@conf_dir}/wg0.conf
      if command -v restorecon >/dev/null 2>&1; then
        #{@sudo_cmd} restorecon -v #{@conf_dir}/wg0.conf || true
      fi
    SH
  end

  # Reloads the Wireguard service on the remote host and displays its status.
  def reload!
    puts "Reloading Wireguard on #{@myself}"
    ssh <<~SH
      #{@sudo_cmd} #{@reload_cmd}
      #{@sudo_cmd} #{@wg_bin} show
    SH
  end

  private

  def netbsd? = @os == 'NetBSD'

  # NetBSD install: tun0.conf goes to the pkgsrc conf_dir (600, root:wheel,
  # same as every other OS); the rc.d script goes to /etc/rc.d (755,
  # root:wheel, executable -- there's no restorecon/SELinux concern here).
  def install_netbsd!
    # doas's PATH excludes /usr/sbin on NetBSD, so plain "chown" resolves to
    # nothing -- always use the full path for it here.
    ssh <<~SH
      if [ ! -d #{@conf_dir} ]; then
        #{@sudo_cmd} mkdir -p #{@conf_dir}
      fi
      #{@sudo_cmd} chmod 700 #{@conf_dir}
      #{@sudo_cmd} mv -v #{NETBSD_WG_INTERFACE}.conf #{@conf_dir}
      #{@sudo_cmd} /usr/sbin/chown root:wheel #{@conf_dir}/#{NETBSD_WG_INTERFACE}.conf
      #{@sudo_cmd} chmod 600 #{@conf_dir}/#{NETBSD_WG_INTERFACE}.conf
      #{@sudo_cmd} mv -v wireguard /etc/rc.d/wireguard
      #{@sudo_cmd} /usr/sbin/chown root:wheel /etc/rc.d/wireguard
      #{@sudo_cmd} chmod 755 /etc/rc.d/wireguard
    SH
  end

  # Uploads a file to the remote host using SCP.
  def scp(src, dst = '.')
    puts "Uploading #{src} to #{@fqdn}:#{dst}"
    raise "Upload #{src} to #{@fqdn}:#{dst} failed" unless
      Net::SCP.upload!(@fqdn, @ssh_user, src, dst, ssh: { port: @ssh_port })
  end

  # Executes a shell command on the remote host using SSH.
  def ssh(cmd)
    File.delete('cmd.sh') if File.exist?('cmd.sh')
    File.write('cmd.sh', <<~SH) and scp('cmd.sh')
      #!/bin/sh
      set -x
      #{cmd}
      rm $0
    SH
    Net::SSH.start(@fqdn, @ssh_user, port: @ssh_port) do |ssh|
      output = ssh.exec!('sh cmd.sh')
      raise output unless output.exitstatus.zero?

      puts output
    end
    self
  end
end

begin
  # Keep the exclusion for the entire command, including source parsing and
  # installs. Endpoint coordination uses this same flock before creating its
  # durable marker; a crash leaves generation blocked until reconciliation.
  endpoint_lock = File.open('.endpoint-generator.lock', File::RDWR | File::CREAT, 0o600)
  endpoint_lock.flock(File::LOCK_EX)
  raise 'Unresolved endpoint migration: reconcile its private journal first' if File.exist?('.endpoint-pending') || File.symlink?('.endpoint-pending')

  options = { hosts: [] }
  OptionParser.new do |opts|
    opts.banner = 'Usage: wireguardmeshgenerator.rb [options]'
    opts.on('--generate', 'Generate Wireguard configs') do
      options[:generate] = true
    end
    opts.on('--install', 'Install Wireguard configs') do
      options[:install] = true
    end
    opts.on('--clean', 'Clean Wireguard configs') do
      options[:clean] = true
    end
    opts.on('--hosts=HOSTS', 'Comma separated hosts to configure') do |hosts|
      options[:hosts] = hosts.split(',')
    end
  end.parse!

  conf = YAML.load_file('wireguardmeshgenerator.yaml').freeze

  conf['hosts'].keys.select { options[:hosts].empty? || options[:hosts].include?(_1) }
               .each do |host|
    # Generate Wireguard configuration for the host.
    WireguardConfig.new(host, conf['hosts']).generate! if options[:generate]
    # Install Wireguard configuration for the host (only for hosts with ssh section).
    if options[:install] && conf['hosts'][host].key?('ssh')
      InstallConfig.new(host, conf['hosts']).upload!.install!.reload!
    end
    # Clean Wireguard configuration for the host.
    WireguardConfig.new(host, conf['hosts']).clean! if options[:clean]
  end

  # Access networks (wg2, ...) are generated only; --install never pushes
  # them (the router has its own guarded rollout path).
  if options[:generate]
    (conf['access_networks'] || {}).each do |name, network|
      AccessNetworkConfig.new(name, network).generate!(options[:hosts])
    end
  end
rescue StandardError => e
  puts "Error: #{e.message}"
  puts e.backtrace.join("\n")
  exit 2
end
