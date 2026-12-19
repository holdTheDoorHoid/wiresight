//! Names of the services that usually listen on TCP ports, and the port
//! lists the scanner offers.
//!
//! Written for Wiresight from the public IANA service name registry and
//! common practice; short names follow IANA where it has one.

use serde::{Deserialize, Serialize};

/// A service usually found on a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Service {
    pub port: u16,
    pub name: &'static str,
    pub description: &'static str,
}

const fn s(port: u16, name: &'static str, description: &'static str) -> Service {
    Service {
        port,
        name,
        description,
    }
}

/// TCP services, sorted by port.
static SERVICES: &[Service] = &[
    s(7, "echo", "Echo test service"),
    s(9, "discard", "Discard test service"),
    s(13, "daytime", "Daytime"),
    s(19, "chargen", "Character generator test service"),
    s(20, "ftp-data", "File transfer (FTP) data"),
    s(21, "ftp", "File transfer (FTP)"),
    s(22, "ssh", "Secure shell (SSH) remote login"),
    s(23, "telnet", "Telnet remote login, unencrypted"),
    s(25, "smtp", "Mail transfer (SMTP)"),
    s(37, "time", "Time"),
    s(43, "whois", "Whois directory"),
    s(49, "tacacs", "TACACS login service"),
    s(53, "domain", "DNS name server"),
    s(67, "bootps", "DHCP server"),
    s(69, "tftp", "Trivial file transfer (TFTP)"),
    s(70, "gopher", "Gopher"),
    s(79, "finger", "Finger user information"),
    s(80, "http", "Web server (HTTP)"),
    s(81, "http-alt", "Web server, alternative port"),
    s(82, "http-alt", "Web server, alternative port"),
    s(88, "kerberos", "Kerberos sign-in (Windows domain)"),
    s(102, "iso-tsap", "ISO transport (industrial S7)"),
    s(106, "pop3pw", "Mail password change"),
    s(110, "pop3", "Mail retrieval (POP3)"),
    s(111, "sunrpc", "RPC port mapper (NFS and others)"),
    s(113, "ident", "Ident"),
    s(119, "nntp", "News (NNTP)"),
    s(123, "ntp", "Time sync (NTP)"),
    s(135, "msrpc", "Windows RPC endpoint mapper"),
    s(137, "netbios-ns", "NetBIOS name service"),
    s(138, "netbios-dgm", "NetBIOS datagrams"),
    s(139, "netbios-ssn", "Windows file sharing over NetBIOS"),
    s(143, "imap", "Mail access (IMAP)"),
    s(161, "snmp", "Device management (SNMP)"),
    s(162, "snmptrap", "SNMP notifications"),
    s(177, "xdmcp", "X display manager"),
    s(179, "bgp", "Routing (BGP)"),
    s(194, "irc", "Chat (IRC)"),
    s(199, "smux", "SNMP multiplexer"),
    s(389, "ldap", "Directory (LDAP)"),
    s(427, "svrloc", "Service location (SLP)"),
    s(443, "https", "Secure web server (HTTPS)"),
    s(444, "snpp", "Paging"),
    s(445, "microsoft-ds", "Windows file sharing (SMB)"),
    s(464, "kpasswd", "Kerberos password change"),
    s(465, "submissions", "Mail submission over TLS"),
    s(500, "isakmp", "VPN key exchange (IKE)"),
    s(502, "modbus", "Industrial control (Modbus)"),
    s(512, "exec", "Remote execution (rexec)"),
    s(513, "login", "Remote login (rlogin)"),
    s(514, "shell", "Remote shell (rsh)"),
    s(515, "printer", "Printing (LPD)"),
    s(520, "efs", "Extended file name server"),
    s(523, "ibm-db2", "IBM DB2 database"),
    s(531, "conference", "Chat"),
    s(540, "uucp", "UUCP"),
    s(543, "klogin", "Kerberos login"),
    s(544, "kshell", "Kerberos shell"),
    s(548, "afpovertcp", "Apple file sharing (AFP)"),
    s(554, "rtsp", "Video streaming (RTSP), common on cameras"),
    s(587, "submission", "Mail submission"),
    s(593, "http-rpc-epmap", "Windows RPC over HTTP"),
    s(623, "asf-rmcp", "Server management (IPMI)"),
    s(631, "ipp", "Printing (IPP)"),
    s(636, "ldaps", "Directory over TLS (LDAPS)"),
    s(646, "ldp", "Label distribution"),
    s(666, "doom", "Doom game server"),
    s(691, "msexch-routing", "Exchange routing"),
    s(749, "kerberos-adm", "Kerberos administration"),
    s(853, "domain-s", "DNS over TLS"),
    s(873, "rsync", "File sync (rsync)"),
    s(902, "vmware-auth", "VMware remote console"),
    s(990, "ftps", "File transfer over TLS (FTPS)"),
    s(992, "telnets", "Telnet over TLS"),
    s(993, "imaps", "Mail access over TLS (IMAPS)"),
    s(995, "pop3s", "Mail retrieval over TLS (POP3S)"),
    s(1080, "socks", "SOCKS proxy"),
    s(1194, "openvpn", "OpenVPN"),
    s(1241, "nessus", "Nessus scanner"),
    s(1311, "rxmon", "Dell server management"),
    s(1352, "lotusnote", "Lotus Notes"),
    s(1400, "sonos", "Sonos speaker control"),
    s(1433, "ms-sql-s", "Microsoft SQL Server"),
    s(1434, "ms-sql-m", "SQL Server browser"),
    s(1521, "oracle", "Oracle database"),
    s(1604, "icabrowser", "Citrix"),
    s(1701, "l2tp", "VPN (L2TP)"),
    s(1723, "pptp", "VPN (PPTP), outdated"),
    s(1755, "wms", "Windows Media streaming"),
    s(1812, "radius", "RADIUS authentication"),
    s(1883, "mqtt", "Smart-home messaging (MQTT), unencrypted"),
    s(1900, "ssdp", "UPnP discovery"),
    s(1935, "rtmp", "Video streaming (RTMP)"),
    s(2000, "cisco-sccp", "Cisco phones (SCCP)"),
    s(2049, "nfs", "Network file system (NFS)"),
    s(2082, "cpanel", "cPanel"),
    s(2083, "cpanel-ssl", "cPanel over TLS"),
    s(2121, "ftp-alt", "File transfer, alternative port"),
    s(2179, "vmrdp", "Hyper-V virtual machine console"),
    s(2181, "zookeeper", "ZooKeeper"),
    s(2222, "ssh-alt", "Secure shell, alternative port"),
    s(2375, "docker", "Docker API, unencrypted"),
    s(2376, "docker-s", "Docker API over TLS"),
    s(2379, "etcd-client", "etcd (Kubernetes data store)"),
    s(2380, "etcd-server", "etcd peer traffic"),
    s(2483, "oracle-tls", "Oracle database"),
    s(2869, "icslap", "UPnP device host (Windows)"),
    s(3000, "dev-http", "Development web server (Node, Grafana)"),
    s(3001, "dev-http", "Development web server"),
    s(3128, "squid", "Web proxy (Squid)"),
    s(3260, "iscsi", "Storage (iSCSI)"),
    s(3268, "globalcat", "Active Directory global catalog"),
    s(3306, "mysql", "MySQL or MariaDB database"),
    s(3389, "ms-wbt-server", "Remote Desktop (RDP)"),
    s(3478, "stun", "STUN/TURN for calls"),
    s(3483, "slim", "Squeezebox / Logitech Media Server"),
    s(3689, "daap", "iTunes / DAAP music sharing"),
    s(3690, "svn", "Subversion"),
    s(3702, "ws-discovery", "Web services discovery"),
    s(4000, "dev-http", "Development server"),
    s(4040, "spark-ui", "Spark web interface"),
    s(4369, "epmd", "Erlang port mapper"),
    s(4443, "https-alt", "Secure web server, alternative port"),
    s(4444, "krb524", "Often used by remote access tools"),
    s(4500, "ipsec-nat-t", "VPN (IPsec NAT traversal)"),
    s(4567, "tram", "Web interface"),
    s(4711, "dev-http", "Development server"),
    s(4786, "smart-install", "Cisco Smart Install"),
    s(4840, "opcua", "Industrial control (OPC UA)"),
    s(4848, "glassfish", "GlassFish administration"),
    s(
        5000,
        "upnp",
        "UPnP or development web server (Flask, Synology)",
    ),
    s(5001, "commplex-link", "Synology web interface over TLS"),
    s(5004, "rtp", "Media streaming (RTP)"),
    s(5005, "rtp", "Media streaming / debugger"),
    s(5037, "adb", "Android debug bridge"),
    s(5040, "dev", "Windows Deployment / development"),
    s(5060, "sip", "Internet phone (SIP)"),
    s(5061, "sips", "Internet phone over TLS"),
    s(5173, "vite", "Development web server (Vite)"),
    s(5222, "xmpp-client", "Chat (XMPP)"),
    s(5269, "xmpp-server", "Chat server federation"),
    s(5353, "mdns", "Multicast DNS (Bonjour)"),
    s(5355, "llmnr", "Link-local name resolution"),
    s(5357, "wsdapi", "Web services on devices (Windows)"),
    s(5432, "postgresql", "PostgreSQL database"),
    s(5555, "adb-tcp", "Android debug bridge over the network"),
    s(5601, "kibana", "Kibana"),
    s(5631, "pcanywheredata", "pcAnywhere remote control"),
    s(5672, "amqp", "Message queue (RabbitMQ)"),
    s(5683, "coap", "Smart-home devices (CoAP)"),
    s(5800, "vnc-http", "VNC remote control (web)"),
    s(5900, "vnc", "VNC remote control"),
    s(5901, "vnc-1", "VNC remote control, display 1"),
    s(5902, "vnc-2", "VNC remote control, display 2"),
    s(5903, "vnc-3", "VNC remote control, display 3"),
    s(5938, "teamviewer", "TeamViewer"),
    s(5984, "couchdb", "CouchDB database"),
    s(5985, "wsman", "Windows Remote Management (WinRM)"),
    s(5986, "wsmans", "Windows Remote Management over TLS"),
    s(6000, "x11", "X Window display"),
    s(6001, "x11-1", "X Window display 1"),
    s(6379, "redis", "Redis data store"),
    s(6443, "sun-sr-https", "Kubernetes API"),
    s(6466, "android-tv-remote", "Android TV remote"),
    s(6467, "android-tv-pairing", "Android TV pairing"),
    s(6566, "sane-port", "Scanner sharing (SANE)"),
    s(6667, "irc", "Chat (IRC)"),
    s(6881, "bittorrent", "BitTorrent"),
    s(7000, "afs3-fileserver", "AirPlay / various"),
    s(7001, "afs3-callback", "WebLogic / various"),
    s(7070, "realserver", "Streaming / various"),
    s(7100, "font-service", "AirPlay / X font server"),
    s(7547, "cwmp", "ISP router management (TR-069)"),
    s(7676, "imqbrokerd", "Message broker"),
    s(8000, "http-alt", "Web server, alternative port"),
    s(8001, "http-alt", "Web server, alternative port"),
    s(8008, "http-alt", "Web server (often Chromecast)"),
    s(8009, "ajp13", "Chromecast control / Tomcat AJP"),
    s(8010, "http-alt", "Web server, alternative port"),
    s(8060, "roku-ecp", "Roku remote control"),
    s(8069, "odoo", "Odoo"),
    s(8080, "http-proxy", "Web server or proxy, alternative port"),
    s(8081, "http-alt", "Web server, alternative port"),
    s(8086, "influxdb", "InfluxDB database"),
    s(8088, "http-alt", "Web server, alternative port"),
    s(8089, "splunkd", "Splunk management"),
    s(8090, "http-alt", "Web server, alternative port"),
    s(8096, "jellyfin", "Jellyfin / Emby media server"),
    s(8123, "home-assistant", "Home Assistant"),
    s(8181, "http-alt", "Web server, alternative port"),
    s(8200, "trivnet", "Media server / Vault"),
    s(8291, "winbox", "MikroTik router management"),
    s(8333, "bitcoin", "Bitcoin node"),
    s(8384, "syncthing", "Syncthing web interface"),
    s(8443, "https-alt", "Secure web server, alternative port"),
    s(8448, "matrix", "Matrix chat federation"),
    s(8500, "consul", "Consul"),
    s(8554, "rtsp-alt", "Video streaming (RTSP), alternative port"),
    s(8569, "dev", "Development server"),
    s(8686, "jmx", "Java management"),
    s(8728, "mikrotik-api", "MikroTik router API"),
    s(8765, "dev", "Development server"),
    s(8786, "dask", "Dask scheduler"),
    s(8834, "nessus-web", "Nessus web interface"),
    s(8843, "https-alt", "Secure web server, alternative port"),
    s(8883, "secure-mqtt", "Smart-home messaging over TLS"),
    s(8888, "http-alt", "Web server (often Jupyter)"),
    s(8889, "http-alt", "Web server, alternative port"),
    s(
        9000,
        "cslistener",
        "Web interface (Portainer, PHP-FPM, others)",
    ),
    s(9001, "tor-orport", "Tor / Supervisor"),
    s(9042, "cassandra", "Cassandra database"),
    s(9080, "http-alt", "Web server, alternative port"),
    s(9090, "websm", "Web interface (Prometheus, Cockpit)"),
    s(9091, "transmission", "Transmission torrent web interface"),
    s(9092, "kafka", "Kafka message broker"),
    s(9100, "jetdirect", "Printing (raw, JetDirect)"),
    s(9200, "elasticsearch", "Elasticsearch"),
    s(9300, "elasticsearch-node", "Elasticsearch cluster"),
    s(9418, "git", "Git"),
    s(9443, "https-alt", "Secure web server, alternative port"),
    s(9999, "abyss", "Web interface / various"),
    s(10000, "ndmp", "Webmin / backup"),
    s(10001, "scp-config", "Ubiquiti discovery / various"),
    s(10250, "kubelet", "Kubernetes node agent"),
    s(10255, "kubelet-ro", "Kubernetes node agent, read-only"),
    s(11211, "memcache", "Memcached cache"),
    s(11434, "ollama", "Ollama AI model server"),
    s(15672, "rabbitmq-mgmt", "RabbitMQ web interface"),
    s(16509, "libvirt", "Virtual machine management (libvirt)"),
    s(17500, "db-lsp", "Dropbox LAN sync"),
    s(19999, "netdata", "Netdata monitoring"),
    s(20000, "dnp", "Usermin / industrial DNP3"),
    s(22000, "syncthing-sync", "Syncthing file sync"),
    s(24800, "synergy", "Synergy keyboard and mouse sharing"),
    s(25565, "minecraft", "Minecraft server"),
    s(27017, "mongodb", "MongoDB database"),
    s(27018, "mongodb-shard", "MongoDB shard"),
    s(28017, "mongodb-web", "MongoDB web status"),
    s(32400, "plex", "Plex media server"),
    s(32469, "plex-dlna", "Plex DLNA server"),
    s(37777, "dahua-dvr", "Dahua camera recorder"),
    s(44818, "ethernet-ip", "Industrial control (EtherNet/IP)"),
    s(47808, "bacnet", "Building control (BACnet)"),
    s(49152, "upnp-dyn", "Windows / UPnP dynamic service"),
    s(50000, "ibm-db2-alt", "Various"),
    s(51820, "wireguard", "WireGuard VPN"),
    s(55443, "dev", "Development server"),
    s(62078, "iphone-sync", "iPhone / iPad sync (lockdown)"),
];

/// The service usually on TCP `port`.
pub fn lookup(port: u16) -> Option<&'static Service> {
    SERVICES
        .binary_search_by_key(&port, |s| s.port)
        .ok()
        .and_then(|i| SERVICES.get(i))
}

/// Every port with a known service.
pub fn known_ports() -> impl Iterator<Item = u16> {
    SERVICES.iter().map(|s| s.port)
}

/// About a hundred ports where home and office devices most often listen.
pub const QUICK_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 161, 389, 443, 445, 465, 515, 548,
    554, 587, 631, 636, 873, 902, 993, 995, 1080, 1194, 1400, 1433, 1521, 1723, 1883, 1900, 2049,
    2082, 2179, 2222, 2375, 2376, 2869, 3000, 3128, 3260, 3306, 3389, 3689, 4443, 5000, 5001, 5037,
    5060, 5353, 5357, 5432, 5555, 5800, 5900, 5901, 5938, 5985, 5986, 6379, 6443, 6466, 7000, 7100,
    7547, 8000, 8008, 8009, 8060, 8080, 8081, 8086, 8096, 8123, 8200, 8291, 8443, 8883, 8888, 9000,
    9090, 9100, 9200, 9443, 10000, 10250, 11211, 11434, 27017, 32400, 37777, 49152, 62078,
];

/// Ports tried during discovery to find devices that ignore ping and ARP
/// cannot reach (for example across a VPN).
pub const PROBE_PORTS: &[u16] = &[80, 443, 22, 445];

/// Which ports a scan covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PortPreset {
    /// About 100 common ports. Seconds per device.
    Quick,
    /// 1 to 1024 plus every higher port with a known service.
    Standard,
    /// Every port, 1 to 65535. Minutes per device.
    Full,
    /// The user's own list.
    Custom,
}

impl PortPreset {
    pub const ALL: [PortPreset; 4] = [
        PortPreset::Quick,
        PortPreset::Standard,
        PortPreset::Full,
        PortPreset::Custom,
    ];

    pub fn label(self) -> &'static str {
        match self {
            PortPreset::Quick => "Quick (about 100 common ports)",
            PortPreset::Standard => "Standard (about 1,250 ports)",
            PortPreset::Full => "Full (all 65,535 ports)",
            PortPreset::Custom => "Custom list",
        }
    }

    pub fn short(self) -> &'static str {
        match self {
            PortPreset::Quick => "Quick",
            PortPreset::Standard => "Standard",
            PortPreset::Full => "Full",
            PortPreset::Custom => "Custom",
        }
    }

    /// The ports, sorted. `custom` is the user's list, used by `Custom`.
    pub fn ports(self, custom: &str) -> Result<Vec<u16>, String> {
        match self {
            PortPreset::Quick => {
                let mut ports = QUICK_PORTS.to_vec();
                ports.sort_unstable();
                ports.dedup();
                Ok(ports)
            }
            PortPreset::Standard => {
                let mut ports: Vec<u16> = (1..=1024).chain(known_ports()).collect();
                ports.sort_unstable();
                ports.dedup();
                Ok(ports)
            }
            PortPreset::Full => Ok((1..=65535).collect()),
            PortPreset::Custom => parse_ports(custom),
        }
    }
}

/// Parse a port list such as `22, 80, 8000-8100`. Sorted, without repeats.
pub fn parse_ports(text: &str) -> Result<Vec<u16>, String> {
    let mut ports = Vec::new();
    for item in text
        .split(|c: char| c == ',' || c.is_whitespace() || c == ';')
        .filter(|s| !s.is_empty())
    {
        let parse = |s: &str| -> Result<u16, String> {
            match s.trim().parse::<u16>() {
                Ok(0) | Err(_) => Err(format!("\"{item}\" is not a port (1 to 65535)")),
                Ok(p) => Ok(p),
            }
        };
        match item.split_once('-') {
            Some((a, b)) => {
                let (a, b) = (parse(a)?, parse(b)?);
                if b < a {
                    return Err(format!("\"{item}\" ends before it starts"));
                }
                ports.extend(a..=b);
            }
            None => ports.push(parse(item)?),
        }
    }
    ports.sort_unstable();
    ports.dedup();
    if ports.is_empty() {
        return Err("Enter at least one port.".into());
    }
    Ok(ports)
}

/// Compact ranges covering a sorted port list, for saving what a scan
/// covered.
pub fn to_ranges(ports: &[u16]) -> Vec<(u16, u16)> {
    let mut ranges: Vec<(u16, u16)> = Vec::new();
    for &port in ports {
        match ranges.last_mut() {
            Some((_, end)) if end.checked_add(1) == Some(port) => *end = port,
            Some((_, end)) if *end >= port => {}
            _ => ranges.push((port, port)),
        }
    }
    ranges
}

/// Whether `port` falls in any of `ranges`.
pub fn in_ranges(ranges: &[(u16, u16)], port: u16) -> bool {
    ranges.iter().any(|&(a, b)| (a..=b).contains(&port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_sorted_and_unique() {
        for pair in SERVICES.windows(2) {
            assert!(pair[0].port < pair[1].port, "{:?}", pair[1]);
        }
        assert_eq!(lookup(22).map(|s| s.name), Some("ssh"));
        assert_eq!(lookup(3389).map(|s| s.name), Some("ms-wbt-server"));
        assert_eq!(lookup(62078).map(|s| s.name), Some("iphone-sync"));
        assert!(lookup(4).is_none());
    }

    #[test]
    fn presets() {
        let quick = PortPreset::Quick.ports("").expect("quick");
        assert!((90..=110).contains(&quick.len()), "{}", quick.len());
        assert!(quick.windows(2).all(|w| w[0] < w[1]));
        let standard = PortPreset::Standard.ports("").expect("standard");
        assert!(
            (1100..=1400).contains(&standard.len()),
            "{}",
            standard.len()
        );
        assert!(standard.contains(&3389) && standard.contains(&1));
        assert_eq!(PortPreset::Full.ports("").expect("full").len(), 65535);
        assert_eq!(
            PortPreset::Custom
                .ports("22, 80 8000-8002")
                .expect("custom"),
            [22, 80, 8000, 8001, 8002]
        );
    }

    #[test]
    fn port_lists() {
        assert_eq!(parse_ports("443,22,22").expect("ports"), [22, 443]);
        assert!(parse_ports("0").is_err());
        assert!(parse_ports("70000").is_err());
        assert!(parse_ports("90-80").is_err());
        assert!(parse_ports("ssh").is_err());
        assert!(parse_ports(" ").is_err());
        assert_eq!(parse_ports("65535").expect("max"), [65535]);
    }

    #[test]
    fn ranges() {
        let r = to_ranges(&[1, 2, 3, 5, 7, 8, 65535]);
        assert_eq!(r, [(1, 3), (5, 5), (7, 8), (65535, 65535)]);
        assert!(in_ranges(&r, 2));
        assert!(!in_ranges(&r, 4));
        assert!(in_ranges(&r, 65535));
        assert_eq!(to_ranges(&(1..=65535).collect::<Vec<_>>()), [(1, 65535)]);
    }
}
