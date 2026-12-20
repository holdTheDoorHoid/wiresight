//! Wake-on-LAN: the "magic packet" (six bytes of FF, then the device's
//! hardware address sixteen times) sent by UDP to the broadcast address of
//! the one network the device was seen on, from this PC's address there.
//! Only sent when the user presses Wake and confirms.

use std::net::{IpAddr, Ipv4Addr, UdpSocket};

use super::super::engine::LocalNetwork;
use super::super::net::{IpNet, Mac, is_private_scope};
use super::super::store::Device;

/// The ports Wake-on-LAN is usually sent to.
pub const PORTS: [u16; 2] = [9, 7];

/// The magic packet for `mac`.
pub fn magic_packet(mac: Mac) -> [u8; 102] {
    let mut packet = [0xFFu8; 102];
    for chunk in packet[6..].as_chunks_mut::<6>().0 {
        *chunk = mac.0;
    }
    packet
}

/// Where to send the packet for `device`: this PC's address on the
/// device's network, and that network's broadcast address. Only private
/// IPv4 networks of the interface the device was seen on qualify.
pub fn wake_target(
    device: &Device,
    networks: &[LocalNetwork],
) -> Result<(Ipv4Addr, Ipv4Addr), String> {
    let Some(mac) = device.mac else {
        return Err("Its hardware address is not known.".into());
    };
    if !mac.is_unicast() {
        return Err("Its hardware address is not a single device's.".into());
    }
    let ip = match device.ip {
        Some(IpAddr::V4(v4)) => Some(v4),
        _ => device.ip_history.iter().rev().find_map(|a| match a.ip {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        }),
    };
    let candidates = networks.iter().filter(|n| n.included && n.up).filter(|n| {
        device.if_index == 0 || n.if_index == device.if_index || n.ipv6_index == device.if_index
    });
    for network in candidates {
        for &(addr, prefix) in &network.addresses {
            let IpAddr::V4(local) = addr else { continue };
            let Some(net) = IpNet::new(addr, prefix) else {
                continue;
            };
            if !is_private_scope(addr) || local.is_loopback() || prefix > 30 {
                continue;
            }
            if ip.is_some_and(|ip| !net.contains(IpAddr::V4(ip))) {
                continue;
            }
            if ip.is_none() && device.if_index == 0 {
                continue;
            }
            if let Some(broadcast) = net.broadcast() {
                return Ok((local, broadcast));
            }
        }
    }
    Err("It was not seen on a private network this PC is connected to now.".into())
}

/// Send the packet for `mac` from `local` to `broadcast`:`port`. Sent
/// twice, as UDP may drop one.
pub fn send(mac: Mac, local: Ipv4Addr, broadcast: Ipv4Addr, port: u16) -> std::io::Result<()> {
    let socket = UdpSocket::bind((local, 0))?;
    socket.set_broadcast(true)?;
    let packet = magic_packet(mac);
    for _ in 0..2 {
        socket.send_to(&packet, (broadcast, port))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac() -> Mac {
        "00:11:22:aa:bb:cc".parse().expect("mac")
    }

    #[test]
    fn packet_is_six_ff_then_sixteen_macs() {
        let packet = magic_packet(mac());
        assert_eq!(&packet[..6], &[0xFF; 6]);
        for i in 0..16 {
            assert_eq!(
                &packet[6 + i * 6..12 + i * 6],
                &[0x00, 0x11, 0x22, 0xaa, 0xbb, 0xcc]
            );
        }
        assert_eq!(packet.len(), 102);
    }

    fn network() -> LocalNetwork {
        let net: IpNet = "192.168.1.0/24".parse().expect("net");
        LocalNetwork {
            adapter: "Ethernet".into(),
            description: String::new(),
            kind: "Ethernet",
            if_index: 7,
            ipv6_index: 7,
            mac: None,
            up: true,
            addresses: vec![("192.168.1.10".parse().expect("ip"), 24)],
            subnets: vec![net],
            gateways: Vec::new(),
            dns_servers: Vec::new(),
            dns_suffix: String::new(),
            dhcp_server: None,
            speed_bps: 0,
            id: "192.168.1.0/24".into(),
            included: true,
            scannable: true,
            sweep: None,
        }
    }

    #[test]
    fn targets_only_the_devices_own_network() {
        let device = Device {
            mac: Some(mac()),
            ip: Some("192.168.1.50".parse().expect("ip")),
            if_index: 7,
            ..Default::default()
        };
        let (local, broadcast) = wake_target(&device, &[network()]).expect("target");
        assert_eq!(local, Ipv4Addr::new(192, 168, 1, 10));
        assert_eq!(broadcast, Ipv4Addr::new(192, 168, 1, 255));
        // Seen on another interface: refused.
        let other = Device {
            if_index: 9,
            ..device.clone()
        };
        assert!(wake_target(&other, &[network()]).is_err());
        // An address outside the network: refused.
        let away = Device {
            ip: Some("10.0.0.5".parse().expect("ip")),
            ..device.clone()
        };
        assert!(wake_target(&away, &[network()]).is_err());
        // A network left out in Settings: refused.
        let mut left_out = network();
        left_out.included = false;
        assert!(wake_target(&device, &[left_out]).is_err());
        // A public network: refused.
        let mut public = network();
        public.addresses = vec![("8.8.4.10".parse().expect("ip"), 24)];
        let outside = Device {
            ip: Some("8.8.4.50".parse().expect("ip")),
            ..device.clone()
        };
        assert!(wake_target(&outside, &[public]).is_err());
        // No hardware address: refused.
        let no_mac = Device {
            mac: None,
            ..device
        };
        assert!(wake_target(&no_mac, &[network()]).is_err());
    }

    #[test]
    fn sends_the_packet_on_loopback_only() {
        // The real network is never used in tests: loopback to loopback.
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        receiver
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .expect("timeout");
        let port = receiver.local_addr().expect("addr").port();
        send(mac(), Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, port).expect("send");
        let mut buf = [0u8; 200];
        let (n, _) = receiver.recv_from(&mut buf).expect("receive");
        assert_eq!(&buf[..n], &magic_packet(mac())[..]);
    }
}
