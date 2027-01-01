//! Linux UDP performs reassembly and checksum validation before delivery.
use super::Datagram;
use anyhow::{Context, Result, ensure};
use nix::sys::socket::{self, ControlMessageOwned as C, MsgFlags, SockaddrStorage, sockopt};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io::IoSliceMut,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    os::fd::AsRawFd,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::net::UdpSocket;

pub fn group(v4: bool) -> IpAddr {
    if v4 {
        Ipv4Addr::new(224, 0, 0, 251).into()
    } else {
        Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb).into()
    }
}
pub fn destination(v4: bool, index: u32) -> SocketAddr {
    let mut dest = SocketAddr::new(group(v4), 5353);
    if let SocketAddr::V6(a) = &mut dest {
        a.set_scope_id(index)
    }
    dest
}
pub fn join(interface: &str, index: u32, address: IpAddr) -> Result<UdpSocket> {
    let s = Socket::new(
        if address.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        },
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    s.set_reuse_address(true)?;
    s.set_nonblocking(true)?;
    s.bind_device(Some(interface.as_bytes()))?;
    socket::setsockopt(&s, sockopt::ReceiveTimestampns, &true)?;
    match address {
        IpAddr::V4(a) => {
            s.bind(&SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 5353).into())?;
            socket::setsockopt(&s, sockopt::Ipv4PacketInfo, &true)?;
            socket::setsockopt(&s, sockopt::Ipv4RecvTtl, &true)?;
            s.set_multicast_if_v4(&a)?;
            s.set_multicast_ttl_v4(255)?;
            s.set_ttl_v4(255)?;
            s.join_multicast_v4(&Ipv4Addr::new(224, 0, 0, 251), &a)?;
        }
        IpAddr::V6(_) => {
            s.set_only_v6(true)?;
            s.bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 5353, 0, 0).into())?;
            socket::setsockopt(&s, sockopt::Ipv6RecvPacketInfo, &true)?;
            socket::setsockopt(&s, sockopt::Ipv6RecvHopLimit, &true)?;
            s.set_multicast_if_v6(index)?;
            s.set_multicast_hops_v6(255)?;
            s.set_unicast_hops_v6(255)?;
            s.join_multicast_v6(&"ff02::fb".parse()?, index)?;
        }
    }
    Ok(UdpSocket::from_std(s.into())?)
}
pub fn receive(socket: &UdpSocket, generation: u64, now: u64) -> Result<Option<Datagram>> {
    let mut buf = [0; 9000];
    let mut control = nix::cmsg_space!([u8; 256]);
    let mut iov = [IoSliceMut::new(&mut buf)];
    let msg = match socket::recvmsg::<SockaddrStorage>(
        socket.as_raw_fd(),
        &mut iov,
        Some(&mut control),
        MsgFlags::MSG_DONTWAIT,
    ) {
        Err(nix::errno::Errno::EAGAIN) => return Ok(None),
        r => r?,
    };
    ensure!(
        !msg.flags
            .intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC),
        "truncated UDP"
    );
    let sender = msg.address.context("missing sender")?;
    let sender = sender
        .as_sockaddr_in()
        .map(|v| SocketAddr::V4((*v).into()))
        .or_else(|| {
            sender
                .as_sockaddr_in6()
                .map(|v| SocketAddr::V6((*v).into()))
        })
        .context("non-IP")?;
    let (mut index, mut hop, mut dest, mut stamp) = (0, 0, None, None);
    for c in msg.cmsgs()? {
        match c {
            C::Ipv4PacketInfo(i) => {
                index = i.ipi_ifindex as u32;
                dest = Some(IpAddr::from(i.ipi_addr.s_addr.to_ne_bytes()))
            }
            C::Ipv6PacketInfo(i) => {
                index = i.ipi6_ifindex;
                dest = Some(IpAddr::from(i.ipi6_addr.s6_addr))
            }
            C::Ipv4Ttl(t) | C::Ipv6HopLimit(t) => hop = t,
            C::ScmTimestampns(t) => {
                stamp = Some(t.tv_sec() as u64 * 1000 + t.tv_nsec() as u64 / 1_000_000)
            }
            _ => {}
        }
    }
    let age = (SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64)
        .checked_sub(stamp.context("missing timestamp")?)
        .context("clock step")?;
    let len = msg.bytes;
    Ok(Some(Datagram {
        sender,
        destination: dest.context("missing destination")?,
        index,
        generation,
        hop,
        received: now.checked_sub(age).context("stale receive")?,
        bytes: buf[..len].to_vec(),
    }))
}
