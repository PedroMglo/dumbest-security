//! One bounded, read-only IPv4 FIB lookup. Linux rtnetlink UAPI, native byte order
//! for message headers and network order for the addresses and TCP ports.
use super::PrivateEndpoint;
use crate::GuardError;
use std::{
    mem::size_of,
    net::Ipv4Addr,
    num::NonZeroU16,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    ptr,
};

const HEADER: usize = 16;
const ROUTE: usize = 12;
const ATTRIBUTE: usize = 4;
const SEQUENCE: u32 = 1;
const MAX_REPLY: usize = 4096;
// linux/rtnetlink.h. These attributes carry the TCP flow selector.
const RTA_IP_PROTO: u16 = 27;
const RTA_SPORT: u16 = 28;
const RTA_DPORT: u16 = 29;

pub(super) fn verify_direct(
    endpoint: &PrivateEndpoint,
    source_port: NonZeroU16,
    index: i32,
) -> Result<(), GuardError> {
    let refused = GuardError::MountPolicy;
    let request = request(endpoint, source_port);
    // SAFETY: this is a fresh routing socket. It is addressed only to the kernel.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(refused);
    }
    // SAFETY: socket returned a fresh descriptor; a zero pid and groups select the kernel.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    let fd = socket.as_raw_fd();
    let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    let size = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
    let timeout = libc::timeval {
        tv_sec: 1,
        tv_usec: 0,
    };
    // SAFETY: request bytes and destination buffers are initialized and correctly sized.
    if unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            ptr::from_ref(&timeout).cast(),
            size_of::<libc::timeval>() as libc::socklen_t,
        ) != 0
            || libc::sendto(
                fd,
                request.as_ptr().cast(),
                request.len(),
                0,
                ptr::from_ref(&kernel).cast(),
                size,
            ) != request.len() as isize
    } {
        return Err(refused);
    }
    let mut sender = kernel;
    let mut sender_size = size;
    let mut buffer = [0u8; MAX_REPLY];
    // SAFETY: reply and sender buffers are writable for the supplied lengths.
    let count = unsafe {
        libc::recvfrom(
            fd,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            libc::MSG_TRUNC,
            ptr::from_mut(&mut sender).cast(),
            &mut sender_size,
        )
    };
    if sender_size != size
        || sender.nl_family != kernel.nl_family
        || sender.nl_pid != 0
        || sender.nl_groups != 0
    {
        return Err(refused);
    }
    let bytes = usize::try_from(count)
        .ok()
        .and_then(|n| buffer.get(..n))
        .ok_or(refused)?;
    direct_route(bytes, endpoint.source, endpoint.destination, index).ok_or(refused)
}

fn request(endpoint: &PrivateEndpoint, source_port: NonZeroU16) -> Vec<u8> {
    let mut bytes = vec![0; HEADER + ROUTE];
    bytes[4..6].copy_from_slice(&libc::RTM_GETROUTE.to_ne_bytes());
    bytes[6..8].copy_from_slice(&(libc::NLM_F_REQUEST as u16).to_ne_bytes());
    bytes[8..12].copy_from_slice(&SEQUENCE.to_ne_bytes());
    bytes[HEADER..HEADER + 3].copy_from_slice(&[libc::AF_INET as u8, 32, 32]);
    attribute(&mut bytes, libc::RTA_DST, &endpoint.destination.octets());
    attribute(&mut bytes, libc::RTA_SRC, &endpoint.source.octets());
    attribute(&mut bytes, RTA_IP_PROTO, &[libc::IPPROTO_TCP as u8]);
    attribute(&mut bytes, RTA_SPORT, &source_port.get().to_be_bytes());
    attribute(&mut bytes, RTA_DPORT, &endpoint.port.get().to_be_bytes());
    finish(&mut bytes);
    bytes
}

fn finish(bytes: &mut [u8]) {
    let length = bytes.len() as u32;
    bytes[..4].copy_from_slice(&length.to_ne_bytes());
}

fn attribute(bytes: &mut Vec<u8>, kind: u16, value: &[u8]) {
    let length = ATTRIBUTE + value.len();
    bytes.extend_from_slice(&(length as u16).to_ne_bytes());
    bytes.extend_from_slice(&kind.to_ne_bytes());
    bytes.extend_from_slice(value);
    bytes.resize(bytes.len() + length.next_multiple_of(4) - length, 0);
}

fn direct_route(bytes: &[u8], source: Ipv4Addr, destination: Ipv4Addr, index: i32) -> Option<()> {
    let length = u32::from_ne_bytes(bytes.get(..4)?.try_into().ok()?) as usize;
    if length != bytes.len()
        || bytes.get(4..6)? != libc::RTM_NEWROUTE.to_ne_bytes()
        || u16::from_ne_bytes(bytes.get(6..8)?.try_into().ok()?) & libc::NLM_F_MULTI as u16 != 0
        || bytes.get(8..12)? != SEQUENCE.to_ne_bytes()
        || bytes.get(HEADER)? != &(libc::AF_INET as u8)
        || bytes.get(HEADER + 1)? != &32
        || bytes.get(HEADER + 7)? != &libc::RTN_UNICAST
    {
        return None;
    }
    let mut remaining = bytes.get(HEADER + ROUTE..)?;
    let mut seen = 0u32;
    while !remaining.is_empty() {
        let length = usize::from(u16::from_ne_bytes(remaining.get(..2)?.try_into().ok()?));
        let kind = u16::from_ne_bytes(remaining.get(2..4)?.try_into().ok()?);
        let value = remaining.get(ATTRIBUTE..length)?;
        let bit = 1u32.checked_shl(u32::from(kind))?;
        if seen & bit != 0 {
            return None;
        }
        seen |= bit;
        match kind {
            libc::RTA_DST if value == destination.octets() => (),
            libc::RTA_SRC | libc::RTA_PREFSRC if value == source.octets() => (),
            libc::RTA_OIF if value == index.to_ne_bytes() => (),
            // Metadata emitted with an ordinary IPv4 lookup result. Anything
            // else, including gateways, multipath and encapsulation, refuses.
            libc::RTA_TABLE | libc::RTA_UID if value.len() == 4 => (),
            libc::RTA_CACHEINFO if value.len() == 32 => (),
            _ => return None,
        }
        remaining = remaining.get(length.next_multiple_of(4)..)?;
    }
    const REQUIRED: u32 = (1 << libc::RTA_DST) | (1 << libc::RTA_OIF);
    const SOURCE: u32 = (1 << libc::RTA_SRC) | (1 << libc::RTA_PREFSRC);
    (seen & REQUIRED == REQUIRED && seen & SOURCE != 0).then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_one_matching_direct_ipv4_result() {
        let source = Ipv4Addr::new(192, 168, 1, 1);
        let peer = Ipv4Addr::new(192, 168, 1, 2);
        let mut bytes = vec![0; HEADER + ROUTE];
        bytes[4..6].copy_from_slice(&libc::RTM_NEWROUTE.to_ne_bytes());
        bytes[8..12].copy_from_slice(&SEQUENCE.to_ne_bytes());
        bytes[HEADER..HEADER + 2].copy_from_slice(&[libc::AF_INET as u8, 32]);
        bytes[HEADER + 7] = libc::RTN_UNICAST;
        attribute(&mut bytes, libc::RTA_DST, &peer.octets());
        attribute(&mut bytes, libc::RTA_OIF, &5i32.to_ne_bytes());
        attribute(&mut bytes, libc::RTA_SRC, &source.octets());
        finish(&mut bytes);
        assert_eq!(direct_route(&bytes, source, peer, 5), Some(()));
        assert!(direct_route(&bytes, source, peer, 6).is_none());
        assert!(direct_route(&bytes, peer, source, 5).is_none());
        assert!(direct_route(&bytes[..bytes.len() - 1], source, peer, 5).is_none());
        for kind in [libc::RTA_GATEWAY, libc::RTA_MULTIPATH, libc::RTA_OIF] {
            let mut changed = bytes.clone();
            attribute(&mut changed, kind, &5i32.to_ne_bytes());
            finish(&mut changed);
            assert!(direct_route(&changed, source, peer, 5).is_none(), "{kind}");
        }
    }
}
