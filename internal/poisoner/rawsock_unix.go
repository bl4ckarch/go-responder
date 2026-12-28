//go:build !windows

package poisoner

import "syscall"

// setMulticastIF6 sets IPV6_MULTICAST_IF so outgoing multicast (e.g. Router
// Advertisements) is sent out the right interface.
func setMulticastIF6(fd uintptr, ifIndex int) error {
	return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_IF, ifIndex)
}

// joinMulticast6 joins an IPv6 multicast group on the given interface.
func joinMulticast6(fd uintptr, ifIndex int, group [16]byte) error {
	mreq := &syscall.IPv6Mreq{Interface: uint32(ifIndex)}
	copy(mreq.Multiaddr[:], group[:])
	return syscall.SetsockoptIPv6Mreq(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_JOIN_GROUP, mreq)
}

// setReuseAddrBroadcastFD enables SO_REUSEADDR and SO_BROADCAST on fd.
func setReuseAddrBroadcastFD(fd uintptr) error {
	syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	return syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
}
