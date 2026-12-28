//go:build windows

package poisoner

import "syscall"

// setMulticastIF6 is a no-op on Windows: Go's syscall package does not
// expose IPV6_MULTICAST_IF plumbing the same way, and raw ICMPv6 sending
// requires WinSock-specific setup. mitm6-style Router Advertisements are
// best-effort on this platform; DHCPv6 reply/relay still works.
func setMulticastIF6(fd uintptr, ifIndex int) error { return nil }

// joinMulticast6 is a no-op on Windows for the same reason as above.
func joinMulticast6(fd uintptr, ifIndex int, group [16]byte) error { return nil }

// setReuseAddrBroadcastFD enables SO_REUSEADDR and SO_BROADCAST on fd.
func setReuseAddrBroadcastFD(fd uintptr) error {
	h := syscall.Handle(fd)
	syscall.SetsockoptInt(h, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	return syscall.SetsockoptInt(h, syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
}
