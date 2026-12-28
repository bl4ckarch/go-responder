package core

import (
	"encoding/binary"
	"net"
	"strconv"
	"strings"
)

var (
	RespondToIPs      []net.IP
	DontRespondIPs    []net.IP
	RespondToNets     []*net.IPNet
	DontRespondNets   []*net.IPNet
	RespondToRanges   []ipRange
	DontRespondRanges []ipRange
	RespondToNames    []string
	DontRespondNames  []string
	DontRespondToTLDs []string // mDNS query TLDs to never answer (default: _dosvc)
)

// ipRange represents an inclusive IPv4/IPv6 address range, e.g. 10.20.1.100-150
// or fe80::e059:5c8f:a486:a4ea-a4ef (last group expanded as a range).
type ipRange struct {
	lo, hi net.IP
}

func (r ipRange) contains(ip net.IP) bool {
	if r.lo == nil || r.hi == nil || ip == nil {
		return false
	}
	lo, hi, ip4 := r.lo, r.hi, ip
	// Normalize all to the same length for comparison.
	if l4 := lo.To4(); l4 != nil {
		lo = l4
	}
	if h4 := hi.To4(); h4 != nil {
		hi = h4
	}
	if i4 := ip.To4(); i4 != nil {
		ip4 = i4
	}
	if len(lo) != len(ip4) || len(hi) != len(ip4) {
		return false
	}
	return bytesCompare(ip4, lo) >= 0 && bytesCompare(ip4, hi) <= 0
}

func bytesCompare(a, b net.IP) int {
	for i := range a {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

func ShouldRespond(src net.Addr, name string) bool {
	srcIP := AddrToIP(src)

	if AutoIgnoreAfterSuccess && AlreadyCapturedFrom(src.String()) {
		LogVerbose("Filter: skipping %s (AutoIgnoreAfterSuccess - already captured)", src)
		return false
	}

	for _, ip := range DontRespondIPs {
		if srcIP != nil && ip.Equal(srcIP) {
			LogVerbose("Filter: skipping %s (DontRespondTo)", src)
			return false
		}
	}
	for _, n := range DontRespondNets {
		if srcIP != nil && n.Contains(srcIP) {
			LogVerbose("Filter: skipping %s (DontRespondTo CIDR %s)", src, n)
			return false
		}
	}
	for _, r := range DontRespondRanges {
		if r.contains(srcIP) {
			LogVerbose("Filter: skipping %s (DontRespondTo range)", src)
			return false
		}
	}
	for _, n := range DontRespondNames {
		if strings.EqualFold(n, name) {
			LogVerbose("Filter: skipping '%s' (DontRespondToName)", name)
			return false
		}
	}
	if len(RespondToIPs) > 0 || len(RespondToNets) > 0 || len(RespondToRanges) > 0 {
		found := false
		for _, ip := range RespondToIPs {
			if srcIP != nil && ip.Equal(srcIP) {
				found = true
				break
			}
		}
		if !found {
			for _, n := range RespondToNets {
				if srcIP != nil && n.Contains(srcIP) {
					found = true
					break
				}
			}
		}
		if !found {
			for _, r := range RespondToRanges {
				if r.contains(srcIP) {
					found = true
					break
				}
			}
		}
		if !found {
			LogVerbose("Filter: skipping %s (not in RespondTo)", src)
			return false
		}
	}
	if len(RespondToNames) > 0 {
		found := false
		for _, n := range RespondToNames {
			if strings.EqualFold(n, name) {
				found = true
				break
			}
		}
		if !found {
			LogVerbose("Filter: skipping '%s' (not in RespondToName)", name)
			return false
		}
	}
	return true
}

// ShouldRespondToTLD reports whether an mDNS/DNS query for qname should be
// answered, given DontRespondToTLDs (e.g. "_dosvc" used by Windows delivery
// optimization, which should never be poisoned).
func ShouldRespondToTLD(qname string) bool {
	q := strings.ToLower(strings.TrimSuffix(qname, "."))
	for _, tld := range DontRespondToTLDs {
		tld = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(tld), "."))
		if tld == "" {
			continue
		}
		if q == tld || strings.HasSuffix(q, "."+tld) {
			LogVerbose("Filter: skipping query '%s' (DontRespondToTLD %s)", qname, tld)
			return false
		}
	}
	return true
}

func AddrToIP(addr net.Addr) net.IP {
	if addr == nil {
		return nil
	}
	switch a := addr.(type) {
	case *net.UDPAddr:
		return a.IP
	case *net.TCPAddr:
		return a.IP
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return net.ParseIP(addr.String())
	}
	return net.ParseIP(host)
}

// ParseIPList parses a comma-separated list of IPs, CIDRs (10.0.0.0/24) and
// ranges (10.20.1.100-150, fe80::...-a4ef) into their respective slices.
// It mirrors Responder.conf's RespondTo/DontRespondTo syntax.
func ParseIPList(s string) []net.IP {
	ips, _, _ := ParseIPFilterList(s)
	return ips
}

// ParseIPFilterList is the full parser: exact IPs, CIDR networks, and ranges.
func ParseIPFilterList(s string) ([]net.IP, []*net.IPNet, []ipRange) {
	var ips []net.IP
	var nets []*net.IPNet
	var ranges []ipRange

	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		if strings.Contains(part, "/") {
			if _, n, err := net.ParseCIDR(part); err == nil {
				nets = append(nets, n)
				continue
			}
		}

		if idx := strings.LastIndex(part, "-"); idx > 0 {
			base, last := part[:idx], part[idx+1:]
			if lo := net.ParseIP(base); lo != nil {
				if hi := expandRangeEnd(base, last); hi != nil {
					ranges = append(ranges, ipRange{lo: lo, hi: hi})
					continue
				}
			}
		}

		if ip := net.ParseIP(part); ip != nil {
			ips = append(ips, ip)
			continue
		}
	}
	return ips, nets, ranges
}

// expandRangeEnd builds the upper bound of a range given the lower bound
// (full address, e.g. "10.20.1.100" or "fe80::e059:5c8f:a486:a4ea") and the
// last-group replacement ("150" or "a4ef").
func expandRangeEnd(base, lastGroup string) net.IP {
	lo := net.ParseIP(base)
	if lo == nil {
		return nil
	}
	if ip4 := lo.To4(); ip4 != nil {
		n, err := strconv.Atoi(lastGroup)
		if err != nil || n < 0 || n > 255 {
			return nil
		}
		hi := make(net.IP, 4)
		copy(hi, ip4)
		hi[3] = byte(n)
		return hi
	}
	// IPv6: replace the last hextet.
	v, err := strconv.ParseUint(lastGroup, 16, 16)
	if err != nil {
		return nil
	}
	ip16 := lo.To16()
	hi := make(net.IP, 16)
	copy(hi, ip16)
	binary.BigEndian.PutUint16(hi[14:16], uint16(v))
	return hi
}

func ParseNameList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}
