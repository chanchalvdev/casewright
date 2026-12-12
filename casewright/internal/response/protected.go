package response

import (
	"fmt"
	"net/netip"
	"strings"
)

// DefaultProtected are assets no playbook may ever contain, whatever the
// configuration: the public DNS resolvers most networks depend on. A forged
// log claiming an attack "from 8.8.8.8" must not cut a network off DNS.
var DefaultProtected = []string{
	"8.8.8.8", "8.8.4.4", // Google
	"1.1.1.1", "1.0.0.1", // Cloudflare
	"9.9.9.9", "149.112.112.112", // Quad9
	"208.67.222.222", "208.67.220.220", // OpenDNS
}

// Protected is an allowlist of assets automation must never block, disable
// or isolate: your DNS servers, gateways, domain controllers, break-glass
// and backup accounts.
type Protected struct {
	nets  []netip.Prefix
	names map[string]bool // users and hosts, lower case
}

// ParseProtected reads IPs, CIDRs, user names and host names. Entries that
// parse as an IP or CIDR are matched as addresses; anything else is matched
// as a name, ignoring case and any DOMAIN\ or @domain part.
func ParseProtected(entries []string) (*Protected, error) {
	p := &Protected{names: map[string]bool{}}
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if strings.Contains(e, "/") {
			pre, err := netip.ParsePrefix(e)
			if err != nil {
				return nil, fmt.Errorf("protected asset %q: %w", e, err)
			}
			p.nets = append(p.nets, pre.Masked())
			continue
		}
		if ip, err := netip.ParseAddr(e); err == nil {
			p.nets = append(p.nets, netip.PrefixFrom(ip, ip.BitLen()))
			continue
		}
		p.names[bareName(e)] = true
	}
	return p, nil
}

// Contains reports whether v (an IP, user or host) is protected.
func (p *Protected) Contains(v string) bool {
	if p == nil {
		return false
	}
	v = strings.TrimSpace(v)
	if ip, err := netip.ParseAddr(v); err == nil {
		ip = ip.Unmap()
		for _, n := range p.nets {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}
	return p.names[bareName(v)]
}

// Len is the number of entries, for logging.
func (p *Protected) Len() int {
	if p == nil {
		return 0
	}
	return len(p.nets) + len(p.names)
}

// bareName lower-cases a user or host and drops a DOMAIN\ prefix, an
// @domain suffix and a .domain suffix of host names, so "CORP\svc-backup",
// "svc-backup@corp.example" and "dc01.corp.example" match "svc-backup" and
// "dc01".
func bareName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.LastIndexByte(s, '\\'); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.IndexByte(s, '@'); i > 0 {
		s = s[:i]
	}
	if i := strings.IndexByte(s, '.'); i > 0 {
		s = s[:i]
	}
	return s
}

// containment reports actions that act on an asset (rather than notify).
func containment(t string) bool {
	return t == ActionBlockIP || t == ActionDisableUser || t == ActionIsolateHost
}
