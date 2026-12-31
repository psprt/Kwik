//go:build !linux

package inbound

import "net/netip"

// LookupProcessName is a no-op outside Linux.
func LookupProcessName(_ netip.Addr, _ uint16) string {
	return ""
}
