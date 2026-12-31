//go:build linux

package inbound

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// LookupProcessName resolves the local process name owning a TCP socket (best-effort via /proc).
func LookupProcessName(srcIP netip.Addr, srcPort uint16) string {
	if srcPort == 0 {
		return ""
	}
	portHex := fmt.Sprintf(":%04X", srcPort)
	inode := findSocketInode("/proc/net/tcp", portHex)
	if inode == "" {
		inode = findSocketInode("/proc/net/tcp6", portHex)
	}
	if inode == "" {
		return ""
	}
	target := "socket:[" + inode + "]"
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		fdDir := filepath.Join("/proc", e.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err == nil && link == target {
				if comm, cerr := os.ReadFile(filepath.Join("/proc", e.Name(), "comm")); cerr == nil {
					return strings.TrimSpace(string(comm))
				}
				return ""
			}
		}
	}
	return ""
}

func findSocketInode(procFile, portSuffix string) string {
	f, err := os.Open(procFile)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan() // skip header
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		if strings.HasSuffix(strings.ToUpper(fields[1]), portSuffix) {
			return fields[9]
		}
	}
	return ""
}
