//go:build windows

package bench

import "syscall"

func getCPUTimeMS() float64 {
	h, err := syscall.GetCurrentProcess()
	if err != nil {
		return 0
	}
	var ct, et, kt, ut syscall.Filetime
	if err := syscall.GetProcessTimes(h, &ct, &et, &kt, &ut); err != nil {
		return 0
	}
	kernel := int64(kt.HighDateTime)<<32 | int64(kt.LowDateTime)
	user := int64(ut.HighDateTime)<<32 | int64(ut.LowDateTime)
	return float64(kernel+user) / 1e4 // 100ns ticks -> ms
}
