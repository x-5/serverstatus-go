package collector

import (
	"bufio"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// ParseTUPD reads TCP/UDP socket counts and process/thread counts directly from
// procRoot without spawning external subprocesses (fixes BusyBox/OpenWrt Issue #361).
func ParseTUPD(procRoot string) (tcp, udp, process, thread uint32) {
	tcp = satAddU32(
		countProcNetSockets(filepath.Join(procRoot, "net", "tcp")),
		countProcNetSockets(filepath.Join(procRoot, "net", "tcp6")),
	)
	udp = satAddU32(
		countProcNetSockets(filepath.Join(procRoot, "net", "udp")),
		countProcNetSockets(filepath.Join(procRoot, "net", "udp6")),
	)
	process, thread = countProcThreads(procRoot)
	return tcp, udp, process, thread
}

func countProcNetSockets(path string) uint32 {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	if !scanner.Scan() {
		return 0
	}

	var count uint32
	for scanner.Scan() {
		if strings.TrimSpace(scanner.Text()) != "" {
			if count < math.MaxUint32 {
				count++
			}
		}
	}
	return count
}

func countProcThreads(procRoot string) (procs, threads uint32) {
	dir, err := os.Open(procRoot)
	if err != nil {
		return 0, 0
	}
	names, err := dir.Readdirnames(-1)
	_ = dir.Close()
	if err != nil && len(names) == 0 {
		return 0, 0
	}

	for _, name := range names {
		if !isNumericPID(name) {
			continue
		}
		n, ok := readPIDThreads(procRoot, name)
		if !ok {
			continue
		}
		procs = satAddU32(procs, 1)
		threads = satAddU32(threads, n)
	}
	return procs, threads
}

func isNumericPID(name string) bool {
	if len(name) == 0 || name[0] < '1' || name[0] > '9' {
		return false
	}
	for i := 1; i < len(name); i++ {
		if name[i] < '0' || name[i] > '9' {
			return false
		}
	}
	return true
}

func readPIDThreads(procRoot, pid string) (uint32, bool) {
	statusReadable := false
	statusPath := filepath.Join(procRoot, pid, "status")
	f, err := os.Open(statusPath)
	if err == nil {
		statusReadable = true
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 4096), 256*1024)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "Threads:") {
				valStr := strings.TrimSpace(line[len("Threads:"):])
				v, parseErr := strconv.ParseUint(valStr, 10, 64)
				_ = f.Close()
				if parseErr == nil && v > 0 {
					return clampU32(v), true
				}
				// Malformed Threads line; fall through to task/ fallback.
				goto fallbackTask
			}
		}
		scanErr := scanner.Err()
		_ = f.Close()
		if scanErr != nil && isVanishedProcErr(scanErr) {
			return 0, false
		}
	} else if errors.Is(err, syscall.ENOTDIR) {
		return 0, false
	}

fallbackTask:
	taskDir, taskErr := os.Open(filepath.Join(procRoot, pid, "task"))
	if taskErr == nil {
		entries, readErr := taskDir.Readdirnames(-1)
		_ = taskDir.Close()
		if readErr != nil && isVanishedProcErr(readErr) && len(entries) == 0 {
			return 0, false
		}
		var count uint64
		for _, entry := range entries {
			if isNumericPID(entry) {
				count++
			}
		}
		if count == 0 {
			count = 1
		}
		return clampU32(count), true
	}

	if isVanishedProcErr(taskErr) {
		if statusReadable {
			return 1, true
		}
		return 0, false
	}
	// Permission error (e.g. hidepid) on an existing process: count 1 process / 1 thread.
	return 1, true
}

func isVanishedProcErr(err error) bool {
	return errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, syscall.ENOENT) ||
		errors.Is(err, syscall.ESRCH) ||
		errors.Is(err, syscall.ENOTDIR)
}
