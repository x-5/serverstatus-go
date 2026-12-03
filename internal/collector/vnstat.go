package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

const (
	vnstatCmdTimeout  = 5 * time.Second
	vnstatWaitDelay   = 500 * time.Millisecond
	vnstatWarnBackoff = 60 * time.Second
)

type vnstatDate struct {
	Year  int `json:"year"`
	Month int `json:"month"`
	Day   int `json:"day"`
}

type vnstatRT struct {
	Rx uint64 `json:"rx"`
	Tx uint64 `json:"tx"`
}

type vnstatDateRT struct {
	ID   uint64     `json:"id"`
	Date vnstatDate `json:"date"`
	Rx   uint64     `json:"rx"`
	Tx   uint64     `json:"tx"`
}

type vnstatTraffic struct {
	Total  vnstatRT       `json:"total"`
	Months []vnstatDateRT `json:"months"` // vnstat JSON v1 monthly
	Days   []vnstatDateRT `json:"days"`   // vnstat JSON v1 daily
	Month  []vnstatDateRT `json:"month"`  // vnstat JSON v2 monthly
	Day    []vnstatDateRT `json:"day"`    // vnstat JSON v2 daily
}

type vnstatIface struct {
	ID      string        `json:"id"` // v1 interface name
	Nick    string        `json:"nick"`
	Name    string        `json:"name"` // v2 interface name
	Alias   string        `json:"alias"`
	Traffic vnstatTraffic `json:"traffic"`
}

type vnstatReport struct {
	VnstatVersion string        `json:"vnstatversion"`
	JSONVersion   string        `json:"jsonversion"`
	Interfaces    []vnstatIface `json:"interfaces"`
}

// ParseVnstatJSON parses vnstat --json output (v1 or v2) and returns cumulative
// and current billing-period Rx/Tx bytes filtered by skipIface.
// It never panics on malformed payloads, unsupported jsonversion, or invalid mr.
func ParseVnstatJSON(
	data []byte,
	mr uint32,
	now time.Time,
	skipIfaceFn func(string) bool,
) (totalIn, totalOut, monthIn, monthOut uint64, err error) {
	if mr < 1 || mr > 28 {
		return 0, 0, 0, 0, fmt.Errorf("collector: invalid vnstat-mr %d (must be 1..28)", mr)
	}

	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return 0, 0, 0, 0, errors.New("collector: empty or null vnstat json")
	}

	var report vnstatReport
	if err := json.Unmarshal(trimmed, &report); err != nil {
		return 0, 0, 0, 0, fmt.Errorf("collector: decode vnstat json: %w", err)
	}

	var (
		isV1   bool
		factor uint64
	)
	switch report.JSONVersion {
	case "1":
		isV1 = true
		factor = 1024
	case "2":
		isV1 = false
		factor = 1
	default:
		return 0, 0, 0, 0, fmt.Errorf("collector: unsupported vnstat jsonversion %q", report.JSONVersion)
	}

	if mr > 1 && isV1 {
		return 0, 0, 0, 0, errors.New("collector: vnstat json v1 does not support --vnstat-mr > 1")
	}

	curYear := now.Year()
	curMonth := int(now.Month())
	curDay := now.Day()
	mrInt := int(mr)

	for _, iface := range report.Interfaces {
		ifaceName := iface.Name
		if isV1 {
			ifaceName = iface.ID
		}
		ifaceName = strings.TrimSpace(ifaceName)
		if skipIfaceFn != nil && skipIfaceFn(ifaceName) {
			continue
		}

		totalIn = satAdd(totalIn, iface.Traffic.Total.Rx)
		totalOut = satAdd(totalOut, iface.Traffic.Total.Tx)

		if mrInt == 1 {
			months := iface.Traffic.Month
			if isV1 {
				months = iface.Traffic.Months
			}
			for _, m := range months {
				if m.Date.Year == curYear && m.Date.Month == curMonth {
					monthIn = satAdd(monthIn, m.Rx)
					monthOut = satAdd(monthOut, m.Tx)
				}
			}
		} else if curDay >= mrInt {
			for _, d := range iface.Traffic.Day {
				if d.Date.Year == curYear && d.Date.Month == curMonth && d.Date.Day >= mrInt {
					monthIn = satAdd(monthIn, d.Rx)
					monthOut = satAdd(monthOut, d.Tx)
				}
			}
		} else {
			preYear := curYear
			preMonth := curMonth - 1
			if preMonth == 0 {
				preMonth = 12
				preYear--
			}
			for _, d := range iface.Traffic.Day {
				if (d.Date.Year == preYear && d.Date.Month == preMonth && d.Date.Day >= mrInt) ||
					(d.Date.Year == curYear && d.Date.Month == curMonth && d.Date.Day < mrInt) {
					monthIn = satAdd(monthIn, d.Rx)
					monthOut = satAdd(monthOut, d.Tx)
				}
			}
		}
	}

	return satMul(totalIn, factor), satMul(totalOut, factor), satMul(monthIn, factor), satMul(monthOut, factor), nil
}

func resolveVnstatBin(configured string) (string, error) {
	if s := strings.TrimSpace(configured); s != "" {
		return s, nil
	}
	if p, err := exec.LookPath("vnstat"); err == nil {
		return p, nil
	}
	if st, err := os.Stat("/usr/bin/vnstat"); err == nil && !st.IsDir() {
		return "/usr/bin/vnstat", nil
	}
	return "", errors.New("vnstat binary not found in PATH or /usr/bin/vnstat")
}

func defaultRunVnstat(ctx context.Context, bin string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil || cmd.Process.Pid <= 0 {
			return nil
		}
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.WaitDelay = vnstatWaitDelay

	out, err := cmd.Output()
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("vnstat command timed out: %w", ctx.Err())
		}
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil, fmt.Errorf("vnstat command canceled: %w", ctx.Err())
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			stderr := strings.TrimSpace(string(exitErr.Stderr))
			if len(stderr) > 200 {
				stderr = stderr[:200]
			}
			if stderr != "" {
				return nil, fmt.Errorf("vnstat exited with code %d: %s", exitErr.ExitCode(), stderr)
			}
			return nil, fmt.Errorf("vnstat exited with code %d", exitErr.ExitCode())
		}
		return nil, err
	}
	return out, nil
}

func (c *Collector) readVnstatTraffic() (totalIn, totalOut, monthIn, monthOut uint64, err error) {
	mr := c.opts.VnstatMR
	var args []string
	switch {
	case mr == 1:
		args = []string{"--json", "m"}
	case mr >= 2 && mr <= 28:
		args = []string{"--json", "d", "32"}
	default:
		return 0, 0, 0, 0, fmt.Errorf("collector: invalid vnstat-mr %d (must be 1..28)", mr)
	}

	var bin string
	runner := c.opts.VnstatCmdFn
	if runner != nil {
		bin = strings.TrimSpace(c.opts.VnstatBin)
		if bin == "" {
			bin = "vnstat"
		}
	} else {
		var resolveErr error
		bin, resolveErr = resolveVnstatBin(c.opts.VnstatBin)
		if resolveErr != nil {
			return 0, 0, 0, 0, resolveErr
		}
		runner = defaultRunVnstat
	}

	runCtx, cancel := context.WithTimeout(c.backgroundContext(), vnstatCmdTimeout)
	defer cancel()

	out, err := runner(runCtx, bin, args...)
	if err != nil {
		return 0, 0, 0, 0, err
	}

	totalIn, totalOut, monthIn, monthOut, err = ParseVnstatJSON(out, mr, c.opts.NowFn(), c.skipIface)
	if err != nil {
		return 0, 0, 0, 0, err
	}

	c.recordVnstatSuccess()
	return totalIn, totalOut, monthIn, monthOut, nil
}

func (c *Collector) recordVnstatError(err error) {
	c.vnstatMu.Lock()
	now := c.opts.NowFn()
	shouldWarn := !c.vnstatFailed || now.Sub(c.vnstatLastWarn) >= vnstatWarnBackoff
	if shouldWarn {
		c.vnstatLastWarn = now
	}
	c.vnstatFailed = true
	c.vnstatMu.Unlock()

	if shouldWarn && c.opts.WarnFn != nil {
		c.opts.WarnFn("vnstat unavailable (%v); falling back to /proc/net/dev", err)
	}
}

func (c *Collector) recordVnstatSuccess() {
	c.vnstatMu.Lock()
	recovered := c.vnstatFailed
	c.vnstatFailed = false
	c.vnstatMu.Unlock()

	if recovered && c.opts.WarnFn != nil {
		c.opts.WarnFn("vnstat recovered")
	}
}
