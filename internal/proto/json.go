package proto

import (
	"encoding/json"
	"math"
)

func sanitizeFloat64(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v == 0 {
		return 0
	}
	return v
}

// MarshalStatRequestJSON serializes req into strict all-fields JSON compatible with
// ServerStatus-Rust HostStat (server/src/payload.rs) and upstream stat_client --json.
// Never mutates req, req.IpInfo, or req.Disks.
func MarshalStatRequestJSON(req *StatRequest) ([]byte, error) {
	if req == nil {
		return nil, ErrNilStatRequest
	}

	cp := *req
	cp.Load1 = sanitizeFloat64(cp.Load1)
	cp.Load5 = sanitizeFloat64(cp.Load5)
	cp.Load15 = sanitizeFloat64(cp.Load15)
	cp.Ping10010 = sanitizeFloat64(cp.Ping10010)
	cp.Ping189 = sanitizeFloat64(cp.Ping189)
	cp.Ping10086 = sanitizeFloat64(cp.Ping10086)
	cp.Time10010 = sanitizeFloat64(cp.Time10010)
	cp.Time189 = sanitizeFloat64(cp.Time189)
	cp.Time10086 = sanitizeFloat64(cp.Time10086)
	cp.CPU = sanitizeFloat64(cp.CPU)

	if cp.IpInfo != nil {
		// Deep copy IpInfo so sanitizing Lat/Lon never mutates caller's struct.
		ipCopy := *cp.IpInfo
		ipCopy.Lat = sanitizeFloat64(ipCopy.Lat)
		ipCopy.Lon = sanitizeFloat64(ipCopy.Lon)
		cp.IpInfo = &ipCopy
	}

	if cp.Disks == nil {
		// HostStat.disks is Vec<DiskInfo> with #[serde(default)] — explicit null fails serde.
		cp.Disks = []DiskInfo{}
	}

	return json.Marshal(&cp)
}
