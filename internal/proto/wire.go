package proto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"slices"
	"strings"
	"unicode/utf8"
)

// Sentinel wire decoding and encoding errors.
var (
	ErrTruncated          = errors.New("proto: truncated wire data")
	ErrVarintOverflow     = errors.New("proto: varint overflow")
	ErrInvalidFieldNumber = errors.New("proto: invalid field number")
	ErrInvalidWireType    = errors.New("proto: invalid wire type")
	ErrUnexpectedWireType = errors.New("proto: unexpected wire type")
	ErrInvalidUTF8        = errors.New("proto: invalid UTF-8 in string field")
	ErrNilStatRequest     = errors.New("proto: nil StatRequest")
)

const (
	wireVarint  byte = 0
	wireFixed64 byte = 1
	wireBytes   byte = 2
	wireFixed32 byte = 5

	minFieldNumber = 1
	maxFieldNumber = (1 << 29) - 1 // 536870911
)

func sizeVarint(v uint64) int {
	return (bits.Len64(v|1) + 6) / 7
}

func sizeTag(fieldNum uint32) int {
	return sizeVarint(uint64(fieldNum) << 3)
}

func validUTF8(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	return strings.ToValidUTF8(s, "\uFFFD")
}

func sizeStringField(fieldNum uint32, s string) int {
	if len(s) == 0 {
		return 0
	}
	s = validUTF8(s)
	return sizeTag(fieldNum) + sizeVarint(uint64(len(s))) + len(s)
}

func sizeExplicitStringField(fieldNum uint32, s string) int {
	s = validUTF8(s)
	return sizeTag(fieldNum) + sizeVarint(uint64(len(s))) + len(s)
}

func sizeUint64Field(fieldNum uint32, v uint64) int {
	if v == 0 {
		return 0
	}
	return sizeTag(fieldNum) + sizeVarint(v)
}

func sizeUint32Field(fieldNum uint32, v uint32) int {
	if v == 0 {
		return 0
	}
	return sizeTag(fieldNum) + sizeVarint(uint64(v))
}

func sizeInt32Field(fieldNum uint32, v int32) int {
	if v == 0 {
		return 0
	}
	return sizeTag(fieldNum) + sizeVarint(uint64(int64(v)))
}

func sizeBoolField(fieldNum uint32, v bool) int {
	if !v {
		return 0
	}
	return sizeTag(fieldNum) + 1
}

func sizeDoubleField(fieldNum uint32, v float64) int {
	// Matches prost v0.14.3 implicit presence: omits both +0.0 and -0.0.
	if v == 0 {
		return 0
	}
	return sizeTag(fieldNum) + 8
}

func sizeSysInfo(s *SysInfo) int {
	n := 0
	n += sizeStringField(1, s.Name)
	n += sizeStringField(2, s.Version)
	n += sizeStringField(3, s.OSName)
	n += sizeStringField(4, s.OSArch)
	n += sizeStringField(5, s.OSFamily)
	n += sizeStringField(6, s.OSRelease)
	n += sizeStringField(7, s.KernelVersion)
	n += sizeUint32Field(8, s.CPUNum)
	n += sizeStringField(9, s.CPUBrand)
	n += sizeStringField(10, s.CPUVenderID)
	n += sizeStringField(11, s.HostName)
	return n
}

func sizeIpInfo(ip *IpInfo) int {
	n := 0
	n += sizeStringField(1, ip.Query)
	n += sizeStringField(2, ip.Source)
	n += sizeStringField(3, ip.Continent)
	n += sizeStringField(4, ip.Country)
	n += sizeStringField(5, ip.RegionName)
	n += sizeStringField(6, ip.City)
	n += sizeStringField(7, ip.ISP)
	n += sizeStringField(8, ip.Org)
	n += sizeStringField(9, ip.AS)
	n += sizeStringField(10, ip.ASName)
	n += sizeDoubleField(11, ip.Lat)
	n += sizeDoubleField(12, ip.Lon)
	n += sizeStringField(13, ip.Timezone)
	return n
}

func sizeDiskInfo(d *DiskInfo) int {
	n := 0
	n += sizeStringField(1, d.Name)
	n += sizeStringField(2, d.MountPoint)
	n += sizeStringField(3, d.FileSystem)
	n += sizeUint64Field(4, d.Total)
	n += sizeUint64Field(5, d.Used)
	n += sizeUint64Field(6, d.Free)
	return n
}

func sizeStatRequest(req *StatRequest) int {
	if req == nil {
		return 0
	}
	n := 0
	n += sizeStringField(1, req.Name)
	n += sizeStringField(2, req.Version)
	n += sizeUint64Field(3, req.LatestTS)
	n += sizeStringField(4, req.Frame)
	// Tag 5 is intentionally unused upstream.
	n += sizeBoolField(6, req.Vnstat)
	n += sizeBoolField(7, req.Online4)
	n += sizeBoolField(8, req.Online6)
	n += sizeUint64Field(9, req.Uptime)
	n += sizeDoubleField(10, req.Load1)
	n += sizeDoubleField(11, req.Load5)
	n += sizeDoubleField(12, req.Load15)
	n += sizeDoubleField(13, req.Ping10010)
	n += sizeDoubleField(14, req.Ping189)
	n += sizeDoubleField(15, req.Ping10086)
	n += sizeDoubleField(16, req.Time10010)
	n += sizeDoubleField(17, req.Time189)
	n += sizeDoubleField(18, req.Time10086)
	n += sizeUint32Field(19, req.TCP)
	n += sizeUint32Field(20, req.UDP)
	n += sizeUint32Field(21, req.Process)
	n += sizeUint32Field(22, req.Thread)
	n += sizeUint64Field(23, req.NetworkRx)
	n += sizeUint64Field(24, req.NetworkTx)
	n += sizeUint64Field(25, req.NetworkIn)
	n += sizeUint64Field(26, req.NetworkOut)
	n += sizeUint64Field(27, req.LastNetworkIn)
	n += sizeUint64Field(28, req.LastNetworkOut)
	n += sizeDoubleField(29, req.CPU)
	n += sizeUint64Field(30, req.MemoryTotal)
	n += sizeUint64Field(31, req.MemoryUsed)
	n += sizeUint64Field(32, req.SwapTotal)
	n += sizeUint64Field(33, req.SwapUsed)
	n += sizeUint64Field(34, req.HDDTotal)
	n += sizeUint64Field(35, req.HDDUsed)
	if req.Custom != nil {
		n += sizeExplicitStringField(36, *req.Custom)
	}
	if req.SysInfo != nil {
		sub := sizeSysInfo(req.SysInfo)
		n += sizeTag(37) + sizeVarint(uint64(sub)) + sub
	}
	if req.IpInfo != nil {
		sub := sizeIpInfo(req.IpInfo)
		n += sizeTag(38) + sizeVarint(uint64(sub)) + sub
	}
	n += sizeStringField(39, req.GID)
	n += sizeStringField(40, req.Alias)
	n += sizeUint64Field(41, req.Weight)
	n += sizeStringField(42, req.Type)
	n += sizeStringField(43, req.Location)
	n += sizeBoolField(44, req.Notify)
	n += sizeBoolField(45, req.SI)
	for i := range req.Disks {
		sub := sizeDiskInfo(&req.Disks[i])
		n += sizeTag(46) + sizeVarint(uint64(sub)) + sub
	}
	return n
}

func sizeResponse(resp Response) int {
	return sizeInt32Field(1, resp.Code) + sizeStringField(2, resp.Message)
}

func appendTag(dst []byte, fieldNum uint32, wt byte) []byte {
	return binary.AppendUvarint(dst, (uint64(fieldNum)<<3)|uint64(wt))
}

func appendStringField(dst []byte, fieldNum uint32, s string) []byte {
	if len(s) == 0 {
		return dst
	}
	s = validUTF8(s)
	dst = appendTag(dst, fieldNum, wireBytes)
	dst = binary.AppendUvarint(dst, uint64(len(s)))
	return append(dst, s...)
}

func appendExplicitStringField(dst []byte, fieldNum uint32, s string) []byte {
	s = validUTF8(s)
	dst = appendTag(dst, fieldNum, wireBytes)
	dst = binary.AppendUvarint(dst, uint64(len(s)))
	return append(dst, s...)
}

func appendUint64Field(dst []byte, fieldNum uint32, v uint64) []byte {
	if v == 0 {
		return dst
	}
	dst = appendTag(dst, fieldNum, wireVarint)
	return binary.AppendUvarint(dst, v)
}

func appendUint32Field(dst []byte, fieldNum uint32, v uint32) []byte {
	if v == 0 {
		return dst
	}
	dst = appendTag(dst, fieldNum, wireVarint)
	return binary.AppendUvarint(dst, uint64(v))
}

func appendInt32Field(dst []byte, fieldNum uint32, v int32) []byte {
	if v == 0 {
		return dst
	}
	dst = appendTag(dst, fieldNum, wireVarint)
	// Proto3 requires 64-bit sign-extension (10-byte two's complement varint) for negative int32.
	return binary.AppendUvarint(dst, uint64(int64(v)))
}

func appendBoolField(dst []byte, fieldNum uint32, v bool) []byte {
	if !v {
		return dst
	}
	dst = appendTag(dst, fieldNum, wireVarint)
	return append(dst, 1)
}

func appendDoubleField(dst []byte, fieldNum uint32, v float64) []byte {
	if v == 0 {
		return dst
	}
	dst = appendTag(dst, fieldNum, wireFixed64)
	return binary.LittleEndian.AppendUint64(dst, math.Float64bits(v))
}

func appendSysInfoBody(dst []byte, s *SysInfo) []byte {
	dst = appendStringField(dst, 1, s.Name)
	dst = appendStringField(dst, 2, s.Version)
	dst = appendStringField(dst, 3, s.OSName)
	dst = appendStringField(dst, 4, s.OSArch)
	dst = appendStringField(dst, 5, s.OSFamily)
	dst = appendStringField(dst, 6, s.OSRelease)
	dst = appendStringField(dst, 7, s.KernelVersion)
	dst = appendUint32Field(dst, 8, s.CPUNum)
	dst = appendStringField(dst, 9, s.CPUBrand)
	dst = appendStringField(dst, 10, s.CPUVenderID)
	dst = appendStringField(dst, 11, s.HostName)
	return dst
}

func appendIpInfoBody(dst []byte, ip *IpInfo) []byte {
	dst = appendStringField(dst, 1, ip.Query)
	dst = appendStringField(dst, 2, ip.Source)
	dst = appendStringField(dst, 3, ip.Continent)
	dst = appendStringField(dst, 4, ip.Country)
	dst = appendStringField(dst, 5, ip.RegionName)
	dst = appendStringField(dst, 6, ip.City)
	dst = appendStringField(dst, 7, ip.ISP)
	dst = appendStringField(dst, 8, ip.Org)
	dst = appendStringField(dst, 9, ip.AS)
	dst = appendStringField(dst, 10, ip.ASName)
	dst = appendDoubleField(dst, 11, ip.Lat)
	dst = appendDoubleField(dst, 12, ip.Lon)
	dst = appendStringField(dst, 13, ip.Timezone)
	return dst
}

func appendDiskInfoBody(dst []byte, d *DiskInfo) []byte {
	dst = appendStringField(dst, 1, d.Name)
	dst = appendStringField(dst, 2, d.MountPoint)
	dst = appendStringField(dst, 3, d.FileSystem)
	dst = appendUint64Field(dst, 4, d.Total)
	dst = appendUint64Field(dst, 5, d.Used)
	dst = appendUint64Field(dst, 6, d.Free)
	return dst
}

// EncodeStatRequest encodes req into Proto3 wire format with a single exact allocation.
// Returns nil for a nil or all-zero StatRequest.
func EncodeStatRequest(req *StatRequest) []byte {
	n := sizeStatRequest(req)
	if n == 0 {
		return nil
	}
	return AppendStatRequest(make([]byte, 0, n), req)
}

// AppendStatRequest appends the Proto3 wire encoding of req to dst, preserving any existing prefix.
func AppendStatRequest(dst []byte, req *StatRequest) []byte {
	n := sizeStatRequest(req)
	if n == 0 {
		return dst
	}
	dst = slices.Grow(dst, n)

	dst = appendStringField(dst, 1, req.Name)
	dst = appendStringField(dst, 2, req.Version)
	dst = appendUint64Field(dst, 3, req.LatestTS)
	dst = appendStringField(dst, 4, req.Frame)
	// Tag 5 is intentionally unused upstream.
	dst = appendBoolField(dst, 6, req.Vnstat)
	dst = appendBoolField(dst, 7, req.Online4)
	dst = appendBoolField(dst, 8, req.Online6)
	dst = appendUint64Field(dst, 9, req.Uptime)
	dst = appendDoubleField(dst, 10, req.Load1)
	dst = appendDoubleField(dst, 11, req.Load5)
	dst = appendDoubleField(dst, 12, req.Load15)
	dst = appendDoubleField(dst, 13, req.Ping10010)
	dst = appendDoubleField(dst, 14, req.Ping189)
	dst = appendDoubleField(dst, 15, req.Ping10086)
	dst = appendDoubleField(dst, 16, req.Time10010)
	dst = appendDoubleField(dst, 17, req.Time189)
	dst = appendDoubleField(dst, 18, req.Time10086)
	dst = appendUint32Field(dst, 19, req.TCP)
	dst = appendUint32Field(dst, 20, req.UDP)
	dst = appendUint32Field(dst, 21, req.Process)
	dst = appendUint32Field(dst, 22, req.Thread)
	dst = appendUint64Field(dst, 23, req.NetworkRx)
	dst = appendUint64Field(dst, 24, req.NetworkTx)
	dst = appendUint64Field(dst, 25, req.NetworkIn)
	dst = appendUint64Field(dst, 26, req.NetworkOut)
	dst = appendUint64Field(dst, 27, req.LastNetworkIn)
	dst = appendUint64Field(dst, 28, req.LastNetworkOut)
	dst = appendDoubleField(dst, 29, req.CPU)
	dst = appendUint64Field(dst, 30, req.MemoryTotal)
	dst = appendUint64Field(dst, 31, req.MemoryUsed)
	dst = appendUint64Field(dst, 32, req.SwapTotal)
	dst = appendUint64Field(dst, 33, req.SwapUsed)
	dst = appendUint64Field(dst, 34, req.HDDTotal)
	dst = appendUint64Field(dst, 35, req.HDDUsed)
	if req.Custom != nil {
		dst = appendExplicitStringField(dst, 36, *req.Custom)
	}
	if req.SysInfo != nil {
		sub := sizeSysInfo(req.SysInfo)
		dst = appendTag(dst, 37, wireBytes)
		dst = binary.AppendUvarint(dst, uint64(sub))
		dst = appendSysInfoBody(dst, req.SysInfo)
	}
	if req.IpInfo != nil {
		sub := sizeIpInfo(req.IpInfo)
		dst = appendTag(dst, 38, wireBytes)
		dst = binary.AppendUvarint(dst, uint64(sub))
		dst = appendIpInfoBody(dst, req.IpInfo)
	}
	dst = appendStringField(dst, 39, req.GID)
	dst = appendStringField(dst, 40, req.Alias)
	dst = appendUint64Field(dst, 41, req.Weight)
	dst = appendStringField(dst, 42, req.Type)
	dst = appendStringField(dst, 43, req.Location)
	dst = appendBoolField(dst, 44, req.Notify)
	dst = appendBoolField(dst, 45, req.SI)
	for i := range req.Disks {
		sub := sizeDiskInfo(&req.Disks[i])
		dst = appendTag(dst, 46, wireBytes)
		dst = binary.AppendUvarint(dst, uint64(sub))
		dst = appendDiskInfoBody(dst, &req.Disks[i])
	}
	return dst
}

// EncodeResponse encodes resp into Proto3 wire format with a single exact allocation.
func EncodeResponse(resp Response) []byte {
	n := sizeResponse(resp)
	if n == 0 {
		return nil
	}
	return AppendResponse(make([]byte, 0, n), resp)
}

// AppendResponse appends the Proto3 wire encoding of resp to dst, preserving any existing prefix.
func AppendResponse(dst []byte, resp Response) []byte {
	n := sizeResponse(resp)
	if n == 0 {
		return dst
	}
	dst = slices.Grow(dst, n)
	dst = appendInt32Field(dst, 1, resp.Code)
	dst = appendStringField(dst, 2, resp.Message)
	return dst
}

func consumeTag(b []byte) (fieldNum uint32, wt byte, n int, err error) {
	v, n := binary.Uvarint(b)
	if n == 0 {
		return 0, 0, 0, ErrTruncated
	}
	if n < 0 {
		return 0, 0, 0, ErrVarintOverflow
	}
	if v > math.MaxUint32 {
		return 0, 0, 0, ErrInvalidFieldNumber
	}
	wt = byte(v & 0x07)
	fieldNum = uint32(v >> 3)
	if fieldNum < minFieldNumber || fieldNum > maxFieldNumber {
		return 0, 0, 0, ErrInvalidFieldNumber
	}
	switch wt {
	case wireVarint, wireFixed64, wireBytes, wireFixed32:
	default:
		return 0, 0, 0, ErrInvalidWireType
	}
	return fieldNum, wt, n, nil
}

func consumeVarint(b []byte) (uint64, int, error) {
	v, n := binary.Uvarint(b)
	if n == 0 {
		return 0, 0, ErrTruncated
	}
	if n < 0 {
		return 0, 0, ErrVarintOverflow
	}
	return v, n, nil
}

func consumeFixed64(b []byte) (uint64, int, error) {
	if len(b) < 8 {
		return 0, 0, ErrTruncated
	}
	return binary.LittleEndian.Uint64(b[:8]), 8, nil
}

func consumeBytes(b []byte) ([]byte, int, error) {
	length, n, err := consumeVarint(b)
	if err != nil {
		return nil, 0, err
	}
	rem := b[n:]
	// Guard against 32-bit int overflow BEFORE narrowing length to int (critical on mipsle).
	if length > uint64(len(rem)) {
		return nil, 0, ErrTruncated
	}
	l := int(length)
	return rem[:l], n + l, nil
}

func consumeString(b []byte) (string, int, error) {
	raw, n, err := consumeBytes(b)
	if err != nil {
		return "", 0, err
	}
	if !utf8.Valid(raw) {
		return "", 0, ErrInvalidUTF8
	}
	return string(raw), n, nil
}

func skipField(wt byte, b []byte) (int, error) {
	switch wt {
	case wireVarint:
		_, n, err := consumeVarint(b)
		return n, err
	case wireFixed64:
		if len(b) < 8 {
			return 0, ErrTruncated
		}
		return 8, nil
	case wireBytes:
		_, n, err := consumeBytes(b)
		return n, err
	case wireFixed32:
		if len(b) < 4 {
			return 0, ErrTruncated
		}
		return 4, nil
	default:
		return 0, ErrInvalidWireType
	}
}

func expectWireType(msg string, fieldNum uint32, got, want byte) error {
	if got != want {
		return fmt.Errorf("%s field %d: %w (got %d, want %d)", msg, fieldNum, ErrUnexpectedWireType, got, want)
	}
	return nil
}

func mergeSysInfo(dst *SysInfo, b []byte) error {
	for len(b) > 0 {
		fieldNum, wt, n, err := consumeTag(b)
		if err != nil {
			return err
		}
		b = b[n:]

		switch fieldNum {
		case 1:
			if err := expectWireType("SysInfo", fieldNum, wt, wireBytes); err != nil {
				return err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return err
			}
			dst.Name = v
			b = b[m:]
		case 2:
			if err := expectWireType("SysInfo", fieldNum, wt, wireBytes); err != nil {
				return err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return err
			}
			dst.Version = v
			b = b[m:]
		case 3:
			if err := expectWireType("SysInfo", fieldNum, wt, wireBytes); err != nil {
				return err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return err
			}
			dst.OSName = v
			b = b[m:]
		case 4:
			if err := expectWireType("SysInfo", fieldNum, wt, wireBytes); err != nil {
				return err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return err
			}
			dst.OSArch = v
			b = b[m:]
		case 5:
			if err := expectWireType("SysInfo", fieldNum, wt, wireBytes); err != nil {
				return err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return err
			}
			dst.OSFamily = v
			b = b[m:]
		case 6:
			if err := expectWireType("SysInfo", fieldNum, wt, wireBytes); err != nil {
				return err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return err
			}
			dst.OSRelease = v
			b = b[m:]
		case 7:
			if err := expectWireType("SysInfo", fieldNum, wt, wireBytes); err != nil {
				return err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return err
			}
			dst.KernelVersion = v
			b = b[m:]
		case 8:
			if err := expectWireType("SysInfo", fieldNum, wt, wireVarint); err != nil {
				return err
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return err
			}
			dst.CPUNum = uint32(v)
			b = b[m:]
		case 9:
			if err := expectWireType("SysInfo", fieldNum, wt, wireBytes); err != nil {
				return err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return err
			}
			dst.CPUBrand = v
			b = b[m:]
		case 10:
			if err := expectWireType("SysInfo", fieldNum, wt, wireBytes); err != nil {
				return err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return err
			}
			dst.CPUVenderID = v
			b = b[m:]
		case 11:
			if err := expectWireType("SysInfo", fieldNum, wt, wireBytes); err != nil {
				return err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return err
			}
			dst.HostName = v
			b = b[m:]
		default:
			m, err := skipField(wt, b)
			if err != nil {
				return err
			}
			b = b[m:]
		}
	}
	return nil
}

func mergeIpInfo(dst *IpInfo, b []byte) error {
	for len(b) > 0 {
		fieldNum, wt, n, err := consumeTag(b)
		if err != nil {
			return err
		}
		b = b[n:]

		switch fieldNum {
		case 1:
			if err := expectWireType("IpInfo", fieldNum, wt, wireBytes); err != nil {
				return err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return err
			}
			dst.Query = v
			b = b[m:]
		case 2:
			if err := expectWireType("IpInfo", fieldNum, wt, wireBytes); err != nil {
				return err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return err
			}
			dst.Source = v
			b = b[m:]
		case 3:
			if err := expectWireType("IpInfo", fieldNum, wt, wireBytes); err != nil {
				return err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return err
			}
			dst.Continent = v
			b = b[m:]
		case 4:
			if err := expectWireType("IpInfo", fieldNum, wt, wireBytes); err != nil {
				return err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return err
			}
			dst.Country = v
			b = b[m:]
		case 5:
			if err := expectWireType("IpInfo", fieldNum, wt, wireBytes); err != nil {
				return err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return err
			}
			dst.RegionName = v
			b = b[m:]
		case 6:
			if err := expectWireType("IpInfo", fieldNum, wt, wireBytes); err != nil {
				return err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return err
			}
			dst.City = v
			b = b[m:]
		case 7:
			if err := expectWireType("IpInfo", fieldNum, wt, wireBytes); err != nil {
				return err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return err
			}
			dst.ISP = v
			b = b[m:]
		case 8:
			if err := expectWireType("IpInfo", fieldNum, wt, wireBytes); err != nil {
				return err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return err
			}
			dst.Org = v
			b = b[m:]
		case 9:
			if err := expectWireType("IpInfo", fieldNum, wt, wireBytes); err != nil {
				return err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return err
			}
			dst.AS = v
			b = b[m:]
		case 10:
			if err := expectWireType("IpInfo", fieldNum, wt, wireBytes); err != nil {
				return err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return err
			}
			dst.ASName = v
			b = b[m:]
		case 11:
			if err := expectWireType("IpInfo", fieldNum, wt, wireFixed64); err != nil {
				return err
			}
			v, m, err := consumeFixed64(b)
			if err != nil {
				return err
			}
			dst.Lat = math.Float64frombits(v)
			b = b[m:]
		case 12:
			if err := expectWireType("IpInfo", fieldNum, wt, wireFixed64); err != nil {
				return err
			}
			v, m, err := consumeFixed64(b)
			if err != nil {
				return err
			}
			dst.Lon = math.Float64frombits(v)
			b = b[m:]
		case 13:
			if err := expectWireType("IpInfo", fieldNum, wt, wireBytes); err != nil {
				return err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return err
			}
			dst.Timezone = v
			b = b[m:]
		default:
			m, err := skipField(wt, b)
			if err != nil {
				return err
			}
			b = b[m:]
		}
	}
	return nil
}

func decodeDiskInfo(b []byte) (DiskInfo, error) {
	var d DiskInfo
	for len(b) > 0 {
		fieldNum, wt, n, err := consumeTag(b)
		if err != nil {
			return DiskInfo{}, err
		}
		b = b[n:]

		switch fieldNum {
		case 1:
			if err := expectWireType("DiskInfo", fieldNum, wt, wireBytes); err != nil {
				return DiskInfo{}, err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return DiskInfo{}, err
			}
			d.Name = v
			b = b[m:]
		case 2:
			if err := expectWireType("DiskInfo", fieldNum, wt, wireBytes); err != nil {
				return DiskInfo{}, err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return DiskInfo{}, err
			}
			d.MountPoint = v
			b = b[m:]
		case 3:
			if err := expectWireType("DiskInfo", fieldNum, wt, wireBytes); err != nil {
				return DiskInfo{}, err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return DiskInfo{}, err
			}
			d.FileSystem = v
			b = b[m:]
		case 4:
			if err := expectWireType("DiskInfo", fieldNum, wt, wireVarint); err != nil {
				return DiskInfo{}, err
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return DiskInfo{}, err
			}
			d.Total = v
			b = b[m:]
		case 5:
			if err := expectWireType("DiskInfo", fieldNum, wt, wireVarint); err != nil {
				return DiskInfo{}, err
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return DiskInfo{}, err
			}
			d.Used = v
			b = b[m:]
		case 6:
			if err := expectWireType("DiskInfo", fieldNum, wt, wireVarint); err != nil {
				return DiskInfo{}, err
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return DiskInfo{}, err
			}
			d.Free = v
			b = b[m:]
		default:
			m, err := skipField(wt, b)
			if err != nil {
				return DiskInfo{}, err
			}
			b = b[m:]
		}
	}
	return d, nil
}

// DecodeStatRequest decodes Proto3 wire bytes into a *StatRequest.
// Unknown fields are skipped safely; repeated SysInfo/IpInfo submessages are merged per Proto3 rules.
func DecodeStatRequest(b []byte) (*StatRequest, error) {
	req := &StatRequest{}
	for len(b) > 0 {
		fieldNum, wt, n, err := consumeTag(b)
		if err != nil {
			return nil, err
		}
		b = b[n:]

		switch fieldNum {
		case 1:
			if err := expectWireType("StatRequest", fieldNum, wt, wireBytes); err != nil {
				return nil, err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return nil, err
			}
			req.Name = v
			b = b[m:]
		case 2:
			if err := expectWireType("StatRequest", fieldNum, wt, wireBytes); err != nil {
				return nil, err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return nil, err
			}
			req.Version = v
			b = b[m:]
		case 3:
			if err := expectWireType("StatRequest", fieldNum, wt, wireVarint); err != nil {
				return nil, err
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			req.LatestTS = v
			b = b[m:]
		case 4:
			if err := expectWireType("StatRequest", fieldNum, wt, wireBytes); err != nil {
				return nil, err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return nil, err
			}
			req.Frame = v
			b = b[m:]
		case 6:
			if err := expectWireType("StatRequest", fieldNum, wt, wireVarint); err != nil {
				return nil, err
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			req.Vnstat = v != 0
			b = b[m:]
		case 7:
			if err := expectWireType("StatRequest", fieldNum, wt, wireVarint); err != nil {
				return nil, err
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			req.Online4 = v != 0
			b = b[m:]
		case 8:
			if err := expectWireType("StatRequest", fieldNum, wt, wireVarint); err != nil {
				return nil, err
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			req.Online6 = v != 0
			b = b[m:]
		case 9:
			if err := expectWireType("StatRequest", fieldNum, wt, wireVarint); err != nil {
				return nil, err
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			req.Uptime = v
			b = b[m:]
		case 10:
			if err := expectWireType("StatRequest", fieldNum, wt, wireFixed64); err != nil {
				return nil, err
			}
			v, m, err := consumeFixed64(b)
			if err != nil {
				return nil, err
			}
			req.Load1 = math.Float64frombits(v)
			b = b[m:]
		case 11:
			if err := expectWireType("StatRequest", fieldNum, wt, wireFixed64); err != nil {
				return nil, err
			}
			v, m, err := consumeFixed64(b)
			if err != nil {
				return nil, err
			}
			req.Load5 = math.Float64frombits(v)
			b = b[m:]
		case 12:
			if err := expectWireType("StatRequest", fieldNum, wt, wireFixed64); err != nil {
				return nil, err
			}
			v, m, err := consumeFixed64(b)
			if err != nil {
				return nil, err
			}
			req.Load15 = math.Float64frombits(v)
			b = b[m:]
		case 13:
			if err := expectWireType("StatRequest", fieldNum, wt, wireFixed64); err != nil {
				return nil, err
			}
			v, m, err := consumeFixed64(b)
			if err != nil {
				return nil, err
			}
			req.Ping10010 = math.Float64frombits(v)
			b = b[m:]
		case 14:
			if err := expectWireType("StatRequest", fieldNum, wt, wireFixed64); err != nil {
				return nil, err
			}
			v, m, err := consumeFixed64(b)
			if err != nil {
				return nil, err
			}
			req.Ping189 = math.Float64frombits(v)
			b = b[m:]
		case 15:
			if err := expectWireType("StatRequest", fieldNum, wt, wireFixed64); err != nil {
				return nil, err
			}
			v, m, err := consumeFixed64(b)
			if err != nil {
				return nil, err
			}
			req.Ping10086 = math.Float64frombits(v)
			b = b[m:]
		case 16:
			if err := expectWireType("StatRequest", fieldNum, wt, wireFixed64); err != nil {
				return nil, err
			}
			v, m, err := consumeFixed64(b)
			if err != nil {
				return nil, err
			}
			req.Time10010 = math.Float64frombits(v)
			b = b[m:]
		case 17:
			if err := expectWireType("StatRequest", fieldNum, wt, wireFixed64); err != nil {
				return nil, err
			}
			v, m, err := consumeFixed64(b)
			if err != nil {
				return nil, err
			}
			req.Time189 = math.Float64frombits(v)
			b = b[m:]
		case 18:
			if err := expectWireType("StatRequest", fieldNum, wt, wireFixed64); err != nil {
				return nil, err
			}
			v, m, err := consumeFixed64(b)
			if err != nil {
				return nil, err
			}
			req.Time10086 = math.Float64frombits(v)
			b = b[m:]
		case 19:
			if err := expectWireType("StatRequest", fieldNum, wt, wireVarint); err != nil {
				return nil, err
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			req.TCP = uint32(v)
			b = b[m:]
		case 20:
			if err := expectWireType("StatRequest", fieldNum, wt, wireVarint); err != nil {
				return nil, err
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			req.UDP = uint32(v)
			b = b[m:]
		case 21:
			if err := expectWireType("StatRequest", fieldNum, wt, wireVarint); err != nil {
				return nil, err
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			req.Process = uint32(v)
			b = b[m:]
		case 22:
			if err := expectWireType("StatRequest", fieldNum, wt, wireVarint); err != nil {
				return nil, err
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			req.Thread = uint32(v)
			b = b[m:]
		case 23:
			if err := expectWireType("StatRequest", fieldNum, wt, wireVarint); err != nil {
				return nil, err
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			req.NetworkRx = v
			b = b[m:]
		case 24:
			if err := expectWireType("StatRequest", fieldNum, wt, wireVarint); err != nil {
				return nil, err
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			req.NetworkTx = v
			b = b[m:]
		case 25:
			if err := expectWireType("StatRequest", fieldNum, wt, wireVarint); err != nil {
				return nil, err
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			req.NetworkIn = v
			b = b[m:]
		case 26:
			if err := expectWireType("StatRequest", fieldNum, wt, wireVarint); err != nil {
				return nil, err
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			req.NetworkOut = v
			b = b[m:]
		case 27:
			if err := expectWireType("StatRequest", fieldNum, wt, wireVarint); err != nil {
				return nil, err
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			req.LastNetworkIn = v
			b = b[m:]
		case 28:
			if err := expectWireType("StatRequest", fieldNum, wt, wireVarint); err != nil {
				return nil, err
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			req.LastNetworkOut = v
			b = b[m:]
		case 29:
			if err := expectWireType("StatRequest", fieldNum, wt, wireFixed64); err != nil {
				return nil, err
			}
			v, m, err := consumeFixed64(b)
			if err != nil {
				return nil, err
			}
			req.CPU = math.Float64frombits(v)
			b = b[m:]
		case 30:
			if err := expectWireType("StatRequest", fieldNum, wt, wireVarint); err != nil {
				return nil, err
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			req.MemoryTotal = v
			b = b[m:]
		case 31:
			if err := expectWireType("StatRequest", fieldNum, wt, wireVarint); err != nil {
				return nil, err
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			req.MemoryUsed = v
			b = b[m:]
		case 32:
			if err := expectWireType("StatRequest", fieldNum, wt, wireVarint); err != nil {
				return nil, err
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			req.SwapTotal = v
			b = b[m:]
		case 33:
			if err := expectWireType("StatRequest", fieldNum, wt, wireVarint); err != nil {
				return nil, err
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			req.SwapUsed = v
			b = b[m:]
		case 34:
			if err := expectWireType("StatRequest", fieldNum, wt, wireVarint); err != nil {
				return nil, err
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			req.HDDTotal = v
			b = b[m:]
		case 35:
			if err := expectWireType("StatRequest", fieldNum, wt, wireVarint); err != nil {
				return nil, err
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			req.HDDUsed = v
			b = b[m:]
		case 36:
			if err := expectWireType("StatRequest", fieldNum, wt, wireBytes); err != nil {
				return nil, err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return nil, err
			}
			req.Custom = &v
			b = b[m:]
		case 37:
			if err := expectWireType("StatRequest", fieldNum, wt, wireBytes); err != nil {
				return nil, err
			}
			sub, m, err := consumeBytes(b)
			if err != nil {
				return nil, err
			}
			if req.SysInfo == nil {
				req.SysInfo = &SysInfo{}
			}
			if err := mergeSysInfo(req.SysInfo, sub); err != nil {
				return nil, fmt.Errorf("StatRequest.sys_info: %w", err)
			}
			b = b[m:]
		case 38:
			if err := expectWireType("StatRequest", fieldNum, wt, wireBytes); err != nil {
				return nil, err
			}
			sub, m, err := consumeBytes(b)
			if err != nil {
				return nil, err
			}
			if req.IpInfo == nil {
				req.IpInfo = &IpInfo{}
			}
			if err := mergeIpInfo(req.IpInfo, sub); err != nil {
				return nil, fmt.Errorf("StatRequest.ip_info: %w", err)
			}
			b = b[m:]
		case 39:
			if err := expectWireType("StatRequest", fieldNum, wt, wireBytes); err != nil {
				return nil, err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return nil, err
			}
			req.GID = v
			b = b[m:]
		case 40:
			if err := expectWireType("StatRequest", fieldNum, wt, wireBytes); err != nil {
				return nil, err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return nil, err
			}
			req.Alias = v
			b = b[m:]
		case 41:
			if err := expectWireType("StatRequest", fieldNum, wt, wireVarint); err != nil {
				return nil, err
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			req.Weight = v
			b = b[m:]
		case 42:
			if err := expectWireType("StatRequest", fieldNum, wt, wireBytes); err != nil {
				return nil, err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return nil, err
			}
			req.Type = v
			b = b[m:]
		case 43:
			if err := expectWireType("StatRequest", fieldNum, wt, wireBytes); err != nil {
				return nil, err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return nil, err
			}
			req.Location = v
			b = b[m:]
		case 44:
			if err := expectWireType("StatRequest", fieldNum, wt, wireVarint); err != nil {
				return nil, err
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			req.Notify = v != 0
			b = b[m:]
		case 45:
			if err := expectWireType("StatRequest", fieldNum, wt, wireVarint); err != nil {
				return nil, err
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			req.SI = v != 0
			b = b[m:]
		case 46:
			if err := expectWireType("StatRequest", fieldNum, wt, wireBytes); err != nil {
				return nil, err
			}
			sub, m, err := consumeBytes(b)
			if err != nil {
				return nil, err
			}
			d, err := decodeDiskInfo(sub)
			if err != nil {
				return nil, fmt.Errorf("StatRequest.disks: %w", err)
			}
			req.Disks = append(req.Disks, d)
			b = b[m:]
		default:
			m, err := skipField(wt, b)
			if err != nil {
				return nil, err
			}
			b = b[m:]
		}
	}
	return req, nil
}

// DecodeResponse decodes Proto3 wire bytes into a Response.
func DecodeResponse(b []byte) (Response, error) {
	var resp Response
	for len(b) > 0 {
		fieldNum, wt, n, err := consumeTag(b)
		if err != nil {
			return Response{}, err
		}
		b = b[n:]

		switch fieldNum {
		case 1:
			if err := expectWireType("Response", fieldNum, wt, wireVarint); err != nil {
				return Response{}, err
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return Response{}, err
			}
			resp.Code = int32(v)
			b = b[m:]
		case 2:
			if err := expectWireType("Response", fieldNum, wt, wireBytes); err != nil {
				return Response{}, err
			}
			v, m, err := consumeString(b)
			if err != nil {
				return Response{}, err
			}
			resp.Message = v
			b = b[m:]
		default:
			m, err := skipField(wt, b)
			if err != nil {
				return Response{}, err
			}
			b = b[m:]
		}
	}
	return resp, nil
}
