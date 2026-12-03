package proto

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	cleaned := strings.ReplaceAll(s, " ", "")
	b, err := hex.DecodeString(cleaned)
	if err != nil {
		t.Fatalf("invalid test hex %q: %v", s, err)
	}
	return b
}

func strPtr(s string) *string { return &s }

func fullPopulatedStatRequest() *StatRequest {
	return &StatRequest{
		Name:           "mt7620-路由器-01",
		Version:        "1.8.1-go",
		LatestTS:       1733167200,
		Frame:          "data",
		Vnstat:         true,
		Online4:        true,
		Online6:        true,
		Uptime:         9876543210,
		Load1:          0.42,
		Load5:          1.25,
		Load15:         2.75,
		Ping10010:      0.5,
		Ping189:        1.25,
		Ping10086:      0.125,
		Time10010:      23.5,
		Time189:        31.75,
		Time10086:      19.125,
		TCP:            math.MaxUint32,
		UDP:            1024,
		Process:        128,
		Thread:         4096,
		NetworkRx:      123456789,
		NetworkTx:      987654321,
		NetworkIn:      math.MaxUint64,
		NetworkOut:     1 << 50,
		LastNetworkIn:  555555,
		LastNetworkOut: 666666,
		CPU:            37.5,
		MemoryTotal:    65536,
		MemoryUsed:     28160,
		SwapTotal:      32768,
		SwapUsed:       1024,
		HDDTotal:       16,
		HDDUsed:        9,
		Custom:         strPtr("custom-元数据"),
		SysInfo: &SysInfo{
			Name:          "mt7620-路由器-01",
			Version:       "1.8.1-go",
			OSName:        "OpenWrt",
			OSArch:        "mips",
			OSFamily:      "unix",
			OSRelease:     "23.05.3",
			KernelVersion: "5.15.150",
			CPUNum:        1,
			CPUBrand:      "MIPS 24KEc V5.0",
			CPUVenderID:   "MediaTek MT7620A",
			HostName:      "openwrt-ap",
		},
		IpInfo: &IpInfo{
			Query:      "203.0.113.42",
			Source:     "ip-api.com",
			Continent:  "Asia",
			Country:    "CN",
			RegionName: "Shanghai",
			City:       "Shanghai",
			ISP:        "ChinaNet",
			Org:        "China Telecom",
			AS:         "AS4134",
			ASName:     "CHINANET-BACKBONE",
			Lat:        31.2304,
			Lon:        121.4737,
			Timezone:   "Asia/Shanghai",
		},
		GID:      "router-group",
		Alias:    "卧室路由器",
		Weight:   100,
		Type:     "openwrt",
		Location: "CN",
		Notify:   true,
		SI:       true,
		Disks: []DiskInfo{
			{
				Name:       "/dev/mtdblock6",
				MountPoint: "/overlay",
				FileSystem: "jffs2",
				Total:      8388608,
				Used:       2097152,
				Free:       6291456,
			},
			{
				Name:       "/dev/sda1",
				MountPoint: "/mnt/usb",
				FileSystem: "ext4",
				Total:      32000000000,
				Used:       12000000000,
				Free:       20000000000,
			},
		},
	}
}

func TestAll45FieldsRoundTripAndSingleAllocSize(t *testing.T) {
	req := fullPopulatedStatRequest()
	expectedSize := sizeStatRequest(req)
	wire := EncodeStatRequest(req)

	if len(wire) != expectedSize {
		t.Fatalf("len(wire) = %d, sizeStatRequest = %d", len(wire), expectedSize)
	}
	if cap(wire) != expectedSize {
		t.Fatalf("cap(wire) = %d, want exact single-alloc capacity %d", cap(wire), expectedSize)
	}

	got, err := DecodeStatRequest(wire)
	if err != nil {
		t.Fatalf("DecodeStatRequest() error: %v", err)
	}
	if !reflect.DeepEqual(got, req) {
		t.Fatalf("round-trip mismatch:\ngot:  %+v\nwant: %+v", got, req)
	}

	// Mutating caller wire slice after decode must NOT mutate decoded Go strings.
	origName := got.Name
	origVender := got.SysInfo.CPUVenderID
	for i := range wire {
		wire[i] ^= 0xff
	}
	if got.Name != origName || got.SysInfo.CPUVenderID != origVender {
		t.Fatalf("decoded strings aliased mutated wire buffer: name=%q vender=%q", got.Name, got.SysInfo.CPUVenderID)
	}
}

func TestGoldenWireVectors(t *testing.T) {
	t.Run("V0_nil_and_empty", func(t *testing.T) {
		if b := EncodeStatRequest(nil); len(b) != 0 {
			t.Errorf("EncodeStatRequest(nil) = %x, want empty", b)
		}
		if b := EncodeStatRequest(&StatRequest{}); len(b) != 0 {
			t.Errorf("EncodeStatRequest(&StatRequest{}) = %x, want empty", b)
		}
		got, err := DecodeStatRequest(nil)
		if err != nil || !reflect.DeepEqual(got, &StatRequest{}) {
			t.Errorf("DecodeStatRequest(nil) = (%+v, %v)", got, err)
		}
		got2, err := DecodeStatRequest([]byte{})
		if err != nil || !reflect.DeepEqual(got2, &StatRequest{}) {
			t.Errorf("DecodeStatRequest([]) = (%+v, %v)", got2, err)
		}
	})

	statVectors := []struct {
		id  string
		req *StatRequest
		hex string
	}{
		{
			id:  "V1_name",
			req: &StatRequest{Name: "h1"},
			hex: "0a 02 68 31",
		},
		{
			id:  "V2_vnstat_skips_tag5",
			req: &StatRequest{Vnstat: true},
			hex: "30 01",
		},
		{
			id:  "V3_load1_fixed64_le",
			req: &StatRequest{Load1: 1.5},
			hex: "51 00 00 00 00 00 00 f8 3f",
		},
		{
			id:  "V4_time10010_two_byte_tag",
			req: &StatRequest{Time10010: 12.25},
			hex: "81 01 00 00 00 00 00 80 28 40",
		},
		{
			id:  "V5_tcp_two_byte_varint",
			req: &StatRequest{TCP: 150},
			hex: "98 01 96 01",
		},
		{
			id:  "V6_custom_explicit_empty",
			req: &StatRequest{Custom: strPtr("")},
			hex: "a2 02 00",
		},
		{
			id:  "V7_custom_nonempty",
			req: &StatRequest{Custom: strPtr("hi")},
			hex: "a2 02 02 68 69",
		},
		{
			id:  "V8_sysinfo_explicit_empty",
			req: &StatRequest{SysInfo: &SysInfo{}},
			hex: "aa 02 00",
		},
		{
			id: "V9_sysinfo_populated",
			req: &StatRequest{SysInfo: &SysInfo{
				Name:        "h1",
				OSName:      "linux",
				OSArch:      "mips",
				CPUNum:      1,
				CPUVenderID: "MT7620",
			}},
			hex: "aa 02 1b 0a 02 68 31 1a 05 6c 69 6e 75 78 22 04 6d 69 70 73 40 01 52 06 4d 54 37 36 32 30",
		},
		{
			id:  "V10_ipinfo_explicit_empty",
			req: &StatRequest{IpInfo: &IpInfo{}},
			hex: "b2 02 00",
		},
		{
			id: "V11_ipinfo_populated",
			req: &StatRequest{IpInfo: &IpInfo{
				Query: "1.2.3.4",
				AS:    "AS4134",
				Lat:   31.25,
				Lon:   121.5,
			}},
			hex: "b2 02 23 0a 07 31 2e 32 2e 33 2e 34 4a 06 41 53 34 31 33 34 59 00 00 00 00 00 40 3f 40 61 00 00 00 00 00 60 5e 40",
		},
		{
			id: "V12_disks_empty_and_populated",
			req: &StatRequest{Disks: []DiskInfo{
				{},
				{
					Name:       "/dev/mtdblock6",
					MountPoint: "/overlay",
					FileSystem: "jffs2",
					Total:      8388608,
					Used:       2097152,
					Free:       6291456,
				},
			}},
			hex: "f2 02 00 f2 02 30 0a 0e 2f 64 65 76 2f 6d 74 64 62 6c 6f 63 6b 36 12 08 2f 6f 76 65 72 6c 61 79 1a 05 6a 66 66 73 32 20 80 80 80 04 28 80 80 80 01 30 80 80 80 03",
		},
	}

	for _, tc := range statVectors {
		t.Run(tc.id, func(t *testing.T) {
			wantBytes := mustHex(t, tc.hex)
			gotBytes := EncodeStatRequest(tc.req)
			if !bytes.Equal(gotBytes, wantBytes) {
				t.Fatalf("EncodeStatRequest:\ngot:  % x\nwant: % x", gotBytes, wantBytes)
			}
			gotReq, err := DecodeStatRequest(wantBytes)
			if err != nil {
				t.Fatalf("DecodeStatRequest error: %v", err)
			}
			if !reflect.DeepEqual(gotReq, tc.req) {
				t.Fatalf("DecodeStatRequest:\ngot:  %+v\nwant: %+v", gotReq, tc.req)
			}
		})
	}

	respVectors := []struct {
		id   string
		resp Response
		hex  string
	}{
		{
			id:   "V13_response_ok",
			resp: Response{Code: 0, Message: "ok"},
			hex:  "12 02 6f 6b",
		},
		{
			id:   "V14_response_neg1_10byte_varint",
			resp: Response{Code: -1, Message: "err"},
			hex:  "08 ff ff ff ff ff ff ff ff ff 01 12 03 65 72 72",
		},
		{
			id:   "V15_response_min_int32",
			resp: Response{Code: math.MinInt32},
			hex:  "08 80 80 80 80 f8 ff ff ff ff 01",
		},
		{
			id:   "V16_response_max_int32",
			resp: Response{Code: math.MaxInt32},
			hex:  "08 ff ff ff ff 07",
		},
	}

	for _, tc := range respVectors {
		t.Run(tc.id, func(t *testing.T) {
			wantBytes := mustHex(t, tc.hex)
			gotBytes := EncodeResponse(tc.resp)
			if !bytes.Equal(gotBytes, wantBytes) {
				t.Fatalf("EncodeResponse:\ngot:  % x\nwant: % x", gotBytes, wantBytes)
			}
			gotResp, err := DecodeResponse(wantBytes)
			if err != nil {
				t.Fatalf("DecodeResponse error: %v", err)
			}
			if gotResp != tc.resp {
				t.Fatalf("DecodeResponse = %+v, want %+v", gotResp, tc.resp)
			}
		})
	}

	t.Run("V17_unknown_fields_interleaved", func(t *testing.T) {
		raw := mustHex(t, "0a 05 6e 6f 64 65 31 28 2a 99 06 00 00 00 00 00 00 0c 40 a2 06 06 73 6b 69 70 6d 65 ad 06 ef be ad de 98 01 07")
		got, err := DecodeStatRequest(raw)
		if err != nil {
			t.Fatalf("DecodeStatRequest error: %v", err)
		}
		want := &StatRequest{Name: "node1", TCP: 7}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	})

	t.Run("V18_sysinfo_proto3_merge", func(t *testing.T) {
		raw := mustHex(t, "aa 02 09 1a 05 6c 69 6e 75 78 40 02 aa 02 15 52 08 4d 65 64 69 61 54 65 6b 5a 09 6d 74 37 36 32 30 2d 61 70")
		got, err := DecodeStatRequest(raw)
		if err != nil {
			t.Fatalf("DecodeStatRequest error: %v", err)
		}
		want := &StatRequest{
			SysInfo: &SysInfo{
				OSName:      "linux",
				CPUNum:      2,
				CPUVenderID: "MediaTek",
				HostName:    "mt7620-ap",
			},
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	})
}

func TestAppendPrefixPreservation(t *testing.T) {
	prefix := []byte{0x00, 0x00, 0x00, 0x00, 0x05}

	req := &StatRequest{Name: "h1", TCP: 42}
	appended := AppendStatRequest(append([]byte(nil), prefix...), req)
	encoded := EncodeStatRequest(req)
	if !bytes.Equal(appended[:len(prefix)], prefix) {
		t.Fatalf("prefix corrupted: got %x, want %x", appended[:len(prefix)], prefix)
	}
	if !bytes.Equal(appended[len(prefix):], encoded) {
		t.Fatalf("payload mismatch: got %x, want %x", appended[len(prefix):], encoded)
	}

	nilAppended := AppendStatRequest(append([]byte(nil), prefix...), nil)
	if !bytes.Equal(nilAppended, prefix) {
		t.Fatalf("AppendStatRequest(prefix, nil) = %x, want %x", nilAppended, prefix)
	}

	resp := Response{Code: -1, Message: "fail"}
	respAppended := AppendResponse(append([]byte(nil), prefix...), resp)
	respEncoded := EncodeResponse(resp)
	if !bytes.Equal(respAppended[:len(prefix)], prefix) {
		t.Fatalf("response prefix corrupted: got %x, want %x", respAppended[:len(prefix)], prefix)
	}
	if !bytes.Equal(respAppended[len(prefix):], respEncoded) {
		t.Fatalf("response payload mismatch: got %x, want %x", respAppended[len(prefix):], respEncoded)
	}

	zeroRespAppended := AppendResponse(append([]byte(nil), prefix...), Response{})
	if !bytes.Equal(zeroRespAppended, prefix) {
		t.Fatalf("AppendResponse(prefix, zero) = %x, want %x", zeroRespAppended, prefix)
	}
}

func TestImplicitExplicitPresenceAndMergeSemantics(t *testing.T) {
	t.Run("negative_zero_omitted_on_encode_preserved_on_decode", func(t *testing.T) {
		negZero := math.Copysign(0, -1)
		if b := EncodeStatRequest(&StatRequest{Load1: negZero}); len(b) != 0 {
			t.Errorf("EncodeStatRequest(-0.0) = %x, want empty (matching prost)", b)
		}
		rawNegZero := mustHex(t, "51 00 00 00 00 00 00 00 80")
		got, err := DecodeStatRequest(rawNegZero)
		if err != nil {
			t.Fatalf("DecodeStatRequest(-0.0) error: %v", err)
		}
		if got.Load1 != 0 || !math.Signbit(got.Load1) {
			t.Errorf("Load1 = %v (signbit=%v), want -0.0", got.Load1, math.Signbit(got.Load1))
		}
	})

	t.Run("non_canonical_bool_varint_and_last_one_wins", func(t *testing.T) {
		got, err := DecodeStatRequest(mustHex(t, "30 02"))
		if err != nil || !got.Vnstat {
			t.Errorf("DecodeStatRequest(30 02) = (%+v, %v), want Vnstat=true", got, err)
		}
		got2, err := DecodeStatRequest(mustHex(t, "30 01 30 00"))
		if err != nil || got2.Vnstat {
			t.Errorf("DecodeStatRequest(30 01 30 00) = (%+v, %v), want Vnstat=false", got2, err)
		}
	})

	t.Run("ipinfo_proto3_merge_across_two_chunks", func(t *testing.T) {
		chunk1 := EncodeStatRequest(&StatRequest{
			IpInfo: &IpInfo{Query: "1.2.3.4", Lat: 31.25},
		})
		chunk2 := EncodeStatRequest(&StatRequest{
			IpInfo: &IpInfo{AS: "AS4134", Lon: 121.5, Timezone: "Asia/Shanghai"},
		})
		combined := append(chunk1, chunk2...)
		got, err := DecodeStatRequest(combined)
		if err != nil {
			t.Fatalf("DecodeStatRequest merged IpInfo error: %v", err)
		}
		want := &IpInfo{
			Query:    "1.2.3.4",
			AS:       "AS4134",
			Lat:      31.25,
			Lon:      121.5,
			Timezone: "Asia/Shanghai",
		}
		if !reflect.DeepEqual(got.IpInfo, want) {
			t.Fatalf("merged IpInfo = %+v, want %+v", got.IpInfo, want)
		}
	})

	t.Run("raw_nan_inf_wire_roundtrip", func(t *testing.T) {
		req := &StatRequest{
			Load1:  math.NaN(),
			Load5:  math.Inf(1),
			Load15: math.Inf(-1),
			IpInfo: &IpInfo{Lat: math.NaN(), Lon: math.Inf(-1)},
		}
		wire := EncodeStatRequest(req)
		got, err := DecodeStatRequest(wire)
		if err != nil {
			t.Fatalf("DecodeStatRequest error: %v", err)
		}
		if !math.IsNaN(got.Load1) || !math.IsInf(got.Load5, 1) || !math.IsInf(got.Load15, -1) {
			t.Errorf("top-level non-finite mismatch: %v %v %v", got.Load1, got.Load5, got.Load15)
		}
		if got.IpInfo == nil || !math.IsNaN(got.IpInfo.Lat) || !math.IsInf(got.IpInfo.Lon, -1) {
			t.Errorf("IpInfo non-finite mismatch: %+v", got.IpInfo)
		}
	})

	t.Run("empty_response_roundtrip", func(t *testing.T) {
		if b := EncodeResponse(Response{}); len(b) != 0 {
			t.Errorf("EncodeResponse(zero) = %x, want empty", b)
		}
		got, err := DecodeResponse(nil)
		if err != nil || got != (Response{}) {
			t.Errorf("DecodeResponse(nil) = (%+v, %v)", got, err)
		}
	})
}

func TestMalformedWireVectors(t *testing.T) {
	statCases := []struct {
		id      string
		hex     string
		wantErr error
	}{
		{"M01_field_num_0_varint", "00 01", ErrInvalidFieldNumber},
		{"M02_field_num_0_bytes", "02 00", ErrInvalidFieldNumber},
		{"M03_key_gt_max_uint32", "80 80 80 80 10", ErrInvalidFieldNumber},
		{"M04_wire_type_3_sgroup", "0b", ErrInvalidWireType},
		{"M05_wire_type_4_egroup", "0c", ErrInvalidWireType},
		{"M06_wire_type_6", "0e", ErrInvalidWireType},
		{"M07_wire_type_7", "0f", ErrInvalidWireType},
		{"M08_varint_11_bytes", "18 80 80 80 80 80 80 80 80 80 80 01", ErrVarintOverflow},
		{"M09_varint_10th_byte_02", "18 80 80 80 80 80 80 80 80 80 02", ErrVarintOverflow},
		{"M10_truncated_tag_varint", "81", ErrTruncated},
		{"M11_truncated_val_varint", "18 80", ErrTruncated},
		{"M12_truncated_fixed64", "51 01 02 03", ErrTruncated},
		{"M13_truncated_unknown_fixed32", "9d 06 01 02", ErrTruncated},
		{"M14_truncated_string", "0a 05 61 62", ErrTruncated},
		{"M15_32bit_int_sign_overflow_bomb", "0a 80 80 80 80 08", ErrTruncated},
		{"M16_len_max_uint32", "0a ff ff ff ff 0f", ErrTruncated},
		{"M17_len_max_uint64", "0a ff ff ff ff ff ff ff ff ff 01", ErrTruncated},
		{"M18_wrong_wt_name", "08 01", ErrUnexpectedWireType},
		{"M19_wrong_wt_load1", "50 01", ErrUnexpectedWireType},
		{"M20_wrong_wt_tcp", "9a 01 00", ErrUnexpectedWireType},
		{"M21_wrong_wt_sysinfo", "a8 02 01", ErrUnexpectedWireType},
		{"M22_wrong_wt_disks", "f0 02 01", ErrUnexpectedWireType},
		{"M23_corrupt_nested_sysinfo", "aa 02 02 0a 05", ErrTruncated},
		{"M24_corrupt_nested_ipinfo", "b2 02 03 59 01 02", ErrTruncated},
		{"M25_corrupt_nested_diskinfo", "f2 02 02 20 80", ErrTruncated},
	}

	for _, tc := range statCases {
		t.Run(tc.id, func(t *testing.T) {
			raw := mustHex(t, tc.hex)
			got, err := DecodeStatRequest(raw)
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("DecodeStatRequest(%s) = (%+v, %v), want errors.Is(_, %v)", tc.hex, got, err, tc.wantErr)
			}
		})
	}

	respCases := []struct {
		id      string
		hex     string
		wantErr error
	}{
		{"M26_resp_wrong_wt_code", "0a 00", ErrUnexpectedWireType},
		{"M27_resp_wrong_wt_message", "10 01", ErrUnexpectedWireType},
		{"M28_resp_truncated_message", "12 04 6f 6b", ErrTruncated},
	}

	for _, tc := range respCases {
		t.Run(tc.id, func(t *testing.T) {
			raw := mustHex(t, tc.hex)
			got, err := DecodeResponse(raw)
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("DecodeResponse(%s) = (%+v, %v), want errors.Is(_, %v)", tc.hex, got, err, tc.wantErr)
			}
		})
	}
}

func TestTruncationFuzzLoop(t *testing.T) {
	wire := EncodeStatRequest(fullPopulatedStatRequest())
	for i := 0; i < len(wire); i++ {
		_, _ = DecodeStatRequest(wire[:i])
	}

	respWire := EncodeResponse(Response{Code: -42, Message: "error-details"})
	for i := 0; i < len(respWire); i++ {
		_, _ = DecodeResponse(respWire[:i])
	}
}

func TestMarshalStatRequestJSONStrictAllFields(t *testing.T) {
	t.Run("nil_returns_sentinel_error", func(t *testing.T) {
		b, err := MarshalStatRequestJSON(nil)
		if !errors.Is(err, ErrNilStatRequest) || b != nil {
			t.Fatalf("MarshalStatRequestJSON(nil) = (%s, %v), want (nil, ErrNilStatRequest)", b, err)
		}
	})

	t.Run("zero_stat_request_emits_all_45_keys_and_empty_disks_array", func(t *testing.T) {
		b, err := MarshalStatRequestJSON(&StatRequest{})
		if err != nil {
			t.Fatalf("MarshalStatRequestJSON error: %v", err)
		}

		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatalf("json.Unmarshal error: %v", err)
		}

		expectedKeys := []string{
			"name", "version", "latest_ts", "frame", "vnstat", "online4", "online6",
			"uptime", "load_1", "load_5", "load_15",
			"ping_10010", "ping_189", "ping_10086",
			"time_10010", "time_189", "time_10086",
			"tcp", "udp", "process", "thread",
			"network_rx", "network_tx", "network_in", "network_out",
			"last_network_in", "last_network_out",
			"cpu", "memory_total", "memory_used", "swap_total", "swap_used",
			"hdd_total", "hdd_used",
			"custom", "sys_info", "ip_info",
			"gid", "alias", "weight", "type", "location", "notify", "si", "disks",
		}
		if len(m) != 45 || len(expectedKeys) != 45 {
			t.Fatalf("top-level key count = %d, want 45 (keys: %v)", len(m), m)
		}
		for _, k := range expectedKeys {
			if _, ok := m[k]; !ok {
				t.Errorf("missing required top-level JSON key %q", k)
			}
		}

		for _, boolKey := range []string{"online4", "online6", "notify", "si", "vnstat"} {
			if v, ok := m[boolKey].(bool); !ok || v {
				t.Errorf("key %q = %#v, want false", boolKey, m[boolKey])
			}
		}
		for _, nullKey := range []string{"custom", "sys_info", "ip_info"} {
			if m[nullKey] != nil {
				t.Errorf("key %q = %#v, want nil (JSON null)", nullKey, m[nullKey])
			}
		}
		disks, ok := m["disks"].([]any)
		if !ok || disks == nil || len(disks) != 0 {
			t.Errorf("disks = %#v, want non-nil empty JSON array []", m["disks"])
		}
	})

	t.Run("zero_submessages_emit_all_11_13_6_keys_and_cpu_vender_id", func(t *testing.T) {
		req := &StatRequest{
			Custom:  strPtr(""),
			SysInfo: &SysInfo{},
			IpInfo:  &IpInfo{},
			Disks:   []DiskInfo{{}},
		}
		b, err := MarshalStatRequestJSON(req)
		if err != nil {
			t.Fatalf("MarshalStatRequestJSON error: %v", err)
		}

		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatalf("json.Unmarshal error: %v", err)
		}

		if s, ok := m["custom"].(string); !ok || s != "" {
			t.Errorf("custom = %#v, want empty string", m["custom"])
		}

		sysMap, ok := m["sys_info"].(map[string]any)
		if !ok {
			t.Fatalf("sys_info = %#v, want object", m["sys_info"])
		}
		sysKeys := []string{
			"name", "version", "os_name", "os_arch", "os_family", "os_release",
			"kernel_version", "cpu_num", "cpu_brand", "cpu_vender_id", "host_name",
		}
		if len(sysMap) != 11 {
			t.Errorf("sys_info key count = %d, want 11", len(sysMap))
		}
		for _, k := range sysKeys {
			if _, exists := sysMap[k]; !exists {
				t.Errorf("sys_info missing key %q", k)
			}
		}
		if _, wrong := sysMap["cpu_vendor_id"]; wrong {
			t.Error("sys_info must NOT contain misspelled key cpu_vendor_id")
		}

		ipMap, ok := m["ip_info"].(map[string]any)
		if !ok {
			t.Fatalf("ip_info = %#v, want object", m["ip_info"])
		}
		ipKeys := []string{
			"query", "source", "continent", "country", "region_name", "city",
			"isp", "org", "as", "asname", "lat", "lon", "timezone",
		}
		if len(ipMap) != 13 {
			t.Errorf("ip_info key count = %d, want 13", len(ipMap))
		}
		for _, k := range ipKeys {
			if _, exists := ipMap[k]; !exists {
				t.Errorf("ip_info missing key %q", k)
			}
		}

		disksArr, ok := m["disks"].([]any)
		if !ok || len(disksArr) != 1 {
			t.Fatalf("disks = %#v, want 1-element array", m["disks"])
		}
		diskMap, ok := disksArr[0].(map[string]any)
		if !ok {
			t.Fatalf("disks[0] = %#v, want object", disksArr[0])
		}
		diskKeys := []string{"name", "mount_point", "file_system", "total", "used", "free"}
		if len(diskMap) != 6 {
			t.Errorf("disks[0] key count = %d, want 6", len(diskMap))
		}
		for _, k := range diskKeys {
			if _, exists := diskMap[k]; !exists {
				t.Errorf("disks[0] missing key %q", k)
			}
		}
	})

	t.Run("sanitizes_all_12_floats_without_mutating_caller", func(t *testing.T) {
		negZero := math.Copysign(0, -1)
		req := &StatRequest{
			Name:      "sanitize-test",
			Load1:     math.NaN(),
			Load5:     math.Inf(1),
			Load15:    math.Inf(-1),
			Ping10010: math.NaN(),
			Ping189:   math.Inf(1),
			Ping10086: math.Inf(-1),
			Time10010: math.NaN(),
			Time189:   math.Inf(1),
			Time10086: math.Inf(-1),
			CPU:       negZero,
			IpInfo: &IpInfo{
				Lat: math.NaN(),
				Lon: math.Inf(1),
			},
			Disks: nil,
		}

		b, err := MarshalStatRequestJSON(req)
		if err != nil {
			t.Fatalf("MarshalStatRequestJSON failed on non-finite floats: %v", err)
		}
		if bytes.Contains(b, []byte("-0")) {
			t.Errorf("JSON output must not contain -0: %s", b)
		}

		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatalf("json.Unmarshal error: %v", err)
		}
		for _, k := range []string{
			"load_1", "load_5", "load_15",
			"ping_10010", "ping_189", "ping_10086",
			"time_10010", "time_189", "time_10086",
			"cpu",
		} {
			if v, ok := m[k].(float64); !ok || v != 0 {
				t.Errorf("sanitized JSON key %q = %#v, want 0", k, m[k])
			}
		}
		ipMap := m["ip_info"].(map[string]any)
		if ipMap["lat"].(float64) != 0 || ipMap["lon"].(float64) != 0 {
			t.Errorf("sanitized ip_info lat/lon = (%v, %v), want (0, 0)", ipMap["lat"], ipMap["lon"])
		}

		// Assert caller structs were NEVER mutated.
		if !math.IsNaN(req.Load1) || !math.IsInf(req.Load5, 1) || !math.IsInf(req.Load15, -1) {
			t.Error("caller Load* fields were mutated")
		}
		if !math.IsNaN(req.Ping10010) || !math.IsInf(req.Ping189, 1) || !math.IsInf(req.Ping10086, -1) {
			t.Error("caller Ping* fields were mutated")
		}
		if !math.IsNaN(req.Time10010) || !math.IsInf(req.Time189, 1) || !math.IsInf(req.Time10086, -1) {
			t.Error("caller Time* fields were mutated")
		}
		if !math.Signbit(req.CPU) {
			t.Error("caller CPU (-0.0) was mutated")
		}
		if !math.IsNaN(req.IpInfo.Lat) || !math.IsInf(req.IpInfo.Lon, 1) {
			t.Error("caller req.IpInfo Lat/Lon fields were mutated")
		}
		if req.Disks != nil {
			t.Error("caller req.Disks (nil) was mutated")
		}
	})
}

func TestProtoUTF8SanitizationAndDecodeRejection(t *testing.T) {
	t.Parallel()

	bad := "router-\xff\xfe-node"
	wantSanitized := "router-\uFFFD-node"

	t.Run("encode_sanitizes_all_string_fields_with_exact_allocation", func(t *testing.T) {
		customBad := bad
		req := &StatRequest{
			Name:     bad,
			Version:  bad,
			Frame:    bad,
			Custom:   &customBad,
			GID:      bad,
			Alias:    bad,
			Type:     bad,
			Location: bad,
			SysInfo: &SysInfo{
				Name:          bad,
				Version:       bad,
				OSName:        bad,
				OSArch:        bad,
				OSFamily:      bad,
				OSRelease:     bad,
				KernelVersion: bad,
				CPUNum:        2,
				CPUBrand:      bad,
				CPUVenderID:   bad,
				HostName:      bad,
			},
			IpInfo: &IpInfo{
				Query:      bad,
				Source:     bad,
				Continent:  bad,
				Country:    bad,
				RegionName: bad,
				City:       bad,
				ISP:        bad,
				Org:        bad,
				AS:         bad,
				ASName:     bad,
				Lat:        31.2,
				Lon:        121.4,
				Timezone:   bad,
			},
			Disks: []DiskInfo{
				{
					Name:       "/dev/sda1\xff",
					MountPoint: "/mnt/usb\xff\xfedata",
					FileSystem: "vfat\x80",
					Total:      1024,
					Used:       512,
					Free:       512,
				},
			},
		}

		wire := EncodeStatRequest(req)
		if cap(wire) != len(wire) {
			t.Fatalf("EncodeStatRequest allocation mismatch: len=%d cap=%d", len(wire), cap(wire))
		}
		dec, err := DecodeStatRequest(wire)
		if err != nil {
			t.Fatalf("DecodeStatRequest failed on sanitized wire: %v", err)
		}
		for label, got := range map[string]string{
			"Name":                  dec.Name,
			"Version":               dec.Version,
			"Frame":                 dec.Frame,
			"Custom":                *dec.Custom,
			"GID":                   dec.GID,
			"Alias":                 dec.Alias,
			"Type":                  dec.Type,
			"Location":              dec.Location,
			"SysInfo.Name":          dec.SysInfo.Name,
			"SysInfo.HostName":      dec.SysInfo.HostName,
			"SysInfo.CPUVenderID":   dec.SysInfo.CPUVenderID,
			"IpInfo.Query":          dec.IpInfo.Query,
			"IpInfo.Timezone":       dec.IpInfo.Timezone,
			"Disks[0].MountPoint":   dec.Disks[0].MountPoint,
			"Disks[0].Name":         dec.Disks[0].Name,
			"Disks[0].FileSystem":   dec.Disks[0].FileSystem,
		} {
			if !utf8.ValidString(got) {
				t.Errorf("%s is not valid UTF-8: %q", label, got)
			}
		}
		if dec.Name != wantSanitized || dec.Alias != wantSanitized || *dec.Custom != wantSanitized {
			t.Errorf("sanitized values mismatch: name=%q alias=%q custom=%q", dec.Name, dec.Alias, *dec.Custom)
		}
		if dec.Disks[0].MountPoint != "/mnt/usb\uFFFDdata" {
			t.Errorf("Disks[0].MountPoint = %q, want %q", dec.Disks[0].MountPoint, "/mnt/usb\uFFFDdata")
		}

		// Response encoding also sanitizes invalid UTF-8 with exact allocation.
		respWire := EncodeResponse(Response{Code: 1, Message: bad})
		if cap(respWire) != len(respWire) {
			t.Fatalf("EncodeResponse allocation mismatch: len=%d cap=%d", len(respWire), cap(respWire))
		}
		decResp, err := DecodeResponse(respWire)
		if err != nil {
			t.Fatalf("DecodeResponse failed on sanitized wire: %v", err)
		}
		if decResp.Message != wantSanitized {
			t.Errorf("Response.Message = %q, want %q", decResp.Message, wantSanitized)
		}
	})

	t.Run("decode_rejects_raw_invalid_utf8_wire_bytes", func(t *testing.T) {
		rawBadBytes := []byte{0xff, 0xfe}
		mkLenField := func(fieldNum uint32, payload []byte) []byte {
			var out []byte
			out = appendTag(out, fieldNum, wireBytes)
			out = binary.AppendUvarint(out, uint64(len(payload)))
			return append(out, payload...)
		}

		cases := []struct {
			name string
			wire []byte
		}{
			{"StatRequest.Name", mkLenField(1, rawBadBytes)},
			{"StatRequest.Custom", mkLenField(36, rawBadBytes)},
			{"StatRequest.Alias", mkLenField(40, rawBadBytes)},
			{"SysInfo.Name", mkLenField(37, mkLenField(1, rawBadBytes))},
			{"IpInfo.Query", mkLenField(38, mkLenField(1, rawBadBytes))},
			{"DiskInfo.MountPoint", mkLenField(46, mkLenField(2, rawBadBytes))},
		}
		for _, tc := range cases {
			if _, err := DecodeStatRequest(tc.wire); !errors.Is(err, ErrInvalidUTF8) {
				t.Errorf("%s: DecodeStatRequest err = %v, want ErrInvalidUTF8", tc.name, err)
			}
		}

		respBad := mkLenField(2, rawBadBytes)
		if _, err := DecodeResponse(respBad); !errors.Is(err, ErrInvalidUTF8) {
			t.Errorf("Response.Message: DecodeResponse err = %v, want ErrInvalidUTF8", err)
		}
	})
}

func TestMarshalStatRequestJSONFiniteNonZeroFloats(t *testing.T) {
	t.Parallel()

	req := &StatRequest{
		Name:      "float-node",
		Load1:     1.25,
		Load5:     2.5,
		Load15:    3.75,
		Ping10010: 4.5,
		Ping189:   5.5,
		Ping10086: 6.5,
		Time10010: 12.25,
		Time189:   24.5,
		Time10086: 36.75,
		CPU:       42.5,
		IpInfo: &IpInfo{
			Query: "203.0.113.42",
			Lat:   -33.8688,
			Lon:   151.2093,
		},
	}

	b, err := MarshalStatRequestJSON(req)
	if err != nil {
		t.Fatalf("MarshalStatRequestJSON error: %v", err)
	}

	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("json.Unmarshal error: %v", err)
	}
	wantFloats := map[string]float64{
		"load_1":     1.25,
		"load_5":     2.5,
		"load_15":    3.75,
		"ping_10010": 4.5,
		"ping_189":   5.5,
		"ping_10086": 6.5,
		"time_10010": 12.25,
		"time_189":   24.5,
		"time_10086": 36.75,
		"cpu":        42.5,
	}
	for k, want := range wantFloats {
		if got, ok := m[k].(float64); !ok || got != want {
			t.Errorf("JSON[%q] = %#v, want %v", k, m[k], want)
		}
	}
	ipMap := m["ip_info"].(map[string]any)
	if ipMap["lat"].(float64) != -33.8688 || ipMap["lon"].(float64) != 151.2093 {
		t.Errorf("ip_info lat/lon = (%v, %v), want (-33.8688, 151.2093)", ipMap["lat"], ipMap["lon"])
	}
}

func TestDecodeNestedUnknownFieldsAndErrorPaths(t *testing.T) {
	t.Parallel()

	mkUnknownAllWireTypes := func(baseField uint32) []byte {
		var b []byte
		b = appendTag(b, baseField, wireVarint)
		b = binary.AppendUvarint(b, 42)
		b = appendTag(b, baseField+1, wireFixed64)
		b = binary.LittleEndian.AppendUint64(b, 0x0102030405060708)
		b = appendTag(b, baseField+2, wireBytes)
		b = binary.AppendUvarint(b, 3)
		b = append(b, 'a', 'b', 'c')
		b = appendTag(b, baseField+3, wireFixed32)
		b = binary.LittleEndian.AppendUint32(b, 0x11223344)
		return b
	}

	mkLenField := func(fieldNum uint32, payload []byte) []byte {
		var b []byte
		b = appendTag(b, fieldNum, wireBytes)
		b = binary.AppendUvarint(b, uint64(len(payload)))
		return append(b, payload...)
	}

	t.Run("unknown_fields_skipped_in_nested_and_response", func(t *testing.T) {
		sysPayload := append(appendStringField(nil, 1, "host-a"), mkUnknownAllWireTypes(90)...)
		sysPayload = appendStringField(sysPayload, 11, "hn-a")

		ipPayload := append(appendStringField(nil, 1, "1.2.3.4"), mkUnknownAllWireTypes(90)...)
		ipPayload = appendStringField(ipPayload, 13, "UTC")

		diskPayload := append(appendStringField(nil, 1, "/dev/sda1"), mkUnknownAllWireTypes(90)...)
		diskPayload = appendUint64Field(diskPayload, 6, 4096)

		var reqWire []byte
		reqWire = appendStringField(reqWire, 1, "n1")
		reqWire = append(reqWire, mkLenField(37, sysPayload)...)
		reqWire = append(reqWire, mkLenField(38, ipPayload)...)
		reqWire = append(reqWire, mkLenField(46, diskPayload)...)

		dec, err := DecodeStatRequest(reqWire)
		if err != nil {
			t.Fatalf("DecodeStatRequest with nested unknown fields: %v", err)
		}
		if dec.SysInfo == nil || dec.SysInfo.Name != "host-a" || dec.SysInfo.HostName != "hn-a" {
			t.Errorf("SysInfo mismatch: %+v", dec.SysInfo)
		}
		if dec.IpInfo == nil || dec.IpInfo.Query != "1.2.3.4" || dec.IpInfo.Timezone != "UTC" {
			t.Errorf("IpInfo mismatch: %+v", dec.IpInfo)
		}
		if len(dec.Disks) != 1 || dec.Disks[0].Name != "/dev/sda1" || dec.Disks[0].Free != 4096 {
			t.Errorf("Disks mismatch: %+v", dec.Disks)
		}

		respWire := append(appendInt32Field(nil, 1, 7), mkUnknownAllWireTypes(90)...)
		respWire = appendStringField(respWire, 2, "ok")
		resp, err := DecodeResponse(respWire)
		if err != nil {
			t.Fatalf("DecodeResponse with unknown fields: %v", err)
		}
		if resp.Code != 7 || resp.Message != "ok" {
			t.Errorf("Response mismatch: %+v", resp)
		}
	})

	t.Run("skipField_error_branches", func(t *testing.T) {
		if _, err := skipField(wireFixed64, []byte{1, 2, 3}); !errors.Is(err, ErrTruncated) {
			t.Errorf("skipField(fixed64, short) = %v, want ErrTruncated", err)
		}
		if _, err := skipField(wireFixed32, []byte{1, 2}); !errors.Is(err, ErrTruncated) {
			t.Errorf("skipField(fixed32, short) = %v, want ErrTruncated", err)
		}
		if _, err := skipField(3, []byte{1, 2, 3, 4}); !errors.Is(err, ErrInvalidWireType) {
			t.Errorf("skipField(invalid wt=3) = %v, want ErrInvalidWireType", err)
		}
	})

	t.Run("nested_wrong_wire_type_and_truncation_every_tag", func(t *testing.T) {
		// SysInfo tags 1..11 (tag 8 is varint, others are bytes).
		for tag := uint32(1); tag <= 11; tag++ {
			expectedWT := wireBytes
			wrongWT := wireVarint
			if tag == 8 {
				expectedWT = wireVarint
				wrongWT = wireBytes
			}
			badWT := appendTag(nil, tag, wrongWT)
			badWT = append(badWT, 0)
			if err := mergeSysInfo(&SysInfo{}, badWT); !errors.Is(err, ErrUnexpectedWireType) {
				t.Errorf("SysInfo tag %d wrong wt err=%v, want ErrUnexpectedWireType", tag, err)
			}
			trunc := appendTag(nil, tag, expectedWT)
			if err := mergeSysInfo(&SysInfo{}, trunc); !errors.Is(err, ErrTruncated) {
				t.Errorf("SysInfo tag %d truncated err=%v, want ErrTruncated", tag, err)
			}
		}
		// SysInfo bad tag & truncated unknown field.
		if err := mergeSysInfo(&SysInfo{}, []byte{0x00}); !errors.Is(err, ErrInvalidFieldNumber) {
			t.Errorf("SysInfo tag 0 err=%v", err)
		}
		if err := mergeSysInfo(&SysInfo{}, appendTag(nil, 99, wireFixed64)); !errors.Is(err, ErrTruncated) {
			t.Errorf("SysInfo truncated unknown err=%v", err)
		}

		// IpInfo tags 1..13 (tags 11,12 are fixed64, others are bytes).
		for tag := uint32(1); tag <= 13; tag++ {
			expectedWT := wireBytes
			wrongWT := wireVarint
			if tag == 11 || tag == 12 {
				expectedWT = wireFixed64
				wrongWT = wireVarint
			}
			badWT := appendTag(nil, tag, wrongWT)
			badWT = append(badWT, 0)
			if err := mergeIpInfo(&IpInfo{}, badWT); !errors.Is(err, ErrUnexpectedWireType) {
				t.Errorf("IpInfo tag %d wrong wt err=%v, want ErrUnexpectedWireType", tag, err)
			}
			trunc := appendTag(nil, tag, expectedWT)
			if err := mergeIpInfo(&IpInfo{}, trunc); !errors.Is(err, ErrTruncated) {
				t.Errorf("IpInfo tag %d truncated err=%v, want ErrTruncated", tag, err)
			}
		}
		if err := mergeIpInfo(&IpInfo{}, []byte{0x00}); !errors.Is(err, ErrInvalidFieldNumber) {
			t.Errorf("IpInfo tag 0 err=%v", err)
		}
		if err := mergeIpInfo(&IpInfo{}, appendTag(nil, 99, wireFixed32)); !errors.Is(err, ErrTruncated) {
			t.Errorf("IpInfo truncated unknown err=%v", err)
		}

		// DiskInfo tags 1..6 (tags 1..3 bytes, 4..6 varint).
		for tag := uint32(1); tag <= 6; tag++ {
			expectedWT := wireBytes
			wrongWT := wireVarint
			if tag >= 4 {
				expectedWT = wireVarint
				wrongWT = wireBytes
			}
			badWT := appendTag(nil, tag, wrongWT)
			badWT = append(badWT, 0)
			if _, err := decodeDiskInfo(badWT); !errors.Is(err, ErrUnexpectedWireType) {
				t.Errorf("DiskInfo tag %d wrong wt err=%v, want ErrUnexpectedWireType", tag, err)
			}
			trunc := appendTag(nil, tag, expectedWT)
			if _, err := decodeDiskInfo(trunc); !errors.Is(err, ErrTruncated) {
				t.Errorf("DiskInfo tag %d truncated err=%v, want ErrTruncated", tag, err)
			}
		}
		if _, err := decodeDiskInfo([]byte{0x00}); !errors.Is(err, ErrInvalidFieldNumber) {
			t.Errorf("DiskInfo tag 0 err=%v", err)
		}
		if _, err := decodeDiskInfo(appendTag(nil, 99, wireBytes)); !errors.Is(err, ErrTruncated) {
			t.Errorf("DiskInfo truncated unknown err=%v", err)
		}

		// Response bad tag, wrong wire types, truncation, and truncated unknown field.
		if _, err := DecodeResponse([]byte{0x00}); !errors.Is(err, ErrInvalidFieldNumber) {
			t.Errorf("Response tag 0 err=%v", err)
		}
		if _, err := DecodeResponse(append(appendTag(nil, 1, wireBytes), 0)); !errors.Is(err, ErrUnexpectedWireType) {
			t.Errorf("Response tag 1 wrong wt err=%v", err)
		}
		if _, err := DecodeResponse(appendTag(nil, 1, wireVarint)); !errors.Is(err, ErrTruncated) {
			t.Errorf("Response tag 1 truncated err=%v", err)
		}
		if _, err := DecodeResponse(append(appendTag(nil, 2, wireVarint), 0)); !errors.Is(err, ErrUnexpectedWireType) {
			t.Errorf("Response tag 2 wrong wt err=%v", err)
		}
		if _, err := DecodeResponse(appendTag(nil, 2, wireBytes)); !errors.Is(err, ErrTruncated) {
			t.Errorf("Response tag 2 truncated err=%v", err)
		}
		if _, err := DecodeResponse(appendTag(nil, 99, wireFixed64)); !errors.Is(err, ErrTruncated) {
			t.Errorf("Response truncated unknown err=%v", err)
		}

		// DecodeStatRequest error propagation from nested messages.
		if _, err := DecodeStatRequest(mkLenField(37, []byte{0x00})); !errors.Is(err, ErrInvalidFieldNumber) {
			t.Errorf("DecodeStatRequest bad SysInfo err=%v", err)
		}
		if _, err := DecodeStatRequest(mkLenField(38, []byte{0x00})); !errors.Is(err, ErrInvalidFieldNumber) {
			t.Errorf("DecodeStatRequest bad IpInfo err=%v", err)
		}
		if _, err := DecodeStatRequest(mkLenField(46, []byte{0x00})); !errors.Is(err, ErrInvalidFieldNumber) {
			t.Errorf("DecodeStatRequest bad DiskInfo err=%v", err)
		}
	})
}
