package proto

// StatRequest mirrors server_status.StatRequest in common/proto/server_status.proto.
// Protobuf tag 5 is intentionally unused upstream; tags span 1..4 and 6..46 (45 fields).
// Zero omitempty tags are used so JSON marshaling always emits all fields required by HostStat.
type StatRequest struct {
	Name           string     `json:"name"`             // tag 1
	Version        string     `json:"version"`          // tag 2
	LatestTS       uint64     `json:"latest_ts"`        // tag 3
	Frame          string     `json:"frame"`            // tag 4
	Vnstat         bool       `json:"vnstat"`           // tag 6
	Online4        bool       `json:"online4"`          // tag 7
	Online6        bool       `json:"online6"`          // tag 8
	Uptime         uint64     `json:"uptime"`           // tag 9
	Load1          float64    `json:"load_1"`           // tag 10
	Load5          float64    `json:"load_5"`           // tag 11
	Load15         float64    `json:"load_15"`          // tag 12
	Ping10010      float64    `json:"ping_10010"`       // tag 13
	Ping189        float64    `json:"ping_189"`         // tag 14
	Ping10086      float64    `json:"ping_10086"`       // tag 15
	Time10010      float64    `json:"time_10010"`       // tag 16
	Time189        float64    `json:"time_189"`         // tag 17
	Time10086      float64    `json:"time_10086"`       // tag 18
	TCP            uint32     `json:"tcp"`              // tag 19
	UDP            uint32     `json:"udp"`              // tag 20
	Process        uint32     `json:"process"`          // tag 21
	Thread         uint32     `json:"thread"`           // tag 22
	NetworkRx      uint64     `json:"network_rx"`       // tag 23
	NetworkTx      uint64     `json:"network_tx"`       // tag 24
	NetworkIn      uint64     `json:"network_in"`       // tag 25
	NetworkOut     uint64     `json:"network_out"`      // tag 26
	LastNetworkIn  uint64     `json:"last_network_in"`  // tag 27
	LastNetworkOut uint64     `json:"last_network_out"` // tag 28
	CPU            float64    `json:"cpu"`              // tag 29
	MemoryTotal    uint64     `json:"memory_total"`     // tag 30
	MemoryUsed     uint64     `json:"memory_used"`      // tag 31
	SwapTotal      uint64     `json:"swap_total"`       // tag 32
	SwapUsed       uint64     `json:"swap_used"`        // tag 33
	HDDTotal       uint64     `json:"hdd_total"`        // tag 34
	HDDUsed        uint64     `json:"hdd_used"`         // tag 35
	Custom         *string    `json:"custom"`           // tag 36 (proto3 optional)
	SysInfo        *SysInfo   `json:"sys_info"`         // tag 37 (proto3 optional)
	IpInfo         *IpInfo    `json:"ip_info"`          // tag 38 (proto3 optional)
	GID            string     `json:"gid"`              // tag 39
	Alias          string     `json:"alias"`            // tag 40
	Weight         uint64     `json:"weight"`           // tag 41
	Type           string     `json:"type"`             // tag 42
	Location       string     `json:"location"`         // tag 43
	Notify         bool       `json:"notify"`           // tag 44
	SI             bool       `json:"si"`               // tag 45 (false=KiB/1024, true=KB/1000)
	Disks          []DiskInfo `json:"disks"`            // tag 46 (repeated; JSON always [] when empty)
}

// SysInfo mirrors server_status.SysInfo (11 fields; ALL required in JSON when non-null).
// Exact upstream spelling: "cpu_vender_id" (NOT "cpu_vendor_id").
type SysInfo struct {
	Name          string `json:"name"`           // tag 1
	Version       string `json:"version"`        // tag 2
	OSName        string `json:"os_name"`        // tag 3
	OSArch        string `json:"os_arch"`        // tag 4
	OSFamily      string `json:"os_family"`      // tag 5
	OSRelease     string `json:"os_release"`     // tag 6
	KernelVersion string `json:"kernel_version"` // tag 7
	CPUNum        uint32 `json:"cpu_num"`        // tag 8
	CPUBrand      string `json:"cpu_brand"`      // tag 9
	CPUVenderID   string `json:"cpu_vender_id"`  // tag 10
	HostName      string `json:"host_name"`      // tag 11
}

// IpInfo mirrors server_status.IpInfo (13 fields; ALL required in JSON when non-null).
type IpInfo struct {
	Query      string  `json:"query"`       // tag 1
	Source     string  `json:"source"`      // tag 2
	Continent  string  `json:"continent"`   // tag 3
	Country    string  `json:"country"`     // tag 4
	RegionName string  `json:"region_name"` // tag 5
	City       string  `json:"city"`        // tag 6
	ISP        string  `json:"isp"`         // tag 7
	Org        string  `json:"org"`         // tag 8
	AS         string  `json:"as"`          // tag 9
	ASName     string  `json:"asname"`      // tag 10
	Lat        float64 `json:"lat"`         // tag 11
	Lon        float64 `json:"lon"`         // tag 12
	Timezone   string  `json:"timezone"`    // tag 13
}

// DiskInfo mirrors server_status.DiskInfo (6 fields; ALL required in JSON for every element).
type DiskInfo struct {
	Name       string `json:"name"`        // tag 1
	MountPoint string `json:"mount_point"` // tag 2
	FileSystem string `json:"file_system"` // tag 3
	Total      uint64 `json:"total"`       // tag 4
	Used       uint64 `json:"used"`        // tag 5
	Free       uint64 `json:"free"`        // tag 6
}

// Response mirrors server_status.Response (2 fields).
type Response struct {
	Code    int32  `json:"code"`    // tag 1
	Message string `json:"message"` // tag 2
}
