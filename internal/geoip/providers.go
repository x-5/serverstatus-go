package geoip

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"stat_client_go/internal/proto"
)

type providerID uint8

const (
	providerIPSB providerID = iota
	providerIPAPICom
	providerIPAPICo
	providerMyIPLa
	providerInternetData
)

const (
	urlIPAPICom     = "http://ip-api.com/json?fields=status,message,continent,continentCode,country,countryCode,region,regionName,city,district,zip,lat,lon,timezone,isp,org,as,asname,query"
	urlIPAPIComIPv6 = "https://ip.zdz.workers.dev"
	urlIPAPICo      = "https://ipapi.co/json"
	urlMyIPLa       = "https://api.myip.la/en?json"
	urlInternetData = "https://api.internetdata.io/myip"
	urlIPSB         = "https://api.ip.sb/geoip"
)

func resolveProvider(source string, ipv6Only bool) (id providerID, canonicalSource, defaultURL string) {
	switch strings.TrimSpace(source) {
	case "ip-api.com":
		u := urlIPAPICom
		if ipv6Only {
			u = urlIPAPIComIPv6
		}
		return providerIPAPICom, "ip-api.com", u
	case "ipapi.co":
		return providerIPAPICo, "ipapi.co", urlIPAPICo
	case "myip.la":
		return providerMyIPLa, "myip.la", urlMyIPLa
	case "internetdata.io":
		return providerInternetData, "internetdata.io", urlInternetData
	default:
		return providerIPSB, "ip.sb", urlIPSB
	}
}

func parseProviderResponse(id providerID, body []byte) (*proto.IpInfo, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, errors.New("geoip: empty or null JSON body")
	}

	var (
		info *proto.IpInfo
		err  error
	)
	switch id {
	case providerIPAPICom:
		info, err = parseIPAPICom(trimmed)
	case providerIPAPICo:
		info, err = parseIPAPICo(trimmed)
	case providerMyIPLa:
		info, err = parseMyIPLa(trimmed)
	case providerInternetData:
		info, err = parseInternetData(trimmed)
	default:
		info, err = parseIPSB(trimmed)
	}
	if err != nil {
		return nil, err
	}

	if strings.TrimSpace(info.Query) == "" {
		return nil, fmt.Errorf("geoip %s: response missing query IP", info.Source)
	}
	info.Lat = sanitizeGeoFloat(info.Lat)
	info.Lon = sanitizeGeoFloat(info.Lon)
	return info, nil
}

func sanitizeGeoFloat(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v == 0 {
		return 0
	}
	return v
}

type ipAPIComResp struct {
	Status     string  `json:"status"`
	Message    string  `json:"message"`
	Query      string  `json:"query"`
	Continent  string  `json:"continent"`
	Country    string  `json:"country"`
	RegionName string  `json:"regionName"`
	City       string  `json:"city"`
	ISP        string  `json:"isp"`
	Org        string  `json:"org"`
	AS         string  `json:"as"`
	ASName     string  `json:"asname"`
	Lat        float64 `json:"lat"`
	Lon        float64 `json:"lon"`
	Timezone   string  `json:"timezone"`
}

func parseIPAPICom(body []byte) (*proto.IpInfo, error) {
	var resp ipAPIComResp
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("geoip ip-api.com: decode JSON: %w", err)
	}
	if strings.EqualFold(strings.TrimSpace(resp.Status), "fail") {
		msg := strings.TrimSpace(resp.Message)
		if msg == "" {
			msg = "fail"
		}
		return nil, fmt.Errorf("geoip ip-api.com: %s", msg)
	}
	return &proto.IpInfo{
		Source:     "ip-api.com",
		Query:      resp.Query,
		Continent:  resp.Continent,
		Country:    resp.Country,
		RegionName: resp.RegionName,
		City:       resp.City,
		ISP:        resp.ISP,
		Org:        resp.Org,
		AS:         resp.AS,
		ASName:     resp.ASName,
		Lat:        resp.Lat,
		Lon:        resp.Lon,
		Timezone:   resp.Timezone,
	}, nil
}

type ipAPICoResp struct {
	Error         bool    `json:"error"`
	Reason        string  `json:"reason"`
	Message       string  `json:"message"`
	IP            string  `json:"ip"`
	ContinentCode string  `json:"continent_code"`
	CountryName   string  `json:"country_name"`
	Region        string  `json:"region"`
	City          string  `json:"city"`
	Org           string  `json:"org"`
	ASN           string  `json:"asn"`
	Latitude      float64 `json:"latitude"`
	Longitude     float64 `json:"longitude"`
	Timezone      string  `json:"timezone"`
}

func parseIPAPICo(body []byte) (*proto.IpInfo, error) {
	var resp ipAPICoResp
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("geoip ipapi.co: decode JSON: %w", err)
	}
	if resp.Error {
		reason := strings.TrimSpace(resp.Reason)
		if reason == "" {
			reason = strings.TrimSpace(resp.Message)
		}
		if reason == "" {
			reason = "api error"
		}
		return nil, fmt.Errorf("geoip ipapi.co: %s", reason)
	}
	return &proto.IpInfo{
		Source:     "ipapi.co",
		Query:      resp.IP,
		Continent:  resp.ContinentCode,
		Country:    resp.CountryName,
		RegionName: resp.Region,
		City:       resp.City,
		Org:        resp.Org,
		AS:         resp.ASN,
		Lat:        resp.Latitude,
		Lon:        resp.Longitude,
		Timezone:   resp.Timezone,
	}, nil
}

// flexFloat64 decodes JSON string coordinates (as returned by myip.la) or JSON
// numbers, falling back to 0 on empty/non-numeric strings (matching upstream Rust
// `.parse().unwrap_or_default()`).
type flexFloat64 float64

func (f *flexFloat64) UnmarshalJSON(b []byte) error {
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*f = 0
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			*f = 0
			return nil
		}
		*f = flexFloat64(v)
		return nil
	}
	var v float64
	if err := json.Unmarshal(trimmed, &v); err != nil {
		return err
	}
	if math.IsNaN(v) || math.IsInf(v, 0) {
		*f = 0
		return nil
	}
	*f = flexFloat64(v)
	return nil
}

type myIPLaLocation struct {
	City        string      `json:"city"`
	CountryCode string      `json:"country_code"`
	CountryName string      `json:"country_name"`
	Latitude    flexFloat64 `json:"latitude"`
	Longitude   flexFloat64 `json:"longitude"`
	Province    string      `json:"province"`
}

type myIPLaResp struct {
	IP       string         `json:"ip"`
	Location myIPLaLocation `json:"location"`
}

func parseMyIPLa(body []byte) (*proto.IpInfo, error) {
	var resp myIPLaResp
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("geoip myip.la: decode JSON: %w", err)
	}
	return &proto.IpInfo{
		Source:     "myip.la",
		Query:      resp.IP,
		Country:    resp.Location.CountryName,
		RegionName: resp.Location.Province,
		City:       resp.Location.City,
		Lat:        float64(resp.Location.Latitude),
		Lon:        float64(resp.Location.Longitude),
	}, nil
}

type internetDataLocation struct {
	ContinentName string  `json:"continent_name"`
	CountryName   string  `json:"country_name"`
	Region        string  `json:"region"`
	City          string  `json:"city"`
	Latitude      float64 `json:"latitude"`
	Longitude     float64 `json:"longitude"`
	Timezone      string  `json:"timezone"`
}

type internetDataASN struct {
	ASN  int64  `json:"asn"`
	Name string `json:"name"`
}

type internetDataCompany struct {
	Name string `json:"name"`
}

type internetDataResp struct {
	IP       string               `json:"ip"`
	Location internetDataLocation `json:"location"`
	ASN      internetDataASN      `json:"asn"`
	Company  internetDataCompany  `json:"company"`
}

func parseInternetData(body []byte) (*proto.IpInfo, error) {
	var resp internetDataResp
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("geoip internetdata.io: decode JSON: %w", err)
	}
	return &proto.IpInfo{
		Source:     "internetdata.io",
		Query:      resp.IP,
		Continent:  resp.Location.ContinentName,
		Country:    resp.Location.CountryName,
		RegionName: resp.Location.Region,
		City:       resp.Location.City,
		Org:        resp.Company.Name,
		AS:         strconv.FormatInt(resp.ASN.ASN, 10),
		ASName:     resp.ASN.Name,
		Lat:        resp.Location.Latitude,
		Lon:        resp.Location.Longitude,
		Timezone:   resp.Location.Timezone,
	}, nil
}

type ipSBResp struct {
	IP              string  `json:"ip"`
	ContinentCode   string  `json:"continent_code"`
	Country         string  `json:"country"`
	Region          string  `json:"region"`
	City            string  `json:"city"`
	ISP             string  `json:"isp"`
	Organization    string  `json:"organization"`
	ASN             int64   `json:"asn"`
	ASNOrganization string  `json:"asn_organization"`
	Latitude        float64 `json:"latitude"`
	Longitude       float64 `json:"longitude"`
	Timezone        string  `json:"timezone"`
}

func parseIPSB(body []byte) (*proto.IpInfo, error) {
	var resp ipSBResp
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("geoip ip.sb: decode JSON: %w", err)
	}
	return &proto.IpInfo{
		Source:     "ip.sb",
		Query:      resp.IP,
		Continent:  resp.ContinentCode,
		Country:    resp.Country,
		RegionName: resp.Region,
		City:       resp.City,
		ISP:        resp.ISP,
		Org:        resp.Organization,
		AS:         strconv.FormatInt(resp.ASN, 10),
		ASName:     resp.ASNOrganization,
		Lat:        resp.Latitude,
		Lon:        resp.Longitude,
		Timezone:   resp.Timezone,
	}, nil
}
