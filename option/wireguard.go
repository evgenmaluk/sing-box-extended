package option

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strconv"

	"github.com/sagernet/sing/common/json/badoption"
)

// WGHField is a WireGuard/Amnezia magic-header field that may be expressed
// either as a single uint32 (`"h1": 1542731426`) or as a range string
// (`"h1": "1542731426-1935247165"`). The underlying wireguard-go UAPI
// handler accepts both forms, so we preserve the raw token verbatim and
// pass it through to IpcSet. Empty/zero values are treated as unset.
type WGHField string

func (h WGHField) String() string { return string(h) }

// IsZero reports whether the field is unset (empty or a literal "0").
func (h WGHField) IsZero() bool {
	s := string(h)
	return s == "" || s == "0"
}

func (h WGHField) MarshalJSON() ([]byte, error) {
	s := string(h)
	if s == "" {
		return []byte(`""`), nil
	}
	// If it parses as an integer, emit as a number for back-compat.
	if _, err := strconv.ParseUint(s, 10, 32); err == nil {
		return []byte(s), nil
	}
	return json.Marshal(s)
}

func (h *WGHField) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || bytes.Equal(data, []byte("null")) {
		*h = ""
		return nil
	}
	if data[0] == '"' {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		*h = WGHField(s)
		return nil
	}
	// Numeric form — keep verbatim text (UAPI parses decimal).
	*h = WGHField(string(data))
	return nil
}

type WireGuardEndpointOptions struct {
	System                     bool                             `json:"system,omitempty"`
	Name                       string                           `json:"name,omitempty"`
	MTU                        uint32                           `json:"mtu,omitempty"`
	Address                    badoption.Listable[netip.Prefix] `json:"address"`
	PrivateKey                 string                           `json:"private_key"`
	ListenPort                 uint16                           `json:"listen_port,omitempty"`
	Peers                      []WireGuardPeer                  `json:"peers,omitempty"`
	UDPTimeout                 badoption.Duration               `json:"udp_timeout,omitempty"`
	Workers                    int                              `json:"workers,omitempty"`
	PreallocatedBuffersPerPool uint32                           `json:"preallocated_buffers_per_pool,omitempty"`
	DisablePauses              bool                             `json:"disable_pauses,omitempty"`
	Amnezia                    *WireGuardAmnezia                `json:"amnezia,omitempty"`
	DialerOptions
}

type WireGuardPeer struct {
	Address                     string                           `json:"address,omitempty"`
	Port                        uint16                           `json:"port,omitempty"`
	PublicKey                   string                           `json:"public_key,omitempty"`
	PreSharedKey                string                           `json:"pre_shared_key,omitempty"`
	AllowedIPs                  badoption.Listable[netip.Prefix] `json:"allowed_ips,omitempty"`
	PersistentKeepaliveInterval uint16                           `json:"persistent_keepalive_interval,omitempty"`
	Reserved                    []uint8                          `json:"reserved,omitempty"`
}

type WireGuardWARPEndpointOptions struct {
	System                     bool               `json:"system,omitempty"`
	Name                       string             `json:"name,omitempty"`
	ListenPort                 uint16             `json:"listen_port,omitempty"`
	UDPTimeout                 badoption.Duration `json:"udp_timeout,omitempty"`
	Workers                    int                `json:"workers,omitempty"`
	PreallocatedBuffersPerPool uint32             `json:"preallocated_buffers_per_pool,omitempty"`
	DisablePauses              bool               `json:"disable_pauses,omitempty"`
	Amnezia                    *WireGuardAmnezia  `json:"amnezia,omitempty"`
	Profile                    WARPProfile        `json:"profile,omitempty"`
	DialerOptions
}

type WARPProfile struct {
	ID         string `json:"id,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
	AuthToken  string `json:"auth_token,omitempty"`
	Recreate   bool   `json:"recreate,omitempty"`
	Detour     string `json:"detour,omitempty"`
}

type WireGuardAmnezia struct {
	JC    int    `json:"jc,omitempty"`
	JMin  int    `json:"jmin,omitempty"`
	JMax  int    `json:"jmax,omitempty"`
	S1    int    `json:"s1,omitempty"`
	S2    int    `json:"s2,omitempty"`
	S3    int    `json:"s3,omitempty"`
	S4    int    `json:"s4,omitempty"`
	H1    WGHField `json:"h1,omitempty"`
	H2    WGHField `json:"h2,omitempty"`
	H3    WGHField `json:"h3,omitempty"`
	H4    WGHField `json:"h4,omitempty"`
	I1    string `json:"i1,omitempty"`
	I2    string `json:"i2,omitempty"`
	I3    string `json:"i3,omitempty"`
	I4    string `json:"i4,omitempty"`
	I5    string `json:"i5,omitempty"`
	J1    string `json:"j1,omitempty"`
	J2    string `json:"j2,omitempty"`
	J3    string `json:"j3,omitempty"`
	ITime int64  `json:"itime,omitempty"`
}
