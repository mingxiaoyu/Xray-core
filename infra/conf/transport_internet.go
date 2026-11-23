package conf

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/transport/internet"
)

type TransportProtocol string

// Build implements Buildable.
func (p TransportProtocol) Build() (string, error) {
	switch strings.ToLower(string(p)) {
	case "xhttp", "splithttp":
		return "splithttp", nil
	default:
		return "", errors.New("Config: unsupported transport protocol: ", p, "; only XHTTP is supported")
	}
}

type StreamConfig struct {
	Address           *Address           `json:"address"`
	Port              uint16             `json:"port"`
	Method            *TransportProtocol `json:"method"`
	Network           *TransportProtocol `json:"network"`
	Security          string             `json:"security"`
	REALITYSettings   *REALITYConfig     `json:"realitySettings"`
	XHTTPSettings     *SplitHTTPConfig   `json:"xhttpSettings"`
	SplitHTTPSettings *SplitHTTPConfig   `json:"splithttpSettings"`
	SocketSettings    *SocketConfig      `json:"sockopt"`
}

func (c *StreamConfig) UnmarshalJSON(data []byte) error {
	type streamConfig StreamConfig
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode((*streamConfig)(c))
}

// Build implements Buildable.
func (c *StreamConfig) Build() (*internet.StreamConfig, error) {
	config := &internet.StreamConfig{
		Port:         uint32(c.Port),
		ProtocolName: "splithttp",
	}
	if c.Address != nil {
		config.Address = c.Address.Build()
	}
	for _, network := range []*TransportProtocol{c.Network, c.Method} {
		if network != nil {
			protocol, err := network.Build()
			if err != nil {
				return nil, err
			}
			config.ProtocolName = protocol
		}
	}

	if strings.ToLower(c.Security) != "reality" {
		return nil, errors.New(`unsupported security "`, c.Security, `"; only REALITY is supported`)
	}
	if c.REALITYSettings == nil {
		return nil, errors.New(`REALITY: Empty "realitySettings".`)
	}
	ts, err := c.REALITYSettings.Build()
	if err != nil {
		return nil, errors.New("Failed to build REALITY config.").Base(err)
	}
	tm := serial.ToTypedMessage(ts)
	config.SecuritySettings = append(config.SecuritySettings, tm)
	config.SecurityType = tm.Type

	xhttpSettings := c.SplitHTTPSettings
	if c.XHTTPSettings != nil {
		xhttpSettings = c.XHTTPSettings
	}
	if xhttpSettings != nil {
		hs, err := xhttpSettings.Build()
		if err != nil {
			return nil, errors.New("Failed to build XHTTP config.").Base(err)
		}
		config.TransportSettings = append(config.TransportSettings, &internet.TransportConfig{
			ProtocolName: "splithttp",
			Settings:     serial.ToTypedMessage(hs),
		})
	}
	if c.SocketSettings != nil {
		ss, err := c.SocketSettings.Build()
		if err != nil {
			return nil, errors.New("Failed to build sockopt.").Base(err)
		}
		config.SocketSettings = ss
	}

	return config, nil
}
