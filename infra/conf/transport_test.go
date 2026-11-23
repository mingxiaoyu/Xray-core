package conf_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/proxyman"
	. "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"google.golang.org/protobuf/proto"
)

func TestSocketConfig(t *testing.T) {
	createParser := func() func(string) (proto.Message, error) {
		return func(s string) (proto.Message, error) {
			config := new(SocketConfig)
			if err := json.Unmarshal([]byte(s), config); err != nil {
				return nil, err
			}
			return config.Build()
		}
	}

	// test "tcpFastOpen": true, queue length 256 is expected. other parameters are tested here too
	expectedOutput := &internet.SocketConfig{
		Mark:           1,
		Tfo:            256,
		DomainStrategy: internet.DomainStrategy_USE_IP,
		DialerProxy:    "tag",
		HappyEyeballs:  &internet.HappyEyeballsConfig{Interleave: 1, TryDelayMs: 0, PrioritizeIpv6: false, MaxConcurrentTry: 4},
	}
	runMultiTestCase(t, []TestCase{
		{
			Input: `{
				"mark": 1,
				"tcpFastOpen": true,
				"domainStrategy": "UseIP",
				"dialerProxy": "tag"
			}`,
			Parser: createParser(),
			Output: expectedOutput,
		},
	})
	if expectedOutput.ParseTFOValue() != 256 {
		t.Fatalf("unexpected parsed TFO value, which should be 256")
	}

	// test "tcpFastOpen": false, disabled TFO is expected
	expectedOutput = &internet.SocketConfig{
		Mark:          0,
		Tfo:           -1,
		HappyEyeballs: &internet.HappyEyeballsConfig{Interleave: 1, TryDelayMs: 0, PrioritizeIpv6: false, MaxConcurrentTry: 4},
	}
	runMultiTestCase(t, []TestCase{
		{
			Input: `{
				"tcpFastOpen": false
			}`,
			Parser: createParser(),
			Output: expectedOutput,
		},
	})
	if expectedOutput.ParseTFOValue() != 0 {
		t.Fatalf("unexpected parsed TFO value, which should be 0")
	}

	// test "tcpFastOpen": 65535, queue length 65535 is expected
	expectedOutput = &internet.SocketConfig{
		Mark:          0,
		Tfo:           65535,
		HappyEyeballs: &internet.HappyEyeballsConfig{Interleave: 1, TryDelayMs: 0, PrioritizeIpv6: false, MaxConcurrentTry: 4},
	}
	runMultiTestCase(t, []TestCase{
		{
			Input: `{
				"tcpFastOpen": 65535
			}`,
			Parser: createParser(),
			Output: expectedOutput,
		},
	})
	if expectedOutput.ParseTFOValue() != 65535 {
		t.Fatalf("unexpected parsed TFO value, which should be 65535")
	}

	// test "tcpFastOpen": -65535, disable TFO is expected
	expectedOutput = &internet.SocketConfig{
		Mark:          0,
		Tfo:           -65535,
		HappyEyeballs: &internet.HappyEyeballsConfig{Interleave: 1, TryDelayMs: 0, PrioritizeIpv6: false, MaxConcurrentTry: 4},
	}
	runMultiTestCase(t, []TestCase{
		{
			Input: `{
				"tcpFastOpen": -65535
			}`,
			Parser: createParser(),
			Output: expectedOutput,
		},
	})
	if expectedOutput.ParseTFOValue() != 0 {
		t.Fatalf("unexpected parsed TFO value, which should be 0")
	}

	// test "tcpFastOpen": 0, no operation is expected
	expectedOutput = &internet.SocketConfig{
		Mark:          0,
		Tfo:           0,
		HappyEyeballs: &internet.HappyEyeballsConfig{Interleave: 1, TryDelayMs: 0, PrioritizeIpv6: false, MaxConcurrentTry: 4},
	}
	runMultiTestCase(t, []TestCase{
		{
			Input: `{
				"tcpFastOpen": 0
			}`,
			Parser: createParser(),
			Output: expectedOutput,
		},
	})
	if expectedOutput.ParseTFOValue() != -1 {
		t.Fatalf("unexpected parsed TFO value, which should be -1")
	}

	// test omit "tcpFastOpen", no operation is expected
	expectedOutput = &internet.SocketConfig{
		Mark:          0,
		Tfo:           0,
		HappyEyeballs: &internet.HappyEyeballsConfig{Interleave: 1, TryDelayMs: 0, PrioritizeIpv6: false, MaxConcurrentTry: 4},
	}
	runMultiTestCase(t, []TestCase{
		{
			Input:  `{}`,
			Parser: createParser(),
			Output: expectedOutput,
		},
	})
	if expectedOutput.ParseTFOValue() != -1 {
		t.Fatalf("unexpected parsed TFO value, which should be -1")
	}

	// test "tcpFastOpen": null, no operation is expected
	expectedOutput = &internet.SocketConfig{
		Mark:          0,
		Tfo:           0,
		HappyEyeballs: &internet.HappyEyeballsConfig{Interleave: 1, TryDelayMs: 0, PrioritizeIpv6: false, MaxConcurrentTry: 4},
	}
	runMultiTestCase(t, []TestCase{
		{
			Input: `{
				"tcpFastOpen": null
			}`,
			Parser: createParser(),
			Output: expectedOutput,
		},
	})
	if expectedOutput.ParseTFOValue() != -1 {
		t.Fatalf("unexpected parsed TFO value, which should be -1")
	}
}

const (
	realityClientSettings = `{"fingerprint":"chrome","serverName":"example.com","publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","shortId":"0123456789abcdef"}`
	realityServerSettings = `{"target":"example.com:443","serverNames":["example.com"],"privateKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","shortIds":["0123456789abcdef"]}`
	vlessClientSettings   = `{"address":"127.0.0.1","port":443,"id":"27848739-7e62-4138-9fd3-098a63964b6b","encryption":"none"}`
	vlessServerSettings   = `{"clients":[{"id":"27848739-7e62-4138-9fd3-098a63964b6b"}],"decryption":"none"}`
)

func TestTransportProtocolRetainedOnly(t *testing.T) {
	for _, network := range []string{"xhttp", "splithttp", "XHTTP", "SplitHTTP"} {
		if got, err := TransportProtocol(network).Build(); err != nil || got != "splithttp" {
			t.Errorf("%s: got %q, %v", network, got, err)
		}
	}
	for _, network := range []string{"", "raw", "tcp", "kcp", "mkcp", "grpc", "ws", "websocket", "httpupgrade", "h2", "h3", "http", "quic", "hysteria", "masque", "xdrive", "udp"} {
		if _, err := TransportProtocol(network).Build(); err == nil {
			t.Errorf("accepted removed transport %q", network)
		}
	}
}

func TestStreamConfigRetainedTransports(t *testing.T) {
	for _, network := range []string{"", `"network":"xhttp",`, `"network":"splithttp",`, `"method":"xhttp",`, `"network":"XHTTP","method":"SplitHTTP",`} {
		for _, settings := range []string{"xhttpSettings", "splithttpSettings"} {
			for _, mode := range []string{"auto", "packet-up", "stream-up", "stream-one"} {
				t.Run(network+settings+mode, func(t *testing.T) {
					var config StreamConfig
					input := `{` + network + `"security":"REALITY","realitySettings":` + realityClientSettings + `,"` + settings + `":{"path":"/retained","mode":"` + mode + `"},"sockopt":{"mark":7}}`
					if err := json.Unmarshal([]byte(input), &config); err != nil {
						t.Fatal(err)
					}
					built, err := config.Build()
					if err != nil {
						t.Fatal(err)
					}
					if built.ProtocolName != "splithttp" || built.SecurityType != "xray.transport.internet.reality.Config" {
						t.Fatalf("unexpected stream: %v", built)
					}
					if len(built.SecuritySettings) != 1 || len(built.TransportSettings) != 1 || built.TransportSettings[0].ProtocolName != "splithttp" {
						t.Fatalf("unexpected retained settings: %v", built)
					}
					security, err := built.SecuritySettings[0].GetInstance()
					if err != nil || security.(*reality.Config).Fingerprint != "chrome" {
						t.Fatalf("unexpected REALITY config: %v, %v", security, err)
					}
					transport, err := built.TransportSettings[0].Settings.GetInstance()
					if err != nil || transport.(*splithttp.Config).Path != "/retained" || transport.(*splithttp.Config).Mode != mode {
						t.Fatalf("unexpected XHTTP config: %v, %v", transport, err)
					}
					if built.SocketSettings == nil || built.SocketSettings.Mark != 7 {
						t.Fatalf("socket settings lost: %v", built.SocketSettings)
					}
				})
			}
		}
	}
}

func TestStreamConfigRejectsRemovedNetworkAndSecurity(t *testing.T) {
	for _, fields := range []string{
		`"network":"tcp","security":"reality"`,
		`"network":"ws","security":"reality"`,
		`"network":"xhttp","method":"tcp","security":"reality"`,
		`"network":"tcp","method":"xhttp","security":"reality"`,
		`"security":""`, `"security":"none"`, `"security":"tls"`, `"security":"xtls"`,
		`"security":"unknown"`, `"network":"xhttp"`,
	} {
		var config StreamConfig
		if err := json.Unmarshal([]byte(`{`+fields+`,"realitySettings":`+realityClientSettings+`}`), &config); err != nil {
			t.Fatal(err)
		}
		if _, err := config.Build(); err == nil {
			t.Errorf("accepted %s", fields)
		}
	}
	var config StreamConfig
	if err := json.Unmarshal([]byte(`{"network":"xhttp","security":"reality"}`), &config); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Build(); err == nil || !strings.Contains(err.Error(), "realitySettings") {
		t.Fatalf("expected missing REALITY settings rejection, got %v", err)
	}
}

func TestStreamConfigRejectsRemovedSettings(t *testing.T) {
	for _, field := range []string{"tlsSettings", "rawSettings", "tcpSettings", "TcpSettings", "kcpSettings", "grpcSettings", "wsSettings", "websocketSettings", "httpupgradeSettings", "hysteriaSettings", "masqueSettings", "xdriveSettings", "httpSettings", "quicSettings", "finalmask"} {
		for _, value := range []string{"{}", "null"} {
			input := `{"network":"xhttp","security":"reality","realitySettings":` + realityClientSettings + `,"` + field + `":` + value + `}`
			var stream StreamConfig
			if err := json.Unmarshal([]byte(input), &stream); err == nil || !strings.Contains(err.Error(), field) {
				t.Errorf("expected rejection of %s:%s, got %v", field, value, err)
			}
			var config Config
			if err := json.Unmarshal([]byte(`{"outbounds":[{"protocol":"vless","streamSettings":`+input+`}]}`), &config); err == nil {
				t.Errorf("top-level config silently ignored %s:%s", field, value)
			}
		}
	}
}

func TestStreamConfigDownloadSettings(t *testing.T) {
	for _, extra := range []bool{false, true} {
		for _, security := range []string{"reality", "none", "tls"} {
			settings := `{"downloadSettings":{"network":"splithttp","security":"` + security + `","realitySettings":` + realityClientSettings + `}}`
			if extra {
				settings = `{"extra":` + settings + `}`
			}
			var config StreamConfig
			input := `{"network":"xhttp","security":"reality","realitySettings":` + realityClientSettings + `,"xhttpSettings":` + settings + `}`
			if err := json.Unmarshal([]byte(input), &config); err != nil {
				t.Fatal(err)
			}
			if _, err := config.Build(); (err == nil) != (security == "reality") {
				t.Errorf("extra %v, security %s: %v", extra, security, err)
			}
		}
		settings := `{"downloadSettings":{"network":"xhttp","security":"reality","realitySettings":` + realityClientSettings + `,"tcpSettings":null}}`
		if extra {
			settings = `{"extra":` + settings + `}`
		}
		var config StreamConfig
		input := `{"network":"xhttp","security":"reality","realitySettings":` + realityClientSettings + `,"xhttpSettings":` + settings + `}`
		err := json.Unmarshal([]byte(input), &config)
		if err == nil {
			_, err = config.Build()
		}
		if err == nil || !strings.Contains(err.Error(), "tcpSettings") {
			t.Errorf("extra %v: expected removed nested settings rejection, got %v", extra, err)
		}
	}
}

func TestVLessDetourRetainedCombinations(t *testing.T) {
	for _, network := range []string{"xhttp", "splithttp"} {
		for _, protocol := range []string{"vless", "VLESS"} {
			var inbound InboundDetourConfig
			input := `{"protocol":"` + protocol + `","port":443,"settings":` + vlessServerSettings + `,"streamSettings":{"network":"` + network + `","security":"reality","realitySettings":` + realityServerSettings + `}}`
			if err := json.Unmarshal([]byte(input), &inbound); err != nil {
				t.Fatal(err)
			}
			if _, err := inbound.Build(); err != nil {
				t.Errorf("inbound %s/%s: %v", protocol, network, err)
			}
			var outbound OutboundDetourConfig
			input = `{"protocol":"` + protocol + `","settings":` + vlessClientSettings + `,"streamSettings":{"network":"` + network + `","security":"reality","realitySettings":` + realityClientSettings + `}}`
			if err := json.Unmarshal([]byte(input), &outbound); err != nil {
				t.Fatal(err)
			}
			if _, err := outbound.Build(); err != nil {
				t.Errorf("outbound %s/%s: %v", protocol, network, err)
			}
		}
	}
}

func TestVLessDetourRequiresExplicitStreamSettings(t *testing.T) {
	for _, fields := range []string{
		"", `,"streamSettings":null`, `,"streamSettings":{}`,
		`,"streamSettings":{"security":"reality","realitySettings":` + realityClientSettings + `}`,
		`,"streamSettings":{"method":"xhttp","security":"reality","realitySettings":` + realityClientSettings + `}`,
		`,"streamSettings":{"network":"tcp","security":"reality","realitySettings":` + realityClientSettings + `}`,
		`,"streamSettings":{"network":"xhttp"}`,
		`,"streamSettings":{"network":"xhttp","security":"none"}`,
		`,"streamSettings":{"network":"xhttp","security":"tls"}`,
		`,"streamSettings":{"network":"xhttp","security":"reality"}`,
	} {
		var inbound InboundDetourConfig
		if err := json.Unmarshal([]byte(`{"protocol":"vless","port":443,"settings":`+vlessServerSettings+fields+`}`), &inbound); err != nil {
			t.Fatal(err)
		}
		if _, err := inbound.Build(); err == nil {
			t.Errorf("inbound accepted %s", fields)
		}
		var outbound OutboundDetourConfig
		if err := json.Unmarshal([]byte(`{"protocol":"vless","settings":`+vlessClientSettings+fields+`}`), &outbound); err != nil {
			t.Fatal(err)
		}
		if _, err := outbound.Build(); err == nil {
			t.Errorf("private-address outbound accepted %s", fields)
		}
	}
}

func TestVLessEncryptionRequiresRealityStream(t *testing.T) {
	const encryption = `"mlkem768x25519plus.native.0rtt.XKbaq1BuzJKKKPxZbwgRpn-gYQbnhrYketgezASCL1I"`
	const decryption = `"mlkem768x25519plus.native.600s.UKfUEMDdjlEnycTMBP0a08acky8vRRKSrM1MRnaYk3s"`
	for _, fields := range []string{"", `,"streamSettings":{"network":"xhttp","security":"none"}`} {
		var inbound InboundDetourConfig
		settings := strings.Replace(vlessServerSettings, `"none"`, decryption, 1)
		if err := json.Unmarshal([]byte(`{"protocol":"vless","port":443,"settings":`+settings+fields+`}`), &inbound); err != nil {
			t.Fatal(err)
		}
		if _, err := inbound.Build(); err == nil || !strings.Contains(err.Error(), "streamSettings") {
			t.Errorf("encrypted inbound accepted without REALITY: %v", err)
		}
		var outbound OutboundDetourConfig
		settings = strings.Replace(vlessClientSettings, `"none"`, encryption, 1)
		if err := json.Unmarshal([]byte(`{"protocol":"vless","settings":`+settings+fields+`}`), &outbound); err != nil {
			t.Fatal(err)
		}
		if _, err := outbound.Build(); err == nil || !strings.Contains(err.Error(), "streamSettings") {
			t.Errorf("encrypted outbound accepted without REALITY: %v", err)
		}
	}
}

func TestDetourRejectsRemovedProtocols(t *testing.T) {
	for _, protocol := range []string{"tunnel", "dokodemo-door", "http", "shadowsocks", "mixed", "socks", "vmess", "trojan", "wireguard", "hysteria", "masque", "tun", "loopback", "dns", "unknown"} {
		var inbound InboundDetourConfig
		if err := json.Unmarshal([]byte(`{"protocol":"`+protocol+`","port":443}`), &inbound); err != nil {
			t.Fatal(err)
		}
		if _, err := inbound.Build(); err == nil || !strings.Contains(err.Error(), "unknown config id") {
			t.Errorf("inbound %s: expected removed protocol rejection, got %v", protocol, err)
		}
		var outbound OutboundDetourConfig
		if err := json.Unmarshal([]byte(`{"protocol":"`+protocol+`"}`), &outbound); err != nil {
			t.Fatal(err)
		}
		if _, err := outbound.Build(); err == nil || !strings.Contains(err.Error(), "unknown config id") {
			t.Errorf("outbound %s: expected removed protocol rejection, got %v", protocol, err)
		}
	}
	for _, protocol := range []string{"freedom", "direct", "blackhole", "block"} {
		var inbound InboundDetourConfig
		if err := json.Unmarshal([]byte(`{"protocol":"`+protocol+`","port":443}`), &inbound); err != nil {
			t.Fatal(err)
		}
		if _, err := inbound.Build(); err == nil {
			t.Errorf("accepted outbound-only protocol %s as inbound", protocol)
		}
	}
}

func TestDirectOutboundSocketSettings(t *testing.T) {
	for _, protocol := range []string{"freedom", "direct"} {
		for _, security := range []string{"", "none"} {
			var config OutboundDetourConfig
			input := `{"protocol":"` + protocol + `","streamSettings":{"security":"` + security + `","sockopt":{"mark":7}}}`
			if err := json.Unmarshal([]byte(input), &config); err != nil {
				t.Fatal(err)
			}
			built, err := config.Build()
			if err != nil {
				t.Fatal(err)
			}
			sender, err := built.SenderSettings.GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			stream := sender.(*proxyman.SenderConfig).StreamSettings
			if stream.GetEffectiveProtocol() != "tcp" || stream.SecurityType != "" || stream.SocketSettings.Mark != 7 {
				t.Fatalf("unexpected direct socket settings: %v", stream)
			}
		}
	}
}

func TestFoundationalOutboundsWithoutStreamSettings(t *testing.T) {
	for _, protocol := range []string{"freedom", "direct", "blackhole", "block"} {
		var config OutboundDetourConfig
		if err := json.Unmarshal([]byte(`{"protocol":"`+protocol+`"}`), &config); err != nil {
			t.Fatal(err)
		}
		built, err := config.Build()
		if err != nil {
			t.Fatalf("%s: %v", protocol, err)
		}
		sender, err := built.SenderSettings.GetInstance()
		if err != nil {
			t.Fatal(err)
		}
		if sender.(*proxyman.SenderConfig).StreamSettings != nil {
			t.Errorf("%s unexpectedly requires a transport: %v", protocol, sender)
		}
		proxy, err := built.ProxySettings.GetInstance()
		if err != nil {
			t.Fatal(err)
		}
		firewall := proxy.(*freedom.Config).Firewall
		blocked := protocol == "blackhole" || protocol == "block"
		if blocked && (len(firewall) != 1 || firewall[0].Action != freedom.RuleAction_Block) {
			t.Errorf("%s lost block firewall: %v", protocol, firewall)
		}
		if !blocked && len(firewall) != 0 {
			t.Errorf("%s unexpectedly blocks traffic: %v", protocol, firewall)
		}
	}
}
