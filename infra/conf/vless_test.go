package conf_test

import (
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	. "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/inbound"
	"github.com/xtls/xray-core/proxy/vless/outbound"
)

func TestVLessOutbound(t *testing.T) {
	creator := func() Buildable {
		return new(VLessOutboundConfig)
	}

	runMultiTestCase(t, []TestCase{
		{
			Input: `{
				"vnext": [{
					"address": "example.com",
					"port": 443,
					"users": [
						{
							"id": "27848739-7e62-4138-9fd3-098a63964b6b",
							"flow": "",
							"encryption": "none",
							"level": 0
						}
					]
				}]
			}`,
			Parser: loadJSON(creator),
			Output: &outbound.Config{
				Vnext: &protocol.ServerEndpoint{
					Address: &net.IPOrDomain{
						Address: &net.IPOrDomain_Domain{
							Domain: "example.com",
						},
					},
					Port: 443,
					User: &protocol.User{
						Account: serial.ToTypedMessage(&vless.Account{
							Id:         "27848739-7e62-4138-9fd3-098a63964b6b",
							Flow:       "",
							Encryption: "none",
						}),
						Level: 0,
					},
				},
			},
		},
		{
			Input: `{
				"address": "example.com",
				"port": 443,
				"id": "27848739-7e62-4138-9fd3-098a63964b6b",
				"flow": "",
				"encryption": "none",
				"level": 0
			}`,
			Parser: loadJSON(creator),
			Output: &outbound.Config{
				Vnext: &protocol.ServerEndpoint{
					Address: &net.IPOrDomain{
						Address: &net.IPOrDomain_Domain{
							Domain: "example.com",
						},
					},
					Port: 443,
					User: &protocol.User{
						Account: serial.ToTypedMessage(&vless.Account{
							Id:         "27848739-7e62-4138-9fd3-098a63964b6b",
							Flow:       "",
							Encryption: "none",
						}),
						Level: 0,
					},
				},
			},
		},
	})
}

func TestVLessRejectsVisionWithoutEncryption(t *testing.T) {
	inboundParser := loadJSON(func() Buildable { return new(VLessInboundConfig) })
	for _, input := range []string{
		`{"decryption":"none","flow":"xtls-rprx-vision","clients":[{"id":"27848739-7e62-4138-9fd3-098a63964b6b"}]}`,
		`{"decryption":"none","clients":[{"id":"27848739-7e62-4138-9fd3-098a63964b6b","flow":"xtls-rprx-vision"}]}`,
	} {
		if _, err := inboundParser(input); err == nil {
			t.Fatal("accepted Vision over XHTTP without VLESS decryption")
		}
	}
	outboundParser := loadJSON(func() Buildable { return new(VLessOutboundConfig) })
	for _, flow := range []string{"xtls-rprx-vision", "xtls-rprx-vision-udp443"} {
		for _, input := range []string{
			`{"address":"example.com","port":443,"id":"27848739-7e62-4138-9fd3-098a63964b6b","encryption":"none","flow":"` + flow + `"}`,
			`{"vnext":[{"address":"example.com","port":443,"users":[{"id":"27848739-7e62-4138-9fd3-098a63964b6b","encryption":"none","flow":"` + flow + `"}]}]}`,
		} {
			if _, err := outboundParser(input); err == nil {
				t.Fatal("accepted Vision over XHTTP without VLESS encryption")
			}
		}
	}
}

func TestVLessInboundRejectsWebSocketFallback(t *testing.T) {
	parser := loadJSON(func() Buildable { return new(VLessInboundConfig) })
	if _, err := parser(`{"decryption":"none","fallbacks":[{"dest":"serve-ws-none"}]}`); err == nil {
		t.Fatal("accepted removed WebSocket fallback")
	}
}

func TestVLessInbound(t *testing.T) {
	creator := func() Buildable {
		return new(VLessInboundConfig)
	}

	runMultiTestCase(t, []TestCase{
		{
			Input: `{
				"clients": [
					{
						"id": "27848739-7e62-4138-9fd3-098a63964b6b",
						"flow": "",
						"level": 0,
						"email": "love@example.com"
					}
				],
				"decryption": "none",
				"fallbacks": [
					{
						"dest": 80
					},
					{
						"alpn": "h2",
						"dest": "@/dev/shm/domain.socket",
						"xver": 2
					},
					{
						"path": "/inner",
						"dest": "127.0.0.1:8080"
					}
				]
			}`,
			Parser: loadJSON(creator),
			Output: &inbound.Config{
				Users: []*protocol.User{
					{
						Account: serial.ToTypedMessage(&vless.Account{
							Id:   "27848739-7e62-4138-9fd3-098a63964b6b",
							Flow: "",
						}),
						Level: 0,
						Email: "love@example.com",
					},
				},
				Decryption: "none",
				Fallbacks: []*inbound.Fallback{
					{
						Alpn: "",
						Path: "",
						Type: "tcp",
						Dest: "localhost:80",
						Xver: 0,
					},
					{
						Alpn: "h2",
						Path: "",
						Type: "unix",
						Dest: "@/dev/shm/domain.socket",
						Xver: 2,
					},
					{
						Alpn: "",
						Path: "/inner",
						Type: "tcp",
						Dest: "127.0.0.1:8080",
						Xver: 0,
					},
				},
			},
		},
	})
}
