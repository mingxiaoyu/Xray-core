package scenarios

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/uuid"
	core "github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/inbound"
	"github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/splithttp"
)

func TestVlessXHTTPReality(t *testing.T) {
	camouflage := httptest.NewUnstartedServer(http.NotFoundHandler())
	camouflage.EnableHTTP2 = true
	camouflage.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	camouflage.StartTLS()
	defer camouflage.Close()

	echo := &tcp.Server{MsgProcessor: xor}
	dest, err := echo.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()

	privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	shortID := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	userID := uuid.New()
	user := &protocol.User{Account: serial.ToTypedMessage(&vless.Account{Id: userID.String()})}

	for _, tc := range []struct {
		mode        string
		fingerprint string
	}{
		{mode: "stream-one", fingerprint: "chrome"},
		{mode: "stream-up", fingerprint: "chrome"},
		{mode: "packet-up", fingerprint: "chrome"},
		{mode: "stream-one", fingerprint: "firefox"},
		{mode: "stream-one", fingerprint: "safari"},
	} {
		t.Run(tc.mode+"/"+tc.fingerprint, func(t *testing.T) {
			port := tcp.PickPort()
			serverStream := &internet.StreamConfig{
				ProtocolName: "splithttp",
				TransportSettings: []*internet.TransportConfig{{
					ProtocolName: "splithttp",
					Settings: serial.ToTypedMessage(&splithttp.Config{
						Path: "/xhttp", Mode: tc.mode,
					}),
				}},
				SecurityType: serial.GetMessageType(&reality.Config{}),
				SecuritySettings: []*serial.TypedMessage{serial.ToTypedMessage(&reality.Config{
					Type: "tcp", Dest: camouflage.Listener.Addr().String(),
					ServerNames: []string{"example.com"}, PrivateKey: privateKey.Bytes(),
					ShortIds: [][]byte{shortID},
				})},
			}
			server, err := core.New(withDefaultApps(&core.Config{
				Inbound: []*core.InboundHandlerConfig{{
					ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
						Listen:         net.NewIPOrDomain(net.LocalHostIP),
						PortList:       &net.PortList{Range: []*net.PortRange{net.SinglePortRange(port)}},
						StreamSettings: serverStream,
					}),
					ProxySettings: serial.ToTypedMessage(&inbound.Config{Users: []*protocol.User{user}}),
				}},
				Outbound: []*core.OutboundHandlerConfig{{
					ProxySettings: serial.ToTypedMessage(&freedom.Config{
						Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}},
					}),
				}},
			}))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { server.Close() })
			if err := server.Start(); err != nil {
				t.Fatal(err)
			}

			clientStream := &internet.StreamConfig{
				ProtocolName: "splithttp",
				TransportSettings: []*internet.TransportConfig{{
					ProtocolName: "splithttp",
					Settings: serial.ToTypedMessage(&splithttp.Config{
						Path: "/xhttp", Mode: tc.mode,
					}),
				}},
				SecurityType: serial.GetMessageType(&reality.Config{}),
				SecuritySettings: []*serial.TypedMessage{serial.ToTypedMessage(&reality.Config{
					Fingerprint: tc.fingerprint, ServerName: "example.com",
					PublicKey: privateKey.PublicKey().Bytes(), ShortId: shortID, SpiderX: "/",
				})},
			}
			client, err := core.New(withDefaultApps(&core.Config{
				Outbound: []*core.OutboundHandlerConfig{{
					SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{StreamSettings: clientStream}),
					ProxySettings: serial.ToTypedMessage(&outbound.Config{
						Vnext: &protocol.ServerEndpoint{
							Address: net.NewIPOrDomain(net.LocalHostIP), Port: uint32(port), User: user,
						},
					}),
				}},
			}))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { client.Close() })
			if err := client.Start(); err != nil {
				t.Fatal(err)
			}

			for range 2 {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				conn, err := core.Dial(ctx, client, dest)
				if err != nil {
					cancel()
					t.Fatal(err)
				}
				stop := context.AfterFunc(ctx, func() { conn.Close() })
				payload := bytes.Repeat([]byte("xhttp-reality"), 4096)
				if _, err := conn.Write(payload); err != nil {
					conn.Close()
					stop()
					cancel()
					t.Fatal(err)
				}
				response := make([]byte, len(payload))
				_, err = io.ReadFull(conn, response)
				conn.Close()
				stop()
				cancel()
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(response, xor(payload)) {
					t.Fatal("unexpected response through VLESS + XHTTP + REALITY")
				}
			}
		})
	}
}
