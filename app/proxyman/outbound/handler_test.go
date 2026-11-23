package outbound_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	proxymaninbound "github.com/xtls/xray-core/app/proxyman/inbound"
	. "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/vless"
	vlessinbound "github.com/xtls/xray-core/proxy/vless/inbound"
	vlessoutbound "github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/internet/stat"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	"github.com/xtls/xray-core/transport/internet/tls"
	"google.golang.org/protobuf/proto"
)

func TestInterfaces(t *testing.T) {
	_ = outbound.Handler(new(Handler))
	_ = outbound.Manager(new(Manager))
}

const xrayKey core.XrayKey = 1

func runtimeStreamSettings(protocolName string, security proto.Message) *internet.StreamConfig {
	config := &internet.StreamConfig{ProtocolName: protocolName}
	if protocolName == "splithttp" {
		config.TransportSettings = []*internet.TransportConfig{{
			ProtocolName: "splithttp",
			Settings:     serial.ToTypedMessage(&splithttp.Config{Path: "/xhttp"}),
		}}
	}
	if security != nil {
		settings := serial.ToTypedMessage(security)
		config.SecurityType = settings.Type
		config.SecuritySettings = []*serial.TypedMessage{settings}
	}
	return config
}

func TestVLESSStreamSettings(t *testing.T) {
	v, err := core.New(&core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { common.Must(v.Close()) })
	ctx := context.WithValue(context.Background(), xrayKey, v)
	user := &protocol.User{Account: serial.ToTypedMessage(&vless.Account{
		Id:         "4784f9b8-a879-4fec-9718-ebddefa47750",
		Encryption: "none",
	})}

	for _, direction := range []string{"inbound", "outbound"} {
		t.Run(direction, func(t *testing.T) {
			realityConfig := &reality.Config{
				Type:        "tcp",
				Dest:        "localhost:443",
				ServerNames: []string{"localhost"},
				PrivateKey:  common.Must2(base64.RawURLEncoding.DecodeString("aGSYystUbf59_9_6LKRxD27rmSW_-2_nyd9YG_Gwbks")),
				ShortIds:    [][]byte{make([]byte, 8)},
			}
			if direction == "outbound" {
				realityConfig = &reality.Config{
					Fingerprint: "chrome",
					ServerName:  "localhost",
					PublicKey:   common.Must2(base64.RawURLEncoding.DecodeString("E59WjnvZcQMu7tR7_BgyhycuEdBS-CtKxfImRCdAvFM")),
					ShortId:     make([]byte, 8),
				}
			}
			nameOnly := runtimeStreamSettings("splithttp", nil)
			nameOnly.SecurityType = serial.ToTypedMessage(realityConfig).Type
			unusedReality := runtimeStreamSettings("splithttp", &tls.Config{})
			unusedReality.SecuritySettings = append(unusedReality.SecuritySettings, serial.ToTypedMessage(realityConfig))
			for _, test := range []struct {
				name    string
				stream  *internet.StreamConfig
				wantErr bool
			}{
				{"missing", nil, true},
				{"default-raw", runtimeStreamSettings("", realityConfig), true},
				{"raw-plain", runtimeStreamSettings("tcp", nil), true},
				{"raw-tls", runtimeStreamSettings("tcp", &tls.Config{}), true},
				{"raw-reality", runtimeStreamSettings("tcp", realityConfig), true},
				{"xhttp-plain", runtimeStreamSettings("splithttp", nil), true},
				{"xhttp-tls", runtimeStreamSettings("splithttp", &tls.Config{}), true},
				{"xhttp-reality-name-only", nameOnly, true},
				{"xhttp-unused-reality", unusedReality, true},
				{"xhttp-reality", runtimeStreamSettings("splithttp", realityConfig), false},
			} {
				t.Run(test.name, func(t *testing.T) {
					var handler common.Closable
					var err error
					if direction == "inbound" {
						handler, err = proxymaninbound.NewHandler(ctx, &core.InboundHandlerConfig{
							ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
								Listen:         net.NewIPOrDomain(net.LocalHostIP),
								PortList:       &net.PortList{Range: []*net.PortRange{net.SinglePortRange(12345)}},
								StreamSettings: test.stream,
							}),
							ProxySettings: serial.ToTypedMessage(&vlessinbound.Config{Users: []*protocol.User{user}, Decryption: "none"}),
						})
					} else {
						handler, err = NewHandler(ctx, &core.OutboundHandlerConfig{
							SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{StreamSettings: test.stream}),
							ProxySettings: serial.ToTypedMessage(&vlessoutbound.Config{Vnext: &protocol.ServerEndpoint{
								Address: net.NewIPOrDomain(net.LocalHostIP),
								Port:    443,
								User:    user,
							}}),
						})
					}
					if err == nil {
						if direction == "inbound" && test.name == "xhttp-reality" {
							t.Run("api-add-user-vision", func(t *testing.T) {
								manager := handler.(proxy.GetInbound).GetInbound().(proxy.UserManager)
								user := &protocol.User{
									Email: "vision@test.invalid",
									Account: serial.ToTypedMessage(&vless.Account{
										Id:         "4784f9b8-a879-4fec-9718-ebddefa47751",
										Flow:       vless.XRV,
										Encryption: "none",
									}),
								}
								memoryUser, err := user.ToMemoryUser()
								if err != nil {
									t.Fatal(err)
								}
								count := manager.GetUsersCount(ctx)
								err = manager.AddUser(ctx, memoryUser)
								if err == nil || !strings.Contains(err.Error(), "VLESS over XHTTP requires an empty flow without VLESS decryption") {
									t.Fatalf("expected unencrypted Vision user rejection, got %v", err)
								}
								if manager.GetUser(ctx, user.Email) != nil || manager.GetUsersCount(ctx) != count {
									t.Fatal("rejected Vision user was added to the inbound")
								}
							})
						}
						common.Must(handler.Close())
					}
					if test.wantErr {
						if err == nil || !strings.Contains(err.Error(), "VLESS "+direction+" requires XHTTP transport with REALITY security") {
							t.Fatalf("expected VLESS stream rejection, got %v", err)
						}
					} else if err != nil {
						t.Fatal(err)
					}
				})
			}
			for _, encryption := range []string{"", "none"} {
				name := encryption
				if name == "" {
					name = "omitted"
				}
				t.Run("unencrypted-vision/"+name, func(t *testing.T) {
					visionUser := &protocol.User{Account: serial.ToTypedMessage(&vless.Account{
						Id:         "4784f9b8-a879-4fec-9718-ebddefa47750",
						Flow:       vless.XRV,
						Encryption: encryption,
					})}
					stream := runtimeStreamSettings("splithttp", realityConfig)
					var handler common.Closable
					var err error
					setting := "encryption"
					if direction == "inbound" {
						setting = "decryption"
						handler, err = proxymaninbound.NewHandler(ctx, &core.InboundHandlerConfig{
							ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
								Listen:         net.NewIPOrDomain(net.LocalHostIP),
								PortList:       &net.PortList{Range: []*net.PortRange{net.SinglePortRange(12345)}},
								StreamSettings: stream,
							}),
							ProxySettings: serial.ToTypedMessage(&vlessinbound.Config{Users: []*protocol.User{visionUser}, Decryption: encryption}),
						})
					} else {
						handler, err = NewHandler(ctx, &core.OutboundHandlerConfig{
							SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{StreamSettings: stream}),
							ProxySettings: serial.ToTypedMessage(&vlessoutbound.Config{Vnext: &protocol.ServerEndpoint{
								Address: net.NewIPOrDomain(net.LocalHostIP),
								Port:    443,
								User:    visionUser,
							}}),
						})
					}
					if err == nil {
						common.Must(handler.Close())
					}
					if err == nil || !strings.Contains(err.Error(), "VLESS over XHTTP requires an empty flow without VLESS "+setting) {
						t.Fatalf("expected unencrypted Vision rejection, got %v", err)
					}
				})
			}
		})
	}

	t.Run("outbound-without-sender", func(t *testing.T) {
		_, err := NewHandler(ctx, &core.OutboundHandlerConfig{
			ProxySettings: serial.ToTypedMessage(&vlessoutbound.Config{Vnext: &protocol.ServerEndpoint{
				Address: net.NewIPOrDomain(net.LocalHostIP),
				Port:    443,
				User:    user,
			}}),
		})
		if err == nil || !strings.Contains(err.Error(), "VLESS outbound requires XHTTP transport with REALITY security") {
			t.Fatalf("expected VLESS stream rejection, got %v", err)
		}
	})
}

func TestFreedomStreamSettings(t *testing.T) {
	v, err := core.New(&core.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { common.Must(v.Close()) })
	ctx := context.WithValue(context.Background(), xrayKey, v)
	for _, test := range []struct {
		name   string
		sender *proxyman.SenderConfig
	}{
		{"without-sender", nil},
		{"default-raw", &proxyman.SenderConfig{}},
		{"raw-tls", &proxyman.SenderConfig{StreamSettings: runtimeStreamSettings("tcp", &tls.Config{})}},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := &core.OutboundHandlerConfig{ProxySettings: serial.ToTypedMessage(&freedom.Config{})}
			if test.sender != nil {
				config.SenderSettings = serial.ToTypedMessage(test.sender)
			}
			handler, err := NewHandler(ctx, config)
			if err != nil {
				t.Fatal(err)
			}
			common.Must(handler.Close())
		})
	}
}

func TestOutboundWithoutStatCounter(t *testing.T) {
	config := &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&stats.Config{}),
			serial.ToTypedMessage(&policy.Config{
				System: &policy.SystemPolicy{
					Stats: &policy.SystemPolicy_Stats{
						InboundUplink: true,
					},
				},
			}),
		},
	}

	v, _ := core.New(config)
	v.AddFeature(outbound.Manager(new(Manager)))
	ctx := context.WithValue(context.Background(), xrayKey, v)
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{}})
	h, _ := NewHandler(ctx, &core.OutboundHandlerConfig{
		Tag:           "tag",
		ProxySettings: serial.ToTypedMessage(&freedom.Config{Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}}}),
	})
	conn, _ := h.(*Handler).Dial(ctx, net.TCPDestination(net.DomainAddress("localhost"), 13146))
	_, ok := conn.(*stat.CounterConnection)
	if ok {
		t.Errorf("Expected conn to not be CounterConnection")
	}
}

func TestOutboundWithStatCounter(t *testing.T) {
	config := &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&stats.Config{}),
			serial.ToTypedMessage(&policy.Config{
				System: &policy.SystemPolicy{
					Stats: &policy.SystemPolicy_Stats{
						OutboundUplink:   true,
						OutboundDownlink: true,
					},
				},
			}),
		},
	}

	v, _ := core.New(config)
	v.AddFeature(outbound.Manager(new(Manager)))
	ctx := context.WithValue(context.Background(), xrayKey, v)
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{}})
	h, _ := NewHandler(ctx, &core.OutboundHandlerConfig{
		Tag:           "tag",
		ProxySettings: serial.ToTypedMessage(&freedom.Config{Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}}}),
	})
	conn, _ := h.(*Handler).Dial(ctx, net.TCPDestination(net.DomainAddress("localhost"), 13146))
	_, ok := conn.(*stat.CounterConnection)
	if !ok {
		t.Errorf("Expected conn to be CounterConnection")
	}
}

func TestTagsCache(t *testing.T) {
	test_duration := 10 * time.Second
	threads_num := 50
	delay := 10 * time.Millisecond
	tags_prefix := "node"

	tags := sync.Map{}
	counter := atomic.Uint64{}

	ohm, err := New(context.Background(), &proxyman.OutboundConfig{})
	if err != nil {
		t.Error("failed to create outbound handler manager")
	}
	config := &core.Config{
		App: []*serial.TypedMessage{},
	}
	v, _ := core.New(config)
	v.AddFeature(ohm)
	ctx := context.WithValue(context.Background(), xrayKey, v)

	stop_add_rm := false
	wg_add_rm := sync.WaitGroup{}
	addHandlers := func() {
		defer wg_add_rm.Done()
		for !stop_add_rm {
			time.Sleep(delay)
			idx := counter.Add(1)
			tag := fmt.Sprintf("%s%d", tags_prefix, idx)
			cfg := &core.OutboundHandlerConfig{
				Tag:           tag,
				ProxySettings: serial.ToTypedMessage(&freedom.Config{Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}}}),
			}
			if h, err := NewHandler(ctx, cfg); err == nil {
				if err := ohm.AddHandler(ctx, h); err == nil {
					// t.Log("add handler:", tag)
					tags.Store(tag, nil)
				} else {
					t.Error("failed to add handler:", tag)
				}
			} else {
				t.Error("failed to create handler:", tag)
			}
		}
	}

	rmHandlers := func() {
		defer wg_add_rm.Done()
		for !stop_add_rm {
			time.Sleep(delay)
			tags.Range(func(key interface{}, value interface{}) bool {
				if _, ok := tags.LoadAndDelete(key); ok {
					// t.Log("remove handler:", key)
					ohm.RemoveHandler(ctx, key.(string))
					return false
				}
				return true
			})
		}
	}

	selectors := []string{tags_prefix}
	wg_get := sync.WaitGroup{}
	stop_get := false
	getTags := func() {
		defer wg_get.Done()
		for !stop_get {
			time.Sleep(delay)
			_ = ohm.Select(selectors)
			// t.Logf("get tags: %v", tag)
		}
	}

	for i := 0; i < threads_num; i++ {
		wg_add_rm.Add(2)
		go rmHandlers()
		go addHandlers()
		wg_get.Add(1)
		go getTags()
	}

	time.Sleep(test_duration)
	stop_add_rm = true
	wg_add_rm.Wait()
	stop_get = true
	wg_get.Wait()
}
