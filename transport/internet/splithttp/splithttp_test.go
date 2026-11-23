package splithttp

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	gotls "crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	goreality "github.com/xtls/reality"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/stat"
	"golang.org/x/net/http2"
)

func TestRequiresREALITY(t *testing.T) {
	for _, test := range []struct {
		name     string
		settings *internet.MemoryStreamConfig
	}{
		{name: "nil"},
		{name: "plain", settings: &internet.MemoryStreamConfig{ProtocolSettings: &Config{}}},
		{name: "tls", settings: &internet.MemoryStreamConfig{ProtocolSettings: &Config{}, SecurityType: "tls", SecuritySettings: &gotls.Config{}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			dest := net.TCPDestination(net.LocalHostIP, 443)
			if conn, err := Dial(context.Background(), dest, test.settings); err == nil || conn != nil {
				t.Fatalf("Dial without REALITY = %v, %v", conn, err)
			}
			if listener, err := ListenXH(context.Background(), net.LocalHostIP, 443, test.settings, nil); err == nil || listener != nil {
				t.Fatalf("ListenXH without REALITY = %v, %v", listener, err)
			}
		})
	}
}

func TestDownloadSettingsRequiresREALITY(t *testing.T) {
	for _, cached := range []bool{false, true} {
		t.Run(fmt.Sprintf("cached=%t", cached), func(t *testing.T) {
			settings := &internet.MemoryStreamConfig{
				ProtocolName: protocolName,
				ProtocolSettings: &Config{DownloadSettings: &internet.StreamConfig{
					ProtocolName: protocolName,
					TransportSettings: []*internet.TransportConfig{{
						ProtocolName: protocolName,
						Settings:     serial.ToTypedMessage(&Config{}),
					}},
				}},
				SecuritySettings: &reality.Config{},
			}
			if cached {
				settings.DownloadSettings = &internet.MemoryStreamConfig{ProtocolSettings: &Config{}}
			}
			conn, err := Dial(context.Background(), net.TCPDestination(net.LocalHostIP, 443), settings)
			if conn != nil || err == nil || !strings.Contains(err.Error(), "downloadSettings requires REALITY") {
				t.Fatalf("Dial without download REALITY = %v, %v", conn, err)
			}
		})
	}
}

func TestDownloadSettingsRequiresXHTTPDestination(t *testing.T) {
	for _, test := range []struct {
		name     string
		protocol string
		want     string
	}{
		{name: "raw", protocol: "tcp", want: "requires XHTTP transport"},
		{name: "missing destination", protocol: protocolName, want: "requires an address and port"},
	} {
		t.Run(test.name, func(t *testing.T) {
			settings := &internet.MemoryStreamConfig{
				ProtocolName:     protocolName,
				ProtocolSettings: &Config{DownloadSettings: &internet.StreamConfig{}},
				SecuritySettings: &reality.Config{},
				DownloadSettings: &internet.MemoryStreamConfig{
					ProtocolName:     test.protocol,
					ProtocolSettings: &Config{},
					SecuritySettings: &reality.Config{},
				},
			}
			conn, err := Dial(context.Background(), net.TCPDestination(net.LocalHostIP, 443), settings)
			if conn != nil || err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Dial with invalid download settings = %v, %v", conn, err)
			}
		})
	}
}

func TestHTTPClientUsesH2(t *testing.T) {
	for _, period := range []int64{0, -1, 15} {
		t.Run(fmt.Sprint(period), func(t *testing.T) {
			settings := &internet.MemoryStreamConfig{
				ProtocolSettings: &Config{Xmux: &XmuxConfig{HKeepAlivePeriod: period}},
				SecuritySettings: &reality.Config{},
			}
			client := createHTTPClient(net.TCPDestination(net.LocalHostIP, 443), settings).(*DefaultDialerClient)
			transport, ok := client.client.Transport.(*http2.Transport)
			if !ok || transport.AllowHTTP || transport.DialTLSContext == nil {
				t.Fatalf("expected REALITY HTTP/2 transport, got %#v", client.client.Transport)
			}
			want := time.Duration(period) * time.Second
			if period == 0 {
				want = net.ChromeH2KeepAlivePeriod
			} else if period < 0 {
				want = 0
			}
			if transport.ReadIdleTimeout != want {
				t.Fatalf("ReadIdleTimeout = %v, want %v", transport.ReadIdleTimeout, want)
			}
		})
	}
}

func newREALITYTransport(t *testing.T, config *Config, addConn internet.ConnHandler) (net.Destination, *internet.MemoryStreamConfig, *Listener) {
	t.Helper()
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	target.EnableHTTP2 = true
	target.TLS = &gotls.Config{
		MinVersion:       gotls.VersionTLS13,
		MaxVersion:       gotls.VersionTLS13,
		CurvePreferences: []gotls.CurveID{gotls.X25519},
	}
	target.StartTLS()
	t.Cleanup(target.Close)

	privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	shortID := make([]byte, 8)
	serverSettings := &internet.MemoryStreamConfig{
		ProtocolName:     protocolName,
		ProtocolSettings: config,
		SecuritySettings: &reality.Config{
			Type:        "tcp",
			Dest:        target.Listener.Addr().String(),
			ServerNames: []string{"localhost"},
			PrivateKey:  privateKey.Bytes(),
			ShortIds:    [][]byte{shortID},
		},
	}
	port := tcp.PickPort()
	listener, err := ListenXH(context.Background(), net.LocalHostIP, port, serverSettings, addConn)
	if err != nil {
		t.Fatal(err)
	}
	ln := listener.(*Listener)
	t.Cleanup(func() { ln.server.Close() })
	// REALITY checks unfinished target probes on a five-second interval.
	probeKey := target.Listener.Addr().String() + " localhost 2"
	deadline := time.Now().Add(10 * time.Second)
	for {
		value, _ := goreality.GlobalPostHandshakeRecordsLens.Load(probeKey)
		if _, ready := value.([]int); ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("REALITY target probe did not complete")
		}
		time.Sleep(time.Millisecond)
	}
	if ln.server.Protocols.HTTP1() || !ln.server.Protocols.UnencryptedHTTP2() {
		t.Fatal("listener must serve only decrypted REALITY HTTP/2")
	}
	settings := &internet.MemoryStreamConfig{
		ProtocolName:     protocolName,
		ProtocolSettings: config,
		SecuritySettings: &reality.Config{
			Fingerprint: "chrome",
			ServerName:  "localhost",
			PublicKey:   privateKey.PublicKey().Bytes(),
			ShortId:     shortID,
		},
	}
	dest := net.TCPDestination(net.LocalHostIP, port)
	t.Cleanup(func() {
		client, _ := getHTTPClient(context.Background(), dest, settings)
		client.(*DefaultDialerClient).client.CloseIdleConnections()
	})
	return dest, settings, ln
}

func Test_ListenXHAndDial_REALITY(t *testing.T) {
	for _, mode := range []string{"stream-one", "stream-up", "packet-up", "auto", "", "auto-download"} {
		for _, method := range []string{"POST", "PUT", "OPTIONS"} {
			t.Run(mode+"/"+method, func(t *testing.T) {
				config := &Config{Path: "/sh?ed=2048", Mode: mode, UplinkHTTPMethod: method}
				if mode == "packet-up" {
					config.ScMaxEachPostBytes = &RangeConfig{From: 3, To: 3}
				}
				if mode == "auto-download" {
					config.Mode = "auto"
				}
				dest, settings, _ := newREALITYTransport(t, config, func(conn stat.Connection) {
					go func() {
						defer conn.Close()
						var b [5]byte
						if _, err := io.ReadFull(conn, b[:]); err == nil {
							conn.Write(append([]byte("echo:"), b[:]...))
						}
					}()
				})
				if mode == "auto-download" {
					config.DownloadSettings = &internet.StreamConfig{
						Address:      net.NewIPOrDomain(dest.Address),
						Port:         uint32(dest.Port),
						ProtocolName: protocolName,
						TransportSettings: []*internet.TransportConfig{{
							ProtocolName: protocolName,
							Settings:     serial.ToTypedMessage(&Config{Path: "/sh?ed=2048"}),
						}},
						SecurityType:     serial.GetMessageType(&reality.Config{}),
						SecuritySettings: []*serial.TypedMessage{serial.ToTypedMessage(settings.SecuritySettings.(*reality.Config))},
					}
					t.Cleanup(func() {
						if download := settings.DownloadSettings; download != nil {
							client, _ := getHTTPClient(context.Background(), *download.Destination, download)
							client.(*DefaultDialerClient).client.CloseIdleConnections()
						}
					})
				}
				for range 2 {
					result := make(chan error, 1)
					go func() {
						conn, err := Dial(context.Background(), dest, settings)
						if err != nil {
							result <- err
							return
						}
						defer conn.Close()
						if _, err := conn.Write([]byte("hello")); err != nil {
							result <- err
							return
						}
						var b [10]byte
						_, err = io.ReadFull(conn, b[:])
						if err == nil && string(b[:]) != "echo:hello" {
							err = fmt.Errorf("response = %q", b[:])
						}
						result <- err
					}()
					select {
					case err := <-result:
						if err != nil {
							t.Fatal(err)
						}
					case <-time.After(5 * time.Second):
						t.Fatal("REALITY transport exchange timed out")
					}
				}
			})
		}
	}
}

func newTestRequestHandler(t *testing.T, config *Config, addConn internet.ConnHandler) *requestHandler {
	t.Helper()
	h := &requestHandler{
		config:    config,
		host:      config.Host,
		path:      config.GetNormalizedPath(),
		ln:        &Listener{config: config, addConn: addConn},
		sessionMu: &sync.Mutex{},
		localAddr: &net.TCPAddr{IP: net.LocalHostIP.IP(), Port: 443},
	}
	t.Cleanup(func() {
		h.sessions.Range(func(key, value any) bool {
			s := value.(*httpSession)
			s.isFullyConnected.Close()
			s.uploadQueue.Close()
			return true
		})
	})
	return h
}

func Test_CORSPreflightStillAnswered(t *testing.T) {
	h := newTestRequestHandler(t, &Config{Path: "/sh", Mode: "packet-up"}, nil)
	req := httptest.NewRequest("OPTIONS", "https://localhost/sh/", nil)
	req.Header.Set("Origin", "https://example.com")
	req.Header.Set("Access-Control-Request-Method", "POST")
	writer := httptest.NewRecorder()
	h.ServeHTTP(writer, req)
	if writer.Code != http.StatusOK {
		t.Fatalf("preflight status = %d", writer.Code)
	}
	if got := writer.Header().Get("Access-Control-Allow-Methods"); got != "POST" {
		t.Errorf("Allow-Methods = %q", got)
	}
}

func TestRequestHandlerPacketUp(t *testing.T) {
	for _, method := range []string{"POST", "PUT", "OPTIONS"} {
		for _, placement := range []string{PlacementBody, PlacementHeader, PlacementCookie} {
			t.Run(method+"/"+placement, func(t *testing.T) {
				config := &Config{Path: "/sh", Mode: "packet-up", UplinkDataPlacement: placement, UplinkDataKey: "data"}
				h := newTestRequestHandler(t, config, nil)
				req := httptest.NewRequest(method, "https://localhost/sh/", nil)
				if err := config.FillPacketRequest(req, "session", "0", buf.MergeBytes(nil, []byte("hello"))); err != nil {
					t.Fatal(err)
				}
				writer := httptest.NewRecorder()
				h.ServeHTTP(writer, req)
				if writer.Code != http.StatusOK {
					t.Fatalf("upload status = %d", writer.Code)
				}
				var payload [5]byte
				if _, err := io.ReadFull(h.upsertSession("session").uploadQueue, payload[:]); err != nil || string(payload[:]) != "hello" {
					t.Fatalf("payload = %q, %v", payload[:], err)
				}
			})
		}
	}
}

func TestRequestHandlerMaxUpload(t *testing.T) {
	config := &Config{Path: "/sh", Mode: "packet-up", ScMaxEachPostBytes: &RangeConfig{From: 5, To: 5}}
	for _, knownLength := range []bool{false, true} {
		t.Run(fmt.Sprint(knownLength), func(t *testing.T) {
			h := newTestRequestHandler(t, config, nil)
			req := httptest.NewRequest("POST", "https://localhost/sh/", nil)
			if err := config.FillPacketRequest(req, "session", "0", buf.MergeBytes(nil, []byte("toolong"))); err != nil {
				t.Fatal(err)
			}
			if !knownLength {
				req.ContentLength = -1
			}
			writer := httptest.NewRecorder()
			h.ServeHTTP(writer, req)
			if writer.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("upload status = %d, want 413", writer.Code)
			}
		})
	}
}

func TestRequestHandlerHostAndPath(t *testing.T) {
	h := newTestRequestHandler(t, &Config{Host: "localhost", Path: "/sh"}, nil)
	for _, url := range []string{"https://other/sh/", "https://localhost/wrong/"} {
		req := httptest.NewRequest("POST", url, nil)
		writer := httptest.NewRecorder()
		h.ServeHTTP(writer, req)
		if writer.Code != http.StatusNotFound {
			t.Errorf("%s status = %d, want 404", url, writer.Code)
		}
	}
}

func TestRequestHandlerRemoteAddr(t *testing.T) {
	config := &Config{Path: "/sh", Mode: "stream-one"}
	var remoteAddr string
	h := newTestRequestHandler(t, config, func(conn stat.Connection) {
		remoteAddr = conn.RemoteAddr().String()
		conn.Close()
	})
	h.socketSettings = &internet.SocketConfig{TrustedXForwardedFor: []string{"X-Forwarded-For"}}
	req := httptest.NewRequest("POST", "https://localhost/sh/", bytes.NewReader(nil))
	config.FillStreamRequest(req, "", "")
	req.Header.Set("X-Forwarded-For", "1.1.1.1")
	writer := httptest.NewRecorder()
	h.ServeHTTP(writer, req)
	if writer.Code != http.StatusOK || remoteAddr != "1.1.1.1:0" {
		t.Fatalf("status = %d, remote addr = %q", writer.Code, remoteAddr)
	}
}

func Test_ServerMaxHeaderBytes(t *testing.T) {
	config := &Config{Path: "/sh", Mode: "packet-up", ServerMaxHeaderBytes: 2048}
	dest, settings, _ := newREALITYTransport(t, config, nil)
	client, _ := getHTTPClient(context.Background(), dest, settings)
	req, err := http.NewRequest("GET", "https://localhost/sh/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Big", strings.Repeat("a", 8192))
	resp, err := client.(*DefaultDialerClient).client.Do(req)
	if err == nil {
		defer resp.Body.Close()
		t.Fatalf("oversized HTTP/2 header unexpectedly accepted with status %d", resp.StatusCode)
	}
	if !strings.Contains(err.Error(), "PROTOCOL_ERROR") {
		t.Fatalf("oversized header error = %v, want HTTP/2 PROTOCOL_ERROR", err)
	}
}
