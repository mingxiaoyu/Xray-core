package conf

import (
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/proxyprotocol"
)

func addProxyProtocolMask(config *internet.StreamConfig, version uint32) {
	mask := serial.ToTypedMessage(&proxyprotocol.Config{Version: version})
	for _, existing := range config.Tcpmasks {
		if existing.Type == mask.Type {
			return
		}
	}
	// Put the header directly on the socket, before the other masks.
	config.Tcpmasks = append(config.Tcpmasks, mask)
}
