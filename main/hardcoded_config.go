
package main

import (
	"fmt"
	"os"
)

const hardcodedConfig = `{
    "log": {
        "loglevel": "info"
    },
    "routing": {
        "domainStrategy": "IPIfNonMatch",
        "rules": [{
                "ip": ["geoip:cn"],
                "outboundTag": "block"
            }, {
                "domain": ["geosite:cn"],
                "outboundTag": "block"
            }
        ]
    },
    "inbounds": [{
            "listen": "127.0.0.1",
            "tag": "dokodemo-in",
            "port": 4431,
            "protocol": "dokodemo-door",
            "settings": {

                "address": "www.nus.edu.sg",
                "port": 443,
                "network": "tcp"
            },
            "sniffing": {
                "enabled": true,
                "destOverride": [
                    "tls"
                ],
                "routeOnly": true
            }
        }, {
            "listen": "::",
            "port": 443,
            "protocol": "vless",
            "settings": {
                "clients": [{
                        "id": "cee39e7b-d883-453e-8fb8-6e92d0067e14",
                        "flow": ""
                    }
                ],
                "decryption": "none"
            },
            "streamSettings": {
                "network": "xhttp",
                "xhttpSettings": {
                    "path": "/"
                },
                "security": "reality",
                "realitySettings": {
                    "target": "127.0.0.1:4431",
                    "serverNames": [
                        "www.nus.edu.sg"
                    ],
                    "privateKey": "yM_i6It0EENhvtK7T6Z2WAVhHTpLbD_EeufwBYPSJkQ",
                    "shortIds": [
                        "05336a937efb5fb6"
                    ]
                }
            },
            "sniffing": {
                "enabled": true,
                "destOverride": [
                    "http",
                    "tls",
                    "quic"
                ]
            }
        }
    ],
    "outbounds": [{
            "protocol": "freedom",
            "tag": "direct"
        }, {
            "protocol": "blackhole",
            "tag": "block"
        }
    ],
    "routing": {
        "rules": [{
                "inboundTag": [
                    "dokodemo-in"
                ],
                "domain": [
                    "www.nus.edu.sg"
                ],
                "outboundTag": "direct"
            }, {
                "inboundTag": [
                    "dokodemo-in"
                ],
                "outboundTag": "block"
            }
        ]
    }
}
`

func init() {
	if len(os.Args) == 0 {
		panic("os.Args is empty")
	}

	if err := setHardcodedConfig([]byte(hardcodedConfig)); err != nil {
		panic(fmt.Sprintf("initialize hardcoded config failed: %v", err))
	}
}
