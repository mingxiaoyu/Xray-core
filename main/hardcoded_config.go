package main

import (
	"fmt"
	"os"
)

const hardcodedConfig = `{
    "log": {
        "loglevel": "info"
    },
    "inbounds": [{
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
                    "target": "www.nus.edu.sg:443",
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
    ]
}
`

func init() {
	if len(os.Args) != 1 {
		return
	}

	if err := setHardcodedConfig([]byte(hardcodedConfig)); err != nil {
		panic(fmt.Sprintf("initialize hardcoded config failed: %v", err))
	}
}
