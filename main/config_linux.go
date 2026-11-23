
 //go:build linux

package main

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func setHardcodedConfig(config []byte) error {
	fd, err := unix.MemfdCreate("xray_config", 0)
	if err != nil {
		return fmt.Errorf("memfd_create: %w", err)
	}

	// 保持 fd 打开，供 /proc/self/fd 访问。
	// 不要在这里 Close(fd)。

	for len(config) > 0 {
		n, err := unix.Write(fd, config)
		if err != nil {
			return fmt.Errorf("write memfd: %w", err)
		}
		if n == 0 {
			return fmt.Errorf("write memfd: no progress")
		}
		config = config[n:]
	}

	if _, err := unix.Seek(fd, 0, 0); err != nil {
		return fmt.Errorf("seek memfd: %w", err)
	}

	configPath := fmt.Sprintf("/proc/self/fd/%d", fd)

	os.Args = []string{
		os.Args[0],
		"run",
		"-config",
		configPath,
	}

	return nil
}
