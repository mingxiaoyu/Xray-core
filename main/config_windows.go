
 //go:build windows

package main

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

const (
	pipeAccessOutbound = 0x00000002
	pipeTypeByte       = 0x00000000
	pipeReadModeByte   = 0x00000000
	pipeWait           = 0x00000000
)

func setHardcodedConfig(config []byte) error {
	pipeName := fmt.Sprintf(
    `\\.\pipe\xray_config_%d.json`,
    os.Getpid(),
	)

	name, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		return fmt.Errorf("pipe name: %w", err)
	}

	// 创建单向输出管道。
	handle, err := windows.CreateNamedPipe(
		name,
		pipeAccessOutbound,
		pipeTypeByte|pipeReadModeByte|pipeWait,
		1,
		uint32(len(config)),
		0,
		0,
		nil,
	)
	if err != nil {
		return fmt.Errorf("CreateNamedPipe: %w", err)
	}

	// 等待 Xray 打开管道，然后传输配置。
	go func() {
		defer windows.CloseHandle(handle)

		err := windows.ConnectNamedPipe(handle, nil)
		if err != nil && err != windows.ERROR_PIPE_CONNECTED {
			panic(fmt.Sprintf("ConnectNamedPipe: %v", err))
		}

		for len(config) > 0 {
			var written uint32

			err := windows.WriteFile(
				handle,
				config,
				&written,
				nil,
			)
			if err != nil {
				panic(fmt.Sprintf("WriteFile: %v", err))
			}

			if written == 0 {
				panic("WriteFile: no progress")
			}

			config = config[written:]
		}
	}()

	os.Args = []string{
		os.Args[0],
		"run",
		"-config",
		pipeName,
	}

	return nil
}
