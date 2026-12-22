package service

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// RenderTemplate returns a native OS service definition for running rushhush-server without Docker.
func RenderTemplate(exePath, workDir string) (filename string, content string) {
	switch runtime.GOOS {
	case "linux":
		return "rushhush-server.service", fmt.Sprintf(`[Unit]
Description=RushHush Self-Hosted Voice Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=%s
ExecStart=%s serve
Restart=always
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
`, workDir, exePath)
	case "darwin":
		return "app.rushhush.server.plist", fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>app.rushhush.server</string>
  <key>WorkingDirectory</key><string>%s</string>
  <key>ProgramArguments</key>
  <array><string>%s</string><string>serve</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict>
</plist>
`, workDir, exePath)
	default:
		return "install-rushhush-service.ps1", fmt.Sprintf(`# Run in elevated PowerShell to register RushHush as an auto-start scheduled task
$action = New-ScheduledTaskAction -Execute '%s' -Argument 'serve' -WorkingDirectory '%s'
$trigger = New-ScheduledTaskTrigger -AtStartup
Register-ScheduledTask -TaskName 'RushHushServer' -Action $action -Trigger $trigger -RunLevel Highest -Force
Start-ScheduledTask -TaskName 'RushHushServer'
`, exePath, workDir)
	}
}

// WriteServiceFile writes the generated service definition file beside the executable/cwd.
func WriteServiceFile() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	wd, err := os.Getwd()
	if err != nil {
		wd = filepath.Dir(exe)
	}
	name, content := RenderTemplate(exe, wd)
	out := filepath.Join(wd, name)
	if err := os.WriteFile(out, []byte(content), 0o644); err != nil {
		return "", err
	}
	return out, nil
}
