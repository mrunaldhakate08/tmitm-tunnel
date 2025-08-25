package main

import (
	"context"
	_ "embed"
	"log"
	"net/http"
	"os/exec"

	// "runtime"
	"time"

	"watchdog-service/agentUpdateHandler"
	"watchdog-service/notifications"
	"watchdog-service/serviceControlHandler"

	"github.com/getlantern/systray"
	// "golang.org/x/sys/windows/svc"
)

//go:embed resources/mo-stop.ico
var iconNotRespondingData []byte

//go:embed resources/mo-running.ico
var iconRunningData []byte

//go:embed resources/mo-warning.ico
var iconWarningData []byte

//go:embed resources/green.ico
var iconGreenData []byte

//go:embed resources/red.ico
var iconRedData []byte

var monitoredProcess *exec.Cmd
var deviceServiceHealthy bool = false
var proxyServiceHealthy bool = false
var lastHealthCheck time.Time

// Menu items for dynamic status display
var mDeviceStatus *systray.MenuItem
var mCasbStatus *systray.MenuItem

const (
	DEVICE_MAC_AGENT_HEALTHCHECK_ENDPOINT   = "http://localhost:8438/"
	DEVICE_PROXY_AGENT_HEALTHCHECK_ENDPOINT = "http://localhost:8004/"
	CHECK_INTERVAL                          = 10 * time.Second
	HTTP_TIMEOUT                            = 10 * time.Second
	DEVICE_SERVICE_NAME = "miniorange-device-mac-agent"
	PROXY_SERVICE_NAME  = "miniorange-casb-agent"
)

var customerKey string

type Config struct {
	CustomerKey string `json:"customerKey"`
	DeviceMacAgentServiceName string `json:"deviceMacAgentServiceName"`
	ProxyServiceName string `json:"proxyServiceName"`
}

var config *Config

func main() {
	config = &Config{
		CustomerKey: customerKey,
		DeviceMacAgentServiceName: DEVICE_SERVICE_NAME,
		ProxyServiceName: PROXY_SERVICE_NAME,
	}
	startWatchdogApp()

}

// go run -ldflags "-X main.customerKey=123456 -H=windowsgui" main.go
// go build -ldflags "-X main.customerKey=123456 -H=windowsgui" main.go

// startWatchdogApp contains the original watchdog application logic
func startWatchdogApp() {
	systray.Run(onReady, onExit)
}

func onReady() {
	systray.SetIcon(iconWarningData) // Start with warning icon (services unhealthy by default)
	systray.SetTitle("miniOrange Watchdog")

	// Dynamic status display items (disabled, for display only)
	mDeviceStatus = systray.AddMenuItem("Device Agent - Not Responding", "Current status of Device Agent")

	mCasbStatus = systray.AddMenuItem("CASB Agent - Not Responding", "Current status of CASB Agent")

	systray.AddSeparator()

	mRestartDevice := systray.AddMenuItem("Restart/Repair Device Agent", "Restart Device Agent service")
	mRestartCasb := systray.AddMenuItem("Restart/Repair CASB Agent", "Restart CASB Agent service")
	systray.AddSeparator()

	mUpdate := systray.AddMenuItem("Update miniOrange CASB Agent", "Update miniOrange CASB Agent")

	// Health check monitoring goroutine
	go func() {
		for {
			checkServicesHealth()
			time.Sleep(CHECK_INTERVAL)
		}
	}()

	// Handle menu clicks
	go func() {
		for {
			select {
			case <-mRestartDevice.ClickedCh:
				serviceControlHandler.RestartService(DEVICE_SERVICE_NAME)
			case <-mRestartCasb.ClickedCh:
				serviceControlHandler.RestartService(PROXY_SERVICE_NAME)
			case <-mUpdate.ClickedCh:
				agentUpdateHandler.UpdateAgent(config.CustomerKey, config.DeviceMacAgentServiceName, config.ProxyServiceName)
			}
		}
	}()
}

func onExit() {
	log.Println("Exiting moAgent watchdog")
}

func checkServicesHealth() {
	deviceHealthy := isServiceHealthy(DEVICE_MAC_AGENT_HEALTHCHECK_ENDPOINT)
	proxyHealthy := isServiceHealthy(DEVICE_PROXY_AGENT_HEALTHCHECK_ENDPOINT)

	// Store previous states
	previousDeviceHealthy := deviceServiceHealthy
	previousProxyHealthy := proxyServiceHealthy

	// Update health states
	deviceServiceHealthy = deviceHealthy
	proxyServiceHealthy = proxyHealthy

	// Update menu items with current status
	if deviceHealthy {
		mDeviceStatus.SetTitle("Device Agent - Running")
		mDeviceStatus.SetIcon(iconGreenData)
	} else {
		mDeviceStatus.SetTitle("Device Agent - Not Responding")
		mDeviceStatus.SetIcon(iconRedData)
	}

	if proxyHealthy {
		mCasbStatus.SetTitle("CASB Agent - Running")
		mCasbStatus.SetIcon(iconGreenData)
	} else {
		mCasbStatus.SetTitle("CASB Agent - Not Responding")
		mCasbStatus.SetIcon(iconRedData)
	}

	// Update tray icon based on overall health status
	if deviceHealthy && proxyHealthy {
		systray.SetIcon(iconRunningData)
		systray.SetTooltip("All miniOrange services are running (Healthy)")
	} else {
		systray.SetIcon(iconWarningData)
		systray.SetTooltip("One or more miniOrange services are not responding (Unhealthy)")
	}

	// Handle device service status changes
	if deviceHealthy && !previousDeviceHealthy {
		notifications.ShowNotification("Device Service Restored", "miniOrange Device Agent is now running normally")
	} else if !deviceHealthy && previousDeviceHealthy {
		notifications.ShowNotification("Device Service Down", "miniOrange Device Agent is not responding, Attempting to restart...")
		serviceControlHandler.StartService(DEVICE_SERVICE_NAME)
	}

	// Handle CASB service status changes
	if proxyHealthy && !previousProxyHealthy {
		notifications.ShowNotification("CASB Service Restored", "miniOrange CASB Agent is now running normally")
	} else if !proxyHealthy && previousProxyHealthy {
		notifications.ShowNotification("CASB Service Down", "miniOrange CASB Agent is not responding, Attempting to restart...")
		serviceControlHandler.StartService(PROXY_SERVICE_NAME)
	}

	lastHealthCheck = time.Now()
}

func isServiceHealthy(endpoint string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), HTTP_TIMEOUT)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if err != nil {
		return false
	}

	client := &http.Client{
		Timeout: HTTP_TIMEOUT,
	}

	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()

	return resp.StatusCode == 200
}
