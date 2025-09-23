package localStorage

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

var (
	deviceIpValue atomic.Value
)

// DeviceIp is a getter for the atomic device IP value
func DeviceIp() string {
	if ip := deviceIpValue.Load(); ip != nil {
		return ip.(string)
	}
	return ""
}

// setDeviceIp atomically updates the device IP
func setDeviceIp(ip string) {
	deviceIpValue.Store(ip)
}

// GetPublicIP returns the public IP address by querying an external service
func GetPublicIP() (string, error) {
	// Create HTTP client with timeout
	client := &http.Client{
		Timeout: 10 * time.Second,
	}

	// Try multiple services in case one is down
	services := []string{
		"https://proxy.miniorange.com/agent/get-clientip",
	}

	for _, service := range services {
		resp, err := client.Get(service)
		if err != nil {
			continue
		}
		defer resp.Body.Close()

		if resp.StatusCode == 200 {
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				continue
			}
			return strings.TrimSpace(string(body)), nil
		}
	}

	return "", fmt.Errorf("failed to get public IP from any service")
}

// getCurrentInterface returns a string representation of the current active network interface
func getCurrentInterface() string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return ""
	}

	var activeInterfaces []string
	for _, iface := range interfaces {
		// Check if interface is up and running
		if iface.Flags&net.FlagUp != 0 && iface.Flags&net.FlagRunning != 0 {
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}

			for _, addr := range addrs {
				if ipnet, ok := addr.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
					// Include interface name and IP for more precise detection
					activeInterfaces = append(activeInterfaces, fmt.Sprintf("%s:%s", iface.Name, ipnet.IP.String()))
				}
			}
		}
	}

	// Return a combined string of all active interfaces
	return strings.Join(activeInterfaces, "|")
}

// detectNetworkChange monitors for network interface changes and updates IP accordingly
func detectNetworkChange() {
	// Only check IP when network interface changes
	// Monitor network events instead of polling
	lastInterface := getCurrentInterface()

	ticker := time.NewTicker(5 * time.Second)
	go func() {
		defer ticker.Stop()
		for range ticker.C {
			currentInterface := getCurrentInterface()
			if currentInterface != lastInterface {
				// Network changed, update IP
				newIP, err := GetPublicIP()
				if err == nil {
					setDeviceIp(newIP)
				} else {
					fmt.Println("Failed to update IP:", err)
				}
				lastInterface = currentInterface
			}
		}
	}()
}

// Fallback function for periodic IP updates (much less frequent)
func startPeriodicIPUpdate() {
	ticker := time.NewTicker(5 * time.Minute) // Only every 5 minutes as fallback
	go func() {
		defer ticker.Stop()
		for range ticker.C {
			newIP, err := GetPublicIP()
			if err == nil && newIP != DeviceIp() {
				setDeviceIp(newIP)
			}
		}
	}()
}
