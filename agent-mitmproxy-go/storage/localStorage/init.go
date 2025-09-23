package localStorage

func init() {
	// Get initial IP
	ip, _ := GetPublicIP()
	setDeviceIp(ip)

	// Start smart network change detection
	detectNetworkChange()

	// Start fallback periodic updates (much less frequent)
	startPeriodicIPUpdate()

	ConfigureImageSource()
}
