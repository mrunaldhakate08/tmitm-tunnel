package localStorage

func init() {
	// Get initial IP
	DeviceIp, _ = GetPublicIP()

	// Start smart network change detection
	detectNetworkChange()

	// Start fallback periodic updates (much less frequent)
	startPeriodicIPUpdate()
}
