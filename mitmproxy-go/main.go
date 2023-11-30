package main

import (
	"mitmproxy-go/loggerComponents/live_log_stream"
	"mitmproxy-go/serverConfig"
)

func main() {
	config := serverConfig.LoadServerConfig()

	live_log_stream.InitializeLiveLogStream(config)

	certificateAuthority := serverConfig.LoadCertificateConfig(config)

	serverConfig.LaunchMitmServer(config, certificateAuthority)
}
