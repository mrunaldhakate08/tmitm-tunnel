package main

import (
	"mitmproxy-go/loggerComponents/live_log_stream"
	"mitmproxy-go/serverConfig"
	"mitmproxy-go/storage/mongoDb/connection"
)

func main() {
	config := serverConfig.LoadServerConfig()

	connection.EstablishConnection()

	live_log_stream.InitializeLiveLogStream(config)

	certificateAuthority := serverConfig.LoadCertificateConfig(config)

	serverConfig.LaunchMitmServer(config, certificateAuthority)
}
