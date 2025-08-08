package main

import (
	_ "agent-mitmproxy-go/envConfig"
	"agent-mitmproxy-go/loggerComponents/server_log_recorder"
	"agent-mitmproxy-go/serverComponents/serverHealthCheckHandlers"
	"agent-mitmproxy-go/serverConfig"
	"agent-mitmproxy-go/services"
	_ "agent-mitmproxy-go/storage/localStorage"
)

func main() {
	// Initializing the Server Debug and Error Logs Streams
	server_log_recorder.InitializeServerLogStream()

	// Initializing server configurations onto the system
	config := serverConfig.LoadServerConfig()

	// Initializing Local Storage
	services.InitSessionManager()

	// Loading the Certificate Authority in MITM server engine
	certificateAuthority := serverConfig.LoadCertificateConfig(config)

	// Launch Healthcheck for the CASB Server
	go serverHealthCheckHandlers.StartHealthCheckService()

	// Launching the MITM service
	serverConfig.LaunchMitmServer(config, certificateAuthority)
}
