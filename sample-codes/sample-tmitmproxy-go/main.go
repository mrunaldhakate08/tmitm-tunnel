package main

import (
	"mitmproxy-go/serverConfig"
)

func main() {

	// Initializing server configurations onto the system
	config := serverConfig.LoadServerConfig()

	// Initializing the database connection
	//connection.EstablishConnection()

	// Loading the Certificate Authority in MITM server engine
	certificateAuthority := serverConfig.LoadCertificateConfig(config)

	// Launching the MITM service
	serverConfig.LaunchMitmServer(config, certificateAuthority)
}
