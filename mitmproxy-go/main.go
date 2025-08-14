package main

import (
	"mitmproxy-go/apiHandlers"
	_ "mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/access_log_stream"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/serverComponents/serverHealthCheckHandlers"
	"mitmproxy-go/serverConfig"
	"mitmproxy-go/services/grpcService"
	"mitmproxy-go/storage/mongoDb/connection"
	"mitmproxy-go/storage/redis/redisConnection"
)

func main() {
	// Initializing the Server Debug and Error Logs Streams
	server_log_recorder.InitializeServerLogStream()

	// Initializing the structured logger
	logger.InitializeStructuredLogger()

	// Initializing server configurations onto the system
	config := serverConfig.LoadServerConfig()

	// Initializing the Server Access Logs Live Stream
	access_log_stream.InitializeLiveLogStream(config)

	// Initializing the database connection
	connection.EstablishConnection()

	//Connection to Redis Server
	redisConnection.EstablishConnection()

	// Initialize GRPC connection for Auditing
	grpcService.EstablishGrpcConnection()

	//load obfuscated code for all restriction
	apiHandlers.ObfuscateJavaScriptCodes()

	// Loading the Certificate Authority in MITM server engine
	certificateAuthority := serverConfig.LoadCertificateConfig(config)

	// Launch Healthcheck for the CASB Server
	go serverHealthCheckHandlers.StartHealthCheckService()

	// Launching the MITM service
	serverConfig.LaunchMitmServer(config, certificateAuthority)
}
