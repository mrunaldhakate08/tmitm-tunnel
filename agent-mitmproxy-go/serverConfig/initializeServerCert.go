package serverConfig

import (
	"agent-mitmproxy-go/envConfig"
	"agent-mitmproxy-go/loggerComponents/server_log_recorder"
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/cert"
	"os"
)

var certificate = `-----BEGIN CERTIFICATE-----`

func LoadCertificateConfig(config *Config) *cert.CertStore {
	funcName := "func LoadCertificateConfig(config *Config) *cert.CA"
	l, err := cert.NewPathLoader(config.CertPath)
	if err != nil {
		server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, filePath+"/initializeServerCert.go", packageName, funcName, map[string]interface{}{
			"CertPath": config.CertPath,
		}, err.Error(), "Error occurred in loading the path of given certificate authority.")
		os.Exit(1)
	}
	ca, err := cert.NewCertStore(l)

	if err != nil {
		server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, filePath+"/initializeServerCert.go", packageName, funcName, map[string]interface{}{
			"CertPath": config.CertPath,
		}, err.Error(), "Error occurred in parsing the certificate authority.")
		os.Exit(1)
	}

	server_log_recorder.WriteDebugLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, filePath+"/initializeServerCert.go", packageName, funcName, map[string]interface{}{}, "Certificate Authority loaded on mitm server successfuly.")

	return ca
}
