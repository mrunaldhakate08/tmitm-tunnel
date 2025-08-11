package serverConfig

import (
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/cert"
	"os"
)

func LoadCertificateConfig(config *Config) *cert.CertStore {
	logger.SetRequestID(envConfig.RetrieveStaticEnvConfig().ServerOperationsId)
	logger.Info("Starting certificate configuration loading")
	logger.Debug("Certificate config loading details - CertPathConfigured: %t", config.CertPath != "")

	logger.Debug("Creating new certificate path loader")
	l, err := cert.NewPathLoader(config.CertPath)
	if err != nil {
		logger.Error("Failed to create certificate path loader - CertPathConfigured: %t, Error: %s", config.CertPath != "", err)
		os.Exit(1)
	}
	logger.Debug("Certificate path loader created successfully")

	logger.Debug("Creating new certificate store")
	ca, err := cert.NewCertStore(l)
	if err != nil {
		logger.Error("Failed to create certificate store - CertPathConfigured: %t, Error: %s", config.CertPath != "", err)
		os.Exit(1)
	}
	logger.Debug("Certificate store created successfully")

	logger.Info("Certificate Authority loaded successfully on MITM server")
	logger.Debug("Certificate configuration completed - CertPathConfigured: %t", config.CertPath != "")

	return ca
}
