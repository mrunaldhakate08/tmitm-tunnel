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
	logger.Debug("Certificate config loading details - CertPath: %s", config.CertPath)

	logger.Debug("Creating new certificate path loader")
	l, err := cert.NewPathLoader(config.CertPath)
	if err != nil {
		logger.ErrorWithErr(err, "Failed to create certificate path loader for path: %s", config.CertPath)
		logger.Debug("Certificate path loader creation failed - CertPath: %s", config.CertPath)
		os.Exit(1)
	}
	logger.Debug("Certificate path loader created successfully")

	logger.Debug("Creating new certificate store")
	ca, err := cert.NewCertStore(l)
	if err != nil {
		logger.ErrorWithErr(err, "Failed to create certificate store for path: %s", config.CertPath)
		logger.Debug("Certificate store creation failed - CertPath: %s", config.CertPath)
		os.Exit(1)
	}
	logger.Debug("Certificate store created successfully")

	logger.Info("Certificate Authority loaded successfully on MITM server")
	logger.Debug("Certificate configuration completed - CertPath: %s", config.CertPath)

	return ca
}
