package serverConfig

import (
	log "github.com/sirupsen/logrus"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/cert"
)

func LoadCertificateConfig(config *Config) *cert.CA {
	l, err := cert.NewPathLoader(config.CertPath)
	if err != nil {
		log.Fatal(err)
	}
	ca, err := cert.New(l)
	if err != nil {
		log.Fatal(err)
	}

	return ca
}
