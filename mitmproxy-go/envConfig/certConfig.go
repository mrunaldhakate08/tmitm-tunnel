package envConfig

import (
	"github.com/spf13/viper"
	"log"
)

var certConfig *CertConfig

type CertConfig struct {
	CertificateAuthorityPath string `mapstructure:"caFolderPath"`
}

func RetrieveCertConfig() *CertConfig {
	if certConfig == nil {
		certConfig = &CertConfig{}
		err := viper.UnmarshalKey("certificate", certConfig)
		if err != nil {
			log.Println("Error reading auth config")
		}
	}
	return certConfig
}
