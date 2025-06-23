package envConfig

import (
	"log"

	"github.com/spf13/viper"
)

var auditConfig *AuditConfig

type AuditConfig struct {
	AuditReceiverAddress string `mapstructure:"auditReceiverAddress"`
}

func RetrieveAuditConfig() *AuditConfig {
	if auditConfig == nil {
		auditConfig = &AuditConfig{}
		err := viper.UnmarshalKey("auditingConfig", auditConfig)
		if err != nil {
			log.Println("Error reading audit config")
		}
	}
	return auditConfig
}
