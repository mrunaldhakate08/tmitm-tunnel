package envConfig

import (
	"github.com/spf13/viper"
	"log"
)

var authConfig *AuthConfig

type AuthConfig struct {
	SigningKey       string `mapstructure:"signingKey"`
	InternalApiKey   string `mapstructure:"internalApiKey"`
	IpProApiKey      string `mapstructure:"ipProApiKey"`
	IpProApiQueryKey string `mapstructure:"ipProApiQueryKey"`
	IvAESKey         string `mapstructure:"ivAESKey"`
}

func RetrieveAuthConfig() *AuthConfig {
	if authConfig == nil {
		authConfig = &AuthConfig{}
		err := viper.UnmarshalKey("auth", authConfig)
		if err != nil {
			log.Println("Error reading auth config")
		}
	}
	return authConfig
}
