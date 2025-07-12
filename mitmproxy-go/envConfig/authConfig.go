package envConfig

import (
	"log"

	"github.com/spf13/viper"
)

var authConfig *AuthConfig

type AuthConfig struct {
	JwtSigningKey                  string `mapstructure:"jwtSigningKey"`
	InternalApiKey                 string `mapstructure:"internalApiKey"`
	IpProApiKey                    string `mapstructure:"ipProApiKey"`
	IpProApiQueryKey               string `mapstructure:"ipProApiQueryKey"`
	CookieEncryptionKey            string `mapstructure:"cookieEncryptionKey"`
	AesEncryptionKey               string `mapstructure:"aesEncryptionKey"`
	AuthTokenHeaderName            string `mapstructure:"authTokenHeaderName"`
	ProxyAuthenticationUsername    string `mapstructure:"proxyAuthenticationUsername"`
	ProxyAuthenticationPassword    string `mapstructure:"proxyAuthenticationPassword"`
	DeviceRestrictionEncryptionKey string `mapstructure:"deviceRestrictionEncryptionKey"`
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
