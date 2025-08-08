package envConfig

var authConfig *AuthConfig

var (
	JwtSigningKey                  = ""
	InternalApiKey                 = ""
	IpProApiKey                    = ""
	IpProApiQueryKey               = ""
	CookieEncryptionKey            = ""
	AesEncryptionKey               = ""
	AuthTokenHeaderName            = ""
	ProxyAuthenticationUsername    = ""
	ProxyAuthenticationPassword    = ""
	DeviceRestrictionEncryptionKey = ""
	AgentApiKey                    = ""
)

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
	AgentApiKey                    string `mapstructure:"agentApiKey"`
}

// RetrieveAuthConfig returns the globally configured auth configuration
func RetrieveAuthConfig() *AuthConfig {
	return authConfig
}

func init() {
	// Initialize the global authConfig with ldflags values
	authConfig = &AuthConfig{
		JwtSigningKey:                  JwtSigningKey,
		InternalApiKey:                 InternalApiKey,
		IpProApiKey:                    IpProApiKey,
		IpProApiQueryKey:               IpProApiQueryKey,
		CookieEncryptionKey:            CookieEncryptionKey,
		AesEncryptionKey:               AesEncryptionKey,
		AuthTokenHeaderName:            AuthTokenHeaderName,
		ProxyAuthenticationUsername:    ProxyAuthenticationUsername,
		ProxyAuthenticationPassword:    ProxyAuthenticationPassword,
		DeviceRestrictionEncryptionKey: DeviceRestrictionEncryptionKey,
		AgentApiKey:                    AgentApiKey,
	}
}
