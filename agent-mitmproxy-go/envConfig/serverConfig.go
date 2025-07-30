package envConfig

var serverConfig *ServerConfig

var (
	TcpPort                    = ""
	StaticContentPort          = ""
	WebsocketPort              = ""
	HealthCheckServicePort     = ""
	ServerHost                 = ""
	SessionStoreSecret         = ""
	ServerLoggerConstant       = ""
	EnableDebuggingMode        = "false"
	BypassDatabaseSessionCheck = "false"
	ReverseProxyHost           = ""
)

type ServerConfig struct {
	TcpPort                    string `mapstructure:"tcpPort"`
	StaticContentPort          string `mapstructure:"staticContentPort"`
	WebsocketPort              string `mapstructure:"websocketPort"`
	HealthCheckServicePort     string `mapstructure:"healthCheckServicePort"`
	ServerHost                 string `mapstructure:"serverHost"`
	SessionStoreSecret         string `mapstructure:"sessionStoreSecret"`
	ServerLoggerConstant       string `mapstructure:"serverLoggerConstant"`
	EnableDebuggingMode        bool   `mapstructure:"enableDebuggingMode"`
	BypassDatabaseSessionCheck bool   `mapstructure:"bypassDatabaseSessionCheck"`
	ReverseProxyHost           string `mapstructure:"reverseProxyHost"`
}

// RetrieveServerConfig returns the globally configured server configuration
func RetrieveServerConfig() *ServerConfig {
	return serverConfig
}

// Helper function to convert string to bool
func stringToBool(s string) bool {
	return s == "true" || s == "True" || s == "TRUE" || s == "1"
}

func init() {
	// Initialize the global serverConfig with ldflags values
	serverConfig = &ServerConfig{
		TcpPort:                    TcpPort,
		StaticContentPort:          StaticContentPort,
		WebsocketPort:              WebsocketPort,
		HealthCheckServicePort:     HealthCheckServicePort,
		ServerHost:                 ServerHost,
		SessionStoreSecret:         SessionStoreSecret,
		ServerLoggerConstant:       ServerLoggerConstant,
		EnableDebuggingMode:        stringToBool(EnableDebuggingMode),
		BypassDatabaseSessionCheck: stringToBool(BypassDatabaseSessionCheck),
		ReverseProxyHost:           ReverseProxyHost,
	}
}
