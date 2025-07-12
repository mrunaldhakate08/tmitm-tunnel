package envConfig

import (
	"github.com/spf13/viper"
	"log"
)

var loadedServerConfig *ServerConfig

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

func RetrieveServerConfig() *ServerConfig {
	if loadedServerConfig == nil {
		serverConfig := &ServerConfig{}
		err := viper.UnmarshalKey("server", serverConfig)
		if err != nil {
			log.Fatalln("Error reading server config", err)
		}
		loadedServerConfig = serverConfig
	}
	return loadedServerConfig
}
