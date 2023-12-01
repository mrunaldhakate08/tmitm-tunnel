package envConfig

import (
	"github.com/spf13/viper"
	"log"
)

var loadedMoApiConfig *MoApiConfig

type MoApiConfig struct {
	HostNameRP string `HostName:"HostNameRP"`
}

func RetrieveMoApiConfig() *MoApiConfig {
	if loadedMoApiConfig == nil {
		moApiConfig := &MoApiConfig{}
		err := viper.UnmarshalKey("MoApiConfig", moApiConfig)
		if err != nil {
			log.Fatalln("Error reading server config", err)
		}
		loadedMoApiConfig = moApiConfig
	}
	return loadedMoApiConfig
}
