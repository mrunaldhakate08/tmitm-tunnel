package envConfig

import (
	"github.com/spf13/viper"
	"log"
)

var staticEnv *StaticEnv

type StaticEnv struct {
	ShopifyNonPlusFlowKey string `mapstructure:"shopifyNonPlusFlowKey"`
	ShopifyPlusFlowKey    string `mapstructure:"shopifyPlusFlowKey"`
	GoogleFlowKey         string `mapstructure:"googleFlowKey"`
	GoogleAppKey          string `mapstructure:"googleAppKey"`
	ShopifyAppKey         string `mapstructure:"shopifyAppKey"`
}

func RetrieveStaticEnvConfig() *StaticEnv {
	if staticEnv == nil {
		staticEnv = &StaticEnv{}
		err := viper.UnmarshalKey("staticEnv", staticEnv)
		if err != nil {
			log.Println("Error reading auth config")
		}
	}
	return staticEnv
}
