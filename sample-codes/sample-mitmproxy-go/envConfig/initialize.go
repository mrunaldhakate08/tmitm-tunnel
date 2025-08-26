package envConfig

import (
	"github.com/spf13/viper"
	"log"
	"os"
	"strings"
)

const EnvConfigPath = "ENV_CONFIG_PATH"

func init() {
	configPath := os.Getenv(EnvConfigPath)
	if strings.TrimSpace(configPath) == "" {
		configPath = ".envConfig"
	}
	dir, err := os.ReadDir(configPath)
	if err != nil {
		log.Fatalln("Could not files from the config path", configPath)
	}
	for _, dirEntry := range dir {
		if !dirEntry.IsDir() {
			viper.SetConfigFile(configPath + "/" + dirEntry.Name())
			err := viper.MergeInConfig()
			if err != nil {
				log.Panicln("Failed to load configuration", err)
			}
		}
	}
	viper.AutomaticEnv()
}
