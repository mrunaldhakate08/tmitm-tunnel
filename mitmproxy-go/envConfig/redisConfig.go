package envConfig

import (
	"log"

	"github.com/spf13/viper"
)

var loadedRedisConfig *RedisConfig

type RedisConfig struct {
	RedisHost     string `mapstructure:"redisHost"`
	RedisPort     string `mapstructure:"redisPort"`
	RedisUsername string `mapstructure:"redisUsername"`
	RedisPassword string `mapstructure:"redisPassword"`
	RedisDB       int    `mapstructure:"redisDB"`
}

func RetrieveRedisConfig() *RedisConfig {
	if loadedRedisConfig == nil {
		redisConfig := &RedisConfig{}
		err := viper.UnmarshalKey("redisConfig", redisConfig)
		if err != nil {
			log.Fatalln("Error reading server config", err)
		}
		loadedRedisConfig = redisConfig
	}
	return loadedRedisConfig
}
