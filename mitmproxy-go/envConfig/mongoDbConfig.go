package envConfig

import (
	"github.com/spf13/viper"
	"log"
)

var loadedMongoDbConfig *MongoDbConfig

type MongoDbConfig struct {
	MongoDbProtocol        string `mongoDbProtocol:"mongoDbProtocol"`
	MongoDbUsername        string `mongoDbUsername:"mongoDbUsername"`
	MongoDbPassword        string `mongoDbPassword:"mongoDbPassword"`
	MongoDbURI             string `MongoDbURI:"mongoDbURI"`
	MongoDbName            string `mongoDbName:"mongoDbName"`
	MongoDbTlsFilePath     string `mongoDbTlsFilePath:"mongoDbTlsFilePath"`
	MongoDbTlsMethod       bool   `mongoDbTlsMethod:"mongoDbTlsMethod"`
	MongoTimeOutConnection string `mongoDbTlsMethod:"mongoTimeOutConnection"`
}

func RetrieveMongoDbConfig() *MongoDbConfig {
	if loadedMongoDbConfig == nil {
		mongoDbConfig := &MongoDbConfig{}
		err := viper.UnmarshalKey("mongoDbConfig", mongoDbConfig)
		if err != nil {
			log.Fatalln("Error reading server config", err)
		}
		loadedMongoDbConfig = mongoDbConfig
	}
	return loadedMongoDbConfig
}
