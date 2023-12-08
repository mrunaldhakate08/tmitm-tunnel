package connection

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.mongodb.org/mongo-driver/mongo/readpref"
	"mitmproxy-go/envConfig"
	"os"
)

var Client *mongo.Client

var (
	// Path to the AWS CA file
	tlsFilePath = envConfig.RetrieveMongoDbConfig().MongoDbTlsFilePath

	// DB Details To connect
	username             = envConfig.RetrieveMongoDbConfig().MongoDbUsername
	password             = envConfig.RetrieveMongoDbConfig().MongoDbPassword
	dbName               = envConfig.RetrieveMongoDbConfig().MongoDbName
	dbConnectionProtocol = envConfig.RetrieveMongoDbConfig().MongoDbProtocol
	clusterEndpoint      = envConfig.RetrieveMongoDbConfig().MongoDbURI
	dbConnectionString   = "%s%s:%s@%s/%s"
	queryString          = "?tls=true&replicaSet=rs0&readpreference=secondaryPreferred&retryWrites=false"

	// Variables for logs
	packageName = "storage => mongoDb => connection"
	fileName    = "connection.go"
	uuid        = envConfig.RetrieveServerConfig().ServerLoggerConstant
)

func EstablishConnection() {
	//funcName := "func EstablishConnection()"
	fmt.Println("in DB Connection")
	var clientSetup *mongo.Client
	connectionURI := fmt.Sprintf(dbConnectionString, dbConnectionProtocol, username, password, clusterEndpoint, dbName)
	if envConfig.RetrieveMongoDbConfig().MongoDbTlsMethod == true {
		connectionURI += queryString
		var err error
		tlsConfig := getCustomTLSConfig(tlsFilePath)
		clientSetup, err = mongo.Connect(context.TODO(), options.Client().ApplyURI(connectionURI).SetTLSConfig(tlsConfig))
		if err != nil {
			fmt.Errorf(err.Error())
			//logger.WriteErrorLog(uuid, uuid, packageName, fileName, funcName, "Client setup for Connection to db initiated", "", fmt.Sprint(err))
		} else {
			fmt.Println("Client setup for Connection to db initiated")

			//logger.WriteDebugLog(uuid, uuid, packageName, fileName, funcName, "Client setup for Connection to db initiated", "")
		}
	} else {
		var err error
		clientSetup, err = mongo.Connect(context.TODO(), options.Client().ApplyURI(connectionURI))
		if err != nil {

			fmt.Errorf(err.Error())

			//logger.WriteErrorLog(uuid, uuid, packageName, fileName, funcName, "Client setup for Connection to db initiated", "", fmt.Sprint(err))
		} else {
			fmt.Println("flag")

			fmt.Println("Client setup for Connection to db initiated")

			//logger.WriteDebugLog(uuid, uuid, packageName, fileName, funcName, "Client setup for Connection to db initiated", "")
		}
	}

	if err := clientSetup.Ping(context.TODO(), readpref.Primary()); err != nil {
		fmt.Errorf(err.Error())

		//logger.WriteErrorLog(uuid, uuid, packageName, fileName, funcName, "Ping Failed - Mongo DB Server Connection Failed ", "", fmt.Sprint(err))
	} else {
		fmt.Println("Client setup for Connection to db initiated")

		//logger.WriteDebugLog(uuid, uuid, packageName, fileName, funcName, "Ping Successful - Connected To The Mongo DB Server", "")
	}
	Client = clientSetup
	//logger.WriteDebugLog(uuid, uuid, packageName, fileName, funcName, "Successfully Established Connection to DB Server", "")
}

func getCustomTLSConfig(caFile string) *tls.Config {
	//funcName := "func getCustomTLSConfig(caFile string) *tls.Config "
	tlsConfig := new(tls.Config)
	certs, err := os.ReadFile(caFile)
	if err != nil {
		fmt.Errorf(err.Error())
		//logger.WriteErrorLog(uuid, uuid, packageName, fileName, funcName, "Error occurred while reading TLS pem file for mongoDb connection ", "", fmt.Sprint(err))
		return tlsConfig
	}

	tlsConfig.RootCAs = x509.NewCertPool()
	ok := tlsConfig.RootCAs.AppendCertsFromPEM(certs)

	if !ok {
		//logger.WriteErrorLog(uuid, uuid, packageName, fileName, funcName, "Failed parsing TLS pem file for mongoDb connection ", "", fmt.Sprint(err))
		return tlsConfig
	}
	//logger.WriteDebugLog(uuid, uuid, packageName, fileName, funcName, "Successfully parsed TLS pem file for mongoDb connection", "")
	return tlsConfig
}
