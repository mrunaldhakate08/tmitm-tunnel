package connection

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/utility"
	"os"

	log "github.com/sirupsen/logrus"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.mongodb.org/mongo-driver/mongo/readpref"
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
	dbConnectionString   = "%s://%s:%s@%s:%s/%s?%s"
	timeOutConnection    = "/?timeoutMS=" + envConfig.RetrieveMongoDbConfig().MongoTimeOutConnection
	queryStringTls       = "&tls=true&replicaSet=rs0&readpreference=secondaryPreferred&retryWrites=false"

	// Variables for logs
	packageName = "connection"
	filePath    = utility.GetWorkingDirectory() + "/storage/mongoDb/connection/connection.go"
)

func EstablishConnection() {
	funcName := "func EstablishConnection()"
	var clientSetup *mongo.Client
	connectionURI := fmt.Sprintf("%s://%s:%s@%s:%s/%s?%s", dbConnectionProtocol, username, password, clusterEndpoint, "27017", dbName, timeOutConnection)
	// fmt.Println("MongoDB Connection URI:", connectionURI)

	if envConfig.RetrieveMongoDbConfig().MongoDbTlsMethod == true {
		connectionURI += queryStringTls
		var err error
		tlsConfig := getCustomTLSConfig(tlsFilePath)
		clientSetup, err = mongo.Connect(context.TODO(), options.Client().ApplyURI(connectionURI).SetTLSConfig(tlsConfig))
		if err != nil {
			server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, filePath, packageName, funcName, map[string]interface{}{}, err.Error(), "Error occurred while connecting to mongodb TLS cluster")
			os.Exit(1)
		} else {
			go server_log_recorder.WriteDebugLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, filePath, packageName, funcName, map[string]interface{}{}, "Connection established with  mongodb TLS cluster")
		}
	} else {
		var err error
		clientSetup, err = mongo.Connect(context.TODO(), options.Client().ApplyURI(connectionURI))
		if err != nil {
			server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, filePath, packageName, funcName, map[string]interface{}{}, err.Error(), "Error occurred while connecting to mongodb TLS cluster")
			os.Exit(1) //THis part is throwing error
		} else {
			go server_log_recorder.WriteDebugLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, filePath, packageName, funcName, map[string]interface{}{}, "Connection established with  mongodb cluster")
		}
	}

	if err := clientSetup.Ping(context.TODO(), readpref.Primary()); err != nil {
		server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, filePath, packageName, funcName, map[string]interface{}{
			"username":             username,
			"password":             "************",
			"dbName":               dbName,
			"dbConnectionProtocol": dbConnectionProtocol,
			"clusterEndpoint":      clusterEndpoint,
			"tlsFilePath":          tlsFilePath,
			"timeOutConnection":    timeOutConnection,
			"queryStringTls":       queryStringTls,
			"dbConnectionString":   fmt.Sprintf(dbConnectionString, dbConnectionProtocol, username, "************", clusterEndpoint, dbName),
		}, err.Error(), "Ping test on mongoDb cluster is failed, connection terminated.")
		log.Println("MongoDb Connection Failed")
		os.Exit(1)

	} else {
		log.Println("Database Connected Successfully.")
		go server_log_recorder.WriteDebugLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, filePath, packageName, funcName, map[string]interface{}{}, "Ping test on mongoDb cluster successful.")
	}
	Client = clientSetup
	go server_log_recorder.WriteDebugLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, filePath, packageName, funcName, map[string]interface{}{}, "MongoDb connection successfully established.")
}

func getCustomTLSConfig(caFile string) *tls.Config {
	funcName := "func getCustomTLSConfig(caFile string) *tls.Config "
	tlsConfig := new(tls.Config)
	certs, err := os.ReadFile(caFile)
	if err != nil {
		go server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, filePath, packageName, funcName, map[string]interface{}{
			"caFile": caFile,
		}, err.Error(), "Error occurred while reading the CA file for mongoDb TLS connection cluster")
		return tlsConfig
	}

	tlsConfig.RootCAs = x509.NewCertPool()
	ok := tlsConfig.RootCAs.AppendCertsFromPEM(certs)

	if !ok {
		go server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, filePath, packageName, funcName, map[string]interface{}{
			"caFile": caFile,
		}, err.Error(), "Error occurred while parsing CA pem file for mongoDb TLS connection cluster")
		return tlsConfig
	}
	go server_log_recorder.WriteDebugLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, filePath, packageName, funcName, map[string]interface{}{}, "Successfully parsed TLS pem file for mongoDb TLS connection cluster.")

	return tlsConfig
}
