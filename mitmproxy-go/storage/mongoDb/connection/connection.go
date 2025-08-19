package connection

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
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
	dbConnectionString   = "%s%s:%s@%s/%s?%s"
	timeOutConnection    = "/?timeoutMS=" + envConfig.RetrieveMongoDbConfig().MongoTimeOutConnection
	queryStringTls       = "&tls=true&replicaSet=rs0&readpreference=secondaryPreferred&retryWrites=false"
)

func EstablishConnection() {
	logger.Info("Initiating MongoDB Server Connection")
	logger.Debug("MongoDB connection details - Protocol: %s, Database: %s, Endpoint: %s, TLS: %t, TimeOut: %s",
		dbConnectionProtocol, dbName, clusterEndpoint, envConfig.RetrieveMongoDbConfig().MongoDbTlsMethod, timeOutConnection)

	var clientSetup *mongo.Client
	connectionURI := fmt.Sprintf(dbConnectionString, dbConnectionProtocol, username, password, clusterEndpoint, dbName, timeOutConnection)

	if envConfig.RetrieveMongoDbConfig().MongoDbTlsMethod == true {
		logger.Info("Establishing MongoDB connection with TLS")
		connectionURI += queryStringTls
		logger.Debug("TLS connection URI configured - TLS file path: %s", tlsFilePath)

		var err error
		tlsConfig := getCustomTLSConfig(tlsFilePath)
		logger.Debug("Custom TLS config prepared, attempting connection")
		clientSetup, err = mongo.Connect(context.TODO(), options.Client().ApplyURI(connectionURI).SetTLSConfig(tlsConfig))
		if err != nil {
			logger.Error("MongoDB TLS connection failed - Error: %s", err)
			os.Exit(1)
		} else {
			logger.Info("MongoDB TLS connection established successfully")
		}
	} else {
		logger.Info("Establishing MongoDB connection without TLS")
		var err error
		logger.Debug("Attempting non-TLS connection")
		clientSetup, err = mongo.Connect(context.TODO(), options.Client().ApplyURI(connectionURI))
		if err != nil {
			logger.Error("MongoDB connection failed - Error: %s", err)
			os.Exit(1)
		} else {
			logger.Info("MongoDB connection established successfully")
		}
	}

	logger.Info("Starting MongoDB connection ping test")
	if err := clientSetup.Ping(context.TODO(), readpref.Primary()); err != nil {
		logger.Error("MongoDB ping test failed - Error: %s", err)
		os.Exit(1)

	} else {
		logger.Info("MongoDB ping test successful - Connection verified")
		log.Println("Database Connected Successfully.")
	}
	Client = clientSetup
	logger.Info("MongoDB connection setup completed successfully")
}

func getCustomTLSConfig(caFile string) *tls.Config {
	logger.Info("Preparing custom TLS configuration for MongoDB")
	logger.Debug("TLS configuration details - CA file path: %s", caFile)

	tlsConfig := new(tls.Config)
	logger.Debug("Reading TLS CA certificate file")
	certs, err := os.ReadFile(caFile)
	if err != nil {
		logger.Error("Failed to read TLS CA certificate file - CA file: %s - Error: %s", caFile, err)
		return tlsConfig
	}
	logger.Debug("TLS CA certificate file read successfully")

	tlsConfig.RootCAs = x509.NewCertPool()
	logger.Debug("Parsing TLS certificates from PEM data")
	ok := tlsConfig.RootCAs.AppendCertsFromPEM(certs)

	if !ok {
		logger.Error("Failed to parse TLS certificates from PEM data - CA file: %s", caFile)
		return tlsConfig
	}
	logger.Info("Custom TLS configuration prepared successfully")

	return tlsConfig
}
