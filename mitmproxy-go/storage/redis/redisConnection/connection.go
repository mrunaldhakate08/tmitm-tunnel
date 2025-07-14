package redisConnection

import (
	"context"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/utility"

	"github.com/go-redis/redis/v8"
)

var Client *redis.Client

var (
	// Path to the AWS CA file

	// DB Details To connect
	username           = envConfig.RetrieveRedisConfig().RedisUsername
	password           = envConfig.RetrieveRedisConfig().RedisPassword
	connectionEndpoint = envConfig.RetrieveRedisConfig().RedisHost + ":" + envConfig.RetrieveRedisConfig().RedisPort
	redisDB            = envConfig.RetrieveRedisConfig().RedisDB

	// Variables for logs
	packageName = "storage => redis => redisConnection"
	filePath    = utility.GetWorkingDirectory() + "/storage/redis/redisConnection/connection.go"
	fileName    = "connection.go"
	uuid        = envConfig.RetrieveServerConfig().ServerLoggerConstant
)

func EstablishConnection() {
	funcName := "func EstablishConnection()"
	go server_log_recorder.WriteDebugLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, filePath, packageName, funcName, map[string]interface{}{}, "Initiating Redis Server Connection "+connectionEndpoint)

	client := redis.NewClient(&redis.Options{
		Addr:     connectionEndpoint,
		Password: password,
		Username: username,
		DB:       redisDB, // Default DB
	})

	// Ping the Redis server to check the connection
	_, err := client.Ping(context.Background()).Result()
	if err != nil {
		Client = nil
		go server_log_recorder.WriteErrorLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, filePath, packageName, funcName, map[string]interface{}{}, err.Error(), "Redis Server Connection Failed..!! "+connectionEndpoint)
	} else {
		Client = client
		go server_log_recorder.WriteDebugLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, filePath, packageName, funcName, map[string]interface{}{}, "Redis Server connected successfully..! "+connectionEndpoint)
	}

}
