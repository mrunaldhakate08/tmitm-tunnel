package redisConnection

import (
	"context"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"

	"github.com/go-redis/redis/v8"
)

var Client *redis.Client

var (

	// DB Details To connect
	username           = envConfig.RetrieveRedisConfig().RedisUsername
	password           = envConfig.RetrieveRedisConfig().RedisPassword
	connectionEndpoint = envConfig.RetrieveRedisConfig().RedisHost + ":" + envConfig.RetrieveRedisConfig().RedisPort
	redisDB            = envConfig.RetrieveRedisConfig().RedisDB
)

func EstablishConnection() {
	logger.Info("Initiating Redis Server Connection")
	logger.Debug("Connection Endpoint: %s", connectionEndpoint)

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
		logger.Error("Redis Server Connection Failed - Error: %s", err)
	} else {
		Client = client
		logger.Info("Redis Server connected successfully")
	}

}
