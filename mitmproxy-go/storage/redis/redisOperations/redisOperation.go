package redisoperations

import (
	"context"
	"fmt"
	"time"

	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/storage/redis/redisConnection"
	"mitmproxy-go/utility"
)

// Sliding TTL duration
const slidingTTL = 24 * time.Hour

var (
	uuid  = envConfig.RetrieveServerConfig().ServerLoggerConstant
	rcuid = envConfig.RetrieveServerConfig().ServerLoggerConstant
	// Variables for loservicesgs
	//mitmproxy-go/storage/redis/redisOperations/redisOperation.go
	packageName = "storage => redis => redisOperations => redisOperation"
	filePath    = utility.GetWorkingDirectory() + "/redis//redisOperations/redisOperation.go"
)

func CheckKeyExistsInRedisDb(key string) bool {
	exists, err := redisConnection.Client.Exists(context.Background(), key).Result()
	if err != nil {
		go server_log_recorder.WriteErrorLog(key,
			uuid, rcuid,
			filePath, packageName,
			"CheckKeyExistsInRedisDb",
			map[string]interface{}{},
			err.Error(),
			"Error checking key existence: "+key)
		return false
	}
	if exists == 0 {
		return false
	} else {
		return true
	}
}

func RetriveAllHashValuesForTheKey(key string) map[string]string {
	hashValues, err := redisConnection.Client.HGetAll(context.Background(), key).Result()
	if err != nil {
		go server_log_recorder.WriteErrorLog(key,
			uuid, rcuid,
			filePath, packageName,
			"RetriveAllHashValuesForTheKey",
			map[string]interface{}{},
			err.Error(),
			"Error getting hash values: "+key)
		return nil
	}
	return hashValues
}

func RetriveValueForTheKey(key string) string {
	value, err := redisConnection.Client.Get(context.Background(), key).Result()
	if err != nil {
		fmt.Println("Error getting value:", err)
		go server_log_recorder.WriteErrorLog(key,
			uuid, rcuid,
			filePath, packageName,
			"RetriveValueForTheKey",
			map[string]interface{}{},
			err.Error(),
			"Error getting value: "+key)
		return ""
	}
	return value
}

func SetValueForTheKey(key string, value string) bool {
	err := redisConnection.Client.Set(context.Background(), key, value, slidingTTL).Err()
	if err != nil {
		fmt.Println("Error setting value:", err)
		go server_log_recorder.WriteErrorLog(key,
			uuid, rcuid,
			filePath, packageName,
			"SetValueForTheKey",
			map[string]interface{}{},
			err.Error(),
			"Error setting value: "+key)
		return false
	}
	return true
}

func DeleteKeyFromRedisDb(key string) bool {
	deleted, err := redisConnection.Client.Del(context.Background(), key).Result()
	if err != nil {
		fmt.Println("Error deleting key:", err)
		go server_log_recorder.WriteErrorLog(key,
			uuid, rcuid,
			filePath, packageName,
			"DeleteKeyFromRedisDb",
			map[string]interface{}{},
			err.Error(),
			"Error deleting value: "+key)
		return false
	}
	if deleted == 0 {
		return false
	} else {
		return true
	}
}
