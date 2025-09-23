package redisoperations

import (
	"context"
	"time"

	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/storage/redis/redisConnection"
)

// Sliding TTL duration
const slidingTTL = 15 * time.Minute

func CheckKeyExistsInRedisDb(key string) bool {
	logger.Info("Checking key existence in Redis DB")
	logger.Debug("Key: %s", key)
	exists, err := redisConnection.Client.Exists(context.Background(), key).Result()
	if err != nil {
		logger.Error("Error checking key existence in Redis DB - Error: %s", err)
		return false
	}
	if exists == 0 {
		logger.Debug("Key does not exist in Redis DB")
		return false
	} else {
		logger.Debug("Key exists in Redis DB")
		return true
	}
}

func RetriveAllHashValuesForTheKey(key string) map[string]string {
	logger.Info("Retrieving all hash values for the key")
	logger.Debug("Key: %s", key)
	hashValues, err := redisConnection.Client.HGetAll(context.Background(), key).Result()
	if err != nil {
		logger.Error("Error retrieving all hash values for the key - Error: %s", err)
		return nil
	}
	logger.Info("Hash values retrieved for the key")
	logger.Debug("Hash values: %v", hashValues)
	return hashValues
}

func RetriveValueForTheKey(key string, logger *logger.Logger) string {
	logger.Info("Retrieving value for the key")
	logger.Debug("Key: %s", key)
	value, err := redisConnection.Client.Get(context.Background(), key).Result()
	if err != nil {
		logger.Error("Error retrieving value for the key - Error: %s", err)
		return ""
	}
	logger.Info("Value retrieved for the key")
	logger.Debug("Value: %s", value)
	return value
}

func SetValueForTheKey(key string, value interface{}, logger *logger.Logger) (bool, error) {
	logger.Info("Setting value for the key")
	logger.Debug("Key: %s, Value: %s", key, value)
	err := redisConnection.Client.Set(context.Background(), key, value, slidingTTL).Err()
	if err != nil {
		logger.Error("Error setting value for the key - Error: %s", err)
		return false, err
	}
	logger.Info("Value set for the key")
	return true, nil
}

func DeleteKeyFromRedisDb(key string) bool {
	logger.Info("Deleting key from Redis DB")
	logger.Debug("Key: %s", key)
	deleted, err := redisConnection.Client.Del(context.Background(), key).Result()
	if err != nil {
		logger.Error("Error deleting key from Redis DB - Error: %s", err)
		return false
	}
	if deleted == 0 {
		logger.Debug("Key not found in Redis DB")
		return false
	} else {
		logger.Debug("Key deleted from Redis DB")
		return true
	}
}

func GetMultipleKeyValues(keys []string, logger *logger.Logger) (values []interface{}) {
	logger.Info("Fetching multiple keys at once from Redis")
	values, err := redisConnection.Client.MGet(context.Background(), keys...).Result()
	if err != nil {
		logger.Error("Failed to fetch keys values")
		return values
	}
	logger.Info("Multiple values fetch successfully.")
	return values
}
