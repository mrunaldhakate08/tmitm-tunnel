package redisoperations

import (
	"context"
	"fmt"
	"time"

	"mitmproxy-go/storage/redis/redisConnection"
)

// Sliding TTL duration
const slidingTTL = 24 * time.Hour

func CheckKeyExistsInRedisDb(key string) bool {
	exists, err := redisConnection.Client.Exists(context.Background(), key).Result()
	if err != nil {
		fmt.Println("Error checking key existence:", err)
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
		fmt.Println("Error getting hash values:", err)
		return nil
	}
	return hashValues
}

func RetriveValueForTheKey(key string) string {
	value, err := redisConnection.Client.Get(context.Background(), key).Result()
	if err != nil {
		fmt.Println("Error getting value:", err)
		return ""
	}

	err = redisConnection.Client.Expire(context.Background(), key, slidingTTL).Err()
	if err != nil {
		fmt.Println("Error setting expiration:", err)
		return ""
	}

	return value
}

func SetValueForTheKey(key string, value string) bool {
	err := redisConnection.Client.Set(context.Background(), key, value, slidingTTL).Err()
	if err != nil {
		fmt.Println("Error setting value:", err)
		return false
	}
	return true
}

func DeleteKeyFromRedisDb(key string) bool {
	deleted, err := redisConnection.Client.Del(context.Background(), key).Result()
	if err != nil {
		fmt.Println("Error deleting key:", err)
		return false
	}
	if deleted == 0 {
		return false
	} else {
		return true
	}
}
