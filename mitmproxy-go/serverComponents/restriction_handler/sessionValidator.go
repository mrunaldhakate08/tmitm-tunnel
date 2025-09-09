package restrictionHandler

import (
	"fmt"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/storage/mongoDb/mongoDbQueries"
	redisoperations "mitmproxy-go/storage/redis/redisOperations"
	"mitmproxy-go/utility"

	"go.mongodb.org/mongo-driver/bson"
)

// Helper function to build Redis key for session caching
func buildSessionRedisKey(parsedToken *jwtOperations.ProxyToken) string {
	return fmt.Sprintf("%s:%s:%s:%s:%s",
		parsedToken.TenantId,
		parsedToken.CasbApplication,
		parsedToken.GroupId,
		parsedToken.Email,
		parsedToken.SessionKey)
}

func validateCasbSession(parsedToken *jwtOperations.ProxyToken, logger *logger.Logger) (bool, bool) {
	logger.Info("Starting CASB session validation")
	logger.Debug("Session validation details - CasbApp: %s, GroupId: %s",
		parsedToken.CasbApplication, parsedToken.GroupId)

	// Session By-Pass key for development purpouse
	if parsedToken.AuthKey == "4c73c8be28f92ac42e4f0af4ac69fcf383484b57" || envConfig.RetrieveServerConfig().BypassDatabaseSessionCheck {
		logger.Info("Session validation bypassed")
		return true, true
	}

	// First, check Redis cache for the session
	redisKey := buildSessionRedisKey(parsedToken)
	logger.Debug("Checking Redis cache for session with key: %s", redisKey)

	if redisoperations.CheckKeyExistsInRedisDb(redisKey) {
		cachedValue := redisoperations.RetriveValueForTheKey(redisKey, logger)
		if cachedValue != "" {
			logger.Info("Session found in Redis cache - valid")
			logger.Debug("Redis cache hit for session validation")
			return true, false
		}
	}

	logger.Debug("Session not found in Redis cache, proceeding to MongoDB validation")

	logger.Debug("Building database filter for session validation")
	groupId := utility.ConvertStringToObjectId(parsedToken.GroupId, logger)
	filter := bson.M{
		"group_id": groupId,
		"key":      parsedToken.AuthKey,
		"users": bson.M{
			"$elemMatch": bson.M{
				"uuid_key": parsedToken.UserKey,
				"sessions": bson.M{
					"$elemMatch": bson.M{
						"session_key": parsedToken.SessionKey,
					},
				},
			},
		},
	}

	logger.Debug("Processing session validation for CASB application: %s , Filter: %v", parsedToken.CasbApplication, filter)
	switch parsedToken.CasbApplication {

	case "shopify":
		{
			var shopifyColletionName string
			switch parsedToken.AppType.AppName {
			case "shopify_non_plus":
				{
					shopifyColletionName = "shopifynonplussessions"
				}
			// Need to fix this on proxy end in sync keeping it this way so it won't affect non-plus flow
			case "shopify_plus":
				{
					shopifyColletionName = "shopifyplussessions"
				}

			}
			data, _ := mongoDbQueries.MongoFindAndUpdateWithProjection(shopifyColletionName, filter, bson.M{"users.sessions.$": 1}, logger)
			logger.Debug("Shopify session validation completed - Valid: %t", data != nil)
			return data != nil, false
		}
	case "shopify_plus":
		{
			data, _ := mongoDbQueries.MongoFindAndUpdateWithProjection("shopifyplussessions", filter, bson.M{"users.sessions.$": 1}, logger)
			logger.Debug("Shopify Plus session validation completed - Valid: %t", data != nil)
			return data != nil, false
		}
	case "office365":
		{
			data, _ := mongoDbQueries.MongoFindAndUpdateWithProjection("office365sessions", filter, bson.M{"users.sessions.$": 1}, logger)
			logger.Debug("Office365 session validation completed - Valid: %t", data != nil)
			return data != nil, false
		}
	case "google":
		{
			data, _ := mongoDbQueries.MongoFindAndUpdateWithProjection("googlesessions", filter, bson.M{"users.sessions.$": 1}, logger)
			logger.Debug("Google session validation completed - Valid: %t", data != nil)
			return data != nil, false
		}
	case "atlassian":
		{
			data, _ := mongoDbQueries.MongoFindAndUpdateWithProjection("atlassiansessions", filter, bson.M{"users.sessions.$": 1}, logger)
			logger.Debug("Atlassian session validation completed - Valid: %t", data != nil)
			return data != nil, false
		}
	case "slack":
		{
			data, _ := mongoDbQueries.MongoFindAndUpdateWithProjection("slacksessions", filter, bson.M{"users.sessions.$": 1}, logger)
			logger.Debug("Slack session validation completed - Valid: %t", data != nil)
			return data != nil, false
		}
	case "github":
		{
			data, _ := mongoDbQueries.MongoFindAndUpdateWithProjection("githubsessions", filter, bson.M{"users.sessions.$": 1}, logger)
			logger.Debug("GitHub session validation completed - Valid: %t", data != nil)
			return data != nil, false
		}
	case "asana":
		{
			data, _ := mongoDbQueries.MongoFindAndUpdateWithProjection("asanasessions", filter, bson.M{"users.sessions.$": 1}, logger)
			logger.Debug("Asana session validation completed - Valid: %t", data != nil)
			return data != nil, false
		}
	case "dropbox":
		{
			data, _ := mongoDbQueries.MongoFindAndUpdateWithProjection("dropboxsessions", filter, bson.M{"users.sessions.$": 1}, logger)
			logger.Debug("Dropbox session validation completed - Valid: %t", data != nil)
			return data != nil, false
		}
	case "figma":
		{
			data, _ := mongoDbQueries.MongoFindAndUpdateWithProjection("figmasessions", filter, bson.M{"users.sessions.$": 1}, logger)
			logger.Debug("Figma session validation completed - Valid: %t", data != nil)
			return data != nil, false
		}
	case "valgenesis":
		{
			data, _ := mongoDbQueries.MongoFindAndUpdateWithProjection("valgenesissessions", filter, bson.M{"users.sessions.$": 1}, logger)
			logger.Debug("Valgenesis session validation completed - Valid: %t", data != nil)
			return data != nil, false
		}
	case "zoho":
		{
			data, _ := mongoDbQueries.MongoFindAndUpdateWithProjection("zohosessions", filter, bson.M{"users.sessions.$": 1}, logger)
			logger.Debug("Zoho session validation completed - Valid: %t", data != nil)
			return data != nil, false
		}
	default:
		logger.Debug("Unknown CASB application - Session validation failed")
		return false, false
	}
}
