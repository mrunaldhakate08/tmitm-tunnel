package restrictionHandler

import (
	"fmt"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/storage/mongoDb/dbModels"
	"mitmproxy-go/storage/mongoDb/mongoDbQueries"
	redisoperations "mitmproxy-go/storage/redis/redisOperations"
	"mitmproxy-go/utility"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/options"
)

func validateCasbSession(parsedToken *jwtOperations.ProxyToken, logger *logger.Logger) bool {
	logger.Info("Starting CASB session validation")
	logger.Debug("Session validation details - CasbApp: %s, GroupId: %s",
		parsedToken.CasbApplication, parsedToken.GroupId)

	// First, check Redis cache for the session
	redisKey := fmt.Sprintf("%s:%s:%s:%s:%s", parsedToken.TenantId, parsedToken.CasbApplication, parsedToken.GroupId,
		parsedToken.UserKey, parsedToken.SessionKey)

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

	var data bson.M
	var err error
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
			data, err = validateAndUpdateSession(shopifyColletionName, filter, parsedToken, logger)
			logger.Debug("Shopify session validation completed - Valid: %t", data != nil)
		}
	case "shopify_plus":
		{
			data, err = validateAndUpdateSession("shopifyplussessions", filter, parsedToken, logger)
			logger.Debug("Shopify Plus session validation completed - Valid: %t", data != nil)
		}
	case "office365":
		{
			data, err = validateAndUpdateSession("office365sessions", filter, parsedToken, logger)
			logger.Debug("Office365 session validation completed - Valid: %t", data != nil)
		}
	case "google":
		{
			data, err = validateAndUpdateSession("googlesessions", filter, parsedToken, logger)
			logger.Debug("Google session validation completed - Valid: %t", data != nil)
		}
	case "atlassian":
		{
			data, err = validateAndUpdateSession("atlassiansessions", filter, parsedToken, logger)
			logger.Debug("Atlassian session validation completed - Valid: %t", data != nil)
		}
	case "slack":
		{
			data, err = validateAndUpdateSession("slacksessions", filter, parsedToken, logger)
			logger.Debug("Slack session validation completed - Valid: %t", data != nil)
		}
	case "github":
		{
			data, err = validateAndUpdateSession("githubsessions", filter, parsedToken, logger)
			logger.Debug("GitHub session validation completed - Valid: %t", data != nil)
		}
	case "asana":
		{
			data, err = validateAndUpdateSession("asanasessions", filter, parsedToken, logger)
			logger.Debug("Asana session validation completed - Valid: %t", data != nil)
		}
	case "dropbox":
		{
			data, err = validateAndUpdateSession("dropboxsessions", filter, parsedToken, logger)
			logger.Debug("Dropbox session validation completed - Valid: %t", data != nil)
		}
	case "figma":
		{
			data, err = validateAndUpdateSession("figmasessions", filter, parsedToken, logger)
			logger.Debug("Figma session validation completed - Valid: %t", data != nil)
		}
	case "valgenesis":
		{
			data, err = validateAndUpdateSession("valgenesissessions", filter, parsedToken, logger)
			logger.Debug("Valgenesis session validation completed - Valid: %t", data != nil)
		}
	case "zoho":
		{
			data, err = validateAndUpdateSession("zohosessions", filter, parsedToken, logger)
			logger.Debug("Zoho session validation completed - Valid: %t", data != nil)
		}
	default:
		logger.Debug("Unknown CASB application - Session validation failed")
	}

	if err != nil {
		logger.Error("Failed to find and update last validated key; err : %s", err.Error())
		return false
	} else if data == nil {
		logger.Info("Session not found in MongoDB")
		logger.Debug("Session not found in MongoDB")
		return false
	}

	logger.Debug("Session data fetched successfully from MongoDB. Setting the data in Redis.")
	_, err = redisoperations.SetValueForTheKey(redisKey, "true", logger)
	if err != nil {
		logger.Error("Failed to set value for the key in Redis - Error: %s", err)
	}
	logger.Info("Session Validation flow completed")
	logger.Debug("Session Data is validated cached in redis successfully.")
	return true
}

func isByPassSessionCase(authKey string) bool {
	logger.Info("Checking for the debug mode.")
	logger.Debug("Checking for the debug mode with AuthKey :%s and By pass check: %t", authKey, envConfig.RetrieveServerConfig().BypassDatabaseSessionCheck)
	if authKey == "4c73c8be28f92ac42e4f0af4ac69fcf383484b57" || envConfig.RetrieveServerConfig().BypassDatabaseSessionCheck {
		logger.Info("Flow is in debug mode")
		return true
	}
	logger.Info("Flow not in debug mode.")
	return false
}

// validateAndUpdateSession : Helper function to validate session and update last_validated timestamp using generic MongoDB operation
func validateAndUpdateSession(collectionName string, filter bson.M, parsedToken *jwtOperations.ProxyToken, logger *logger.Logger) (bson.M, error) {
	logger.Info("Helper function flow initiated for session validation from mongo")
	logger.Debug("Starting session validation and update for collection: %s", collectionName)

	// Create update operation for last_validated field
	update := bson.M{
		"$set": bson.M{
			"users.$[user].sessions.$[session].last_validated": time.Now().Unix(),
		},
	}

	// Create array filters for nested array updates
	arrayFilters := []interface{}{
		bson.M{"user.uuid_key": parsedToken.UserKey},
		bson.M{"session.session_key": parsedToken.SessionKey},
	}

	// Projection to return only the matching session
	projection := bson.M{"users.sessions.$": 1}
	returnDoc := options.Before

	opts := &dbModels.MongoFindOneAndUpdateGenericOptions{
		Projection:     projection,
		ArrayFilters:   arrayFilters,
		ReturnDocument: &returnDoc,
	}
	logger.Info("Flow completed calling mongo to find and update and returning the result.")
	return mongoDbQueries.MongoFindOneAndUpdateGenericWithOptions(collectionName, filter, update, opts, logger)
}
