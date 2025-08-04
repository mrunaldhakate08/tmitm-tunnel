package services

import (
	"fmt"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/storage/mongoDb/mongoDbQueries"

	redisoperations "mitmproxy-go/storage/redis/redisOperations"
	"mitmproxy-go/utility"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
)

const (
	Sessions = "sessions"
)

var (
	// Variables for loservicesgs
	packageName = "services => token.service"
	filePath    = utility.GetWorkingDirectory() + "/services/token.service.go"
	fileName    = "token.service.go"
)

// AuthToken encapsulates the authentication context for a request,
// combining proxy flow data and the parsed JWT token.
type AuthToken struct {
	Flow        *proxy.Flow
	ParsedToken *jwtOperations.ProxyToken
}

/*
	acsDomain and acsPathPrefix is used for the endpoint where the SAML will be received and we can extract token first time from there.
*/

func (authToken *AuthToken) GetTokenValue(cookieName string, authTokenHeaderName string) string {
	logger.Info("Getting token value")
	logger.Debug("Getting token value - CookieName: %s, AuthTokenHeaderName: %s", cookieName, authTokenHeaderName)

	var tokenValue string
	cookieMap := utility.ParseCookieString(authToken.Flow.Request.Header.Get("Cookie"))
	logger.Debug("Parsed cookie string - CookieMap: %v", cookieMap)

	if tokenString, exists := cookieMap[cookieName]; exists {
		tokenValue = tokenString
		logger.Debug("Token found in cookie - CookieName: %s, TokenValue: %s", cookieName, tokenValue)
	} else if authToken.Flow.Request.Header.Get(authTokenHeaderName) != "default" && authToken.Flow.Request.Header.Get(authTokenHeaderName) != "" {
		tokenValue = authToken.Flow.Request.Header.Get(authTokenHeaderName)
		logger.Debug("Token found in header - HeaderName: %s, TokenValue: %s", authTokenHeaderName, tokenValue)
	} else {
		tokenValue = ""
		logger.Debug("No token found in cookie or header - CookieName: %s, HeaderName: %s", cookieName, authTokenHeaderName)
	}

	if authToken.Flow.Request.Header.Get(envConfig.RetrieveAuthConfig().AuthTokenHeaderName) == "default" || authToken.Flow.Request.Header.Get(authTokenHeaderName) == "" {
		authToken.Flow.Request.Header.Set(envConfig.RetrieveAuthConfig().AuthTokenHeaderName, tokenValue)
		logger.Debug("Set auth token header - HeaderName: %s, TokenValue: %s", envConfig.RetrieveAuthConfig().AuthTokenHeaderName, tokenValue)
	}

	logger.Info("Token value retrieved successfully")
	logger.Debug("Token value retrieved successfully - TokenValue: %s", tokenValue)
	return tokenValue
}

// GetGATToken retrieves the GAT token from the redis cache or db storage if not found in the cache.
func (authToken *AuthToken) GetGATToken(uuid, rcuid string) error {
	logger.Info("Starting GAT token retrieval")
	logger.Debug("GAT token retrieval details - UUID: %s, RCUID: %s, AuthToken: %v",
		uuid, rcuid, authToken.ParsedToken)
	
	var err error

	// GAT tokens are stored in Redis using a key format that ensures efficient retrieval
	// based on the associated tenant, CASB application, and group.
	// <tenant_id>:<casb_application>:<group_id> is the essential format.Tenant123:casbApp456:group789,
	// for instance Using the generated key, retrieve the GAT token from the Redis cache.

	gatRedisKey := fmt.Sprintf("%s:%s:%s", authToken.ParsedToken.TenantId, authToken.ParsedToken.CasbApplication, authToken.ParsedToken.GroupId)
	logger.Debug("Generated Redis key for GAT token - Key: %s", gatRedisKey)

	gatToken := redisoperations.RetriveValueForTheKey(gatRedisKey)
	logger.Debug("Retrieved GAT token from Redis - Key: %s, gatToken: %s", gatRedisKey, gatToken)

	if gatToken == "" { // fallback to database if GAT token is not found in the cache.
		logger.Debug("GAT token not found in Redis cache, falling back to database")
		// Log the error if GAT token is not found in the cache.
		// If GAT token is not found in the cache, retrieve it from the database.
		gatToken, err = getGATFromDB(authToken.ParsedToken, uuid, rcuid)
		if err != nil {
			logger.ErrorWithErr(err, "Failed to retrieve GAT token from database")
			logger.Debug("Database retrieval failed for GAT token - AuthToken: %v", authToken.ParsedToken)
			return err
		}
		logger.Debug("GAT token retrieved from database successfully - AuthToken: %v, gatToken: %s", authToken.ParsedToken, gatToken)

		// Set the GAT token in the redis cache for future use.
		logger.Debug("Setting GAT token in Redis cache - gatRedisKey: %s", gatRedisKey)
		if !redisoperations.SetValueForTheKey(gatRedisKey, gatToken) {
			logger.ErrorWithErr(err, "Failed to set GAT token in Redis cache")
			logger.Debug("Redis cache set failed - gatRedisKey: %s, gatToken: %s", gatRedisKey, gatToken)
			return err
		}
		logger.Debug("GAT token set in Redis cache successfully - gatRedisKey: %s, gatToken: %s", gatRedisKey, gatToken)

	}

	logger.Debug("Parsing GAT token to validate structure")
	parsedGAT, err := jwtOperations.ParseGroupJWTToken(gatToken) // Parse the GAT token to ensure it's valid.
	if err != nil {
		logger.ErrorWithErr(err, "Failed to parse GAT token")
		logger.Debug("GAT token parsing failed - GroupId: %s, Token length: %d",
			authToken.ParsedToken.GroupId, len(gatToken))
		return err
	}
	logger.Debug("GAT token parsed successfully - GroupId: %s", authToken.ParsedToken.GroupId)

	logger.Debug("Building token with parsed GAT data")
	buildToken(authToken.ParsedToken, parsedGAT) // Build the token with the parsed GAT data.
	logger.Debug("Token built successfully with GAT data - GroupId: %s", authToken.ParsedToken.GroupId)

	logger.Info("GAT token retrieval completed successfully - GroupId: %s, TenantId: %s",
		authToken.ParsedToken.GroupId, authToken.ParsedToken.TenantId)
	return nil
}

func getGATFromDB(jwtToken *jwtOperations.ProxyToken, uuid, rcuid string) (string, error) {
	logger.Info("Starting GAT retrieval from database")
	logger.Debug("GAT retrieval details - JWTToken: %v, UUID: %s, RCUID: %s",
		jwtToken, uuid, rcuid)

	collectionName := fmt.Sprintf("%s%s", jwtToken.CasbApplication, Sessions)
	logger.Debug("Using collection name for GAT retrieval - CollectionName: %s", collectionName)

	logger.Debug("Converting GroupId to ObjectID - GroupId: %s", jwtToken.GroupId)
	groupId, err := primitive.ObjectIDFromHex(jwtToken.GroupId)
	if err != nil {
		logger.ErrorWithErr(err, "Failed to convert GroupId to ObjectID")
		logger.Debug("ObjectID conversion failed - GroupId: %s", jwtToken.GroupId)
		return "", err
	}
	logger.Debug("GroupId converted to ObjectID successfully - GroupId: %s", groupId)

	logger.Debug("Converting TenantId to ObjectID - TenantId: %s", jwtToken.TenantId)
	tenantId, err := primitive.ObjectIDFromHex(jwtToken.TenantId)
	if err != nil {
		logger.ErrorWithErr(err, "Failed to convert TenantId to ObjectID")
		logger.Debug("ObjectID conversion failed - TenantId: %s", jwtToken.TenantId)
		return "", err
	}
	logger.Debug("TenantId converted to ObjectID successfully - TenantId: %s", tenantId)

	filter := bson.M{
		"tenant_id": tenantId,
		"group_id":  groupId,
	}
	logger.Debug("Created database filter for GAT retrieval - Filter: %+v", filter)

	projection := bson.M{"_id": 0, "group_access_token": 1}
	logger.Debug("Using projection for GAT retrieval - Projection: %+v", projection)

	logger.Info("Executing MongoDB find operation")
	gatData, err := mongoDbQueries.MongoFindOneWithProjection(collectionName, filter, projection)
	if err != nil {
		logger.ErrorWithErr(err, "Failed to retrieve GAT data from MongoDB")
		logger.Debug("MongoDB find operation failed - CollectionName: %s, Filter: %+v, Projection: %+v", collectionName, filter, projection)
		return "", err
	}
	logger.Debug("MongoDB find operation completed successfully - GatData: %v", gatData)

	result := make(map[string]interface{})
	logger.Info("Marshaling GAT data to BSON")
	bytes, err := bson.Marshal(gatData)
	if err != nil {
		logger.ErrorWithErr(err, "Failed to marshal GAT data to BSON")
		logger.Debug("BSON marshaling failed - GatData: %v", gatData)
		return "", err
	}
	logger.Debug("GAT data marshaled to BSON successfully - Bytes: %v", bytes)

	logger.Info("Unmarshaling BSON to result map")
	err = bson.Unmarshal(bytes, &result)
	if err != nil {
		logger.ErrorWithErr(err, "Failed to unmarshal GAT data from BSON")
		logger.Debug("BSON unmarshaling failed - Bytes: %v", bytes)
		return "", err
	}
	logger.Debug("GAT data unmarshaled successfully - Result: %v", result)

	if len(result) == 0 {
		logger.ErrorWithErr(err, "GAT token not found in database")
		logger.Debug("No GAT data found in database - GroupId: %s, CollectionName: %s", jwtToken.GroupId, collectionName)
		return "", fmt.Errorf("GAT token not found in database for group: %s", jwtToken.GroupId)
	}

	gatToken := result["group_access_token"].(string)
	logger.Debug("GAT token extracted from database result - GroupId: %s, GatToken: %s",
		jwtToken.GroupId, gatToken)

	logger.Info("GAT token retrieved from database successfully")
	return gatToken, nil
}

func buildToken(jwtToken *jwtOperations.ProxyToken, parsedGAT *jwtOperations.ProxyGroupToken) {
	logger.Info("Starting token building process with GAT data")
	logger.Debug("Token building process details - JWTToken: %v, ParsedGAT: %v", jwtToken, parsedGAT)

	logger.Debug("Setting application configuration from GAT - AppConfig: %v", parsedGAT.AppConfig)
	jwtToken.AppConfig = parsedGAT.AppConfig

	logger.Debug("Setting restriction policies from GAT - RestrictionPolicies: %v", parsedGAT.RestrictionPolicies)
	jwtToken.RestrictionPolicies = parsedGAT.RestrictionPolicies

	logger.Debug("Setting auditing configuration from GAT - Auditing: %v", parsedGAT.Auditing)
	jwtToken.Auditing = parsedGAT.Auditing

	logger.Info("Setting custom restrictions from GAT")
	if parsedGAT.AtlassianCustomRestriction != nil {
		jwtToken.AtlassianCustomRestriction = parsedGAT.AtlassianCustomRestriction
		logger.Debug("Set Atlassian custom restriction - AtlassianCustomRestriction: %v", jwtToken.AtlassianCustomRestriction)
	} else if parsedGAT.Office365CustomRestriction != nil {
		jwtToken.Office365CustomRestriction = parsedGAT.Office365CustomRestriction
		logger.Debug("Set Office365 custom restriction - Office365CustomRestriction: %v", jwtToken.Office365CustomRestriction)
	} else if parsedGAT.DropboxCustomRestriction != nil {
		jwtToken.DropboxCustomRestriction = parsedGAT.DropboxCustomRestriction
		logger.Debug("Set Dropbox custom restriction - DropboxCustomRestriction: %v", jwtToken.DropboxCustomRestriction)
	}

	logger.Info("Setting device restriction data from GAT")
	jwtToken.DeviceRestrictionData.Enable = parsedGAT.DeviceRestrictionData.DeviceRestriction.Enable
	jwtToken.DeviceRestrictionData.NetworkWhitelisting = parsedGAT.DeviceRestrictionData.DeviceRestriction.NetworkWhitelisting
	jwtToken.DeviceRestrictionData.PolicyID = parsedGAT.DeviceRestrictionData.DeviceRestriction.PolicyID
	jwtToken.DeviceRestrictionData.TenantID = parsedGAT.DeviceRestrictionData.DeviceRestriction.TenantID
	jwtToken.DeviceRestrictionData.PoolWhitelisting = parsedGAT.DeviceRestrictionData.DeviceRestriction.PoolWhitelisting
	jwtToken.DeviceRestrictionData.WhitelistedIPAddresses = parsedGAT.DeviceRestrictionData.DeviceRestriction.WhitelistedIPAddresses
	jwtToken.DeviceRestrictionData.WhitelistedMacAddresses = parsedGAT.DeviceRestrictionData.DeviceRestriction.WhitelistedMacAddresses

	logger.Info("Token building completed successfully")
	logger.Debug("Token building completed successfully - JWTToken: %v", jwtToken)
}
