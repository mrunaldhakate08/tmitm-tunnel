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
	logger.Debug("Parsed cookie string - CookieMap contains: %t", cookieMap != nil)

	if tokenString, exists := cookieMap[cookieName]; exists {
		tokenValue = tokenString
		logger.Debug("Token found in cookie - CookieName: %s, TokenValue Contains: %t", cookieName, tokenValue != "")
	} else if authToken.Flow.Request.Header.Get(authTokenHeaderName) != "default" && authToken.Flow.Request.Header.Get(authTokenHeaderName) != "" {
		tokenValue = authToken.Flow.Request.Header.Get(authTokenHeaderName)
		logger.Debug("Token found in header - HeaderName: %s, TokenValue Contains: %t", authTokenHeaderName, tokenValue != "")
	} else {
		tokenValue = ""
		logger.Debug("No token found in cookie or header - CookieName: %s, HeaderName: %s", cookieName, authTokenHeaderName)
	}

	if authToken.Flow.Request.Header.Get(envConfig.RetrieveAuthConfig().AuthTokenHeaderName) == "default" || authToken.Flow.Request.Header.Get(authTokenHeaderName) == "" {
		authToken.Flow.Request.Header.Set(envConfig.RetrieveAuthConfig().AuthTokenHeaderName, tokenValue)
		logger.Debug("Set auth token header - HeaderName: %s, TokenValue Contains: %t", envConfig.RetrieveAuthConfig().AuthTokenHeaderName, tokenValue != "")
	}

	logger.Info("Token value retrieved successfully")
	logger.Debug("Token value retrieved successfully - TokenValue Contains: %t", tokenValue != "")
	return tokenValue
}

// GetGATToken retrieves the GAT token from the redis cache or db storage if not found in the cache.
func (authToken *AuthToken) GetGATToken(uuid, rcuid string) error {
	logger.SetRequestID(uuid)
	logger.Info("Starting GAT token retrieval")
	logger.Debug("GAT token retrieval details - AuthToken Contains: %t", authToken.ParsedToken != nil)

	var err error

	// GAT tokens are stored in Redis using a key format that ensures efficient retrieval
	// based on the associated tenant, CASB application, and group.
	// <tenant_id>:<casb_application>:<group_id> is the essential format.Tenant123:casbApp456:group789,
	// for instance Using the generated key, retrieve the GAT token from the Redis cache.

	gatRedisKey := fmt.Sprintf("%s:%s:%s", authToken.ParsedToken.TenantId, authToken.ParsedToken.CasbApplication, authToken.ParsedToken.GroupId)
	logger.Debug("Generated Redis key for GAT token - RedisKey Contains: %t", gatRedisKey != "")

	gatToken := redisoperations.RetriveValueForTheKey(gatRedisKey)
	logger.Debug("Retrieved GAT token from Redis - RedisKey Contains: %t, gatToken Contains: %t", gatRedisKey != "", gatToken != "")

	if gatToken == "" { // fallback to database if GAT token is not found in the cache.
		logger.Debug("GAT token not found in Redis cache, falling back to database")
		// Log the error if GAT token is not found in the cache.
		// If GAT token is not found in the cache, retrieve it from the database.
		gatToken, err = getGATFromDB(authToken.ParsedToken, uuid, rcuid)
		if err != nil {
			logger.Error("Failed to retrieve GAT token from database - ParsedToken Contains: %t - Error: %s", authToken.ParsedToken != nil, err)
			return err
		}
		logger.Debug("GAT token retrieved from database successfully - AuthToken Contains: %t, gatToken Contains: %t", authToken.ParsedToken != nil, gatToken != "")

		// Set the GAT token in the redis cache for future use.
		logger.Debug("Setting GAT token in Redis cache - RedisKey Contains: %t", gatRedisKey != "")
		if !redisoperations.SetValueForTheKey(gatRedisKey, gatToken) {
			logger.Error("Failed to set GAT token in Redis cache - RedisKey Contains: %t, gatToken: %s - Error: %s", gatRedisKey != "", gatToken, err)
			return err
		}
		logger.Debug("GAT token set in Redis cache successfully - RedisKey Contains: %t, gatToken Contains: %t", gatRedisKey != "", gatToken != "")

	}

	logger.Debug("Parsing GAT token to validate structure")
	parsedGAT, err := jwtOperations.ParseGroupJWTToken(gatToken) // Parse the GAT token to ensure it's valid.
	if err != nil {
		logger.Error("Failed to parse GAT token - GatToken Contains: %t - Error: %s", gatToken != "", err)
		return err
	}
	logger.Debug("GAT token parsed successfully now building token - ParsedGAT Contains: %t", parsedGAT != nil)
	buildToken(authToken.ParsedToken, parsedGAT) // Build the token with the parsed GAT data.
	logger.Debug("Token built successfully with GAT data - AuthToken Contains: %t, ParsedGAT Contains: %t", authToken.ParsedToken != nil, parsedGAT != nil)

	logger.Info("GAT token retrieval completed successfully")
	return nil
}

func getGATFromDB(jwtToken *jwtOperations.ProxyToken, uuid, rcuid string) (string, error) {
	logger.SetRequestID(uuid)
	logger.Info("Starting GAT retrieval from database")
	logger.Debug("GAT retrieval details - JWTToken Contains: %t", jwtToken != nil)

	collectionName := fmt.Sprintf("%s%s", jwtToken.CasbApplication, Sessions)
	logger.Debug("Using collection name for GAT retrieval - CollectionName: %s", collectionName)

	logger.Debug("Converting GroupId to ObjectID - GroupId: %s", jwtToken.GroupId)
	groupId, err := primitive.ObjectIDFromHex(jwtToken.GroupId)
	if err != nil {
		logger.Error("Failed to convert GroupId to ObjectID - GroupId: %s - Error: %s", jwtToken.GroupId, err)
		return "", err
	}
	logger.Debug("GroupId converted to ObjectID successfully - GroupId: %s", groupId)

	logger.Debug("Converting TenantId to ObjectID - TenantId: %s", jwtToken.TenantId)
	tenantId, err := primitive.ObjectIDFromHex(jwtToken.TenantId)
	if err != nil {
		logger.Error("Failed to convert TenantId to ObjectID - TenantId: %s - Error: %s", jwtToken.TenantId, err)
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

	logger.Debug("Executing MongoDB find operation")
	gatData, err := mongoDbQueries.MongoFindOneWithProjection(collectionName, filter, projection)
	if err != nil {
		logger.Error("Failed to retrieve GAT data from MongoDB - CollectionName: %s, Filter: %+v, Projection: %+v - Error: %s", collectionName, filter, projection, err)
		return "", err
	}
	logger.Debug("MongoDB find operation completed successfully - GatData Contains: %t", gatData != nil)

	result := make(map[string]interface{})
	logger.Debug("Marshaling GAT data to BSON")
	bytes, err := bson.Marshal(gatData)
	if err != nil {
		logger.Error("Failed to marshal GAT data to BSON - GatData Contains: %t - Error: %s", gatData != nil, err)
		return "", err
	}
	logger.Debug("GAT data marshaled to BSON successfully")

	logger.Debug("Unmarshaling BSON to result map")
	err = bson.Unmarshal(bytes, &result)
	if err != nil {
		logger.Error("Failed to unmarshal GAT data from BSON - Error: %s", err)
		return "", err
	}
	logger.Debug("GAT data unmarshaled successfully - Result Contains: %t", result != nil)

	if len(result) == 0 {
		logger.Error("GAT token not found in database - GroupId: %s, CollectionName: %s - Error: %s", jwtToken.GroupId, collectionName, err)
		return "", fmt.Errorf("GAT token not found in database for group: %s", jwtToken.GroupId)
	}

	gatToken := result["group_access_token"].(string)
	logger.Debug("GAT token extracted from database result - GroupId: %s, GatToken Contains: %t",
		jwtToken.GroupId, gatToken != "")

	logger.Info("GAT token retrieved from database successfully")
	return gatToken, nil
}

func buildToken(jwtToken *jwtOperations.ProxyToken, parsedGAT *jwtOperations.ProxyGroupToken) {
	logger.Info("Starting token building process with GAT data")
	logger.Debug("Token building process details - JWTToken Contains: %t, ParsedGAT Contains: %t", jwtToken != nil, parsedGAT != nil)

	logger.Debug("Setting application configuration from GAT to JWTToken - AppConfig Contains: %t", parsedGAT.AppConfig != nil)
	jwtToken.AppConfig = parsedGAT.AppConfig

	logger.Debug("Setting restriction policies from GAT to JWTToken - RestrictionPolicies Contains: %t", parsedGAT.RestrictionPolicies != nil)
	jwtToken.RestrictionPolicies = parsedGAT.RestrictionPolicies

	logger.Debug("Setting auditing configuration from GAT to JWTToken - Auditing: %t", parsedGAT.Auditing)
	jwtToken.Auditing = parsedGAT.Auditing

	logger.Debug("Setting custom restrictions from GAT to JWTToken")
	if parsedGAT.AtlassianCustomRestriction != nil {
		jwtToken.AtlassianCustomRestriction = parsedGAT.AtlassianCustomRestriction
		logger.Debug("Set Atlassian custom restriction from GAT to JWTToken - AtlassianCustomRestriction Contains: %t", jwtToken.AtlassianCustomRestriction != nil)
	} else if parsedGAT.Office365CustomRestriction != nil {
		jwtToken.Office365CustomRestriction = parsedGAT.Office365CustomRestriction
		logger.Debug("Set Office365 custom restriction from GAT to JWTToken - Office365CustomRestriction Contains: %t", jwtToken.Office365CustomRestriction != nil)
	} else if parsedGAT.DropboxCustomRestriction != nil {
		jwtToken.DropboxCustomRestriction = parsedGAT.DropboxCustomRestriction
		logger.Debug("Set Dropbox custom restriction from GAT to JWTToken - DropboxCustomRestriction Contains: %t", jwtToken.DropboxCustomRestriction != nil)
	}

	logger.Debug("Setting device restriction data from GAT to JWTToken")
	jwtToken.DeviceRestrictionData.Enable = parsedGAT.DeviceRestrictionData.DeviceRestriction.Enable
	jwtToken.DeviceRestrictionData.NetworkWhitelisting = parsedGAT.DeviceRestrictionData.DeviceRestriction.NetworkWhitelisting
	jwtToken.DeviceRestrictionData.PolicyID = parsedGAT.DeviceRestrictionData.DeviceRestriction.PolicyID
	jwtToken.DeviceRestrictionData.TenantID = parsedGAT.DeviceRestrictionData.DeviceRestriction.TenantID
	jwtToken.DeviceRestrictionData.PoolWhitelisting = parsedGAT.DeviceRestrictionData.DeviceRestriction.PoolWhitelisting
	jwtToken.DeviceRestrictionData.WhitelistedIPAddresses = parsedGAT.DeviceRestrictionData.DeviceRestriction.WhitelistedIPAddresses
	jwtToken.DeviceRestrictionData.WhitelistedMacAddresses = parsedGAT.DeviceRestrictionData.DeviceRestriction.WhitelistedMacAddresses

	logger.Info("Token building completed successfully")
	logger.Debug("Token building completed successfully - JWTToken Contains: %t", jwtToken != nil)
}
