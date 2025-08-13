package services

import (
	"fmt"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/server_log_recorder"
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
	var tokenValue string
	cookieMap := utility.ParseCookieString(authToken.Flow.Request.Header.Get("Cookie"))

	if tokenString, exists := cookieMap[cookieName]; exists {
		tokenValue = tokenString
	} else if authToken.Flow.Request.Header.Get(authTokenHeaderName) != "default" && authToken.Flow.Request.Header.Get(authTokenHeaderName) != "" {
		tokenValue = authToken.Flow.Request.Header.Get(authTokenHeaderName)
	} else {
		tokenValue = ""
	}

	if authToken.Flow.Request.Header.Get(envConfig.RetrieveAuthConfig().AuthTokenHeaderName) == "default" || authToken.Flow.Request.Header.Get(authTokenHeaderName) == "" {
		authToken.Flow.Request.Header.Set(envConfig.RetrieveAuthConfig().AuthTokenHeaderName, tokenValue)
	}

	return tokenValue
}

// GetGATToken retrieves the GAT token from the redis cache or db storage if not found in the cache.
func (authToken *AuthToken) GetGATToken(uuid, rcuid string) error {
	var err error

	// GAT tokens are stored in Redis using a key format that ensures efficient retrieval
	// based on the associated tenant, CASB application, and group.
	// <tenant_id>:<casb_application>:<group_id> is the essential format.Tenant123:casbApp456:group789,
	// for instance Using the generated key, retrieve the GAT token from the Redis cache.

	gatRedisKey := fmt.Sprintf("%s:%s:%s", authToken.ParsedToken.TenantId, authToken.ParsedToken.CasbApplication, authToken.ParsedToken.GroupId)
	gatToken := redisoperations.RetriveValueForTheKey(gatRedisKey)

	if gatToken == "" { // fallback to database if GAT token is not found in the cache.
		go server_log_recorder.WriteDebugLogForFlow(authToken.ParsedToken.CasbApplication,
			uuid, rcuid,
			packageName, filePath,
			fileName, "services", "GAT token not found in cache or database for group:"+authToken.ParsedToken.GroupId)
		// Log the error if GAT token is not found in the cache.
		// If GAT token is not found in the cache, retrieve it from the database.
		gatToken, err = getGATFromDB(authToken.ParsedToken, uuid, rcuid)
		if err != nil {
			go server_log_recorder.WriteErrorLog(authToken.ParsedToken.CasbApplication,
				uuid, rcuid,
				filePath, packageName,
				"GetGATToken",
				map[string]interface{}{},
				err.Error(),
				"Error retrieving GAT token from database for group: "+authToken.ParsedToken.GroupId)
			return err
		}
		// Set the GAT token in the redis cache for future use.
		if !redisoperations.SetValueForTheKey(gatRedisKey, gatToken) {
			go server_log_recorder.WriteErrorLog(authToken.ParsedToken.CasbApplication,
				uuid, rcuid,
				filePath, packageName,
				"GetGATToken",
				map[string]interface{}{},
				err.Error(),
				"Error setting GAT token in Redis cache for group: "+authToken.ParsedToken.GroupId)
			return err
		}
	}

	parsedGAT, err := jwtOperations.ParseGroupJWTToken(gatToken) // Parse the GAT token to ensure it's valid.
	if err != nil {
		go server_log_recorder.WriteErrorLog(authToken.ParsedToken.CasbApplication,
			uuid, rcuid,
			filePath, packageName,
			"GetGATToken",
			map[string]interface{}{},
			err.Error(),
			"Error parsing GAT token for group: "+authToken.ParsedToken.GroupId)
		return err
	}

	buildToken(authToken.ParsedToken, parsedGAT) // Build the token with the parsed GAT data.

	return nil
}

func getGATFromDB(jwtToken *jwtOperations.ProxyToken, uuid, rcuid string) (string, error) {
	collectionName := fmt.Sprintf("%s%s", jwtToken.CasbApplication, Sessions)
	groupId, err := primitive.ObjectIDFromHex(jwtToken.GroupId)
	if err != nil {
		go server_log_recorder.WriteErrorLog(jwtToken.CasbApplication,
			uuid, rcuid,
			filePath, packageName,
			"GetGATToken",
			map[string]interface{}{},
			err.Error(),
			"Error the hex string is not a valid ObjectID.: "+jwtToken.GroupId)
		return "", err
	}
	tenantId, err := primitive.ObjectIDFromHex(jwtToken.TenantId)
	if err != nil {
		go server_log_recorder.WriteErrorLog(jwtToken.CasbApplication,
			uuid, rcuid,
			filePath, packageName,
			"GetGATToken",
			map[string]interface{}{},
			err.Error(),
			"Error the hex string is not a valid ObjectID.: "+jwtToken.TenantId)
		return "", err
	}

	filter := bson.M{
		"tenant_id": tenantId,
		"group_id":  groupId,
	}
	go server_log_recorder.WriteDebugLog(jwtToken.CasbApplication,
		uuid, rcuid,
		filePath, packageName,
		"GetGATToken",
		filter, "Retrieving GAT token from database for group: "+jwtToken.GroupId)

	projection := bson.M{"_id": 0, "group_access_token": 1}
	gatData, err := mongoDbQueries.MongoFindOneWithProjection(collectionName, filter, projection)
	if err != nil {
		go server_log_recorder.WriteErrorLog(jwtToken.CasbApplication,
			uuid, rcuid,
			filePath, packageName,
			"GetGATToken",
			map[string]interface{}{},
			err.Error(),
			"Error marshalling GAT token data: "+jwtToken.GroupId)
		return "", err
	}

	result := make(map[string]interface{})
	bytes, err := bson.Marshal(gatData)
	if err != nil {
		go server_log_recorder.WriteErrorLog(jwtToken.CasbApplication,
			uuid, rcuid,
			filePath, packageName,
			"GetGATToken",
			map[string]interface{}{},
			err.Error(),
			"Error marshalling GAT token data: "+jwtToken.GroupId)
		return "", err
	}

	err = bson.Unmarshal(bytes, &result)
	if err != nil {
		go server_log_recorder.WriteErrorLog(jwtToken.CasbApplication,
			uuid, rcuid,
			filePath, packageName,
			"GetGATToken",
			map[string]interface{}{},
			err.Error(),
			"Error unmarshalling GAT token data: "+jwtToken.GroupId)
		return "", err
	}

	if len(result) == 0 {
		go server_log_recorder.WriteErrorLog(jwtToken.CasbApplication,
			uuid, rcuid,
			filePath, packageName,
			"GetGATToken",
			map[string]interface{}{},
			err.Error(),
			"GAT token not found in database for group: "+jwtToken.GroupId)
		return "", fmt.Errorf("GAT token not found in database for group: %s", jwtToken.GroupId)
	}

	return result["group_access_token"].(string), nil
}

func buildToken(jwtToken *jwtOperations.ProxyToken, parsedGAT *jwtOperations.ProxyGroupToken) {

	jwtToken.AppConfig = parsedGAT.AppConfig
	jwtToken.RestrictionPolicies = parsedGAT.RestrictionPolicies
	jwtToken.Auditing = parsedGAT.Auditing
	if parsedGAT.AtlassianCustomRestriction != nil {
		jwtToken.AtlassianCustomRestriction = parsedGAT.AtlassianCustomRestriction
	} else if parsedGAT.Office365CustomRestriction != nil {
		jwtToken.Office365CustomRestriction = parsedGAT.Office365CustomRestriction
	} else if parsedGAT.DropboxCustomRestriction != nil {
		jwtToken.DropboxCustomRestriction = parsedGAT.DropboxCustomRestriction
	}

	jwtToken.DeviceRestrictionData.Enable = parsedGAT.DeviceRestrictionData.DeviceRestriction.Enable
	jwtToken.DeviceRestrictionData.NetworkWhitelisting = parsedGAT.DeviceRestrictionData.DeviceRestriction.NetworkWhitelisting
	jwtToken.DeviceRestrictionData.PolicyID = parsedGAT.DeviceRestrictionData.DeviceRestriction.PolicyID
	jwtToken.DeviceRestrictionData.TenantID = parsedGAT.DeviceRestrictionData.DeviceRestriction.TenantID
	jwtToken.DeviceRestrictionData.PoolWhitelisting = parsedGAT.DeviceRestrictionData.DeviceRestriction.PoolWhitelisting
	jwtToken.DeviceRestrictionData.WhitelistedIPAddresses = parsedGAT.DeviceRestrictionData.DeviceRestriction.WhitelistedIPAddresses
	jwtToken.DeviceRestrictionData.WhitelistedMacAddresses = parsedGAT.DeviceRestrictionData.DeviceRestriction.WhitelistedMacAddresses

}
