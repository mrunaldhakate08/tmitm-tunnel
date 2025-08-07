package services

import (
	"agent-mitmproxy-go/envConfig"
	"agent-mitmproxy-go/loggerComponents/server_log_recorder"
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "agent-mitmproxy-go/serverComponents/jwt_operations"
	"fmt"
	"github.com/pkg/errors"
	"time"

	"agent-mitmproxy-go/utility"
)

var (
	// Variables for loservicesgs
	packageName = "services => token.service"
	filePath    = utility.GetWorkingDirectory() + "/services/token.service.go"
)

// AuthToken encapsulates the authentication context for a request,
// combining proxy flow data and the parsed JWT token.
type AuthToken struct {
	Flow        *proxy.Flow
	ParsedToken *jwtOperations.ProxyToken
	SessionKey  string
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
	var gatToken string

	if GetSession(authToken.SessionKey) != nil {
		gatToken = GetSession(authToken.SessionKey).Data.Gat
	} else {
		fmt.Println("GAT token not found in cache for group: ", authToken.ParsedToken.GroupId)
		fmt.Println("authToken.SessionKey  --> ", authToken.SessionKey)
		fmt.Println("authToken.ParsedToken --> ", authToken.ParsedToken.UserKey)
		gatToken, err = getGATFromDB(authToken.ParsedToken, authToken.SessionKey)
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

func getGATFromDB(jwtToken *jwtOperations.ProxyToken, sessionKey string) (string, error) {

	accessDetails := RetriveGatTokenFromCentralizedStore(&TokenRetrievalObject{
		appId:     jwtToken.ApplicationId,
		tenantId:  jwtToken.TenantId,
		groupId:   jwtToken.GroupId,
		timeStamp: fmt.Sprint(time.Now().Unix()),
		appName:   jwtToken.CasbApplication,
		authKey:   jwtToken.AuthKey,
		userKey:   jwtToken.UserKey,
		sessionId: jwtToken.SessionKey,
	})
	if accessDetails == nil {
		return "", errors.Errorf("GAT token not found for group: %s", jwtToken.GroupId)
	}

	SetSession(sessionKey, UserSessionData{
		Gat:       accessDetails.Gat,
		IsSession: accessDetails.Status,
	})

	return accessDetails.Gat, nil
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
