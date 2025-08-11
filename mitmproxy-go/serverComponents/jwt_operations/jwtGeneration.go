package jwtOperations

import (
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/utility/httpUtility"

	"github.com/go-jose/go-jose/v3/json"
)

func GenerateAccessJWT(tenantId string, applicationName string, googleGroupName string) string {
	logger.Info("Starting JWT access token generation")
	logger.Debug("JWT generation details - TenantId: %s, ApplicationName: %s, GoogleGroupName: %s",
		tenantId, applicationName, googleGroupName)

	logger.Debug("Retrieving internal API authorization key")
	authorization := envConfig.RetrieveAuthConfig().InternalApiKey
	logger.Debug("Authorization key retrieved - Authorization Contains: %v", authorization != "")

	var apiResponseJson apiResponseJsonAccessJWT
	apiHeaders := make(map[interface{}]interface{})

	// Set Payload for API request
	logger.Debug("Preparing API request payload")
	payload := []byte(`{"tid": "` + tenantId + `","application_name": "` + applicationName + `", "group_name" : "` + googleGroupName + `"}`)
	logger.Debug("API payload prepared - Payload: %s", string(payload))

	// Set Headers for API request
	logger.Debug("Setting API request headers")
	apiHeaders["Content-Type"] = "application/json"
	apiHeaders["Authorization"] = authorization
	logger.Debug("API headers set - API Headers: %+v", apiHeaders)

	// Get Response Bytes of API Request
	logger.Info("Sending API request for JWT generation")
	apiRespBody := httpUtility.PostRequest("https://"+envConfig.RetrieveMoApiConfig().HostNameRP+"/internal/api/generate-access-jwt", payload, apiHeaders)
	logger.Debug("API response received - Response: %s", string(apiRespBody))

	// Decoding API response body
	logger.Debug("Starting API response JSON unmarshaling")
	err := json.Unmarshal(apiRespBody, &apiResponseJson)
	if err != nil {
		logger.ErrorWithErr(err, "Failed to unmarshal JWT generation API response")
		logger.Debug("JSON unmarshaling failed - Response: %s, Error: %v", string(apiRespBody), err)
		return ""
	}

	logger.Info("JWT access token generated successfully")
	logger.Debug("JWT generation completed - JWT Token: %s", apiResponseJson.Data.JwtToken)

	return apiResponseJson.Data.JwtToken
}
