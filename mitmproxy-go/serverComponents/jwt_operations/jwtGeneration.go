package jwtOperations

import (
	"github.com/go-jose/go-jose/v3/json"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/utility/httpUtility"
)

func GenerateAccessJWT(tenantId string, applicationName string, googleGroupName string) string {
	authorization := envConfig.RetrieveAuthConfig().InternalApiKey
	var apiResponseJson apiResponseJsonAccessJWT
	apiHeaders := make(map[interface{}]interface{})

	// Set Payload for API request
	payload := []byte(`{"tid": "` + tenantId + `","application_name": "` + applicationName + `", "group_name" : "` + googleGroupName + `"}`)

	// Set Headers for API request
	apiHeaders["Content-Type"] = "application/json"
	apiHeaders["Authorization"] = authorization

	// Get Response Bytes of API Request
	apiRespBody := httpUtility.PostRequest("https://"+envConfig.RetrieveMoApiConfig().HostNameRP+"/internal/api/generate-access-jwt", payload, apiHeaders)

	// Decoding API response body
	err := json.Unmarshal(apiRespBody, &apiResponseJson)
	if err != nil {
		return ""
	}

	return apiResponseJson.Data.JwtToken
}
