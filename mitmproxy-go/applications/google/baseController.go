package google

import (
	"fmt"
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	restrictionHandler "mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/services"
	"net/http"
)

func BaseControllerGoogle(flow *proxy.Flow, webCycleType string) {

	tokenValue := services.GetTokenValue(flow, envConfig.RetrieveStaticEnvConfig().GoogleAccessTokenKey, envConfig.RetrieveAuthConfig().AuthTokenHeaderName)
	jwtToken, err := jwtOperations.ParseJWTToken(tokenValue)
	uuid := server_log_recorder.GetUuidValue(flow, jwtToken.Email)
	rcuid := server_log_recorder.GetRcuidValue(flow)
	if err != nil {
		jwtToken = nil
		fmt.Println("JWt error: ", err)

		errContextMap := map[string]string{
			"{ErrorCode}":    "401",
			"{ErrorMessage}": "Un-Authorized Access",
			"{ErrorBody-1}":  "Access to this resource denied due to invalid session!",
			"{ErrorBody-2}":  `(Please <u><a href="/miniorange-casb/clear-session?appName= + envConfig.RetrieveStaticEnvConfig().GoogleAppKey + ">click here</a></u> to reset it. Once reset, you will be able to log in again. If the issue persists, contact your system administrator.)`,
		}

		templatePath := restrictionHandler.UnAuthorizedRestrictionCasbTemplate
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, templatePath, uuid, rcuid)
	} else {
		uuid := server_log_recorder.GetUuidValue(flow, jwtToken.Email)
		rcuid := server_log_recorder.GetRcuidValue(flow)
		
		switch webCycleType {
		case "request":
			{
				requestHandler(flow, jwtToken, uuid, rcuid)
			}
		case "response":
			{
				responseHandler(flow, jwtToken, uuid, rcuid)
				server_log_recorder.SetUuidValue(flow, jwtToken.Email)

			}
		}
	}

}

func requestHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	if (flow.Request.URL.Host == "accounts.google.com" || flow.Request.URL.Host == "www.google.com") && flow.Request.Method == http.MethodPost && loginCondition(flow) {
		SamlRequestModifier(flow, uuid, rcuid)
	}
	HandleCASBRequest(flow, jwtToken, uuid, rcuid) // Pass UUID and RCUID here if needed
}

func responseHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	HandleCASBResponse(flow, jwtToken, uuid, rcuid) // Pass UUID and RCUID here if needed
}
