package office365

import (
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	restrictionHandler "mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/services"
	"strings"
)

func BaseControllerOffice365(flow *proxy.Flow, webCycleType string) {

	tokenValue := services.GetTokenValue(flow, envConfig.RetrieveStaticEnvConfig().Office365AccessTokenKey, envConfig.RetrieveAuthConfig().AuthTokenHeaderName)
	jwtToken, err := jwtOperations.ParseJWTToken(tokenValue)
	if err != nil {
		jwtToken = nil
		errContextMap := map[string]string{
			"{ErrorCode}":    "401",
			"{ErrorMessage}": "Un-Authorized Access",
			"{ErrorBody-1}":  "Access to this resource denied due to invalid access token!",
			"{ErrorBody-2}":  "(You are using an invalid access token to access the application. Please re-login and if the issue still persists contact your system admin.)",
		}

		templatePath := restrictionHandler.UnAuthorizedRestrictionCasbTemplate
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, templatePath)
	} else {
		switch webCycleType {
		case "request":
			{
				requestHandler(flow, jwtToken)
			}
		case "response":
			{
				responseHandler(flow, jwtToken)
			}
		}
	}

}

func requestHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken) {
	uuid := server_log_recorder.GetUuidValue(flow, jwtToken.Email)
	rcuid := server_log_recorder.GetRcuidValue(flow)
	if flow.Request.URL.Host == "login.microsoftonline.com" && strings.HasPrefix(flow.Request.URL.Path, "/login.srf") {
		SamlRequestModifier(flow, uuid, rcuid)
	}
	HandleCASBRequest(flow, jwtToken, uuid, rcuid)
}

func responseHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken) {
	HandleCASBResponse(flow, jwtToken)
}
