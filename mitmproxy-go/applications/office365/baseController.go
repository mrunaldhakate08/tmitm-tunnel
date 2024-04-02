package office365

import (
	"fmt"
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	restrictionHandler "mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/services"
	"strings"
)

func BaseControllerOffice365(flow *proxy.Flow, webCycleType string) {

	tokenValue := services.GetTokenValue(flow, envConfig.RetrieveStaticEnvConfig().Office365AccessTokenKey, envConfig.RetrieveAuthConfig().AuthTokenHeaderName)
	fmt.Println("tokenValue Office365: ", tokenValue)
	jwtToken, err := jwtOperations.ParseJWTToken(tokenValue)
	if err != nil {
		jwtToken = nil
		fmt.Println("JWt error: ", err)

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
	if flow.Request.URL.Host == "login.microsoftonline.com" && strings.HasPrefix(flow.Request.URL.Path, "/login.srf") {
		SamlRequestModifier(flow)
	}
	HandleCASBRequest(flow, jwtToken)
}

func responseHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken) {
	HandleCASBResponse(flow, jwtToken)
}
