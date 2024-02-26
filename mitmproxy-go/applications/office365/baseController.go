package office365

import (
	"fmt"
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	restrictionHandler "mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/services"
	"mitmproxy-go/utility"
	"strings"
	"time"
)

func BaseControllerOffice365(flow *proxy.Flow, webCycleType string) {

	tokenValue := services.GetTokenValue(flow, "MOPROXYTOKEN-O365", "mo-access-auth", "login.microsoftonline.com", "/login.srf")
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
		tokenVal, found := utility.GetQueryParam(string(flow.Request.Body), "mo-access-auth")
		if found {
			fmt.Println("tokenVal: ", tokenVal)
			flow.Request.Header.Set("mo-access-auth", tokenVal)
		}
	}
	HandleCASBRequest(flow, jwtToken)
}

func responseHandler(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken) {
	if flow.Request.URL.Host == "auth.atlassian.com" && strings.HasPrefix(flow.Request.URL.Path, "/login/callback") {
		fmt.Println(flow.Request.Header.Get("mo-access-auth"))
		if flow.Request.Header.Get("mo-access-auth") != "" {
			cookieValue := fmt.Sprintf("MOPROXYTOKEN-O365=%s; Path=/; Domain=.microsoftonline.com; Expires=%s", flow.Request.Header.Get("mo-access-auth"), time.Now().Add(5*time.Hour).UTC().Format(time.RFC1123))
			flow.Response.Header.Add("Set-Cookie", cookieValue)
		} else {
			fmt.Println("Err | NO token found")
		}
	}
	HandleCASBResponse(flow, jwtToken)
}
