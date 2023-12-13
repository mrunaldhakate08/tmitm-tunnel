package shopify

import (
	"fmt"
	"mitmproxy-go/applications/applicationCustomResponseHandler"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"net/http"
	"strings"
)

func RequestModifier(flow *proxy.Flow) {

	fmt.Println("::::::::::::::::::::::::::::::::::::::::::(  Req Start :    ", flow.Request.URL, "    )::::::::::::::::::::::::::::::::::::::::::\n")
	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)
	fmt.Println(flow.Request.Raw().RemoteAddr)

	jwtToken, err := jwtOperations.ParseJWTToken(flow.Request.Header.Get("X-Access-Auth"))
	if err != nil {
		jwtToken = nil
		fmt.Println("JWt error: ", err)

		fmt.Println("flow.ConnContext.ClientConn.Conn.LocalAddr() --> ", flow.ConnContext.ClientConn.Conn.LocalAddr())
		errContextMap := map[string]string{
			"{ErrorCode}":    "401",
			"{ErrorMessage}": "Un-Authorized Access",
			"{ErrorBody-1}":  "Access to this resource denied due to invalid access token!",
			"{ErrorBody-2}":  "(You are using an invalid access token to access the application. Please re-login and if the issue still persists contact your system admin.)",
		}

		templatePath := "/serverComponents/resources/templates/error-template-401.html"
		applicationCustomResponseHandler.ApplicationRestrictedResponseHandler(flow, errContextMap, templatePath)
	}

	// SSO Flow for shopify non plus users
	if jwtToken != nil && jwtToken.AppType != nil && jwtToken.AppType.AppName == "shopify-non-plus" && jwtToken.AppType.Features[0] == "SSO" && strings.Contains(flow.Request.URL.Host, "accounts.shopify.com") && flow.Request.Method == http.MethodPost && flow.Request.URL.Path == "/login" {
		InjectSsoPassword(flow, jwtToken)
	}

	if jwtToken != nil && jwtToken.AppType != nil && jwtToken.AppType.AppName == "shopify-plus" && jwtToken.AppType.Features[0] == "CASB" && strings.Contains(flow.Request.URL.Host, "accounts.shopify.com") {
		HandleShopifyCASBRequest(flow)
	}

	fmt.Println("::::::::::::::::::::::::::::::::::::::::::(  Req End :    ", flow.Request.URL, "    )::::::::::::::::::::::::::::::::::::::::::\n")

}
