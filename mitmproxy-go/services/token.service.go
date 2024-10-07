package services

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/utility"
)

func GetTokenValue(flow *proxy.Flow, cookieName string, authTokenHeaderName string) string {
	var tokenValue string
	cookieMap := utility.ParseCookieString(flow.Request.Header.Get("Cookie"))

	if tokenString, exists := cookieMap[cookieName]; exists {
		tokenValue = tokenString
	} else if flow.Request.Header.Get(authTokenHeaderName) != "default" && flow.Request.Header.Get(authTokenHeaderName) != "" {
		tokenValue = flow.Request.Header.Get(authTokenHeaderName)
	} else {
		tokenValue = ""
	}

	return tokenValue
}
