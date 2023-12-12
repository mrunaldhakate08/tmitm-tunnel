package shopify

import (
	"fmt"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/cipher_suite"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/utility"
	"net/http"
	"strings"
)

func ConvertCookieStringToMap(cookieString string) map[string]string {
	cookieMap := make(map[string]string)

	// Split the cookie string by "; " to get individual cookies
	cookiePairs := strings.Split(cookieString, "; ")
	for _, pair := range cookiePairs {
		parts := strings.SplitN(pair, "=", 2)
		if len(parts) == 2 {
			cookieName := strings.TrimSpace(parts[0])
			cookieMap[cookieName] = parts[1]
		} else {
			fmt.Println("Invalid cookie format:", pair)
		}
	}

	return cookieMap
}

func JoinCookiesString(cookieMap map[string]string) string {
	var kvPairs []string
	var err error

	// Iterate over the map and concatenate each key and value
	for key, value := range cookieMap {
		value, err = cipher_suite.DecryptXOR(value)
		if err != nil {
			fmt.Println("Cookie Decrypting Error: ", err)
		}
		kvPairs = append(kvPairs, fmt.Sprintf("%s=%s", key, value))
	}

	// Join all the key-value pairs using "; " as separator
	resultString := strings.Join(kvPairs, "; ")

	return resultString
}

func RequestModifier(flow *proxy.Flow) {
	fmt.Println("::::::::::::::::::::::::::::::::::::::::::(  Req Start :    ", flow.Request.URL, "    )::::::::::::::::::::::::::::::::::::::::::\n")
	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)
	fmt.Println(flow.Request.Raw().RemoteAddr)

	jwtToken, err := jwtOperations.ParseJWTToken(flow.Request.Header.Get("X-Access-Auth"))
	if err != nil {
		jwtToken = nil
		fmt.Println("me error: ", err)
	}

	// SSO Flow for shopify non plus users
	if jwtToken != nil && jwtToken.AppType != nil && jwtToken.AppType.AppName == "shopify-non-plus" && jwtToken.AppType.Features[0] == "SSO" && strings.Contains(flow.Request.URL.Host, "accounts.shopify.com") && flow.Request.Method == http.MethodPost && flow.Request.URL.Path == "/login" {
		InjectSsoPassword(flow, jwtToken)
	}

	if strings.Contains(flow.Request.URL.Host, ".shopify.com") && len(flow.Request.Header["Cookie"]) > 0 {
		CookiesMap := ConvertCookieStringToMap(flow.Request.Header.Get("Cookie"))
		finalCookieValue := JoinCookiesString(CookiesMap)

		flow.Request.Header.Del("Cookie")
		flow.Request.Header.Add("Cookie", finalCookieValue)
	}

	fmt.Println("::::::::::::::::::::::::::::::::::::::::::(  Req End :    ", flow.Request.URL, "    )::::::::::::::::::::::::::::::::::::::::::\n")

	if utility.ValidateCookieHeader(flow.Request.Header.Get("Cookie")) {
		flow.Request.Header.Del("Cookie")
	}

}
