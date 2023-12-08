package shopify

import (
	"fmt"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/cipher_suite"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"net/http"
	"reflect"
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
		fmt.Println("-----------------------   old value: ", value)
		value, err = cipher_suite.Base64Decode(value)
		if err != nil {
			fmt.Println("Decrypting Error: ", err)
		}
		fmt.Println("-----------------------   new value: ", value)
		kvPairs = append(kvPairs, fmt.Sprintf("%s=%s", key, value))
	}

	// Join all the key-value pairs using "; " as separator
	resultString := strings.Join(kvPairs, "; ")

	return resultString
}

func printStruct(v reflect.Value, indent string) {
	if v.Kind() == reflect.Ptr {
		v = v.Elem()
	}

	for i := 0; i < v.NumField(); i++ {
		field := v.Field(i)
		fieldType := v.Type().Field(i)

		if field.Kind() == reflect.Struct && !field.IsZero() {
			fmt.Println(indent + fieldType.Name + ":")
			printStruct(field, indent+"  ")
		} else {
			fmt.Printf("%s%s: %v\n", indent, fieldType.Name, field.Interface())
		}
	}
}

func printStructKeysAndValues(data interface{}) {
	val := reflect.ValueOf(data)
	printStruct(val, "")
}

func RequestModifier(flow *proxy.Flow) {
	fmt.Println(flow.Request.Header)

	fmt.Println("flow.Request.Header.Get(\"X-Access-Auth\") : ", flow.Request.Header.Get("X-Access-Auth"))
	jwtToken, err := jwtOperations.ParseJWTToken(flow.Request.Header.Get("X-Access-Auth"))
	if err != nil {
		jwtToken = nil
		fmt.Println("me error: ", err)
	}
	//fmt.Println(" ============+> jwtToken: ")
	//printStructKeysAndValues(jwtToken)
	if jwtToken != nil && jwtToken.AppType.AppName == "shopify-non-plus" && jwtToken.AppType.Features[0] == "SSO" && strings.Contains(flow.Request.URL.Host, "accounts.shopify.com") && flow.Request.Method == http.MethodPost && flow.Request.URL.Path == "/login" {
		InjectSsoPassword(flow, jwtToken)
	}
	//
	//flow.Request.Header.Add("x-forwaded-for", flow.Request.Raw().RemoteAddr)
	//if strings.Contains(flow.Request.URL.Host, ".shopify.com") && len(flow.Request.Header["Cookie"]) > 0 {
	//	fmt.Println("FILOW")
	//
	//	fmt.Println("//////////////////////////////////////////////////////////////////")
	//	fmt.Println(flow.Request.Header["Cookie"])
	//	fmt.Println("//////////////////////////////////////////////////////////////////")
	//	CookiesMap := ConvertCookieStringToMap(flow.Request.Header["Cookie"][0])
	//
	//	for key, value := range CookiesMap {
	//		fmt.Printf("cookieName: %s | cookieValue: %s \n", key, value)
	//	}
	//
	//	finalCookieValue := JoinCookiesString(CookiesMap)
	//	fmt.Println("$$$$$$$$$ finalCookieValue ---- ", finalCookieValue)
	//
	//	flow.Request.Header.Del("Cookie")
	//	flow.Request.Header.Add("Cookie", finalCookieValue)
	//
	//	fmt.Println("::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::")
	//	fmt.Println(flow.Request.Header["Cookie"])
	//	fmt.Println("::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::")
	//
	//}
}
