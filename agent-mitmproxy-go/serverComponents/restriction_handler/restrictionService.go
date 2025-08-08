package restrictionHandler

import (
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"agent-mitmproxy-go/serverComponents/jwt_operations"
	"agent-mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"agent-mitmproxy-go/services"
	"fmt"
)

func RestrictionServiceCASB(flow *proxy.Flow, parsedJwtToken *jwtOperations.ProxyToken, appName string, flowType string, casbApp string, uuid string, rcuid string) (bool, *restrictionStructures.RestrictionTemplate) {
	token := services.AuthToken{Flow: flow, ParsedToken: parsedJwtToken}
	err := token.GetGATToken(uuid, rcuid)
	if err != nil {
		fmt.Println("err: ", err)
		context := map[string]string{
			"{ErrorCode}": "403",
			"{h1}":        "Access Denied",
			"{p1}":        "This request has been blocked by the application security policy.",
			"{p2}":        "Your session has expired. Please login again.",
		}

		return false, &restrictionStructures.RestrictionTemplate{
			RestrictionContext: context}
	}

	return getApplicationRestrictionAccess(flow, parsedJwtToken, appName, flowType, casbApp, uuid, rcuid)
}
