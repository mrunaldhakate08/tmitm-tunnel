package customizedCasbRestriction

import (
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "agent-mitmproxy-go/serverComponents/jwt_operations"
	"agent-mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
)

func RestrictionBaseController(flow *proxy.Flow, parsedToken *jwtOperations.ProxyToken, appName string, flowType string, casbApp string, uuid string, rcuid string) *restrictionStructures.CasbAppAccess {
	var casbAccess *restrictionStructures.CasbAppAccess
	switch casbApp {
	case "office365":
		{
			if flowType == "request" {
				casbAccess = customizedOffice365RequestRestrictionController(flow, parsedToken, appName, uuid, rcuid)
			} else if flowType == "response" {
				casbAccess = customizedOffice365ResponseRestrictionController(flow, parsedToken, appName, uuid, rcuid)
			}
		}
	default:
		{
			casbAccess = nil
		}
	}
	return casbAccess
}
