package customizedCasbRestriction

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
)

func RestrictionBaseController(flow *proxy.Flow, parsedJwtToken *jwtOperations.ProxyToken, appName string, flowType string, casbApp string) *restrictionStructures.CasbAppAccess {

	switch casbApp {
	case "atlassian":
		{
			if flowType == "request" {
				return customizedAtlassianRequestRestrictionController(flow, parsedJwtToken, appName)
			} else if flowType == "response" {
				return customizedAtlassianResponseRestrictionController(flow, parsedJwtToken, appName)
			}
			return nil
		}
	default:
		{
			return nil
		}
	}
}
