package customizedCasbRestriction

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/services/grpcService"
	"mitmproxy-go/utility"
	"strings"
)

func RestrictionBaseController(flow *proxy.Flow, parsedToken *jwtOperations.ProxyToken, appName string, flowType string, casbApp string, uuid string, rcuid string) *restrictionStructures.CasbAppAccess {
	logger := flow.Log
	logger.Info("Starting Casb restriction controller, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Casb restriction controller details - AppName: %s, FlowType: %s, CasbApp: %s", appName, flowType, casbApp)
	var auditContext *restrictionStructures.RestrictionAuditContext
	var casbAccess *restrictionStructures.CasbAppAccess
	switch casbApp {
	case "atlassian":
		{
			if flowType == "request" {
				casbAccess, auditContext = customizedAtlassianRequestRestrictionController(flow, parsedToken, appName, uuid, rcuid)
			} else if flowType == "response" {
				casbAccess, auditContext = customizedAtlassianResponseRestrictionController(flow, parsedToken, appName, uuid, rcuid)
			}
		}
	case "office365":
		{
			if flowType == "request" {
				casbAccess, auditContext = customizedOffice365RequestRestrictionController(flow, parsedToken, appName, uuid, rcuid)
			} else if flowType == "response" {
				casbAccess, auditContext = customizedOffice365ResponseRestrictionController(flow, parsedToken, appName, uuid, rcuid)
			}
		}
	case "dropbox":
		{
			if flowType == "request" {
				casbAccess, auditContext = customizedDropboxRequestRestrictionController(flow, parsedToken, appName, uuid, rcuid)
			} else if flowType == "response" {
				casbAccess, auditContext = customizedDropboxResponseRestrictionController(flow, parsedToken, appName, uuid, rcuid)
			}
		}
	case "shopify":
		{
			if flowType == "request" {
				casbAccess, auditContext = customizedShopifyRequestRestrictionController(flow, parsedToken, appName, uuid, rcuid)
			} else if flowType == "response" {
				casbAccess, auditContext = customizedShopifyResponseRestrictionController(flow, parsedToken, appName, uuid, rcuid)
			}
		}
	default:
		{
			casbAccess = nil
		}
	}

	if casbAccess != nil && !casbAccess.Access && parsedToken.Auditing {
		if parsedToken.Auditing && auditContext != nil && appName != "public" && !strings.Contains(flow.Request.URL.Path, "favicon.ico") {
			logger.Debug("Preparing audit for customized Casb restriction")
			go grpcService.PrepareAudit(parsedToken, &grpcService.AuditingContext{
				Status:      auditContext.RestrictionType,
				Details:     auditContext.Details,
				IP:          utility.GetClientIp(flow),
				Path:        flow.Request.URL.Path,
				AppAccessed: appName,
				CasbApp:     casbApp,
				PolicyId:    "",
				Policy:      nil,
			}, logger)
		}
	}
	logger.Info("Customized Casb restriction controller completed, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Customized Casb restriction controller details - CasbApp: %s, Access: %+v", casbApp, casbAccess)
	return casbAccess
}
