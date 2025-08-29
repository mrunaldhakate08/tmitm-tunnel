package restrictionHandler

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/services/grpcService"
	"mitmproxy-go/utility"
	"strings"
)

func checkApplicationInAllowedList(flow *proxy.Flow, parsedToken *jwtOperations.ProxyToken, appName string, casbApp string, uuid string, rcuid string) *restrictionStructures.CasbAppAccess {
	logger := flow.Log
	logger.Info("Starting application evaluation in allowed list, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Application in allowed list evaluation details - AppName: %s, CasbApp: %s, Path: %s", appName, casbApp, flow.Request.URL.Path)
	for i := 0; i < len(parsedToken.AppConfig.AppsAllowed); i++ {
		if appName == parsedToken.AppConfig.AppsAllowed[i] {
			if parsedToken.Auditing && appName != "public" && !strings.Contains(flow.Request.URL.Path, "favicon.ico") {
				logger.Debug("Preparing audit for allowed application for %s", appName)
				go grpcService.PrepareAudit(parsedToken, &grpcService.AuditingContext{
					Status:      restrictionStructures.GetAuditingStatus("ALLOWED"),
					Details:     "Un-Restricted application.",
					IP:          utility.GetClientIp(flow),
					Path:        flow.Request.URL.Path,
					AppAccessed: appName,
					CasbApp:     casbApp,
					PolicyId:    parsedToken.PolicyId,
					Policy:      nil,
				}, logger)
			}
			logger.Info("Application found in allowed list and access is allowed for %s, IP: %s, URL: %s", appName, flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
			return &restrictionStructures.CasbAppAccess{AppFound: true, Access: true, Template: nil}
		}
	}
	logger.Info("Application not found in allowed list for %s, IP: %s, URL: %s", appName, flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	return &restrictionStructures.CasbAppAccess{AppFound: false, Access: true, Template: nil}
}
