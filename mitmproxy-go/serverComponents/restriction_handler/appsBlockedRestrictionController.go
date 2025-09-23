package restrictionHandler

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/services/grpcService"
	"mitmproxy-go/utility"
	"strings"
)

func checkApplicationInBlockedList(flow *proxy.Flow, parsedToken *jwtOperations.ProxyToken, appName string, casbApp string, uuid string, rcuid string) *restrictionStructures.CasbAppAccess {
	logger := flow.Log
	logger.Info("Starting application evaluation in blocked list, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Application in blocked list evaluation details - AppName: %s, CasbApp: %s, Path: %s", appName, casbApp, flow.Request.URL.Path)
	for i := 0; i < len(parsedToken.AppConfig.AppsBlocked); i++ {
		if appName == parsedToken.AppConfig.AppsBlocked[i] {
			if parsedToken.Auditing && appName != "public" && !strings.Contains(flow.Request.URL.Path, "favicon.ico") {
				logger.Debug("Preparing audit for blocked application for %s", appName)
				go grpcService.PrepareAudit(parsedToken, &grpcService.AuditingContext{
					Status:      restrictionStructures.GetAuditingStatus("BLOCKED"),
					Details:     "Blocked Application",
					IP:          utility.GetClientIp(flow),
					Path:        flow.Request.URL.Path,
					AppAccessed: appName,
					CasbApp:     casbApp,
					PolicyId:    parsedToken.PolicyId,
					Policy:      nil,
				}, logger)
			}
			logger.Info("Application found in blocked list and access is denied for %s, IP: %s, URL: %s", appName, flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
			return &restrictionStructures.CasbAppAccess{
				AppFound: true,
				Access:   false,
				Template: &restrictionStructures.RestrictionTemplate{
					RestrictionTemplateFile: restrictionStructures.ForbiddenRestrictionCasbTemplate,
					RestrictionContext: map[string]string{
						"{ErrorCode}":    "403",
						"{ErrorMessage}": "Forbidden Access",
						"{ErrorBody-1}":  "This resource is blocked by your system admin.",
						"{ErrorBody-2}":  "Please contact your system administrator for further assistance regarding this issue.",
					},
				},
			}
		}
	}
	logger.Info("Application not found in blocked list for %s, IP: %s, URL: %s", appName, flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	return &restrictionStructures.CasbAppAccess{AppFound: false, Access: true, Template: nil}
}
