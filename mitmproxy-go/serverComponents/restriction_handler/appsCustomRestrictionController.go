package restrictionHandler

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/services/grpcService"
	"mitmproxy-go/utility"
	"strings"
)

func checkApplicationInCustomRestrictedList(flow *proxy.Flow, parsedToken *jwtOperations.ProxyToken, appName string, flowType string, casbApp string, uuid string, rcuid string) *restrictionStructures.CasbAppAccess {
	logger := flow.Log
	logger.Info("Starting application evaluation in custom restricted list, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Application in custom restricted list evaluation details - AppName: %s, CasbApp: %s", appName, casbApp)
	var casbAccess bool
	var restrictionTemplate *restrictionStructures.RestrictionTemplate
	var auditContext *restrictionStructures.RestrictionAuditContext
	var appFound bool
	appFound = false

	for applicationName, configurations := range parsedToken.AppConfig.AppCustomRestriction {
		if applicationName == appName {
			appFound = true
			for j := 0; j < len(configurations.RestrictionPolicies); j++ {
				logger.Debug("Evaluating restriction policy %+v for %s", configurations.RestrictionPolicies[j], appName)
				casbAccess, restrictionTemplate, auditContext = EvaluateRestriction(flow, configurations.RestrictionPolicies[j], flowType, casbApp, restrictionTemplate, uuid, rcuid)
				if !casbAccess {
					if parsedToken.Auditing && auditContext != nil && appName != "public" && !strings.Contains(flow.Request.URL.Path, "favicon.ico") {
						logger.Debug("Preparing audit for application in custom restricted list for %s", appName)
						go grpcService.PrepareAudit(parsedToken, &grpcService.AuditingContext{
							Status:      restrictionStructures.GetAuditingStatus(auditContext.RestrictionType),
							Details:     auditContext.Details,
							IP:          utility.GetClientIp(flow),
							Path:        flow.Request.URL.Path,
							AppAccessed: appName,
							CasbApp:     casbApp,
							PolicyId:    configurations.RestrictionPolicyId,
							Policy:      configurations.RestrictionPolicies[j],
						}, logger)
					}
					logger.Info("Application found in custom restricted list and access is denied for %s", appName)
					return &restrictionStructures.CasbAppAccess{AppFound: true, Access: false, Template: restrictionTemplate}
				}
			}
		}
	}
	if appFound && casbAccess {
		logger.Info("Application found in custom restricted list and access is allowed for %s, IP: %s, URL: %s", appName, flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
		return &restrictionStructures.CasbAppAccess{AppFound: true, Access: true, Template: restrictionTemplate}
	}
	logger.Info("Application not found in custom restricted list for %s, IP: %s, URL: %s", appName, flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	return &restrictionStructures.CasbAppAccess{AppFound: false, Access: true, Template: nil}
}
