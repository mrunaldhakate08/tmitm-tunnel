package restrictionHandler

import (
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/services/grpcService"
	"mitmproxy-go/utility"
	"strings"
)

func checkApplicationInRestrictedList(flow *proxy.Flow, parsedToken *jwtOperations.ProxyToken, appName string, flowType string, casbApp string, uuid string, rcuid string) *restrictionStructures.CasbAppAccess {
	logger.SetRequestID(uuid)
	logger.Info("Starting application in restricted list evaluation")
	logger.Debug("Application in restricted list evaluation details - AppName: %s, FlowType: %s, CasbApp: %s", appName, flowType, casbApp)

	var casbAccess bool
	var restrictionTemplate *restrictionStructures.RestrictionTemplate
	var auditContext *restrictionStructures.RestrictionAuditContext
	var appFound bool
	appFound = false

	for i := 0; i < len(parsedToken.AppConfig.AppRestriction); i++ {
		if appName == parsedToken.AppConfig.AppRestriction[i] {
			appFound = true
			for j := 0; j < len(parsedToken.RestrictionPolicies); j++ {
				logger.Debug("Evaluating restriction policy %+v for %s", parsedToken.RestrictionPolicies[j], appName)
				casbAccess, restrictionTemplate, auditContext = EvaluateRestriction(flow, parsedToken.RestrictionPolicies[j], flowType, casbApp, restrictionTemplate, uuid, rcuid)
				if !casbAccess {
					if parsedToken.Auditing && auditContext != nil && appName != "public" && !strings.Contains(flow.Request.URL.Path, "favicon.ico") {
						logger.Debug("Preparing audit for application in restricted list for %s", appName)
						go grpcService.PrepareAudit(parsedToken, &grpcService.AuditingContext{
							Status:      restrictionStructures.GetAuditingStatus(auditContext.RestrictionType),
							Details:     auditContext.Details,
							IP:          utility.GetClientIp(flow),
							Path:        flow.Request.URL.Path,
							AppAccessed: appName,
							CasbApp:     casbApp,
							PolicyId:    parsedToken.PolicyId,
							Policy:      parsedToken.RestrictionPolicies[j],
						})
					}
					logger.Info("Application found in restricted list and access is denied for %s", appName)
					return &restrictionStructures.CasbAppAccess{AppFound: true, Access: false, Template: restrictionTemplate}
				}
			}
		}
	}
	logger.Debug("Checking if application is in restricted list and access is allowed for %s", appName)
	if appFound && casbAccess {
		logger.Info("Application found in restricted list and access is allowed for %s", appName)
		return &restrictionStructures.CasbAppAccess{AppFound: true, Access: true, Template: restrictionTemplate}
	}
	logger.Info("Application not found in restricted list and access is allowed for %s", appName)
	return &restrictionStructures.CasbAppAccess{AppFound: false, Access: true, Template: nil}
}
