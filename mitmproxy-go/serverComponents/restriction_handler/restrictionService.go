package restrictionHandler

import (
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/services"
	"mitmproxy-go/services/grpcService"
	"mitmproxy-go/utility"
	"strings"
)

var (
	// Variables for logs
	packageName = "serverComponents => restriction_handler => restrictionService"
	filePath    = utility.GetWorkingDirectory() + "/serverComponents/restriction_handler/restrictionService.go"
	fileName    = "restrictionService.go"
	uuid        = envConfig.RetrieveServerConfig().ServerLoggerConstant
)

func RestrictionServiceCASB(flow *proxy.Flow, parsedJwtToken *jwtOperations.ProxyToken, appName string, flowType string, casbApp string, uuid string, rcuid string) (bool, *restrictionStructures.RestrictionTemplate) {
	logger.SetRequestID(uuid)
	logger.Info("Starting CASB restriction service")
	logger.Debug("Restriction service details - AppName: %s, FlowType: %s, CasbApp: %s, URL: %s",
		appName, flowType, casbApp, flow.Request.URL.Path)

	errContextMap := map[string]string{}
	token := services.AuthToken{Flow: flow, ParsedToken: parsedJwtToken}

	logger.Debug("Validating CASB session")
	sessionAccess, isDebugSession := validateCasbSession(parsedJwtToken)
	if !sessionAccess {
		logger.Debug("Session validation failed - Unauthorized access detected")
		errContextMap = map[string]string{
			"{ErrorCode}":    "401",
			"{ErrorMessage}": "Un-Authorized Access",
			"{ErrorBody-1}":  "Access to this resource denied due to invalid session!",
			"{ErrorBody-2}":  `(Please <u><a href="/miniorange-casb/clear-session?appName=` + casbApp + `">click here</a></u> to reset it. Once reset, you will be able to log in again. If the issue persists, contact your system administrator.)`,
		}
		if parsedJwtToken.Auditing && appName != "public" && !strings.Contains(flow.Request.URL.Path, "favicon.ico") {
			logger.Debug("Preparing audit for unauthorized session - AppName: %s", appName)
			go grpcService.PrepareAudit(parsedJwtToken, &grpcService.AuditingContext{
				Status:      restrictionStructures.GetAuditingStatus("SESSION"),
				Details:     "",
				IP:          utility.GetClientIp(flow),
				Path:        flow.Request.URL.Path,
				PolicyId:    "",
				AppAccessed: appName,
				CasbApp:     casbApp,
			})
		}
		logger.Info("Restriction service completed - Access denied due to invalid session")
		return false, &restrictionStructures.RestrictionTemplate{RestrictionTemplateFile: restrictionStructures.UnAuthorizedRestrictionCasbTemplate, RestrictionContext: errContextMap}
	}

	logger.Debug("Session validation successful - IsDebugSession: %t", isDebugSession)
	if !isDebugSession {
		logger.Debug("Getting GAT token for non-debug session")
		err := token.GetGATToken(uuid, rcuid)
		logger.Debug("Checking CASB Access for App: %s and CASB App: %s", appName, casbApp)
		if err != nil {
			logger.Error("Failed to get GAT token - Error: %s", err)
			errContextMap = map[string]string{
				"{ErrorCode}":    "401",
				"{ErrorMessage}": "Un-Authorized Access",
				"{ErrorBody-1}":  "We had a temporary issue accessing your account details at the moment. Please try logging in again.",
				"{ErrorBody-2}":  `(Please <u><a href="/miniorange-casb/clear-session?appName=` + casbApp + `">click here</a></u> to reset it. Once reset, you will be able to log in again. If the issue persists, contact your system administrator.)`,
			}
			logger.Info("Restriction service completed - Access denied due to GAT token error")
			return false, &restrictionStructures.RestrictionTemplate{RestrictionTemplateFile: restrictionStructures.UnAuthorizedRestrictionCasbTemplate, RestrictionContext: errContextMap}
		}
		logger.Debug("GAT token retrieved successfully")
	}

	logger.Debug("Proceeding to application restriction access check")
	return getApplicationRestrictionAccess(flow, parsedJwtToken, appName, flowType, casbApp, uuid, rcuid)
}
