package restrictionHandler

import (
	"mitmproxy-go/dto/restrictionHandler"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/services"
	"mitmproxy-go/services/grpcService"
	"mitmproxy-go/storage/redis/redisOperations"
	"mitmproxy-go/utility"
	"strings"
)

func RestrictionServiceCASB(flow *proxy.Flow, parsedJwtToken *jwtOperations.ProxyToken, appName string, flowType string, casbApp string, uuid string, rcuid string) (bool, *restrictionStructures.RestrictionTemplate) {
	logger := flow.Log
	logger.Info("Starting CASB restriction service, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Restriction service details - AppName: %s, FlowType: %s, CasbApp: %s, URL: %s",
		appName, flowType, casbApp, flow.Request.URL.Path)

	errContextMap := map[string]string{}
	token := services.AuthToken{Flow: flow, ParsedToken: parsedJwtToken}

	isDebugSession := isByPassSessionCase(parsedJwtToken.AuthKey)
	logger.Debug("IsDebugSession: %t", isDebugSession)

	if !isDebugSession {
		logger.Debug("Validating CASB session")
		gatAndSessionHelper := restrictionHandlerDto.GetGATTokenAndSessionDetailsParams{
			CasbApp:    parsedJwtToken.CasbApplication,
			GroupId:    parsedJwtToken.GroupId,
			TenantId:   parsedJwtToken.TenantId,
			SessionKey: parsedJwtToken.SessionKey,
			UserKey:    parsedJwtToken.UserKey,
		}
		sessionData := getGATTokenAndSessionDetails(gatAndSessionHelper, logger)
		logger.Debug("Data found from Redis; isSessionActive :%t, gatToken: %s", sessionData.SessionAvailable, sessionData.GatToken)
		sessionValidity := true
		if !sessionData.SessionAvailable {
			logger.Debug("Session not found in Redis, getting it from MongoDb")
			sessionValidity = validateCasbSession(parsedJwtToken, logger)
		}
		if !sessionValidity {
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
					Details:     "Invalid Session found",
					IP:          utility.GetClientIp(flow),
					Path:        flow.Request.URL.Path,
					PolicyId:    parsedJwtToken.PolicyId,
					AppAccessed: appName,
					CasbApp:     casbApp,
				}, logger)
			}
			logger.Info("Restriction service completed - Access denied due to invalid session, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
			return false, &restrictionStructures.RestrictionTemplate{RestrictionTemplateFile: restrictionStructures.UnAuthorizedRestrictionCasbTemplate, RestrictionContext: errContextMap}
		}
		logger.Debug("Getting GAT token for non-debug session")
		err := token.GetGATToken(logger, sessionData.GatToken)
		logger.Debug("Checking CASB Access for App: %s and CASB App: %s", appName, casbApp)
		if err != nil {
			logger.Error("Failed to get GAT token - Error: %s", err)
			errContextMap = map[string]string{
				"{ErrorCode}":    "401",
				"{ErrorMessage}": "Un-Authorized Access",
				"{ErrorBody-1}":  "We had a temporary issue accessing your account details at the moment. Please try logging in again.",
				"{ErrorBody-2}":  `(Please <u><a href="/miniorange-casb/clear-session?appName=` + casbApp + `">click here</a></u> to reset it. Once reset, you will be able to log in again. If the issue persists, contact your system administrator.)`,
			}
			logger.Info("Restriction service completed - Access denied due to GAT token error, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
			return false, &restrictionStructures.RestrictionTemplate{RestrictionTemplateFile: restrictionStructures.UnAuthorizedRestrictionCasbTemplate, RestrictionContext: errContextMap}
		}
		logger.Debug("GAT token retrieved successfully")
	}

	logger.Debug("Proceeding to application restriction access check")
	return getApplicationRestrictionAccess(flow, parsedJwtToken, appName, flowType, casbApp, uuid, rcuid)
}

func getGATTokenAndSessionDetails(gatAndSessionHelper restrictionHandlerDto.GetGATTokenAndSessionDetailsParams, logger *logger.Logger) (sessionData restrictionHandlerDto.SessionData) {
	logger.Info("Initiated flow to fetch gat and session data from Redis")
	gatTokenKey := strings.Join([]string{gatAndSessionHelper.TenantId, gatAndSessionHelper.CasbApp, gatAndSessionHelper.GroupId}, ":")
	sessionValidityKey := strings.Join([]string{gatAndSessionHelper.TenantId, gatAndSessionHelper.CasbApp, gatAndSessionHelper.GroupId,
		gatAndSessionHelper.UserKey, gatAndSessionHelper.SessionKey}, ":")
	logger.Debug("GAT token key: %s; session validation key : %s", gatTokenKey, sessionValidityKey)
	redisKeysValue := redisoperations.GetMultipleKeyValues([]string{sessionValidityKey, gatTokenKey}, logger)
	if len(redisKeysValue) > 0 && redisKeysValue[0] != nil {
		sessionData.SessionAvailable = redisKeysValue[0] != nil
	}
	if len(redisKeysValue) > 1 {
		if token, ok := redisKeysValue[1].(string); ok {
			sessionData.GatToken = token
		}
	}
	logger.Debug("Values Received from redis : %v", redisKeysValue)
	logger.Info("Flow completed for fetching data from redis")
	return sessionData
}
