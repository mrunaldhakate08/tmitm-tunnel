package restrictionHandler

import (
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restrictionFeatures/clipboardRestriction"
	"mitmproxy-go/serverComponents/restrictionFeatures/countryBasedRestriction"
	"mitmproxy-go/serverComponents/restrictionFeatures/deviceBasedRestriction"
	"mitmproxy-go/serverComponents/restrictionFeatures/fileTypeBasedRestriction"
	"mitmproxy-go/serverComponents/restrictionFeatures/ipRestriction"
	"mitmproxy-go/serverComponents/restrictionFeatures/preventAccessFiles"
	"mitmproxy-go/serverComponents/restrictionFeatures/timeBasedRestriction"
	"mitmproxy-go/serverComponents/restriction_handler/customizedCasbRestriction"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/utility"
	"strings"
)

func EvaluateRestriction(flow *proxy.Flow, policy *jwtOperations.RestrictionPolicy, flowType string, casbApp string, resultRestrictionTemplate *restrictionStructures.RestrictionTemplate, uuid string, rcuid string) (bool, *restrictionStructures.RestrictionTemplate, *restrictionStructures.RestrictionAuditContext) {
	logger := flow.Log
	logger.Info("Starting restriction evaluation, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Restriction evaluation details - PolicyType: %s, FlowType: %s, CasbApp: %s, Layer: %s",
		policy.Type, flowType, casbApp, policy.Layer)

	allowed := true
	var restictionAuditData *restrictionStructures.RestrictionAuditContext
	restictionAuditData = nil

	if policy.Type == "NO_RESTRICTION_TYPE" {
		logger.Debug("No restriction policy applied - Access allowed")
		allowed = true
		resultRestrictionTemplate = nil
	} else if flowType == "request" && (policy.Layer == "REQ" || policy.Layer == "BOTH") {
		logger.Debug("Processing request-level restriction - PolicyType: %s", policy.Type)

		switch policy.Type {
		case "IP":
			{
				logger.Info("Processing IP restriction for %s", casbApp)
				accessControl := false
				requestIP := strings.Split(utility.GetClientIp(flow), ":")
				if policy.AccessControl == "allow" {
					accessControl = true
				}
				logger.Debug("IP restriction details - RequestIP: %s, AccessControl: %t", requestIP[0], accessControl)
				allowed = ipRestriction.IpRestrictionHandler(policy.Config, accessControl, requestIP[0], uuid, rcuid, logger)
				logger.Info("IP restriction AppName: %s - Access: %t - IP: %s", casbApp, allowed, requestIP[0])
				if !allowed {
					context := map[string]string{
						"{ErrorCode}":    "403",
						"{ErrorMessage}": "Access Forbidden",
						"{ErrorBody-1}":  "Access to this resource on this server is denied.",
						"{ErrorBody-2}":  "Your connected network <span style=\"font-size: 2vh;\">(" + requestIP[0] + ")</span> which is not an whitelisted network",
					}
					restictionAuditData = &restrictionStructures.RestrictionAuditContext{
						RestrictionType: policy.Type,
						Details:         "User tried to access resource with restricted network: " + requestIP[0],
					}
					logger.Info("IP restriction applied for %s - Access denied for IP: %s", casbApp, requestIP[0])
					resultRestrictionTemplate = &restrictionStructures.RestrictionTemplate{RestrictionTemplateFile: restrictionStructures.ForbiddenRestrictionCasbTemplate, RestrictionContext: context}
				}
			}
		case "TIME":
			{
				logger.Info("Processing Time restriction for %s", casbApp)
				var accessTime string
				if len(policy.Config) != 3 {
					allowed = false
				} else {
					logger.Debug("Time restriction details - StartTime: %s, EndTime: %s, TimeZone: %s, AccessControl: %s", policy.Config[0], policy.Config[1], policy.Config[2], policy.AccessControl)
					allowed, accessTime = timeBasedRestriction.TimeBasedRestrictionHandler(policy.Config[0], policy.Config[1], policy.Config[2], policy.AccessControl, uuid, rcuid, logger)
					logger.Info("Time restriction AppName: %s - Access: %t - AccessTime: %s", casbApp, allowed, accessTime)
					if !allowed {
						context := map[string]string{
							"{ErrorCode}":    "403",
							"{ErrorMessage}": "Access Forbidden",
							"{ErrorBody-1}":  "You are not Allowed to Access this resource in this time period.",
							"{ErrorBody-2}":  "Allowed Time Period :&nbsp;<code style=\"color: red\">" + policy.Config[0] + " to " + policy.Config[1] + " (" + policy.Config[2] + ")</code>",
						}

						restictionAuditData = &restrictionStructures.RestrictionAuditContext{
							RestrictionType: policy.Type,
							Details:         "User tried to access resource in restricted time: " + accessTime,
						}
						logger.Info("Time restriction applied for %s - Access denied for time: %s", casbApp, accessTime)
						resultRestrictionTemplate = &restrictionStructures.RestrictionTemplate{RestrictionTemplateFile: restrictionStructures.ForbiddenRestrictionCasbTemplate, RestrictionContext: context}
					}
				}
			}

		case "COUNTRY_BASED_RESTRICT":
			{
				logger.Info("Processing Country-based restriction for %s", casbApp)
				var accessLocation string
				requestIP := strings.Split(utility.GetClientIp(flow), ":")
				accessControl := false
				if policy.AccessControl == "allow" {
					accessControl = true
				}
				logger.Debug("Country-based restriction details - RequestIP: %s, AccessControl: %t", requestIP[0], accessControl)
				allowed, accessLocation = countryBasedRestriction.EvaluateRestriction(requestIP[0], policy.Config, accessControl, uuid, rcuid, logger)
				logger.Info("Country-based restriction AppName: %s - Access: %t - AccessLocation: %s", casbApp, allowed, accessLocation)
				if !allowed {
					context := map[string]string{
						"{ErrorCode}":    "403",
						"{ErrorMessage}": "Access Forbidden",
						"{ErrorBody-1}":  "You are not Allowed to Access this resource",
						"{ErrorBody-2}":  "<code style=\"color: red\">You are currently not in the whitelisted Location.<br>Please contact your system administrator for access to this resource. </code>",
					}

					restictionAuditData = &restrictionStructures.RestrictionAuditContext{
						RestrictionType: policy.Type,
						Details:         "User tried to access from restricted location: " + accessLocation,
					}
					logger.Info("Country-based restriction applied for %s - Access denied for country: %s", casbApp, accessLocation)
					resultRestrictionTemplate = &restrictionStructures.RestrictionTemplate{RestrictionTemplateFile: restrictionStructures.ForbiddenRestrictionCasbTemplate, RestrictionContext: context}
				}
			}

		case "FILE_RESTRICT":
			{
				logger.Info("Processing File restriction for %s", casbApp)
				allowed = preventAccessFiles.PreventExportAndDownload(flow, "request", casbApp, uuid, rcuid)
				logger.Info("File restriction AppName: %s - Access: %t", casbApp, allowed)
				if !allowed {
					context := map[string]string{
						"{ErrorCode}":    "403",
						"{ErrorMessage}": "Access Forbidden",
						"{ErrorBody-1}":  "Access to this resource on this server is denied.",
						"{ErrorBody-2}":  "<code style=\"color: red\">You are not allowed to download or export this resource.<br>Please contact your system administrator for access to this resource. </code>",
					}

					restictionAuditData = &restrictionStructures.RestrictionAuditContext{
						RestrictionType: policy.Type,
						Details:         "User tried to download file: " + "BLOCKED",
					}
					logger.Info("File restriction applied for %s - Access denied for file", casbApp)
					resultRestrictionTemplate = &restrictionStructures.RestrictionTemplate{RestrictionTemplateFile: restrictionStructures.ForbiddenRestrictionCasbTemplate, RestrictionContext: context}
				}
			}

		default:
			{
				logger.Info("Processing default restriction for %s", casbApp)
				context := map[string]string{
					"{ErrorCode}":    "403",
					"{ErrorMessage}": "Access Forbidden",
					"{ErrorBody-1}":  "You are not Allowed to Access this resource.",
					"{ErrorBody-2}":  "Please contact Administrator.",
				}
				logger.Info("Default restriction applied for %s - Access denied", casbApp)
				resultRestrictionTemplate = &restrictionStructures.RestrictionTemplate{RestrictionTemplateFile: restrictionStructures.ForbiddenRestrictionCasbTemplate, RestrictionContext: context}
				allowed = false
			}
		}
	} else if flowType == "response" && (policy.Layer == "RES" || policy.Layer == "BOTH") {
		logger.Debug("Processing response-level restriction - PolicyType: %s", policy.Type)
		switch policy.Type {
		case "FILE_RESTRICT":
			{
				logger.Info("Processing File restriction for %s", casbApp)
				allowed = preventAccessFiles.PreventExportAndDownload(flow, "response", casbApp, uuid, rcuid)
				logger.Info("File restriction AppName: %s - Access: %t", casbApp, allowed)
				if !allowed {
					context := map[string]string{
						"{ErrorCode}":    "403",
						"{ErrorMessage}": "Access Forbidden",
						"{ErrorBody-1}":  "Access to this resource on this server is denied.",
						"{ErrorBody-2}":  "<code style=\"color: red\">You are not allowed to download or export this resource.<br>Please contact your system administrator for access to this resource. </code>",
					}

					restictionAuditData = &restrictionStructures.RestrictionAuditContext{
						RestrictionType: policy.Type,
						Details:         "User tried to download file: " + "BLOCKED",
					}
					logger.Info("File restriction applied for %s - Access denied for file", casbApp)
					resultRestrictionTemplate = &restrictionStructures.RestrictionTemplate{RestrictionTemplateFile: restrictionStructures.ForbiddenRestrictionCasbTemplate, RestrictionContext: context, IsBodyInjection: false}
				}
			}

		case "FILE_FORMAT_RESTRICT":
			{
				var fileFormatDownloaded string
				logger.Info("Processing File format restriction for %s and access control: %s and file format: %s", casbApp, policy.AccessControl, flow.Response.Header.Get("Content-Disposition"))
				allowed, fileFormatDownloaded = fileTypeBasedRestriction.DownloadFileTypeRestrictionHandler(policy.Config, policy.AccessControl, flow.Response.Header.Get("Content-Disposition"), uuid, rcuid, logger)
				logger.Info("File format restriction AppName: %s - Access: %t - FileFormat: %s", casbApp, allowed, fileFormatDownloaded)
				if !allowed {
					context := map[string]string{
						"{ErrorCode}":    "403",
						"{ErrorMessage}": "Access Forbidden",
						"{ErrorBody-1}":  "Access to this resource on this server is denied.",
						"{ErrorBody-2}":  "<code style=\"color: red\">You are not allowed to download this resource.<br>Please contact your system administrator for access to this resource. </code>",
					}

					restictionAuditData = &restrictionStructures.RestrictionAuditContext{
						RestrictionType: policy.Type,
						Details:         "User tried to download file of format: " + fileFormatDownloaded,
					}
					logger.Info("File format restriction applied for %s - Access denied for file format: %s", casbApp, fileFormatDownloaded)
					resultRestrictionTemplate = &restrictionStructures.RestrictionTemplate{RestrictionTemplateFile: restrictionStructures.ForbiddenRestrictionCasbTemplate, RestrictionContext: context, IsBodyInjection: false}
				}
			}

		case "CLIPBOARD_RESTRICT":
			{
				logger.Info("Processing Clipboard restriction for %s and policy type: %s", casbApp, policy.Type)
				allowed = true
				bodyBytes := clipboardRestriction.InjectionBytes(policy, flow, uuid, rcuid, logger)
				if resultRestrictionTemplate == nil {
					// Initialize the BodyInjection array before appending data
					resultRestrictionTemplate = &restrictionStructures.RestrictionTemplate{
						BodyInjection: map[string][][]byte{policy.Type: make([][]byte, 0)},
					}
				}
				resultRestrictionTemplate.BodyInjection[policy.Type] = append(resultRestrictionTemplate.BodyInjection[policy.Type], bodyBytes)
				logger.Info("Clipboard restriction applied for %s - Script injection completed", casbApp)
				resultRestrictionTemplate = &restrictionStructures.RestrictionTemplate{BodyInjection: resultRestrictionTemplate.BodyInjection, IsBodyInjection: true}
			}

		default:
			{
				logger.Info("Processing default restriction for %s - No specific response restriction", casbApp)
				allowed = true
				resultRestrictionTemplate = nil
			}
		}
	}

	return allowed, resultRestrictionTemplate, restictionAuditData
}

func getApplicationRestrictionAccess(flow *proxy.Flow, parsedJwtToken *jwtOperations.ProxyToken, appName string, flowType string, casbApp string, uuid string, rcuid string) (bool, *restrictionStructures.RestrictionTemplate) {
	logger := flow.Log
	logger.Info("Starting evaluation for application restriction access, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Application restriction access details - AppName: %s, FlowType: %s, CasbApp: %s",
		appName, flowType, casbApp)

	if parsedJwtToken.DeviceRestrictionData.Enable {
		logger.Debug("Device restriction enabled - Checking device verification")
		access, _ := deviceBasedRestriction.DeviceVerificationHandler(flow, parsedJwtToken)
		if !access {
			logger.Info("Device restriction failed - Access denied for device")
			return deviceBasedRestriction.DeviceVerificationHandler(flow, parsedJwtToken)
		}
	}
	if appName == "" {
		logger.Debug("No application name found - Checking complete application restriction")
		completeAppRestrictionRestriction := checkCompleteApplicationRestriction(flow, parsedJwtToken, flowType, casbApp, uuid, rcuid)
		if completeAppRestrictionRestriction.AppFound == true {
			logger.Info("Complete application restriction found - Access allowed")
			return completeAppRestrictionRestriction.Access, completeAppRestrictionRestriction.Template
		}
	}
	isCustomizedCasbRestrictedApplication := customizedCasbRestriction.RestrictionBaseController(flow, parsedJwtToken, appName, flowType, casbApp, uuid, rcuid)
	if isCustomizedCasbRestrictedApplication != nil && isCustomizedCasbRestrictedApplication.AppFound == true {
		logger.Info("Customized Casb restriction found - Access allowed")
		return isCustomizedCasbRestrictedApplication.Access, isCustomizedCasbRestrictedApplication.Template
	}
	isCustomApplication := checkApplicationInCustomRestrictedList(flow, parsedJwtToken, appName, flowType, casbApp, uuid, rcuid)
	if isCustomApplication.AppFound == true {
		logger.Info("Custom application restriction found - Access allowed")
		return isCustomApplication.Access, isCustomApplication.Template
	}

	isRestrictedApplication := checkApplicationInRestrictedList(flow, parsedJwtToken, appName, flowType, casbApp, uuid, rcuid)
	if isRestrictedApplication.AppFound == true {
		logger.Info("Restricted application found - Access denied")
		return isRestrictedApplication.Access, isRestrictedApplication.Template
	}

	isBlockedApplication := checkApplicationInBlockedList(flow, parsedJwtToken, appName, casbApp, uuid, rcuid)
	if isBlockedApplication.AppFound == true {
		logger.Info("Blocked application found - Access denied")
		return isBlockedApplication.Access, isBlockedApplication.Template
	}

	isAllowedApplication := checkApplicationInAllowedList(flow, parsedJwtToken, appName, casbApp, uuid, rcuid)
	if isAllowedApplication.AppFound == true {
		logger.Info("Allowed application found - Access allowed")
		return isAllowedApplication.Access, isAllowedApplication.Template
	}
	logger.Info("No specific application restriction found - Access allowed")
	return true, nil
}

func getCasbApplicationSignInUrl(casbApp string) string {
	logger.Info("Generating Casb application sign-in URL")
	logger.Debug("Casb application sign-in URL details - CasbApp: %s", casbApp)
	switch casbApp {
	case "shopify":
		{
			logger.Debug("Shopify Casb application - Sign-in URL: https://admin.shopify.com/login")
			return "https://admin.shopify.com/login"
		}
	case "o365":
		{
			logger.Debug("O365 Casb application - Sign-in URL: (empty)")
			return ""
		}
	case "atlassian":
		{
			logger.Debug("Atlassian Casb application - Sign-in URL: (empty)")
			return ""
		}
	default:
		logger.Debug("Default Casb application - Sign-in URL: https://%s/login", envConfig.RetrieveMoApiConfig().HostNameRP)
		return "https://" + envConfig.RetrieveMoApiConfig().HostNameRP + "/login"
	}
}
