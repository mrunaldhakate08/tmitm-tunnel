package restrictionHandler

import (
	"fmt"
	"mitmproxy-go/envConfig"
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
	allowed := true
	var restictionAuditData *restrictionStructures.RestrictionAuditContext
	restictionAuditData = nil

	if policy.Type == "NO_RESTRICTION_TYPE" {
		allowed = true
		resultRestrictionTemplate = nil
	} else if flowType == "request" && (policy.Layer == "REQ" || policy.Layer == "BOTH") {

		switch policy.Type {
		case "IP":
			{
				fmt.Println("IP")
				accessControl := false
				requestIP := strings.Split(utility.GetClientIp(flow), ":")
				if policy.AccessControl == "allow" {
					accessControl = true
				}
				allowed = ipRestriction.IpRestrictionHandler(policy.Config, accessControl, requestIP[0], uuid, rcuid)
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

					resultRestrictionTemplate = &restrictionStructures.RestrictionTemplate{RestrictionTemplateFile: restrictionStructures.ForbiddenRestrictionCasbTemplate, RestrictionContext: context}
				}
			}
		case "TIME":
			{
				var accessTime string
				if len(policy.Config) != 3 {
					allowed = false
				} else {
					allowed, accessTime = timeBasedRestriction.TimeBasedRestrictionHandler(policy.Config[0], policy.Config[1], policy.Config[2], policy.AccessControl, uuid, rcuid)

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

						resultRestrictionTemplate = &restrictionStructures.RestrictionTemplate{RestrictionTemplateFile: restrictionStructures.ForbiddenRestrictionCasbTemplate, RestrictionContext: context}

					}
				}
			}

		case "COUNTRY_BASED_RESTRICT":
			{
				var accessLocation string
				requestIP := strings.Split(utility.GetClientIp(flow), ":")
				accessControl := false
				if policy.AccessControl == "allow" {
					accessControl = true
				}
				allowed, accessLocation = countryBasedRestriction.EvaluateRestriction(requestIP[0], policy.Config, accessControl, uuid, rcuid)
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
					resultRestrictionTemplate = &restrictionStructures.RestrictionTemplate{RestrictionTemplateFile: restrictionStructures.ForbiddenRestrictionCasbTemplate, RestrictionContext: context}
				}
			}

		case "FILE_RESTRICT":
			{
				fmt.Println("FILE_RESTRICT")
				allowed = preventAccessFiles.PreventExportAndDownload(flow, "request", casbApp, uuid, rcuid)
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
					resultRestrictionTemplate = &restrictionStructures.RestrictionTemplate{RestrictionTemplateFile: restrictionStructures.ForbiddenRestrictionCasbTemplate, RestrictionContext: context}
				}
			}

		default:
			{
				context := map[string]string{
					"{ErrorCode}":    "403",
					"{ErrorMessage}": "Access Forbidden",
					"{ErrorBody-1}":  "You are not Allowed to Access this resource.",
					"{ErrorBody-2}":  "Please contact Administrator.",
				}
				resultRestrictionTemplate = &restrictionStructures.RestrictionTemplate{RestrictionTemplateFile: restrictionStructures.ForbiddenRestrictionCasbTemplate, RestrictionContext: context}
				allowed = false
			}
		}
	} else if flowType == "response" && (policy.Layer == "RES" || policy.Layer == "BOTH") {
		switch policy.Type {
		case "FILE_RESTRICT":
			{
				fmt.Println("FILE_RESTRICT")
				allowed = preventAccessFiles.PreventExportAndDownload(flow, "response", casbApp, uuid, rcuid)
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
					resultRestrictionTemplate = &restrictionStructures.RestrictionTemplate{RestrictionTemplateFile: restrictionStructures.ForbiddenRestrictionCasbTemplate, RestrictionContext: context, IsBodyInjection: false}
				}
			}

		case "FILE_FORMAT_RESTRICT":
			{
				var fileFormatDownloaded string

				allowed, fileFormatDownloaded = fileTypeBasedRestriction.DownloadFileTypeRestrictionHandler(policy.Config, policy.AccessControl, flow.Response.Header.Get("Content-Disposition"), uuid, rcuid)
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

					resultRestrictionTemplate = &restrictionStructures.RestrictionTemplate{RestrictionTemplateFile: restrictionStructures.ForbiddenRestrictionCasbTemplate, RestrictionContext: context, IsBodyInjection: false}
				}
			}

		case "CLIPBOARD_RESTRICT":
			{
				allowed = true
				bodyBytes := clipboardRestriction.InjectionBytes(policy, flow, uuid, rcuid)
				if resultRestrictionTemplate == nil {
					// Initialize the BodyInjection array before appending data
					resultRestrictionTemplate = &restrictionStructures.RestrictionTemplate{
						BodyInjection: map[string][][]byte{policy.Type: make([][]byte, 0)},
					}
				}
				resultRestrictionTemplate.BodyInjection[policy.Type] = append(resultRestrictionTemplate.BodyInjection[policy.Type], bodyBytes)
				resultRestrictionTemplate = &restrictionStructures.RestrictionTemplate{BodyInjection: resultRestrictionTemplate.BodyInjection, IsBodyInjection: true}

			}

		default:
			{
				allowed = true
				resultRestrictionTemplate = nil
			}
		}
	}

	return allowed, resultRestrictionTemplate, restictionAuditData
}

func getApplicationRestrictionAccess(flow *proxy.Flow, parsedJwtToken *jwtOperations.ProxyToken, appName string, flowType string, casbApp string, uuid string, rcuid string) (bool, *restrictionStructures.RestrictionTemplate) {
	if parsedJwtToken.DeviceRestrictionData.Enable {
		access, _ := deviceBasedRestriction.DeviceVerificationHandler(flow, parsedJwtToken)
		if !access {
			return deviceBasedRestriction.DeviceVerificationHandler(flow, parsedJwtToken)
		}
	}
	if appName == "" {
		completeAppRestrictionRestriction := checkCompleteApplicationRestriction(flow, parsedJwtToken, flowType, casbApp, uuid, rcuid)
		if completeAppRestrictionRestriction.AppFound == true {
			return completeAppRestrictionRestriction.Access, completeAppRestrictionRestriction.Template
		}
	}
	isCustomizedCasbRestrictedApplication := customizedCasbRestriction.RestrictionBaseController(flow, parsedJwtToken, appName, flowType, casbApp, uuid, rcuid)
	if isCustomizedCasbRestrictedApplication != nil && isCustomizedCasbRestrictedApplication.AppFound == true {
		return isCustomizedCasbRestrictedApplication.Access, isCustomizedCasbRestrictedApplication.Template
	}
	isCustomApplication := checkApplicationInCustomRestrictedList(flow, parsedJwtToken, appName, flowType, casbApp, uuid, rcuid)
	if isCustomApplication.AppFound == true {
		return isCustomApplication.Access, isCustomApplication.Template
	}

	isRestrictedApplication := checkApplicationInRestrictedList(flow, parsedJwtToken, appName, flowType, casbApp, uuid, rcuid)
	if isRestrictedApplication.AppFound == true {
		return isRestrictedApplication.Access, isRestrictedApplication.Template
	}

	isBlockedApplication := checkApplicationInBlockedList(flow, parsedJwtToken, appName, casbApp, uuid, rcuid)
	if isBlockedApplication.AppFound == true {
		return isBlockedApplication.Access, isBlockedApplication.Template
	}

	isAllowedApplication := checkApplicationInAllowedList(flow, parsedJwtToken, appName, casbApp, uuid, rcuid)
	if isAllowedApplication.AppFound == true {
		return isAllowedApplication.Access, isAllowedApplication.Template
	}
	return true, nil
}

func getCasbApplicationSignInUrl(casbApp string) string {
	switch casbApp {
	case "shopify":
		{
			return "https://admin.shopify.com/login"
		}
	case "o365":
		{
			return ""
		}
	case "atlassian":
		{
			return ""
		}
	default:
		return "https://" + envConfig.RetrieveMoApiConfig().HostNameRP + "/login"
	}
}
