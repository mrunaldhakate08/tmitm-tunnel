package restrictionHandler

import (
	"fmt"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restrictionFeatures/fileTypeBasedRestriction"
	"mitmproxy-go/serverComponents/restrictionFeatures/ipRestriction"
	"mitmproxy-go/serverComponents/restrictionFeatures/preventAccessFiles"
	"mitmproxy-go/serverComponents/restrictionFeatures/timeBasedRestriction"
	"mitmproxy-go/serverComponents/restriction_handler/customizedCasbRestriction"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/utility"
	"strings"
)

func EvaluateRestriction(flow *proxy.Flow, policy *jwtOperations.RestrictionPolicy, flowType string, casbApp string, resultRestrictionTemplate *restrictionStructures.RestrictionTemplate) (bool, *restrictionStructures.RestrictionTemplate) {
	allowed := true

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
				allowed = ipRestriction.IpRestrictionHandler(policy.Config, accessControl, requestIP[0])
				if !allowed {
					context := map[string]string{
						"{ErrorCode}":    "403",
						"{ErrorMessage}": "Access Forbidden",
						"{ErrorBody-1}":  "Access to this resource on this server is denied.",
						"{ErrorBody-2}":  "Your connected network <span style=\"font-size: 2vh;\">(" + requestIP[0] + ")</span> which is not an whitelisted network",
					}
					resultRestrictionTemplate = &restrictionStructures.RestrictionTemplate{RestrictionTemplateFile: restrictionStructures.ForbiddenRestrictionCasbTemplate, RestrictionContext: context}
				}
			}
		case "TIME":
			{
				fmt.Println("TIME")
				if len(policy.Config) != 3 {
					allowed = false
				} else {
					allowed = timeBasedRestriction.TimeBasedRestrictionHandler(policy.Config[0], policy.Config[1], policy.Config[2], policy.AccessControl)

					if !allowed {
						context := map[string]string{
							"{ErrorCode}":    "403",
							"{ErrorMessage}": "Access Forbidden",
							"{ErrorBody-1}":  "You are not Allowed to Access this resource in this time period.",
							"{ErrorBody-2}":  "Allowed Time Period :&nbsp;<code style=\"color: red\">" + policy.Config[0] + " to " + policy.Config[1] + " (" + policy.Config[2] + ")</code>",
						}
						resultRestrictionTemplate = &restrictionStructures.RestrictionTemplate{RestrictionTemplateFile: restrictionStructures.ForbiddenRestrictionCasbTemplate, RestrictionContext: context}

					}
				}
			}

		case "FILE_RESTRICT":
			{
				fmt.Println("FILE_RESTRICT")
				allowed = preventAccessFiles.PreventExportAndDownload(flow, "request", casbApp)
				if !allowed {
					context := map[string]string{
						"{ErrorCode}":    "403",
						"{ErrorMessage}": "Access Forbidden",
						"{ErrorBody-1}":  "Access to this resource on this server is denied.",
						"{ErrorBody-2}":  "<code style=\"color: red\">You are not allowed to download or export this resource.<br>Please contact your system administrator for access to this resource. </code>",
					}
					resultRestrictionTemplate = &restrictionStructures.RestrictionTemplate{RestrictionTemplateFile: restrictionStructures.ForbiddenRestrictionCasbTemplate, RestrictionContext: context}
				}
			}

		default:
			{
				fmt.Println("default")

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
				allowed = preventAccessFiles.PreventExportAndDownload(flow, "response", casbApp)
				if !allowed {
					context := map[string]string{
						"{ErrorCode}":    "403",
						"{ErrorMessage}": "Access Forbidden",
						"{ErrorBody-1}":  "Access to this resource on this server is denied.",
						"{ErrorBody-2}":  "<code style=\"color: red\">You are not allowed to download or export this resource.<br>Please contact your system administrator for access to this resource. </code>",
					}
					resultRestrictionTemplate = &restrictionStructures.RestrictionTemplate{RestrictionTemplateFile: restrictionStructures.ForbiddenRestrictionCasbTemplate, RestrictionContext: context, IsBodyInjection: false}
				}
			}

		case "FILE_FORMAT_RESTRICT":
			{
				fmt.Println("FILE_FORMAT_RESTRICT")

				allowed = fileTypeBasedRestriction.DownloadFileTypeRestrictionHandler(policy.Config, policy.AccessControl, flow.Response.Header.Get("Content-Disposition"))
				if !allowed {
					context := map[string]string{
						"{ErrorCode}":    "403",
						"{ErrorMessage}": "Access Forbidden",
						"{ErrorBody-1}":  "Access to this resource on this server is denied.",
						"{ErrorBody-2}":  "<code style=\"color: red\">You are not allowed to download this resource.<br>Please contact your system administrator for access to this resource. </code>",
					}
					resultRestrictionTemplate = &restrictionStructures.RestrictionTemplate{RestrictionTemplateFile: restrictionStructures.ForbiddenRestrictionCasbTemplate, RestrictionContext: context, IsBodyInjection: false}
				}
			}

		case "CLIPBOARD_RESTRICT":
			{
				allowed = true
				clipboardRestrictionScript := `<script src="` + envConfig.RetrieveServerConfig().ReverseProxyHost + `/resources/js/mo-pu.js"></script>`
				for _, clipboardOption := range policy.Config {
					switch strings.ToLower(clipboardOption) {
					case "copy":
						{
							clipboardRestrictionScript += `<script src="` + envConfig.RetrieveServerConfig().ReverseProxyHost + `/resources/js/mo-cr.js"></script>`
						}
					case "cut":
						{
							clipboardRestrictionScript += `<script src="` + envConfig.RetrieveServerConfig().ReverseProxyHost + `/resources/js/mo-ctr.js"></script>`
						}
					case "paste":
						{
							clipboardRestrictionScript += `<script src="` + envConfig.RetrieveServerConfig().ReverseProxyHost + `/resources/js/mo-pr.js"></script>`
						}
					case "context-menu":
						{
							clipboardRestrictionScript += `<script src="` + envConfig.RetrieveServerConfig().ReverseProxyHost + `/resources/js/mo-cmr.js"></script>`
						}
					case "text-selection":
						{
							clipboardRestrictionScript += `<script src="` + envConfig.RetrieveServerConfig().ReverseProxyHost + `/resources/js/mo-tsr.js"></script>`
						}
					}
				}
				bodyBytes := []byte(clipboardRestrictionScript)
				if resultRestrictionTemplate == nil {
					// Initialize the BodyInjection array before appending data
					resultRestrictionTemplate = &restrictionStructures.RestrictionTemplate{
						BodyInjection: make([][]byte, 0),
					}
				}
				resultRestrictionTemplate = &restrictionStructures.RestrictionTemplate{BodyInjection: append(resultRestrictionTemplate.BodyInjection, bodyBytes), IsBodyInjection: true}

			}

		default:
			{
				fmt.Println("default")

				allowed = true
				resultRestrictionTemplate = nil
			}
		}
	}

	return allowed, resultRestrictionTemplate
}

func getApplicationRestrictionAccess(flow *proxy.Flow, parsedJwtToken *jwtOperations.ProxyToken, appName string, flowType string, casbApp string) (bool, *restrictionStructures.RestrictionTemplate) {
	if appName == "" {
		completeAppRestrictionRestriction := checkCompleteApplicationRestriction(flow, parsedJwtToken, flowType, casbApp)
		if completeAppRestrictionRestriction.AppFound == true {
			return completeAppRestrictionRestriction.Access, completeAppRestrictionRestriction.Template
		}
	}

	isCustomApplication := checkApplicationInCustomRestrictedList(flow, parsedJwtToken, appName, flowType, casbApp)
	if isCustomApplication.AppFound == true {
		return isCustomApplication.Access, isCustomApplication.Template
	}

	isRestrictedApplication := checkApplicationInRestrictedList(flow, parsedJwtToken, appName, flowType, casbApp)
	if isRestrictedApplication.AppFound == true {
		return isRestrictedApplication.Access, isRestrictedApplication.Template
	}

	isBlockedApplication := checkApplicationInBlockedList(parsedJwtToken, appName)
	if isBlockedApplication.AppFound == true {
		return isBlockedApplication.Access, isBlockedApplication.Template
	}

	isAllowedApplication := checkApplicationInAllowedList(parsedJwtToken, appName)
	if isAllowedApplication.AppFound == true {
		return isAllowedApplication.Access, isAllowedApplication.Template
	}

	isCustomizedCasbRestrictedApplication := customizedCasbRestriction.RestrictionBaseController(flow, parsedJwtToken, appName, flowType, casbApp)
	if isCustomizedCasbRestrictedApplication != nil && isCustomizedCasbRestrictedApplication.AppFound == true {
		return isCustomizedCasbRestrictedApplication.Access, isCustomizedCasbRestrictedApplication.Template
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
