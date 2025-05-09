package loggerUtility

import (
	"mitmproxy-go/envConfig"
	"reflect"
	"strings"
)

// IsLoggingEnabledForAppAndFlow checks if debugging is enabled for both the application and flow type.
func IsLoggingEnabledForAppAndFlow(appNameForFlow string, flowType string) bool {
	return isApplicationLoggingEnabled(appNameForFlow) && isFlowLoggingEnabled(appNameForFlow, flowType)
}

// IsApplicationLoggingEnabled checks if debugging is enabled for the specified application.
func isApplicationLoggingEnabled(appNameForFlow string) bool {
	config := envConfig.RetrieveLoggingConfig().ApplicationDebugLog
	switch appNameForFlow {
	case "atlassian":
		return config.AtlassianDebugLog.Enabled
	case "shopifyPlus":
		return config.ShopifyPlusDebugLog.Enabled
	case "shopifyNonPlus":
		return config.ShopifyNonPlusDebugLog.Enabled
	case "google":
		return config.GoogleDebugLog.Enabled
	case "office365":
		return config.Office365DebugLog.Enabled
	case "github":
		return config.GithubDebugLog.Enabled
	case "slack":
		return config.SlackDebugLog.Enabled
	case "asana":
		return config.AsanaDebugLog.Enabled
	case "figma":
		return config.FigmaDebugLog.Enabled
	case "zoho":
		return config.ZohoDebugLog.Enabled
	default:
		return false
	}
}

// IsFlowLoggingEnabled checks if the flow-specific debug log is enabled for the application.
func isFlowLoggingEnabled(appNameForFlow string, flowType string) bool {
	// Retrieve the logging configuration
	config := envConfig.RetrieveLoggingConfig()

	// Create the path in a format that matches the structure of the config (appNameForFlow.DebugLog.flowType)
	appConfigField := strings.ToUpper(string(appNameForFlow[0])) + appNameForFlow[1:] + "DebugLog"
	flowField := flowType + "DebugLog"

	// Traverse the config structure dynamically
	appConfig := reflect.ValueOf(config.ApplicationDebugLog).FieldByName(appConfigField)
	if !appConfig.IsValid() {
		return false // Application debug log configuration not found
	}

	// Check if the field corresponding to flowType exists in the appConfig
	flowConfig := appConfig.FieldByName(flowField)
	if !flowConfig.IsValid() {
		return false // Flow type not recognized
	}

	// Return the value of the flowConfig (true/false) indicating whether the logging is enabled
	return flowConfig.Bool()
}
