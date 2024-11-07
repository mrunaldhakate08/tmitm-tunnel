package loggerUtility

import (
	"mitmproxy-go/envConfig"
	"reflect"
	"strings"
)

// IsLoggingEnabledForAppAndFlow checks if debugging is enabled for both the application and flow type.
func IsLoggingEnabledForAppAndFlow(appName, flowType string) bool {
	return IsApplicationLoggingEnabled(appName) && IsFlowLoggingEnabled(appName, flowType)
}

// IsApplicationLoggingEnabled checks if debugging is enabled for the specified application.
func IsApplicationLoggingEnabled(appName string) bool {
	config := envConfig.RetrieveLoggingConfig().ApplicationDebugLog
	switch appName {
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
	default:
		return false
	}
}

// IsFlowLoggingEnabled checks if the flow-specific debug log is enabled for the application.
func IsFlowLoggingEnabled(appName, flowType string) bool {
	// Retrieve the logging configuration
	config := envConfig.RetrieveLoggingConfig()

	// Create the path in a format that matches the structure of the config (appName.DebugLog.flowType)
	appConfigField := strings.ToUpper(string(appName[0])) + appName[1:] + "DebugLog"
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
