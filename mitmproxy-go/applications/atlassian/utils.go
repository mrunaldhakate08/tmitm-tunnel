package atlassian

import (
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/utility"
	"strings"
)

var (
	filePath    = utility.GetWorkingDirectory() + "/applications/atlassian"
	packageName = "atlassian"
	casbAppName = "atlassian"
)

var applicationPaths = map[string]string{
	"jira":   "jira",
	"wiki":   "confluence",
	"browse": "jira",
}

func pathApplications(path string) string {
	logger.Info("Starting path application resolution for Atlassian")
	logger.Debug("Received Path: %s", path)

	pathKey := strings.Split(path, "/")[1]

	if value, exists := applicationPaths[pathKey]; exists {
		logger.Info("Path application found for Atlassian")
		logger.Debug("Matched path key '%s' to application '%s'", pathKey, value)
		return value
	} else {
		logger.Info("No matching path key found for Atlassian")
		return ""
	}

}
