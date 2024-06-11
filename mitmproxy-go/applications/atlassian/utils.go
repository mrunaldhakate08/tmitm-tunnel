package atlassian

import (
	"fmt"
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

	pathKey := strings.Split(path, "/")[1]

	if value, exists := applicationPaths[pathKey]; exists {
		fmt.Println("Value:", value)
		fmt.Println(path)
		return value
	} else {
		return ""
	}

}
