package atlassian

import (
	"fmt"
	"strings"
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
