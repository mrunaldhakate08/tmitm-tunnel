package office365

import (
	"strings"
)

var applicationPaths = map[string]string{
	"teams":      "teams",
	"sharepoint": "sharepoint",
	"officeapps": "sharepoint",
}

func pathApplications(path string) string {
	for key, value := range applicationPaths {
		if strings.Contains(path, key) {
			return value
		}
	}

	return ""
}
