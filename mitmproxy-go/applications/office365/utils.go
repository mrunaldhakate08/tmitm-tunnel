package office365

import (
	"fmt"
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
			fmt.Println("Value:", value)
			return value
		}
	}

	return ""
}
