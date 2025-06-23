package atlassianCustomFeature

import (
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"strings"
)

func JiraBoardAccessHandler(requestPath string, jiraProjData jwtOperations.AtlassianJiraProject, uuid string, rcuid string) (bool, string) {
	for i := 0; i < len(jiraProjData.Boards); i++ {
		if strings.Contains(requestPath, jiraProjData.Boards[i].Name) {
			return jiraProjData.Boards[i].Access, jiraProjData.Boards[i].Name
		}
	}
	return jiraProjData.ParentAccess, ""
}
