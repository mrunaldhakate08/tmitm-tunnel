package atlassianCustomFeature

import (
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"strings"
)

func ConfluenceSpaceAccessHandler(requestPath string, ConfluenceSpaceData jwtOperations.AtlassianConfluenceSpace, uuid string, rcuid string) (bool, string) {
	for i := 0; i < len(ConfluenceSpaceData.List); i++ {
		if strings.Contains(requestPath, ConfluenceSpaceData.List[i].Name) {
			return ConfluenceSpaceData.List[i].Access, ConfluenceSpaceData.List[i].Name
		}
	}
	return ConfluenceSpaceData.ParentAccess, ""
}
