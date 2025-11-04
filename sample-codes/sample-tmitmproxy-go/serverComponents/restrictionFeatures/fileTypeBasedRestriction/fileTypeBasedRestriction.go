package fileTypeBasedRestriction

import "strings"

func DownloadFileTypeRestrictionHandler(fileType []string, accessControl string, contentDispositionHeader string) bool {
	control := map[string]bool{
		"allow": true,
		"deny":  false,
	}

	for i := 0; i < len(fileType); i++ {
		if strings.Contains(contentDispositionHeader, fileType[i]) {
			return control[accessControl]
		}
	}
	return !control[accessControl]
}
