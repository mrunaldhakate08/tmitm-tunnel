package fileTypeBasedRestriction

import (
	"mitmproxy-go/loggerComponents/logger"
	"strings"
)

func DownloadFileTypeRestrictionHandler(fileType []string, accessControl string, contentDispositionHeader string, uuid string, rcuid string) (bool, string) {
	logger.Info("Starting file type-based restriction handler")
	logger.Debug("File type restriction details - FileTypes: %v, AccessControl: %s, ContentDisposition: %s",
		fileType, accessControl, contentDispositionHeader)

	control := map[string]bool{
		"allow": true,
		"deny":  false,
	}

	for i := 0; i < len(fileType); i++ {
		logger.Debug("Checking file type match %d - FileType: %s, ContentDisposition: %s", i, fileType[i], contentDispositionHeader)
		if strings.Contains(contentDispositionHeader, fileType[i]) {
			logger.Info("File type restriction matched - restriction applied")
			return control[accessControl], fileType[i]
		}
	}

	logger.Info("File type restriction no match - default restriction applied")
	return !control[accessControl], ""
}
