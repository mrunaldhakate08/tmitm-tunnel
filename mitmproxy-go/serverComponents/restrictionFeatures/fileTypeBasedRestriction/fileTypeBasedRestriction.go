package fileTypeBasedRestriction

import (
	"mitmproxy-go/loggerComponents/logger"
	"strings"
)

func DownloadFileTypeRestrictionHandler(fileType []string, accessControl string, contentDispositionHeader string, uuid string, rcuid string) (bool, string) {
	logger.SetRequestID(uuid)
	logger.Info("Starting file type-based restriction handler")
	logger.Debug("File type restriction details - FileTypes: %v, AccessControl: %s, ContentDisposition: %s",
		fileType, accessControl, contentDispositionHeader)

	logger.Debug("Setting up access control mapping")
	control := map[string]bool{
		"allow": true,
		"deny":  false,
	}
	logger.Debug("Access control mapping created - ControlMap: %+v", control)

	logger.Debug("Starting file type matching against content disposition header")
	for i := 0; i < len(fileType); i++ {
		logger.Debug("Checking file type match %d - FileType: %s, ContentDisposition: %s", i, fileType[i], contentDispositionHeader)
		if strings.Contains(contentDispositionHeader, fileType[i]) {
			logger.Info("File type restriction matched - restriction applied")
			logger.Debug("File type matched - FileType: %s, AccessControl: %s, Result: %t",
				fileType[i], accessControl, control[accessControl])
			return control[accessControl], fileType[i]
		}
	}

	logger.Info("File type restriction no match - default restriction applied")
	logger.Debug("No file type match found - AccessControl: %s, Result: %t",
		accessControl, !control[accessControl])
	return !control[accessControl], ""
}
