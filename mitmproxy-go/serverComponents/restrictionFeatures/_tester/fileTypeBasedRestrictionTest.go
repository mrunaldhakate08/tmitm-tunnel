package _tester

import (
	"fmt"
	"mitmproxy-go/serverComponents/restrictionFeatures/fileTypeBasedRestriction"
	"mitmproxy-go/unitTestUtility"
)

func FileTypeBasedRestrictionTester() unitTestUtility.TestResult {

	var (
		passedCaseCount = 0
		failedCaseCount = 0
	)

	unitTestUtility.DisplayCurrentTestCasePackageDetails("File Type Based Restriction Tester", FilePathFileTypeBasedRestriction, PackageNameFileTypeBasedRestriction)

	for i := 0; i < len(DownloadFileTypeRestrictionHandlerTestCases); i++ {

		result, fileType := fileTypeBasedRestriction.DownloadFileTypeRestrictionHandler(DownloadFileTypeRestrictionHandlerTestCases[i].fileType, DownloadFileTypeRestrictionHandlerTestCases[i].accessControl, DownloadFileTypeRestrictionHandlerTestCases[i].contentDispositionHeader, DownloadFileTypeRestrictionHandlerTestCases[i].uuid, DownloadFileTypeRestrictionHandlerTestCases[i].rcuid)

		testExpectedOutput := fmt.Sprintf("Result: %v, FileType: %v", DownloadFileTypeRestrictionHandlerTestCases[i].expectedResult, DownloadFileTypeRestrictionHandlerTestCases[i].expectedFileType)
		testReceivedOutput := fmt.Sprintf("Result: %v, FileType: %v", result, fileType)

		if result == DownloadFileTypeRestrictionHandlerTestCases[i].expectedResult && fileType == DownloadFileTypeRestrictionHandlerTestCases[i].expectedFileType {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(NameFileTypeBasedRestriction+fmt.Sprintf("%d", i+1), Pass, DownloadFileTypeRestrictionHandlerTestCases[i].description, PackageNameFileTypeBasedRestriction, FilePathFileTypeBasedRestriction, FunctionNameDownloadFileTypeRestrictionHandler, DownloadFileTypeRestrictionHandlerTestCases[i].testInput, testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(NameFileTypeBasedRestriction+fmt.Sprintf("%d", i+1), Fail, DownloadFileTypeRestrictionHandlerTestCases[i].description, PackageNameFileTypeBasedRestriction, FilePathFileTypeBasedRestriction, FunctionNameDownloadFileTypeRestrictionHandler, DownloadFileTypeRestrictionHandlerTestCases[i].testInput, testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}
	return unitTestUtility.TestResult{
		PassedScore: passedCaseCount,
		FailedScore: failedCaseCount,
	}
}
