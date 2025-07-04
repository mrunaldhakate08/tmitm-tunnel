package _tester

import (
	"fmt"
	"mitmproxy-go/serverComponents/restrictionFeatures/preventAccessFiles"
	"mitmproxy-go/unitTestUtility"
)

func PreventAccessFilesTester() unitTestUtility.TestResult {

	var (
		passedCaseCount = 0
		failedCaseCount = 0
	)

	unitTestUtility.DisplayCurrentTestCasePackageDetails("Prevent Access Files Tester", FilePathPreventAccessFiles, PackageNamePreventAccessFiles)

	for i := 0; i < len(PreventAccessFileTestCases); i++ {

		testReceivedOutput := preventAccessFiles.PreventExportAndDownload(
			PreventAccessFileTestCases[i].flow,
			PreventAccessFileTestCases[i].networkCycle,
			PreventAccessFileTestCases[i].casbApp,
			"uuid",
			"rcuid",
		)

		if testReceivedOutput == PreventAccessFileTestCases[i].testExpectedOutput {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(NamePreventAccessFiles+fmt.Sprintf("%d", i+1), Pass, PreventAccessFileTestCases[i].description, PackageNamePreventAccessFiles, FilePathPreventAccessFiles, FunctionNamePreventExportAndDownload, PreventAccessFileTestCases[i].testInput, PreventAccessFileTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(NamePreventAccessFiles+fmt.Sprintf("%d", i+1), Fail, PreventAccessFileTestCases[i].description, PackageNamePreventAccessFiles, FilePathPreventAccessFiles, FunctionNamePreventExportAndDownload, PreventAccessFileTestCases[i].testInput, PreventAccessFileTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}
	return unitTestUtility.TestResult{
		PassedScore: passedCaseCount,
		FailedScore: failedCaseCount,
	}
}
