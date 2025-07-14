package _tester

import (
	"fmt"
	"mitmproxy-go/serverComponents/restrictionFeatures/clipboardRestriction"
	"mitmproxy-go/unitTestUtility"
)

func InjectionBytesTester() unitTestUtility.TestResult {

	var (
		passedCaseCount = 0
		failedCaseCount = 0
	)

	unitTestUtility.DisplayCurrentTestCasePackageDetails("InjectionBytes Tester", FilePathClipBoardRestriction, PackageNameClipBoardRestriction)

	for i := 0; i < len(InjectionBytesTestCases); i++ {

		testReceivedOutput := clipboardRestriction.InjectionBytes(
			&InjectionBytesTestCases[i].policy,
			&InjectionBytesTestCases[i].flow,
			InjectionBytesTestCases[i].uuid,
			InjectionBytesTestCases[i].rcuid,
		)

		if string(testReceivedOutput) == string(InjectionBytesTestCases[i].testExpectedOutput) {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(NameClipBoardRestriction+fmt.Sprintf("%d", i+1), Pass, InjectionBytesTestCases[i].description, PackageNameClipBoardRestriction, FilePathClipBoardRestriction, FunctionNameInjectionBytes, InjectionBytesTestCases[i].testInput, InjectionBytesTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(NameClipBoardRestriction+fmt.Sprintf("%d", i+1), Fail, InjectionBytesTestCases[i].description, PackageNameClipBoardRestriction, FilePathClipBoardRestriction, FunctionNameInjectionBytes, InjectionBytesTestCases[i].testInput, InjectionBytesTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}
	return unitTestUtility.TestResult{
		PassedScore: passedCaseCount,
		FailedScore: failedCaseCount,
	}
}
