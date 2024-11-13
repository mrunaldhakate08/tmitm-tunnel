package _tester

import (
	"fmt"
	"mitmproxy-go/unitTestUtility"
	"mitmproxy-go/utility"
)

func utilityTester() unitTestUtility.TestResult {

	var (
		passedCaseCount = 0
		failedCaseCount = 0
	)

	unitTestUtility.DisplayCurrentTestCasePackageDetails("Debug Logging", FilePath, PackageName)

	for i := 0; i < len(getUserEmailTestCases); i++ {

		testReceivedOutput := utility.GetUserEmail(getUserEmailTestCases[i].input)

		if validateTestResults(getUserEmailTestCases[i].testExpectedOutput, testReceivedOutput) {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Pass, testCases[i].description, PackageName, FilePath, testCases[i].testExpectedOutput, testCases[i].testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(Name+fmt.Sprintf("%d", i+1), Fail, testCases[i].description, PackageName, FilePath, testCases[i].testExpectedOutput, testCases[i].testReceivedOutput)
			failedCaseCount += 1
		}

	}
	return unitTestUtility.TestResult{
		PassedScore: passedCaseCount,
		FailedScore: failedCaseCount,
	}
}

func validateTestResults(resultExpected any, resultReceived any) bool {
	return resultExpected == resultReceived
}
