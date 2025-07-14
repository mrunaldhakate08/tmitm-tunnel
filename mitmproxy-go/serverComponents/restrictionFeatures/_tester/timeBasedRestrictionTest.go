package _tester

import (
	"fmt"
	"mitmproxy-go/serverComponents/restrictionFeatures/timeBasedRestriction"
	"mitmproxy-go/unitTestUtility"
)

func TimeBasedRestrictionTester() unitTestUtility.TestResult {

	var (
		passedCaseCount = 0
		failedCaseCount = 0
	)

	unitTestUtility.DisplayCurrentTestCasePackageDetails("TimeBasedRestriction Tester", FilePathTimeBasedRestriction, PackageNameTimeBasedRestriction)

	for i := 0; i < len(TimeBasedRestrictionHandlerTestCases); i++ {

		receivedResult, receivedTimestamp := timeBasedRestriction.TimeBasedRestrictionHandler(TimeBasedRestrictionHandlerTestCases[i].startTime, TimeBasedRestrictionHandlerTestCases[i].endTime, TimeBasedRestrictionHandlerTestCases[i].timeZoneLocation, TimeBasedRestrictionHandlerTestCases[i].accessControl, TimeBasedRestrictionHandlerTestCases[i].uuid, TimeBasedRestrictionHandlerTestCases[i].rcuid)

		expectedResult := fmt.Sprintf("%v,%v", TimeBasedRestrictionHandlerTestCases[i].expectedResult, TimeBasedRestrictionHandlerTestCases[i].expectedTimestamp)
		receivedResultFormatted := fmt.Sprintf("%v,%v", receivedResult, receivedTimestamp)

		// Compare expected and received results along with timestamps
		if expectedResult == receivedResultFormatted {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(NameTimeBasedRestriction+fmt.Sprintf("%d", i+1), Pass, TimeBasedRestrictionHandlerTestCases[i].description, PackageNameTimeBasedRestriction, FilePathTimeBasedRestriction, FunctionNameTimeBasedRestrictionHandler, TimeBasedRestrictionHandlerTestCases[i].testInput, expectedResult, receivedResultFormatted)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(NameTimeBasedRestriction+fmt.Sprintf("%d", i+1), Fail, TimeBasedRestrictionHandlerTestCases[i].description, PackageNameTimeBasedRestriction, FilePathTimeBasedRestriction, FunctionNameTimeBasedRestrictionHandler, TimeBasedRestrictionHandlerTestCases[i].testInput, expectedResult, receivedResultFormatted)
			failedCaseCount += 1
		}
	}
	return unitTestUtility.TestResult{
		PassedScore: passedCaseCount,
		FailedScore: failedCaseCount,
	}
}
