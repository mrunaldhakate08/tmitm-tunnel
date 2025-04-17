package _tester

import (
	"fmt"
	"mitmproxy-go/serverComponents/restrictionFeatures/ipRestriction"
	"mitmproxy-go/unitTestUtility"
)

func IpRestrictionTester() unitTestUtility.TestResult {

	var (
		passedCaseCount = 0
		failedCaseCount = 0
	)

	unitTestUtility.DisplayCurrentTestCasePackageDetails("Ip Restriction Tester", FilePathIpRestriction, PackageNamemIpRestriction)

	for i := 0; i < len(IpRestrictionHandlerTestCases); i++ {

		testReceivedOutput := ipRestriction.IpRestrictionHandler(IpRestrictionHandlerTestCases[i].ipList, IpRestrictionHandlerTestCases[i].restrictIP, IpRestrictionHandlerTestCases[i].ip, IpRestrictionHandlerTestCases[i].uuid, IpRestrictionHandlerTestCases[i].rcuid)

		if testReceivedOutput == IpRestrictionHandlerTestCases[i].testExpectedOutput {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(NameIpRestriction+fmt.Sprintf("%d", i+1), Pass, IpRestrictionHandlerTestCases[i].description, PackageNamemIpRestriction, FilePathIpRestriction, FunctionNameIpRestrictionHandler, IpRestrictionHandlerTestCases[i].testInput, IpRestrictionHandlerTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(NameIpRestriction+fmt.Sprintf("%d", i+1), Fail, IpRestrictionHandlerTestCases[i].description, PackageNamemIpRestriction, FilePathIpRestriction, FunctionNameIpRestrictionHandler, IpRestrictionHandlerTestCases[i].testInput, IpRestrictionHandlerTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}
	return unitTestUtility.TestResult{
		PassedScore: passedCaseCount,
		FailedScore: failedCaseCount,
	}
}
