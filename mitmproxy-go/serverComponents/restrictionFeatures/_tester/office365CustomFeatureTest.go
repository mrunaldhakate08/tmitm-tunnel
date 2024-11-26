package _tester

import (
	"fmt"
	"mitmproxy-go/serverComponents/restrictionFeatures/office365CustomFeature"
	"mitmproxy-go/unitTestUtility"
)

func Office365CustomFeatureTester() unitTestUtility.TestResult {

	var (
		passedCaseCount = 0
		failedCaseCount = 0
	)

	unitTestUtility.DisplayCurrentTestCasePackageDetails("Office365 Custom Feature Tester", FilePathOffice365CustomFeature, PackageNameOffice365CustomFeature)

	for i := 0; i < len(Office365CustomFeatureTestCases); i++ {

		testReceivedOutput := office365CustomFeature.OnedriveFileCopyRestriction(Office365CustomFeatureTestCases[i].flow)

		if testReceivedOutput == Office365CustomFeatureTestCases[i].testExpectedOutput {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(NameOffice365CustomFeature+fmt.Sprintf("%d", i+1), Pass, Office365CustomFeatureTestCases[i].description, PackageNameOffice365CustomFeature, FilePathOffice365CustomFeature, FunctionNameOnedriveFileCopyRestriction, Office365CustomFeatureTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(NameOffice365CustomFeature+fmt.Sprintf("%d", i+1), Fail, Office365CustomFeatureTestCases[i].description, PackageNameOffice365CustomFeature, FilePathOffice365CustomFeature, FunctionNameOnedriveFileCopyRestriction, Office365CustomFeatureTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}

	for i := 0; i < len(OnedriveFileDeleteRestrictionTestCases); i++ {

		testReceivedOutput := office365CustomFeature.OnedriveFileDeleteRestriction(OnedriveFileDeleteRestrictionTestCases[i].flow)

		if testReceivedOutput == OnedriveFileDeleteRestrictionTestCases[i].testExpectedOutput {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(NameOffice365CustomFeature+fmt.Sprintf("%d", i+1), Pass, OnedriveFileDeleteRestrictionTestCases[i].description, PackageNameOffice365CustomFeature, FilePathOffice365CustomFeature, FunctionNameOnedriveFileDeleteRestriction, OnedriveFileDeleteRestrictionTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(NameOffice365CustomFeature+fmt.Sprintf("%d", i+1), Fail, OnedriveFileDeleteRestrictionTestCases[i].description, PackageNameOffice365CustomFeature, FilePathOffice365CustomFeature, FunctionNameOnedriveFileDeleteRestriction, OnedriveFileDeleteRestrictionTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}

	for i := 0; i < len(SharepointFileCopyRestrictionTestCases); i++ {

		testReceivedOutput := office365CustomFeature.SharepointFileCopyRestriction(SharepointFileCopyRestrictionTestCases[i].flow)

		if testReceivedOutput == SharepointFileCopyRestrictionTestCases[i].testExpectedOutput {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(NameOffice365CustomFeature+fmt.Sprintf("%d", i+1), Pass, SharepointFileCopyRestrictionTestCases[i].description, PackageNameOffice365CustomFeature, FilePathOffice365CustomFeature, FunctionNameSharepointFileCopyRestriction, SharepointFileCopyRestrictionTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(NameOffice365CustomFeature+fmt.Sprintf("%d", i+1), Fail, SharepointFileCopyRestrictionTestCases[i].description, PackageNameOffice365CustomFeature, FilePathOffice365CustomFeature, FunctionNameSharepointFileCopyRestriction, SharepointFileCopyRestrictionTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}

	for i := 0; i < len(SharepointFileDeleteRestrictionTestCases); i++ {

		testReceivedOutput := office365CustomFeature.SharepointFileDeleteRestriction(SharepointFileDeleteRestrictionTestCases[i].flow)

		if testReceivedOutput == SharepointFileDeleteRestrictionTestCases[i].testExpectedOutput {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(NameOffice365CustomFeature+fmt.Sprintf("%d", i+1), Pass, SharepointFileDeleteRestrictionTestCases[i].description, PackageNameOffice365CustomFeature, FilePathOffice365CustomFeature, FunctionNameSharepointFileDeleteRestriction, SharepointFileDeleteRestrictionTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(NameOffice365CustomFeature+fmt.Sprintf("%d", i+1), Fail, SharepointFileDeleteRestrictionTestCases[i].description, PackageNameOffice365CustomFeature, FilePathOffice365CustomFeature, FunctionNameSharepointFileDeleteRestriction, SharepointFileDeleteRestrictionTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}
	return unitTestUtility.TestResult{
		PassedScore: passedCaseCount,
		FailedScore: failedCaseCount,
	}
}
