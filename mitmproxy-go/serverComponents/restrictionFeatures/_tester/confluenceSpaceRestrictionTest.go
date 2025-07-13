package _tester

import (
	"fmt"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restrictionFeatures/atlassianCustomFeature"
	"mitmproxy-go/unitTestUtility"
)

func ConfluenceSpaceAccessHandlerTester() unitTestUtility.TestResult {

	var (
		passedCaseCount = 0
		failedCaseCount = 0
	)

	unitTestUtility.DisplayCurrentTestCasePackageDetails("ConfluenceSpaceAccessHandler Tester", FilePathConfluenceSpaceRestriction, PackageNamePathConfluenceSpaceRestriction)

	for i := 0; i < len(confluenceSpaceAccessHandlerTestCases); i++ {
		access, name := atlassianCustomFeature.ConfluenceSpaceAccessHandler(
			confluenceSpaceAccessHandlerTestCases[i].requestPath,
			jwtOperations.AtlassianConfluenceSpace{
				List:         convertConfluenceSpaces(confluenceSpaceAccessHandlerTestCases[i].ConfluenceSpaceData.List),
				ParentAccess: confluenceSpaceAccessHandlerTestCases[i].ConfluenceSpaceData.ParentAccess,
			},
			confluenceSpaceAccessHandlerTestCases[i].uuid,
			confluenceSpaceAccessHandlerTestCases[i].rcuid)

		expectedAccess := confluenceSpaceAccessHandlerTestCases[i].testExpectedOutput.Access
		expectedName := confluenceSpaceAccessHandlerTestCases[i].testExpectedOutput.Name

		// Initialize a string to hold the received output for logging purposes
		testReceivedOutput := fmt.Sprintf("Access: %v, Name: %v", access, name)

		// Check if the received output matches the expected output
		if expectedAccess == access && expectedName == name {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(NameConfluenceSpaceRestriction+fmt.Sprintf("%d", i+1), Pass, confluenceSpaceAccessHandlerTestCases[i].description, PackageNamePathConfluenceSpaceRestriction, FilePathConfluenceSpaceRestriction, FunctionNameConfluenceSpaceAccessHandler, confluenceSpaceAccessHandlerTestCases[i].testInput, confluenceSpaceAccessHandlerTestCases[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(NameConfluenceSpaceRestriction+fmt.Sprintf("%d", i+1), Fail, confluenceSpaceAccessHandlerTestCases[i].description, PackageNamePathConfluenceSpaceRestriction, FilePathConfluenceSpaceRestriction, FunctionNameConfluenceSpaceAccessHandler, confluenceSpaceAccessHandlerTestCases[i].testInput, confluenceSpaceAccessHandlerTestCases[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}
	return unitTestUtility.TestResult{
		PassedScore: passedCaseCount,
		FailedScore: failedCaseCount,
	}
}

func convertConfluenceSpaces(input []ConfluenceSpace) []jwtOperations.ConfluenceSpace {
	converted := make([]jwtOperations.ConfluenceSpace, len(input))
	for i, space := range input {
		converted[i] = jwtOperations.ConfluenceSpace{
			Name:   space.Name,
			Access: space.Access,
		}
	}
	return converted
}
