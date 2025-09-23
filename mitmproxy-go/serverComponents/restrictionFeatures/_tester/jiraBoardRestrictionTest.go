package _tester

import (
	"fmt"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restrictionFeatures/atlassianCustomFeature"
	"mitmproxy-go/unitTestUtility"
)

func JiraBoardAccessHandlerTester() unitTestUtility.TestResult {

	var (
		passedCaseCount = 0
		failedCaseCount = 0
	)

	unitTestUtility.DisplayCurrentTestCasePackageDetails("JiraBoardAccessHandler Tester", FilePathJiraBoardAccessRestriction, PackageNameJiraBoardAccessRestriction)

	for i := 0; i < len(JiraBoardAccessHandlerTestCase); i++ {

		jiraProjData := ConvertToJWTProject(JiraBoardAccessHandlerTestCase[i].jiraProjData)

		access, name := atlassianCustomFeature.JiraBoardAccessHandler(
			JiraBoardAccessHandlerTestCase[i].requestPath,
			jiraProjData,
			JiraBoardAccessHandlerTestCase[i].uuid,
			JiraBoardAccessHandlerTestCase[i].rcuid,
		)

		expectedAccess := JiraBoardAccessHandlerTestCase[i].testExpectedOutput.Access
		expectedName := JiraBoardAccessHandlerTestCase[i].testExpectedOutput.Name

		// Initialize a string to hold the received output for logging purposes
		testReceivedOutput := fmt.Sprintf("Access: %v, Name: %v", access, name)

		// Check if the received output matches the expected output
		if expectedAccess == access && expectedName == name {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(NameJiraBoardAccessRestriction+fmt.Sprintf("%d", i+1), Pass, JiraBoardAccessHandlerTestCase[i].description, PackageNameJiraBoardAccessRestriction, FilePathConfluenceSpaceRestriction, FunctionNameJiraBoardAccessHandler, JiraBoardAccessHandlerTestCase[i].testInput, JiraBoardAccessHandlerTestCase[i].testExpectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(NameJiraBoardAccessRestriction+fmt.Sprintf("%d", i+1), Fail, JiraBoardAccessHandlerTestCase[i].description, PackageNameJiraBoardAccessRestriction, FilePathConfluenceSpaceRestriction, FunctionNameJiraBoardAccessHandler, JiraBoardAccessHandlerTestCase[i].testInput, JiraBoardAccessHandlerTestCase[i].testExpectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}
	return unitTestUtility.TestResult{
		PassedScore: passedCaseCount,
		FailedScore: failedCaseCount,
	}
}

// Conversion function to map AtlassianJiraProject to jwtOperations.AtlassianJiraProject
func ConvertToJWTProject(proj AtlassianJiraProject) jwtOperations.AtlassianJiraProject {
	boards := make([]jwtOperations.JiraBoard, len(proj.Boards))
	for i, board := range proj.Boards {
		boards[i] = jwtOperations.JiraBoard{
			Name:   board.Name,
			Access: board.Access,
		}
	}
	return jwtOperations.AtlassianJiraProject{
		Boards:       boards,
		ParentAccess: proj.ParentAccess,
	}
}
