package _tester

import (
	"encoding/json"
	"fmt"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/unitTestUtility"
)

func jwtParsingAndValidationTester() unitTestUtility.TestResult {
	var (
		passedCaseCount = 0
		failedCaseCount = 0
	)

	unitTestUtility.DisplayCurrentTestCasePackageDetails(
		"Jwt Parsing & Validation Tester",
		FilePathJwtParsingAndValidation,
		PackageName,
	)

	for i, testCase := range ParseJWTTokenTestCases {
		receivedToken, err := jwtOperations.ParseJWTToken(testCase.token)

		// Format expected and received outputs for comparison
		expectedOutput := fmt.Sprintf("Result: %s, Error: %s", formatResult(testCase.expectedOutput), normalizeError(testCase.expectErr))
		receivedOutput := fmt.Sprintf("Result: %s, Error: %s", formatResult(receivedToken), normalizeError(err))

		// Validate the results
		if expectedOutput == receivedOutput {
			passedCaseCount++
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(
				NameJwtGeneration+fmt.Sprintf("%d", i+1),
				Pass,
				testCase.name,
				PackageName,
				FilePathJwtGeneration,
				FunctionNameParseJWTToken,
				testCase.token,
				expectedOutput,
				receivedOutput,
			)
		} else {
			failedCaseCount++
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(
				NameJwtGeneration+fmt.Sprintf("%d", i+1),
				Fail,
				testCase.name,
				PackageName,
				FilePathJwtGeneration,
				FunctionNameParseJWTToken,
				testCase.token,
				expectedOutput,
				receivedOutput,
			)
		}
	}

	return unitTestUtility.TestResult{
		PassedScore: passedCaseCount,
		FailedScore: failedCaseCount,
	}
}

// normalizeError formats error messages to ensure consistency
func normalizeError(err any) string {
	if err == nil {
		return ""
	}
	if e, ok := err.(error); ok {
		return e.Error()
	}
	if s, ok := err.(string); ok {
		return s
	}
	return fmt.Sprintf("%v", err)
}

func formatResult(value interface{}) string {
	if value == nil {
		return "<nil>"
	}
	b, _ := json.MarshalIndent(value, "", "  ")
	return string(b)
}
