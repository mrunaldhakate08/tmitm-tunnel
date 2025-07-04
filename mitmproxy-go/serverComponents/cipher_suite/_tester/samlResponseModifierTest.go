package _tester

import (
	"fmt"
	"mitmproxy-go/serverComponents/cipher_suite"
	"mitmproxy-go/unitTestUtility"
)

func samlResponseModifierTester() unitTestUtility.TestResult {

	var (
		passedCaseCount = 0
		failedCaseCount = 0
	)

	unitTestUtility.DisplayCurrentTestCasePackageDetails("Saml Response Modifier Tester", FilePathSamlResponse, PackageName)

	for i := 0; i < len(SplitSamlXmlIntoPartsTestCases); i++ {
		resultParts, err := cipher_suite.SplitSamlXmlIntoParts(SplitSamlXmlIntoPartsTestCases[i].xmlString, SplitSamlXmlIntoPartsTestCases[i].partLength, SplitSamlXmlIntoPartsTestCases[i].uuid, SplitSamlXmlIntoPartsTestCases[i].rcuid)

		receivedOutput := struct {
			ResultPartsReceived []string
			ResultErrorReceived string
		}{
			ResultPartsReceived: resultParts,
			ResultErrorReceived: isError(err),
		}

		expectedOutput := struct {
			ResultPartsExpected []string
			ResultErrorExpected string
		}{
			ResultPartsExpected: SplitSamlXmlIntoPartsTestCases[i].expectedParts,
			ResultErrorExpected: SplitSamlXmlIntoPartsTestCases[i].expectedError,
		}

		if fmt.Sprintf("%v", expectedOutput) == fmt.Sprintf("%v", receivedOutput) {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(NameSamlResponseModifier+fmt.Sprintf("%d", i+1), Pass, SplitSamlXmlIntoPartsTestCases[i].description, PackageName, FilePathSamlResponse, FunctionNameSplitSamlXmlIntoParts, SplitSamlXmlIntoPartsTestCases[i].testInput, expectedOutput, receivedOutput)
		} else {
			failedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(NameSamlResponseModifier+fmt.Sprintf("%d", i+1), Fail, SplitSamlXmlIntoPartsTestCases[i].description, PackageName, FilePathSamlResponse, FunctionNameSplitSamlXmlIntoParts, SplitSamlXmlIntoPartsTestCases[i].testInput, expectedOutput, receivedOutput)
		}
	}

	for i := 0; i < len(ShiftSamlResponsePartsForwardTestCases); i++ {
		resultParts, err := cipher_suite.ShiftSamlResponsePartsForward(ShiftSamlResponsePartsForwardTestCases[i].elements, ShiftSamlResponsePartsForwardTestCases[i].shiftAmount, "uuid", "rcuid")

		receivedOutput := struct {
			ResultPartsReceived []string
			ResultErrorReceived string
		}{
			ResultPartsReceived: resultParts,
			ResultErrorReceived: isError(err),
		}

		expectedOutput := struct {
			ResultPartsExpected []string
			ResultErrorExpected string
		}{
			ResultPartsExpected: ShiftSamlResponsePartsForwardTestCases[i].expected,
			ResultErrorExpected: ShiftSamlResponsePartsForwardTestCases[i].expectError,
		}

		if fmt.Sprintf("%v", expectedOutput) == fmt.Sprintf("%v", receivedOutput) {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(NameSamlResponseModifier+fmt.Sprintf("%d", i+1), Pass, ShiftSamlResponsePartsForwardTestCases[i].description, PackageName, FilePathSamlResponse, FunctionNameShiftSamlResponsePartsForward, ShiftSamlResponsePartsBackwardTestCases[i].testInput, expectedOutput, receivedOutput)
		} else {
			failedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(NameSamlResponseModifier+fmt.Sprintf("%d", i+1), Fail, ShiftSamlResponsePartsForwardTestCases[i].description, PackageName, FilePathSamlResponse, FunctionNameShiftSamlResponsePartsForward, ShiftSamlResponsePartsForwardTestCases[i].testInput, expectedOutput, receivedOutput)
		}
	}

	for i := 0; i < len(ShiftSamlResponsePartsBackwardTestCases); i++ {
		resultParts, err := cipher_suite.ShiftSamlResponsePartsBackward(ShiftSamlResponsePartsBackwardTestCases[i].elements, ShiftSamlResponsePartsBackwardTestCases[i].shiftAmount, "uuid", "rcuid")

		receivedOutput := struct {
			ResultPartsReceived []string
			ResultErrorReceived string
		}{
			ResultPartsReceived: resultParts,
			ResultErrorReceived: isError(err),
		}

		expectedOutput := struct {
			ResultPartsExpected []string
			ResultErrorExpected string
		}{
			ResultPartsExpected: ShiftSamlResponsePartsBackwardTestCases[i].expected,
			ResultErrorExpected: ShiftSamlResponsePartsBackwardTestCases[i].expectError,
		}

		if fmt.Sprintf("%v", expectedOutput) == fmt.Sprintf("%v", receivedOutput) {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(NameSamlResponseModifier+fmt.Sprintf("%d", i+1), Pass, ShiftSamlResponsePartsBackwardTestCases[i].description, PackageName, FilePathSamlResponse, FunctionNameShiftSamlResponsePartsBackward, ShiftSamlResponsePartsBackwardTestCases[i].testInput, expectedOutput, receivedOutput)
		} else {
			failedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(NameSamlResponseModifier+fmt.Sprintf("%d", i+1), Fail, ShiftSamlResponsePartsBackwardTestCases[i].description, PackageName, FilePathSamlResponse, FunctionNameShiftSamlResponsePartsBackward, ShiftSamlResponsePartsBackwardTestCases[i].testInput, expectedOutput, receivedOutput)
		}
	}

	return unitTestUtility.TestResult{
		PassedScore: passedCaseCount,
		FailedScore: failedCaseCount,
	}
}
