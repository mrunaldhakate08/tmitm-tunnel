package _tester

import (
	"fmt"
	"mitmproxy-go/serverComponents/cipher_suite"
	"mitmproxy-go/unitTestUtility"
)

func encryptionAlgorithimTester() unitTestUtility.TestResult {

	var (
		passedCaseCount = 0
		failedCaseCount = 0
	)

	unitTestUtility.DisplayCurrentTestCasePackageDetails("Encryption Algorithm Tester", FilePathEncryption, PackageName)

	for i := 0; i < len(EncryptAESTestCases); i++ {
		resultPlainText, err := cipher_suite.EncryptAES(EncryptAESTestCases[i].key, EncryptAESTestCases[i].plaintext, EncryptAESTestCases[i].iv)
		EncryptAESTestCases[i].testReceivedOutput.ResultPlaintextReceived = resultPlainText

		EncryptAESTestCases[i].testReceivedOutput.ResultErrorReceived = isError(err)

		if EncryptAESTestCases[i].testExpectedOutput.ResultPlaintextExpected == EncryptAESTestCases[i].testReceivedOutput.ResultPlaintextReceived && EncryptAESTestCases[i].testExpectedOutput.ResultErrorExpected == EncryptAESTestCases[i].testReceivedOutput.ResultErrorReceived {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(NameEncryption+fmt.Sprintf("%d", i+1), Pass, EncryptAESTestCases[i].description, PackageName, FilePathEncryption, FunctionNameEncryption, EncryptAESTestCases[i].testInput, EncryptAESTestCases[i].testExpectedOutput, EncryptAESTestCases[i].testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(NameEncryption+fmt.Sprintf("%d", i+1), Fail, EncryptAESTestCases[i].description, PackageName, FilePathEncryption, FunctionNameEncryption, EncryptAESTestCases[i].testInput, EncryptAESTestCases[i].testExpectedOutput, EncryptAESTestCases[i].testReceivedOutput)
			failedCaseCount += 1
		}
	}

	for i := 0; i < len(EncryptXORTestCases); i++ {

		testReceivedOutput := cipher_suite.EncryptXOR(EncryptXORTestCases[i].data, EncryptXORTestCases[i].encryptionkey)

		if testReceivedOutput == EncryptXORTestCases[i].expectedOutput {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(NameEncryption+fmt.Sprintf("%d", i+1), Pass, EncryptXORTestCases[i].description, PackageName, FilePathEncryption, FunctionNameEncryptXOR, EncryptXORTestCases[i].data, EncryptXORTestCases[i].expectedOutput, testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(NameEncryption+fmt.Sprintf("%d", i+1), Fail, EncryptXORTestCases[i].description, PackageName, FilePathEncryption, FunctionNameEncryptXOR, EncryptXORTestCases[i].data, EncryptXORTestCases[i].expectedOutput, testReceivedOutput)
			failedCaseCount += 1
		}
	}

	return unitTestUtility.TestResult{
		PassedScore: passedCaseCount,
		FailedScore: failedCaseCount,
	}
}
