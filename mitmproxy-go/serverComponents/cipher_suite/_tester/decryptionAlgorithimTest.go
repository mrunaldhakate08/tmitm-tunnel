package _tester

import (
	"fmt"
	"mitmproxy-go/serverComponents/cipher_suite"
	"mitmproxy-go/unitTestUtility"
)

func decryptionAlgorithimTester() unitTestUtility.TestResult {

	var (
		passedCaseCount = 0
		failedCaseCount = 0
	)

	unitTestUtility.DisplayCurrentTestCasePackageDetails("Decryption Algorithm", FilePathDecryption, PackageName)

	for i := 0; i < len(DecryptAESTestCases); i++ {
		resultPlainText, err := cipher_suite.DecryptAES(DecryptAESTestCases[i].key, DecryptAESTestCases[i].encrypted, DecryptAESTestCases[i].iv)
		DecryptAESTestCases[i].testReceivedOutput.ResultPlaintextReceived = resultPlainText

		DecryptAESTestCases[i].testReceivedOutput.ResultErrorReceived = isError(err)

		if DecryptAESTestCases[i].testExpectedOutput.ResultPlaintextExpected == DecryptAESTestCases[i].testReceivedOutput.ResultPlaintextReceived && DecryptAESTestCases[i].testExpectedOutput.ResultErrorExpected == DecryptAESTestCases[i].testReceivedOutput.ResultErrorReceived {
			passedCaseCount += 1
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(NameDecryption+fmt.Sprintf("%d", i+1), Pass, DecryptAESTestCases[i].description, PackageName, FilePathDecryption, FunctionNameDecryption, DecryptAESTestCases[i].testInput, DecryptAESTestCases[i].testExpectedOutput, DecryptAESTestCases[i].testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(NameDecryption+fmt.Sprintf("%d", i+1), Fail, DecryptAESTestCases[i].description, PackageName, FilePathDecryption, FunctionNameDecryption, DecryptAESTestCases[i].testInput, DecryptAESTestCases[i].testExpectedOutput, DecryptAESTestCases[i].testReceivedOutput)
			failedCaseCount += 1
		}
	}

	for i := 0; i < len(DecryptXORTestCases); i++ {
		resultPlainText, err := cipher_suite.DecryptXOR(DecryptXORTestCases[i].encryptedData, DecryptXORTestCases[i].encryptionKey)

		DecryptXORTestCases[i].testReceivedOutput.ResultPlaintextReceived = resultPlainText
		DecryptXORTestCases[i].testReceivedOutput.ResultErrorReceived = isError(err)

		if DecryptXORTestCases[i].testExpectedOutput.ResultPlaintextExpected == DecryptXORTestCases[i].testReceivedOutput.ResultPlaintextReceived &&
			DecryptXORTestCases[i].testExpectedOutput.ResultErrorExpected == DecryptXORTestCases[i].testReceivedOutput.ResultErrorReceived {
			passedCaseCount++
			unitTestUtility.DisplayTestCaseResult(true, i+1)
			unitTestUtility.WriteSuccessTestCasesOutput(NameDecryption+fmt.Sprintf("%d", i+1), Pass, DecryptXORTestCases[i].description, PackageName, FilePathDecryption, FunctionNameDecryptXOR, DecryptXORTestCases[i].testInput, DecryptXORTestCases[i].testExpectedOutput, DecryptXORTestCases[i].testReceivedOutput)
		} else {
			unitTestUtility.DisplayTestCaseResult(false, i+1)
			unitTestUtility.WriteFailedTestCasesOutput(NameDecryption+fmt.Sprintf("%d", i+1), Fail, DecryptXORTestCases[i].description, PackageName, FilePathDecryption, FunctionNameDecryptXOR, DecryptXORTestCases[i].testInput, DecryptXORTestCases[i].testExpectedOutput, DecryptXORTestCases[i].testReceivedOutput)
			failedCaseCount++
		}
	}

	return unitTestUtility.TestResult{
		PassedScore: passedCaseCount,
		FailedScore: failedCaseCount,
	}
}

func isError(err error) string {
	if err != nil {
		return err.Error()
	}
	return ""
}
