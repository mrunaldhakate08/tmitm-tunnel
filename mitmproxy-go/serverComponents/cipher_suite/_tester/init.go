package _tester

import (
	"mitmproxy-go/unitTestUtility"
)

var (
	CasesPassed = 0
	CasesFailed = 0
)

var (
	NameEncryption                             = "Encryption Algorithm | Test Case - "
	NameDecryption                             = "Decryption Algorithm | Test Case - "
	NameSamlResponseModifier                   = "Saml Response Modifier | Test Case - "
	Pass                                       = "Passed  ✔"
	Fail                                       = "Failed  ✘"
	FilePathEncryption                         = unitTestUtility.GetRelativeWorkingDirectory() + "/serverComponents/cipher_suite/encryptionAlgorithim.go"
	FilePathDecryption                         = unitTestUtility.GetRelativeWorkingDirectory() + "/serverComponents/cipher_suite/decryptionAlgorithim.go"
	FilePathCipherUtil                         = unitTestUtility.GetRelativeWorkingDirectory() + "/serverComponents/cipher_suite/cipherUtil.go"
	FilePathSamlResponse                       = unitTestUtility.GetRelativeWorkingDirectory() + "/serverComponents/cipher_suite/samlResponseModifier.go"
	PackageName                                = "cipher_suite"
	FunctionNameEncryption                     = "func EncryptAES(key []byte, plaintext string, iv []byte) (string, error)"
	FunctionNameDecryption                     = "func DecryptAES(key []byte, encrypted string, iv []byte) (string, error)"
	FunctionNamePad                            = "func pad(src string, blockSize int) []byte"
	FunctionNameUnpad                          = "func unpad(src string) string"
	FunctionNameDecryptXOR                     = "func DecryptXOR(encryptedData string) (string, error)"
	FunctionNameEncryptXOR                     = "func EncryptXOR(data string) string"
	FunctionNameSplitSamlXmlIntoParts          = "func SplitSamlXmlIntoParts(xmlString string, partLength int, uuid string, rcuid string) ([]string, error)"
	FunctionNameShiftSamlResponsePartsForward  = "func ShiftSamlResponsePartsForward(elements []string, shiftAmount int, uuid string, rcuid string) ([]string, error)"
	FunctionNameShiftSamlResponsePartsBackward = "func ShiftSamlResponsePartsBackward(elements []string, shiftAmount int, uuid string, rcuid string) ([]string, error) "
)

type InputCaseStructure struct {
	InputKey       []byte `json:"inputKey"`
	InputPlaintext string `json:"inputPlainText"`
	InputIv        []byte `json:"inputIv"`
}

type TestResultExpectedStructure struct {
	ResultPlaintextExpected string `json:"resultPlaintextExpected"`
	ResultErrorExpected     string `json:"resultErrorExpected"`
}

type TestResultExpectedStructureSaml struct {
	ResultParttextExpected []string `json:"resultParttextExpected"`
	ResultErrorExpected    string   `json:"resultErrorExpected"`
}

type TestResultReceivedStructure struct {
	ResultPlaintextReceived string `json:"resultPlaintextReceived"`
	ResultErrorReceived     string `json:"resultErrorReceived"`
}

type TestResultReceivedStructureSaml struct {
	ResultPartsReceived []string `json:"resultPartsReceived"`
	ResultErrorReceived string   `json:"resultErrorReceived"`
}
type testCasesStructure struct {
	plaintext          string
	key                []byte
	encrypted          string
	iv                 []byte
	description        string
	testInput          InputCaseStructure
	testExpectedOutput TestResultExpectedStructure
	testReceivedOutput TestResultReceivedStructure
}

type ShiftSamlResponsePartsBackwardInputCaseStructure struct {
	elements    []string
	shiftAmount int
}

type ShiftSamlResponsePartsForwardInputCaseStructure struct {
	elements    []string
	shiftAmount int
}

type SplitSamlXmlIntoPartsInputCaseStructure struct {
	xmlString     string
	partLength    int
	uuid          string
	rcuid         string
}
type DecryptXORInputCaseStructure struct {
	encryptedData      string
	encryptionKey	   string
}
func init() {

	testResult := encryptionAlgorithimTester()
	testResult = decryptionAlgorithimTester()
	testResult = samlResponseModifierTester()

	CasesPassed += testResult.PassedScore
	CasesFailed += testResult.FailedScore
}
