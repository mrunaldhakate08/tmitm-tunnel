package cipher_suite

import "fmt"

func SplitSamlXmlIntoParts(xmlString string, partLength int, uuid string, rcuid string) ([]string, error) {
	if len(xmlString) < partLength*9 {
		return nil, fmt.Errorf("XML string too short to be split into 9 parts of length %d", partLength)
	}

	var xmlParts []string
	for i := 0; i < 9; i++ {
		endIndex := i*partLength + partLength
		if endIndex > len(xmlString) {
			endIndex = len(xmlString)
		}
		xmlParts = append(xmlParts, xmlString[i*partLength:endIndex])
	}

	xmlParts = append(xmlParts, xmlString[9*partLength:])

	return xmlParts, nil
}

func ShiftSamlResponsePartsForward(elements []string, shiftAmount int, uuid string, rcuid string) ([]string, error) {
	if len(elements) != 10 {
		return nil, fmt.Errorf("array must contain exactly 10 elements")
	}

	shiftedElements := make([]string, len(elements))
	shiftedElements[9] = elements[9]

	for i := 0; i < 9; i++ {
		newPosition := (i + shiftAmount) % 9
		shiftedElements[newPosition] = elements[i]
	}

	return shiftedElements, nil
}

func ShiftSamlResponsePartsBackward(elements []string, shiftAmount int, uuid string, rcuid string) ([]string, error) {
	if len(elements) != 10 {
		return nil, fmt.Errorf("array must contain exactly 10 elements")
	}

	shiftedElements := make([]string, len(elements))
	shiftedElements[9] = elements[9]

	for i := 0; i < 9; i++ {
		newPosition := (i + 9 - shiftAmount%9) % 9
		shiftedElements[newPosition] = elements[i]
	}

	return shiftedElements, nil
}
