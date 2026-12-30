package scrub

// This file has the rule for card numbers.

const (
	// shortestCard and longestCard are the numbers of digits of a card.
	shortestCard = 13
	longestCard  = 19
	// phoneDigits is the number of digits of an IMEI, the number of a phone. A phone number also has
	// this number of digits at most.
	phoneDigits = 15
	// shortestGroup is the shortest group of digits in a card number that is only a part of a run, for
	// example the last 3 digits of 4-4-4-4-3. So "10 20 30" is not a part of a card number.
	shortestGroup = 3
)

// lengths is a set of numbers of digits. Bit 16 is set for a card with 16 digits.
type lengths uint32

func (l lengths) has(count int) bool { return l&(1<<count) != 0 }

const (
	of16      lengths = 1 << 16
	of16to19  lengths = 1<<16 | 1<<17 | 1<<18 | 1<<19
	of13to19  lengths = 1<<13 | 1<<14 | 1<<15 | of16to19
	ofVisa    lengths = 1<<13 | 1<<16 | 1<<18 | 1<<19
	ofDiners  lengths = 1<<14 | of16to19
	ofExpress lengths = 1 << 15
)

// brands are the first 4 digits of the card brands, with the lengths of the brand.
var brands = [...]struct {
	from, to int
	lengths  lengths
}{
	// Visa.
	{4000, 4999, ofVisa},
	// Mastercard.
	{5100, 5599, of16},
	{2221, 2720, of16},
	// American Express.
	{3400, 3499, ofExpress},
	{3700, 3799, ofExpress},
	// Diners Club.
	{3000, 3059, ofDiners},
	{3095, 3095, ofDiners},
	{3600, 3699, ofDiners},
	{3800, 3999, ofDiners},
	// JCB.
	{3528, 3589, of16to19},
	// Maestro, Elo, Verve, Carnet and RuPay.
	{5000, 5099, of13to19},
	{5600, 5899, of13to19},
	// Discover, UnionPay, Maestro, Hipercard, Carnet, RuPay and Troy.
	{6000, 6999, of13to19},
	// Mir, Carnet, RuPay and UnionPay.
	{2200, 2205, of16to19},
	{2869, 2869, of16},
	{8100, 8199, of16to19},
	{8200, 8299, of16},
	// T-Union.
	{3100, 3199, 1 << 19},
	// Uzcard, Belkart, mada, Napas, Troy, Humo and DinaCard.
	{8600, 8600, of16},
	{9112, 9112, of16},
	{9682, 9682, of16},
	{9704, 9704, of16 | 1<<19},
	{9792, 9792, of16},
	{9860, 9860, of16},
	{9891, 9891, of16},
	// BC and Elcart.
	{firstParcel, lastParcel, of16},
}

// The number of a parcel in the United States has 20 or 22 digits, and starts with 94. So a card number
// with these first digits is not a part of a longer run of digits.
const (
	firstParcel = 9400
	lastParcel  = 9499
)

// filterCards filters each card number: the first digits and the length of a card brand, and a correct
// check digit. One space or one hyphen can be between two digits. A card number starts at the start of a
// group of digits and ends at the end of a group, so a long number stays complete. The digits of a UUID
// also stay.
//
// isPhone tells that the key of the text is "imei". Then a number of 15 digits stays. ofUser tells that
// the text is in the data of the user. Then a phone number with "+" stays.
func filterCards(text string, isPhone, ofUser bool) (string, bool) {
	if !hasCardDigits(text) {
		return text, false
	}
	e := edits{text: text}
	// inWord is true after a letter or a digit. No UUID starts there.
	inWord := false
	// startsRun is true when no digit is before the group, or only one that is not a part of its run.
	startsRun := true
	for index := 0; index < len(text); {
		if !inWord {
			if end := uuidEnd(text, index); end > 0 {
				index = end
				continue
			}
		}
		char := text[index]
		if !isDigit(char) {
			inWord = alnum[char]
			index++
			continue
		}
		inWord = true
		if ofUser && isPhonePlus(text, index) {
			if end := phoneEnd(text, index); end > 0 {
				index = end
				startsRun = true
				continue
			}
		}
		if end := cardEnd(text, index, startsRun, isPhone); end > 0 {
			e.replace(index, end, filtered)
			index = end
			startsRun = true
			continue
		}
		index += length(text[index:], digits)
		startsRun = nextDigit(text, index, false) == none
	}
	return e.finish()
}

func hasCardDigits(text string) bool {
	if len(text) < shortestCard {
		return false
	}
	count := 0
	for i := range len(text) {
		if isDigit(text[i]) {
			if count++; count == shortestCard {
				return true
			}
		}
	}
	return false
}

// uuidEnd returns the end of the UUID that starts at the index, or 0.
func uuidEnd(text string, index int) int {
	end := index + 36
	if byteAt(text, index+8) != '-' || !hexes[text[index]] || end > len(text) || !isUUID(text[index:end]) ||
		alnum.has(byteAt(text, end)) {
		return 0
	}
	return end
}

// isPhonePlus tells if the digit at the index is after the "+" of a phone number. A "+" after a letter,
// a digit or another "+" is a space of a query, for example "name=Ana+4111...".
func isPhonePlus(text string, index int) bool {
	before := byteAt(text, index-2)
	return byteAt(text, index-1) == '+' && !alnum.has(before) && before < 0x80 && before != '+'
}

// phoneEnd returns the end of the phone number that starts at the index, after a "+". A phone number has
// 15 digits at most (E.164), with one space or one hyphen between two digits. The result is 0 when the
// number is longer, or when a later group starts a card number, as in "+52 4222222222222".
func phoneEnd(text string, start int) int {
	end := start
	for count := range phoneDigits + 1 {
		at := nextDigit(text, end, count == 0)
		if at == none {
			return end
		}
		if count > 0 && at > end && cardEnd(text, at, false, false) > 0 {
			return 0
		}
		end = at + 1
	}
	return 0
}

// cardEnd returns the end of the longest card number that starts at the index, or 0. The search reads
// at most 20 digits.
func cardEnd(text string, start int, startsRun, isPhone bool) int {
	var card [longestCard]byte
	count, group, found, first := 0, 0, 0, 0
	hasShortGroup := false
	for end := start; ; {
		at := nextDigit(text, end, count == 0)
		if at == none {
			break
		}
		if at > end {
			hasShortGroup = hasShortGroup || group < shortestGroup
			group = 0
		}
		if count == longestCard {
			break
		}
		card[count] = text[at] - '0'
		if count < 4 {
			first = first*10 + int(card[count])
		}
		count++
		group++
		end = at + 1
		if count == 4 && !startsBrand(first) {
			return 0
		}
		if digits.has(byteAt(text, end)) || (isPhone && count == phoneDigits) || count < shortestCard {
			continue
		}
		isRun := startsRun && nextDigit(text, end, false) == none
		isParcel := firstParcel <= first && first <= lastParcel
		isUsual := !hasShortGroup && group >= shortestGroup && !isParcel
		if (isRun || isUsual) && hasBrand(first, count) && hasCheckDigit(card[:count]) {
			found = end
		}
	}
	return found
}

func startsBrand(first int) bool {
	for _, brand := range brands {
		if brand.from <= first && first <= brand.to {
			return true
		}
	}
	return false
}

func hasBrand(first, count int) bool {
	for _, brand := range brands {
		if brand.from <= first && first <= brand.to && brand.lengths.has(count) {
			return true
		}
	}
	return false
}

// nextDigit returns the index of the next digit of a run, or none. The first digit of a run has no
// separator before it.
func nextDigit(text string, index int, isFirst bool) int {
	switch char := byteAt(text, index); {
	case digits.has(char):
		return index
	case (char == ' ' || char == '-') && !isFirst && digits.has(byteAt(text, index+1)):
		return index + 1
	}
	return none
}

// hasCheckDigit tells if the last digit obeys the Luhn check.
func hasCheckDigit(card []byte) bool {
	sum := 0
	for i := range card {
		digit := int(card[len(card)-1-i])
		if i%2 == 1 {
			if digit *= 2; digit > 9 {
				digit -= 9
			}
		}
		sum += digit
	}
	return sum%10 == 0
}
