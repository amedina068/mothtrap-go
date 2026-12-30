package scrub

import (
	"fmt"
	"testing"
)

func cards(isPhone, ofUser bool) func(string) string {
	return first(func(text string) (string, bool) { return filterCards(text, isPhone, ofUser) })
}

func TestACardNumberGoesAway(t *testing.T) {
	checkPairs(t, cards(false, false), []pair{
		{"card 4111111111111111 ok", "card [Filtered] ok"},
		{"+4915123456787", "+[Filtered]"},
		{"4242-4242-4242-4242", "[Filtered]"},
		{"4242 4242 4242 4242.", "[Filtered]."},
		// The last digit is not correct.
		{"4111111111111112", "4111111111111112"},
		// The number is too short.
		{"order 1042", "order 1042"},
		// Two spaces end the number.
		{"4111  1111111111111", "4111  1111111111111"},
		// A longer number is not a card.
		{"41111111111111111111111", "41111111111111111111111"},
		{"id 9999999999999995", "id 9999999999999995"},
		// A number before a card number does not hide it.
		{"0 0 1 4111111111111111", "0 0 1 [Filtered]"},
		{"2026-12-24 4111111111111111", "2026-12-24 [Filtered]"},
		{"2026-12-24 10 4111-1111-1111-1111", "2026-12-24 10 [Filtered]"},
		{"card 4111111111111111 bad", "card [Filtered] bad"},
		{"card 5555-5555-5555-4444 bad", "card [Filtered] bad"},
		// The check of a card number accepts each of these numbers.
		{"at 1766551234565 now", "at 1766551234565 now"},
		{"id 0000000000000000 now", "id 0000000000000000 now"},
		{"order 2045123412341235 bad", "order 2045123412341235 bad"},
		{"2026-12-24 102030457", "2026-12-24 102030457"},
		// A date or a number can be before a card number.
		{"2026-12-24 4111111111111111", "2026-12-24 [Filtered]"},
		{"1 4111 1111 1111 1111", "1 [Filtered]"},
	})
	// In the data of the user, a number with "+" and 15 digits or fewer is a phone number.
	checkPairs(t, cards(false, true), []pair{
		{"+49 1701 2345 675", "+49 1701 2345 675"},
		{"tel +4915123456787, 4111111111111111", "tel +4915123456787, [Filtered]"},
		{"+4111 1111 1111 1111", "+[Filtered]"},
		{"4915123456787", "[Filtered]"},
		// A "+" in a query is a space, and a short country code can be before a card number.
		{"name=Ana+378282246310005", "name=Ana+[Filtered]"},
		{"q=amex+3782 822463 10005", "q=amex+[Filtered]"},
		{"q=Ana+378282246310005&p=1", "q=Ana+[Filtered]&p=1"},
		{"7+378282246310005", "7+[Filtered]"},
		{"++378282246310005", "++[Filtered]"},
		{"Año+378282246310005", "Año+[Filtered]"},
		{"ñ+378282246310005", "ñ+[Filtered]"},
		{"+1 30569309025904", "+1 [Filtered]"},
		{"+1 3056 930902 5904", "+1 [Filtered]"},
		{"+52 4222222222222", "+52 [Filtered]"},
		{"+52-4222222222222", "+52-[Filtered]"},
	})
	// Some digits of this id pass the check of a card number.
	checkPairs(t, sdk, same("job aaaaaaa4-1111-1111-4111-100aaaaaaaaa failed"))
}

// Each phone number of a real form gets each of 100 ends, so some of them pass the check of a card number.
func TestAPhoneNumberStaysInTheDataOfTheUser(t *testing.T) {
	forms := []string{
		// Mexico.
		"+5255123456",
		"+52 55 1234 56",
		"+52-55-1234-56",
		"+52 1 55 1234 56",
		"+52 (55) 1234 56",
		// The United States.
		"+15551234",
		"+1 555 123 4",
		"+1-555-123-4",
		"+1 (555) 123-4",
		// Germany.
		"+49151234567",
		"+49 151 234567",
		"+49 1512 34567",
		"+49-151-234567",
		"+49 30 12345",
		"+4915123456",
		"+49 170 1234 5",
		"+49 176 123456",
		// Austria.
		"+4366412345",
		"+43 664 12345",
		"+43-664-1234-5",
		"+43 664 123456",
		"+43664123456",
		"+43 1664 1234 ",
		"+43 1 58858",
		// The United Kingdom.
		"+4479111234",
		"+44 7911 1234",
		"+44-7911-1234",
		"+44 20 7946 09",
		"+44 (0) 20 7946 09",
		// Brazil.
		"+55119123456",
		"+55 11 91234-56",
		"+55-11-91234-56",
		"+55 (11) 91234-56",
		// India.
		"+9198765432",
		"+91 98765 432",
		"+91-98765-432",
	}
	around := []pair{{"", ""}, {"tel:", ""}, {"whatsapp:", ""}, {"phone=", ""}, {"(", ")"}, {"https://wa.me/", ""}}
	rule := cards(false, true)
	for _, form := range forms {
		for end := range 100 {
			for _, around := range around {
				checkPairs(t, rule, same(fmt.Sprintf("%s%s%02d%s", around.text, form, end, around.expected)))
			}
		}
	}
}
