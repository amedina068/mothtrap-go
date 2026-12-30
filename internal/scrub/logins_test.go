package scrub

import "testing"

func TestALoginGoesAwayAndAnAddressStays(t *testing.T) {
	logins := both(func(text string) (string, bool) { return filterURLLogins(text, false) }, filterHostLogins)
	checkPairs(t, logins, []pair{
		{"https://ana@a.test:hunter2@b.test/x", "https://[Filtered]@b.test/x"},
		{"https://ana%40a.test:[Filtered]@b.test", "https://[Filtered]@b.test"},
		{`https:\/\/f00ba4@b.test\/x`, `https:\/\/[Filtered]@b.test\/x`},
		{"https://app:hun/ter2@b.test/x", "https://app:[Filtered]@b.test/x"},
		{"redis app:hunter2@b.test:6379", "redis app:[Filtered]@b.test:6379"},
		{"redis :hunter2@b.test:6379", "redis :[Filtered]@b.test:6379"},
		{"user:hunter2@b.test", "user:[Filtered]@b.test"},
		{"customer_email:ana@b.test, to:ana@b.test", "customer_email:ana@b.test, to:ana@b.test"},
		{"https://b.test:8080/@ana/x@1.2", "https://b.test:8080/@ana/x@1.2"},
		{"at 10:30 ana@b.test", "at 10:30 ana@b.test"},
		{`{"a":"ana@b.test"}`, `{"a":"ana@b.test"}`},
		{"smtp://ana@a.test:a<Zq9xV7p@b.test:58", "smtp://[Filtered]@a.test:[Filtered]@b.test:58"},
	})
	checkStays(t, logins, []pair{
		// The password of a URL goes to the last mark.
		{"pg://app:P@ss@db:5432/app", "pg://app:[Filtered]@db:5432/app"},
		{"redis://:p@X@host", "redis://:[Filtered]@host"},
		{"smtp://ana@ex.com:p@X@b.test:587", "smtp://[Filtered]@b.test:587"},
		{`pg:\/\/app:P@ss@db\/app`, `pg:\/\/app:[Filtered]@db\/app`},
		{"pg://app:P@s/s#w?d@db.test/app", "pg://app:[Filtered]@db.test/app"},
		{"pg://app:P@ss@db/app/x@y", "pg://app:[Filtered]@y"},
		{"http://a:b@localhost/@ana", "http://a:[Filtered]@localhost/@ana"},
		{"http://a:b@b.test/@ana/x@2x.png", "http://a:[Filtered]@b.test/@ana/x@2x.png"},
		{"http://a:b@b.test?u=ana@b.test", "http://a:[Filtered]@b.test?u=ana@b.test"},
		{"http://[::1]:80/a@b", "http://[::1]:80/a@b"},
		{`pg://a@b.test:x"y{z@c.test:55/d`, "pg://[Filtered]@c.test:55/d"},
		{`"http://a@b.test:80","c@d.test"`, `"http://[Filtered]@b.test:80","c@d.test"`},
		{`"http://a.test","c:d@e.f"`, `"http://a.test","c:d@e.f"`},
		{"pg://a:b@c/x://d:e@f/g", "pg://a:[Filtered]@c/x://d:[Filtered]@f/g"},
		{"pg://a:x@y,pg://b:z@w", "pg://a:[Filtered]@y,pg://b:[Filtered]@w"},
		{"http://a.test:80,b.test:80/x", "http://a.test:80,b.test:80/x"},
		// A login with no scheme can have marks.
		{"root:ab,Zq9xV7pLm3Kd@db.test", "root:[Filtered]@db.test"},
		{"root:ab/Zq9xV7pLm3Kd@db.test", "root:[Filtered]@db.test"},
		{"root:a<b>c)d]e{f}g'h\"i`j\\K1k@db.test", "root:[Filtered]@db.test"},
		{"pg://app:/hunter@db.test/x", "pg://app:[Filtered]@db.test/x"},
		{"pg://app:55/hunter@db.test/x", "pg://app:[Filtered]@db.test/x"},
		{"http://web:55/users/ana@b.test", "http://web:55/users/ana@b.test"},
		{"http://web:55/x@b.test?u=ana@b.test", "http://web:55/x@b.test?u=ana@b.test"},
		{"http://web:55/Zq9xV7pLm3Kd@b.test", "http://web:[Filtered]@b.test"},
		{"https://a.test/a:b/c@d.test", "https://a.test/a:b/c@d.test"},
		{"localhost:55/users/ana@b.test", "localhost:55/users/ana@b.test"},
		{"app.php:12)ana@b.test 10:30]ana@b.test", "app.php:12)ana@b.test 10:30]ana@b.test"},
		{"npm:@scope/name@1.2.3", "npm:@scope/name@1.2.3"},
		{"to:Ana<ana@b.test> x:'ana@b.test'", "to:Ana<ana@b.test> x:'ana@b.test'"},
		{`{"a":"b","c":"ana@b.test"}`, `{"a":"b","c":"ana@b.test"}`},
		{`["root:ab/c1D@b.test","ana@b.test"]`, `["root:[Filtered]@b.test","ana@b.test"]`},
		{"root:a;b=c&d?e#f(g@h@db.test", "root:[Filtered]@db.test"},
		{"to:Zq9xV7pLm3Kd@db.test", "to:[Filtered]@db.test"},
		{"to:ana@mail.b.test redis.cc:55", "to:ana@mail.b.test redis.cc:55"},
		{"to:ana@a.test,eva@b.test", "to:ana@a.test,eva@b.test"},
		{"cc:ana,eva@b.test", "cc:ana,eva@b.test"},
		{"app:hunter@a.test,eva@b.test", "app:[Filtered]@a.test,eva@b.test"},
		{"Mailer::send(ana@b.test)", "Mailer::send(ana@b.test)"},
		{"Mailer::send(7,ana@b.test)", "Mailer::send(7,ana@b.test)"},
		{"log:user=ana@b.test", "log:user=ana@b.test"},
		{"root:x=ana@b.test", "root:[Filtered]@b.test"},
		{"10:30:55.123Z,ana@b.test 10:30:55|ana@b.test", "10:30:55.123Z,ana@b.test 10:30:55|ana@b.test"},
		{"status:active,owner=ana@b.test", "status:active,owner=ana@b.test"},
		{"10:30,ana@b.test db.test:55;ana@b.test", "10:30,ana@b.test db.test:55;ana@b.test"},
	})
}

func TestAnEncodedLoginGoesAway(t *testing.T) {
	logins := both(func(text string) (string, bool) { return filterURLLogins(text, true) }, filterEncodedHostLogins)
	checkStays(t, logins, []pair{
		{"pg%3A%2F%2Fapp%3AP%40ss%40db.test%3A55%2Fx", "pg%3A%2F%2Fapp%3A[Filtered]%40db.test%3A55%2Fx"},
		{"pg%253a%252f%252fapp%253aP%2540ss%2540db%252fx", "pg%253a%252f%252fapp%253a[Filtered]%2540db%252fx"},
		{"https%3A%2F%2Fana%40a.test%3Apw%40b.test&c=ana%40b.test", "https%3A%2F%2F[Filtered]%40b.test&c=ana%40b.test"},
		{"pg%3A%2F%2Fapp%3AP%40s%2Fs%22x%23w%40db.test", "pg%3A%2F%2Fapp%3A[Filtered]%40db.test"},
		{"%7B%22a%22%3A%22http%3A%2F%2Fa.test%22%2C%22b%22%3A%22c%40d.test", "%7B%22a%22%3A%22http%3A%2F%2Fa.test%22%2C%22b%22%3A%22c%40d.test"},
		{"app%3AP%40ss%40db.test%3A55", "app%3A[Filtered]%40db.test%3A55"},
		{"app%253AP%2540ss%2540db.test", "app%253A[Filtered]%2540db.test"},
		{"mailto%3Aana%40b.test", "mailto%3Aana%40b.test"},
		{"app%3Aa%3CZq9x%5BV7%40db.test", "app%3A[Filtered]%40db.test"},
		{"to%3A%3Cana%40b.test%3E", "to%3A%3Cana%40b.test%3E"},
		{"%7B%22a%22%3A%22ana%40b.test%22%7D", "%7B%22a%22%3A%22ana%40b.test%22%7D"},
		{"localhost%3A55%2Fu%2Fana%40b.test", "localhost%3A55%2Fu%2Fana%40b.test"},
		{"https%3A%2F%2Fa.test%2Fu%2Fana%40b.test", "https%3A%2F%2Fa.test%2Fu%2Fana%40b.test"},
		{"u=ana%40b.test", "u=ana%40b.test"},
	})
}
