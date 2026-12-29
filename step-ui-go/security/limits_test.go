package security

import (
	"strings"
	"testing"
	"time"
)

func TestBlockLastsFullTime(t *testing.T) {
	now := time.Now()
	rl := NewRateLimiter(3, 5*time.Minute, 15*time.Minute)
	rl.now = func() time.Time { return now }

	for i := 0; i < 2; i++ {
		rl.Register("ip")
	}
	if rl.IsBlocked("ip") || rl.Left("ip") != 1 {
		t.Fatalf("blocked too early, %d attempts left", rl.Left("ip"))
	}
	rl.Register("ip")
	if !rl.IsBlocked("ip") || rl.IsBlocked("other") {
		t.Fatal("the address must be blocked, and only it")
	}
	now = now.Add(14 * time.Minute)
	if !rl.IsBlocked("ip") {
		t.Fatal("block ended before 15 minutes")
	}
	now = now.Add(2 * time.Minute)
	if rl.IsBlocked("ip") || rl.Left("ip") != 3 {
		t.Fatal("block did not end after 15 minutes")
	}
}

func TestOldAttemptsAreForgotten(t *testing.T) {
	now := time.Now()
	rl := NewRateLimiter(3, 5*time.Minute, 15*time.Minute)
	rl.now = func() time.Time { return now }
	for i := 0; i < 1000; i++ {
		rl.Register(strings.Repeat("x", i))
	}
	now = now.Add(time.Hour)
	rl.Register("ip")
	if len(rl.attempts) != 1 {
		t.Fatalf("%d addresses are still in memory", len(rl.attempts))
	}
}

func TestOwnLoginDoesNotForgetGuessesOfOthers(t *testing.T) {
	rl := NewRateLimiter(3, 5*time.Minute, 15*time.Minute)
	rl.RegisterFor("ip", 1)
	rl.RegisterFor("ip", 2)
	rl.RegisterFor("other", 2)
	rl.Forget("ip", 2)
	if rl.Left("ip") != 2 || rl.Left("other") != 2 {
		t.Fatalf("attempts left: %d and %d, want 2 and 2", rl.Left("ip"), rl.Left("other"))
	}
	rl.Forget("ip", 1)
	if len(rl.attempts["ip"]) != 0 || rl.Left("ip") != 3 {
		t.Fatal("own mistakes are still counted")
	}
}

func TestLongPasswordIsRejectedNotPanics(t *testing.T) {
	if ok, _ := ValidatePassword("Abcde1!"+strings.Repeat("я", 40), "bob"); ok {
		t.Fatal("password longer than bcrypt accepts passed the check")
	}
}

func TestPasswordRules(t *testing.T) {
	for pw, want := range map[string]string{
		"Tr4ktor-Lampa!":  "",
		"Синий-Трактор-7": "",
		"Tr4ktor-Lamp":    "", // ровно 12
		"Tr4ktor-Lam":     "короче",
		"tr4ktor-lampa!":  "заглавную",
		"TR4KTOR-LAMPA!":  "строчную",
		"Traktor-Lampa!":  "цифру",
		"Tr4ktorLampa1":   "спецсимвол",
		"onlyletterssss":  "заглавную букву, цифру, спецсимвол",
		"Aa1!Aa1!Aa1!":    "повторов",
		"7-Ivanov-Lampa!": "логин",
		"Password12345!":  "угадать",
		"P@ssw0rd2026!!":  "угадать",
		"!Пароль123456":   "угадать",
	} {
		ok, msg := ValidatePassword(pw, "ivanov")
		if ok != (want == "") || !strings.Contains(msg, want) {
			t.Errorf("%q: ok=%v %q, want %q", pw, ok, msg, want)
		}
	}
	if ok, msg := ValidatePassword("Tr4ktor-Lampa!", "tr"); !ok {
		t.Errorf("a two-letter login must not forbid half of the passwords: %s", msg)
	}
}

func TestPasswordFingerprintChangesWithPassword(t *testing.T) {
	if PasswordFingerprint("a") == PasswordFingerprint("b") || PasswordFingerprint("a") != PasswordFingerprint("a") {
		t.Fatal("fingerprint does not identify the password")
	}
}
