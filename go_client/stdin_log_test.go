package main

import "testing"

func TestStdinLogHidesArguments(t *testing.T) {
	for line, want := range map[string]string{
		"TURN_CREDS|c2VjcmV0":                 "TURN_CREDS",
		"CAPTCHA_RESULT|token":                "CAPTCHA_RESULT",
		"CAPTCHA_RESULT|error:tunnel stopped": "",
		"HTTP_PING|1":                         "",
		"DNS_ANSWER|1|x":                      "",
		"PAUSE":                               "PAUSE",
		"":                                    "",
	} {
		if got := stdinLogName(line); got != want {
			t.Errorf("%q: %q", line, got)
		}
	}
}
