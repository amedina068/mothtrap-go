package main

// The secrets of the web scenarios are here, far from the lines that fail, so that the source
// lines of the frames do not show them.
func webRequest(name string) (headers map[string]string, body string) {
	headers = map[string]string{
		"Authorization": "Bearer secret-auth-token",
		"Cookie":        "session=session-secret-cookie",
		"Content-Type":  "application/json",
	}
	if name == "pii_server_scrub" {
		return headers, `{"email":"ana@example.com","password":"hunter2-secret"}`
	}
	headers["X-Custom"], headers["Accept"], headers["User-Agent"] = "custom", "text/html", "contract"
	return headers, `{"name":"Ana"}`
}
