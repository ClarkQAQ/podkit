// Package report defines the wire format shared by the Linux probe and the host.
package report

const Schema = 1

type Result struct {
	Value string `json:"value"`
	Errno int    `json:"errno"`
}

type Report struct {
	Schema      int               `json:"schema"`
	Source      string            `json:"source"`
	Platform    string            `json:"platform"`
	ProbeSHA256 string            `json:"probe_sha256"`
	Checks      map[string]Result `json:"checks"`
}
