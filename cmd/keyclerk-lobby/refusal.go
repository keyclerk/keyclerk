// SPDX-License-Identifier: EUPL-1.2

package main

import "fmt"

// Refusal is every refusal the lobby makes: a stable code for machines, a sentence for people (0036 point 33). The
// lobby changed nothing when it refuses.
type Refusal struct {
	Code string
	Text string
}

func (r *Refusal) Error() string { return r.Code + ": " + r.Text }

func refuse(code, format string, a ...any) *Refusal {
	return &Refusal{Code: code, Text: fmt.Sprintf(format, a...)}
}
