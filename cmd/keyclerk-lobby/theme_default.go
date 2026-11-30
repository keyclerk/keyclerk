// SPDX-License-Identifier: EUPL-1.2

package main

// mustTheme is the KeyClerk palette, or a checked configured theme; the default always passes its own checks.
func mustTheme(c *Theme) *theme {
	t, err := loadTheme(c)
	if err != nil {
		panic(err)
	}
	return t
}
