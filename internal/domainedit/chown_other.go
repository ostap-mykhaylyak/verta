//go:build !unix

package domainedit

func chownLike(name, like string) {}
