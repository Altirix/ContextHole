//go:build unix

package trap

import "syscall"

const openFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
