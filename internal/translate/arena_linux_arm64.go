package translate

import (
	"syscall"
	"unsafe"
)

// sysMemfdCreate is memfd_create (__NR_memfd_create on arm64).
const sysMemfdCreate = 279

// reserveCode reserves the arena: two mappings of one memfd page range,
// one writable and one executable, over the same pages, so that writing
// a translation faults nothing in and needs no mprotect (which takes the
// mmap lock and shoots down every CPU's TLB). Where that cannot be made
// (an old kernel, a policy that refuses it), the arena is reserved
// inaccessible and switched by mprotect, as before.
func reserveCode() (exec, write []byte, err error) {
	if exec, write, err := reserveAliased(); err == nil {
		return exec, write, nil
	}
	exec, err = reserveProtected()
	return exec, nil, err
}

func reserveAliased() (exec, write []byte, err error) {
	name, _ := syscall.BytePtrFromString("golinux-code")
	fd, _, errno := syscall.Syscall(sysMemfdCreate, uintptr(unsafe.Pointer(name)), 0, 0)
	if errno != 0 {
		return nil, nil, errno
	}
	defer syscall.Close(int(fd)) //nolint:errcheck // read-only descriptor
	if err := syscall.Ftruncate(int(fd), arenaSize); err != nil {
		return nil, nil, err
	}
	write, err = syscall.Mmap(int(fd), 0, arenaSize, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		return nil, nil, err
	}
	exec, err = syscall.Mmap(int(fd), 0, arenaSize, syscall.PROT_READ|syscall.PROT_EXEC, syscall.MAP_SHARED)
	if err != nil {
		_ = syscall.Munmap(write)
		return nil, nil, err
	}
	return exec, write, nil
}

// writable makes the arena's pages win writable (protectWritable).
func writable(win []byte) error { return protectWritable(win) }

// executable makes the arena's pages win executable (protectExecutable).
func executable(win []byte) error { return protectExecutable(win) }
