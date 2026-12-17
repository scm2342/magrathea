package main

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/scm2342/magrathea/internal/winpipe"
)

// sidTrustedInstaller owns the folders of Windows (for example %ProgramFiles%).
const sidTrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

// winFolderOwner: a folder of Magrathea that exists already must have one of these owners. A folder that a user made
// (a user can make a folder in %ProgramData%) keeps the rights of its owner: secureFolder refuses it.
func winFolderOwner(sid string) bool {
	return sid == winpipe.SIDSystem || sid == winpipe.SIDAdministrators || sid == sidTrustedInstaller
}

// secureFolder makes the folder f.path with the descriptor f.sddl, in one step (no time in which the folder has the
// rights of the folder above). A folder that exists gets the descriptor when it is a folder, not a link (a reparse
// point), and its owner is SYSTEM, Administrators or TrustedInstaller.
func secureFolder(f winFolder) error {
	sd, err := windows.SecurityDescriptorFromString(f.sddl)
	if err != nil {
		return fmt.Errorf("%s: %w", f.path, err)
	}
	p, err := windows.UTF16PtrFromString(f.path)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	err = windows.CreateDirectory(p, &sa)
	if err == nil {
		return nil
	}
	if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return fmt.Errorf("%s: %w", f.path, err)
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		return fmt.Errorf("%s: %w", f.path, err)
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("%s is a link (a reparse point): remove it", f.path)
	}
	if attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return fmt.Errorf("%s is not a folder: remove it", f.path)
	}
	cur, err := windows.GetNamedSecurityInfo(f.path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("%s: %w", f.path, err)
	}
	if o, _, err := cur.Owner(); err != nil || o == nil || !winFolderOwner(o.String()) {
		return fmt.Errorf("%s has the owner %v, not SYSTEM or Administrators: remove it", f.path, o)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if err := windows.SetNamedSecurityInfo(f.path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, owner, nil, dacl, nil); err != nil {
		return fmt.Errorf("%s: %w", f.path, err)
	}
	return nil
}

// secureStateFolders makes the folders of %ProgramData%\Magrathea with their rights (plan 52 §4).
func secureStateFolders() error {
	for _, f := range winStateFolders(winBase, winpipe.ServiceSID(winpipe.AgentService)) {
		if err := secureFolder(f); err != nil {
			return err
		}
	}
	return nil
}

// processUser is the SID of the user of this process, and whether its token is elevated.
func processUser() (string, bool, error) {
	t := windows.GetCurrentProcessToken()
	u, err := t.GetTokenUser()
	if err != nil {
		return "", false, err
	}
	return u.User.Sid.String(), t.IsElevated(), nil
}
