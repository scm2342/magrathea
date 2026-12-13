package admin

import "testing"

// The state machine refuses a user without a display name: each frontend that makes a user takes the login when the
// name is empty (the VM test mcp found propose_user_create without a name).
func TestNewUserDisplayName(t *testing.T) {
	for _, c := range []struct{ name, want string }{{"", "bob"}, {"  ", "bob"}, {" Bob ", "Bob"}} {
		u := NewUser("usr_1", "bob", c.name, []string{"admin"})
		if u.GetDisplayName() != c.want || u.GetLogin() != "bob" || u.GetId() != "usr_1" || len(u.GetRoles()) != 1 {
			t.Errorf("NewUser(name %q) = %v, want the display name %q", c.name, u, c.want)
		}
	}
}
