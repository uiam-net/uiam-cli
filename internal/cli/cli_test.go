package cli

// 两棵命令树的归属断言（评审稿「交付顺序 4」：构建与命令归属由命令树
// 测试保障）——受众降噪是双二进制的核心价值，注册错树即红。

import (
	"testing"

	"github.com/spf13/cobra"
)

func withKind(t *testing.T, k Kind) {
	t.Helper()
	prev := active
	active = k
	t.Cleanup(func() { active = prev })
}

// subCommands 收集直接子命令（排除 cobra 内置 help/completion）。
func subCommands(root *cobra.Command) map[string]*cobra.Command {
	m := map[string]*cobra.Command{}
	for _, c := range root.Commands() {
		if c.Name() == "help" || c.Name() == "completion" {
			continue
		}
		m[c.Name()] = c
	}
	return m
}

func TestUserTreeOwnership(t *testing.T) {
	withKind(t, User)
	root := newRoot()

	have := subCommands(root)
	for _, name := range []string{"auth", "sessions", "apikey", "permissions"} {
		if _, ok := have[name]; !ok {
			t.Fatalf("用户树缺少 %s", name)
		}
	}
	for _, name := range []string{"system", "provision", "app", "role", "user",
		"space", "org", "authz", "webhook", "tool-provider"} {
		if _, ok := have[name]; ok {
			t.Fatalf("用户树不应存在管理命令 %s", name)
		}
	}

	auth := subCommands(have["auth"])
	for _, name := range []string{"login", "refresh", "logout", "logout-all",
		"me", "switch-context", "verify-mfa", "select-tenant"} {
		if _, ok := auth[name]; !ok {
			t.Fatalf("用户树 auth 缺少 %s", name)
		}
	}
	if _, ok := auth["machine-token"]; ok {
		t.Fatal("用户树不应存在 machine-token（受众隔离）")
	}

	// logout-all 收口：--user 旗标仍在（兼容传参），但用户树语义 = 仅本人。
	la := auth["logout-all"]
	if la == nil || la.Flags().Lookup("user") == nil {
		t.Fatal("用户树 logout-all 缺少 --user 旗标（应定义并拒绝非空）")
	}

	perms := subCommands(have["permissions"])
	if _, ok := perms["list"]; !ok {
		t.Fatal("用户树 permissions 缺少 list")
	}
	if _, ok := perms["batch"]; ok {
		t.Fatal("用户树 permissions 不应有管理面 batch")
	}
}

func TestAdminTreeOwnership(t *testing.T) {
	withKind(t, Admin)
	root := newRoot()

	have := subCommands(root)
	for _, name := range []string{"auth", "system", "provision", "app", "role",
		"permissions", "user", "space", "org", "authz", "webhook", "tool-provider"} {
		if _, ok := have[name]; !ok {
			t.Fatalf("管理树缺少 %s", name)
		}
	}
	for _, name := range []string{"sessions", "apikey"} {
		if _, ok := have[name]; ok {
			t.Fatalf("管理树不应存在用户自助命令 %s", name)
		}
	}

	auth := subCommands(have["auth"])
	for _, name := range []string{"login", "refresh", "logout", "logout-all",
		"machine-token", "verify-mfa", "select-tenant"} {
		if _, ok := auth[name]; !ok {
			t.Fatalf("管理树 auth 缺少 %s", name)
		}
	}
	for _, name := range []string{"me", "switch-context"} {
		if _, ok := auth[name]; ok {
			t.Fatalf("管理树 auth 不应有用户专属命令 %s", name)
		}
	}

	perms := subCommands(have["permissions"])
	if _, ok := perms["batch"]; !ok {
		t.Fatal("管理树 permissions 缺少 batch")
	}
	if _, ok := perms["list"]; ok {
		t.Fatal("管理树 permissions 不应有用户面 list（兼容入口在 user permissions）")
	}
	if subCommands(have["user"])["permissions"] == nil {
		t.Fatal("管理树应保留 user permissions 兼容入口")
	}
}

func TestRootSilenceForUnifiedErrorOutput(t *testing.T) {
	withKind(t, Admin)
	root := newRoot()
	if !root.SilenceErrors || !root.SilenceUsage {
		t.Fatal("根命令必须 SilenceErrors/SilenceUsage——错误统一走共享入口的单条 stderr JSON")
	}
}
