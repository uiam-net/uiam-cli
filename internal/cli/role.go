package cli

import (
	"fmt"

	"github.com/uiam-net/uiam-sdk-go/management"

	"github.com/spf13/cobra"
)

func newRoleCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "role", Short: "角色管理面（/admv1/roles，空间级资源）"}
	cmd.AddCommand(newRoleCreateCmd(), newRoleSetPermsCmd(), newRoleAddUsersCmd())
	return cmd
}

func newRoleCreateCmd() *cobra.Command {
	var token, space, code, name, tenant string
	var perms []string
	cmd := &cobra.Command{
		Use:   "create",
		Short: "创建角色（X-Space-Id 定空间；可随建绑权限 uuid）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireTokenOrMachine(token, "role create"); err != nil {
				return err
			}
			c, err := newAdminManaged(cmd.Context(), token, "X-Tenant-Code", tenant)
			if err != nil {
				return err
			}
			resp, err := c.Tenant.Roles.Create(cmd.Context(), space, &management.AdminRoleCreateRequest{
				Code: code, Name: name, PermissionIDs: perms,
			})
			if err != nil {
				return fmt.Errorf("role create: %w", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "管理会话令牌（必填）")
	cmd.Flags().StringVar(&space, "space", "", "空间 uuid（X-Space-Id，必填）")
	cmd.Flags().StringVar(&tenant, "tenant", "", "租户 code（X-Tenant-Code）")
	cmd.Flags().StringVar(&code, "code", "", "角色 code（必填）")
	cmd.Flags().StringVar(&name, "name", "", "角色名（必填）")
	cmd.Flags().StringSliceVar(&perms, "perm", nil, "权限 uuid（可多次，随建绑定）")
	_ = cmd.MarkFlagRequired("space")
	_ = cmd.MarkFlagRequired("code")
	_ = cmd.MarkFlagRequired("name")
	return cmd
}

func newRoleSetPermsCmd() *cobra.Command {
	var token, role, tenant string
	var perms []string
	cmd := &cobra.Command{
		Use:   "set-perms",
		Short: "覆盖式绑定角色权限（permission_ids 全量替换）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireTokenOrMachine(token, "role set-perms"); err != nil {
				return err
			}
			c, err := newAdminManaged(cmd.Context(), token, "X-Tenant-Code", tenant)
			if err != nil {
				return err
			}
			if err := c.Tenant.Roles.AssignPermissions(cmd.Context(), role, perms); err != nil {
				return fmt.Errorf("role set-perms: %w", err)
			}
			return emit(map[string]any{"role": role, "permission_ids": perms, "replaced": true})
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "管理会话令牌（必填）")
	cmd.Flags().StringVar(&role, "role", "", "角色 uuid（必填）")
	cmd.Flags().StringVar(&tenant, "tenant", "", "租户 code（X-Tenant-Code）")
	cmd.Flags().StringSliceVar(&perms, "perm", nil, "权限 uuid（可多次，全量替换语义）")
	_ = cmd.MarkFlagRequired("role")
	_ = cmd.MarkFlagRequired("perm")
	return cmd
}

func newRoleAddUsersCmd() *cobra.Command {
	var token, role, tenant string
	var users []string
	cmd := &cobra.Command{
		Use:   "add-users",
		Short: "增量绑定用户（user_ids 为 membership uuid）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireTokenOrMachine(token, "role add-users"); err != nil {
				return err
			}
			c, err := newAdminManaged(cmd.Context(), token, "X-Tenant-Code", tenant)
			if err != nil {
				return err
			}
			count, err := c.Tenant.Roles.AddUsers(cmd.Context(), role, users)
			if err != nil {
				return fmt.Errorf("role add-users: %w", err)
			}
			return emit(map[string]any{"role": role, "assigned": count})
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "管理会话令牌（必填）")
	cmd.Flags().StringVar(&role, "role", "", "角色 uuid（必填）")
	cmd.Flags().StringVar(&tenant, "tenant", "", "租户 code（X-Tenant-Code）")
	cmd.Flags().StringSliceVar(&users, "user", nil, "membership uuid（可多次）")
	_ = cmd.MarkFlagRequired("role")
	_ = cmd.MarkFlagRequired("user")
	return cmd
}
