package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/uiam-net/uiam-sdk-go/management"

	"github.com/spf13/cobra"
)

func newPermissionsCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "permissions", Short: "空间权限目录（/admv1/spaces/permissions）"}
	cmd.AddCommand(newPermissionsBatchCmd())
	return cmd
}

// runPermissionsList 当前身份权限列表（评审稿目标归属表：uiam permissions
// list 与兼容入口 uiamctl user permissions 共用同一处理逻辑——都走
// UserClient.Overview.Permissions；审计头按实际执行的二进制）。
func runPermissionsList(ctx context.Context, token, space string) error {
	if err := requireToken(token, "permissions list"); err != nil {
		return err
	}
	c, err := newUserClient(ctx, token, "X-Space-Id", space)
	if err != nil {
		return err
	}
	perms, err := c.Overview.Permissions(ctx)
	if err != nil {
		return fmt.Errorf("permissions list: %w", err)
	}
	codes := make([]string, 0, len(perms))
	for _, p := range perms {
		codes = append(codes, p.Code)
	}
	return emit(map[string]any{"count": len(codes), "codes": codes})
}

// newPermissionsUserCmd 用户 CLI 专属命令组：当前身份权限（与 uiamctl 的
// 管理目录组 permissions/batch 同名不同树，各自受众互不可见）。
func newPermissionsUserCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "permissions", Short: "当前身份权限"}
	cmd.AddCommand(newPermissionsListCmd())
	return cmd
}

// newPermissionsListCmd 用户 CLI 专属：查询当前登录身份的权限。
func newPermissionsListCmd() *cobra.Command {
	var token, space string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "当前身份的权限列表（{count,codes}；scope 角色吸收 + 显式绑定并集）",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runPermissionsList(cmd.Context(), token, space)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "会话令牌（必填）")
	cmd.Flags().StringVar(&space, "space", "", "空间 uuid（X-Space-Id，真实服务端必需）")
	_ = cmd.MarkFlagRequired("token")
	return cmd
}

// parsePermItem 解析 "code=name[:type]"（type 缺省 api；name 含 '=' 时用
// 第一个 '=' 分隔，name 内允许 '='）。
func parsePermItem(raw string) (management.SpacePermissionItem, error) {
	code, name, found := strings.Cut(raw, "=")
	if !found || code == "" || name == "" {
		return management.SpacePermissionItem{}, fmt.Errorf("invalid --item %q（格式 code=name[:type]）", raw)
	}
	item := management.SpacePermissionItem{Code: code, Name: name}
	if typ, namePart, hasType := strings.Cut(name, ":"); hasType && typ != "" && namePart != "" {
		item.Name, item.Type = namePart, typ
	}
	return item, nil
}

func newPermissionsBatchCmd() *cobra.Command {
	var token, space, tenant string
	var items []string
	cmd := &cobra.Command{
		Use:   "batch",
		Short: "批量登记权限目录（幂等键=code；宿主预配产品权限的标准通道）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireTokenOrMachine(token, "permissions batch"); err != nil {
				return err
			}
			parsed := make([]management.SpacePermissionItem, 0, len(items))
			for _, raw := range items {
				item, err := parsePermItem(raw)
				if err != nil {
					return err
				}
				parsed = append(parsed, item)
			}
			c, err := newAdminManaged(cmd.Context(), token, "X-Tenant-Code", tenant)
			if err != nil {
				return err
			}
			resp, err := c.Tenant.Permissions.BatchImport(cmd.Context(), space, parsed)
			if err != nil {
				return fmt.Errorf("permissions batch: %w", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "管理会话令牌（必填）")
	cmd.Flags().StringVar(&space, "space", "", "空间 uuid（X-Space-Id，必填）")
	cmd.Flags().StringVar(&tenant, "tenant", "", "租户 code（X-Tenant-Code）")
	cmd.Flags().StringSliceVar(&items, "item", nil, "权限项 code=name[:type]（可多次，必填）")
	_ = cmd.MarkFlagRequired("space")
	_ = cmd.MarkFlagRequired("item")
	return cmd
}
