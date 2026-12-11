package cli

import (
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
			if err := requireToken(token, "permissions batch"); err != nil {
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
			c, err := newClient(token, "X-Tenant-Code", tenant)
			if err != nil {
				return err
			}
			resp, err := c.Management.Permissions.BatchImport(cmd.Context(), space, parsed)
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
