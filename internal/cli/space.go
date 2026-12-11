package cli

import (
	"github.com/uiam-net/uiam-sdk-go/management"
	"github.com/uiam-net/uiam-sdk-go/rest"

	"github.com/spf13/cobra"
)

func newSpaceCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "space", Short: "空间管理面（/admv1/spaces）"}
	cmd.AddCommand(newSpaceListCmd(), newSpaceCreateCmd())
	return cmd
}

func newSpaceListCmd() *cobra.Command {
	var token, tenant, tenantUUID string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "空间列表（--tenant X-Tenant-Code / --tenant-id X-Tenant-Id 租户上下文）",
		Long: `租户上下文两个头语义不同（live 实证 2026-12-11）：
/admv1/** 的可信源是 JWT tenant_id；X-Tenant-Code 不参与该面（不重定域），
X-Tenant-Id 参与绑定校验——与 JWT 租户不符即 403 tenant_mismatch。`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireTokenOrMachine(token, "space list"); err != nil {
				return err
			}
			var extra []string
			if tenant != "" {
				extra = append(extra, "X-Tenant-Code", tenant)
			}
			if tenantUUID != "" {
				extra = append(extra, "X-Tenant-Id", tenantUUID)
			}
			c, err := newAdminManaged(cmd.Context(), token, extra...)
			if err != nil {
				return err
			}
			resp, err := c.Tenant.Spaces.List(cmd.Context(), rest.PageQuery{Size: 100})
			if err != nil {
				return fmtError("space list", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "管理会话令牌（必填）")
	cmd.Flags().StringVar(&tenant, "tenant", "", "租户 code（X-Tenant-Code；/admv1 上不重定域）")
	cmd.Flags().StringVar(&tenantUUID, "tenant-id", "", "租户 uuid（X-Tenant-Id；与 JWT 租户不符 → 403）")
	return cmd
}

func newSpaceCreateCmd() *cobra.Command {
	var token, code, name, mode, description, tier string
	cmd := &cobra.Command{
		Use:   "create",
		Short: "创建空间（tier 为创建期属性；无 tier 变更端点）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireTokenOrMachine(token, "space create"); err != nil {
				return err
			}
			c, err := newAdminManaged(cmd.Context(), token)
			if err != nil {
				return err
			}
			resp, err := c.Tenant.Spaces.Create(cmd.Context(), &management.SpaceCreateRequest{
				Code: code, Name: name, Mode: mode, Description: description, Tier: tier,
			})
			if err != nil {
				return fmtError("space create", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "租户管理会话令牌（必填）")
	cmd.Flags().StringVar(&code, "code", "", "空间 code（租户内唯一，必填）")
	cmd.Flags().StringVar(&name, "name", "", "空间名（必填）")
	cmd.Flags().StringVar(&mode, "mode", "eiam", "认证模式：eiam | ciam")
	cmd.Flags().StringVar(&description, "description", "", "描述")
	cmd.Flags().StringVar(&tier, "tier", "tenant", "分级：system/tenant/workspace/resource")
	_ = cmd.MarkFlagRequired("code")
	_ = cmd.MarkFlagRequired("name")
	return cmd
}
