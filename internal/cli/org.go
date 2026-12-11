package cli

import (
	"github.com/spf13/cobra"

	"github.com/uiam-net/uiam-sdk-go/management"
)

func newOrgCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "org", Short: "组织架构（/admv1/organizations）"}
	cmd.AddCommand(newOrgCreateCmd(), newOrgTreeCmd(), newOrgDeleteCmd())
	return cmd
}

func newOrgCreateCmd() *cobra.Command {
	var token, tenantUUID, parent, orgType, code, name, description string
	cmd := &cobra.Command{
		Use:   "create",
		Short: "建组织节点（company/department/team/position；幂等反查键 code）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireTokenOrMachine(token, "org create"); err != nil {
				return err
			}
			c, err := newAdminManaged(cmd.Context(), token)
			if err != nil {
				return err
			}
			resp, err := c.Tenant.Organizations.Create(cmd.Context(), &management.CreateOrganizationRequest{
				TenantID: tenantUUID, ParentID: parent, Type: orgType,
				Code: code, Name: name, Description: description,
			})
			if err != nil {
				return fmtError("org create", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "租户管理会话令牌（必填）")
	cmd.Flags().StringVar(&tenantUUID, "tenant", "", "租户 uuid（必填）")
	cmd.Flags().StringVar(&parent, "parent", "", "父组织 uuid（根节点不传）")
	cmd.Flags().StringVar(&orgType, "type", "department", "company | department | team | position")
	cmd.Flags().StringVar(&code, "code", "", "组织 code（幂等反查键，可选）")
	cmd.Flags().StringVar(&name, "name", "", "组织名（必填）")
	cmd.Flags().StringVar(&description, "description", "", "描述")
	_ = cmd.MarkFlagRequired("tenant")
	_ = cmd.MarkFlagRequired("name")
	return cmd
}

func newOrgTreeCmd() *cobra.Command {
	var token, tenantUUID string
	cmd := &cobra.Command{
		Use:   "tree",
		Short: "完整组织架构树（PageResult 信封，children 递归）",
		Long: `tenantId 是必填 query：系统管理员用它选租户；普通租户令牌下
服务端忽略其值改用 JWT 租户，但参数缺席即 400（live 实证）。`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireTokenOrMachine(token, "org tree"); err != nil {
				return err
			}
			c, err := newAdminManaged(cmd.Context(), token)
			if err != nil {
				return err
			}
			resp, err := c.Tenant.Organizations.Tree(cmd.Context(), tenantUUID)
			if err != nil {
				return fmtError("org tree", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "租户管理会话令牌（必填）")
	cmd.Flags().StringVar(&tenantUUID, "tenant", "", "租户 uuid（必填 query；租户令牌下值被忽略）")
	_ = cmd.MarkFlagRequired("tenant")
	return cmd
}

func newOrgDeleteCmd() *cobra.Command {
	var token, org string
	cmd := &cobra.Command{
		Use:   "delete",
		Short: "软删除组织节点",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireTokenOrMachine(token, "org delete"); err != nil {
				return err
			}
			c, err := newAdminManaged(cmd.Context(), token)
			if err != nil {
				return err
			}
			ok, err := c.Tenant.Organizations.Delete(cmd.Context(), org)
			if err != nil {
				return fmtError("org delete", err)
			}
			return emit(map[string]any{"org": org, "deleted": ok})
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "租户管理会话令牌（必填）")
	cmd.Flags().StringVar(&org, "org", "", "组织 uuid（必填）")
	_ = cmd.MarkFlagRequired("org")
	return cmd
}
