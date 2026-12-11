package cli

import (
	"fmt"

	"github.com/uiam-net/uiam-sdk-go/platform"

	"github.com/spf13/cobra"
)

func newProvisionCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "provision", Short: "企业开通编排（/sysv1/tenants）"}
	cmd.AddCommand(newProvisionTenantCmd(), newProvisionProbeCmd(), newProvisionBindAdminCmd())
	return cmd
}

func newProvisionTenantCmd() *cobra.Command {
	var token, code, name, adminUsername, adminPassword, adminEmail string
	cmd := &cobra.Command{
		Use:   "tenant",
		Short: "开通租户（幂等键=code；admin 节建管理员；空间缺省 staff+portal）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireTokenOrMachine(token, "provision tenant"); err != nil {
				return err
			}
			c, err := newAdminManaged(cmd.Context(), token)
			if err != nil {
				return err
			}
			req := &platform.TenantProvisionRequest{Code: code, Name: name}
			if adminUsername != "" {
				req.Admin = &platform.TenantProvisionAdminSpec{
					Mode:     "NEW",
					Username: adminUsername,
					Password: adminPassword,
					Email:    adminEmail,
				}
			}
			resp, err := c.Platform.Provision.CreateTenant(cmd.Context(), req)
			if err != nil {
				return fmt.Errorf("provision tenant: %w", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "开通身份令牌（机器或管理会话，必填）")
	cmd.Flags().StringVar(&code, "code", "", "租户 code（幂等键，^[a-z0-9-_]{3,50}$，必填）")
	cmd.Flags().StringVar(&name, "name", "", "企业名（必填）")
	cmd.Flags().StringVar(&adminUsername, "admin-username", "", "管理员用户名（admin 节）")
	cmd.Flags().StringVar(&adminPassword, "admin-password", "", "管理员初始密码")
	cmd.Flags().StringVar(&adminEmail, "admin-email", "", "管理员邮箱")
	_ = cmd.MarkFlagRequired("code")
	_ = cmd.MarkFlagRequired("name")
	return cmd
}

func newProvisionProbeCmd() *cobra.Command {
	var token string
	cmd := &cobra.Command{
		Use:   "probe",
		Short: "机器授权探针（空体 POST；400=已授权 / 401,403=未授权；退出码 0/1）",
		Long: `无副作用实测机器令牌是否持有开通权限。

机器令牌无 roles claim（授权按 MACHINE 主体逐请求查库），claim 自证不可信，
唯一可信观测是本探针：
  401/403 → 未授权（退出码 1，authorized=false）
  400     → 已授权（退出码 0，authorized=true；空体缺 code 的校验错证明
            请求已越过授权关卡）
其余状态（5xx 等）= 探针不可判定，退出码 2。`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if token == "" {
				return fmt.Errorf("provision probe requires --token")
			}
			c, err := newAdminSession(cmd.Context(), "")
			if err != nil {
				return err
			}
			probe, err := c.Platform.Provision.ProbeAuthorization(cmd.Context(), token)
			if err != nil {
				return fmt.Errorf("probe indeterminate: %w", err)
			}
			if !probe.Authorized {
				return semanticFail(probe)
			}
			return emit(probe)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "被测机器令牌（必填）")
	return cmd
}

func newProvisionBindAdminCmd() *cobra.Command {
	var token, tenantUUID, mode, username, password, email string
	cmd := &cobra.Command{
		Use:   "bind-admin",
		Short: "补绑企业管理员（admin 节 LATER 模式的后续补绑通道）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireTokenOrMachine(token, "provision bind-admin"); err != nil {
				return err
			}
			c, err := newAdminManaged(cmd.Context(), token)
			if err != nil {
				return err
			}
			resp, err := c.Platform.Provision.BindAdmin(cmd.Context(), tenantUUID, &platform.TenantProvisionAdminSpec{
				Mode: mode, Username: username, Password: password, Email: email,
			})
			if err != nil {
				return fmtError("provision bind-admin", err)
			}
			return emit(resp)
		},
	}
	cmd.Flags().StringVar(&token, "token", "", "开通身份令牌（机器或管理会话，必填）")
	cmd.Flags().StringVar(&tenantUUID, "tenant", "", "租户 uuid（必填）")
	cmd.Flags().StringVar(&mode, "mode", "NEW", "NEW=建新用户 / LATER=绑定既有")
	cmd.Flags().StringVar(&username, "username", "", "管理员用户名（必填）")
	cmd.Flags().StringVar(&password, "password", "", "管理员初始密码")
	cmd.Flags().StringVar(&email, "email", "", "管理员邮箱")
	_ = cmd.MarkFlagRequired("tenant")
	_ = cmd.MarkFlagRequired("username")
	return cmd
}
