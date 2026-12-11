package main

import (
	"fmt"

	"github.com/spf13/cobra"
)

func newProvisionCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "provision", Short: "企业开通编排（/sysv1/tenants）"}
	cmd.AddCommand(newProvisionProbeCmd())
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
			c, err := newClient("")
			if err != nil {
				return err
			}
			probe, err := c.Provision.ProbeAuthorization(cmd.Context(), token)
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
	_ = cmd.MarkFlagRequired("token")
	return cmd
}
